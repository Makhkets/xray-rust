//! Fixed TLS destinations for REALITY. A separate service is opt-in on
//! the server host. Neither a client nor a downloaded profile can add one.
use crate::config::{Inbound, Reality};
use crate::pacing::{Limit, Paced};
use anyhow::{bail, ensure, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::time::{timeout, Duration, Instant};
use xray_core_rs::server_adapter::Engine;

const ALLOW: &str = "XRAY_SERVER_REALITY_TARGETS";
type Cache = Mutex<Option<(Instant, Vec<SocketAddr>)>>;

pub(crate) enum Destination {
    Unix(crate::unix_tls::Site),
    Paired(SocketAddr),
    Separate(SocketAddr),
    Https(String, Cache),
}

pub struct Plan {
    destination: Destination,
    up: Limit,
    down: Limit,
}

fn approved(target: &str, env: Option<&str>) -> Result<()> {
    let Some(list) = env else {
        bail!("separate REALITY target needs host approval")
    };
    ensure!(list.len() <= 16384, "invalid target allowlist size");
    let entries: Vec<String> =
        serde_json::from_str(list).map_err(|_| anyhow::anyhow!("invalid target allowlist"))?;
    ensure!(
        entries.len() <= 64 && entries.iter().any(|e| e == target),
        "separate REALITY target not approved"
    );
    Ok(())
}

fn independent(raw: &str, names: &[String], test: bool, env: Option<&str>) -> Result<Destination> {
    if let Ok(target) = raw.parse::<SocketAddr>() {
        ensure!(raw == target.to_string(), "noncanonical REALITY target");
        let ip = target.ip();
        if !test && ip == ip.to_canonical() && crate::relay::allowed(ip, false) {
            // A fixed external TLS endpoint must be bound to exactly one
            // DNS name and port by an independent host-side approval.
            let [name] = names else {
                bail!("fixed TLS endpoint requires a single DNS name")
            };
            ensure!(
                (target.port() == 443 || target.port() >= 1024)
                    && name.contains('.')
                    && !name.ends_with('.')
                    && name
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                    && matches!(
                        rustls::pki_types::ServerName::try_from(name.as_str()),
                        Ok(rustls::pki_types::ServerName::DnsName(_))
                    ),
                "invalid fixed TLS endpoint"
            );
            approved(&format!("{name}@{raw}"), env)?;
            remote_only(&[target])?;
            return Ok(Destination::Separate(target));
        }
        approved(raw, env)?;
        if ip == Ipv4Addr::LOCALHOST || ip == Ipv6Addr::LOCALHOST {
            ensure!(
                matches!(target.port(), 443 | 16443) || (test && target.port() >= 1024),
                "unexpected local TLS service port"
            );
        } else {
            ensure!(
                !test && matches!(ip,IpAddr::V4(v) if v.is_private()) && target.port() == 443,
                "expected a private TLS service on 443"
            );
        }
        Ok(Destination::Separate(target))
    } else {
        approved(raw, env)?;
        ensure!(!test, "test mode requires loopback targets");
        let host = raw
            .strip_suffix(":443")
            .context("expected HTTPS target port")?;
        ensure!(
            matches!(
                rustls::pki_types::ServerName::try_from(host),
                Ok(rustls::pki_types::ServerName::DnsName(_))
            ) && host.contains('.')
                && !host.ends_with('.')
                && host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
                && host
                    .rsplit('.')
                    .next()
                    .is_some_and(|s| s.bytes().any(|c| c.is_ascii_alphabetic()))
                && names.iter().any(|h| h.eq_ignore_ascii_case(host)),
            "expected an explicit HTTPS server name"
        );
        Ok(Destination::Https(host.into(), Mutex::new(None)))
    }
}

fn remote_only(targets: &[SocketAddr]) -> Result<()> {
    // A public DNS answer can still belong to this host. Do not send the
    // handshake back to any service on one of our own interfaces.
    let interfaces = nix::ifaddrs::getifaddrs()?;
    for address in interfaces.filter_map(|it| it.address) {
        let local = address
            .as_sockaddr_in()
            .map(|a| IpAddr::V4(a.ip()))
            .or_else(|| address.as_sockaddr_in6().map(|a| IpAddr::V6(a.ip())));
        if let Some(ip) = local {
            ensure!(
                !targets
                    .iter()
                    .any(|v| v.ip().to_canonical() == ip.to_canonical()),
                "target points to this host"
            );
        }
    }
    Ok(())
}

fn public_answers(addrs: &[SocketAddr]) -> Result<()> {
    ensure!(
        !addrs.is_empty()
            && addrs.len() <= 64
            && addrs
                .iter()
                .all(|x| x.port() == 443 && crate::relay::allowed(x.ip(), false)),
        "nonpublic HTTPS destination"
    );
    remote_only(addrs)
}

async fn resolve(name: &str, cache: &Cache) -> Result<Vec<SocketAddr>> {
    let mut entry = cache.lock().await;
    if let Some((when, answers)) = entry.as_ref() {
        if when.elapsed() < Duration::from_secs(30) {
            ensure!(!answers.is_empty(), "HTTPS destination unavailable");
            return Ok(answers.clone());
        }
    }
    // A short negative cache also bounds work if DNS is unresponsive.
    *entry = Some((Instant::now(), Vec::new()));
    let answers = tokio::net::lookup_host((name, 443))
        .await?
        .take(65)
        .collect::<Vec<_>>();
    public_answers(&answers)?;
    *entry = Some((Instant::now(), answers.clone()));
    Ok(answers)
}

impl Plan {
    pub(crate) fn compile(r: &Reality, inputs: &[Inbound], test: bool) -> Result<Arc<Self>> {
        ensure!(
            !r.show
                && if r.target.starts_with('/') {
                    r.xver == 1
                } else {
                    r.xver == 0
                },
            "unsupported REALITY target parameters"
        );
        let mut existing = None;
        if let Ok(addr) = r.target.parse::<SocketAddr>() {
            ensure!(addr.port() != 0, "missing REALITY port");
            for ib in inputs {
                if ib.port == addr.port()
                    && (ib.listen.is_unspecified() || ib.listen == addr.ip())
                    && ib.listen.is_ipv4() == addr.is_ipv4()
                    && addr.ip().is_loopback()
                {
                    ensure!(
                        ib.stream_settings.security == "tls"
                            && matches!(ib.stream_settings.network.as_str(), "raw" | "tcp")
                            && !ib.stream_settings.sockopt.accept_proxy_protocol,
                        "REALITY loop or incompatible local listener"
                    );
                    ensure!(
                        existing.replace(addr).is_none(),
                        "multiple loopback TLS candidates"
                    );
                }
            }
        }
        let destination = if r.target.starts_with('/') {
            let env = std::env::var(ALLOW).ok();
            approved(&r.target, env.as_deref())?;
            Destination::Unix(crate::unix_tls::Site::new(
                &r.target,
                &r.server_names,
                test,
            )?)
        } else if let Some(local) = existing {
            Destination::Paired(local)
        } else {
            let env = std::env::var(ALLOW).ok();
            independent(&r.target, &r.server_names, test, env.as_deref())?
        };
        r.limit_fallback_upload.check()?;
        r.limit_fallback_download.check()?;
        Ok(Arc::new(Self {
            destination,
            up: r.limit_fallback_upload,
            down: r.limit_fallback_download,
        }))
    }
    pub(crate) fn site(&self) -> Option<&crate::unix_tls::Site> {
        if let Destination::Unix(ref site) = self.destination {
            Some(site)
        } else {
            None
        }
    }

    pub(crate) fn paired(&self) -> Option<SocketAddr> {
        if let Destination::Paired(addr) = self.destination {
            Some(addr)
        } else {
            None
        }
    }

    pub(crate) fn local_service(&self) -> bool {
        match &self.destination {
            Destination::Unix(_) => true,
            Destination::Separate(addr) => addr.ip().is_loopback(),
            _ => false,
        }
    }

    pub(crate) fn port(&self) -> u16 {
        match self.destination {
            Destination::Paired(a) | Destination::Separate(a) => a.port(),
            Destination::Https(..) | Destination::Unix(..) => 443,
        }
    }

    pub(crate) fn check_name(&self, host: Option<&str>, names: &[String]) -> Result<()> {
        match &self.destination {
            Destination::Paired(_) => Ok(()),
            Destination::Https(expected, _) => {
                ensure!(
                    host.is_some_and(|v| v.eq_ignore_ascii_case(expected)),
                    "separate HTTPS name mismatch"
                );
                Ok(())
            }
            Destination::Separate(_) | Destination::Unix(_) => {
                ensure!(
                    host.is_some_and(|v| names.iter().any(|n| n.eq_ignore_ascii_case(v))),
                    "separate TLS name mismatch"
                );
                Ok(())
            }
        }
    }

    pub(crate) async fn connect(&self) -> Result<TcpStream> {
        timeout(Duration::from_secs(5), async {
            let stream = match &self.destination {
                Destination::Unix(_) => bail!("expected Unix stream"),
                Destination::Paired(_) => bail!("internal TLS target requires peer attribution"),
                Destination::Separate(addr) => {
                    if !addr.ip().is_loopback() {
                        remote_only(&[*addr])?;
                    }
                    TcpStream::connect(*addr).await?
                }
                Destination::Https(host, cache) => {
                    let endpoints = resolve(host, cache).await?;
                    // Dial the checked addresses without resolving a second time.
                    remote_only(&endpoints)?;
                    TcpStream::connect(endpoints.as_slice()).await?
                }
            };
            stream.set_nodelay(true)?;
            Ok(stream)
        })
        .await?
    }

    pub(crate) async fn relay<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send>(
        &self,
        engine: &Engine,
        mut client: TcpStream,
        mut dest: S,
        prefix: &[u8],
    ) -> Result<()> {
        if self.up.enabled() || self.down.enabled() {
            let mut up = Paced::new(dest, self.up);
            let mut down = Paced::new(client, self.down);
            timeout(engine.handshake_timeout(), up.write_all(prefix)).await??;
            engine.relay(&mut down, &mut up).await?;
        } else {
            timeout(engine.handshake_timeout(), dest.write_all(prefix)).await??;
            engine.relay(&mut client, &mut dest).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn target(raw: &str, test: bool) -> Result<Destination> {
        let allow = serde_json::to_string(&[raw]).unwrap();
        independent(raw, &["web.example".to_owned()], test, Some(&allow))
    }
    #[test]
    fn exact_opt_in_and_port_policy() {
        for raw in [
            "127.0.0.1:443",
            "[::1]:16443",
            "10.2.3.4:443",
            "web.example:443",
        ] {
            assert!(target(raw, false).is_ok());
            assert!(independent(raw, &[], false, None).is_err());
            assert!(independent(raw, &[], false, Some(r#"["*"]"#)).is_err());
        }
        for raw in [
            "127.0.1.1:443",
            "127.0.0.1:22",
            "169.254.169.254:443",
            "192.0.2.1:443",
            "10.1.2.3:80",
            "web.example:444",
            "other.example:443",
            "[::ffff:127.0.0.1]:443",
            "0.0.0.0:443",
            "/tmp/test.sock",
            "127.1:443",
            "x@web.example:443",
            "1.1.1.1:443",
        ] {
            assert!(target(raw, false).is_err());
        }
        assert!(target("web.example:443", true).is_err());
        assert!(target("192.168.3.2:443", true).is_err());
        assert!(target("127.0.0.1:31337", true).is_ok());
    }
    #[test]
    fn public_literal_is_pinned_to_a_single_approved_site_and_port() {
        let endpoint = "1.1.1.1:8443";
        let allow = r#"["web.example@1.1.1.1:8443"]"#;
        let names = ["web.example".to_string()];
        assert!(independent(endpoint, &names, false, Some(allow)).is_ok());
        assert!(independent(endpoint, &names, true, Some(allow)).is_err());
        assert!(independent(endpoint, &names, false, Some(r#"["1.1.1.1:8443"]"#)).is_err());
        assert!(independent("1.1.1.1:443", &names, false, Some(allow)).is_err());
        assert!(independent(endpoint, &["else.example".into()], false, Some(allow)).is_err());
        assert!(independent(
            endpoint,
            &["web.example".into(), "else.example".into()],
            false,
            Some(allow)
        )
        .is_err());
        for invalid in [
            "10.1.2.3:8443",
            "127.0.0.1:8443",
            "1.1.1.1:22",
            "169.254.169.254:8443",
            "[::ffff:1.1.1.1]:8443",
            "192.0.2.1:8443",
        ] {
            let grant = serde_json::to_string(&[format!("web.example@{invalid}")]).unwrap();
            assert!(independent(invalid, &names, false, Some(&grant)).is_err());
        }
    }

    #[test]
    fn fails_closed_on_mixed_dns_and_local_addresses() {
        let a = "1.1.1.1:443".parse().unwrap();
        let b = "127.0.0.1:443".parse().unwrap();
        assert!(public_answers(&[]).is_err());
        assert!(public_answers(&[a, b]).is_err());
        assert!(remote_only(&[b]).is_err());
        assert!(public_answers(&["[::ffff:10.1.2.3]:443".parse().unwrap()]).is_err());
    }
    #[test]
    fn approved_dns_cannot_route_another_name() {
        let plan = Plan {
            destination: target("web.example:443", false).unwrap(),
            up: Limit::default(),
            down: Limit::default(),
        };
        assert!(plan.check_name(Some("Web.EXAMPLE"), &[]).is_ok());
        assert!(plan
            .check_name(Some("extra.example"), &["extra.example".into()])
            .is_err());
        assert!(plan.check_name(None, &[]).is_err());
    }
}

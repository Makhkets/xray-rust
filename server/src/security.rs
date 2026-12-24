//! Transport configuration. rustls and shoes own the record protocols.
use crate::config::{Reality, Stream, Tls};
use crate::events::{Event, Events};
use crate::fallback::Plan;
use crate::wire_io::{read_first, Carrier, Record};
use anyhow::{ensure, Context, Result};
use arc_swap::ArcSwap;
use rustls::{
    client::verify_server_name,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName},
    server::{Acceptor, ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
    ServerConfig, ServerConnection,
};
use shoes_reality::{Address, NetLocation, RealityServerConfig, RealityServerConnection};
use std::sync::Arc;
use tokio::net::TcpStream;

pub enum Security {
    Tls(ArcSwap<ServerConfig>),
    Reality {
        template: RealityServerConfig,
        names: Vec<String>,
        target: Arc<Plan>,
    },
}

pub enum Accepted {
    Secure(Carrier),
    Legacy {
        socket: TcpStream,
        target: Arc<Plan>,
        prefix: Vec<u8>,
    },
}

#[derive(Debug)]
struct Certificates {
    chains: Vec<Arc<CertifiedKey>>,
    reject_unknown: bool,
}
impl ResolvesServerCert for Certificates {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let first = self.chains.first()?;
        if self.chains.len() == 1 && !self.reject_unknown {
            return Some(first.clone());
        }
        let name = hello
            .server_name()
            .and_then(|s| ServerName::try_from(s).ok());
        if let Some(name) = name {
            for pair in &self.chains {
                let certificate = ParsedCertificate::try_from(pair.end_entity_cert().ok()?).ok()?;
                if verify_server_name(&certificate, &name).is_ok()
                    && pair.key.choose_scheme(hello.signature_schemes()).is_some()
                {
                    return Some(pair.clone());
                }
            }
        }
        (!self.reject_unknown).then(|| first.clone())
    }
}

// Read both halves of a key pair from the same kind of source. During a
// renewal the caller replaces the entire set only once all pairs validate.
fn load_pair(
    pair: &crate::config::Certificate,
    provider: &rustls::crypto::CryptoProvider,
) -> Result<Arc<CertifiedKey>> {
    ensure!(
        matches!(pair.usage.as_str(), "" | "encipherment"),
        "unsupported certificate usage"
    );
    let (chain, key) = match (
        &pair.certificate_file,
        &pair.key_file,
        &pair.certificate,
        &pair.key,
    ) {
        (Some(c), Some(k), None, None) => (
            CertificateDer::pem_file_iter(c)
                .context("open TLS certificate")?
                .collect::<Result<Vec<_>, _>>()
                .context("read certificate chain")?,
            PrivateKeyDer::from_pem_file(k).map_err(|_| anyhow::anyhow!("read TLS private key"))?,
        ),
        (None, None, Some(c), Some(k)) => (
            CertificateDer::pem_slice_iter(c.join("\n").as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .context("read inline certificate chain")?,
            PrivateKeyDer::from_pem_slice(k.join("\n").as_bytes())
                .map_err(|_| anyhow::anyhow!("read inline private key"))?,
        ),
        _ => anyhow::bail!("use either a pair of PEM files or two inline PEM arrays"),
    };
    let certified = CertifiedKey::from_der(chain, key, provider)
        .map_err(|_| anyhow::anyhow!("invalid certificate chain or key mismatch"))?;
    certified
        .keys_match()
        .map_err(|_| anyhow::anyhow!("unverified TLS key pair"))?;
    Ok(Arc::new(certified))
}

fn load_tls(cfg: &Tls, network: &str) -> Result<Arc<ServerConfig>> {
    ensure!(
        !cfg.certificates.is_empty(),
        "at least one TLS certificate is required"
    );
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if !cfg.cipher_suites.is_empty() {
        let mut suites = Vec::new();
        for token in cfg.cipher_suites.split(':') {
            let suite = provider
                .cipher_suites
                .iter()
                .find(|s| {
                    let name = format!("{:?}", s.suite()).replace("TLS13_", "TLS_");
                    name == token
                        || name.strip_suffix("_SHA256") == Some(token) && token.contains("CHACHA20")
                })
                .context("unsupported TLS cipher suite")?;
            if !suites.contains(suite) {
                suites.push(*suite)
            }
        }
        provider.cipher_suites = suites;
    }
    let versions = match (cfg.min_version.as_str(), cfg.max_version.as_str()) {
        ("" | "1.2", "" | "1.3") => rustls::DEFAULT_VERSIONS,
        ("1.3", "" | "1.3") => &[&rustls::version::TLS13],
        ("" | "1.2", "1.2") => &[&rustls::version::TLS12],
        _ => anyhow::bail!("unsupported TLS version range"),
    };
    let resolver = Certificates {
        chains: cfg
            .certificates
            .iter()
            .map(|p| load_pair(p, &provider))
            .collect::<Result<_>>()?,
        reject_unknown: cfg.reject_unknown_sni,
    };
    let mut tls = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(resolver));
    for alpn in &cfg.alpn {
        ensure!(
            !alpn.is_empty() && alpn.len() <= 255 && alpn.is_ascii(),
            "invalid ALPN"
        );
        tls.alpn_protocols.push(alpn.as_bytes().to_vec());
    }
    if matches!(network, "grpc" | "xhttp") {
        ensure!(
            tls.alpn_protocols.is_empty() || tls.alpn_protocols.iter().any(|a| a == b"h2"),
            "HTTP/2 listener requires h2 ALPN"
        );
        tls.alpn_protocols = vec![b"h2".to_vec()];
    } else if network == "ws" {
        ensure!(
            tls.alpn_protocols.is_empty() || tls.alpn_protocols.iter().any(|a| a == b"http/1.1"),
            "WebSocket requires HTTP/1.1 ALPN"
        );
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    }
    Ok(Arc::new(tls))
}

fn load_reality(cfg: &Reality, h2: bool) -> Result<Security> {
    // Existing mixed profiles may also list legacy IP literals and an
    // empty string. Neither is a DNS SNI or a wildcard.
    let mut names = Vec::new();
    for host in &cfg.server_names {
        if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
            continue;
        }
        ensure!(
            matches!(
                ServerName::try_from(host.as_str()),
                Ok(ServerName::DnsName(_))
            ),
            "invalid REALITY DNS name"
        );
        names.push(host.to_owned());
    }
    let target = cfg.plan.clone().context("missing checked REALITY target")?;
    let certificate_name = if let Some(name) = target.site().and_then(|s| s.legacy_name.as_ref()) {
        ensure!(
            names.is_empty() && !h2,
            "legacy site expects a single unnamed RAW listener"
        );
        names.push(String::new());
        name.clone()
    } else {
        let name = names
            .first()
            .context("explicit REALITY DNS names required")?
            .clone();
        // A client using an IP literal normally omits SNI. Enable that
        // exact case only on an opted-in host with its own local TLS
        // listener. Never treat a missing SNI as an arbitrary DNS name.
        if !h2 && target.paired().is_some() {
            if let Some(ip) = std::env::var_os("XRAY_SERVER_LEGACY_IPV4") {
                let ip = ip.to_str().context("invalid legacy IPv4")?;
                ensure!(
                    ip.parse::<std::net::Ipv4Addr>().is_ok()
                        && cfg.server_names.iter().any(|entry| entry == ip)
                        && cfg.server_names.iter().any(String::is_empty),
                    "legacy IPv4 and empty name must both be explicit"
                );
                names.push(String::new());
            }
        }
        name
    };
    let private_key = shoes_reality::decode_private_key(&cfg.private_key)
        .map_err(|_| anyhow::anyhow!("invalid REALITY key"))?;
    ensure!(private_key != [0; 32], "empty REALITY key");
    let mut short_ids = Vec::new();
    for sid in &cfg.short_ids {
        ensure!(
            // The profile parser limits the legacy empty encoding of
            // eight zero bytes to a local gRPC listener. Still compare
            // the complete short ID, exactly as with any other entry.
            (!sid.is_empty() || (h2 && cfg.short_ids.len() == 1))
                && sid.len().is_multiple_of(2)
                && sid.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid short ID"
        );
        short_ids.push(
            shoes_reality::decode_short_id(sid).map_err(|_| anyhow::anyhow!("invalid short ID"))?,
        );
    }
    ensure!(!short_ids.is_empty(), "no REALITY short IDs");
    let template = RealityServerConfig {
        private_key,
        short_ids,
        dest: NetLocation::new(Address::Hostname(certificate_name), target.port()),
        max_time_diff: (cfg.max_time_diff > 0).then_some(cfg.max_time_diff),
        min_client_version: None,
        max_client_version: None,
        cipher_suites: vec![],
        h2,
    };
    Ok(Security::Reality {
        template,
        names,
        target,
    })
}

fn hello_name(bytes: &[u8]) -> Option<(String, bool)> {
    // Require a well-formed ClientHello before handing it to the record library.
    let mut acceptor = Acceptor::default();
    let mut src = bytes;
    while !src.is_empty() {
        if acceptor.read_tls(&mut src).ok()? == 0 {
            return None;
        }
        if let Some(hello) = acceptor.accept().ok()? {
            let parsed = hello.client_hello();
            let offers_h2 = parsed
                .alpn()
                .is_some_and(|mut names| names.any(|name| name == b"h2"));
            return Some((
                parsed.server_name().unwrap_or_default().to_owned(),
                offers_h2,
            ));
        }
    }
    None
}

impl Security {
    pub fn from_stream(stream: &Stream) -> Result<Self> {
        let h2 = matches!(stream.network.as_str(), "grpc" | "xhttp");
        if let Some(tls) = &stream.tls_settings {
            return Ok(Self::Tls(ArcSwap::from(load_tls(tls, &stream.network)?)));
        }
        load_reality(
            stream
                .reality_settings
                .as_ref()
                .context("missing REALITY")?,
            h2,
        )
    }
    pub fn reload(&self, settings: &Stream) -> Result<()> {
        if let (Self::Tls(active), Some(cfg)) = (self, &settings.tls_settings) {
            // A failed renewal must never evict a working key pair.
            active.store(load_tls(cfg, &settings.network)?);
        }
        Ok(())
    }
    pub async fn accept(&self, mut socket: TcpStream, events: &Events) -> Result<Accepted> {
        let record = match self {
            Self::Tls(cfg) => {
                events.hit(Event::TlsStart);
                Record::Tls(Box::new(ServerConnection::new(cfg.load_full())?))
            }
            Self::Reality {
                template,
                names,
                target,
            } => {
                events.hit(Event::RealityStart);
                let first = read_first(&mut socket).await?;
                let hello = hello_name(first.record());
                let auth = hello.as_ref().and_then(|(host, offers_h2)| {
                    events.hit(Event::RealityHello);
                    if host.is_empty() {
                        events.hit(Event::EmptyName);
                    }
                    if template.h2 && !*offers_h2 {
                        return None;
                    }
                    if !names.iter().any(|name| name.eq_ignore_ascii_case(host)) {
                        events.hit(Event::UnknownName);
                        return None;
                    }
                    events.hit(Event::Eligible);
                    let mut cfg = template.clone();
                    if !host.is_empty() {
                        cfg.dest = NetLocation::new(Address::Hostname(host.clone()), target.port());
                    }
                    let mut conn = RealityServerConnection::new(cfg).ok()?;
                    conn.validate_client_hello(first.record()).ok()?;
                    Some(conn)
                });
                let Some(mut conn) = auth else {
                    target.check_name(hello.as_ref().map(|(name, _)| name.as_str()), names)?;
                    events.hit(Event::Legacy);
                    return Ok(Accepted::Legacy {
                        socket,
                        target: target.clone(),
                        prefix: first.wire,
                    });
                };
                conn.build_server_response(Vec::new())?;
                Record::Reality(Box::new(conn))
            }
        };
        let carrier = Carrier::handshake(socket, record).await?;
        events.hit(match self {
            Self::Reality { .. } => Event::RealityReady,
            Self::Tls(_) => Event::TlsReady,
        });
        Ok(Accepted::Secure(carrier))
    }
}

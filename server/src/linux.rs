//! Per-listener Linux TCP options. Inherit the namespace's default on
//! XanMod and stock kernels alike. Never change host sysctls or load modules.
use crate::config::{FastOpen, ListenOptions};
use anyhow::{ensure, Context, Result};
use serde_json::{json, Value};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpListener;

// TCP_FASTOPEN applies to a listener. The client-side
// TCP_FASTOPEN_CONNECT option has different semantics.
mod tfo {
    use nix::{getsockopt_impl, libc, setsockopt_impl, sockopt_impl};
    sockopt_impl!(Queue, Both, libc::IPPROTO_TCP, libc::TCP_FASTOPEN, i32);
}

fn congestion(socket: &Socket) -> Result<String> {
    let name = socket.tcp_congestion()?;
    Ok(String::from_utf8(name)?.trim_end_matches('\0').to_owned())
}

fn available() -> Vec<String> {
    std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default()
        .split_ascii_whitespace()
        .map(str::to_owned)
        .collect()
}

// Go may expose an IPv4 wildcard on both address families. Reproduce
// that binding only for explicitly selected, unambiguous wildcard ports.
pub(crate) fn dual_ports(
    value: Option<std::ffi::OsString>,
    listeners: impl Iterator<Item = SocketAddr>,
) -> Result<BTreeSet<u16>> {
    let mut ports = BTreeSet::new();
    let Some(value) = value else { return Ok(ports) };
    let value = value.to_str().context("invalid dual-stack list")?;
    ensure!(value.len() <= 4096, "oversized dual-stack list");
    let addrs: Vec<_> = listeners.collect();
    for token in value.split(',') {
        let port = token.parse::<u16>().context("invalid dual-stack port")?;
        ensure!(
            port != 0 && token == port.to_string() && ports.insert(port),
            "expected unique decimal dual-stack ports"
        );
        let mut matches = addrs.iter().filter(|v| v.port() == port);
        ensure!(
            matches
                .next()
                .is_some_and(|v| v.ip() == Ipv4Addr::UNSPECIFIED)
                && matches.next().is_none(),
            "dual-stack requires an exclusive IPv4 wildcard"
        );
    }
    Ok(ports)
}

impl ListenOptions {
    fn socket(&self, ip: IpAddr) -> Result<Socket> {
        let domain = if ip.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        if self.accept_proxy_protocol {
            ensure!(
                ip.is_loopback(),
                "PROXY protocol requires a loopback listener"
            );
        }
        if let Some(setting) = self.tcp_fast_open {
            let queue = match setting {
                FastOpen::Enabled(true) => 256,
                FastOpen::Enabled(false) | FastOpen::Backlog(-1) => 0,
                FastOpen::Backlog(n) => n,
            };
            ensure!(
                (0..=65535).contains(&queue),
                "invalid TCP Fast Open queue length"
            );
            nix::sys::socket::setsockopt(&socket, tfo::Queue, &queue)
                .context("setting TCP_FASTOPEN on listener")?;
        }
        if !self.tcp_congestion.is_empty() {
            ensure!(
                self.tcp_congestion.len() < 16
                    && self
                        .tcp_congestion
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c)),
                "invalid tcpCongestion name"
            );
            ensure!(
                available().contains(&self.tcp_congestion),
                "tcpCongestion unavailable in this network namespace"
            );
            socket
                .set_tcp_congestion(self.tcp_congestion.as_bytes())
                .context("cannot select tcpCongestion on this socket")?;
            ensure!(
                congestion(&socket)? == self.tcp_congestion,
                "tcpCongestion mismatch"
            );
        }
        if self.tcp_user_timeout > 0 {
            ensure!(
                self.tcp_user_timeout <= i32::MAX as u32,
                "invalid tcpUserTimeout"
            );
            socket
                .set_tcp_user_timeout(Some(Duration::from_millis(self.tcp_user_timeout.into())))?;
        }
        if self.tcp_keep_alive_idle.is_some() || self.tcp_keep_alive_interval.is_some() {
            let mut keepalive = TcpKeepalive::new();
            if let Some(t) = self.tcp_keep_alive_idle {
                ensure!((1..=32767).contains(&t), "invalid TCP keepalive duration");
                keepalive = keepalive.with_time(Duration::from_secs(t));
            }
            if let Some(t) = self.tcp_keep_alive_interval {
                ensure!((1..=32767).contains(&t), "invalid TCP keepalive duration");
                keepalive = keepalive.with_interval(Duration::from_secs(t));
            }
            socket.set_tcp_keepalive(&keepalive)?;
        }
        Ok(socket)
    }

    pub(crate) fn check(&self, ip: IpAddr) -> Result<()> {
        // Validate even under -test, without binding a port. A requested
        // algorithm can be installed but unavailable to this service UID.
        self.socket(ip)?;
        Ok(())
    }

    pub(crate) fn dual_socket(&self) -> Result<Socket> {
        let socket = self.socket(Ipv6Addr::UNSPECIFIED.into())?;
        socket.set_only_v6(false)?;
        ensure!(!socket.only_v6()?, "dual-stack binding unavailable");
        Ok(socket)
    }

    pub(crate) fn listen(&self, mut addr: SocketAddr, dual: bool) -> Result<TcpListener> {
        let socket = if dual {
            ensure!(
                addr.ip() == Ipv4Addr::UNSPECIFIED,
                "non-wildcard dual-stack address"
            );
            addr.set_ip(Ipv6Addr::UNSPECIFIED.into());
            self.dual_socket()?
        } else {
            self.socket(addr.ip())?
        };
        socket.set_nonblocking(true)?;
        socket.set_reuse_address(true)?;
        socket.bind(&addr.into())?;
        // Let Linux clamp the queue to this namespace's somaxconn. A
        // rolling restart can reconnect many clients to one listener.
        socket.listen(u16::MAX.into())?;
        Ok(TcpListener::from_std(socket.into())?)
    }
}

pub(crate) fn platform() -> Result<Value> {
    let release = std::fs::read_to_string("/proc/sys/kernel/osrelease")?;
    let socket = ListenOptions::default().socket(Ipv4Addr::LOCALHOST.into())?;
    Ok(json!({
        "arch": std::env::consts::ARCH,
        "kernel": release.trim(),
        "xanmod": release.to_ascii_lowercase().contains("xanmod"),
        "tcpCongestion": congestion(&socket)?,
        "available": available()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use socket2::SockRef;
    use tokio::net::TcpStream;

    #[test]
    fn dual_stack_never_expands_a_specific_listener() {
        let public: SocketAddr = "0.0.0.0:443".parse().unwrap();
        let internal: SocketAddr = "127.0.0.1:16443".parse().unwrap();
        let ipv6: SocketAddr = "[::]:443".parse().unwrap();
        let check = |s: &str| dual_ports(Some(s.into()), [public, internal].into_iter());
        assert!(dual_ports(None, [public].into_iter()).unwrap().is_empty());
        assert_eq!(check("443").unwrap(), BTreeSet::from([443]));
        for raw in [
            "0",
            "0443",
            "-1",
            "443,443",
            "443,16443",
            "16443",
            "444",
            "443,",
            "",
        ] {
            assert!(check(raw).is_err());
        }
        assert!(dual_ports(Some("443".into()), [public, ipv6].into_iter()).is_err());
    }

    #[tokio::test]
    async fn optional_dual_socket_accepts_both_families_in_isolation() {
        if nix::ifaddrs::getifaddrs()
            .unwrap()
            .any(|a| a.interface_name != "lo")
        {
            return;
        }
        let options = ListenOptions::default();
        let listener = options
            .listen((Ipv4Addr::UNSPECIFIED, 0).into(), true)
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        for ip in [
            IpAddr::from(Ipv4Addr::LOCALHOST),
            IpAddr::from(Ipv6Addr::LOCALHOST),
        ] {
            let _client = TcpStream::connect((ip, port)).await.unwrap();
            let (socket, peer) = listener.accept().await.unwrap();
            assert_eq!(socket.local_addr().unwrap().ip().to_canonical(), ip);
            assert_eq!(peer.ip().to_canonical(), ip);
        }
    }

    #[tokio::test]
    async fn accepted_socket_inherits_the_listener_policy() {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        let baseline = platform().unwrap();
        let opts = ListenOptions {
            tcp_congestion: "reno".to_owned(),
            tcp_user_timeout: 7300,
            tcp_keep_alive_idle: Some(90),
            tcp_keep_alive_interval: Some(27),
            ..Default::default()
        };
        let listener = opts.listen(addr, false).unwrap();
        let _client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let accepted = SockRef::from(&stream);
        assert_eq!(congestion(&accepted).unwrap(), "reno");
        assert_eq!(
            accepted.tcp_user_timeout().unwrap(),
            Some(Duration::from_millis(7300))
        );
        assert!(accepted.keepalive().unwrap());
        assert_eq!(
            accepted.tcp_keepalive_time().unwrap(),
            Duration::from_secs(90)
        );
        assert_eq!(
            accepted.tcp_keepalive_interval().unwrap(),
            Duration::from_secs(27)
        );
        assert_eq!(
            platform().unwrap()["tcpCongestion"],
            baseline["tcpCongestion"]
        );
    }

    #[test]
    fn fast_open_queue_and_local_proxy_policy() {
        let ip = Ipv4Addr::LOCALHOST.into();
        for (value, expected) in [("true", 256), ("false", 0), ("24", 24), ("-1", 0)] {
            let opts: ListenOptions = serde_json::from_str(&format!(
                r#"{{"tcpFastOpen":{value},"acceptProxyProtocol":true}}"#
            ))
            .unwrap();
            let socket = opts.socket(ip).unwrap();
            let actual = nix::sys::socket::getsockopt(&socket, tfo::Queue).unwrap();
            assert_eq!(actual, expected);
            assert!(opts.check(Ipv4Addr::UNSPECIFIED.into()).is_err());
        }
        for bad in [-2, 65536] {
            let opts = ListenOptions {
                tcp_fast_open: Some(FastOpen::Backlog(bad)),
                ..Default::default()
            };
            assert!(opts.check(ip).is_err());
        }
    }

    #[test]
    fn unavailable_or_invalid_explicit_settings_fail_closed() {
        for name in ["not_installed", "bbr\0bad", "one two", "aaaaabbbbbcccccd"] {
            let opts = ListenOptions {
                tcp_congestion: name.to_owned(),
                ..Default::default()
            };
            assert!(opts.check(Ipv4Addr::LOCALHOST.into()).is_err());
        }
        let opts = ListenOptions {
            tcp_user_timeout: u32::MAX,
            ..Default::default()
        };
        assert!(opts.check(Ipv4Addr::LOCALHOST.into()).is_err());
    }
}

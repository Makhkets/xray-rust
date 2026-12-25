use crate::config::Inbound;
use crate::events::Event;
use crate::registry::{Meters, Outbound, Traffic, User};
use anyhow::{bail, ensure, Result};
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::timeout;
use xray_config::RouteContext;
use xray_core_rs::{
    server_adapter::{Engine, Route, Sniff},
    OutboundNodeKind,
};
use xray_routing::{Target, TargetAddr};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub struct Session<'a> {
    pub route_id: u16,
    pub hooks: Option<&'a crate::webhook::Hooks>,
    pub engine: &'a Engine,
    pub meters: &'a Meters,
    pub user: &'a User,
    pub input: &'a Inbound,
    pub local: SocketAddr,
    pub peer: SocketAddr,
    pub traffic: Traffic,
    pub test_loopback: bool,
    pub udp_slots: &'a std::sync::Arc<tokio::sync::Semaphore>,
    pub udp_bytes: &'a std::sync::Arc<tokio::sync::Semaphore>,
}

// Defense in depth for direct connections, including IPs returned by DNS.
// Also check mapped IPv4 and never grant private access to a fallback route.
pub(crate) fn allowed(ip: IpAddr, test_loopback: bool) -> bool {
    let ip = ip.to_canonical();
    if ip.is_loopback() {
        return test_loopback;
    }
    match ip {
        IpAddr::V4(v) => !matches!(
            v.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(v) => {
            matches!(v.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    v.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

impl Session<'_> {
    pub async fn route(&self, target: &Target, sniff: &Sniff) -> Result<(Route, Option<IpAddr>)> {
        let ctx = RouteContext {
            inbound_tag: Some(&self.input.tag),
            user: (!self.user.email.is_empty()).then_some(self.user.email.as_str()),
            local: Some(self.local),
            source: Some(self.peer),
            ..Default::default()
        };
        let mut route = self
            .engine
            .select(&ctx, target, sniff, self.route_id)
            .await?;
        if let Some(hooks) = self.hooks {
            hooks.notify(self, target, sniff, &route)
        }
        if route.kind == OutboundNodeKind::Blackhole {
            bail!("blocked by routing policy")
        }
        if let TargetAddr::Domain(ref domain) = route.target.addr {
            route.target.addr = crate::vless::domain(domain)?;
        }
        let mut alternate = None;
        if route.kind == OutboundNodeKind::Freedom {
            // Check and dial exactly the same address. Do not look up a
            // domain again between access control and connect.
            let endpoints = self.engine.resolve(&route).await?;
            let (primary, fallback) = checked_pair(&endpoints, self.test_loopback)?;
            route.target.addr = TargetAddr::Ip(primary);
            alternate = fallback;
        }
        if let TargetAddr::Ip(ip) = route.target.addr {
            ensure!(allowed(ip, self.test_loopback), "nonpublic address");
        }
        Ok((route, alternate))
    }

    pub async fn tcp(&self, mut client: Box<dyn Stream>, target: Target) -> Result<()> {
        let mut initial = Vec::new();
        let config = &self.input.sniffing;
        let sniff = if config.enabled && !config.metadata_only {
            let read = async {
                let mut buf = [0; 4096];
                loop {
                    let n = client.read(&mut buf).await?;
                    self.traffic.received(n);
                    initial.extend_from_slice(&buf[..n]);
                    let complete = n == 0 || initial.len() >= 32768;
                    if let Some(s) = Sniff::tcp(config, &target, &initial, complete) {
                        return Ok::<_, io::Error>(s);
                    }
                    if complete {
                        return Ok(Sniff::default());
                    }
                }
            };
            match timeout(Duration::from_millis(250), read).await {
                Ok(res) => res?,
                Err(_) => Sniff::tcp(config, &target, &initial, true).unwrap_or_default(),
            }
        } else {
            Sniff::default()
        };
        let mut remote = timeout(self.engine.handshake_timeout(), async {
            let (route, alternate) = self.route(&target, &sniff).await?;
            self.meters.events.hit(Event::TcpRoute);
            let io = if let Some(ip) = alternate {
                let mut other = route.clone();
                other.target.addr = TargetAddr::Ip(ip);
                race(self.engine.open_tcp(&route), self.engine.open_tcp(&other)).await?
            } else {
                self.engine.open_tcp(&route).await?
            };
            self.meters.events.hit(Event::TcpOpen);
            let mut stream = Counted {
                io,
                buffered: initial.len(),
                traffic: &self.traffic,
                outbound: self.meters.outbound(&route.tag),
            };
            if !initial.is_empty() {
                stream.write_all(&initial).await?;
                stream.flush().await?
            }
            Ok::<_, anyhow::Error>(stream)
        })
        .await??;
        drop(initial);
        self.meters.events.hit(Event::TcpRelay);
        self.engine.relay(&mut client, &mut remote).await?;
        self.meters.events.hit(Event::TcpDone);
        Ok(())
    }
}

/// Count destination I/O while streams are open. Bytes already accepted
/// during sniffing contribute only to the outbound on successful writes.
struct Counted<'a, T> {
    io: T,
    buffered: usize,
    traffic: &'a Traffic,
    outbound: Outbound,
}
impl<T: AsyncRead + Unpin> AsyncRead for Counted<'_, T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.io).poll_read(cx, buf))?;
        this.traffic
            .record(true, buf.filled().len() - before, &this.outbound);
        Poll::Ready(Ok(()))
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<'_, T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let n = ready!(Pin::new(&mut this.io).poll_write(cx, bytes))?;
        this.traffic.written(n, &mut this.buffered, &this.outbound);
        Poll::Ready(Ok(n))
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn address_guard() {
        for ip in [
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::",
            "fc00::1",
            "ff02::1",
            "fe80::1",
            "10.0.0.1",
            "0.0.0.0",
            "172.16.0.3",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.1.1",
            "::ffff:169.254.169.254",
            "2002:7f00:1::",
            "224.0.0.1",
        ] {
            let ip = ip.parse().unwrap();
            assert!(!super::allowed(ip, false));
            assert_eq!(super::allowed(ip, true), ip.to_canonical().is_loopback());
        }
        assert!(super::allowed(
            "2606:4700:4700::1111".parse().unwrap(),
            false
        ));
        assert!(super::allowed("1.1.1.1".parse().unwrap(), false));
    }
}

// Keep the selected outbound, port and strategy. Never re-resolve or try a
// private answer. An invalid primary still rejects the entire connection.
fn checked_pair(answers: &[SocketAddr], test: bool) -> Result<(IpAddr, Option<IpAddr>)> {
    let first = answers
        .first()
        .ok_or_else(|| anyhow::anyhow!("empty DNS answer"))?
        .ip()
        .to_canonical();
    ensure!(allowed(first, test), "nonpublic address");
    let other = answers
        .iter()
        .skip(1)
        .map(|a| a.ip().to_canonical())
        .find(|ip| ip.is_ipv4() != first.is_ipv4() && allowed(*ip, test));
    Ok((first, other))
}

// One delayed alternate, within the original timeout. Only the winning
// connection receives the buffered bytes. Dropping the loser cancels it.
async fn race<T, E>(
    first: impl Future<Output = Result<T, E>>,
    other: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    tokio::pin!(first);
    tokio::select! {
        biased;
        result = &mut first => return match result { Ok(value) => Ok(value), Err(_) => other.await },
        _ = tokio::time::sleep(Duration::from_millis(300)) => {}
    }
    tokio::pin!(other);
    tokio::select! {
        result = &mut first => match result { Ok(value) => Ok(value), Err(_) => other.await },
        result = &mut other => match result { Ok(value) => Ok(value), Err(_) => first.await },
    }
}

#[cfg(test)]
mod dual_stack {
    use super::*;
    #[test]
    fn validates_both_families() {
        let v6 = "[2606:4700:4700::1111]:443".parse::<SocketAddr>().unwrap();
        let v4 = "1.1.1.1:443".parse::<SocketAddr>().unwrap();
        let local = "[::ffff:127.0.0.1]:443".parse().unwrap();
        assert_eq!(
            checked_pair(&[v6, local, v4], false).unwrap(),
            (v6.ip(), Some(v4.ip()))
        );
        assert_eq!(checked_pair(&[v6, local], false).unwrap().1, None);
        assert!(checked_pair(&[local, v6], false).is_err());
        assert!(checked_pair(&[], false).is_err());
        assert_eq!(checked_pair(&[v4, v6], false).unwrap().1, Some(v6.ip()));
    }
    #[tokio::test]
    async fn fallback_only_before_data() {
        use std::future::{pending, ready};
        assert_eq!(race(ready(Ok::<_, ()>(1)), async { panic!() }).await, Ok(1));
        assert_eq!(race(ready(Err(())), ready(Ok(2))).await, Ok(2));
        assert_eq!(race(pending(), ready(Ok::<_, ()>(2))).await, Ok(2));
        assert_eq!(
            race(ready(Err(())), ready(Err::<i32, _>(()))).await,
            Err(())
        );
    }
}

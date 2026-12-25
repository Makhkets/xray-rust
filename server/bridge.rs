//! The fork's only access to xray-core-rs internals. Compiled inside that crate
//! with the server-adapter feature. No proxy credentials cross this boundary.
pub use super::outbound::server_outbound_adapter::DatagramSession;
use super::{
    outbound, sniffing, Core, CoreError, DnsResolver, OutboundNodeId, OutboundNodeKind,
    OutboundRouter, OutboundSelectionOverlay, TransportDialer,
};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use xray_config::{ContentAttributes, InboundSniffingConfig, RouteContext};
use xray_routing::{Target, TargetAddr};
use xray_transport::BoxedTransportStream;

/// Ordered interval starts mapped to the original rules excluded there.
pub type RouteFilters = std::collections::BTreeMap<u16, Vec<usize>>;

#[derive(Default)]
pub struct Egress {
    pub sources: BTreeMap<String, IpAddr>,
    pub reenter: BTreeMap<String, (String, u16)>,
    pub uniform: Option<std::net::Ipv4Addr>,
}

/// A SOCKS UDP relay must bind before announcing its port. The same
/// protection as for the control connection verifies the bound IP.
pub struct RelaySource(pub std::net::Ipv4Addr);

pub(crate) fn bound_udp(
    dialer: &TransportDialer,
    ipv4: bool,
) -> std::io::Result<Option<tokio::net::UdpSocket>> {
    let Some(source) = dialer
        .datagram_hop()
        .and_then(|h| h.downcast_ref::<RelaySource>())
    else {
        return Ok(None);
    };
    if !ipv4 {
        return Err(std::io::ErrorKind::AddrNotAvailable.into());
    }
    let socket = std::net::UdpSocket::bind((source.0, 0))?;
    xray_transport::protect_std_udp_socket(&socket, dialer.socket_protector())
        .map_err(std::io::Error::other)?;
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket).map(Some)
}

pub struct Engine {
    sources: BTreeMap<String, IpAddr>,
    uniform: bool,
    rules: outbound::server_outbound_adapter::RuleTable,
    policy: super::policy::EffectivePolicy,
    router: Arc<OutboundRouter>,
    dns: Arc<dyn DnsResolver>,
    bootstrap: Arc<dyn DnsResolver>,
    dialer: Arc<TransportDialer>,
}

impl Core {
    /// Start the original outbound pools, DNS, policy and observatory. The
    /// downstream server owns the external listeners and stops this core last.
    pub async fn start_for_server(
        &mut self,
        notifications: bool,
        filters: RouteFilters,
        egress: Egress,
    ) -> Result<Engine, CoreError> {
        if !self.config.inbounds.is_empty() {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        self.start_runtime(true).await?;
        let dns = &self
            .runtime
            .as_ref()
            .ok_or(CoreError::AlreadyStopped)?
            .probe_dns;
        Ok(Engine {
            sources: egress.sources,
            uniform: egress.uniform.is_some(),
            rules: outbound::server_outbound_adapter::RuleTable::new(
                &self.outbound_router,
                notifications,
                filters,
                egress.reenter,
            ),
            policy: super::policy::effective_policy_for_level(&self.config, Some(0)),
            router: self.outbound_router.clone(),
            dns: dns.destination.clone(),
            bootstrap: dns.bootstrap.clone(),
            dialer: self.transport_dialer.clone(),
        })
    }
}

/// A lookup result tied to one immutable graph. Reusing the exact leaf for
/// logging, accounting and opening avoids a second balancer selection.
#[derive(Clone)]
pub struct Route {
    node: OutboundNodeId,
    pub rule_index: Option<usize>,
    pub kind: OutboundNodeKind,
    pub tag: String,
    pub target: Target,
}

#[derive(Default)]
pub struct Sniff {
    pub protocol: Option<&'static str>,
    pub routed: Option<Target>,
    pub dial: Option<Target>,
    pub attributes: Option<ContentAttributes>,
}

impl Sniff {
    fn new(info: Option<sniffing::Sniffed>, attributes: Option<ContentAttributes>) -> Self {
        let protocol = info.as_ref().map(|s| s.protocol.name());
        let target = info.and_then(|s| s.target);
        Self {
            protocol,
            routed: target.as_ref().map(|s| s.route_target.clone()),
            dial: target.map(|s| s.dial_target),
            attributes,
        }
    }

    pub fn tcp(
        config: &InboundSniffingConfig,
        target: &Target,
        buf: &[u8],
        complete: bool,
    ) -> Option<Self> {
        if !config.enabled {
            return Some(Self::default());
        }
        match sniffing::sniff_tcp_initial_payload(config, target, buf, complete, true) {
            sniffing::TcpSniff::Done(s) => Some(Self::new(s.sniffed, s.attributes)),
            sniffing::TcpSniff::NeedMore => None,
        }
    }
    pub fn udp(
        config: &InboundSniffingConfig,
        target: &Target,
        datagrams: &[&[u8]],
    ) -> Option<Self> {
        if !config.enabled {
            return Some(Self::default());
        }
        let mut sniff = sniffing::UdpSniffer::new(config, target);
        for d in datagrams {
            if let sniffing::UdpSniffProgress::Done(info) = sniff.feed(d) {
                return Some(Self::new(info, None));
            }
        }
        None
    }
}

impl Engine {
    pub fn rule_ids(&self) -> Vec<usize> {
        self.rules.ids()
    }
    pub fn remove_rule(&self, index: usize) -> Result<(), CoreError> {
        self.rules.remove(&self.router, index)
    }
    pub fn selection(&self) -> &OutboundSelectionOverlay {
        self.router.selection()
    }

    pub async fn select(
        &self,
        ctx: &RouteContext<'_>,
        original: &Target,
        sniff: &Sniff,
        route_id: u16,
    ) -> Result<Route, CoreError> {
        let target = sniff.dial.as_ref().unwrap_or(original);
        let routed = sniff.routed.as_ref().unwrap_or(original);
        let context = RouteContext {
            protocol: sniff.protocol.or(ctx.protocol),
            attributes: sniff.attributes.as_ref().or(ctx.attributes),
            ..*ctx
        };
        let (id, rule_index, port) = self
            .rules
            .select(
                &self.router,
                &context,
                routed,
                target,
                self.dns.as_ref(),
                route_id,
            )
            .await?;
        let node = self
            .router
            .graph()
            .node(id)
            .ok_or(CoreError::NoSupportedOutbound)?;
        let mut target = target.clone();
        target.port = port;
        Ok(Route {
            node: id,
            rule_index,
            kind: node.kind(),
            tag: node.tag().unwrap_or_default().into(),
            target,
        })
    }

    pub async fn resolve(&self, route: &Route) -> Result<Vec<SocketAddr>, CoreError> {
        let target = &route.target;
        let outbound = match self.router.factory().cached_udp_outbound(route.node)? {
            outbound::UdpOutbound::Freedom(f) => f,
            _ => return Err(CoreError::UnsupportedOutboundNetwork),
        };
        if outbound.redirect(target).is_some() {
            return Err(CoreError::UnsupportedOutboundNetwork);
        }
        let strategy = if let Some(ip) = self.sources.get(&route.tag) {
            if ip.is_ipv4() {
                xray_config::DomainStrategy::ForceIpv4
            } else {
                xray_config::DomainStrategy::ForceIpv6
            }
        } else if target.network == xray_routing::Network::Udp {
            outbound.udp_domain_strategy(target)
        } else {
            outbound.domain_strategy()
        };
        let resolver = outbound::DomainStrategyResolver::new(self.dns.clone(), strategy);
        match &target.addr {
            TargetAddr::Ip(ip) => Ok(vec![SocketAddr::new(*ip, target.port)]),
            TargetAddr::Domain(host) if target.network == xray_routing::Network::Tcp => {
                Ok(resolver
                    .resolve_all(host, target.port)
                    .await?
                    .socket_addrs()
                    .to_vec())
            }
            TargetAddr::Domain(host) => Ok(vec![resolver.resolve(host, target.port).await?]),
        }
    }

    pub async fn open_udp(&self, route: &Route) -> Result<DatagramSession, CoreError> {
        let outbound = self.router.factory().cached_udp_outbound(route.node)?;
        let result = DatagramSession::open(
            outbound,
            route.target.clone(),
            self.sources.get(&route.tag).copied(),
            self.dns.as_ref(),
            self.bootstrap.as_ref(),
            self.dialer.as_ref(),
        )
        .await;
        if result.as_ref().is_err_and(super::health::is_dial_failure) {
            self.router.selection().report_dial_failure(route.node);
        }
        result
    }

    pub async fn open_tcp(&self, route: &Route) -> Result<BoxedTransportStream, CoreError> {
        let outbound = self.router.factory().cached_tcp_outbound(route.node)?;
        if let Some(&ip) = self.sources.get(&route.tag).filter(|_| !self.uniform) {
            let (outbound::TcpOutbound::Freedom(f), TargetAddr::Ip(peer)) =
                (&outbound, &route.target.addr)
            else {
                return Err(CoreError::UnsupportedOutboundNetwork);
            };
            let peer = SocketAddr::new(*peer, route.target.port);
            if peer.is_ipv4() != ip.is_ipv4()
                || outbound::final_rules::blocks(f.final_rules(), xray_config::Network::Tcp, peer)
            {
                return Err(CoreError::UnsupportedOutboundNetwork);
            }
            let socket = if ip.is_ipv4() {
                tokio::net::TcpSocket::new_v4()?
            } else {
                tokio::net::TcpSocket::new_v6()?
            };
            socket.bind(SocketAddr::new(ip, 0))?;
            let stream = socket.connect(peer).await?;
            stream.set_nodelay(true)?;
            return Ok(Box::new(stream));
        }
        let result = outbound::open_tcp_stream_with_resolvers_and_dialer(
            &outbound,
            &route.target,
            self.dns.as_ref(),
            self.bootstrap.as_ref(),
            self.dialer.as_ref(),
            None,
        )
        .await;
        if result.as_ref().is_err_and(super::health::is_dial_failure) {
            self.router.selection().report_dial_failure(route.node);
        }
        result
    }
}

impl Engine {
    pub fn handshake_timeout(&self) -> std::time::Duration {
        self.policy.handshake
    }

    pub fn idle_timeout(&self) -> std::time::Duration {
        self.policy.conn_idle
    }

    pub async fn relay<A, B>(&self, a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
    where
        A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
        B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let policy = self.policy;
        super::policy::copy_bidirectional_with_idle_timeout_and_traffic(
            a,
            b,
            policy.relay_timeouts(policy),
            policy.relay_buffer_size(),
            &super::connection::ConnectionTraffic::default(),
        )
        .await
    }
}

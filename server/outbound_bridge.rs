//! Access native datagram sessions with no public changes to the client API.
use super::{
    datagram, final_rules, xudp, CoreError, DnsResolver, Target, TransportDialer, UdpOutbound,
    VlessUdpFraming,
};
use xray_routing::TargetAddr;

pub struct DatagramSession {
    io: DatagramIo,
    target: Target,
}
enum DatagramIo {
    Connected(tokio::net::UdpSocket),
    Proxy(Box<datagram::Session>),
}

impl DatagramSession {
    pub(crate) async fn open(
        outbound: UdpOutbound,
        target: Target,
        source: Option<std::net::IpAddr>,
        dns: &dyn DnsResolver,
        bootstrap: &dyn DnsResolver,
        dialer: &TransportDialer,
    ) -> Result<Self, CoreError> {
        let (outbound, chained) = outbound.into_flow(&target, bootstrap, dialer, None).await?;
        let dialer = chained.as_ref().unwrap_or(dialer);
        // Never allow two client connections to claim each other's XUDP ID.
        let id = rand::random::<[u8; 8]>();
        let io = match &outbound {
            UdpOutbound::Freedom(freedom) => {
                let TargetAddr::Ip(ip) = target.addr else {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                };
                let peer = std::net::SocketAddr::new(ip, target.port);
                if chained.is_some()
                    || !freedom.udp_full_cone()
                    || final_rules::blocks(freedom.final_rules(), xray_config::Network::Udp, peer)
                {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                }
                let bind = source.unwrap_or_else(|| {
                    if ip.is_ipv4() {
                        std::net::Ipv4Addr::UNSPECIFIED.into()
                    } else {
                        std::net::Ipv6Addr::UNSPECIFIED.into()
                    }
                });
                if bind.is_ipv4() != ip.is_ipv4() {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                }
                let socket =
                    tokio::net::UdpSocket::bind(std::net::SocketAddr::new(bind, 0)).await?;
                socket.connect(peer).await?;
                DatagramIo::Connected(socket)
            }
            UdpOutbound::Vless(vless) if !vless.udp_uses_mux(&target) => {
                let (stream, framing) =
                    Box::pin(super::open_vless_udp_stream_with_resolver_and_dialer(
                        vless, &target, bootstrap, dialer,
                    ))
                    .await?;
                let session = match framing {
                    VlessUdpFraming::Xudp => {
                        datagram::Session::VlessXudp(xudp::Session::new(stream, target.clone(), id))
                    }
                    VlessUdpFraming::LengthPrefixed => datagram::Session::VlessUdp(
                        datagram::VlessUdpSession::new(stream, target.clone()),
                    ),
                };
                DatagramIo::Proxy(Box::new(session))
            }
            _ => DatagramIo::Proxy(Box::new(
                Box::pin(datagram::open(
                    &outbound, &target, dns, bootstrap, dialer, id,
                ))
                .await?,
            )),
        };
        Ok(Self { io, target })
    }
    pub async fn send(&self, payload: &[u8]) -> Result<(), CoreError> {
        match &self.io {
            DatagramIo::Connected(s) => {
                s.send(payload).await?;
            }
            DatagramIo::Proxy(s) => {
                if payload.len() > s.max_payload(&self.target) {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                }
                s.send(&self.target, payload).await?;
            }
        }
        Ok(())
    }
    pub async fn receive(&self) -> Result<(Target, Vec<u8>), CoreError> {
        match &self.io {
            DatagramIo::Connected(socket) => loop {
                socket.readable().await?;
                // No scratch buffer is held across an await. Thousands of
                // idle associations can share one receive buffer per worker.
                thread_local! {
                    static BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0;65536]);
                }
                let result =
                    BUFFER.with_borrow_mut(|buf| socket.try_recv(buf).map(|n| buf[..n].to_vec()));
                match result {
                    Ok(bytes) => return Ok((self.target.clone(), bytes)),
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Err(err.into()),
                }
            },
            DatagramIo::Proxy(s) => {
                let src = s.recv().await?;
                if src.payload.len() > 65535 {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                }
                Ok((src.source, src.payload))
            }
        }
    }
}

use super::{OutboundNodeId, OutboundRouter, RoutingPolicyState};
use std::sync::{Arc, RwLock};
use xray_config::RouteContext;

// Keep the mapping to the original rule IDs in the same immutable snapshot
// as its compiled rules. A DNS await can overlap a management update.
struct Snapshot {
    policy: Arc<RoutingPolicyState>,
    ids: Vec<usize>,
}
struct Views {
    all: Arc<Snapshot>,
    intervals: std::collections::BTreeMap<u16, Arc<Snapshot>>,
}
impl Views {
    fn build(
        router: &OutboundRouter,
        policy: Arc<RoutingPolicyState>,
        ids: Vec<usize>,
        filters: &crate::server_adapter::RouteFilters,
    ) -> Self {
        let all = Arc::new(Snapshot { policy, ids });
        let mut intervals = std::collections::BTreeMap::new();
        let mut cached = std::collections::HashMap::<&[usize], Arc<Snapshot>>::new();
        // Keep rule order, including IPIfNonMatch and IPOnDemand. Reuse an
        // identical view for disjoint intervals with the same exclusions.
        for (&start, skipped) in filters {
            let view = cached.entry(skipped.as_slice()).or_insert_with(|| {
                if skipped.is_empty() {
                    return all.clone();
                }
                let old = &all.policy.routing;
                let (ids, rules) = all
                    .ids
                    .iter()
                    .copied()
                    .zip(&old.rules)
                    .filter(|(index, _)| skipped.binary_search(index).is_err())
                    .map(|(index, rule)| (index, rule.clone()))
                    .unzip();
                let routing = xray_config::RoutingConfig {
                    rules,
                    balancers: old.balancers.clone(),
                    domain_strategy: old.domain_strategy,
                };
                let policy = Arc::new(RoutingPolicyState {
                    revision: all.policy.revision,
                    dns_route_prefilter: OutboundRouter::dns_route_prefilter(
                        router.graph(),
                        &routing,
                    ),
                    sniffed_routing: super::SniffedRouting::of(&routing),
                    routing,
                });
                Arc::new(Snapshot { policy, ids })
            });
            intervals.insert(start, view.clone());
        }
        Self { all, intervals }
    }
    fn at(&self, code: u16) -> Arc<Snapshot> {
        self.intervals
            .range(..=code)
            .next_back()
            .map(|(_, view)| view)
            .unwrap_or(&self.all)
            .clone()
    }
}
pub(crate) struct RuleTable {
    reenter: std::collections::BTreeMap<String, (String, u16)>,
    snapshot: RwLock<Views>,
    notifications: bool,
    filters: crate::server_adapter::RouteFilters,
}

impl RuleTable {
    pub(crate) fn new(
        router: &OutboundRouter,
        notifications: bool,
        filters: crate::server_adapter::RouteFilters,
        reenter: std::collections::BTreeMap<String, (String, u16)>,
    ) -> Self {
        let policy = router.routing_policy_state();
        let ids = (0..policy.routing.rules.len()).collect();
        Self {
            reenter,
            snapshot: RwLock::new(Views::build(router, policy, ids, &filters)),
            notifications,
            filters,
        }
    }
    pub(crate) fn ids(&self) -> Vec<usize> {
        self.snapshot.read().expect("rule table").all.ids.clone()
    }
    pub(crate) fn remove(&self, router: &OutboundRouter, original: usize) -> Result<(), CoreError> {
        let mut current = self.snapshot.write().expect("rule table");
        let Some(position) = current.all.ids.iter().position(|id| *id == original) else {
            return Err(CoreError::NoSupportedOutbound);
        };
        let mut routing = current.all.policy.routing.clone();
        let mut ids = current.all.ids.clone();
        routing.rules.remove(position);
        ids.remove(position);
        router.replace_routing_policy(routing)?;
        *current = Views::build(router, router.routing_policy_state(), ids, &self.filters);
        Ok(())
    }
    pub(crate) async fn select(
        &self,
        router: &OutboundRouter,
        ctx: &RouteContext<'_>,
        routed: &Target,
        dial: &Target,
        resolver: &dyn DnsResolver,
        code: u16,
    ) -> Result<(OutboundNodeId, Option<usize>, u16), CoreError> {
        let snapshot = self.snapshot.read().expect("rule table").at(code);
        let (mut id, index) = self
            .select_one(router, ctx, routed, dial, resolver, &snapshot)
            .await?;
        let mut port = dial.port;
        if !self.reenter.is_empty() {
            // Re-evaluate the rewritten TCP destination using the same
            // policy revision and route label, retaining user and source.
            for hop in 0..=super::MAX_LOOPBACK_HOPS {
                let node = router
                    .graph()
                    .node(id)
                    .ok_or(CoreError::NoSupportedOutbound)?;
                let Some((inbound, next)) = node.tag().and_then(|tag| self.reenter.get(tag)) else {
                    break;
                };
                if dial.network != xray_routing::Network::Tcp {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                }
                if hop == super::MAX_LOOPBACK_HOPS {
                    return Err(CoreError::LoopbackChainTooLong(hop));
                }
                let again = RouteContext {
                    inbound_tag: Some(inbound),
                    protocol: None,
                    attributes: None,
                    ..*ctx
                };
                let mut target = dial.clone();
                port = *next;
                target.port = port;
                id = self
                    .select_one(router, &again, &target, &target, resolver, &snapshot)
                    .await?
                    .0;
            }
        }
        Ok((id, index, port))
    }

    async fn select_one(
        &self,
        router: &OutboundRouter,
        ctx: &RouteContext<'_>,
        routed: &Target,
        dial: &Target,
        resolver: &dyn DnsResolver,
        snapshot: &Snapshot,
    ) -> Result<(OutboundNodeId, Option<usize>), CoreError> {
        if !self.notifications {
            return Ok((
                router
                    .select_configured_node_with_resolver_in_policy(
                        &snapshot.policy,
                        ctx,
                        routed,
                        dial,
                        resolver,
                    )
                    .await?,
                None,
            ));
        }
        let rules = &snapshot.policy.routing;
        // The resolver returns a reference into this snapshot. Compare identity,
        // not outbound tags, because several rules can share one outbound.
        let hit = super::select_routed_target_with_resolver(
            rules,
            ctx,
            routed,
            super::target_ip(dial),
            resolver,
        )
        .await?;
        let (node, index) = match hit {
            Some(found) => {
                let index = rules
                    .rules
                    .iter()
                    .position(|r| std::ptr::eq(&r.target, found))
                    .and_then(|i| snapshot.ids.get(i).copied());
                (router.node_for_target(found)?, index)
            }
            None => (router.select_default_configured_node()?, None),
        };
        let leaf = router.follow_loopbacks(
            &snapshot.policy,
            node,
            ctx,
            super::target_domain(routed).or(super::target_domain(dial)),
            super::target_ip(dial),
            Some(super::target_network(dial)),
            Some(dial.port),
        )?;
        Ok((leaf, index))
    }
}

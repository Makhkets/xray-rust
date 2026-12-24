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
                let socket =
                    tokio::net::UdpSocket::bind(if ip.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
                        .await?;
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
    pub async fn receive(&self, buf: &mut [u8]) -> Result<(Target, usize), CoreError> {
        match &self.io {
            DatagramIo::Connected(s) => Ok((self.target.clone(), s.recv(buf).await?)),
            DatagramIo::Proxy(s) => {
                let src = s.recv().await?;
                let n = src.payload.len();
                if n > buf.len() {
                    return Err(CoreError::UnsupportedOutboundNetwork);
                }
                buf[..n].copy_from_slice(&src.payload);
                Ok((src.source, n))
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
pub(crate) struct RuleTable {
    snapshot: RwLock<Arc<Snapshot>>,
    notifications: bool,
}

impl RuleTable {
    pub(crate) fn new(router: &OutboundRouter, notifications: bool) -> Self {
        let policy = router.routing_policy_state();
        let ids = (0..policy.routing.rules.len()).collect();
        Self {
            snapshot: RwLock::new(Arc::new(Snapshot { policy, ids })),
            notifications,
        }
    }
    pub(crate) fn ids(&self) -> Vec<usize> {
        self.snapshot.read().expect("rule table").ids.clone()
    }
    pub(crate) fn remove(&self, router: &OutboundRouter, original: usize) -> Result<(), CoreError> {
        let mut current = self.snapshot.write().expect("rule table");
        let Some(position) = current.ids.iter().position(|id| *id == original) else {
            return Err(CoreError::NoSupportedOutbound);
        };
        let mut routing = current.policy.routing.clone();
        let mut ids = current.ids.clone();
        routing.rules.remove(position);
        ids.remove(position);
        router.replace_routing_policy(routing)?;
        *current = Arc::new(Snapshot {
            policy: router.routing_policy_state(),
            ids,
        });
        Ok(())
    }
    pub(crate) async fn select(
        &self,
        router: &OutboundRouter,
        ctx: &RouteContext<'_>,
        routed: &Target,
        dial: &Target,
        resolver: &dyn DnsResolver,
    ) -> Result<(OutboundNodeId, Option<usize>), CoreError> {
        if !self.notifications {
            return Ok((
                router
                    .select_session_node_with_resolver(ctx, routed, dial, resolver)
                    .await?,
                None,
            ));
        }
        let snapshot = self.snapshot.read().expect("rule table").clone();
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

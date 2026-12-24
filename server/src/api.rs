//! The subset of the Xray management contract used by remnanode. Never bind
//! a network port. Limit the abstract Unix socket to root and the service UID.
use crate::compat;
use crate::config::{Client, VISION};
use crate::handler::{
    self as h,
    handler_service_server::{HandlerService, HandlerServiceServer},
};
use crate::registry::{AddError, Meters, Users};
use crate::router::{
    self as r,
    routing_service_server::{RoutingService, RoutingServiceServer},
};
use crate::stats::{
    self as s,
    stats_service_server::{StatsService, StatsServiceServer},
};
use anyhow::Context;
use prost::Message;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::os::{
    linux::net::SocketAddrExt,
    unix::{
        fs::MetadataExt,
        net::{SocketAddr as UnixAddr, UnixListener},
    },
};
use std::sync::Arc;
use std::time::Instant;
use tokio_stream::{wrappers::UnixListenerStream, StreamExt};
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};
use xray_config::{ContentAttributes, RouteContext};
use xray_core_rs::server_adapter::{Engine, Sniff};
use xray_routing::{Network, Target, TargetAddr};

#[derive(Default)]
pub struct Services {
    pub path: String,
    pub handler: bool,
    pub stats: bool,
    pub routing: bool,
}

#[derive(Clone)]
pub struct Management {
    pub peer: Option<compat::Peer>,
    pub hooks: Option<Arc<crate::webhook::Hooks>>,
    pub engine: Arc<Engine>,
    pub users: Arc<BTreeMap<String, Arc<Users>>>,
    pub meters: Arc<Meters>,
    pub rules: Arc<Vec<(String, String)>>,
    pub started: Instant,
}

type Reply<T> = Result<Response<T>, Status>;
fn invalid() -> Status {
    Status::invalid_argument("invalid management request")
}
fn missing() -> Status {
    Status::not_found("entry not found")
}
const VLESS: &str = "xray.proxy.vless.Account";

impl Management {
    fn helper(&self, tag: &str) -> Option<&compat::Peer> {
        self.peer.as_ref().filter(|v| v.owns(tag))
    }

    async fn addresses(
        &self,
        req: s::GetStatsRequest,
    ) -> Result<std::collections::HashMap<String, i64>, Status> {
        let current = self.meters.ips(&req.name);
        let Some(peer) = &self.peer else {
            return current.ok_or_else(missing);
        };
        let other = compat::optional(peer.stats().get_stats_online_ip_list(req).await)?;
        if current.is_none() && other.is_none() {
            return Err(missing());
        }
        let mut all = current.unwrap_or_default();
        if let Some(other) = other {
            compat::ips(&mut all, other.ips);
        }
        Ok(all)
    }

    fn users(&self, tag: &str) -> Result<&Users, Status> {
        self.users.get(tag).map(AsRef::as_ref).ok_or_else(missing)
    }
}
pub fn bind(path: &str) -> anyhow::Result<UnixListenerStream> {
    let name = path.strip_prefix('@').context("abstract socket required")?;
    let socket = UnixListener::bind_addr(&UnixAddr::from_abstract_name(name)?)?;
    socket.set_nonblocking(true)?;
    Ok(UnixListenerStream::new(tokio::net::UnixListener::from_std(
        socket,
    )?))
}
pub async fn serve(
    socket: UnixListenerStream,
    api: Management,
    services: Services,
    shutdown: CancellationToken,
) -> anyhow::Result<()> {
    let uid = std::fs::metadata("/proc/self")?.uid();
    let local = socket.filter(move |result| match result {
        Err(_) => true,
        Ok(stream) => stream
            .peer_cred()
            .is_ok_and(|c| c.uid() == 0 || c.uid() == uid),
    });
    tonic::transport::Server::builder()
        .concurrency_limit_per_connection(32)
        .add_optional_service(
            services
                .handler
                .then(|| HandlerServiceServer::new(api.clone())),
        )
        .add_optional_service(services.stats.then(|| StatsServiceServer::new(api.clone())))
        .add_optional_service(services.routing.then(|| RoutingServiceServer::new(api)))
        .serve_with_incoming_shutdown(local, shutdown.cancelled())
        .await?;
    Ok(())
}

#[tonic::async_trait]
impl HandlerService for Management {
    async fn remove_outbound(
        &self,
        req: Request<h::RemoveOutboundRequest>,
    ) -> Reply<h::RemoveOutboundResponse> {
        // Only the ephemeral blackhole inserted by remnanode is removable.
        // Leave the immutable outbound graph and all configured egresses intact.
        let tag = &req.get_ref().tag;
        if tag != crate::webhook::BLOCK {
            return Err(Status::unimplemented("static outbound"));
        }
        let hooks = self.hooks.as_ref().ok_or_else(missing)?;
        let index = self
            .rules
            .iter()
            .position(|(out, _)| out == tag)
            .ok_or_else(missing)?;
        if let Some(peer) = &self.peer {
            peer.handler()
                .remove_outbound(req.into_inner())
                .await
                .map_err(compat::status)?;
        }
        self.engine.remove_rule(index).map_err(|_| missing())?;
        hooks.disable();
        Ok(Response::new(h::RemoveOutboundResponse {}))
    }
    async fn alter_inbound(
        &self,
        req: Request<h::AlterInboundRequest>,
    ) -> Reply<h::AlterInboundResponse> {
        if let Some(peer) = self.helper(&req.get_ref().tag) {
            return peer
                .handler()
                .alter_inbound(req.into_inner())
                .await
                .map_err(compat::status);
        }
        let req = req.into_inner();
        let users = self.users(&req.tag)?;
        let op = req.operation.ok_or_else(invalid)?;
        match op.r#type.as_str() {
            "xray.app.proxyman.command.AddUserOperation" => {
                let u = h::AddUserOperation::decode(&*op.value)
                    .map_err(|_| invalid())?
                    .user
                    .ok_or_else(invalid)?;
                let a = u.account.ok_or_else(invalid)?;
                if a.r#type != VLESS || u.email.is_empty() {
                    return Err(invalid());
                }
                let c = h::Account::decode(&*a.value).map_err(|_| invalid())?;
                if !matches!(c.encryption.as_str(), "" | "none")
                    || c.xor_mode != 0
                    || c.seconds != 0
                    || !c.padding.is_empty()
                    || !c.reverse.is_empty()
                    || c.testpre != 0
                    || !c.testseed.is_empty()
                {
                    return Err(invalid());
                }
                let id = c.id.parse().map_err(|_| invalid())?;
                users
                    .add(Client {
                        id,
                        email: u.email,
                        level: u.level,
                        flow: c.flow,
                    })
                    .map_err(|e| match e {
                        AddError::Duplicate => Status::already_exists("user already exists"),
                        AddError::Invalid => invalid(),
                    })?;
            }
            "xray.app.proxyman.command.RemoveUserOperation" => {
                let operation =
                    h::RemoveUserOperation::decode(&*op.value).map_err(|_| invalid())?;
                if !users.remove(&operation.email) {
                    return Err(missing());
                }
            }
            _ => return Err(Status::unimplemented("unsupported user operation")),
        }
        Ok(Response::new(h::AlterInboundResponse {}))
    }
    async fn get_inbound_users(
        &self,
        req: Request<h::GetInboundUserRequest>,
    ) -> Reply<h::GetInboundUserResponse> {
        if let Some(peer) = self.helper(&req.get_ref().tag) {
            return peer
                .handler()
                .get_inbound_users(req.into_inner())
                .await
                .map_err(compat::status);
        }
        let req = req.into_inner();
        let users = self
            .users(&req.tag)?
            .list(&req.email)
            .into_iter()
            .map(|u| {
                let account = h::Account {
                    id: u.id.to_string(),
                    flow: if u.vision {
                        VISION.into()
                    } else {
                        String::new()
                    },
                    ..Default::default()
                };
                h::User {
                    level: 0,
                    email: u.email.clone(),
                    account: Some(h::TypedMessage {
                        r#type: VLESS.into(),
                        value: account.encode_to_vec(),
                    }),
                }
            })
            .collect();
        Ok(Response::new(h::GetInboundUserResponse { users }))
    }
    async fn get_inbound_users_count(
        &self,
        req: Request<h::GetInboundUserRequest>,
    ) -> Reply<h::GetInboundUsersCountResponse> {
        if let Some(peer) = self.helper(&req.get_ref().tag) {
            return peer
                .handler()
                .get_inbound_users_count(req.into_inner())
                .await
                .map_err(compat::status);
        }
        Ok(Response::new(h::GetInboundUsersCountResponse {
            count: self.users(&req.get_ref().tag)?.count() as i64,
        }))
    }
    async fn list_inbounds(
        &self,
        _: Request<h::ListInboundsRequest>,
    ) -> Reply<h::ListInboundsResponse> {
        Ok(Response::new(h::ListInboundsResponse {
            inbounds: self
                .users
                .keys()
                .chain(self.peer.iter().flat_map(|p| p.tags()))
                .map(|tag| h::Inbound { tag: tag.clone() })
                .collect(),
        }))
    }
}

#[tonic::async_trait]
impl StatsService for Management {
    async fn get_stats(&self, req: Request<s::GetStatsRequest>) -> Reply<s::GetStatsResponse> {
        let req = req.into_inner();
        let mut other = None;
        if let Some(peer) = &self.peer {
            other =
                compat::optional(peer.stats().get_stats(req.clone()).await)?.and_then(|v| v.stat);
        }
        let mut local = self.meters.query(&req.name, req.reset, true);
        if let Some(row) = other {
            local = compat::counters(local.into_iter().chain([row]));
        }
        let stat = local.pop().ok_or_else(missing)?;
        Ok(Response::new(s::GetStatsResponse { stat: Some(stat) }))
    }
    async fn get_stats_online(
        &self,
        req: Request<s::GetStatsRequest>,
    ) -> Reply<s::GetStatsResponse> {
        let name = req.get_ref().name.clone();
        let value = self.addresses(req.into_inner()).await?.len() as i64;
        Ok(Response::new(s::GetStatsResponse {
            stat: Some(s::Stat { name, value }),
        }))
    }
    async fn query_stats(
        &self,
        req: Request<s::QueryStatsRequest>,
    ) -> Reply<s::QueryStatsResponse> {
        let req = req.into_inner();
        // Keep service counters outside normal accounting, wildcard queries,
        // the secondary process and all read-and-reset operations.
        if req.pattern == crate::events::PREFIX {
            if req.reset {
                return Err(Status::invalid_argument("service counters are read-only"));
            }
            return Ok(Response::new(s::QueryStatsResponse {
                stat: self.meters.events.snapshot(),
            }));
        }
        let local = || self.meters.query(&req.pattern, req.reset, false);
        let stat = if let Some(peer) = &self.peer {
            let other = peer
                .stats()
                .query_stats(req.clone())
                .await
                .map_err(compat::status)?
                .into_inner();
            compat::counters(local().into_iter().chain(other.stat))
        } else {
            local()
        };
        Ok(Response::new(s::QueryStatsResponse { stat }))
    }
    async fn get_sys_stats(&self, _: Request<s::SysStatsRequest>) -> Reply<s::SysStatsResponse> {
        let status = tokio::fs::read_to_string("/proc/self/status")
            .await
            .unwrap_or_default();
        let read = |field: &str| {
            status
                .lines()
                .find_map(|s| s.strip_prefix(field))
                .and_then(|v| v.split_whitespace().next()?.parse::<u64>().ok())
                .unwrap_or_default()
        };
        // Keep GC-specific fields at zero. RSS and virtual memory are bytes.
        Ok(Response::new(s::SysStatsResponse {
            uptime: self.started.elapsed().as_secs() as u32,
            alloc: read("VmRSS:") * 1024,
            sys: read("VmSize:") * 1024,
            num_goroutine: tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks() as u32,
            ..Default::default()
        }))
    }
    async fn get_stats_online_ip_list(
        &self,
        req: Request<s::GetStatsRequest>,
    ) -> Reply<s::GetStatsOnlineIpListResponse> {
        let name = req.get_ref().name.clone();
        let ips = self.addresses(req.into_inner()).await?;
        Ok(Response::new(s::GetStatsOnlineIpListResponse { name, ips }))
    }
    async fn get_all_online_users(
        &self,
        _: Request<s::GetAllOnlineUsersRequest>,
    ) -> Reply<s::GetAllOnlineUsersResponse> {
        let mut users = self.meters.online_users();
        if let Some(peer) = &self.peer {
            users.extend(
                peer.stats()
                    .get_all_online_users(s::GetAllOnlineUsersRequest {})
                    .await
                    .map_err(compat::status)?
                    .into_inner()
                    .users,
            );
            users.sort_unstable();
            users.dedup();
        }
        Ok(Response::new(s::GetAllOnlineUsersResponse { users }))
    }
    async fn get_users_stats(
        &self,
        req: Request<s::GetUsersStatsRequest>,
    ) -> Reply<s::GetUsersStatsResponse> {
        let req = req.into_inner();
        let local = || self.meters.active(req.include_traffic, req.reset);
        let users = if let Some(peer) = &self.peer {
            let other = peer
                .stats()
                .get_users_stats(req)
                .await
                .map_err(compat::status)?
                .into_inner();
            compat::users(local().into_iter().chain(other.users))
        } else {
            local()
        };
        Ok(Response::new(s::GetUsersStatsResponse { users }))
    }
}

fn first_ip(ips: &[Vec<u8>]) -> Option<IpAddr> {
    let b = ips.first()?.as_slice();
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}
fn socket(ips: &[Vec<u8>], port: u32) -> Option<SocketAddr> {
    Some(SocketAddr::new(first_ip(ips)?, port.try_into().ok()?))
}
fn nonempty(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}

#[tonic::async_trait]
impl RoutingService for Management {
    async fn remove_rule(
        &self,
        req: Request<r::RemoveRuleRequest>,
    ) -> Reply<r::RemoveRuleResponse> {
        if self.peer.is_some() {
            return Err(Status::unimplemented(
                "reload the complete mixed profile to change routes",
            ));
        }
        let tag = &req.get_ref().rule_tag;
        if tag.is_empty() {
            return Err(invalid());
        }
        let index = self
            .rules
            .iter()
            .position(|(_, name)| name == tag)
            .ok_or_else(missing)?;
        self.engine.remove_rule(index).map_err(|_| missing())?;
        Ok(Response::new(r::RemoveRuleResponse {}))
    }
    async fn test_route(&self, req: Request<r::TestRouteRequest>) -> Reply<r::RoutingContext> {
        let req = req.into_inner();
        if req.publish_result {
            return Err(Status::unimplemented("routing events unavailable"));
        }
        let mut c = req.routing_context.ok_or_else(invalid)?;
        let network = match c.network {
            2 => Network::Tcp,
            3 => Network::Udp,
            _ => return Err(invalid()),
        };
        let addr = if c.target_domain.is_empty() {
            TargetAddr::Ip(first_ip(&c.target_ips).ok_or_else(invalid)?)
        } else {
            TargetAddr::Domain(c.target_domain.clone())
        };
        let target = Target::new(
            addr,
            c.target_port.try_into().map_err(|_| invalid())?,
            network,
        );
        let mut attributes = ContentAttributes::default();
        for (k, v) in &c.attributes {
            attributes.set(k, v.clone())
        }
        let ctx = RouteContext {
            inbound_tag: nonempty(&c.inbound_tag),
            source: socket(&c.source_ips, c.source_port),
            local: socket(&c.local_ips, c.local_port),
            user: nonempty(&c.user),
            protocol: nonempty(&c.protocol),
            attributes: (!c.attributes.is_empty()).then_some(&attributes),
        };
        let route = self
            .engine
            .select(
                &ctx,
                &target,
                &Sniff::default(),
                c.vless_route.try_into().map_err(|_| invalid())?,
            )
            .await
            .map_err(|_| missing())?;
        c.outbound_tag = route.tag;
        c.outbound_group_tags.clear();
        if !req.field_selectors.is_empty() {
            let keep = |field: &str| {
                req.field_selectors
                    .iter()
                    .any(|selector| field.starts_with(selector))
            };
            if !keep("inbound") {
                c.inbound_tag.clear()
            }
            if !keep("network") {
                c.network = 0
            }
            if !keep("ip_source") {
                c.source_ips.clear()
            }
            if !keep("ip_target") {
                c.target_ips.clear()
            }
            if !keep("ip_local") {
                c.local_ips.clear()
            }
            if !keep("port_source") {
                c.source_port = 0
            }
            if !keep("port_target") {
                c.target_port = 0
            }
            if !keep("port_local") {
                c.local_port = 0
            }
            if !keep("domain") {
                c.target_domain.clear()
            }
            if !keep("protocol") {
                c.protocol.clear()
            }
            if !keep("user") {
                c.user.clear()
            }
            if !keep("attributes") {
                c.attributes.clear()
            }
            if !keep("vlessRoute") {
                c.vless_route = 0
            }
            if !keep("outbound") {
                c.outbound_tag.clear()
            }
        }
        Ok(Response::new(c))
    }
    async fn get_balancer_info(
        &self,
        req: Request<r::GetBalancerInfoRequest>,
    ) -> Reply<r::GetBalancerInfoResponse> {
        let group = self
            .engine
            .selection()
            .snapshot()
            .groups
            .into_iter()
            .find(|g| g.tag == req.get_ref().tag)
            .ok_or_else(missing)?;
        let balancer = r::BalancerMsg {
            r#override: group.override_tag.map(|target| r::OverrideInfo { target }),
            principle_target: Some(r::PrincipleTargetInfo {
                tag: group.candidates,
            }),
        };
        Ok(Response::new(r::GetBalancerInfoResponse {
            balancer: Some(balancer),
        }))
    }
    async fn override_balancer_target(
        &self,
        req: Request<r::OverrideBalancerTargetRequest>,
    ) -> Reply<r::OverrideBalancerTargetResponse> {
        let req = req.into_inner();
        let selection = self.engine.selection();
        if req.target.is_empty() {
            selection.clear_override(&req.balancer_tag)
        } else {
            selection.set_override(&req.balancer_tag, &req.target)
        }
        .map_err(|_| invalid())?;
        Ok(Response::new(r::OverrideBalancerTargetResponse {}))
    }
    async fn list_rule(&self, _: Request<r::ListRuleRequest>) -> Reply<r::ListRuleResponse> {
        let rules = self
            .engine
            .rule_ids()
            .into_iter()
            .filter_map(|i| self.rules.get(i))
            .map(|(tag, rule_tag)| r::ListRuleItem {
                tag: tag.clone(),
                rule_tag: rule_tag.clone(),
            })
            .collect();
        Ok(Response::new(r::ListRuleResponse { rules }))
    }
}

//! Prepare the complete profile before accepting any connections.
use crate::api::{self, Management, Services};
use crate::config::{Inbound, Profile};
use crate::events::Event;
use crate::http2;
use crate::registry::{Meters, Users};
use crate::relay::{Session, Stream};
use crate::security::{Accepted, Security};
use crate::vless::{self, Command, Request};
use crate::wire_io::Carrier;
use anyhow::{anyhow, bail, Context, Result};
use nix::sys::resource::{getrlimit, setrlimit, Resource};
use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{timeout, timeout_at};
use tokio_util::sync::CancellationToken;
use xray_core_rs::{server_adapter::Engine, Core};
use xray_proxy::vless::{VisionStream, DEFAULT_VISION_SEED};

#[derive(Copy, Clone)]
struct Endpoints {
    local: SocketAddr,
    peer: SocketAddr,
}
enum Channel<'a> {
    Raw(Carrier),
    Http(Box<dyn Stream>, Option<&'a mut bool>),
}
impl Channel<'_> {
    fn stream(&mut self) -> &mut dyn Stream {
        match self {
            Self::Raw(raw) => raw,
            Self::Http(web, _) => web.as_mut(),
        }
    }
}

struct Listener {
    dual: bool,
    http2: Option<http2::Mode>,
    input: Inbound,
    security: Security,
    users: Arc<Users>,
}

pub struct Server {
    capacity: Capacity,
    egress: xray_core_rs::server_adapter::Egress,
    filters: xray_core_rs::server_adapter::RouteFilters,
    hooks: crate::webhook::Plan,
    core: Core,
    listeners: Vec<Arc<Listener>>,
    api: Option<Services>,
    meters: Arc<Meters>,
    rules: Vec<(String, String)>,
    test_loopback: bool,
}

#[derive(Debug)]
struct Capacity {
    sessions: usize,
    local_tls: usize,
    handshakes: usize,
}

pub(crate) fn report_limits() -> Result<()> {
    let (inherited, _) = getrlimit(Resource::RLIMIT_NOFILE)?;
    let capacity = Capacity::read()?;
    let (effective, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
    println!(
        "NOFILE {inherited} {effective} {hard} {} {}",
        capacity.sessions, capacity.local_tls
    );
    Ok(())
}

impl Capacity {
    // A supervisor can start with a much smaller soft limit than a running
    // Go process. Only adjust our own limit on an explicit operator request.
    fn nofile_floor(raw: Option<&std::ffi::OsStr>, soft: u64, hard: u64) -> Result<u64> {
        let Some(value) = raw else {
            return Ok(soft);
        };
        let floor = value
            .to_str()
            .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|n| (133_120..=1_048_576).contains(n))
            .context("invalid XRAY_SERVER_NOFILE_SOFT")?;
        if floor > hard {
            bail!("requested soft file limit exceeds the inherited hard limit")
        }
        Ok(soft.max(floor))
    }

    fn read() -> Result<Self> {
        let sessions = std::env::var_os("XRAY_SERVER_MAX_SESSIONS");
        let local = std::env::var_os("XRAY_SERVER_LOCAL_TLS_SESSIONS");
        let pending = std::env::var_os("XRAY_SERVER_MAX_HANDSHAKES");
        let floor = std::env::var_os("XRAY_SERVER_NOFILE_SOFT");
        let (soft, hard) = getrlimit(Resource::RLIMIT_NOFILE)?;
        let target = Self::nofile_floor(floor.as_deref(), soft, hard)?;
        let capacity = Self::checked(
            sessions.as_deref(),
            local.as_deref(),
            pending.as_deref(),
            target,
        )?;
        if target > soft {
            setrlimit(Resource::RLIMIT_NOFILE, target, hard)
                .context("cannot raise the server soft file limit")?;
            if getrlimit(Resource::RLIMIT_NOFILE)? != (target, hard) {
                bail!("unexpected file limits after adjustment")
            }
        }
        Ok(capacity)
    }

    fn checked(
        sessions: Option<&std::ffi::OsStr>,
        local_tls: Option<&std::ffi::OsStr>,
        handshakes: Option<&std::ffi::OsStr>,
        nofile: u64,
    ) -> Result<Self> {
        fn limit(raw: Option<&std::ffi::OsStr>, default: usize, max: usize) -> Result<usize> {
            let Some(value) = raw else { return Ok(default) };
            let s = value.to_str().context("invalid connection limit")?;
            if !s.bytes().all(|b| b.is_ascii_digit()) {
                bail!("invalid connection limit")
            }
            let n = s.parse().context("invalid connection limit")?;
            if !(default..=max).contains(&n) {
                bail!("connection limit out of range")
            }
            Ok(n)
        }
        let sessions = limit(sessions, 32768, 196608)?;
        let local_tls = limit(local_tls, 256, sessions.min(65536))?;
        // Slow first flights share the accept budget with new requests.
        // Allow a host operator to size this independently without removing
        // the overall connection cap or changing handshake timeouts.
        let handshakes = limit(handshakes, 1024, 16384)?;
        if (sessions > 32768 || local_tls > 256 || handshakes > 1024)
            && nofile < 4 * sessions as u64 + 2048
        {
            bail!("file descriptor limit too low for the requested capacity")
        }
        Ok(Self {
            sessions,
            local_tls,
            handshakes,
        })
    }
}

type Peers = Mutex<HashMap<(SocketAddr, SocketAddr), SocketAddr>>;
struct State {
    hooks: Option<Arc<crate::webhook::Hooks>>,
    engine: Arc<Engine>,
    meters: Arc<Meters>,
    udp_slots: Arc<Semaphore>,
    udp_bytes: Arc<Semaphore>,
    http_bytes: Arc<Semaphore>,
    websocket_slots: Arc<Semaphore>,
    sessions: Arc<Semaphore>,
    handshakes: Arc<Semaphore>,
    separate_tls: Arc<Semaphore>,
    local_tls: Arc<Semaphore>,
    peers: Peers,
    test_loopback: bool,
}

// A connection handed to the legacy local TLS listener would otherwise
// appear as localhost. Populate this table *before* connecting. No PROXY
// header is accepted from untrusted clients.
struct Forward<'a> {
    peers: &'a Peers,
    pair: (SocketAddr, SocketAddr),
}
impl Drop for Forward<'_> {
    fn drop(&mut self) {
        self.peers.lock().expect("local peers").remove(&self.pair);
    }
}

impl State {
    async fn legacy(
        &self,
        socket: TcpStream,
        plan: &crate::fallback::Plan,
        peer: SocketAddr,
        prefix: &[u8],
    ) -> Result<()> {
        let Some(target) = plan.paired() else {
            let limit = if plan.local_service() {
                &self.local_tls
            } else {
                &self.separate_tls
            };
            let _slot = limit.clone().try_acquire_owned()?;
            if let Some(site) = plan.site() {
                let service = site.connect(peer, socket.local_addr()?).await?;
                return plan.relay(&self.engine, socket, service, prefix).await;
            }
            let service = plan.connect().await?;
            return plan.relay(&self.engine, socket, service, prefix).await;
        };
        let outbound = if target.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        outbound.bind(SocketAddr::new(target.ip(), 0))?;
        let pair = (outbound.local_addr()?, target);
        self.peers.lock().expect("local peers").insert(pair, peer);
        let _entry = Forward {
            peers: &self.peers,
            pair,
        };
        let local = timeout(Duration::from_secs(3), outbound.connect(target)).await??;
        local.set_nodelay(true)?;
        plan.relay(&self.engine, socket, local, prefix).await
    }
}

// Backpressure a reconnect burst at the accept loop. Each listener holds
// at most one pending socket here, and shutdown still interrupts the wait.
async fn handshake_slot(
    limit: &Arc<Semaphore>,
    stop: &CancellationToken,
) -> Option<OwnedSemaphorePermit> {
    tokio::select! {
        biased;
        _ = stop.cancelled() => None,
        permit = limit.clone().acquire_owned() => permit.ok(),
    }
}

impl Listener {
    async fn handle(
        self: Arc<Self>,
        state: Arc<State>,
        mut stream: TcpStream,
        peer: SocketAddr,
        permit: OwnedSemaphorePermit,
    ) -> Result<()> {
        let until = tokio::time::Instant::now() + state.engine.handshake_timeout();
        let mut local = stream.local_addr()?;
        let mut peer = peer;
        if self.dual {
            if let std::net::IpAddr::V4(ip) = peer.ip().to_canonical() {
                peer.set_ip(ip.into());
            }
            if let std::net::IpAddr::V4(ip) = local.ip().to_canonical() {
                local.set_ip(ip.into());
            }
        }
        let peer = if self.input.stream_settings.sockopt.accept_proxy_protocol {
            timeout_at(until, crate::proxy_header::read(&mut stream, peer)).await??
        } else if peer.ip().is_loopback() {
            state
                .peers
                .lock()
                .expect("local peers")
                .remove(&(peer, local))
                .unwrap_or(peer)
        } else {
            peer
        };
        stream.set_nodelay(true)?;
        let stream =
            match timeout_at(until, self.security.accept(stream, &state.meters.events)).await?? {
                Accepted::Legacy {
                    socket,
                    target,
                    prefix,
                } => {
                    drop(permit);
                    return state.legacy(socket, &target, peer, &prefix).await;
                }
                Accepted::Secure(stream) => stream,
            };
        let endpoints = Endpoints { local, peer };
        if let Some(ws) = &self.input.stream_settings.ws_settings {
            let _slot = state.websocket_slots.clone().try_acquire_owned()?;
            let conn = timeout_at(until, crate::websocket::accept(Box::new(stream), ws)).await??;
            return self
                .process(
                    &state,
                    endpoints,
                    Channel::Http(Box::new(conn), None),
                    permit,
                    until,
                )
                .await;
        }
        if let Some(mode) = &self.http2 {
            if self.input.stream_settings.security == "tls" && stream.alpn() != b"h2" {
                bail!("h2 not negotiated")
            }
            let limits = http2::Limits {
                until,
                idle: state.engine.idle_timeout(),
                connections: &state.sessions,
                handshakes: &state.handshakes,
                pool: &state.http_bytes,
            };
            return http2::serve(stream, mode, limits, permit, |web, auth| {
                let listener = self.clone();
                let state = state.clone();
                let deadline = tokio::time::Instant::now() + state.engine.handshake_timeout();
                async move {
                    let mut authenticated = false;
                    let _ = listener
                        .process(
                            &state,
                            endpoints,
                            Channel::Http(Box::new(web), Some(&mut authenticated)),
                            auth,
                            deadline,
                        )
                        .await;
                    authenticated
                }
            })
            .await;
        }
        self.process(&state, endpoints, Channel::Raw(stream), permit, until)
            .await
    }

    async fn process(
        &self,
        state: &State,
        endpoints: Endpoints,
        mut channel: Channel<'_>,
        permit: OwnedSemaphorePermit,
        until: tokio::time::Instant,
    ) -> Result<()> {
        let Endpoints { local, peer } = endpoints;
        let tls13 = matches!(&channel,Channel::Raw(s) if s.tls13());
        let request =
            timeout_at(until, vless::read(channel.stream(), &self.users, tls13)).await??;
        drop(permit);
        match request {
            Request::Fallback(prefix) => {
                state.meters.events.hit(Event::Fallback);
                let Channel::Raw(mut stream) = channel else {
                    bail!("no VLESS fallback on HTTP transports")
                };
                let fallbacks = &self.input.settings.fallbacks;
                let target = fallbacks
                    .iter()
                    .find(|f| f.alpn.as_bytes() == stream.alpn())
                    .or_else(|| fallbacks.iter().find(|f| f.alpn.is_empty()))
                    .context("no fallback")?;
                let mut local =
                    timeout(Duration::from_secs(3), TcpStream::connect(target.dest)).await??;
                local.write_all(&prefix).await?;
                state.engine.relay(&mut stream, &mut local).await?;
            }
            Request::Authenticated {
                user,
                wire_id,
                vision,
                command,
            } => {
                if let Channel::Http(_, Some(flag)) = &mut channel {
                    **flag = true;
                }
                state.meters.events.hit(match self.security {
                    Security::Tls(_) => Event::TlsUser,
                    Security::Reality { .. } => Event::RealityUser,
                });
                state.meters.events.hit(match command {
                    Command::Tcp(_) => Event::Tcp,
                    Command::Udp(_) => Event::Udp,
                    Command::Mux => Event::Mux,
                });
                let session = Session {
                    route_id: u16::from_be_bytes([wire_id[6], wire_id[7]]),
                    hooks: state.hooks.as_deref(),
                    engine: &state.engine,
                    meters: &state.meters,
                    user: &user,
                    input: &self.input,
                    peer,
                    local,
                    traffic: state
                        .meters
                        .session(&user.email, peer.ip(), &self.input.tag),
                    udp_slots: &state.udp_slots,
                    udp_bytes: &state.udp_bytes,
                    test_loopback: state.test_loopback,
                };
                let run = async {
                    timeout_at(until, async {
                        channel.stream().write_all(&[0, 0]).await?;
                        channel.stream().flush().await
                    })
                    .await??;
                    let client: Box<dyn Stream> = match channel {
                        Channel::Raw(stream) if vision => {
                            Box::new(VisionStream::new(stream, wire_id, DEFAULT_VISION_SEED))
                        }
                        Channel::Raw(stream) => Box::new(stream),
                        Channel::Http(web, _) => web,
                    };
                    match command {
                        Command::Tcp(target) => session.tcp(client, target).await,
                        Command::Udp(target) => session.udp(client, Some(target)).await,
                        Command::Mux => session.udp(client, None).await,
                    }
                };
                tokio::select! {biased;
                    _=user.cancel.cancelled()=>{},
                    result=run=>result?,
                }
            }
        }
        Ok(())
    }

    async fn serve(
        self: Arc<Self>,
        socket: TcpListener,
        state: Arc<State>,
        stop: CancellationToken,
    ) -> Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            tokio::select! {
                _=stop.cancelled()=>break,
                Some(result)=tasks.join_next(),if !tasks.is_empty()=>{
                    if result.is_err(){eprintln!("connection task failed")}
                }
                next=socket.accept()=>{
                    let (stream,peer)=match next{
                        Ok(v)=>v,
                        Err(err) if err.raw_os_error().is_some_and(|code| matches!(code,23|24))=>{
                            tokio::time::sleep(Duration::from_millis(100)).await;
                            continue
                        }
                        Err(err) if matches!(err.kind(),std::io::ErrorKind::ConnectionAborted|std::io::ErrorKind::ConnectionReset)=>continue,
                        Err(err)=>return Err(err.into()),
                    };
                    let Ok(session)=state.sessions.clone().try_acquire_owned() else{
                        state.meters.events.hit(Event::SessionFull);
                        continue
                    };
                    if state.handshakes.available_permits() == 0 {
                        state.meters.events.hit(Event::HandshakeWait);
                    }
                    let Some(handshake)=handshake_slot(&state.handshakes, &stop).await else{break};
                    state.meters.events.hit(Event::HandshakeStart);
                    let input=self.clone();
                    let state=state.clone();
                    tasks.spawn(async move{
                        let _session=session;
                        // Never render transport errors or user-supplied values.
                        let _ = input.handle(state, stream, peer, handshake).await;
                    });
                }
            }
        }
        tasks.shutdown().await;
        Ok(())
    }
}

impl Server {
    pub fn prepare(profile: Profile, test_loopback: bool) -> Result<Self> {
        let ports = crate::linux::dual_ports(
            std::env::var_os("XRAY_SERVER_DUAL_PORTS"),
            profile
                .inbounds
                .iter()
                .map(|ib| SocketAddr::new(ib.listen, ib.port)),
        )?;
        let mut listeners = Vec::new();
        for (i, mut input) in profile.inbounds.into_iter().enumerate() {
            let dual = ports.contains(&input.port);
            if dual {
                input.stream_settings.sockopt.dual_socket()?;
            }
            let http2 = http2::Mode::parse(&input.stream_settings)?;
            let routed = !profile.filters.is_empty();
            let users = Arc::new(
                if http2.is_some() || input.stream_settings.ws_settings.is_some() {
                    Users::for_http(routed)
                } else {
                    Users::with_routes(&input.settings.flow, routed)
                },
            );
            for (j, user) in std::mem::take(&mut input.settings.clients)
                .into_iter()
                .enumerate()
            {
                users
                    .add(user)
                    .map_err(|why| anyhow!("inbounds[{i}].settings.clients[{j}]: {why:?}"))?;
            }
            let security = Security::from_stream(&input.stream_settings)
                .with_context(|| format!("inbounds[{i}] transport"))?;
            input.stream_settings.reality_settings = None;
            listeners.push(Arc::new(Listener {
                dual,
                http2,
                input,
                security,
                users,
            }));
        }
        let core = crate::egress::prepare_core(profile.core, &profile.egress)
            .map_err(|_| anyhow!("invalid upstream core configuration"))?;
        Ok(Self {
            capacity: Capacity::read()?,
            egress: profile.egress,
            filters: profile.filters,
            core,
            listeners,
            api: profile.api,
            hooks: profile.hooks,
            rules: profile.rules,
            meters: Arc::new(Meters::new(profile.policy)),
            test_loopback,
        })
    }

    pub async fn run(self, stop: CancellationToken) -> Result<()> {
        self.run_mixed(stop, None).await
    }

    pub async fn run_mixed(
        mut self,
        stop: CancellationToken,
        plan: Option<crate::compat::Plan>,
    ) -> Result<()> {
        crate::egress::check_sources(&self.egress, self.test_loopback)?;
        let started = Instant::now();
        let mut users = BTreeMap::new();
        let mut sockets = Vec::new();
        for listener in &self.listeners {
            let ib = &listener.input;
            let addr = SocketAddr::new(ib.listen, ib.port);
            sockets.push((
                listener.clone(),
                ib.stream_settings
                    .sockopt
                    .listen(addr, listener.dual)
                    .context("bind VLESS listener")?,
            ));
            users.insert(ib.tag.clone(), listener.users.clone());
        }
        let api = self
            .api
            .map(|s| api::bind(&s.path).map(|sock| (s, sock)))
            .transpose()?;
        let engine = Arc::new(
            self.core
                .start_for_server(self.hooks.enabled(), self.filters, self.egress)
                .await
                .map_err(|_| anyhow!("start upstream runtime"))?,
        );
        let state = Arc::new(State {
            hooks: self.hooks.spawn(stop.clone()),
            engine: engine.clone(),
            meters: self.meters.clone(),
            udp_slots: Arc::new(Semaphore::new(self.capacity.sessions / 4)),
            udp_bytes: Arc::new(Semaphore::new(16 * 1024 * 1024)),
            http_bytes: Arc::new(Semaphore::new(32 * 1024 * 1024)),
            websocket_slots: Arc::new(Semaphore::new(crate::websocket::MAX_CONNECTIONS)),
            sessions: Arc::new(Semaphore::new(self.capacity.sessions)),
            handshakes: Arc::new(Semaphore::new(self.capacity.handshakes)),
            separate_tls: Arc::new(Semaphore::new(256)),
            local_tls: Arc::new(Semaphore::new(self.capacity.local_tls)),
            peers: Default::default(),
            test_loopback: self.test_loopback,
        });
        let mut tasks = JoinSet::new();
        let peer = if let Some(plan) = plan {
            let running = plan.start().await?;
            let peer = running.peer.clone();
            tasks.spawn(running.watch(stop.clone()));
            Some(peer)
        } else {
            None
        };
        for (listener, socket) in sockets {
            tasks.spawn(listener.serve(socket, state.clone(), stop.clone()));
        }
        if let Some((services, socket)) = api {
            let management = Management {
                peer,
                hooks: state.hooks.clone(),
                engine,
                users: Arc::new(users),
                meters: self.meters.clone(),
                rules: Arc::new(self.rules),
                started,
            };
            tasks.spawn(api::serve(socket, management, services, stop.clone()));
        }
        let mut renew = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        eprintln!("VLESS server ready");
        let failure = loop {
            tokio::select! {
                _=stop.cancelled()=>break false,
                _=tasks.join_next()=>break !stop.is_cancelled(),
                _=interval.tick()=>self.meters.prune(),
                _=renew.recv()=>{},
            }
            let listeners = self.listeners.clone();
            tokio::task::spawn_blocking(move || {
                for entry in listeners {
                    if entry.security.reload(&entry.input.stream_settings).is_err() {
                        eprintln!("TLS renewal failed, retaining the current certificate");
                    }
                }
            })
            .await?;
        };
        stop.cancel();
        if timeout(Duration::from_secs(3), async {
            while tasks.join_next().await.is_some() {}
        })
        .await
        .is_err()
        {
            tasks.shutdown().await;
        }
        self.core
            .stop()
            .await
            .map_err(|_| anyhow!("core shutdown failed"))?;
        if failure {
            bail!("listener stopped unexpectedly")
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_nofile_floor_never_lowers_or_exceeds_inherited_limits() {
        assert_eq!(Capacity::nofile_floor(None, 1024, 524288).unwrap(), 1024);
        let request = Some(std::ffi::OsStr::new("524287"));
        assert_eq!(
            Capacity::nofile_floor(request, 1024, 524288).unwrap(),
            524287
        );
        assert_eq!(
            Capacity::nofile_floor(request, 1048576, 1048576).unwrap(),
            1048576
        );
        assert!(Capacity::nofile_floor(request, 1024, 262144).is_err());
        for value in ["", "+524288", "133119", "1048577", "524288 ", "0x100000"] {
            assert!(Capacity::nofile_floor(Some(value.as_ref()), 1024, u64::MAX).is_err());
        }
        for value in ["133120", "1048576"] {
            assert_eq!(
                Capacity::nofile_floor(Some(value.as_ref()), 1024, 1048576).unwrap(),
                value.parse::<u64>().unwrap()
            );
        }
    }

    #[test]
    fn capacity_is_opt_in_bounded_and_checked_before_startup() {
        let d = Capacity::checked(None, None, None, 1024).unwrap();
        assert_eq!(d.handshakes, 1024);
        assert_eq!((d.sessions, d.local_tls), (32768, 256));
        let big = Some(std::ffi::OsStr::new("196608"));
        let local = Some(std::ffi::OsStr::new("32768"));
        assert!(Capacity::checked(big, None, None, 524288).is_err());
        assert!(Capacity::checked(None, local, None, 1024).is_err());
        assert!(Capacity::checked(None, big, None, 1048576).is_err());
        assert!(Capacity::checked(big, local, None, 1048576).is_ok());
        for value in ["", "+32768", "0", "32767", "196609", "40960 ", "nan"] {
            assert!(Capacity::checked(Some(value.as_ref()), None, None, u64::MAX).is_err());
        }
    }

    #[test]
    fn pending_handshakes_are_bounded_and_need_enough_descriptors() {
        let parse = |s: &str, fd| Capacity::checked(None, None, Some(s.as_ref()), fd);
        assert_eq!(parse("1024", 1024).unwrap().handshakes, 1024);
        assert_eq!(parse("8192", 133120).unwrap().handshakes, 8192);
        assert_eq!(parse("16384", 524288).unwrap().handshakes, 16384);
        assert!(parse("1025", 133119).is_err());
        for value in ["", "0", "1023", "16385", "+8192", "8192 ", "NaN"] {
            assert!(parse(value, 524288).is_err());
        }
    }

    #[tokio::test]
    async fn handshake_capacity_waits_for_release_and_obeys_shutdown() {
        let gate = Arc::new(Semaphore::new(1));
        let stop = CancellationToken::new();
        let held = handshake_slot(&gate, &stop).await.unwrap();
        let next = handshake_slot(&gate, &stop);
        tokio::pin!(next);
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(held);
        let acquired = next.await.unwrap();
        let pending = handshake_slot(&gate, &stop);
        tokio::pin!(pending);
        assert!(futures_util::poll!(&mut pending).is_pending());
        stop.cancel();
        assert!(pending.await.is_none());
        drop(acquired);
        assert_eq!(gate.available_permits(), 1);
        assert!(handshake_slot(&gate, &stop).await.is_none());
    }
}

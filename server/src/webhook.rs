//! Optional remnanode rule notifications. The only possible destination is
//! the same abstract socket and token that provided this managed config.
use crate::relay::Session;
use anyhow::{ensure, Context, Result};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{client::conn::http1, Request};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use xray_core_rs::server_adapter::{Route, Sniff};
use xray_routing::{Network, Target, TargetAddr};

pub const BLOCK: &str = "RW_TB_OUTBOUND_BLOCK";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestSpec {
    url: String,
    #[serde(default)]
    deduplication: u32,
}
#[derive(Default)]
pub struct Plan {
    endpoint: Option<(String, String)>,
    by_rule: HashMap<usize, Duration>,
}
impl Plan {
    pub fn register(&mut self, source: &str, index: usize, value: Value) -> Result<()> {
        let request: RequestSpec =
            serde_json::from_value(value).map_err(|_| anyhow::anyhow!("unsupported webhook"))?;
        let (socket, token) = source
            .strip_prefix('@')
            .and_then(|s| s.split_once(":/internal/get-config?token="))
            .context("webhook requires managed configuration")?;
        let (dest, uri) = request
            .url
            .strip_prefix('@')
            .and_then(|s| s.split_once(':'))
            .context("local webhook required")?;
        ensure!(
            socket == dest
                && uri.strip_prefix("/internal/webhook?token=") == Some(token)
                && !token.is_empty()
                && token.len() <= 256
                && token
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'),
            "webhook must match the managing socket and token"
        );
        self.endpoint = Some((socket.to_owned(), uri.to_owned()));
        self.by_rule
            .insert(index, Duration::from_secs(u64::from(request.deduplication)));
        Ok(())
    }
    pub fn enabled(&self) -> bool {
        self.endpoint.is_some()
    }
    pub fn spawn(self, stop: CancellationToken) -> Option<Arc<Hooks>> {
        let (socket, uri) = self.endpoint?;
        let (tx, mut rx) = mpsc::channel::<Event>(256);
        let hooks = Arc::new(Hooks {
            active: AtomicBool::new(true),
            tx,
            rules: self.by_rule,
        });
        let shared = Arc::downgrade(&hooks);
        tokio::spawn(async move {
            let mut last = HashMap::<(usize, String), Instant>::new();
            loop {
                let Some(event) = (tokio::select! {
                    _=stop.cancelled()=>None,
                    event=rx.recv()=>event,
                }) else {
                    break;
                };
                let Some(channel) = shared.upgrade() else {
                    break;
                };
                if !channel.active.load(Ordering::Acquire) {
                    continue;
                }
                if !event.ttl.is_zero() && !event.user.is_empty() {
                    let now = Instant::now();
                    let key = (event.index, event.user);
                    if last.get(&key).is_some_and(|until| *until > now) {
                        continue;
                    }
                    if last.len() >= 4096 {
                        last.retain(|_, until| *until > now);
                    }
                    if last.len() < 4096 {
                        last.insert(key, now + event.ttl);
                    }
                }
                // A slow management process must not block client traffic.
                let _ =
                    tokio::time::timeout(Duration::from_secs(5), post(&socket, &uri, event.body))
                        .await;
            }
        });
        Some(hooks)
    }
}
async fn post(socket: &str, uri: &str, body: Bytes) -> Result<()> {
    let io = TokioIo::new(crate::cli::node_stream(socket).await?);
    let (mut client, connection) = http1::handshake(io).await?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let req = Request::post(uri)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("connection", "close")
        .body(Full::new(body))?;
    let result = client.send_request(req).await?;
    ensure!(result.status().is_success(), "node webhook refused");
    Ok(())
}

pub struct Hooks {
    active: AtomicBool,
    tx: mpsc::Sender<Event>,
    rules: HashMap<usize, Duration>,
}
struct Event {
    index: usize,
    user: String,
    ttl: Duration,
    body: Bytes,
}

fn address(target: &Target) -> String {
    match &target.addr {
        TargetAddr::Domain(host) => format!("{host}:{}", target.port),
        TargetAddr::Ip(ip) => std::net::SocketAddr::new(*ip, target.port).to_string(),
    }
}
impl Hooks {
    pub fn disable(&self) {
        self.active.store(false, Ordering::Release)
    }
    pub fn notify(&self, ctx: &Session<'_>, original: &Target, sniff: &Sniff, route: &Route) {
        let Some(index) = route.rule_index else {
            return;
        };
        let Some(&ttl) = self.rules.get(&index) else {
            return;
        };
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let Ok(slot) = self.tx.try_reserve() else {
            return;
        };
        let network = match original.network {
            Network::Tcp => "tcp",
            Network::Udp => "udp",
        };
        let destination = sniff.routed.as_ref().unwrap_or(&route.target);
        let email = (!ctx.user.email.is_empty()).then_some(&ctx.user.email);
        let msg = json!({
            "email":email,"level":0,"protocol":sniff.protocol,"network":network,
            "source":ctx.peer.to_string(),"destination":address(destination),
            "routeTarget":sniff.routed.as_ref().map(|target|format!("{network}:{}",address(target))),
            "originalTarget":format!("{network}:{}",address(original)),
            "inboundTag":ctx.input.tag,"inboundName":"vless","inboundLocal":ctx.local.to_string(),
            "outboundTag":route.tag,"ts":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
        });
        slot.send(Event {
            index,
            user: ctx.user.email.clone(),
            ttl,
            body: Bytes::from(msg.to_string()),
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restrict_webhooks_to_original_endpoint() {
        let mut plan = Plan::default();
        for url in [
            "https://unrelated.example",
            "@other:/internal/webhook?token=abc",
            "@local:/internal/webhook?token=wrong",
            "@local:/other?token=abc",
        ] {
            assert!(plan
                .register(
                    "@local:/internal/get-config?token=abc",
                    0,
                    json!({"url":url})
                )
                .is_err());
        }
        let hook = json!({"url":"@local:/internal/webhook?token=abc","deduplication":5});
        assert!(plan.register("config.json", 0, hook.clone()).is_err());
        assert!(plan
            .register("@local:/internal/get-config?token=abc", 0, hook)
            .is_ok());
    }
}

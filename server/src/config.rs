//! Translate only the server half. All application routing and outbound
//! configuration is compiled by the upstream parser and graph.
use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use uuid::Uuid;
use xray_config::{CoreConfig, InboundSniffingConfig};

pub const VISION: &str = "xtls-rprx-vision";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub id: Uuid,
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub level: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Tls {
    pub certificates: Vec<Certificate>,
    #[serde(default)]
    pub alpn: Vec<String>,
    #[serde(default)]
    pub min_version: String,
    #[serde(default)]
    pub max_version: String,
    #[serde(default)]
    pub cipher_suites: String,
    #[serde(default, rename = "rejectUnknownSni")]
    pub reject_unknown_sni: bool,
    // These are client share-link hints, never server transport settings.
    #[serde(rename = "serverName")]
    _client_server_name: Option<String>,
    #[serde(rename = "fingerprint")]
    _client_fingerprint: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Certificate {
    pub certificate_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub certificate: Option<Vec<String>>,
    pub key: Option<Vec<String>>,
    #[serde(default)]
    pub usage: String,
    #[serde(default)]
    pub ocsp_stapling: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Reality {
    #[serde(alias = "dest")]
    pub target: String,
    #[serde(skip)]
    pub(crate) plan: Option<std::sync::Arc<crate::fallback::Plan>>,
    #[serde(default)]
    pub limit_fallback_upload: crate::pacing::Limit,
    #[serde(default)]
    pub limit_fallback_download: crate::pacing::Limit,
    pub private_key: String,
    pub server_names: Vec<String>,
    pub short_ids: Vec<String>,
    #[serde(default)]
    pub xver: u8,
    #[serde(default)]
    pub show: bool,
    #[serde(default)]
    pub max_time_diff: u64,
    #[serde(rename = "publicKey")]
    _client_public_key: Option<String>,
    #[serde(rename = "fingerprint")]
    _client_fingerprint: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ListenOptions {
    #[serde(default)]
    pub accept_proxy_protocol: bool,
    #[serde(default)]
    pub tcp_fast_open: Option<FastOpen>,
    pub tcp_keep_alive_idle: Option<u64>,
    pub tcp_keep_alive_interval: Option<u64>,
    #[serde(default)]
    pub tcp_congestion: String,
    #[serde(default)]
    pub tcp_user_timeout: u32,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(untagged)]
pub enum FastOpen {
    Enabled(bool),
    Backlog(i32),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Stream {
    pub network: String,
    pub security: String,
    pub tls_settings: Option<Tls>,
    pub reality_settings: Option<Reality>,
    pub grpc_settings: Option<crate::http2::Grpc>,
    pub xhttp_settings: Option<crate::http2::Xhttp>,
    pub ws_settings: Option<crate::websocket::Settings>,
    #[serde(default)]
    pub sockopt: ListenOptions,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fallback {
    #[serde(default)]
    pub alpn: String,
    pub dest: SocketAddr,
    #[serde(default)]
    pub xver: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Accounts {
    pub decryption: String,
    #[serde(default, alias = "users")]
    pub clients: Vec<Client>,
    #[serde(default)]
    pub flow: String,
    #[serde(default)]
    pub fallbacks: Vec<Fallback>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Inbound {
    pub tag: String,
    pub listen: IpAddr,
    pub port: u16,
    pub protocol: String,
    pub settings: Accounts,
    pub stream_settings: Stream,
    #[serde(rename = "sniffing")]
    _raw_sniffing: Option<Value>,
    #[serde(skip)]
    pub sniffing: InboundSniffingConfig,
}

pub struct Profile {
    pub egress: xray_core_rs::server_adapter::Egress,
    pub filters: xray_core_rs::server_adapter::RouteFilters,
    pub hooks: crate::webhook::Plan,
    pub policy: crate::registry::Policy,
    pub inbounds: Vec<Inbound>,
    pub api: Option<crate::api::Services>,
    pub rules: Vec<(String, String)>,
    pub core: CoreConfig,
}

pub fn valid_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.contains(">>>") && !s.chars().any(char::is_control)
}
fn verify_inbound(input: &Inbound, test_loopback: bool) -> Result<()> {
    ensure!(
        input.protocol == "vless" && input.port != 0 && valid_name(&input.tag),
        "invalid VLESS listener"
    );
    ensure!(
        !test_loopback || input.listen.is_loopback(),
        "test mode is restricted to loopback listeners"
    );
    let stream = &input.stream_settings;
    let web = crate::http2::Mode::parse(stream)?;
    let acc = &input.settings;
    if let Some(ws) = &stream.ws_settings {
        ensure!(
            stream.network == "ws" && stream.security == "tls",
            "WebSocket requires TLS"
        );
        ws.check()?;
    }
    if web.is_some() || stream.ws_settings.is_some() {
        ensure!(
            acc.fallbacks.is_empty()
                && acc.flow.is_empty()
                && acc.clients.iter().all(|c| c.flow.is_empty()),
            "HTTP transports require plain VLESS without per-account Vision or HTTP fallbacks"
        );
    }
    ensure!(
        acc.decryption == "none" && matches!(acc.flow.as_str(), "" | VISION),
        "unsupported decryption or flow"
    );
    match stream.security.as_str() {
        "tls" if stream.tls_settings.is_some() && stream.reality_settings.is_none() => {}
        "reality" if stream.reality_settings.is_some() && stream.tls_settings.is_none() => {
            ensure!(
                acc.fallbacks.is_empty(),
                "use the REALITY target for legacy TLS"
            );
            let ids = &stream
                .reality_settings
                .as_ref()
                .expect("checked REALITY")
                .short_ids;
            ensure!(
                ids.iter().all(|s| !s.is_empty())
                    || (ids.len() == 1 && stream.network == "grpc" && input.listen.is_loopback()),
                "empty short ID is restricted to legacy local gRPC"
            );
        }
        _ => bail!("missing TLS or REALITY settings, or unsupported transport"),
    }
    let mut alpns = HashSet::new();
    for f in &acc.fallbacks {
        ensure!(
            f.dest.ip().is_loopback() && f.dest.port() != 0 && f.xver == 0 && alpns.insert(&f.alpn),
            "invalid or duplicate local fallback"
        );
    }
    stream.sockopt.check(input.listen)?;
    Ok(())
}

pub fn parse(input: &str, dirs: &[PathBuf], test_loopback: bool) -> Result<Profile> {
    parse_source(input, dirs, test_loopback, "")
}
pub fn parse_source(
    input: &str,
    dirs: &[PathBuf],
    test_loopback: bool,
    source: &str,
) -> Result<Profile> {
    let mut hooks = crate::webhook::Plan::default();
    let mut root: Value = serde_json::from_str(&xray_config::strip_json_comments(input))
        .map_err(|e| anyhow::anyhow!("invalid JSON at {}:{}", e.line(), e.column()))?;
    let obj = root
        .as_object_mut()
        .context("expected configuration object")?;
    // Remnanode has already staged the executable and geodata assets.
    // The core must never initiate downloads from these URLs.
    obj.remove("geodata");
    let inbound_list = obj.remove("inbounds").context("missing inbounds")?;
    let mut inbounds = Vec::new();
    let mut tags = HashSet::new();
    let mut binds = HashSet::new();
    let mut api = None;
    let mut service_tag = None;
    let mut dummy = Vec::new();
    for (i, cfg) in inbound_list
        .as_array()
        .context("inbounds must be an array")?
        .iter()
        .enumerate()
    {
        if cfg["protocol"] == "tunnel" && cfg["tag"] == "REMNAWAVE_API_INBOUND" {
            let path = cfg["listen"].as_str().context("missing API socket")?;
            ensure!(
                api.is_none()
                    && path.starts_with('@')
                    && path.len() > 1
                    && path.len() <= 107
                    && !path.contains('\0'),
                "expected one abstract API socket"
            );
            api = Some(crate::api::Services {
                path: path.to_owned(),
                ..Default::default()
            });
            service_tag = Some("REMNAWAVE_API_INBOUND");
            continue;
        }
        let inbound: Inbound = serde_json::from_value(cfg.clone()).map_err(|_| {
            anyhow::anyhow!("invalid or unsupported server fields in inbounds[{i}]")
        })?;
        verify_inbound(&inbound, test_loopback).with_context(|| format!("inbounds[{i}]"))?;
        ensure!(
            tags.insert(inbound.tag.clone()) && binds.insert((inbound.listen, inbound.port)),
            "duplicate inbound tag or bind"
        );
        // Use the client's sniffing grammar without exposing any client-side
        // listeners. These entries are removed before the runtime is built.
        let mut entry =
            json!({"tag":inbound.tag,"listen":"127.0.0.1","port":inbound.port,"protocol":"socks"});
        if let Some(sniff) = cfg.get("sniffing") {
            entry["sniffing"] = sniff.clone();
        }
        dummy.push(entry);
        inbounds.push(inbound);
    }
    ensure!(!inbounds.is_empty(), "no server inbounds");
    for ib in &inbounds {
        let local_conflict = |addr: SocketAddr| {
            inbounds.iter().any(|other| {
                other.port == addr.port()
                    && (other.listen.is_unspecified() || other.listen == addr.ip())
            })
        };
        ensure!(
            ib.settings
                .fallbacks
                .iter()
                .all(|f| !local_conflict(f.dest)),
            "recursive TLS fallback"
        );
    }
    for i in 0..inbounds.len() {
        if let Some(r) = &inbounds[i].stream_settings.reality_settings {
            let plan = crate::fallback::Plan::compile(r, &inbounds, test_loopback)
                .with_context(|| format!("inbounds[{i}].realitySettings"))?;
            inbounds[i]
                .stream_settings
                .reality_settings
                .as_mut()
                .expect("checked REALITY")
                .plan = Some(plan);
        }
    }
    obj.insert("inbounds".into(), Value::Array(dummy));
    if let Some(a) = obj.remove("api") {
        ensure!(
            api.is_some() && a["tag"] == "REMNAWAVE_API" && a.get("listen").is_none(),
            "unsupported API listener"
        );
        let services = a["services"].as_array().context("missing api.services")?;
        ensure!(
            services.iter().all(|s| matches!(
                s.as_str(),
                Some("StatsService" | "HandlerService" | "RoutingService")
            )),
            "unsupported API service"
        );
        let cfg = api.as_mut().context("missing API socket")?;
        cfg.handler = services.contains(&json!("HandlerService"));
        cfg.stats = services.contains(&json!("StatsService"));
        cfg.routing = services.contains(&json!("RoutingService"));
        ensure!(
            cfg.handler || cfg.stats || cfg.routing,
            "empty API service list"
        );
    } else {
        ensure!(api.is_none(), "missing API definition");
    }
    let policy = crate::registry::Policy::from_json(&root);
    if let Some(levels) = root
        .pointer_mut("/policy/levels")
        .and_then(Value::as_object_mut)
    {
        for level in levels.values_mut().filter_map(Value::as_object_mut) {
            level.remove("statsUserOnline");
        }
    }
    let mut filters = crate::route_ids::Builder::default();
    let mut rules = Vec::new();
    if let Some(list) = root
        .pointer_mut("/routing/rules")
        .and_then(Value::as_array_mut)
    {
        if let Some(tag) = service_tag {
            list.retain(|r| {
                !(r["outboundTag"] == "REMNAWAVE_API" && r["inboundTag"] == json!([tag]))
            });
        }
        for r in list {
            filters.extract(rules.len(), r)?;
            if let Some(hook) = r.as_object_mut().and_then(|o| o.remove("webhook")) {
                hooks.register(source, rules.len(), hook)?;
            }
            let target = r["outboundTag"]
                .as_str()
                .or_else(|| r["balancerTag"].as_str())
                .context("invalid route target")?;
            rules.push((
                target.to_owned(),
                r["ruleTag"].as_str().unwrap_or("").to_owned(),
            ));
        }
    }
    let egress = crate::egress::take(&mut root, test_loopback)?;
    // Preserve remote credentials in the upstream model only. Error messages
    // are not forwarded, since parser diagnostics may include dynamic values.
    let parsed =
        xray_config::parse_xray_json_with_geodata_dirs(&root.to_string(), dirs).map_err(|e| {
            let paths: Vec<_> = e
                .diagnostics
                .iter()
                .filter(|d| d.severity == xray_config::DiagnosticSeverity::Error)
                .take(6)
                .filter_map(|d| d.path.as_deref())
                .map(|p| {
                    if p.len() <= 120
                        && p.chars()
                            .all(|c| c.is_ascii_alphanumeric() || "$.[]_".contains(c))
                    {
                        p
                    } else {
                        "<field>"
                    }
                })
                .collect();
            anyhow::anyhow!(
                "upstream parser rejected configuration at {}",
                paths.join(", ")
            )
        })?;
    let mut core = parsed.config;
    ensure!(
        rules.len() == core.routing.rules.len(),
        "routing rule count changed during translation"
    );
    ensure!(
        inbounds.len() == core.inbounds.len(),
        "invalid inbound translation"
    );
    for (ib, entry) in inbounds.iter_mut().zip(core.inbounds.drain(..)) {
        ib.sniffing = entry.sniffing.unwrap_or_default();
    }
    ensure!(!core.outbounds.is_empty(), "missing outbounds");
    Ok(Profile {
        egress,
        filters: filters.finish(),
        hooks,
        inbounds,
        api,
        rules,
        core,
        policy,
    })
}

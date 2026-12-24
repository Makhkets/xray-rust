//! Optional local protocol helper for a mixed Remnawave node.
//! VLESS and the management socket always belong to this server.
use crate::handler::{self as h, handler_service_client::HandlerServiceClient};
use crate::stats::{self as s, stats_service_client::StatsServiceClient};
use anyhow::{bail, ensure, Context, Result};
use hyper_util::rt::TokioIo;
use nix::sys::{prctl, signal::Signal};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tokio::process::Child;
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Status};
use tower::service_fn;

const PATH: &str = "XRAY_SERVER_COMPAT_XRAY";
const SHA: &str = "XRAY_SERVER_COMPAT_SHA256";
const PARENT: &str = "XRAY_COMPAT_PARENT_PROCESS";
const LAUNCH: &str = "__start_protocol_helper";
const API: &str = "REMNAWAVE_API_INBOUND";

pub struct Plan {
    scratch: tempfile::TempDir,
    data: Vec<u8>,
    tags: BTreeSet<String>,
}

#[derive(Clone)]
pub struct Peer {
    tags: BTreeSet<String>,
    channel: Channel,
}

pub struct Running {
    pub peer: Peer,
    child: Child,
    _scratch: tempfile::TempDir,
}

fn executable() -> Result<std::fs::File> {
    let path = PathBuf::from(std::env::var_os(PATH).context("helper path missing")?);
    let digest = std::env::var(SHA).context("missing helper checksum")?;
    ensure!(
        path.is_absolute()
            && path.canonicalize()? == path
            && !path.starts_with("/proc")
            && !path.starts_with("/sys")
            && !path.starts_with("/dev"),
        "invalid helper location"
    );
    let mut file = std::fs::File::open(&path)?;
    let owner = std::fs::metadata("/proc/self")?.uid();
    let info = file.metadata()?;
    ensure!(
        info.is_file()
            && (info.uid() == 0 || info.uid() == owner)
            && info.mode() & 0o6022 == 0
            && info.mode() & 0o111 != 0
            && info.len() <= 128 * 1024 * 1024,
        "unsafe helper executable"
    );
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let n = std::io::Read::read(&mut file, &mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    let value = hash
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    ensure!(value == digest, "helper checksum mismatch");
    Ok(file)
}

/// Install a Linux parent-death signal before exec. A forced supervisor
/// restart must never leave a second process owning an old listener.
pub fn maybe_exec() -> Result<()> {
    if std::env::args_os().nth(1).as_deref() != Some(LAUNCH.as_ref()) {
        return Ok(());
    }
    prctl::set_pdeathsig(Signal::SIGKILL)?;
    ensure!(
        std::env::var(PARENT).ok().as_deref() == Some(&nix::unistd::getppid().to_string()),
        "lost supervisor"
    );
    let mut args = std::env::args_os().skip(2);
    let mode = args.next().context("missing helper mode")?;
    ensure!(
        (mode == "check" || mode == "start") && args.next().is_none(),
        "unexpected helper mode"
    );
    // Keep the verified inode open until exec, even if a path is replaced.
    let exe = executable()?;
    let mut run = std::process::Command::new(format!("/proc/self/fd/{}", exe.as_raw_fd()));
    run.env_remove(PATH)
        .env_remove(SHA)
        .env_remove(PARENT)
        .arg("run");
    if mode == "check" {
        run.arg("-test");
    }
    Err(run.args(["-config", "stdin:"]).exec().into())
}

pub fn split(input: String, loopback: bool) -> Result<(String, Option<Plan>)> {
    split_source(input, loopback, "")
}

pub fn split_source(input: String, loopback: bool, source: &str) -> Result<(String, Option<Plan>)> {
    if std::env::var_os(PATH).is_none() && std::env::var_os(SHA).is_none() {
        return Ok((input, None));
    }
    let raw: Value = serde_json::from_str(&xray_config::strip_json_comments(&input))
        .map_err(|_| anyhow::anyhow!("invalid mixed profile"))?;
    drop(input);
    let (main, plan) = partition_source(raw, loopback, source)?;
    Ok((serde_json::to_string(&main)?, Some(plan)))
}

#[cfg(test)]
fn partition(root: Value, loopback: bool) -> Result<(Value, Plan)> {
    partition_source(root, loopback, "")
}

// The node adds this rule after receiving the panel's profile. Validate
// the callback before making a copy for the pinned secondary process.
fn validate_hooks(root: &Value, rules: &[Value], source: &str) -> Result<()> {
    let mut hooks = crate::webhook::Plan::default();
    for (index, rule) in rules.iter().enumerate() {
        let Some(hook) = rule.get("webhook") else {
            continue;
        };
        let tag = crate::webhook::BLOCK;
        ensure!(
            index > 0
                && !hooks.enabled()
                && rule["outboundTag"] == tag
                && rule["protocol"] == json!(["bittorrent"])
                && rules.iter().filter(|r| r["outboundTag"] == tag).count() == 1
                && root["outbounds"].as_array().is_some_and(|outputs| {
                    let mut matches = outputs.iter().filter(|ob| ob["tag"] == tag);
                    matches
                        .next()
                        .is_some_and(|ob| ob["protocol"] == "blackhole")
                        && matches.next().is_none()
                }),
            "unsupported mixed rule notification"
        );
        hooks.register(source, index, hook.clone())?;
    }
    Ok(())
}

fn partition_source(mut root: Value, loopback: bool, source: &str) -> Result<(Value, Plan)> {
    let allowed = [
        "api",
        "inbounds",
        "outbounds",
        "routing",
        "policy",
        "stats",
        "log",
        "dns",
        "burstObservatory",
        "observatory",
        "geodata",
        "remarks",
    ];
    ensure!(
        root.as_object()
            .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str()))),
        "unsupported field in mixed profile"
    );
    ensure!(
        root["api"]["tag"] == "REMNAWAVE_API"
            && root["api"].get("listen").is_none()
            && root["api"]["services"].as_array().is_some_and(|s| s
                .contains(&json!("HandlerService"))
                && s.contains(&json!("StatsService"))),
        "mixed profile requires the managed user and stats services"
    );
    let rules = root["routing"]["rules"]
        .as_array()
        .context("missing management route")?;
    ensure!(
        rules
            .first()
            .is_some_and(|r| r["outboundTag"] == "REMNAWAVE_API" && r["inboundTag"] == json!([API])),
        "unsupported mixed management rules"
    );
    validate_hooks(&root, rules, source)?;
    let inputs = root["inbounds"].take();
    let mut native = Vec::new();
    let mut other = Vec::new();
    let mut tags = BTreeSet::new();
    let mut extra = BTreeSet::new();
    let mut management = false;
    let mut sockets = BTreeSet::new();
    let mut ss = false;
    let mut hy = false;
    let scratch = tempfile::Builder::new()
        .prefix("xr-peer-")
        .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let socket = scratch.path().join("control.sock");
    for mut item in inputs
        .as_array()
        .context("missing listener list")?
        .iter()
        .cloned()
    {
        let tag = item["tag"]
            .as_str()
            .context("missing inbound tag")?
            .to_owned();
        ensure!(
            crate::config::valid_name(&tag) && tags.insert(tag.clone()),
            "invalid mixed inbound tag"
        );
        match item["protocol"].as_str() {
            Some("tunnel") if tag == API && !management => {
                management = true;
                native.push(item.clone());
                other.push(json!({"protocol":"tunnel","tag":API,"listen":socket}));
            }
            Some("vless") => native.push(item),
            Some("shadowsocks" | "hysteria") => {
                let ip: IpAddr = item["listen"]
                    .as_str()
                    .context("missing helper address")?
                    .parse()?;
                ensure!(!loopback || ip.is_loopback(), "nonlocal test helper");
                ensure!(
                    item["port"]
                        .as_u64()
                        .is_some_and(|v| (1..=65535).contains(&v))
                        && item["settings"]["clients"].is_array()
                        && item.get("allocate").is_none(),
                    "unsupported helper listener"
                );
                ensure!(
                    sockets.insert((ip, item["port"].as_u64().expect("checked"))),
                    "duplicate helper listener"
                );
                let stream = &item["streamSettings"];
                if item["protocol"] == "shadowsocks" {
                    ensure!(
                        !ss && item["settings"]["method"] == "2022-blake3-aes-256-gcm"
                            && item["settings"]["network"] == "tcp,udp"
                            && stream["network"] == "raw"
                            && stream["security"].as_str().is_none_or(|v| v == "none"),
                        "expected one SS2022 TCP and UDP listener"
                    );
                    ensure!(
                        item["settings"]["clients"]
                            .as_array()
                            .is_some_and(|v| !v.is_empty()),
                        "SS2022 requires an initial multi-user registry"
                    );
                    ss = true;
                } else {
                    ensure!(
                        !hy && item["settings"]["version"] == 2
                            && stream["network"] == "hysteria"
                            && stream["security"] == "tls"
                            && stream["hysteriaSettings"]["version"] == 2,
                        "expected one Hysteria 2 TLS listener"
                    );
                    hy = true;
                }
                extra.insert(tag);
                other.push(item.take());
            }
            _ => bail!("unsupported mixed listener"),
        }
    }
    ensure!(
        management && native.len() >= 2 && !extra.is_empty(),
        "expected VLESS and a second protocol"
    );
    for inbound in &native {
        if inbound["protocol"] == "vless" {
            let ip: IpAddr = inbound["listen"]
                .as_str()
                .context("missing VLESS address")?
                .parse()?;
            let port = inbound["port"].as_u64().context("missing VLESS port")?;
            ensure!(
                !sockets.iter().any(|(addr, p)| port == *p
                    && (ip == *addr || ip.is_unspecified() || addr.is_unspecified())),
                "overlap between native and auxiliary listeners"
            );
        }
    }
    let mut auxiliary = root.clone();
    auxiliary
        .as_object_mut()
        .expect("profile")
        .remove("geodata");
    auxiliary["inbounds"] = Value::Array(other);
    auxiliary["log"] = json!({"loglevel":"none"});
    auxiliary["api"] = json!({"tag":"REMNAWAVE_API","services":["HandlerService","StatsService"]});
    root["inbounds"] = Value::Array(native);
    let data = serde_json::to_vec(&auxiliary)?;
    Ok((
        root,
        Plan {
            scratch,
            data,
            tags: extra,
        },
    ))
}

impl Plan {
    async fn launch(&self, mode: &str) -> Result<Child> {
        let mut cmd = tokio::process::Command::new("/proc/self/exe");
        cmd.env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env(PARENT, std::process::id().to_string());
        for key in [
            PATH,
            SHA,
            "XRAY_LOCATION_ASSET",
            "GOMEMLIMIT",
            "GOMAXPROCS",
            "SSL_CERT_DIR",
            "SSL_CERT_FILE",
        ] {
            if let Some(value) = std::env::var_os(key) {
                cmd.env(key, value);
            }
        }
        let mut child = cmd
            .args([LAUNCH, mode])
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let mut stdin = child.stdin.take().context("no helper pipe")?;
        stdin
            .write_all(&self.data)
            .await
            .context("helper rejected profile")?;
        stdin.shutdown().await?;
        Ok(child)
    }
    pub async fn check(&self) -> Result<()> {
        timeout(Duration::from_secs(30), async {
            ensure!(
                self.launch("check").await?.wait().await?.success(),
                "helper configuration rejected"
            );
            Ok(())
        })
        .await?
    }
    pub async fn start(self) -> Result<Running> {
        let mut child = timeout(Duration::from_secs(30), self.launch("start")).await??;
        let path = self.scratch.path().join("control.sock");
        let channel = timeout(Duration::from_secs(20), async {
            loop {
                ensure!(child.try_wait()?.is_none(), "helper stopped during startup");
                if path.exists() {
                    if let Ok(ch) = connect(&path).await {
                        break Ok::<_, anyhow::Error>(ch);
                    }
                }
                sleep(Duration::from_millis(80)).await;
            }
        })
        .await??;
        let peer = Peer {
            channel,
            tags: self.tags,
        };
        for tag in &peer.tags {
            let reply = peer
                .handler()
                .get_inbound_users_count(h::GetInboundUserRequest {
                    tag: tag.clone(),
                    email: String::new(),
                })
                .await;
            ensure!(reply.is_ok(), "helper user service unavailable")
        }
        Ok(Running {
            peer,
            child,
            _scratch: self.scratch,
        })
    }
}

async fn connect(path: &Path) -> Result<Channel> {
    let target = path.to_owned();
    Ok(Endpoint::from_static("http://[::1]:50051")
        .timeout(Duration::from_secs(10))
        .connect_with_connector(service_fn(move |_| {
            let path = target.clone();
            async move { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await?)
}

impl Running {
    pub async fn watch(mut self, stop: CancellationToken) -> Result<()> {
        tokio::select! {
            _=self.child.wait()=>bail!("auxiliary listeners stopped"),
            _=stop.cancelled()=>{self.child.kill().await?;Ok(())}
        }
    }
}

impl Peer {
    pub fn owns(&self, tag: &str) -> bool {
        self.tags.contains(tag)
    }
    pub fn tags(&self) -> impl Iterator<Item = &String> {
        self.tags.iter()
    }
    pub fn handler(&self) -> HandlerServiceClient<Channel> {
        HandlerServiceClient::new(self.channel.clone()).max_decoding_message_size(64 * 1024 * 1024)
    }
    pub fn stats(&self) -> StatsServiceClient<Channel> {
        StatsServiceClient::new(self.channel.clone()).max_decoding_message_size(64 * 1024 * 1024)
    }
}
pub fn status(error: Status) -> Status {
    Status::new(error.code(), "auxiliary request failed")
}

pub fn optional<T>(reply: Result<tonic::Response<T>, Status>) -> Result<Option<T>, Status> {
    match reply {
        Ok(r) => Ok(Some(r.into_inner())),
        Err(e)
            if e.code() == Code::NotFound
                || (e.code() == Code::Unknown && e.message().contains("not found")) =>
        {
            Ok(None)
        }
        Err(e) => Err(status(e)),
    }
}
pub fn counters(rows: impl Iterator<Item = s::Stat>) -> Vec<s::Stat> {
    let mut totals = BTreeMap::<String, i64>::new();
    for row in rows {
        let n = totals.entry(row.name).or_default();
        *n = n.saturating_add(row.value);
    }
    totals
        .into_iter()
        .map(|(name, value)| s::Stat { name, value })
        .collect()
}
pub fn ips(current: &mut HashMap<String, i64>, other: HashMap<String, i64>) {
    for (ip, last) in other {
        let seen = current.entry(ip).or_default();
        *seen = last.max(*seen);
    }
}
pub fn users(rows: impl Iterator<Item = s::UserStat>) -> Vec<s::UserStat> {
    let mut results = BTreeMap::new();
    for row in rows {
        let (addrs, total) = results
            .entry(row.email)
            .or_insert_with(|| (HashMap::<String, i64>::new(), None));
        if let Some(stats) = row.traffic {
            let t = total.get_or_insert_with(s::TrafficUserStat::default);
            t.uplink = t.uplink.saturating_add(stats.uplink);
            t.downlink = t.downlink.saturating_add(stats.downlink);
        }
        for item in row.ips {
            let seen = addrs.entry(item.ip).or_default();
            *seen = (*seen).max(item.last_seen);
        }
    }
    results
        .into_iter()
        .map(|(email, (addrs, traffic))| s::UserStat {
            email,
            traffic,
            ips: addrs
                .into_iter()
                .map(|(ip, last_seen)| s::OnlineIpEntry { ip, last_seen })
                .collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn config() -> Value {
        json!({
            "api":{"tag":"REMNAWAVE_API","services":["HandlerService","StatsService"]},
            "routing":{"rules":[{"inboundTag":[API],"outboundTag":"REMNAWAVE_API"}]},
            "inbounds":[
                {"tag":API,"protocol":"tunnel","listen":"@test"},
                {"tag":"NATIVE","protocol":"vless","listen":"127.0.0.1","port":4242},
                {"tag":"AUX","protocol":"hysteria","listen":"127.0.0.1","port":4243,
                 "settings":{"version":2,"clients":[]},
                 "streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2}}}
            ],
            "log":{"access":"/tmp/forbidden"}
        })
    }

    #[test]
    fn separate_registry_and_api() {
        let (native, plan) = partition(config(), true).unwrap();
        let other: Value = serde_json::from_slice(&plan.data).unwrap();
        assert_eq!(native["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(native["inbounds"][1]["tag"], "NATIVE");
        assert_eq!(other["inbounds"].as_array().unwrap().len(), 2);
        assert_eq!(other["inbounds"][1]["tag"], "AUX");
        assert_eq!(
            other["inbounds"][0]["listen"],
            json!(plan.scratch.path().join("control.sock"))
        );
        assert_eq!(other["log"], json!({"loglevel":"none"}));
        assert_eq!(
            plan.scratch.path().metadata().unwrap().mode() & 0o777,
            0o700
        );
        assert_eq!(other["routing"], native["routing"]);
        assert_eq!(plan.tags, BTreeSet::from(["AUX".to_owned()]));
        let tmp = plan.scratch.path().to_owned();
        drop(plan);
        assert!(!tmp.exists());
    }
    #[test]
    fn reject_unsafe_fields_and_incomplete_mix() {
        for (ptr, value) in [
            ("/inbounds/2/tag", json!("NATIVE")),
            ("/inbounds/2/protocol", json!("unknown")),
            ("/inbounds/2/listen", json!("0.0.0.0")),
            ("/inbounds/2/port", json!(4242)),
            ("/inbounds/2/settings/version", json!(1)),
            ("/inbounds/2/streamSettings/security", json!("none")),
            ("/inbounds/2/settings/clients", json!(false)),
            ("/api/tag", json!("OTHER")),
            ("/api/services", json!(["HandlerService"])),
            ("/routing/rules", json!([])),
            ("/inbounds/0/protocol", json!("vless")),
            ("/inbounds/1/protocol", json!("socks")),
        ] {
            let mut cfg = config();
            *cfg.pointer_mut(ptr).unwrap() = value;
            assert!(partition(cfg, true).is_err(), "accepted {ptr}");
        }
        let mut cfg = config();
        cfg["routing"]["rules"][0]["webhook"] = json!({});
        assert!(partition(cfg, true).is_err());
        let mut cfg = config();
        cfg["inbounds"].as_array_mut().unwrap().pop();
        assert!(partition(cfg, true).is_err());
    }
    #[test]
    fn mixed_blocker_requires_exact_managing_endpoint() {
        let mut cfg = config();
        let source = "@lab:/internal/get-config?token=bound";
        cfg["outbounds"] = json!([{"tag":crate::webhook::BLOCK,"protocol":"blackhole"}]);
        let rule = json!({
            "outboundTag":crate::webhook::BLOCK, "protocol":["bittorrent"],
            "webhook":{"url":"@lab:/internal/webhook?token=bound","deduplication":5}
        });
        cfg["routing"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(rule.clone());
        let (native, plan) = partition_source(cfg.clone(), true, source).unwrap();
        let helper: Value = serde_json::from_slice(&plan.data).unwrap();
        assert_eq!(native["routing"]["rules"][1], rule);
        assert_eq!(helper["routing"]["rules"][1], rule);
        assert!(partition(cfg.clone(), true).is_err());
        for (ptr, value) in [
            (
                "/routing/rules/1/webhook/url",
                json!("@else:/internal/webhook?token=bound"),
            ),
            (
                "/routing/rules/1/webhook/url",
                json!("@lab:/internal/webhook?token=wrong"),
            ),
            (
                "/routing/rules/1/webhook/url",
                json!("https://example.org/hook"),
            ),
            ("/routing/rules/1/outboundTag", json!("DIRECT")),
            ("/routing/rules/1/protocol", json!(["dns"])),
            ("/outbounds/0/protocol", json!("freedom")),
        ] {
            let mut other = cfg.clone();
            *other.pointer_mut(ptr).unwrap() = value;
            assert!(
                partition_source(other, true, source).is_err(),
                "accepted {ptr}"
            );
        }
        cfg["routing"]["rules"].as_array_mut().unwrap().push(rule);
        assert!(partition_source(cfg, true, source).is_err());
    }

    #[test]
    fn merge_unique_people_and_latest_online_times() {
        let row = |email: &str, last_seen: i64, size: i64| s::UserStat {
            email: email.into(),
            ips: vec![s::OnlineIpEntry {
                ip: "192.0.2.1".into(),
                last_seen,
            }],
            traffic: Some(s::TrafficUserStat {
                uplink: size,
                downlink: 1,
            }),
        };
        let merged = users([row("A", 20, 42), row("B", 5, 15), row("A", 10, 8)].into_iter());
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].ips.len(), 1);
        assert_eq!(merged[0].ips[0].last_seen, 20);
        assert_eq!(merged[0].traffic.as_ref().unwrap().uplink, 50);
        assert_eq!(merged[0].traffic.as_ref().unwrap().downlink, 2);
        let stat = |value| s::Stat {
            name: "value".into(),
            value,
        };
        let totals = counters([stat(1), stat(i64::MAX)].into_iter());
        assert_eq!(totals.len(), 1);
        assert_eq!(totals[0].value, i64::MAX);
    }
    #[test]
    fn never_forward_helper_details() {
        let rejected = optional::<()>(Err(Status::unknown("internal diagnostic"))).unwrap_err();
        assert_eq!(rejected.message(), "auxiliary request failed");
        assert!(optional::<()>(Err(Status::not_found("missing")))
            .unwrap()
            .is_none());
    }
}

//! Translate the two server-specific outbound forms before the common
//! parser. The client grammar and its rejection of sendThrough stay intact.
use crate::config::valid_name;
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::sync::Arc;
use xray_core_rs::server_adapter::{Egress, RelaySource};
use xray_core_rs::{Core, CoreError};
use xray_transport::{SocketHandle, SocketProtector, TransportDialer};

struct Binding(Ipv4Addr);

impl SocketProtector for Binding {
    fn protect(&self, handle: SocketHandle) -> io::Result<()> {
        use nix::sys::socket::{bind, getsockname, SockaddrIn, SockaddrStorage};
        let fd = i32::try_from(handle.raw()).map_err(io::Error::other)?;
        let address: SockaddrStorage = getsockname(fd)?;
        let Some(local) = address.as_sockaddr_in() else {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        };
        if local.port() == 0 && local.ip().is_unspecified() {
            bind(fd, &SockaddrIn::from(SocketAddrV4::new(self.0, 0)))?;
        }
        let bound: SockaddrIn = getsockname(fd)?;
        if bound.ip() != self.0 {
            return Err(io::ErrorKind::AddrNotAvailable.into());
        }
        Ok(())
    }
}

pub(crate) fn prepare_core(cfg: xray_config::CoreConfig, plan: &Egress) -> Result<Core, CoreError> {
    let Some(ip) = plan.uniform else {
        return Core::new(cfg);
    };
    let dialer = TransportDialer::system_with_socket_protector(Some(Arc::new(Binding(ip))))?
        .with_datagram_hop(Arc::new(RelaySource(ip)));
    Core::with_transport_dialer_and_tun_options(cfg, Arc::new(dialer), Default::default())
}

fn keys(value: &Value, allowed: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
}

fn tag(ob: &Value) -> Result<&str> {
    ob["tag"]
        .as_str()
        .filter(|s| valid_name(s))
        .context("server-specific outbound needs a tag")
}

fn refs(raw: &Value, target: &str) -> bool {
    raw["proxySettings"]["tag"] == target
        || raw["streamSettings"]["sockopt"]["dialerProxy"] == target
}

// The upstream router intentionally picks the first matching tag. A local
// policy keyed by name would otherwise affect every node with the same tag.
fn unambiguous(outbounds: &[Value], name: &str) -> bool {
    name.trim() == name
        && outbounds
            .iter()
            .filter(|o| o["tag"].as_str().is_some_and(|s| s.trim() == name))
            .count()
            == 1
}

fn separate_from_core(cfg: &Value, target: &str) -> Result<()> {
    ensure!(
        unambiguous(
            cfg["outbounds"].as_array().context("missing outbounds")?,
            target
        ),
        "server-specific outbound needs a unique tag"
    );
    for name in ["observatory", "burstObservatory"] {
        if let Some(obs) = cfg.get(name) {
            let selectors = obs["subjectSelector"]
                .as_array()
                .context("missing probe selectors")?;
            ensure!(
                !selectors.is_empty()
                    && selectors
                        .iter()
                        .all(|item| item.as_str().is_some_and(|s| !target.starts_with(s))),
                "server-only dial policy cannot be used by probes"
            );
        }
    }
    ensure!(
        !cfg["outbounds"]
            .as_array()
            .context("missing outbounds")?
            .iter()
            .any(|o| refs(o, target)),
        "server-only dial policy cannot be used in a transport chain"
    );
    Ok(())
}

// A single IP shared by every non-blocking outbound can be installed
// directly on the core's dialer, including its health probes. Refuse mixed
// policies, detours, custom DNS and transports with independent sockets.
fn common_source(root: &Value, outbounds: &[Value], test: bool) -> Result<Egress> {
    ensure!(
        root.get("dns").is_none() && root.get("reverse").is_none(),
        "shared sendThrough cannot be combined with custom DNS or reverse"
    );
    let mut result = Egress::default();
    for ob in outbounds {
        if ob["protocol"] == "blackhole" {
            ensure!(
                ob.get("sendThrough").is_none(),
                "unexpected blackhole source"
            );
            continue;
        }
        let name = tag(ob)?;
        ensure!(
            unambiguous(outbounds, name)
                && keys(
                    ob,
                    &[
                        "protocol",
                        "tag",
                        "sendThrough",
                        "settings",
                        "streamSettings"
                    ]
                ),
            "shared sendThrough requires unique unchained outbounds"
        );
        let Some(IpAddr::V4(ip)) = ob["sendThrough"].as_str().and_then(|s| s.parse().ok()) else {
            anyhow::bail!("all non-blocking outbounds must specify a single IPv4 source")
        };
        ensure!(
            !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
                && ip.is_loopback() == test
                && result.uniform.is_none_or(|v| v == ip),
            "inconsistent shared sendThrough source"
        );
        let ss = &ob["streamSettings"];
        let settings = &ob["settings"];
        let supported = match ob["protocol"].as_str() {
            Some("socks") => ob.get("streamSettings").is_none(),
            Some("vless") => {
                matches!(ss["network"].as_str(), Some("tcp" | "raw"))
                    && ss["security"] == "tls"
                    && keys(ss, &["network", "security", "tlsSettings"])
            }
            Some("freedom") => {
                ob.get("settings")
                    .is_none_or(|v| keys(v, &["finalRules", "domainStrategy"]))
                    && settings
                        .get("domainStrategy")
                        .is_none_or(|s| s == "UseIPv4" || s == "ForceIPv4")
                    && ob.get("streamSettings").is_none_or(|v| {
                        keys(v, &["sockopt"]) && keys(&v["sockopt"], &["tcpFastOpen", "tcpNoDelay"])
                    })
            }
            _ => false,
        };
        ensure!(supported, "unsupported shared sendThrough transport");
        result.uniform = Some(ip);
        result.sources.insert(name.to_owned(), IpAddr::V4(ip));
    }
    Ok(result)
}

pub(crate) fn take(root: &mut Value, test: bool) -> Result<Egress> {
    let mut result = Egress::default();
    let outbounds = root["outbounds"].as_array().context("missing outbounds")?;
    if outbounds.iter().any(|o| {
        o.get("sendThrough").is_some() && matches!(o["protocol"].as_str(), Some("vless" | "socks"))
    }) {
        let plan = common_source(root, outbounds, test)?;
        for ob in root["outbounds"]
            .as_array_mut()
            .context("missing outbounds")?
        {
            ob.as_object_mut()
                .context("invalid outbound")?
                .remove("sendThrough");
        }
        return Ok(plan);
    }
    for (index, ob) in outbounds.iter().enumerate() {
        if let Some(s) = ob.get("sendThrough") {
            let name = tag(ob)?;
            separate_from_core(root, name)?;
            // This branch creates a fresh bound socket. Don't drop options,
            // fragments, detours or final destination restrictions.
            ensure!(
                ob["protocol"] == "freedom"
                    && keys(ob, &["protocol", "tag", "sendThrough", "settings"])
                    && ob.get("settings").is_none_or(|v| keys(v, &["finalRules"]))
                    && outbounds
                        .iter()
                        .all(|o| matches!(o["protocol"].as_str(), Some("freedom" | "blackhole")))
                    && root.get("dns").is_none()
                    && root.get("reverse").is_none(),
                "sendThrough requires simple direct and block outbounds"
            );
            let ip = s
                .as_str()
                .context("sendThrough requires a single IP")?
                .parse::<IpAddr>()
                .context("invalid sendThrough address")?;
            ensure!(
                ip == ip.to_canonical()
                    && !ip.is_multicast()
                    && !ip.is_unspecified()
                    && ip != std::net::Ipv4Addr::BROADCAST
                    && ip.is_loopback() == test,
                "invalid sendThrough source"
            );
            ensure!(
                result.sources.insert(name.to_owned(), ip).is_none(),
                "duplicate source"
            );
        }
        let Some(dialer) = ob["streamSettings"]["sockopt"]["dialerProxy"].as_str() else {
            continue;
        };
        let Some(loopback) = outbounds
            .iter()
            .find(|other| other["tag"] == dialer && other["protocol"] == "loopback")
        else {
            continue;
        };
        let name = tag(ob)?;
        separate_from_core(root, name)?;
        ensure!(
            index != 0
                && ob["protocol"] == "freedom"
                && keys(ob, &["protocol", "tag", "settings", "streamSettings"])
                && keys(&ob["settings"], &["redirect"])
                && keys(&ob["streamSettings"], &["sockopt"])
                && keys(&ob["streamSettings"]["sockopt"], &["dialerProxy"])
                && keys(loopback, &["protocol", "tag", "settings"])
                && keys(&loopback["settings"], &["inboundTag"])
                && valid_name(dialer)
                && unambiguous(outbounds, dialer)
                && root.get("reverse").is_none(),
            "unsupported loopback re-dispatch"
        );
        let text = ob["settings"]["redirect"]
            .as_str()
            .and_then(|s| s.strip_prefix(':'))
            .context("loopback redirect must change only the port")?;
        let port = text
            .parse::<u16>()
            .context("invalid loopback redirect port")?;
        ensure!(
            port != 0 && text == port.to_string(),
            "invalid redirect port"
        );
        let inbound = loopback["settings"]["inboundTag"]
            .as_str()
            .filter(|s| valid_name(s))
            .context("missing loopback tag")?;
        ensure!(
            result
                .reenter
                .insert(name.to_owned(), (inbound.to_owned(), port))
                .is_none(),
            "duplicate port redirect"
        );
    }
    if !result.reenter.is_empty() || !result.sources.is_empty() {
        for value in root["outbounds"]
            .as_array_mut()
            .context("invalid outbounds")?
        {
            let Some(name) = value["tag"].as_str() else {
                continue;
            };
            let source = result.sources.contains_key(name);
            let reenter = result.reenter.contains_key(name);
            let obj = value.as_object_mut().context("invalid outbound")?;
            if source {
                obj.remove("sendThrough");
            }
            if reenter {
                // Retain a counted node in the graph for tag and balancer
                // lookup. Any path bypassing our re-dispatch must fail shut.
                obj.remove("streamSettings");
                obj.insert(
                    "settings".into(),
                    serde_json::json!({"finalRules":[{"action":"block","network":"tcp,udp"}]}),
                );
            }
        }
    }
    Ok(result)
}

pub(crate) fn check_sources(egress: &Egress, test: bool) -> Result<()> {
    if egress.sources.is_empty() {
        return Ok(());
    }
    let interfaces: Vec<_> = nix::ifaddrs::getifaddrs()?
        .filter_map(|v| v.address)
        .collect();
    for &source in egress.sources.values() {
        if test && source.is_loopback() {
            continue;
        }
        ensure!(
            interfaces
                .iter()
                .any(|a| a.as_sockaddr_in().is_some_and(|v| v.ip() == source)
                    || a.as_sockaddr_in6().is_some_and(|v| v.ip() == source)),
            "sendThrough source absent from this namespace"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn uniform_binding_covers_every_dial_or_rejects_the_profile() {
        let base = json!({"outbounds":[
            {"tag":"D","protocol":"freedom","sendThrough":"192.0.2.10",
             "settings":{"domainStrategy":"UseIPv4"},"streamSettings":{"sockopt":{"tcpFastOpen":true}}},
            {"tag":"S","protocol":"socks","sendThrough":"192.0.2.10"},
            {"tag":"V","protocol":"vless","sendThrough":"192.0.2.10",
             "streamSettings":{"network":"raw","security":"tls","tlsSettings":{}}},
            {"tag":"B","protocol":"blackhole"}],
            "observatory":{"subjectSelector":["D","S","V"]}});
        let mut good = base.clone();
        let plan = take(&mut good, false).unwrap();
        assert_eq!(plan.uniform, Some(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(plan.sources.len(), 3);
        assert!(good["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .all(|o| o.get("sendThrough").is_none()));
        for (index, key, value) in [
            (0, "sendThrough", json!(null)),
            (0, "sendThrough", json!("192.0.2.11")),
            (0, "settings", json!({"domainStrategy":"UseIPv6"})),
            (0, "streamSettings", json!({"sockopt":{"dialerProxy":"V"}})),
            (1, "tag", json!("D")),
            (1, "proxySettings", json!({"tag":"V"})),
            (1, "streamSettings", json!({"network":"quic"})),
            (
                2,
                "streamSettings",
                json!({"network":"grpc","security":"tls"}),
            ),
            (3, "sendThrough", json!("192.0.2.10")),
        ] {
            let mut cfg = base.clone();
            cfg["outbounds"][index][key] = value;
            let before = cfg.clone();
            assert!(take(&mut cfg, false).is_err());
            assert_eq!(cfg, before);
        }
        let mut cfg = base;
        cfg["dns"] = json!({});
        assert!(take(&mut cfg, false).is_err());
    }

    #[test]
    fn binds_only_unambiguous_direct_sources() {
        let base = json!({"outbounds":[{"protocol":"freedom","tag":"D","sendThrough":"192.0.2.10"},
            {"protocol":"blackhole","tag":"B"}]});
        let mut cfg = base.clone();
        let data = take(&mut cfg, false).unwrap();
        assert_eq!(data.sources["D"], "192.0.2.10".parse::<IpAddr>().unwrap());
        assert!(cfg["outbounds"][0].get("sendThrough").is_none());
        for v in [
            json!("origin"),
            json!(null),
            json!("0.0.0.0"),
            json!("127.0.0.2"),
            json!("192.0.2.10/32"),
        ] {
            let mut cfg = base.clone();
            cfg["outbounds"][0]["sendThrough"] = v;
            assert!(take(&mut cfg, false).is_err());
        }
        let mut cfg = base.clone();
        cfg["outbounds"][0]["settings"] = json!({"redirect":":443"});
        assert!(take(&mut cfg, false).is_err());
        let mut cfg = base.clone();
        cfg["outbounds"][0]["streamSettings"] = json!({"sockopt":{"tcpCongestion":"reno"}});
        assert!(take(&mut cfg, false).is_err());
        let mut cfg = base.clone();
        cfg["outbounds"][1]["proxySettings"] = json!({"tag":"D"});
        assert!(take(&mut cfg, false).is_err());
        let mut cfg = base;
        cfg["outbounds"][0]["sendThrough"] = json!("127.0.0.2");
        assert!(take(&mut cfg, true).is_ok());
    }
    #[test]
    fn never_apply_a_policy_to_another_outbound_with_the_same_tag() {
        let base = json!({"outbounds":[{"tag":"D","protocol":"freedom"},
            {"tag":"P","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"L"}},"settings":{"redirect":":443"}},
            {"tag":"L","protocol":"loopback","settings":{"inboundTag":"inside"}}]});
        for ambiguous in ["P", "L", "P ", " L"] {
            let mut cfg = base.clone();
            cfg["outbounds"][0]["tag"] = json!(ambiguous);
            assert!(take(&mut cfg, false).is_err());
            assert!(cfg["outbounds"][1].get("streamSettings").is_some());
        }
        let mut cfg = json!({"outbounds":[{"tag":"D","protocol":"freedom"},
            {"tag":"D","protocol":"freedom","sendThrough":"192.0.2.1"}]});
        assert!(take(&mut cfg, false).is_err());
        assert!(cfg["outbounds"][1].get("sendThrough").is_some());
    }

    #[test]
    fn handles_only_port_redispatch_and_rejects_transport_chains() {
        let base = json!({"outbounds":[{"tag":"D","protocol":"freedom"},
            {"tag":"P","protocol":"freedom","streamSettings":{"sockopt":{"dialerProxy":"L"}},"settings":{"redirect":":443"}},
            {"tag":"L","protocol":"loopback","settings":{"inboundTag":"inside"}}]});
        let mut cfg = base.clone();
        let plan = take(&mut cfg, false).unwrap();
        assert_eq!(plan.reenter["P"], ("inside".to_string(), 443));
        assert_eq!(
            cfg["outbounds"][1]["settings"]["finalRules"][0]["action"],
            "block"
        );
        for bad in ["127.0.0.1:443", "example.org:443", ":0", ":65536", ":"] {
            let mut cfg = base.clone();
            cfg["outbounds"][1]["settings"]["redirect"] = json!(bad);
            assert!(take(&mut cfg, false).is_err());
        }
        let mut cfg = base.clone();
        cfg["outbounds"][0]["streamSettings"] = json!({"sockopt":{"dialerProxy":"P"}});
        assert!(take(&mut cfg, false).is_err());
        let mut cfg = base;
        cfg["burstObservatory"] = json!({"subjectSelector":["P"]});
        assert!(take(&mut cfg, false).is_err());
    }
}

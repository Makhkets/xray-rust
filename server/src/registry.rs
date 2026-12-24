//! Independent UUID indexes per listener. A shared email is accounted once
//! across listeners. Revocation cancels the sessions of that credential only.
use crate::config::{valid_name, Client, VISION};
use crate::stats::{OnlineIpEntry, Stat, TrafficUserStat, UserStat};
use serde_json::Value;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{
    atomic::{AtomicI64, Ordering::Relaxed},
    Arc, Mutex, RwLock,
};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

pub struct User {
    pub id: Uuid,
    pub email: String,
    pub vision: bool,
    pub cancel: CancellationToken,
}

#[derive(Default)]
struct Index {
    by_id: HashMap<Uuid, Arc<User>>,
    by_email: HashMap<String, Uuid>,
}

pub struct Users {
    index: RwLock<Index>,
    default_vision: bool,
    vision_allowed: bool,
    routed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum AddError {
    Invalid,
    Duplicate,
}

impl Users {
    pub fn new(flow: &str) -> Self {
        Self::with_routes(flow, false)
    }
    pub fn with_routes(flow: &str, routed: bool) -> Self {
        Self {
            routed,
            index: RwLock::default(),
            default_vision: flow == VISION,
            vision_allowed: true,
        }
    }
    pub fn for_http(routed: bool) -> Self {
        Self {
            vision_allowed: false,
            ..Self::with_routes("", routed)
        }
    }
    // With an explicit vlessRoute policy use the same account identifier
    // as Xray-core's validator. Preserve the full enrolled ID for management
    // and reject any ambiguous enrolment instead of replacing another user.
    fn account_key(&self, id: Uuid) -> Uuid {
        if self.routed {
            let mut raw = id.into_bytes();
            raw[6..8].fill(0);
            Uuid::from_bytes(raw)
        } else {
            id
        }
    }
    pub fn add(&self, c: Client) -> Result<(), AddError> {
        let key = self.account_key(c.id);
        if key.is_nil()
            || c.level != 0
            || (!self.vision_allowed && !c.flow.is_empty())
            || (!c.email.is_empty() && !valid_name(&c.email))
            || !matches!(c.flow.as_str(), "" | VISION)
        {
            return Err(AddError::Invalid);
        }
        let vision = self.default_vision || c.flow == VISION;
        let mut index = self.index.write().expect("user index");
        let email_key = c.email.to_lowercase();
        if index.by_id.contains_key(&key) || index.by_email.contains_key(&email_key) {
            return Err(AddError::Duplicate);
        }
        if !c.email.is_empty() {
            index.by_email.insert(email_key, key);
        }
        index.by_id.insert(
            key,
            Arc::new(User {
                id: c.id,
                email: c.email,
                vision,
                cancel: CancellationToken::new(),
            }),
        );
        Ok(())
    }
    pub fn remove(&self, email: &str) -> bool {
        let mut index = self.index.write().expect("user index");
        if let Some(id) = index.by_email.remove(&email.to_lowercase()) {
            if let Some(user) = index.by_id.remove(&id) {
                user.cancel.cancel();
                return true;
            }
        }
        false
    }
    pub fn find(&self, id: &Uuid) -> Option<Arc<User>> {
        self.index
            .read()
            .expect("user index")
            .by_id
            .get(&self.account_key(*id))
            .cloned()
    }
    pub fn list(&self, email: &str) -> Vec<Arc<User>> {
        let index = self.index.read().expect("user index");
        if email.is_empty() {
            index.by_id.values().cloned().collect()
        } else {
            index
                .by_email
                .get(&email.to_lowercase())
                .and_then(|k| index.by_id.get(k))
                .cloned()
                .into_iter()
                .collect()
        }
    }
    pub fn count(&self) -> usize {
        self.index.read().expect("user index").by_id.len()
    }
}

#[derive(Clone, Copy, Default)]
pub struct Policy {
    // User, inbound, outbound. Index 0 = uplink, 1 = downlink.
    enabled: [[bool; 2]; 3],
    online: bool,
}

impl Policy {
    pub fn from_json(root: &Value) -> Self {
        if !root["stats"].is_object() {
            return Self::default();
        }
        let mut p = Self::default();
        for (i, key) in ["User", "Inbound", "Outbound"].into_iter().enumerate() {
            let settings = if i == 0 {
                &root["policy"]["levels"]["0"]
            } else {
                &root["policy"]["system"]
            };
            for (j, dir) in ["Uplink", "Downlink"].into_iter().enumerate() {
                p.enabled[i][j] = settings[format!("stats{key}{dir}")] == true;
            }
        }
        p.online = root["policy"]["levels"]["0"]["statsUserOnline"] == true;
        p
    }
}

#[derive(Default)]
struct Online {
    ips: Mutex<HashMap<IpAddr, (u32, i64)>>,
}
impl Online {
    fn open(&self, ip: IpAddr) {
        if ip == std::net::Ipv4Addr::LOCALHOST || ip == std::net::Ipv6Addr::LOCALHOST {
            return;
        }
        let mut ips = self.ips.lock().expect("IP map");
        let entry = ips.entry(ip).or_default();
        entry.0 += 1;
        entry.1 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
    }
    fn close(&self, ip: IpAddr) {
        let mut ips = self.ips.lock().expect("IP map");
        if let Some(entry) = ips.get_mut(&ip) {
            entry.0 -= 1;
            if entry.0 == 0 {
                ips.remove(&ip);
            }
        }
    }
    fn snapshot(&self) -> HashMap<String, i64> {
        self.ips
            .lock()
            .expect("IP map")
            .iter()
            .map(|(ip, (_, t))| (ip.to_string(), *t))
            .collect()
    }
}

struct Meter {
    prefix: String,
    enabled: [bool; 2],
    bytes: [AtomicI64; 2],
    online: Option<Online>,
}

impl Meter {
    fn get(&self, dir: usize, reset: bool) -> i64 {
        if reset {
            self.bytes[dir].swap(0, Relaxed)
        } else {
            self.bytes[dir].load(Relaxed)
        }
    }
    fn record(&self, dir: usize, n: usize) {
        if self.enabled[dir] {
            self.bytes[dir].fetch_add(n as i64, Relaxed);
        }
    }
    fn stat(&self, dir: usize) -> String {
        let name = if dir == 0 { "uplink" } else { "downlink" };
        format!("{}>>>traffic>>>{name}", self.prefix)
    }
}

/// A lazy table only includes authenticated sessions and their routes.
pub struct Meters {
    pub(crate) events: crate::events::Events,
    entries: RwLock<HashMap<String, Arc<Meter>>>,
    policy: Policy,
}

impl Meters {
    pub fn new(policy: Policy) -> Self {
        Self {
            events: Default::default(),
            entries: Default::default(),
            policy,
        }
    }
    fn meter(&self, index: usize, name: &str) -> Option<Arc<Meter>> {
        let kind = ["user", "inbound", "outbound"][index];
        let enabled = self.policy.enabled[index];
        let online = index == 0 && self.policy.online;
        if name.is_empty() || (!online && !enabled[0] && !enabled[1]) {
            return None;
        }
        let prefix = format!("{kind}>>>{name}");
        if let Some(m) = self.entries.read().expect("counters").get(&prefix) {
            return Some(m.clone());
        }
        Some(
            self.entries
                .write()
                .expect("counters")
                .entry(prefix.clone())
                .or_insert_with(|| {
                    Arc::new(Meter {
                        prefix,
                        enabled,
                        bytes: Default::default(),
                        online: online.then(Online::default),
                    })
                })
                .clone(),
        )
    }
    pub fn session(&self, email: &str, ip: IpAddr, inbound: &str) -> Traffic {
        let ip = ip.to_canonical();
        let user = self.meter(0, email);
        if let Some(online) = user.as_ref().and_then(|m| m.online.as_ref()) {
            online.open(ip)
        }
        Traffic {
            ip,
            user,
            inbound: self.meter(1, inbound),
        }
    }
    pub fn outbound(&self, name: &str) -> Outbound {
        Outbound(self.meter(2, name))
    }
    pub fn query(&self, pattern: &str, reset: bool, exact: bool) -> Vec<Stat> {
        let mut result = Vec::new();
        for m in self.entries.read().expect("counters").values() {
            for dir in 0..2 {
                if !m.enabled[dir] {
                    continue;
                }
                let name = m.stat(dir);
                if (exact && name == pattern) || (!exact && name.contains(pattern)) {
                    result.push(Stat {
                        name,
                        value: m.get(dir, reset),
                    });
                }
            }
        }
        result
    }
    pub fn ips(&self, name: &str) -> Option<HashMap<String, i64>> {
        let prefix = name.strip_suffix(">>>online")?;
        self.entries
            .read()
            .expect("counters")
            .get(prefix)?
            .online
            .as_ref()
            .map(Online::snapshot)
    }
    pub fn online_users(&self) -> Vec<String> {
        self.entries
            .read()
            .expect("counters")
            .values()
            .filter(|m| {
                m.online
                    .as_ref()
                    .is_some_and(|o| !o.ips.lock().expect("IP map").is_empty())
            })
            .map(|m| format!("{}>>>online", m.prefix))
            .collect()
    }
    pub fn active(&self, traffic: bool, reset: bool) -> Vec<UserStat> {
        let mut users = Vec::new();
        for m in self.entries.read().expect("counters").values() {
            let Some(online) = &m.online else { continue };
            let ips = online.snapshot();
            if ips.is_empty() {
                continue;
            }
            users.push(UserStat {
                email: m.prefix["user>>>".len()..].into(),
                ips: ips
                    .into_iter()
                    .map(|(ip, last_seen)| OnlineIpEntry { ip, last_seen })
                    .collect(),
                traffic: traffic.then(|| TrafficUserStat {
                    uplink: m.get(0, reset),
                    downlink: m.get(1, reset),
                }),
            });
        }
        users
    }
    /// Do not lose the last unreported bytes after an account is revoked.
    pub fn prune(&self) {
        self.entries.write().expect("counters").retain(|_, m| {
            Arc::strong_count(m) > 1 || m.get(0, false) != 0 || m.get(1, false) != 0
        });
    }
}

pub struct Traffic {
    ip: IpAddr,
    user: Option<Arc<Meter>>,
    inbound: Option<Arc<Meter>>,
}
pub struct Outbound(Option<Arc<Meter>>);

impl Outbound {
    pub fn record(&self, downlink: bool, count: usize) {
        if let Some(m) = &self.0 {
            m.record(usize::from(downlink), count)
        }
    }
}

impl Drop for Traffic {
    fn drop(&mut self) {
        if let Some(online) = self.user.as_ref().and_then(|m| m.online.as_ref()) {
            online.close(self.ip)
        }
    }
}
impl Traffic {
    /// Xray counts decoded user payload entering the dispatcher, even when
    /// the routing decision or the subsequent dial fails. Protocol headers,
    /// padding and unauthenticated input are never user traffic.
    pub fn received(&self, count: usize) {
        self.client(false, count);
    }
    fn client(&self, downlink: bool, count: usize) {
        for m in [&self.user, &self.inbound].into_iter().flatten() {
            m.record(usize::from(downlink), count)
        }
    }
    /// The initial bytes inspected for routing may span multiple writes.
    /// Their user counter may even have been reset between read and write.
    pub fn written(&self, count: usize, buffered: &mut usize, outbound: &Outbound) {
        let prior = count.min(*buffered);
        *buffered -= prior;
        if count > prior {
            self.received(count - prior);
        }
        outbound.record(false, count);
    }
    pub fn record(&self, downlink: bool, count: usize, outbound: &Outbound) {
        self.client(downlink, count);
        outbound.record(downlink, count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn client(n: u128, name: &str) -> Client {
        Client {
            id: Uuid::from_u128(n),
            email: name.to_owned(),
            flow: String::new(),
            level: 0,
        }
    }
    #[test]
    fn separate_listeners_revoke_only_their_own_sessions() {
        let a = Users::new(VISION);
        let b = Users::new("");
        for entry in [&a, &b] {
            entry.add(client(1, "A")).unwrap();
        }
        let id = Uuid::from_u128(1);
        let first = a.find(&id).unwrap();
        assert!(first.vision);
        assert_eq!(a.add(client(1, "B")), Err(AddError::Duplicate));
        assert_eq!(a.add(client(2, "a")), Err(AddError::Duplicate));
        assert_eq!(a.add(client(3, "a>>>online")), Err(AddError::Invalid));
        assert!(a.remove("a"));
        assert!(first.cancel.is_cancelled() && a.find(&id).is_none());
        assert!(!b.find(&id).unwrap().cancel.is_cancelled());
        assert!(!b.find(&id).unwrap().vision);
    }
    #[test]
    fn http_transports_deny_dynamic_vision_credentials() {
        let users = Users::for_http(false);
        let id = Uuid::from_u128(1234);
        let client = |flow: &str| Client {
            id,
            email: "sample".to_owned(),
            flow: flow.to_owned(),
            level: 0,
        };
        assert_eq!(users.add(client(VISION)), Err(AddError::Invalid));
        assert_eq!(users.count(), 0);
        users.add(client("")).unwrap();
        assert!(!users.find(&id).unwrap().vision);
    }

    #[test]
    fn reads_before_routing_survive_failure_and_are_never_counted_twice() {
        let meters = Meters::new(Policy {
            enabled: [[true; 2]; 3],
            online: false,
        });
        let t = meters.session("A", "192.0.2.1".parse().unwrap(), "tls");
        let out = meters.outbound("direct");
        let read = |key: &str, reset| {
            meters.query(&format!("{key}>>>traffic>>>uplink"), reset, true)[0].value
        };
        // A denied destination only contributes to the client side.
        t.received(811);
        assert_eq!(read("user>>>A", true), 811);
        assert_eq!(read("inbound>>>tls", true), 811);
        assert_eq!(read("outbound>>>direct", false), 0);
        // New request: split reads, an intervening stats poll and short writes.
        t.received(8);
        t.received(5);
        let mut pending = 13;
        t.written(4, &mut pending, &out);
        assert_eq!(read("user>>>A", true), 13);
        assert_eq!(read("outbound>>>direct", false), 4);
        t.written(7, &mut pending, &out);
        t.written(9, &mut pending, &out);
        assert_eq!(pending, 0);
        assert_eq!(read("user>>>A", false), 7);
        assert_eq!(read("inbound>>>tls", false), 20);
        assert_eq!(read("outbound>>>direct", false), 20);
    }

    #[test]
    fn refcounts_and_atomic_traffic_reset() {
        let meters = Meters::new(Policy {
            enabled: [[true; 2]; 3],
            online: true,
        });
        let ip = "192.0.2.1".parse().unwrap();
        let t1 = meters.session("A", ip, "tls");
        let t2 = meters.session("A", ip, "reality");
        let out = meters.outbound("direct");
        t1.record(false, 123, &out);
        t2.record(true, 456, &out);
        drop(t1);
        let stat = meters.active(true, true).pop().unwrap();
        assert_eq!(stat.ips.len(), 1);
        assert_eq!(
            stat.traffic.unwrap(),
            TrafficUserStat {
                uplink: 123,
                downlink: 456
            }
        );
        assert_eq!(
            meters
                .query("user>>>A", true, false)
                .iter()
                .map(|s| s.value)
                .sum::<i64>(),
            0
        );
        assert_eq!(
            meters
                .query("outbound", false, false)
                .iter()
                .map(|s| s.value)
                .sum::<i64>(),
            579
        );
        drop(t2);
        assert!(meters.online_users().is_empty());
        assert!(meters.active(true, false).is_empty());
        meters.prune();
        assert_eq!(
            meters.query("inbound>>>tls>>>traffic>>>uplink", true, true)[0].value,
            123
        );
    }
}

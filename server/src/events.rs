//! Cumulative service health counters. The only possible keys are the
//! literals below. No names, endpoints, credentials or samples are retained.
use crate::stats::Stat;
use std::sync::atomic::{AtomicI64, Ordering::Relaxed};

pub const PREFIX: &str = "server>>>events>>>";

macro_rules! counters {
    ($($event:ident => $key:literal),+ $(,)?) => {
        pub enum Event { $($event),+ }
        const KEYS: &[&str] = &[$($key),+];
    };
}

counters! {
    SessionFull => "capacity.session_full",
    HandshakeWait => "capacity.handshake_wait",
    HandshakeStart => "handshake.start",
    RealityStart => "reality.start",
    RealityHello => "reality.hello",
    EmptyName => "reality.sni.empty",
    UnknownName => "reality.sni.unknown",
    Eligible => "reality.name_match",
    Legacy => "reality.forwarded",
    RealityReady => "reality.ready",
    TlsStart => "tls.start",
    TlsReady => "tls.ready",
    Fallback => "vless.fallback",
    TlsUser => "vless.tls",
    RealityUser => "vless.reality",
    Tcp => "request.tcp",
    Udp => "request.udp",
    Mux => "request.mux",
    TcpRoute => "tcp.routed",
    TcpOpen => "tcp.open",
    TcpRelay => "tcp.relay",
    TcpDone => "tcp.done",
}

#[derive(Default)]
pub struct Events([AtomicI64; KEYS.len()]);

impl Events {
    pub fn hit(&self, event: Event) {
        self.0[event as usize].fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self) -> Vec<Stat> {
        KEYS.iter()
            .zip(&self.0)
            .map(|(key, value)| Stat {
                name: format!("{PREFIX}{key}"),
                value: value.load(Relaxed),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn counters_are_cumulative_per_server_and_use_only_fixed_names() {
        let a = Events::default();
        let b = Events::default();
        for _ in 0..2 {
            a.hit(Event::RealityUser)
        }
        a.hit(Event::TcpDone);
        let stats = a.snapshot();
        assert_eq!(stats, a.snapshot());
        assert!(b.snapshot().iter().all(|s| s.value == 0));
        let map: std::collections::BTreeMap<_, _> =
            stats.iter().map(|s| (s.name.as_str(), s.value)).collect();
        assert_eq!(map.len(), KEYS.len());
        assert_eq!(map["server>>>events>>>vless.reality"], 2);
        assert_eq!(map["server>>>events>>>tcp.done"], 1);
        assert_eq!(map.values().sum::<i64>(), 3);
    }
}

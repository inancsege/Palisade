//! Cross-request egress anomaly tracking (TS `src/proxy/egress-anomaly.ts`): flags a client
//! whose model responses suddenly call one host in a burst, or many distinct hosts.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use palisade_core::canary::Clock;

/// Fixed anomaly window: egress activity older than this is ignored.
pub const EGRESS_ANOMALY_WINDOW_MS: f64 = 60_000.0;
/// Same host called this many times within the window → burst anomaly.
pub const EGRESS_SAME_HOST_THRESHOLD: usize = 5;
/// This many distinct hosts within the window → new-host-flood anomaly.
pub const EGRESS_DISTINCT_HOST_THRESHOLD: usize = 5;
/// Bounded session map; the least recently active source IP is evicted beyond this.
const MAX_SESSIONS: usize = 1024;

/// Which threshold fired.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressAnomalyKind {
    /// One host called [`EGRESS_SAME_HOST_THRESHOLD`] times in the window.
    Burst,
    /// [`EGRESS_DISTINCT_HOST_THRESHOLD`] distinct hosts in the window.
    NewHostFlood,
}

impl EgressAnomalyKind {
    /// The wire string (`burst`, `new-host-flood`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Burst => "burst",
            Self::NewHostFlood => "new-host-flood",
        }
    }
}

/// One anomaly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressAnomaly {
    /// Which threshold fired.
    pub kind: EgressAnomalyKind,
    /// The offending host for a burst; `None` for a flood (the set is the signal).
    pub host: Option<String>,
    /// The count that crossed the threshold.
    pub count: usize,
}

#[derive(Debug, Default)]
struct Session {
    /// Host → arrival timestamps, pruned on access.
    hosts: HashMap<String, Vec<f64>>,
    /// Recency stamp for eviction.
    last_active: u64,
}

#[derive(Debug, Default)]
struct Sessions {
    by_ip: HashMap<String, Session>,
    tick: u64,
}

/// Cross-request exfiltration anomaly detection with fixed thresholds, keyed by source IP. An
/// anomaly fires once per window, at the moment a counter reaches its threshold, so the same
/// activity is not logged over and over.
pub struct EgressAnomalyTracker {
    sessions: Mutex<Sessions>,
    now: Clock,
}

impl std::fmt::Debug for EgressAnomalyTracker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressAnomalyTracker").finish_non_exhaustive()
    }
}

impl Default for EgressAnomalyTracker {
    fn default() -> Self {
        Self::new(Arc::new(|| {
            SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64() * 1000.0)
        }))
    }
}

impl EgressAnomalyTracker {
    /// A tracker reading time (ms since the epoch) from `now`.
    pub fn new(now: Clock) -> Self {
        Self { sessions: Mutex::default(), now }
    }

    /// Record that a response from `source_ip`'s session called `host`; returns the anomalies
    /// this call triggered.
    pub fn record_egress(&self, source_ip: &str, host: &str) -> Vec<EgressAnomaly> {
        let t = (self.now)();
        let mut sessions = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        sessions.tick += 1;
        let tick = sessions.tick;
        if !sessions.by_ip.contains_key(source_ip) && sessions.by_ip.len() >= MAX_SESSIONS {
            // ponytail: O(sessions) eviction scan, only once the map is full (1024 entries).
            let oldest = sessions.by_ip.iter().min_by_key(|(_, s)| s.last_active);
            if let Some(oldest) = oldest.map(|(ip, _)| ip.clone()) {
                sessions.by_ip.remove(&oldest);
            }
        }
        let session = sessions.by_ip.entry(source_ip.to_owned()).or_default();
        session.last_active = tick;
        session.hosts.entry(host.to_owned()).or_default().push(t);

        let mut anomalies = Vec::new();
        session.hosts.retain(|h, times| {
            times.retain(|&x| t - x <= EGRESS_ANOMALY_WINDOW_MS);
            if h == host && times.len() == EGRESS_SAME_HOST_THRESHOLD {
                anomalies.push(EgressAnomaly {
                    kind: EgressAnomalyKind::Burst,
                    host: Some(host.to_owned()),
                    count: times.len(),
                });
            }
            !times.is_empty()
        });
        if session.hosts.len() == EGRESS_DISTINCT_HOST_THRESHOLD {
            anomalies.push(EgressAnomaly {
                kind: EgressAnomalyKind::NewHostFlood,
                host: None,
                count: session.hosts.len(),
            });
        }
        anomalies
    }
}

#[cfg(test)]
mod tests {
    // Ported from: test/unit/proxy/egress-anomaly.test.ts
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn clock() -> (Clock, Arc<AtomicU64>) {
        let now = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&now);
        (Arc::new(move || read.load(Ordering::SeqCst) as f64), now)
    }

    fn fixed() -> EgressAnomalyTracker {
        EgressAnomalyTracker::new(Arc::new(|| 0.0))
    }

    fn burst(host: &str) -> EgressAnomaly {
        EgressAnomaly {
            kind: EgressAnomalyKind::Burst,
            host: Some(host.into()),
            count: EGRESS_SAME_HOST_THRESHOLD,
        }
    }

    fn bursts(anomalies: &[EgressAnomaly]) -> usize {
        anomalies.iter().filter(|a| a.kind == EgressAnomalyKind::Burst).count()
    }

    #[test]
    fn stays_quiet_below_the_same_host_threshold() {
        let (now, _) = clock();
        let tracker = EgressAnomalyTracker::new(now);
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD - 1 {
            assert_eq!(tracker.record_egress("10.0.0.1", "exfil.example.com"), []);
        }
    }

    #[test]
    fn fires_a_burst_the_moment_the_same_host_is_called_threshold_times_in_the_window() {
        let (now, _) = clock();
        let tracker = EgressAnomalyTracker::new(now);
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD - 1 {
            tracker.record_egress("10.0.0.1", "exfil.example.com");
        }
        assert_eq!(
            tracker.record_egress("10.0.0.1", "exfil.example.com"),
            [burst("exfil.example.com")]
        );
    }

    #[test]
    fn does_not_re_fire_on_every_call_beyond_the_threshold_within_the_same_window() {
        let tracker = fixed();
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD + 3 {
            tracker.record_egress("10.0.0.1", "exfil.example.com");
        }
        assert_eq!(bursts(&tracker.record_egress("10.0.0.1", "exfil.example.com")), 0);
    }

    #[test]
    fn resets_the_counter_after_the_window_expires_and_fires_again_on_a_new_burst() {
        let (now, time) = clock();
        let tracker = EgressAnomalyTracker::new(now);
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD {
            tracker.record_egress("10.0.0.1", "exfil.example.com");
        }
        time.fetch_add(60_001, Ordering::SeqCst);
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD - 1 {
            assert_eq!(tracker.record_egress("10.0.0.1", "exfil.example.com"), []);
        }
        assert_eq!(bursts(&tracker.record_egress("10.0.0.1", "exfil.example.com")), 1);
    }

    #[test]
    fn activity_exactly_at_the_window_edge_still_counts() {
        let (now, time) = clock();
        let tracker = EgressAnomalyTracker::new(now);
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD - 1 {
            tracker.record_egress("10.0.0.1", "exfil.example.com");
        }
        time.fetch_add(60_000, Ordering::SeqCst);
        assert_eq!(bursts(&tracker.record_egress("10.0.0.1", "exfil.example.com")), 1);
    }

    #[test]
    fn fires_a_new_host_flood_when_distinct_hosts_reach_the_threshold_in_the_window() {
        let tracker = fixed();
        let mut anomalies = Vec::new();
        for i in 0..EGRESS_DISTINCT_HOST_THRESHOLD {
            anomalies = tracker.record_egress("10.0.0.1", &format!("host-{i}.example.com"));
        }
        assert_eq!(
            anomalies,
            [EgressAnomaly {
                kind: EgressAnomalyKind::NewHostFlood,
                host: None,
                count: EGRESS_DISTINCT_HOST_THRESHOLD,
            }]
        );
    }

    #[test]
    fn does_not_fire_twice_while_the_window_holds_the_same_host_set() {
        let tracker = fixed();
        for i in 0..EGRESS_DISTINCT_HOST_THRESHOLD + 2 {
            tracker.record_egress("10.0.0.1", &format!("host-{i}.example.com"));
        }
        let anomalies = tracker.record_egress("10.0.0.1", "another.example.com");
        assert!(anomalies.iter().all(|a| a.kind != EgressAnomalyKind::NewHostFlood));
    }

    #[test]
    fn tracks_source_ips_independently() {
        let tracker = fixed();
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD - 1 {
            tracker.record_egress("10.0.0.1", "exfil.example.com");
        }
        assert_eq!(tracker.record_egress("10.0.0.2", "exfil.example.com"), []);
        assert_eq!(bursts(&tracker.record_egress("10.0.0.1", "exfil.example.com")), 1);
    }

    #[test]
    fn evicts_the_least_recently_active_session_beyond_the_cap() {
        let tracker = fixed();
        for _ in 0..EGRESS_SAME_HOST_THRESHOLD - 1 {
            tracker.record_egress("victim", "exfil.example.com");
        }
        for i in 0..MAX_SESSIONS {
            tracker.record_egress(&format!("10.1.{}.{}", i / 256, i % 256), "a.example.com");
        }
        // The victim's history was evicted, so one more call starts a fresh count.
        assert_eq!(tracker.record_egress("victim", "exfil.example.com"), []);
        let sessions = tracker.sessions.lock().unwrap();
        assert_eq!(sessions.by_ip.len(), MAX_SESSIONS);
    }
}

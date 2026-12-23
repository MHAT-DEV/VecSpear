//! Bounded, local-only connectivity observability.
//!
//! The recorder keeps aggregate counters, a bounded ring of typed events and
//! bounded latency samples. It never stores IP addresses, application payload
//! bytes or key material, and it never transmits anything: a snapshot is
//! returned to the caller, who decides whether to export it.
//!
//! Percentiles are computed over the retained sample window. When more
//! observations arrive than the window holds, the newest are kept and the
//! summary says how many observations were seen in total.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::nat::{NatFiltering, NatMapping};

/// Default number of retained events.
pub const DEFAULT_EVENT_CAPACITY: usize = 256;
/// Smallest accepted event capacity.
pub const MIN_EVENT_CAPACITY: usize = 16;
/// Largest accepted event capacity.
pub const MAX_EVENT_CAPACITY: usize = 4096;
/// Default number of retained latency samples per metric.
pub const DEFAULT_LATENCY_SAMPLES: usize = 256;
/// Smallest accepted latency sample capacity.
pub const MIN_LATENCY_SAMPLES: usize = 16;
/// Largest accepted latency sample capacity.
pub const MAX_LATENCY_SAMPLES: usize = 2048;

/// Recorder retention settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObservabilityConfig {
    /// Retained events. Older events are dropped and counted.
    pub event_capacity: usize,
    /// Retained latency samples per metric.
    pub latency_sample_capacity: usize,
}

impl Default for ObservabilityConfig {
    fn default() -> Self {
        Self {
            event_capacity: DEFAULT_EVENT_CAPACITY,
            latency_sample_capacity: DEFAULT_LATENCY_SAMPLES,
        }
    }
}

impl ObservabilityConfig {
    /// Reject zero, tiny or unbounded retention.
    pub fn validate(&self) -> Result<(), ObservabilityError> {
        if !(MIN_EVENT_CAPACITY..=MAX_EVENT_CAPACITY).contains(&self.event_capacity) {
            return Err(ObservabilityError::BadConfig(
                "event capacity out of bounds",
            ));
        }
        if !(MIN_LATENCY_SAMPLES..=MAX_LATENCY_SAMPLES).contains(&self.latency_sample_capacity) {
            return Err(ObservabilityError::BadConfig(
                "latency sample capacity out of bounds",
            ));
        }
        Ok(())
    }
}

/// Recorder configuration or snapshot encoding failure.
#[derive(Debug, thiserror::Error)]
pub enum ObservabilityError {
    /// The retention settings are unusable or unbounded.
    #[error("invalid observability configuration: {0}")]
    BadConfig(&'static str),
    /// The snapshot could not be serialized.
    #[error("snapshot encoding failed: {0}")]
    Encode(String),
}

/// Address family label. No address is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AddressFamily {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl AddressFamily {
    /// Family of `addr`, without keeping the address.
    pub fn of(addr: SocketAddr) -> Self {
        if addr.is_ipv4() {
            Self::Ipv4
        } else {
            Self::Ipv6
        }
    }

    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ipv4 => "ipv4",
            Self::Ipv6 => "ipv6",
        }
    }
}

/// Selected transport label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TransportKind {
    /// Direct QUIC.
    Quic,
}

impl TransportKind {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Quic => "quic",
        }
    }
}

/// Coarse failure class. It never carries an address or an error string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureClass {
    /// A bounded deadline expired.
    Timeout,
    /// No path answered.
    Unreachable,
    /// A peer or server rejected the attempt.
    Rejected,
    /// Authentication or identity binding failed.
    Identity,
    /// Local revocation policy refused the peer.
    Revoked,
    /// No usable candidate existed.
    NoCandidates,
    /// NAT or firewall policy prevented a path.
    NatRestriction,
    /// A bounded local resource (queue, channel, permit) was exhausted.
    Resource,
    /// A packet or frame was malformed.
    Malformed,
    /// The caller cancelled.
    Cancelled,
    /// Anything else.
    Other,
}

impl FailureClass {
    /// Every class, in index order.
    pub const ALL: [Self; 11] = [
        Self::Timeout,
        Self::Unreachable,
        Self::Rejected,
        Self::Identity,
        Self::Revoked,
        Self::NoCandidates,
        Self::NatRestriction,
        Self::Resource,
        Self::Malformed,
        Self::Cancelled,
        Self::Other,
    ];

    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Unreachable => "unreachable",
            Self::Rejected => "rejected",
            Self::Identity => "identity",
            Self::Revoked => "revoked",
            Self::NoCandidates => "no-candidates",
            Self::NatRestriction => "nat-restriction",
            Self::Resource => "resource",
            Self::Malformed => "malformed",
            Self::Cancelled => "cancelled",
            Self::Other => "other",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|class| *class == self)
            .unwrap_or(Self::ALL.len() - 1)
    }
}

/// Coarse NAT discovery result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum NatDiscoveryClass {
    /// At least one behavior was measured.
    Known,
    /// The tests ran but could not decide.
    Inconclusive,
    /// The server lacked a required capability.
    Unsupported,
    /// The probes failed.
    Failed,
}

impl NatDiscoveryClass {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Known => "known",
            Self::Inconclusive => "inconclusive",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
        }
    }
}

/// Recovery result label.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecoveryOutcome {
    /// The path recovered.
    Succeeded,
    /// Recovery failed but the session stayed bounded.
    Failed,
    /// A fresh direct connection is required.
    ReconnectRequired,
}

impl RecoveryOutcome {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::ReconnectRequired => "reconnect-required",
        }
    }
}

/// One typed connectivity event.
///
/// Variants carry labels and counts only. There is deliberately no address,
/// payload or error-string field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectivityEvent {
    /// One STUN query finished.
    StunQuery {
        /// Query duration.
        duration_ms: u64,
        /// Whether a valid response arrived.
        success: bool,
        /// Socket address family.
        family: AddressFamily,
    },
    /// One NAT discovery run finished.
    NatDiscovery {
        /// Coarse result.
        class: NatDiscoveryClass,
        /// Mapping behavior, when measured.
        mapping: Option<NatMapping>,
        /// Filtering behavior, when measured.
        filtering: Option<NatFiltering>,
    },
    /// Candidates were gathered and validated.
    CandidatesGathered {
        /// Host candidates.
        host: u16,
        /// Server-reflexive candidates.
        server_reflexive: u16,
        /// Accepted after policy and deduplication.
        accepted: u16,
        /// Rejected or dropped by bounds.
        rejected: u16,
    },
    /// One hole punch finished.
    PunchFinished {
        /// Punch duration.
        duration_ms: u64,
        /// Whether a path completed.
        success: bool,
        /// Selected peer address family, when a path completed.
        family: Option<AddressFamily>,
        /// Whether a server-reflexive candidate existed.
        had_server_reflexive: bool,
        /// Whether a NAT profile was available.
        had_nat_profile: bool,
    },
    /// One QUIC connection attempt finished.
    ConnectionFinished {
        /// Connection and authentication duration.
        duration_ms: u64,
        /// Whether the session was established.
        success: bool,
        /// Socket address family.
        family: AddressFamily,
        /// Selected transport.
        transport: TransportKind,
    },
    /// One failure was classified.
    FailureClassified(FailureClass),
    /// One path recovery attempt finished.
    RecoveryFinished {
        /// Attempt duration.
        duration_ms: u64,
        /// Result label.
        outcome: RecoveryOutcome,
    },
    /// Probe traffic counters.
    ProbeTraffic {
        /// Datagrams sent.
        packets_sent: u64,
        /// Datagrams received.
        packets_received: u64,
        /// Bytes sent.
        bytes_sent: u64,
        /// Bytes received.
        bytes_received: u64,
    },
}

impl ConnectivityEvent {
    /// Stable lowercase kind label.
    pub fn kind_label(&self) -> &'static str {
        match self {
            Self::StunQuery { .. } => "stun-query",
            Self::NatDiscovery { .. } => "nat-discovery",
            Self::CandidatesGathered { .. } => "candidates-gathered",
            Self::PunchFinished { .. } => "punch-finished",
            Self::ConnectionFinished { .. } => "connection-finished",
            Self::FailureClassified(_) => "failure-classified",
            Self::RecoveryFinished { .. } => "recovery-finished",
            Self::ProbeTraffic { .. } => "probe-traffic",
        }
    }
}

/// One retained event with a monotonic timestamp.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    /// Milliseconds since the recorder started.
    pub at_ms: u64,
    /// Event.
    pub event: ConnectivityEvent,
}

/// Bounded latency summary.
///
/// `observations` counts every recorded duration; `retained` is the sample
/// window the percentiles were computed from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySummary {
    /// Total observations.
    pub observations: u64,
    /// Retained samples used for percentiles.
    pub retained: u32,
    /// Median, nearest rank.
    pub p50_us: u64,
    /// 95th percentile, nearest rank.
    pub p95_us: u64,
    /// 99th percentile, nearest rank.
    pub p99_us: u64,
    /// Largest retained sample.
    pub max_us: u64,
    /// Mean of retained samples.
    pub mean_us: u64,
}

/// Bounded latency sample window with nearest-rank summaries.
///
/// The window keeps at most its capacity of the newest samples. `summary`
/// reports the total observation count separately, so a wrapped window is
/// never mistaken for the full history.
#[derive(Debug)]
pub struct LatencyWindow {
    capacity: usize,
    samples: VecDeque<u32>,
    observations: u64,
}

impl LatencyWindow {
    /// Create a window. A zero capacity is treated as one.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            samples: VecDeque::new(),
            observations: 0,
        }
    }

    /// Record one duration, evicting the oldest sample when full.
    pub fn record(&mut self, duration: Duration) {
        let micros = duration.as_micros().min(u128::from(u32::MAX)) as u32;
        self.observations = self.observations.saturating_add(1);
        if self.samples.len() == self.capacity {
            self.samples.pop_front();
        }
        self.samples.push_back(micros);
    }

    /// Summarize the retained window.
    pub fn summary(&self) -> LatencySummary {
        let mut sorted: Vec<u32> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        let retained = sorted.len() as u32;
        let percentile = |p: u32| -> u64 {
            if sorted.is_empty() {
                return 0;
            }
            let rank = ((u64::from(p) * sorted.len() as u64).div_ceil(100)).max(1) - 1;
            let index = (rank as usize).min(sorted.len() - 1);
            u64::from(sorted[index])
        };
        let mean = if sorted.is_empty() {
            0
        } else {
            let sum: u64 = sorted.iter().map(|value| u64::from(*value)).sum();
            sum / sorted.len() as u64
        };
        LatencySummary {
            observations: self.observations,
            retained,
            p50_us: percentile(50),
            p95_us: percentile(95),
            p99_us: percentile(99),
            max_us: sorted.last().map(|value| u64::from(*value)).unwrap_or(0),
            mean_us: mean,
        }
    }
}

/// Attempt and success counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuccessStats {
    /// Attempts.
    pub attempts: u64,
    /// Successes.
    pub successes: u64,
}

impl SuccessStats {
    /// Per-mille success rate, or `None` without attempts.
    pub fn success_permille(self) -> Option<u32> {
        self.successes
            .saturating_mul(1000)
            .checked_div(self.attempts)
            .map(|value| value as u32)
    }

    fn record(&mut self, success: bool) {
        self.attempts = self.attempts.saturating_add(1);
        if success {
            self.successes = self.successes.saturating_add(1);
        }
    }
}

/// STUN query statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StunStats {
    /// Queries finished.
    pub queries: u64,
    /// Valid responses.
    pub successes: u64,
    /// Failed queries.
    pub failures: u64,
    /// Sum of all query durations.
    pub total_duration_ms: u64,
    /// Bounded latency summary.
    pub duration: LatencySummary,
}

/// NAT discovery statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NatStats {
    /// Runs finished.
    pub discoveries: u64,
    /// Runs with a measured mapping behavior.
    pub known_mapping: u64,
    /// Runs with a measured filtering behavior.
    pub known_filtering: u64,
    /// Runs that could not decide.
    pub inconclusive: u64,
    /// Runs blocked by a server capability.
    pub unsupported: u64,
    /// Runs where probes failed.
    pub failed: u64,
}

/// Candidate counters. Addresses are never stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateStats {
    /// Host candidates.
    pub host: u64,
    /// Server-reflexive candidates.
    pub server_reflexive: u64,
    /// Accepted candidates.
    pub accepted: u64,
    /// Rejected or bounded-out candidates.
    pub rejected: u64,
}

/// Per-family attempt counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FamilyStats {
    /// IPv4 attempts.
    pub ipv4: SuccessStats,
    /// IPv6 attempts.
    pub ipv6: SuccessStats,
}

impl FamilyStats {
    fn record(&mut self, family: AddressFamily, success: bool) {
        match family {
            AddressFamily::Ipv4 => self.ipv4.record(success),
            AddressFamily::Ipv6 => self.ipv6.record(success),
        }
    }
}

/// Hole-punch statistics.
///
/// `unconditional` counts every attempt. `with_server_reflexive` and
/// `with_nat_profile` count only attempts that had that input, so a higher rate
/// there is conditional, not a general improvement.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchStats {
    /// Every punch attempt.
    pub unconditional: SuccessStats,
    /// Attempts with at least one server-reflexive candidate.
    pub with_server_reflexive: SuccessStats,
    /// Attempts with a NAT profile.
    pub with_nat_profile: SuccessStats,
    /// Bounded duration summary.
    pub duration: LatencySummary,
    /// Outcomes by selected family. A failed punch with no selected family is
    /// counted only in `unconditional`.
    pub family: FamilyStats,
    /// Counts per failure class.
    pub failure_classes: Vec<FailureCount>,
}

/// One failure-class count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureCount {
    /// Class.
    pub class: FailureClass,
    /// Count.
    pub count: u64,
}

/// QUIC connection statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionStats {
    /// Connection attempts.
    pub attempts: u64,
    /// Established sessions.
    pub successes: u64,
    /// Failed attempts.
    pub failures: u64,
    /// Bounded duration summary.
    pub duration: LatencySummary,
    /// IPv4/IPv6 split.
    pub family: FamilyStats,
    /// Direct QUIC attempts.
    pub quic: SuccessStats,
}

/// Path recovery statistics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStats {
    /// Recovery attempts.
    pub attempts: u64,
    /// Recovered paths.
    pub successes: u64,
    /// Failed attempts that stayed bounded.
    pub failures: u64,
    /// Attempts that require a fresh direct connection.
    pub reconnect_required: u64,
    /// Bounded duration summary.
    pub duration: LatencySummary,
}

/// Probe traffic counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeStats {
    /// Datagrams sent.
    pub packets_sent: u64,
    /// Datagrams received.
    pub packets_received: u64,
    /// Bytes sent.
    pub bytes_sent: u64,
    /// Bytes received.
    pub bytes_received: u64,
}

/// Exportable diagnostic snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectivitySnapshot {
    /// Milliseconds since the recorder started (or the last reset).
    pub uptime_ms: u64,
    /// Events recorded, including dropped ones.
    pub events_recorded: u64,
    /// Events retained.
    pub events_retained: u32,
    /// Oldest events dropped by the ring.
    pub events_dropped: u64,
    /// STUN statistics.
    pub stun: StunStats,
    /// NAT discovery statistics.
    pub nat: NatStats,
    /// Candidate statistics.
    pub candidates: CandidateStats,
    /// Punch statistics.
    pub punch: PunchStats,
    /// Connection statistics.
    pub connections: ConnectionStats,
    /// Recovery statistics.
    pub recovery: RecoveryStats,
    /// Probe traffic.
    pub probes: ProbeStats,
    /// Failure counts, one entry per class that occurred.
    pub failures: Vec<FailureCount>,
    /// Retained events, oldest first.
    pub recent_events: Vec<EventRecord>,
}

impl ConnectivitySnapshot {
    /// Serialize this snapshot as CBOR.
    pub fn to_cbor(&self) -> Result<Vec<u8>, ObservabilityError> {
        let mut bytes = Vec::new();
        ciborium::into_writer(self, &mut bytes)
            .map_err(|error| ObservabilityError::Encode(error.to_string()))?;
        Ok(bytes)
    }

    /// Failure count for one class.
    pub fn failure_count(&self, class: FailureClass) -> u64 {
        self.failures
            .iter()
            .find(|count| count.class == class)
            .map(|count| count.count)
            .unwrap_or(0)
    }
}

fn permille(value: Option<u32>) -> String {
    value.map_or_else(|| "n/a".to_string(), |value| format!("{value}/1000"))
}

impl std::fmt::Display for ConnectivitySnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "connectivity: uptime={}ms events={} retained={} dropped={}",
            self.uptime_ms, self.events_recorded, self.events_retained, self.events_dropped
        )?;
        writeln!(
            f,
            "  stun: queries={} ok={} failed={} p50={}us p95={}us p99={}us",
            self.stun.queries,
            self.stun.successes,
            self.stun.failures,
            self.stun.duration.p50_us,
            self.stun.duration.p95_us,
            self.stun.duration.p99_us
        )?;
        writeln!(
            f,
            "  nat: runs={} mapping={} filtering={} inconclusive={} unsupported={} failed={}",
            self.nat.discoveries,
            self.nat.known_mapping,
            self.nat.known_filtering,
            self.nat.inconclusive,
            self.nat.unsupported,
            self.nat.failed
        )?;
        writeln!(
            f,
            "  candidates: host={} srflx={} accepted={} rejected={}",
            self.candidates.host,
            self.candidates.server_reflexive,
            self.candidates.accepted,
            self.candidates.rejected
        )?;
        writeln!(
            f,
            "  punch: attempts={} success={} permille={} with-srflx={} permille={} with-nat-profile={} permille={} p50={}us p95={}us p99={}us",
            self.punch.unconditional.attempts,
            self.punch.unconditional.successes,
            permille(self.punch.unconditional.success_permille()),
            self.punch.with_server_reflexive.attempts,
            permille(self.punch.with_server_reflexive.success_permille()),
            self.punch.with_nat_profile.attempts,
            permille(self.punch.with_nat_profile.success_permille()),
            self.punch.duration.p50_us,
            self.punch.duration.p95_us,
            self.punch.duration.p99_us
        )?;
        writeln!(
            f,
            "  connections: attempts={} ok={} failed={} quic={} p50={}us p95={}us p99={}us",
            self.connections.attempts,
            self.connections.successes,
            self.connections.failures,
            self.connections.quic.attempts,
            self.connections.duration.p50_us,
            self.connections.duration.p95_us,
            self.connections.duration.p99_us
        )?;
        writeln!(
            f,
            "  recovery: attempts={} ok={} failed={} reconnect-required={}",
            self.recovery.attempts,
            self.recovery.successes,
            self.recovery.failures,
            self.recovery.reconnect_required
        )?;
        writeln!(
            f,
            "  probes: packets-sent={} packets-received={} bytes-sent={} bytes-received={}",
            self.probes.packets_sent,
            self.probes.packets_received,
            self.probes.bytes_sent,
            self.probes.bytes_received
        )?;
        write!(f, "  failures:")?;
        if self.failures.is_empty() {
            write!(f, " none")?;
        } else {
            for count in &self.failures {
                write!(f, " {}={}", count.class.as_str(), count.count)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct MetricsInner {
    events: VecDeque<EventRecord>,
    events_recorded: u64,
    events_dropped: u64,
    stun: StunStats,
    nat: NatStats,
    candidates: CandidateStats,
    punch: PunchStats,
    connections: ConnectionStats,
    recovery: RecoveryStats,
    probes: ProbeStats,
    failures: [u64; FailureClass::ALL.len()],
    stun_duration: LatencyWindow,
    punch_duration: LatencyWindow,
    connection_duration: LatencyWindow,
    recovery_duration: LatencyWindow,
}

/// Thread-safe bounded connectivity recorder.
///
/// It performs no I/O and sends nothing. Recording is O(1) apart from latency
/// percentile computation, which happens only when a snapshot is requested.
#[derive(Debug)]
pub struct ConnectivityMetrics {
    config: ObservabilityConfig,
    started: Mutex<Instant>,
    inner: Mutex<MetricsInner>,
}

impl ConnectivityMetrics {
    /// Build a recorder.
    pub fn new(config: ObservabilityConfig) -> Result<Self, ObservabilityError> {
        config.validate()?;
        let mut punch_failure_classes = Vec::new();
        for class in FailureClass::ALL {
            punch_failure_classes.push(FailureCount { class, count: 0 });
        }
        let inner = MetricsInner {
            events: VecDeque::new(),
            events_recorded: 0,
            events_dropped: 0,
            stun: StunStats::default(),
            nat: NatStats::default(),
            candidates: CandidateStats::default(),
            punch: PunchStats {
                failure_classes: punch_failure_classes,
                ..PunchStats::default()
            },
            connections: ConnectionStats::default(),
            recovery: RecoveryStats::default(),
            probes: ProbeStats::default(),
            failures: [0; FailureClass::ALL.len()],
            stun_duration: LatencyWindow::new(config.latency_sample_capacity),
            punch_duration: LatencyWindow::new(config.latency_sample_capacity),
            connection_duration: LatencyWindow::new(config.latency_sample_capacity),
            recovery_duration: LatencyWindow::new(config.latency_sample_capacity),
        };
        Ok(Self {
            config,
            started: Mutex::new(Instant::now()),
            inner: Mutex::new(inner),
        })
    }

    /// A recorder with default retention.
    pub fn with_defaults() -> Self {
        Self::new(ObservabilityConfig::default()).expect("default configuration is valid")
    }

    /// Retention settings.
    pub fn config(&self) -> ObservabilityConfig {
        self.config
    }

    /// Record one event.
    pub fn record(&self, event: ConnectivityEvent) {
        let started = self.started();
        let at_ms = started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64;
        let mut inner = self.lock();
        inner.events_recorded = inner.events_recorded.saturating_add(1);
        if inner.events.len() == self.config.event_capacity {
            inner.events.pop_front();
            inner.events_dropped = inner.events_dropped.saturating_add(1);
        }
        inner.events.push_back(EventRecord { at_ms, event });
        inner.apply(event);
    }

    /// Take a bounded snapshot.
    pub fn snapshot(&self) -> ConnectivitySnapshot {
        let started = self.started();
        let inner = self.lock();
        let mut punch = inner.punch.clone();
        for (slot, class) in punch.failure_classes.iter_mut().zip(FailureClass::ALL) {
            slot.count = inner.failures[class.index()];
        }
        let punch_failures = punch
            .failure_classes
            .iter()
            .copied()
            .filter(|count| count.count > 0)
            .collect();
        punch.failure_classes = punch_failures;
        let failures = FailureClass::ALL
            .into_iter()
            .filter_map(|class| {
                let count = inner.failures[class.index()];
                (count > 0).then_some(FailureCount { class, count })
            })
            .collect();
        ConnectivitySnapshot {
            uptime_ms: started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
            events_recorded: inner.events_recorded,
            events_retained: inner.events.len().min(u32::MAX as usize) as u32,
            events_dropped: inner.events_dropped,
            stun: StunStats {
                duration: inner.stun_duration.summary(),
                ..inner.stun.clone()
            },
            nat: inner.nat.clone(),
            candidates: inner.candidates,
            punch: PunchStats {
                duration: inner.punch_duration.summary(),
                ..punch
            },
            connections: ConnectionStats {
                duration: inner.connection_duration.summary(),
                ..inner.connections.clone()
            },
            recovery: RecoveryStats {
                duration: inner.recovery_duration.summary(),
                ..inner.recovery.clone()
            },
            probes: inner.probes,
            failures,
            recent_events: inner.events.iter().copied().collect(),
        }
    }

    /// Encode a snapshot as CBOR.
    pub fn encode_snapshot(&self) -> Result<Vec<u8>, ObservabilityError> {
        self.snapshot().to_cbor()
    }

    /// Clear counters, events and the uptime origin.
    pub fn reset(&self) {
        *self.started() = Instant::now();
        let mut inner = self.lock();
        inner.events.clear();
        inner.events_recorded = 0;
        inner.events_dropped = 0;
        inner.stun = StunStats::default();
        inner.nat = NatStats::default();
        inner.candidates = CandidateStats::default();
        inner.punch = PunchStats {
            failure_classes: FailureClass::ALL
                .into_iter()
                .map(|class| FailureCount { class, count: 0 })
                .collect(),
            ..PunchStats::default()
        };
        inner.connections = ConnectionStats::default();
        inner.recovery = RecoveryStats::default();
        inner.probes = ProbeStats::default();
        inner.failures = [0; FailureClass::ALL.len()];
        inner.stun_duration = LatencyWindow::new(self.config.latency_sample_capacity);
        inner.punch_duration = LatencyWindow::new(self.config.latency_sample_capacity);
        inner.connection_duration = LatencyWindow::new(self.config.latency_sample_capacity);
        inner.recovery_duration = LatencyWindow::new(self.config.latency_sample_capacity);
    }

    fn started(&self) -> MutexGuard<'_, Instant> {
        self.started
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock(&self) -> MutexGuard<'_, MetricsInner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl MetricsInner {
    fn apply(&mut self, event: ConnectivityEvent) {
        match event {
            ConnectivityEvent::StunQuery {
                duration_ms,
                success,
                ..
            } => {
                self.stun.queries = self.stun.queries.saturating_add(1);
                if success {
                    self.stun.successes = self.stun.successes.saturating_add(1);
                } else {
                    self.stun.failures = self.stun.failures.saturating_add(1);
                }
                self.stun.total_duration_ms =
                    self.stun.total_duration_ms.saturating_add(duration_ms);
                self.stun_duration
                    .record(Duration::from_millis(duration_ms));
            }
            ConnectivityEvent::NatDiscovery {
                class,
                mapping,
                filtering,
            } => {
                self.nat.discoveries = self.nat.discoveries.saturating_add(1);
                if mapping.is_some() {
                    self.nat.known_mapping = self.nat.known_mapping.saturating_add(1);
                }
                if filtering.is_some() {
                    self.nat.known_filtering = self.nat.known_filtering.saturating_add(1);
                }
                match class {
                    NatDiscoveryClass::Known => {}
                    NatDiscoveryClass::Inconclusive => {
                        self.nat.inconclusive = self.nat.inconclusive.saturating_add(1);
                    }
                    NatDiscoveryClass::Unsupported => {
                        self.nat.unsupported = self.nat.unsupported.saturating_add(1);
                    }
                    NatDiscoveryClass::Failed => {
                        self.nat.failed = self.nat.failed.saturating_add(1);
                    }
                }
            }
            ConnectivityEvent::CandidatesGathered {
                host,
                server_reflexive,
                accepted,
                rejected,
            } => {
                self.candidates.host = self.candidates.host.saturating_add(u64::from(host));
                self.candidates.server_reflexive = self
                    .candidates
                    .server_reflexive
                    .saturating_add(u64::from(server_reflexive));
                self.candidates.accepted =
                    self.candidates.accepted.saturating_add(u64::from(accepted));
                self.candidates.rejected =
                    self.candidates.rejected.saturating_add(u64::from(rejected));
            }
            ConnectivityEvent::PunchFinished {
                duration_ms,
                success,
                family,
                had_server_reflexive,
                had_nat_profile,
            } => {
                self.punch.unconditional.record(success);
                if had_server_reflexive {
                    self.punch.with_server_reflexive.record(success);
                }
                if had_nat_profile {
                    self.punch.with_nat_profile.record(success);
                }
                self.punch_duration
                    .record(Duration::from_millis(duration_ms));
                if let Some(family) = family {
                    self.punch.family.record(family, success);
                }
            }
            ConnectivityEvent::ConnectionFinished {
                duration_ms,
                success,
                family,
                transport,
            } => {
                self.connections.attempts = self.connections.attempts.saturating_add(1);
                if success {
                    self.connections.successes = self.connections.successes.saturating_add(1);
                } else {
                    self.connections.failures = self.connections.failures.saturating_add(1);
                }
                self.connections.family.record(family, success);
                match transport {
                    TransportKind::Quic => self.connections.quic.record(success),
                }
                self.connection_duration
                    .record(Duration::from_millis(duration_ms));
            }
            ConnectivityEvent::FailureClassified(class) => {
                let slot = &mut self.failures[class.index()];
                *slot = slot.saturating_add(1);
            }
            ConnectivityEvent::RecoveryFinished {
                duration_ms,
                outcome,
            } => {
                self.recovery.attempts = self.recovery.attempts.saturating_add(1);
                match outcome {
                    RecoveryOutcome::Succeeded => {
                        self.recovery.successes = self.recovery.successes.saturating_add(1);
                    }
                    RecoveryOutcome::Failed => {
                        self.recovery.failures = self.recovery.failures.saturating_add(1);
                    }
                    RecoveryOutcome::ReconnectRequired => {
                        self.recovery.reconnect_required =
                            self.recovery.reconnect_required.saturating_add(1);
                    }
                }
                self.recovery_duration
                    .record(Duration::from_millis(duration_ms));
            }
            ConnectivityEvent::ProbeTraffic {
                packets_sent,
                packets_received,
                bytes_sent,
                bytes_received,
            } => {
                self.probes.packets_sent = self.probes.packets_sent.saturating_add(packets_sent);
                self.probes.packets_received = self
                    .probes
                    .packets_received
                    .saturating_add(packets_received);
                self.probes.bytes_sent = self.probes.bytes_sent.saturating_add(bytes_sent);
                self.probes.bytes_received =
                    self.probes.bytes_received.saturating_add(bytes_received);
            }
        }
    }
}

/// Family counters are also reachable as an indexed slot.
#[cfg(test)]
mod tests {
    use super::*;

    fn metrics(capacity: usize, latency: usize) -> ConnectivityMetrics {
        ConnectivityMetrics::new(ObservabilityConfig {
            event_capacity: capacity,
            latency_sample_capacity: latency,
        })
        .unwrap()
    }

    #[test]
    fn configuration_bounds_are_enforced() {
        assert!(ObservabilityConfig::default().validate().is_ok());
        assert!(ObservabilityConfig {
            event_capacity: MIN_EVENT_CAPACITY - 1,
            ..ObservabilityConfig::default()
        }
        .validate()
        .is_err());
        assert!(ObservabilityConfig {
            event_capacity: MAX_EVENT_CAPACITY + 1,
            ..ObservabilityConfig::default()
        }
        .validate()
        .is_err());
        assert!(ObservabilityConfig {
            latency_sample_capacity: 0,
            ..ObservabilityConfig::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn events_are_bounded_and_dropped_events_are_counted() {
        let metrics = metrics(MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES);
        for index in 0..MIN_EVENT_CAPACITY + 5 {
            metrics.record(ConnectivityEvent::StunQuery {
                duration_ms: index as u64,
                success: true,
                family: AddressFamily::Ipv4,
            });
        }
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.events_recorded, (MIN_EVENT_CAPACITY + 5) as u64);
        assert_eq!(snapshot.events_retained, MIN_EVENT_CAPACITY as u32);
        assert_eq!(snapshot.events_dropped, 5);
        assert_eq!(snapshot.stun.queries, (MIN_EVENT_CAPACITY + 5) as u64);
        assert_eq!(snapshot.stun.successes, (MIN_EVENT_CAPACITY + 5) as u64);
        assert_eq!(snapshot.recent_events.len(), MIN_EVENT_CAPACITY);
        // The oldest five were dropped, so the ring starts at duration 5.
        match snapshot.recent_events[0].event {
            ConnectivityEvent::StunQuery { duration_ms, .. } => assert_eq!(duration_ms, 5),
            other => panic!("unexpected event: {other:?}"),
        }
    }

    #[test]
    fn percentiles_use_nearest_rank() {
        let metrics = metrics(MIN_EVENT_CAPACITY, 256);
        for millis in 1..=100 {
            metrics.record(ConnectivityEvent::StunQuery {
                duration_ms: millis,
                success: true,
                family: AddressFamily::Ipv4,
            });
        }
        let summary = metrics.snapshot().stun.duration;
        assert_eq!(summary.observations, 100);
        assert_eq!(summary.retained, 100);
        assert_eq!(summary.p50_us, 50_000);
        assert_eq!(summary.p95_us, 95_000);
        assert_eq!(summary.p99_us, 99_000);
        assert_eq!(summary.max_us, 100_000);
        assert_eq!(summary.mean_us, 50_500);
    }

    #[test]
    fn percentiles_are_windowed_when_samples_exceed_capacity() {
        let metrics = metrics(MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES);
        for millis in 1..=100 {
            metrics.record(ConnectivityEvent::StunQuery {
                duration_ms: millis,
                success: true,
                family: AddressFamily::Ipv4,
            });
        }
        let summary = metrics.snapshot().stun.duration;
        assert_eq!(summary.observations, 100);
        assert_eq!(summary.retained, MIN_LATENCY_SAMPLES as u32);
        // Only 85..=100 remain.
        assert_eq!(summary.p50_us, 92_000);
        assert_eq!(summary.max_us, 100_000);
    }

    #[test]
    fn conditional_success_is_separate_from_unconditional() {
        let metrics = metrics(MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES);
        let punch =
            |success, had_server_reflexive, had_nat_profile| ConnectivityEvent::PunchFinished {
                duration_ms: 5,
                success,
                family: success.then_some(AddressFamily::Ipv4),
                had_server_reflexive,
                had_nat_profile,
            };
        metrics.record(punch(true, true, false));
        metrics.record(punch(false, true, false));
        metrics.record(punch(true, false, false));
        let stats = metrics.snapshot().punch;
        assert_eq!(stats.unconditional.attempts, 3);
        assert_eq!(stats.unconditional.successes, 2);
        assert_eq!(stats.unconditional.success_permille(), Some(666));
        assert_eq!(stats.with_server_reflexive.attempts, 2);
        assert_eq!(stats.with_server_reflexive.successes, 1);
        assert_eq!(stats.with_server_reflexive.success_permille(), Some(500));
        assert_eq!(stats.with_nat_profile.attempts, 0);
        assert_eq!(stats.with_nat_profile.success_permille(), None);
        assert_eq!(stats.family.ipv4.attempts, 2);
    }

    #[test]
    fn failure_classes_are_counted_once_each() {
        let metrics = metrics(MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES);
        metrics.record(ConnectivityEvent::FailureClassified(FailureClass::Timeout));
        metrics.record(ConnectivityEvent::FailureClassified(FailureClass::Timeout));
        metrics.record(ConnectivityEvent::FailureClassified(
            FailureClass::NatRestriction,
        ));
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.failure_count(FailureClass::Timeout), 2);
        assert_eq!(snapshot.failure_count(FailureClass::NatRestriction), 1);
        assert_eq!(snapshot.failure_count(FailureClass::Identity), 0);
        assert_eq!(snapshot.failures.len(), 2);
    }

    #[test]
    fn probe_and_recovery_counters_saturate_and_aggregate() {
        let metrics = metrics(MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES);
        metrics.record(ConnectivityEvent::ProbeTraffic {
            packets_sent: 3,
            packets_received: 2,
            bytes_sent: 300,
            bytes_received: 200,
        });
        metrics.record(ConnectivityEvent::ProbeTraffic {
            packets_sent: 1,
            packets_received: 1,
            bytes_sent: 100,
            bytes_received: 100,
        });
        metrics.record(ConnectivityEvent::RecoveryFinished {
            duration_ms: 7,
            outcome: RecoveryOutcome::ReconnectRequired,
        });
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.probes.packets_sent, 4);
        assert_eq!(snapshot.probes.bytes_received, 300);
        assert_eq!(snapshot.recovery.attempts, 1);
        assert_eq!(snapshot.recovery.reconnect_required, 1);
        assert_eq!(snapshot.recovery.duration.p50_us, 7_000);
    }

    #[test]
    fn snapshot_is_cbor_roundtrippable() {
        let metrics = metrics(MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES);
        metrics.record(ConnectivityEvent::ConnectionFinished {
            duration_ms: 12,
            success: true,
            family: AddressFamily::Ipv6,
            transport: TransportKind::Quic,
        });
        metrics.record(ConnectivityEvent::NatDiscovery {
            class: NatDiscoveryClass::Known,
            mapping: Some(NatMapping::EndpointIndependent),
            filtering: Some(NatFiltering::AddressDependent),
        });
        let snapshot = metrics.snapshot();
        let bytes = snapshot.to_cbor().unwrap();
        let decoded: ConnectivitySnapshot = ciborium::from_reader(&bytes[..]).unwrap();
        assert_eq!(decoded, snapshot);
        // No raw address text can appear: there is no address field at all.
        let text = format!("{decoded:?}");
        assert!(!text.contains("127.0.0.1"));
        assert!(!text.contains("192.0.2."));
    }

    #[test]
    fn reset_clears_counters_and_events() {
        let metrics = metrics(MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES);
        metrics.record(ConnectivityEvent::FailureClassified(FailureClass::Other));
        assert_eq!(metrics.snapshot().events_recorded, 1);
        metrics.reset();
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.events_recorded, 0);
        assert!(snapshot.recent_events.is_empty());
        assert_eq!(snapshot.failure_count(FailureClass::Other), 0);
    }
}

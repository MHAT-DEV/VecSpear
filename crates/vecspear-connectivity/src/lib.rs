//! Connectivity: candidates, signed pairing tickets, STUN and UDP hole punching.

#![forbid(unsafe_code)]

pub mod candidate;
pub mod discovery;
pub mod nat;
pub mod observability;
pub mod pair;
pub mod punch;
pub mod recovery;
pub mod schedule;
pub mod strategy;
pub mod stun;
pub mod ticket;

/// Windows reports `WSAEMSGSIZE` when a datagram is larger than the receive
/// buffer. The datagram is discarded and the socket stays usable, so callers
/// must ignore this error instead of treating it as a socket failure.
pub(crate) fn is_oversized_datagram_error(err: &std::io::Error) -> bool {
    err.raw_os_error() == Some(10040)
}

pub use candidate::{
    dedupe_candidates, Candidate, CandidateError, CandidateKind, CandidatePolicy, MAX_CANDIDATES,
};
pub use discovery::{
    DiscoveryError, DiscoveryOrigin, DiscoveryRecord, DiscoverySource, MemoryDiscoverySource,
    PeerDirectory, PeerEvent, UpsertOutcome, EVENT_BUFFER, MAX_DIRECTORY_ENTRIES,
    MAX_RECORD_ADDRESSES, MAX_RECORD_TTL, MAX_SERVICE_NAME_LEN,
};
pub use nat::{
    classify_nat_mapping, BindingLifetime, Confidence, InconclusiveReason, LifetimeProbe,
    MessageIntegrity, NatDiscoverer, NatDiscoveryConfig, NatDiscoveryError, NatFiltering,
    NatMapping, NatProbeFailure, NatProfile, Observation, ServerCapability, UnknownReason,
    MAX_ATTEMPTS_PER_TEST, MAX_CACHE_ENTRIES, MAX_CACHE_TTL, MAX_DISCOVERY_TESTS,
    MAX_LIFETIME_PROBE, MAX_LIFETIME_PROBES, MAX_MIN_REQUEST_INTERVAL, MAX_REQUEST_TIMEOUT,
    MAX_STUN_SERVERS, MIN_LIFETIME_INTERVAL,
};
pub use observability::{
    AddressFamily, CandidateStats, ConnectionStats, ConnectivityEvent, ConnectivityMetrics,
    ConnectivitySnapshot, EventRecord, FailureClass, FailureCount, FamilyStats, LatencySummary,
    LatencyWindow, NatDiscoveryClass, NatStats, ObservabilityConfig, ObservabilityError,
    ProbeStats, PunchStats, RecoveryOutcome, RecoveryStats, StunStats, SuccessStats, TransportKind,
    DEFAULT_EVENT_CAPACITY, DEFAULT_LATENCY_SAMPLES, MAX_EVENT_CAPACITY, MAX_LATENCY_SAMPLES,
    MIN_EVENT_CAPACITY, MIN_LATENCY_SAMPLES,
};
pub use pair::{
    classify_io_error, same_address_family, CandidatePair, CheckList, CheckListDiagnostics,
    CheckListSnapshot, PairError, PairFailure, PairPolicy, PairPriority, PairState,
    DEFAULT_MAX_ATTEMPTS_PER_PAIR, DEFAULT_MAX_IN_PROGRESS, DEFAULT_MAX_PAIRS,
    MAX_ATTEMPTS_PER_PAIR, MAX_IN_PROGRESS, MAX_PAIRS, MAX_PAIR_CANDIDATES,
};
pub use punch::{
    punch, punch_cookie, punch_with_scheduler, PunchConfig, PunchError, PunchResult, PunchWire,
};
pub use recovery::{
    RecoveryTicketBook, RecoveryTicketConfig, RecoveryTicketError, RecoveryTicketGrant,
    RecoveryTicketMetrics, DEFAULT_MAX_OUTSTANDING, DEFAULT_MAX_SEEN_PER_PEER,
    DEFAULT_MAX_TICKET_AGE, MAX_OUTSTANDING, MAX_SEEN_PER_PEER, MAX_TICKET_AGE,
};
pub use schedule::{
    AttemptScheduler, AttemptSchedulerSnapshot, PairEvidenceState, PairOutcome, PairScheduler,
    PairSchedulerSnapshot, PairScore, ScheduleError, ATTEMPT_STALE_AFTER, DEFAULT_PAIR_TTL,
    FAILURE_COOLDOWN, MAX_ATTEMPT_TARGETS, MAX_ATTEMPT_UPDATES, MAX_TRACKED_PAIRS, NEUTRAL_SCORE,
};
pub use strategy::{
    decide, plan_families, profile_status, AdaptiveStrategyConfig, FamilyPlan, FamilyPreference,
    FamilyReason, FamilySelection, ProfileStatus, StrategyDecision, StrategyEvidence,
    StrategyReason, DEFAULT_MAX_PROBES, DEFAULT_MAX_PROFILE_AGE, DEFAULT_PUNCH_INTERVAL,
    MAX_PROBES, MAX_PROFILE_AGE, MAX_PUNCH_INTERVAL, MIN_METRIC_ATTEMPTS, MIN_PROBES,
    MIN_PUNCH_INTERVAL,
};
pub use stun::{
    classify_mapping, discover_mapped_address, discover_mapping_behavior, MappingBehavior,
    StunError,
};
pub use ticket::{ReplayConfig, ReplayError, Ticket, TicketError, TicketReplayCache};

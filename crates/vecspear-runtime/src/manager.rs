//! Bounded multi-peer connection manager.
//!
//! One [`PeerManager`] owns one shared [`NodeIdentity`] and a bounded set of
//! peers. Each peer gets at most one connection task and at most one session
//! actor, and each network attempt owns its own UDP socket through a fresh
//! [`Node`]. No identity is duplicated: every node signs through clones of the
//! same `Arc<dyn DeviceSigner>`.
//!
//! The manager is deliberately not a relay. It establishes direct sessions,
//! hands them to a per-peer actor, and never forwards application payload
//! between peers.

use std::collections::{BTreeMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::nat::{Confidence, NatFiltering, NatMapping, NatProfile};
use vecspear_connectivity::observability::{
    AddressFamily, ConnectivityMetrics, ConnectivitySnapshot, FailureClass, LatencySummary,
    LatencyWindow, ObservabilityConfig,
};
use vecspear_connectivity::punch::{PunchConfig, PunchWire};
use vecspear_connectivity::recovery::{
    RecoveryTicketBook, RecoveryTicketConfig, RecoveryTicketError, RecoveryTicketGrant,
    RecoveryTicketMetrics,
};
use vecspear_connectivity::schedule::{PairScheduler, PairSchedulerSnapshot};
use vecspear_connectivity::strategy::{
    decide, plan_families, profile_status, AdaptiveStrategyConfig, FamilyPreference, FamilyReason,
    FamilySelection, ProfileStatus, StrategyDecision, StrategyEvidence, StrategyReason,
};
use vecspear_connectivity::ticket::{unix_now, Ticket, TicketReplayCache, VerifiedTicket};
use vecspear_identity::DeviceId;
use vecspear_protocol::{ack_control, parse_ack_control, Frame, Message, Pong};
use vecspear_transport::resume::{DedupOutcome, InboundDedup, OutboundState, Outbox, OutboxStatus};
use vecspear_transport::TransportConfig;

use crate::{
    MessageId, Node, NodeConfig, NodeError, NodeIdentity, PathPolicy, PeerSession, ReconnectPolicy,
};
use vecspear_transport::{CloseReason, PathDiagnostics, PathEvent, PathFailureKind, PathState};

/// Default maximum number of registered peers.
pub const DEFAULT_MAX_PEERS: usize = 8;
/// Hard maximum number of registered peers.
pub const MAX_PEERS: usize = 32;
/// Default concurrent network attempts.
pub const DEFAULT_MAX_CONCURRENT_ATTEMPTS: usize = 4;
/// Hard maximum concurrent network attempts.
pub const MAX_CONCURRENT_ATTEMPTS: usize = 8;
/// Default attempts per peer before a typed failure.
pub const DEFAULT_MAX_ATTEMPTS_PER_PEER: u8 = 3;
/// Hard maximum attempts per peer.
pub const MAX_ATTEMPTS_PER_PEER: u8 = 5;
/// Default timeout for one IPv4/IPv6 attempt.
pub const DEFAULT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum timeout for one attempt.
pub const MAX_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);
/// Default shorter timeout for the IPv6 attempt before IPv4 fallback.
pub const DEFAULT_IPV6_ATTEMPT_TIMEOUT: Duration = Duration::from_millis(1500);
/// Default delay between attempt rounds.
pub const DEFAULT_RETRY_BACKOFF: Duration = Duration::from_millis(200);
/// Maximum delay between attempt rounds.
pub const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(5);
/// Default timeout for one manager command.
pub const DEFAULT_COMMAND_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum timeout for one manager command.
pub const MAX_COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
/// Default command channel capacity.
pub const DEFAULT_COMMAND_CAPACITY: usize = 8;
/// Maximum command channel capacity.
pub const MAX_COMMAND_CAPACITY: usize = 32;
/// Default maximum application payload accepted by the manager.
pub const DEFAULT_MAX_PAYLOAD: usize = 64 * 1024;
/// Hard maximum application payload accepted by the manager.
pub const MAX_PAYLOAD: usize = 1024 * 1024;
/// Default retained events per peer.
pub const DEFAULT_PEER_EVENTS: usize = 32;
/// Smallest retained events per peer.
pub const MIN_PEER_EVENTS: usize = 8;
/// Largest retained events per peer.
pub const MAX_PEER_EVENTS: usize = 256;
/// Default number of racing family lanes.
pub const DEFAULT_RACE_LANES: usize = 2;
/// Hard maximum racing family lanes.
pub const MAX_RACE_LANES: usize = 4;
/// Maximum time spent collecting peer racing tickets.
pub const MAX_RACE_COLLECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Role of one managed peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerMode {
    /// Manager dials the peer.
    Dial,
    /// Manager accepts the peer.
    Accept,
}

/// A racing ticket tagged with its lane index.
///
/// Lane indices let both endpoints pair tickets deterministically even when
/// lane tasks start or fail out of order. The index is local to one race.
#[derive(Debug, Clone)]
pub struct RaceTicket {
    /// Zero-based lane index.
    pub lane: u8,
    /// Signed ticket.
    pub ticket: Ticket,
}

impl RaceTicket {
    /// Tag a ticket with a lane index.
    pub fn new(lane: u8, ticket: Ticket) -> Self {
        Self { lane, ticket }
    }
}

/// Registration data for one peer.
pub struct PeerRegistration {
    /// Peer device id. It must match the peer ticket.
    pub peer_id: DeviceId,
    /// Peer signed ticket.
    pub ticket: Ticket,
    /// Dial or accept.
    pub mode: PeerMode,
    /// Local UDP port for attempts. Zero asks for an ephemeral port.
    pub bind_port: u16,
    /// Optional bounded channel that receives the manager's local ticket for
    /// each attempt, so the application can deliver it out of band.
    pub local_tickets: Option<mpsc::Sender<Ticket>>,
    /// Optional lane-tagged local ticket channel for coordinated racing.
    ///
    /// Takes precedence over `local_tickets` when both ends use it.
    pub race_tickets: Option<mpsc::Sender<RaceTicket>>,
    /// Optional lane-tagged peer ticket channel for coordinated racing.
    pub peer_race_tickets: Option<mpsc::Receiver<RaceTicket>>,
    /// Optional bounded channel of fresh peer tickets for recovery.
    ///
    /// The application owns the other end and its authentication. Tickets are
    /// validated by the manager before they can steer an attempt.
    pub recovery_tickets: Option<mpsc::Receiver<Ticket>>,
    /// Optional NAT profile measured for this network. The manager records its
    /// age and never treats it as a reachability guarantee.
    pub nat_profile: Option<NatProfile>,
}

impl PeerRegistration {
    /// Dial a peer.
    pub fn dial(peer_id: DeviceId, ticket: Ticket) -> Self {
        Self {
            peer_id,
            ticket,
            mode: PeerMode::Dial,
            bind_port: 0,
            local_tickets: None,
            race_tickets: None,
            peer_race_tickets: None,
            recovery_tickets: None,
            nat_profile: None,
        }
    }

    /// Accept a peer.
    pub fn accept(peer_id: DeviceId, ticket: Ticket) -> Self {
        Self {
            peer_id,
            ticket,
            mode: PeerMode::Accept,
            bind_port: 0,
            local_tickets: None,
            race_tickets: None,
            peer_race_tickets: None,
            recovery_tickets: None,
            nat_profile: None,
        }
    }

    /// Attach a bounded local-ticket channel.
    pub fn with_local_tickets(mut self, sender: mpsc::Sender<Ticket>) -> Self {
        self.local_tickets = Some(sender);
        self
    }

    /// Attach a bounded lane-tagged local ticket channel.
    pub fn with_race_tickets(mut self, sender: mpsc::Sender<RaceTicket>) -> Self {
        self.race_tickets = Some(sender);
        self
    }

    /// Attach a bounded lane-tagged peer ticket channel.
    pub fn with_peer_race_tickets(mut self, receiver: mpsc::Receiver<RaceTicket>) -> Self {
        self.peer_race_tickets = Some(receiver);
        self
    }

    /// Attach a bounded fresh-ticket channel used during recovery.
    ///
    /// The application receives the peer's freshly issued ticket through its
    /// own authenticated signaling path and pushes it here. The manager
    /// verifies identity, lifetime, generation and nonce before use.
    pub fn with_recovery_tickets(mut self, receiver: mpsc::Receiver<Ticket>) -> Self {
        self.recovery_tickets = Some(receiver);
        self
    }

    /// Attach a NAT profile.
    pub fn with_nat_profile(mut self, profile: NatProfile) -> Self {
        self.nat_profile = Some(profile);
        self
    }

    /// Use a fixed local UDP port.
    pub fn with_bind_port(mut self, port: u16) -> Self {
        self.bind_port = port;
        self
    }
}

/// Default bounded recovery attempts after an unexpected session loss.
pub const DEFAULT_RECOVERY_ATTEMPTS: u32 = 3;
/// Hard maximum recovery attempts after an unexpected session loss.
pub const MAX_RECOVERY_ATTEMPTS: u32 = 5;
/// Default grace period for a suspended path before recovery starts.
pub const DEFAULT_RECOVERY_GRACE: Duration = Duration::from_secs(2);
/// Hard maximum grace period for a suspended path.
pub const MAX_RECOVERY_GRACE: Duration = Duration::from_secs(30);

/// Bounded recovery policy for one managed peer.
///
/// Recovery is only started for transient causes. Cancellation, removal,
/// shutdown, revocation, identity supersession and an explicit peer close are
/// terminal and never reconnect.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct RecoveryConfig {
    /// Whether an unexpected session loss starts recovery.
    pub enabled: bool,
    /// Attempt and backoff bounds, reused from the runtime reconnect policy.
    pub policy: ReconnectPolicy,
    /// How long a suspended path may stay unvalidated before recovery starts.
    pub grace: Duration,
    /// Validation deadline for a direct path migration attempt.
    pub path_validation_timeout: Duration,
    /// Attempts that may reuse the registered peer ticket before a fresh
    /// ticket is required. Zero disables the fresh-ticket requirement and
    /// keeps the pre-Round-18 behavior.
    ///
    /// A fresh ticket is supplied through [`PeerManager::submit_recovery_ticket`].
    /// When this is non-zero and no fresh ticket is available in time, recovery
    /// ends with a typed unavailable event instead of retrying a stale address.
    pub max_stale_ticket_attempts: u32,
    /// Resolve simultaneous recovery by device-id order after the first
    /// failed attempt: the lower id dials and the higher id accepts.
    ///
    /// The registered mode is used for the first attempt, so a one-sided
    /// recovery against a healthy peer keeps its original roles.
    pub resolve_simultaneous: bool,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            policy: ReconnectPolicy {
                max_attempts: DEFAULT_RECOVERY_ATTEMPTS,
                initial_backoff: Duration::from_millis(200),
                max_backoff: Duration::from_secs(5),
                multiplier: 2.0,
            },
            grace: DEFAULT_RECOVERY_GRACE,
            path_validation_timeout: Duration::from_secs(2),
            max_stale_ticket_attempts: 0,
            resolve_simultaneous: true,
        }
    }
}

impl RecoveryConfig {
    /// Reject unbounded or unusable recovery settings.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.policy.max_attempts == 0 || self.policy.max_attempts > MAX_RECOVERY_ATTEMPTS {
            return Err("recovery attempts out of bounds");
        }
        if self.policy.initial_backoff.is_zero()
            || self.policy.max_backoff < self.policy.initial_backoff
        {
            return Err("recovery backoff out of bounds");
        }
        if !self.policy.multiplier.is_finite() || self.policy.multiplier < 1.0 {
            return Err("recovery multiplier out of bounds");
        }
        if self.grace.is_zero() || self.grace > MAX_RECOVERY_GRACE {
            return Err("recovery grace out of bounds");
        }
        if self.path_validation_timeout.is_zero() {
            return Err("path validation timeout is zero");
        }
        if self.max_stale_ticket_attempts > MAX_RECOVERY_ATTEMPTS {
            return Err("stale ticket attempts out of bounds");
        }
        Ok(())
    }
}

/// Default bound on pending outbound messages per peer.
pub const DEFAULT_OUTBOX_ENTRIES: usize = 256;
/// Default bound on pending outbound payload bytes per peer.
pub const DEFAULT_OUTBOX_BYTES: usize = 1024 * 1024;
/// Default bound on remembered inbound message ids per peer.
pub const DEFAULT_DEDUP_ENTRIES: usize = 256;

/// Bounds for reliable messaging state that survives session recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResumeConfig {
    /// Maximum pending outbound messages per peer.
    pub outbox_entries: usize,
    /// Maximum pending outbound payload bytes per peer.
    pub outbox_bytes: usize,
    /// Maximum remembered inbound message ids per peer.
    pub dedup_entries: usize,
}

impl Default for ResumeConfig {
    fn default() -> Self {
        Self {
            outbox_entries: DEFAULT_OUTBOX_ENTRIES,
            outbox_bytes: DEFAULT_OUTBOX_BYTES,
            dedup_entries: DEFAULT_DEDUP_ENTRIES,
        }
    }
}

impl ResumeConfig {
    /// Reject unusable bounds.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.outbox_entries == 0
            || self.outbox_entries > vecspear_transport::resume::MAX_OUTBOX_ENTRIES
        {
            return Err("resume outbox entries out of bounds");
        }
        if self.outbox_bytes == 0
            || self.outbox_bytes > vecspear_transport::resume::MAX_OUTBOX_BYTES
        {
            return Err("resume outbox bytes out of bounds");
        }
        if self.dedup_entries == 0
            || self.dedup_entries > vecspear_transport::resume::MAX_DEDUP_ENTRIES
        {
            return Err("resume dedup entries out of bounds");
        }
        Ok(())
    }
}

/// Connection-manager bounds and node template.
#[derive(Debug, Clone)]
pub struct PeerManagerConfig {
    /// Maximum registered peers.
    pub max_peers: usize,
    /// Maximum concurrent network attempts.
    pub max_concurrent_attempts: usize,
    /// Attempts per peer before a typed failure.
    pub max_attempts_per_peer: u8,
    /// Timeout for one IPv4 attempt.
    pub attempt_timeout: Duration,
    /// Timeout for one IPv6 attempt before IPv4 fallback.
    pub ipv6_attempt_timeout: Duration,
    /// Delay between attempt rounds.
    pub retry_backoff: Duration,
    /// Timeout for one actor command.
    pub command_timeout: Duration,
    /// Bounded command channel capacity per peer.
    pub command_capacity: usize,
    /// Maximum application payload accepted by the manager.
    pub max_payload: usize,
    /// Retained events per peer.
    pub peer_events: usize,
    /// Latency samples per peer and aggregate.
    pub latency_samples: usize,
    /// Adaptive strategy settings.
    pub strategy: AdaptiveStrategyConfig,
    /// Candidate policy for every attempt.
    pub candidate_policy: CandidatePolicy,
    /// Punch settings; the strategy may tighten the interval and probe cap.
    pub punch: PunchConfig,
    /// Punch wire version.
    pub punch_wire: PunchWire,
    /// QUIC transport settings.
    pub transport: TransportConfig,
    /// Ticket lifetime for manager-issued tickets.
    pub ticket_ttl: Duration,
    /// Aggregate Round 13 recorder retention.
    pub observability: ObservabilityConfig,
    /// IPv4 bind address for attempts. `None` binds the unspecified address.
    pub ipv4_bind_ip: Option<Ipv4Addr>,
    /// IPv6 bind address for attempts. `None` binds the unspecified address.
    pub ipv6_bind_ip: Option<Ipv6Addr>,
    /// Race address-family lanes concurrently for dial attempts.
    ///
    /// Off by default. When on, each planned family gets its own bounded
    /// `Node`/socket and the first authenticated session wins. Accept mode and
    /// single-family plans stay sequential.
    pub race_families: bool,
    /// Maximum racing lanes when `race_families` is on.
    pub max_race_lanes: usize,
    /// How long to collect the peer's racing tickets before starting paired
    /// lanes. Only used by coordinated bidirectional racing.
    pub race_collect_timeout: Duration,
    /// Bounded recovery after an unexpected session loss or path failure.
    pub recovery: RecoveryConfig,
    /// Optional shared ticket replay cache for every attempt.
    ///
    /// Concurrent racing lanes may hold several in-flight entries for one
    /// ticket, bounded by the cache's own `max_in_flight`. Only one session is
    /// adopted. `None` keeps the runtime default of no replay policy.
    pub replay: Option<Arc<TicketReplayCache>>,
    /// Optional bounded target scheduler shared by every attempt.
    pub pair_scheduler: Option<Arc<PairScheduler>>,
    /// Bounds for outbox and dedup state kept across recovery.
    pub resume: ResumeConfig,
    /// Bounds for the fresh-ticket recovery book.
    pub recovery_tickets: RecoveryTicketConfig,
}

impl Default for PeerManagerConfig {
    fn default() -> Self {
        Self {
            max_peers: DEFAULT_MAX_PEERS,
            max_concurrent_attempts: DEFAULT_MAX_CONCURRENT_ATTEMPTS,
            max_attempts_per_peer: DEFAULT_MAX_ATTEMPTS_PER_PEER,
            attempt_timeout: DEFAULT_ATTEMPT_TIMEOUT,
            ipv6_attempt_timeout: DEFAULT_IPV6_ATTEMPT_TIMEOUT,
            retry_backoff: DEFAULT_RETRY_BACKOFF,
            command_timeout: DEFAULT_COMMAND_TIMEOUT,
            command_capacity: DEFAULT_COMMAND_CAPACITY,
            max_payload: DEFAULT_MAX_PAYLOAD,
            peer_events: DEFAULT_PEER_EVENTS,
            latency_samples: 128,
            strategy: AdaptiveStrategyConfig::default(),
            candidate_policy: CandidatePolicy::default(),
            punch: PunchConfig::default(),
            punch_wire: PunchWire::default(),
            transport: TransportConfig::default(),
            ticket_ttl: Duration::from_secs(600),
            observability: ObservabilityConfig::default(),
            ipv4_bind_ip: None,
            ipv6_bind_ip: None,
            race_families: false,
            max_race_lanes: DEFAULT_RACE_LANES,
            race_collect_timeout: Duration::from_millis(500),
            recovery: RecoveryConfig::default(),
            replay: None,
            pair_scheduler: None,
            resume: ResumeConfig::default(),
            recovery_tickets: RecoveryTicketConfig::default(),
        }
    }
}

impl PeerManagerConfig {
    /// Reject unusable or unbounded settings.
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.max_peers == 0 || self.max_peers > MAX_PEERS {
            return Err("max peers out of bounds");
        }
        if self.max_concurrent_attempts == 0
            || self.max_concurrent_attempts > MAX_CONCURRENT_ATTEMPTS
            || self.max_concurrent_attempts > self.max_peers
        {
            return Err("max concurrent attempts out of bounds");
        }
        if self.max_attempts_per_peer == 0 || self.max_attempts_per_peer > MAX_ATTEMPTS_PER_PEER {
            return Err("attempts per peer out of bounds");
        }
        if self.attempt_timeout.is_zero() || self.attempt_timeout > MAX_ATTEMPT_TIMEOUT {
            return Err("attempt timeout out of bounds");
        }
        if self.ipv6_attempt_timeout.is_zero() || self.ipv6_attempt_timeout > self.attempt_timeout {
            return Err("ipv6 attempt timeout out of bounds");
        }
        if self.retry_backoff > MAX_RETRY_BACKOFF {
            return Err("retry backoff out of bounds");
        }
        if self.command_timeout.is_zero() || self.command_timeout > MAX_COMMAND_TIMEOUT {
            return Err("command timeout out of bounds");
        }
        if self.command_capacity == 0 || self.command_capacity > MAX_COMMAND_CAPACITY {
            return Err("command capacity out of bounds");
        }
        if self.max_payload == 0 || self.max_payload > MAX_PAYLOAD {
            return Err("max payload out of bounds");
        }
        if !(MIN_PEER_EVENTS..=MAX_PEER_EVENTS).contains(&self.peer_events) {
            return Err("peer event capacity out of bounds");
        }
        if self.latency_samples == 0 || self.latency_samples > 2048 {
            return Err("latency samples out of bounds");
        }
        if self.max_race_lanes == 0 || self.max_race_lanes > MAX_RACE_LANES {
            return Err("race lanes out of bounds");
        }
        if self.race_collect_timeout.is_zero()
            || self.race_collect_timeout > MAX_RACE_COLLECT_TIMEOUT
        {
            return Err("race collect timeout out of bounds");
        }
        self.recovery.validate()?;
        self.resume.validate()?;
        self.recovery_tickets
            .validate()
            .map_err(|_| "recovery ticket config invalid")?;
        self.strategy.validate()?;
        self.candidate_policy
            .validate()
            .map_err(|_| "candidate policy invalid")?;
        self.punch.validate().map_err(|_| "punch config invalid")?;
        self.transport
            .validate()
            .map_err(|_| "transport config invalid")?;
        self.observability
            .validate()
            .map_err(|_| "observability config invalid")?;
        if self.ticket_ttl.is_zero() {
            return Err("ticket ttl is zero");
        }
        Ok(())
    }
}

/// Manager and per-peer failures.
#[derive(Debug, thiserror::Error)]
pub enum PeerManagerError {
    /// Invalid configuration.
    #[error("invalid peer manager configuration: {0}")]
    BadConfig(&'static str),
    /// The manager was shut down.
    #[error("peer manager is shut down")]
    Shutdown,
    /// The peer is already registered.
    #[error("peer {0} is already registered")]
    DuplicatePeer(DeviceId),
    /// The peer is not registered.
    #[error("unknown peer {0}")]
    UnknownPeer(DeviceId),
    /// A peer cannot manage itself.
    #[error("a manager cannot register its own device id")]
    SelfPeer,
    /// The peer ticket names another device.
    #[error("peer ticket identity does not match the registered peer")]
    PeerIdentityMismatch,
    /// Peer capacity is exhausted.
    #[error("peer capacity {max} reached")]
    Capacity {
        /// Configured maximum.
        max: usize,
    },
    /// The peer already has a live attempt or session.
    #[error("peer {peer_id} is already active in state {state:?}")]
    AlreadyActive {
        /// Peer.
        peer_id: DeviceId,
        /// Current state.
        state: PeerState,
    },
    /// The peer has no live session.
    #[error("peer {peer_id} has no live session (state {state:?})")]
    NotConnected {
        /// Peer.
        peer_id: DeviceId,
        /// Current state.
        state: PeerState,
    },
    /// The bounded command queue is full.
    #[error("peer command queue is full")]
    CommandQueueFull,
    /// A command exceeded its deadline.
    #[error("peer command timed out")]
    CommandTimeout,
    /// The session actor is gone.
    #[error("peer session actor is gone")]
    ActorGone,
    /// A background task failed to stop cleanly.
    #[error("peer task did not stop cleanly")]
    TaskFailed,
    /// The local-ticket channel is full.
    #[error("local ticket channel is full")]
    TicketChannelFull,
    /// A fresh recovery ticket was rejected.
    #[error(transparent)]
    RecoveryTicket(#[from] RecoveryTicketError),
    /// No recovery owns this peer right now.
    #[error("peer {peer_id} is not recovering (state {state:?})")]
    NotRecovering {
        /// Peer.
        peer_id: DeviceId,
        /// Current state.
        state: PeerState,
    },
    /// A message id was reused with different content.
    #[error("message id is already tracked with a different payload")]
    MessageIdConflict,
    /// Outbox or dedup bookkeeping failed.
    #[error(transparent)]
    Resume(#[from] vecspear_transport::resume::ResumeError),
    /// A payload exceeds the configured manager limit.
    #[error("payload {got} exceeds manager limit {limit}")]
    PayloadTooLarge {
        /// Actual size.
        got: usize,
        /// Configured limit.
        limit: usize,
    },
    /// A node operation failed.
    #[error(transparent)]
    Node(#[from] NodeError),
}

/// Explicit lifecycle state of one managed peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerState {
    /// Registered, not started.
    Registered,
    /// A connection attempt is running.
    Connecting {
        /// Attempt number, 1-based.
        attempt: u8,
        /// Address family currently attempted.
        family: AddressFamily,
    },
    /// Several family lanes are racing for this peer.
    Racing {
        /// Attempt number, 1-based.
        attempt: u8,
        /// Number of lanes started.
        lanes: u8,
    },
    /// A direct session is established and owned by the peer actor.
    Connected {
        /// Selected family.
        family: AddressFamily,
    },
    /// Waiting to retry.
    Reconnecting {
        /// Next attempt number, 1-based.
        attempt: u8,
    },
    /// Recovering a lost session with bounded direct reconnects or path
    /// migration.
    Recovering {
        /// Recovery attempt number, 1-based.
        attempt: u8,
    },
    /// Terminal typed failure.
    Failed {
        /// Coarse class.
        class: FailureClass,
    },
    /// Cancelled by the caller.
    Cancelled,
    /// Session closed.
    Closed,
    /// Removed from the manager.
    Removed,
}

impl PeerState {
    /// Whether the peer has no live task or session.
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Failed { .. } | Self::Cancelled | Self::Closed | Self::Removed
        )
    }

    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Registered => "registered",
            Self::Connecting { .. } => "connecting",
            Self::Racing { .. } => "racing",
            Self::Connected { .. } => "connected",
            Self::Reconnecting { .. } => "reconnecting",
            Self::Recovering { .. } => "recovering",
            Self::Failed { .. } => "failed",
            Self::Cancelled => "cancelled",
            Self::Closed => "closed",
            Self::Removed => "removed",
        }
    }
}

/// One bounded per-peer event. It carries labels and counts only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerEvent {
    /// Peer registered.
    Registered,
    /// Strategy decision recorded before an attempt.
    Strategy {
        /// Profile status used.
        profile: ProfileStatus,
        /// Primary reason.
        reason: StrategyReason,
        /// Probe interval.
        interval_ms: u64,
        /// Probe cap.
        probes: u32,
        /// Family preference.
        family: FamilyPreference,
    },
    /// Attempt started.
    AttemptStarted {
        /// Attempt number.
        attempt: u8,
        /// Family.
        family: AddressFamily,
    },
    /// Attempt finished.
    AttemptFinished {
        /// Attempt number.
        attempt: u8,
        /// Family.
        family: AddressFamily,
        /// Whether this lane authenticated a session. A successful lane can
        /// still lose the race; adoption is reported by `SessionEstablished`.
        success: bool,
        /// Duration.
        duration_ms: u64,
        /// Failure class, if any.
        class: Option<FailureClass>,
    },
    /// IPv4 fallback after an IPv6 attempt.
    FamilyFallback {
        /// Previous family.
        from: AddressFamily,
        /// Next family.
        to: AddressFamily,
        /// Why the plan chose this.
        reason: FamilyReason,
    },
    /// Session established.
    SessionEstablished {
        /// Selected family.
        family: AddressFamily,
    },
    /// Session actor exited.
    SessionClosed {
        /// Final class, if it failed.
        class: Option<FailureClass>,
    },
    /// A retry round was scheduled.
    ReconnectScheduled {
        /// Next attempt number.
        attempt: u8,
        /// Delay.
        delay_ms: u64,
    },
    /// Bounded recovery started after an unexpected session loss.
    RecoveryStarted {
        /// First recovery attempt.
        attempt: u8,
        /// Cause class.
        class: FailureClass,
    },
    /// One recovery attempt began.
    RecoveryAttempt {
        /// Recovery attempt number.
        attempt: u8,
        /// Family attempted.
        family: AddressFamily,
    },
    /// Recovery established a fresh authenticated session.
    RecoveryFinished {
        /// Attempt that succeeded.
        attempt: u8,
        /// Selected family.
        family: AddressFamily,
    },
    /// One recovery attempt failed.
    RecoveryFailed {
        /// Recovery attempt number.
        attempt: u8,
        /// Failure class.
        class: FailureClass,
    },
    /// Recovery stopped without a replacement session.
    RecoveryAbandoned {
        /// Last failure class.
        class: FailureClass,
    },
    /// A path event was recorded.
    PathChanged {
        /// Resulting path state.
        state: PathState,
    },
    /// A direct path migration validated the existing connection.
    PathMigrated {
        /// Migration attempt.
        attempt: u32,
    },
    /// A direct path migration failed.
    PathRecoveryFailed {
        /// Classified reason.
        reason: PathFailureKind,
    },
    /// Racing lanes started for one attempt.
    RaceStarted {
        /// Attempt number.
        attempt: u8,
        /// Lanes started.
        lanes: u8,
    },
    /// One racing lane lost.
    RaceLost {
        /// Family of the losing lane.
        family: AddressFamily,
        /// Failure class, or `None` when the lane had authenticated a session
        /// that was then discarded because another lane won.
        class: Option<FailureClass>,
        /// Lane duration.
        duration_ms: u64,
    },
    /// Racing finished with one adopted session.
    RaceFinished {
        /// Winning family.
        winner: AddressFamily,
        /// Losing lanes, including lanes that failed and lanes aborted after
        /// the winner.
        losers: u8,
        /// Race duration.
        duration_ms: u64,
    },
    /// A completed attempt belonged to an older generation and was closed.
    StaleAttemptDiscarded {
        /// Family of the discarded attempt.
        family: AddressFamily,
    },
    /// A fresh recovery ticket was accepted for the current generation.
    RecoveryTicketAccepted {
        /// Recovery generation it is bound to.
        generation: u64,
    },
    /// A fresh recovery ticket was rejected.
    RecoveryTicketRejected {
        /// Coarse reason.
        reason: RecoveryTicketRejectReason,
    },
    /// An attempt is using a fresh recovery ticket.
    RecoveryTicketUsed {
        /// Recovery attempt number.
        attempt: u8,
    },
    /// Recovery needed a fresh ticket but none arrived in time.
    RecoveryTicketUnavailable {
        /// Attempt that would have needed it.
        attempt: u8,
    },
    /// Recovery switched the connection role to avoid a split-brain race.
    RecoveryRole {
        /// Role used by this attempt.
        mode: PeerMode,
    },
    /// Pending messages were resent on a replacement session.
    ReliableResent {
        /// Number of messages written.
        count: u16,
    },
    /// One acknowledgement control message was processed.
    AcknowledgementReceived {
        /// Messages still unacknowledged.
        outstanding: u16,
    },
    /// An inbound message id was already delivered and was suppressed.
    DuplicateSuppressed,
    /// Cancelled by the caller.
    Cancelled,
    /// Removed from the manager.
    Removed,
}

/// Why a fresh recovery ticket was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryTicketRejectReason {
    /// Signed by another device.
    Identity,
    /// Bound to an older recovery generation.
    Stale,
    /// Nonce already consumed or replaced.
    Duplicate,
    /// Expired before use.
    Expired,
    /// Outstanding bound reached.
    Capacity,
    /// The peer was not recovering.
    NotRecovering,
    /// Signature, lifetime or candidate validation failed.
    Invalid,
}

impl RecoveryTicketRejectReason {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Identity => "identity",
            Self::Stale => "stale",
            Self::Duplicate => "duplicate",
            Self::Expired => "expired",
            Self::Capacity => "capacity",
            Self::NotRecovering => "not-recovering",
            Self::Invalid => "invalid",
        }
    }
}

impl From<&RecoveryTicketError> for RecoveryTicketRejectReason {
    fn from(error: &RecoveryTicketError) -> Self {
        match error {
            RecoveryTicketError::IdentityMismatch { .. } => Self::Identity,
            RecoveryTicketError::StaleGeneration { .. } => Self::Stale,
            RecoveryTicketError::DuplicateNonce { .. } => Self::Duplicate,
            RecoveryTicketError::Expired { .. } => Self::Expired,
            RecoveryTicketError::Capacity { .. } => Self::Capacity,
            RecoveryTicketError::NotRecovering { .. } => Self::NotRecovering,
            RecoveryTicketError::Ticket(_) | RecoveryTicketError::BadConfig(_) => Self::Invalid,
        }
    }
}

/// Timestamped peer event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerEventRecord {
    /// Milliseconds since the manager started.
    pub at_ms: u64,
    /// Event.
    pub event: PeerEvent,
}

/// Per-peer counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCountersSnapshot {
    /// Network attempts.
    pub attempts: u64,
    /// Established sessions.
    pub successes: u64,
    /// Failed attempts.
    pub failures: u64,
    /// IPv6 attempts.
    pub ipv6_attempts: u64,
    /// IPv6 successes.
    pub ipv6_successes: u64,
    /// IPv4 attempts.
    pub ipv4_attempts: u64,
    /// IPv4 successes.
    pub ipv4_successes: u64,
    /// IPv4 attempts that followed an IPv6 attempt.
    pub ipv4_fallbacks: u64,
    /// Cancellations.
    pub cancellations: u64,
    /// Retry rounds.
    pub reconnects: u64,
    /// Recovery rounds started after an unexpected session loss.
    pub recoveries: u64,
    /// Recovery rounds that established a session.
    pub recovery_successes: u64,
    /// Recovery rounds that ended without a session.
    pub recovery_failures: u64,
    /// Completed recovery work discarded because a newer generation owned the
    /// peer.
    pub stale_recoveries: u64,
    /// Successful direct path migrations.
    pub path_migrations: u64,
    /// Failed direct path migrations.
    pub path_migration_failures: u64,
    /// Fresh recovery tickets accepted.
    pub recovery_tickets_accepted: u64,
    /// Fresh recovery tickets rejected.
    pub recovery_tickets_rejected: u64,
    /// Reliable messages written to a session.
    pub reliable_sends: u64,
    /// Reliable messages rewritten after a session loss.
    pub reliable_resends: u64,
    /// Acknowledgement control messages processed.
    pub acknowledgements: u64,
    /// Inbound duplicates suppressed by the dedup window.
    pub duplicates_suppressed: u64,
    /// Attempt latency.
    pub latency: LatencySummary,
}

/// Strategy evidence recorded for a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StrategySnapshot {
    /// Profile status.
    pub profile_status: ProfileStatus,
    /// Mapping behavior.
    pub mapping: Option<NatMapping>,
    /// Filtering behavior.
    pub filtering: Option<NatFiltering>,
    /// Confidence.
    pub confidence: Option<Confidence>,
    /// Applied interval.
    pub punch_interval_ms: u64,
    /// Applied probe cap.
    pub max_probes: u32,
    /// Applied family preference.
    pub family_preference: FamilyPreference,
    /// Primary reason.
    pub reason: StrategyReason,
}

/// NAT evidence visible in a peer snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatEvidenceSnapshot {
    /// Profile status at snapshot time.
    pub status: ProfileStatus,
    /// Mapping behavior.
    pub mapping: Option<NatMapping>,
    /// Filtering behavior.
    pub filtering: Option<NatFiltering>,
    /// Confidence.
    pub confidence: Option<Confidence>,
    /// Age in milliseconds, when the clock allows it.
    pub age_ms: Option<u64>,
}

/// Bounded per-peer diagnostic snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerSnapshot {
    /// Peer device id (public identity, never a private key).
    pub peer_id: DeviceId,
    /// Lifecycle state.
    pub state: PeerState,
    /// Counters.
    pub counters: PeerCountersSnapshot,
    /// NAT evidence, if a profile was registered.
    pub nat: Option<NatEvidenceSnapshot>,
    /// Last strategy decision.
    pub strategy: Option<StrategySnapshot>,
    /// Retained events, oldest first.
    pub recent_events: Vec<PeerEventRecord>,
}

/// One application message accepted by the reliable receive path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReliableMessage {
    /// Stable message id.
    pub id: MessageId,
    /// Application payload.
    pub payload: Vec<u8>,
    /// Whether the local acknowledgement was written. Not proof of remote
    /// receipt.
    pub ack_sent: bool,
}

/// Bounded view of one peer's outbox.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OutboxSnapshot {
    /// Pending entries.
    pub entries: usize,
    /// Pending payload bytes.
    pub bytes: usize,
    /// Entries never written.
    pub queued: usize,
    /// Entries written but not acknowledged.
    pub sent: usize,
    /// Entries whose session was lost after a write.
    pub ambiguous: usize,
    /// Acknowledged ids still remembered.
    pub acknowledged: usize,
}

/// Bounded view of the fresh-ticket recovery book.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryTicketSnapshot {
    /// Tickets accepted.
    pub accepted: u64,
    /// Tickets handed to an attempt.
    pub taken: u64,
    /// Tickets discarded with their recovery.
    pub discarded: u64,
    /// Identity mismatches.
    pub identity_rejections: u64,
    /// Stale-generation submissions.
    pub stale_rejections: u64,
    /// Duplicate nonces.
    pub duplicate_rejections: u64,
    /// Capacity rejections.
    pub capacity_rejections: u64,
    /// Expired entries.
    pub expired: u64,
    /// Peers with a pending ticket right now.
    pub outstanding: usize,
}

impl From<RecoveryTicketMetrics> for RecoveryTicketSnapshot {
    fn from(metrics: RecoveryTicketMetrics) -> Self {
        Self {
            accepted: metrics.accepted,
            taken: metrics.taken,
            discarded: metrics.discarded,
            identity_rejections: metrics.identity_rejections,
            stale_rejections: metrics.stale_rejections,
            duplicate_rejections: metrics.duplicate_rejections,
            capacity_rejections: metrics.capacity_rejections,
            expired: metrics.expired,
            outstanding: metrics.outstanding,
        }
    }
}

/// Aggregate manager counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManagerAggregateSnapshot {
    /// Registered peers over time.
    pub registered: u64,
    /// Removed peers over time.
    pub removed: u64,
    /// Network attempts.
    pub attempts: u64,
    /// Established sessions.
    pub successes: u64,
    /// Failed attempts.
    pub failures: u64,
    /// IPv4 fallbacks.
    pub fallbacks: u64,
    /// Cancellations.
    pub cancellations: u64,
    /// Recovery rounds started.
    pub recoveries: u64,
    /// Recovery rounds that established a session.
    pub recovery_successes: u64,
    /// Recovery rounds that ended without a session.
    pub recovery_failures: u64,
    /// Attempt latency.
    pub latency: LatencySummary,
}

/// Manager-wide bounded snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerManagerSnapshot {
    /// Registered peers.
    pub peers: usize,
    /// Peers with a live session.
    pub connected: usize,
    /// Peers attempting or reconnecting.
    pub connecting: usize,
    /// Peers in a failed state.
    pub failed: usize,
    /// Aggregate counters.
    pub aggregate: ManagerAggregateSnapshot,
    /// Round 13 aggregate connectivity snapshot.
    pub connectivity: ConnectivitySnapshot,
    /// Target-scheduler evidence, when one is configured.
    pub pair_scheduling: Option<PairSchedulerSnapshot>,
    /// Per-peer snapshots.
    pub peer_snapshots: Vec<PeerSnapshot>,
}

#[derive(Debug)]
struct PeerCounters {
    attempts: u64,
    successes: u64,
    failures: u64,
    ipv6_attempts: u64,
    ipv6_successes: u64,
    ipv4_attempts: u64,
    ipv4_successes: u64,
    ipv4_fallbacks: u64,
    cancellations: u64,
    reconnects: u64,
    recoveries: u64,
    recovery_successes: u64,
    recovery_failures: u64,
    stale_recoveries: u64,
    path_migrations: u64,
    path_migration_failures: u64,
    recovery_tickets_accepted: u64,
    recovery_tickets_rejected: u64,
    reliable_sends: u64,
    reliable_resends: u64,
    acknowledgements: u64,
    duplicates_suppressed: u64,
    latency: LatencyWindow,
}

impl PeerCounters {
    fn new(latency_samples: usize) -> Self {
        Self {
            attempts: 0,
            successes: 0,
            failures: 0,
            ipv6_attempts: 0,
            ipv6_successes: 0,
            ipv4_attempts: 0,
            ipv4_successes: 0,
            ipv4_fallbacks: 0,
            cancellations: 0,
            reconnects: 0,
            recoveries: 0,
            recovery_successes: 0,
            recovery_failures: 0,
            stale_recoveries: 0,
            path_migrations: 0,
            path_migration_failures: 0,
            recovery_tickets_accepted: 0,
            recovery_tickets_rejected: 0,
            reliable_sends: 0,
            reliable_resends: 0,
            acknowledgements: 0,
            duplicates_suppressed: 0,
            latency: LatencyWindow::new(latency_samples),
        }
    }

    fn snapshot(&self) -> PeerCountersSnapshot {
        PeerCountersSnapshot {
            attempts: self.attempts,
            successes: self.successes,
            failures: self.failures,
            ipv6_attempts: self.ipv6_attempts,
            ipv6_successes: self.ipv6_successes,
            ipv4_attempts: self.ipv4_attempts,
            ipv4_successes: self.ipv4_successes,
            ipv4_fallbacks: self.ipv4_fallbacks,
            cancellations: self.cancellations,
            reconnects: self.reconnects,
            recoveries: self.recoveries,
            recovery_successes: self.recovery_successes,
            recovery_failures: self.recovery_failures,
            stale_recoveries: self.stale_recoveries,
            path_migrations: self.path_migrations,
            path_migration_failures: self.path_migration_failures,
            recovery_tickets_accepted: self.recovery_tickets_accepted,
            recovery_tickets_rejected: self.recovery_tickets_rejected,
            reliable_sends: self.reliable_sends,
            reliable_resends: self.reliable_resends,
            acknowledgements: self.acknowledgements,
            duplicates_suppressed: self.duplicates_suppressed,
            latency: self.latency.summary(),
        }
    }
}

#[derive(Debug)]
struct PeerRuntime {
    state: PeerState,
    generation: u64,
    counters: PeerCounters,
    strategy: Option<StrategySnapshot>,
    events: VecDeque<PeerEventRecord>,
    command: Option<mpsc::Sender<PeerCommand>>,
    cancel: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    actor: Option<JoinHandle<()>>,
}

impl PeerRuntime {
    fn new(config: &PeerManagerConfig) -> Self {
        Self {
            state: PeerState::Registered,
            generation: 0,
            counters: PeerCounters::new(config.latency_samples),
            strategy: None,
            events: VecDeque::new(),
            command: None,
            cancel: None,
            task: None,
            actor: None,
        }
    }
}

struct PeerTicketState {
    ticket: Ticket,
    verified: VerifiedTicket,
}

struct PeerSlot {
    peer_id: DeviceId,
    ticket: Mutex<PeerTicketState>,
    mode: PeerMode,
    bind_port: u16,
    local_tickets: Option<mpsc::Sender<Ticket>>,
    race_tickets: Option<mpsc::Sender<RaceTicket>>,
    peer_race_tickets: Mutex<Option<mpsc::Receiver<RaceTicket>>>,
    recovery_tickets: Mutex<Option<mpsc::Receiver<Ticket>>>,
    nat_profile: Option<NatProfile>,
    /// Messages not yet acknowledged, kept across recovery.
    outbox: Mutex<Outbox>,
    /// Inbound ids already delivered, kept across recovery.
    inbound: Mutex<InboundDedup>,
    runtime: Mutex<PeerRuntime>,
    event_capacity: usize,
    _slot: OwnedSemaphorePermit,
}

impl PeerSlot {
    fn ticket(&self) -> PeerTicketState {
        let state = self
            .ticket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        PeerTicketState {
            ticket: state.ticket.clone(),
            verified: state.verified.clone(),
        }
    }

    fn replace_ticket(&self, ticket: Ticket, verified: VerifiedTicket) {
        let mut state = self
            .ticket
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        state.ticket = ticket;
        state.verified = verified;
    }

    fn candidates(&self) -> Vec<Candidate> {
        self.ticket().verified.candidates().to_vec()
    }

    fn lock(&self) -> MutexGuard<'_, PeerRuntime> {
        self.runtime
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn push_event(&self, runtime: &mut PeerRuntime, at_ms: u64, event: PeerEvent) {
        if runtime.events.len() == self.event_capacity {
            runtime.events.pop_front();
        }
        runtime.events.push_back(PeerEventRecord { at_ms, event });
    }
}

#[derive(Debug)]
struct Aggregate {
    registered: u64,
    removed: u64,
    attempts: u64,
    successes: u64,
    failures: u64,
    fallbacks: u64,
    cancellations: u64,
    recoveries: u64,
    recovery_successes: u64,
    recovery_failures: u64,
    latency: LatencyWindow,
}

impl Aggregate {
    fn new(latency_samples: usize) -> Self {
        Self {
            registered: 0,
            removed: 0,
            attempts: 0,
            successes: 0,
            failures: 0,
            fallbacks: 0,
            cancellations: 0,
            recoveries: 0,
            recovery_successes: 0,
            recovery_failures: 0,
            latency: LatencyWindow::new(latency_samples),
        }
    }

    fn snapshot(&self) -> ManagerAggregateSnapshot {
        ManagerAggregateSnapshot {
            registered: self.registered,
            removed: self.removed,
            attempts: self.attempts,
            successes: self.successes,
            failures: self.failures,
            fallbacks: self.fallbacks,
            cancellations: self.cancellations,
            recoveries: self.recoveries,
            recovery_successes: self.recovery_successes,
            recovery_failures: self.recovery_failures,
            latency: self.latency.summary(),
        }
    }
}

struct PeerManagerInner {
    identity: NodeIdentity,
    config: PeerManagerConfig,
    peers: Mutex<BTreeMap<DeviceId, Arc<PeerSlot>>>,
    slots: Arc<Semaphore>,
    attempts: Arc<Semaphore>,
    metrics: Arc<ConnectivityMetrics>,
    aggregate: Mutex<Aggregate>,
    started: Instant,
    shutting_down: AtomicBool,
    recovery_tickets: RecoveryTicketBook,
}

impl PeerManagerInner {
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
    }

    fn aggregate(&self) -> MutexGuard<'_, Aggregate> {
        self.aggregate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Bounded multi-peer connection manager.
pub struct PeerManager {
    inner: Arc<PeerManagerInner>,
}

impl std::fmt::Debug for PeerManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerManager")
            .field("device_id", &self.inner.identity.device_id())
            .field(
                "peers",
                &self.inner.peers.lock().map(|map| map.len()).unwrap_or(0),
            )
            .finish_non_exhaustive()
    }
}

impl PeerManager {
    /// Build a manager over one shared identity.
    pub fn new(
        identity: NodeIdentity,
        config: PeerManagerConfig,
    ) -> Result<Self, PeerManagerError> {
        config.validate().map_err(PeerManagerError::BadConfig)?;
        let metrics = Arc::new(
            ConnectivityMetrics::new(config.observability)
                .map_err(|_| PeerManagerError::BadConfig("observability config invalid"))?,
        );
        let slots = Arc::new(Semaphore::new(config.max_peers));
        let attempts = Arc::new(Semaphore::new(config.max_concurrent_attempts));
        let latency_samples = config.latency_samples;
        let recovery_tickets = RecoveryTicketBook::new(config.recovery_tickets)
            .map_err(|_| PeerManagerError::BadConfig("recovery ticket config invalid"))?;
        Ok(Self {
            inner: Arc::new(PeerManagerInner {
                identity,
                config,
                peers: Mutex::new(BTreeMap::new()),
                slots,
                attempts,
                metrics,
                aggregate: Mutex::new(Aggregate::new(latency_samples)),
                started: Instant::now(),
                shutting_down: AtomicBool::new(false),
                recovery_tickets,
            }),
        })
    }

    /// The shared identity used by every attempt.
    pub fn identity(&self) -> &NodeIdentity {
        &self.inner.identity
    }

    /// Aggregate connectivity recorder.
    pub fn connectivity_metrics(&self) -> Arc<ConnectivityMetrics> {
        Arc::clone(&self.inner.metrics)
    }

    /// Register one peer.
    pub fn register(&self, registration: PeerRegistration) -> Result<(), PeerManagerError> {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(PeerManagerError::Shutdown);
        }
        if registration.peer_id == self.inner.identity.device_id() {
            return Err(PeerManagerError::SelfPeer);
        }
        let verified = registration
            .ticket
            .verify(&self.inner.config.candidate_policy, unix_now())
            .map_err(|error| PeerManagerError::Node(error.into()))?;
        if verified.device_id() != registration.peer_id {
            return Err(PeerManagerError::PeerIdentityMismatch);
        }
        let mut peers = self.lock_peers();
        if peers.contains_key(&registration.peer_id) {
            return Err(PeerManagerError::DuplicatePeer(registration.peer_id));
        }
        let permit = self.inner.slots.clone().try_acquire_owned().map_err(|_| {
            PeerManagerError::Capacity {
                max: self.inner.config.max_peers,
            }
        })?;
        let slot = Arc::new(PeerSlot {
            peer_id: registration.peer_id,
            ticket: Mutex::new(PeerTicketState {
                ticket: registration.ticket,
                verified,
            }),
            mode: registration.mode,
            bind_port: registration.bind_port,
            local_tickets: registration.local_tickets,
            race_tickets: registration.race_tickets,
            peer_race_tickets: Mutex::new(registration.peer_race_tickets),
            recovery_tickets: Mutex::new(registration.recovery_tickets),
            nat_profile: registration.nat_profile,
            outbox: Mutex::new(
                Outbox::new(
                    self.inner.config.resume.outbox_entries,
                    self.inner.config.resume.outbox_bytes,
                )
                .map_err(|_| PeerManagerError::BadConfig("resume outbox bounds invalid"))?,
            ),
            inbound: Mutex::new(
                InboundDedup::new(self.inner.config.resume.dedup_entries)
                    .map_err(|_| PeerManagerError::BadConfig("resume dedup bounds invalid"))?,
            ),
            runtime: Mutex::new(PeerRuntime::new(&self.inner.config)),
            _slot: permit,
            event_capacity: self.inner.config.peer_events,
        });
        {
            let mut runtime = slot.lock();
            slot.push_event(&mut runtime, self.inner.now_ms(), PeerEvent::Registered);
        }
        peers.insert(registration.peer_id, slot);
        self.inner.aggregate().registered += 1;
        Ok(())
    }

    /// Start connection attempts for a registered peer.
    pub async fn start(&self, peer_id: DeviceId) -> Result<(), PeerManagerError> {
        if self.inner.shutting_down.load(Ordering::Acquire) {
            return Err(PeerManagerError::Shutdown);
        }
        let slot = self.slot(peer_id)?;
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let generation = {
            let mut runtime = slot.lock();
            if runtime.command.is_some()
                || matches!(
                    runtime.state,
                    PeerState::Connecting { .. }
                        | PeerState::Racing { .. }
                        | PeerState::Connected { .. }
                        | PeerState::Reconnecting { .. }
                        | PeerState::Recovering { .. }
                )
            {
                return Err(PeerManagerError::AlreadyActive {
                    peer_id,
                    state: runtime.state,
                });
            }
            if let Some(task) = runtime.task.take() {
                if !task.is_finished() {
                    runtime.task = Some(task);
                    return Err(PeerManagerError::AlreadyActive {
                        peer_id,
                        state: runtime.state,
                    });
                }
            }
            runtime.cancel = Some(cancel_tx);
            runtime.generation = runtime.generation.wrapping_add(1);
            let generation = runtime.generation;
            let candidates = slot.candidates();
            let family = if candidates.iter().any(|c| c.addr.is_ipv6()) {
                AddressFamily::Ipv6
            } else {
                AddressFamily::Ipv4
            };
            runtime.state = PeerState::Connecting { attempt: 1, family };
            generation
        };
        let task = tokio::spawn(run_peer(
            Arc::clone(&self.inner),
            Arc::clone(&slot),
            cancel_rx,
            generation,
            None,
        ));
        slot.lock().task = Some(task);
        Ok(())
    }

    /// Current state of a registered peer.
    pub fn peer_state(&self, peer_id: DeviceId) -> Option<PeerState> {
        self.lock_peers()
            .get(&peer_id)
            .map(|slot| slot.lock().state)
    }

    /// Cancel an in-flight attempt and close any session.
    ///
    /// The peer stays registered and keeps its capacity slot until
    /// [`PeerManager::remove`] or [`PeerManager::shutdown`].
    pub async fn cancel(&self, peer_id: DeviceId) -> Result<(), PeerManagerError> {
        let slot = self.slot(peer_id)?;
        self.stop_slot(&slot, PeerState::Cancelled).await;
        Ok(())
    }

    /// Remove a peer and release its resources.
    pub async fn remove(&self, peer_id: DeviceId) -> Result<(), PeerManagerError> {
        let slot = self.slot(peer_id)?;
        self.stop_slot(&slot, PeerState::Removed).await;
        self.lock_peers().remove(&peer_id);
        self.inner.aggregate().removed += 1;
        Ok(())
    }

    /// Stop every peer and refuse new work.
    pub async fn shutdown(&self) {
        self.inner.shutting_down.store(true, Ordering::Release);
        let slots: Vec<Arc<PeerSlot>> = {
            let mut peers = self.lock_peers();
            std::mem::take(&mut *peers).into_values().collect()
        };
        for slot in slots {
            self.inner.aggregate().removed += 1;
            self.stop_slot(&slot, PeerState::Closed).await;
        }
    }

    /// Send one message through a managed session.
    pub async fn send(
        &self,
        peer_id: DeviceId,
        payload: &[u8],
    ) -> Result<MessageId, PeerManagerError> {
        self.send_inner(peer_id, None, payload).await
    }

    /// Send one message with a caller-chosen stable id.
    ///
    /// The receiver's bounded dedup window can then suppress a resend after a
    /// reconnect. This is not a delivery acknowledgement: an interrupted send
    /// stays ambiguous until the peer acknowledges the id.
    pub async fn send_with_id(
        &self,
        peer_id: DeviceId,
        id: MessageId,
        payload: &[u8],
    ) -> Result<MessageId, PeerManagerError> {
        self.send_inner(peer_id, Some(id), payload).await
    }

    async fn send_inner(
        &self,
        peer_id: DeviceId,
        id: Option<MessageId>,
        payload: &[u8],
    ) -> Result<MessageId, PeerManagerError> {
        self.check_payload(payload.len())?;
        let (reply, response) = oneshot::channel();
        self.command(
            peer_id,
            PeerCommand::Send {
                payload: payload.to_vec(),
                id,
                reply,
            },
        )
        .await?;
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(reply) => reply.map_err(|_| PeerManagerError::ActorGone)?,
            Err(_) => Err(PeerManagerError::CommandTimeout),
        }
    }

    /// Receive one frame from a managed session.
    pub async fn recv(&self, peer_id: DeviceId) -> Result<Frame, PeerManagerError> {
        let (reply, response) = oneshot::channel();
        self.command(peer_id, PeerCommand::Recv { reply }).await?;
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(reply) => reply.map_err(|_| PeerManagerError::ActorGone)?,
            Err(_) => Err(PeerManagerError::CommandTimeout),
        }
    }

    /// Send one message and wait for the next message frame.
    pub async fn exchange(
        &self,
        peer_id: DeviceId,
        payload: &[u8],
    ) -> Result<Message, PeerManagerError> {
        self.check_payload(payload.len())?;
        let (reply, response) = oneshot::channel();
        self.command(
            peer_id,
            PeerCommand::Exchange {
                payload: payload.to_vec(),
                reply,
            },
        )
        .await?;
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(reply) => reply.map_err(|_| PeerManagerError::ActorGone)?,
            Err(_) => Err(PeerManagerError::CommandTimeout),
        }
    }

    /// Close one managed session gracefully.
    pub async fn close(
        &self,
        peer_id: DeviceId,
        code: u16,
        reason: &str,
    ) -> Result<(), PeerManagerError> {
        let (reply, response) = oneshot::channel();
        self.command(
            peer_id,
            PeerCommand::Close {
                code,
                reason: reason.to_string(),
                reply,
            },
        )
        .await?;
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(PeerManagerError::ActorGone),
            Err(_) => Err(PeerManagerError::CommandTimeout),
        }
    }

    /// Feed an externally detected path change into a connected peer.
    ///
    /// The runtime does not watch OS interfaces. A platform adapter or the
    /// application supplies events. On a local address change this tries a
    /// validated direct migration when this QUIC side can migrate; otherwise it
    /// records the change and starts bounded recovery. A suspended path gets a
    /// bounded grace period before recovery. Illegal transitions are typed and
    /// change nothing.
    pub async fn note_path_event(
        &self,
        peer_id: DeviceId,
        event: PathEvent,
    ) -> Result<PathDiagnostics, PeerManagerError> {
        let (reply, response) = oneshot::channel();
        self.command(peer_id, PeerCommand::PathEvent { event, reply })
            .await?;
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(reply) => reply.map_err(|_| PeerManagerError::ActorGone)?,
            Err(_) => Err(PeerManagerError::CommandTimeout),
        }
    }

    /// Ask a connected peer to abandon its session and start bounded recovery.
    ///
    /// Repeated requests while recovery already runs return
    /// [`PeerManagerError::NotConnected`]. Cancellation, removal and shutdown
    /// still win over recovery.
    pub async fn recover(&self, peer_id: DeviceId) -> Result<(), PeerManagerError> {
        let (reply, response) = oneshot::channel();
        self.command(peer_id, PeerCommand::Recover { reply })
            .await?;
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(reply) => reply.map_err(|_| PeerManagerError::ActorGone)?,
            Err(_) => Err(PeerManagerError::CommandTimeout),
        }
    }

    /// Submit a fresh peer ticket for the recovery currently running.
    ///
    /// The ticket must be signed by `peer_id`, unexpired and carry a nonce
    /// never used for this peer. It is bound to the peer's current recovery
    /// generation; a later recovery cannot use it. Returns that generation.
    ///
    /// The application obtains the ticket out of band from the peer. The
    /// runtime operates no signaling service and never invents a ticket.
    pub fn submit_recovery_ticket(
        &self,
        peer_id: DeviceId,
        ticket: Ticket,
    ) -> Result<u64, PeerManagerError> {
        let slot = self.slot(peer_id)?;
        let (state, generation) = {
            let runtime = slot.lock();
            (runtime.state, runtime.generation)
        };
        if !matches!(state, PeerState::Recovering { .. }) {
            let mut runtime = slot.lock();
            runtime.counters.recovery_tickets_rejected =
                runtime.counters.recovery_tickets_rejected.saturating_add(1);
            slot.push_event(
                &mut runtime,
                self.inner.now_ms(),
                PeerEvent::RecoveryTicketRejected {
                    reason: RecoveryTicketRejectReason::NotRecovering,
                },
            );
            return Err(PeerManagerError::NotRecovering { peer_id, state });
        }
        accept_recovery_ticket(&self.inner, &slot, generation, ticket)
    }

    /// Fresh-ticket book counters and bounds.
    pub fn recovery_ticket_snapshot(&self) -> RecoveryTicketSnapshot {
        self.inner.recovery_tickets.metrics().into()
    }

    /// Queue and send one message whose id and delivery state survive a
    /// recovery.
    ///
    /// The id is the caller's stable identity for the message. Reusing it with
    /// the same payload resends instead of duplicating; reusing it with another
    /// payload is typed [`PeerManagerError::MessageIdConflict`]. A write that
    /// may have reached the peer is never reported as definitely undelivered:
    /// after a session loss it stays `Ambiguous` until an acknowledgement
    /// control message arrives. While the peer is not connected the message is
    /// only queued.
    pub async fn send_reliable(
        &self,
        peer_id: DeviceId,
        id: MessageId,
        payload: &[u8],
    ) -> Result<OutboxStatus, PeerManagerError> {
        self.check_payload(payload.len())?;
        let slot = self.slot(peer_id)?;
        let queued = queue_reliable(&slot, id, payload)?;
        if matches!(queued, OutboxStatus::Acknowledged) {
            return Ok(queued);
        }
        let has_actor = slot.lock().command.is_some();
        if !has_actor {
            return Ok(queued);
        }
        let (reply, response) = oneshot::channel();
        match self
            .command(
                peer_id,
                PeerCommand::SendReliable {
                    id,
                    payload: payload.to_vec(),
                    reply,
                },
            )
            .await
        {
            Ok(()) => {}
            Err(PeerManagerError::CommandQueueFull)
            | Err(PeerManagerError::ActorGone)
            | Err(PeerManagerError::NotConnected { .. }) => return Ok(queued),
            Err(error) => return Err(error),
        }
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(reply) => reply.map_err(|_| PeerManagerError::ActorGone)?,
            Err(_) => Ok(queued),
        }
    }

    /// Receive one application message, acknowledging and deduplicating it.
    ///
    /// Duplicates inside the bounded window are acknowledged again but not
    /// returned. Acknowledgement control messages update the outbox and are
    /// not returned. This is at-least-once delivery with a bounded duplicate
    /// window, not exactly-once delivery.
    pub async fn recv_reliable(
        &self,
        peer_id: DeviceId,
    ) -> Result<ReliableMessage, PeerManagerError> {
        let (reply, response) = oneshot::channel();
        self.command(peer_id, PeerCommand::RecvReliable { reply })
            .await?;
        match timeout(self.inner.config.command_timeout, response).await {
            Ok(reply) => reply.map_err(|_| PeerManagerError::ActorGone)?,
            Err(_) => Err(PeerManagerError::CommandTimeout),
        }
    }

    /// Delivery state of one message id, if still remembered.
    pub fn delivery_state(&self, peer_id: DeviceId, id: MessageId) -> Option<OutboxStatus> {
        let slot = self.lock_peers().get(&peer_id).cloned()?;
        let outbox = slot
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        outbox.status(id)
    }

    /// Bounded outbox view for one peer.
    pub fn outbox_snapshot(&self, peer_id: DeviceId) -> Option<OutboxSnapshot> {
        let slot = self.lock_peers().get(&peer_id).cloned()?;
        let outbox = slot
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Some(snapshot_outbox(&outbox))
    }

    /// Per-peer snapshot.
    pub fn peer_snapshot(&self, peer_id: DeviceId) -> Option<PeerSnapshot> {
        let slot = self.lock_peers().get(&peer_id).cloned()?;
        Some(self.snapshot_slot(&slot))
    }

    /// Aggregate and per-peer snapshot.
    pub fn snapshot(&self) -> PeerManagerSnapshot {
        let slots: Vec<Arc<PeerSlot>> = self.lock_peers().values().cloned().collect();
        let peers_detail: Vec<PeerSnapshot> =
            slots.iter().map(|slot| self.snapshot_slot(slot)).collect();
        let connected = peers_detail
            .iter()
            .filter(|peer| matches!(peer.state, PeerState::Connected { .. }))
            .count();
        let connecting = peers_detail
            .iter()
            .filter(|peer| {
                matches!(
                    peer.state,
                    PeerState::Connecting { .. }
                        | PeerState::Racing { .. }
                        | PeerState::Reconnecting { .. }
                        | PeerState::Recovering { .. }
                )
            })
            .count();
        let failed = peers_detail
            .iter()
            .filter(|peer| matches!(peer.state, PeerState::Failed { .. }))
            .count();
        PeerManagerSnapshot {
            peers: peers_detail.len(),
            connected,
            connecting,
            failed,
            aggregate: self.inner.aggregate().snapshot(),
            connectivity: self.inner.metrics.snapshot(),
            pair_scheduling: self
                .inner
                .config
                .pair_scheduler
                .as_ref()
                .map(|scheduler| scheduler.snapshot(Instant::now())),
            peer_snapshots: peers_detail,
        }
    }

    fn snapshot_slot(&self, slot: &PeerSlot) -> PeerSnapshot {
        let runtime = slot.lock();
        let nat = slot.nat_profile.as_ref().map(|profile| {
            let age = profile_age(profile);
            NatEvidenceSnapshot {
                status: profile_status(
                    Some(profile),
                    age,
                    self.inner.config.strategy.max_profile_age,
                ),
                mapping: profile.mapping.known().copied(),
                filtering: profile.filtering.known().copied(),
                confidence: Some(profile.confidence),
                age_ms: age.map(|age| age.as_millis().min(u128::from(u64::MAX)) as u64),
            }
        });
        PeerSnapshot {
            peer_id: slot.peer_id,
            state: runtime.state,
            counters: runtime.counters.snapshot(),
            nat,
            strategy: runtime.strategy,
            recent_events: runtime.events.iter().copied().collect(),
        }
    }

    async fn command(
        &self,
        peer_id: DeviceId,
        command: PeerCommand,
    ) -> Result<(), PeerManagerError> {
        let sender = {
            let slot = self.slot(peer_id)?;
            let runtime = slot.lock();
            match (runtime.state, runtime.command.clone()) {
                (PeerState::Connected { .. }, Some(sender)) => sender,
                (state, _) => return Err(PeerManagerError::NotConnected { peer_id, state }),
            }
        };
        match timeout(self.inner.config.command_timeout, sender.send(command)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(PeerManagerError::ActorGone),
            Err(_) => Err(PeerManagerError::CommandQueueFull),
        }
    }

    fn check_payload(&self, len: usize) -> Result<(), PeerManagerError> {
        if len > self.inner.config.max_payload {
            return Err(PeerManagerError::PayloadTooLarge {
                got: len,
                limit: self.inner.config.max_payload,
            });
        }
        Ok(())
    }

    fn slot(&self, peer_id: DeviceId) -> Result<Arc<PeerSlot>, PeerManagerError> {
        self.lock_peers()
            .get(&peer_id)
            .cloned()
            .ok_or(PeerManagerError::UnknownPeer(peer_id))
    }

    fn lock_peers(&self) -> MutexGuard<'_, BTreeMap<DeviceId, Arc<PeerSlot>>> {
        self.inner
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn stop_slot(&self, slot: &Arc<PeerSlot>, final_state: PeerState) {
        let (cancel, mut task, mut actor, command) = {
            let mut runtime = slot.lock();
            runtime.generation = runtime.generation.wrapping_add(1);
            (
                runtime.cancel.take(),
                runtime.task.take(),
                runtime.actor.take(),
                runtime.command.take(),
            )
        };
        if let Some(cancel) = cancel {
            let _ = cancel.send(());
        }
        if let Some(command) = command.clone() {
            let (reply, _response) = oneshot::channel();
            let _ = command.try_send(PeerCommand::Shutdown { reply });
        }
        if let Some(task) = task.as_mut() {
            if timeout(Duration::from_secs(2), &mut *task).await.is_err() {
                task.abort();
                let _ = task.await;
            }
        }
        if let Some(actor) = actor.as_mut() {
            if timeout(Duration::from_secs(2), &mut *actor).await.is_err() {
                actor.abort();
                let _ = actor.await;
            }
        }
        let mut runtime = slot.lock();
        if !matches!(runtime.state, PeerState::Removed) {
            runtime.state = final_state;
        }
        runtime.command = None;
        if final_state == PeerState::Removed {
            runtime.events.clear();
        }
        runtime.cancel = None;
    }
}

impl Drop for PeerManager {
    fn drop(&mut self) {
        self.inner.shutting_down.store(true, Ordering::Release);
        let peers = match self.inner.peers.lock() {
            Ok(peers) => peers,
            Err(poisoned) => poisoned.into_inner(),
        };
        for slot in peers.values() {
            let mut runtime = slot.lock();
            if let Some(task) = runtime.task.take() {
                task.abort();
            }
            if let Some(actor) = runtime.actor.take() {
                actor.abort();
            }
            runtime.command = None;
            runtime.cancel = None;
        }
    }
}

/// One peer command handled by the session actor.
enum PeerCommand {
    Send {
        payload: Vec<u8>,
        /// Caller-chosen stable id for deduplication after a reconnect.
        id: Option<MessageId>,
        reply: oneshot::Sender<Result<MessageId, PeerManagerError>>,
    },
    Recv {
        reply: oneshot::Sender<Result<Frame, PeerManagerError>>,
    },
    Exchange {
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<Message, PeerManagerError>>,
    },
    Close {
        code: u16,
        reason: String,
        reply: oneshot::Sender<()>,
    },
    PathEvent {
        event: PathEvent,
        reply: oneshot::Sender<Result<PathDiagnostics, PeerManagerError>>,
    },
    Recover {
        reply: oneshot::Sender<Result<(), PeerManagerError>>,
    },
    /// Queue and send one message tracked across recovery.
    SendReliable {
        id: MessageId,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<OutboxStatus, PeerManagerError>>,
    },
    /// Receive one message while acknowledging and deduplicating.
    RecvReliable {
        reply: oneshot::Sender<Result<ReliableMessage, PeerManagerError>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

fn profile_age(profile: &NatProfile) -> Option<Duration> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    let now_ms = now.as_millis().min(u128::from(u64::MAX)) as u64;
    now_ms
        .checked_sub(profile.observed_at_unix_ms)
        .map(Duration::from_millis)
}

fn strategy_for(inner: &PeerManagerInner, slot: &PeerSlot) -> StrategyDecision {
    let runtime = slot.lock();
    let candidates = slot.candidates();
    let has_ipv6 = candidates.iter().any(|c| c.addr.is_ipv6());
    let has_ipv4 = candidates.iter().any(|c| c.addr.is_ipv4());
    let evidence = StrategyEvidence {
        profile: slot.nat_profile.as_ref(),
        profile_age: slot.nat_profile.as_ref().and_then(profile_age),
        punch_attempts: runtime.counters.attempts,
        punch_successes: runtime.counters.successes,
        ipv6_attempts: runtime.counters.ipv6_attempts,
        ipv6_successes: runtime.counters.ipv6_successes,
        ipv4_attempts: runtime.counters.ipv4_attempts,
        ipv4_successes: runtime.counters.ipv4_successes,
        has_ipv6,
        has_ipv4,
    };
    decide(&evidence, &inner.config.strategy)
}

/// Queue a reliable message if it is new, or validate the existing id.
fn queue_reliable(
    slot: &PeerSlot,
    id: MessageId,
    payload: &[u8],
) -> Result<OutboxStatus, PeerManagerError> {
    let mut outbox = slot
        .outbox
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(existing) = outbox.payload(id) {
        if existing != payload {
            return Err(PeerManagerError::MessageIdConflict);
        }
    } else if outbox.is_acknowledged(id) {
        return Ok(OutboxStatus::Acknowledged);
    } else {
        outbox.queue(id, payload)?;
    }
    Ok(outbox.status(id).unwrap_or(OutboxStatus::Queued))
}

/// Validate and remember a fresh ticket for one recovery generation.
fn accept_recovery_ticket(
    inner: &PeerManagerInner,
    slot: &PeerSlot,
    generation: u64,
    ticket: Ticket,
) -> Result<u64, PeerManagerError> {
    match inner.recovery_tickets.submit(
        slot.peer_id,
        ticket,
        generation,
        unix_now(),
        &inner.config.candidate_policy,
    ) {
        Ok(grant) => {
            let bound = grant.generation();
            let mut runtime = slot.lock();
            runtime.counters.recovery_tickets_accepted =
                runtime.counters.recovery_tickets_accepted.saturating_add(1);
            slot.push_event(
                &mut runtime,
                inner.now_ms(),
                PeerEvent::RecoveryTicketAccepted { generation: bound },
            );
            Ok(bound)
        }
        Err(error) => {
            let mut runtime = slot.lock();
            runtime.counters.recovery_tickets_rejected =
                runtime.counters.recovery_tickets_rejected.saturating_add(1);
            slot.push_event(
                &mut runtime,
                inner.now_ms(),
                PeerEvent::RecoveryTicketRejected {
                    reason: RecoveryTicketRejectReason::from(&error),
                },
            );
            Err(PeerManagerError::RecoveryTicket(error))
        }
    }
}

fn snapshot_outbox(outbox: &Outbox) -> OutboxSnapshot {
    let mut snapshot = OutboxSnapshot {
        entries: outbox.len(),
        bytes: outbox.bytes(),
        acknowledged: outbox.completed_len(),
        ..OutboxSnapshot::default()
    };
    for entry in outbox.entries() {
        match entry.state() {
            OutboundState::Queued => snapshot.queued += 1,
            OutboundState::Sent => snapshot.sent += 1,
            OutboundState::Ambiguous => snapshot.ambiguous += 1,
        }
    }
    snapshot
}

fn node_config(
    inner: &PeerManagerInner,
    slot: &PeerSlot,
    family: AddressFamily,
    strategy: &StrategyDecision,
) -> NodeConfig {
    let ip = match family {
        AddressFamily::Ipv4 => {
            IpAddr::V4(inner.config.ipv4_bind_ip.unwrap_or(Ipv4Addr::UNSPECIFIED))
        }
        AddressFamily::Ipv6 => {
            IpAddr::V6(inner.config.ipv6_bind_ip.unwrap_or(Ipv6Addr::UNSPECIFIED))
        }
    };
    let mut config =
        NodeConfig::with_identity(SocketAddr::new(ip, slot.bind_port), inner.identity.clone());
    config.candidate_policy = inner.config.candidate_policy;
    config.punch = inner.config.punch;
    // The adaptive interval must still satisfy PunchConfig's own validation.
    config.punch.timeout = config.punch.timeout.max(strategy.punch_interval);
    config.punch.probe_interval = strategy.punch_interval.min(config.punch.timeout);
    config.punch.max_probes_per_candidate = strategy.max_probes_per_candidate;
    config.punch_wire = inner.config.punch_wire;
    config.transport = inner.config.transport.clone();
    config.ticket_ttl = inner.config.ticket_ttl;
    config.replay = inner.config.replay.clone();
    config.pair_scheduler = inner.config.pair_scheduler.clone();
    config
}

fn record_attempt_started(
    inner: &PeerManagerInner,
    slot: &PeerSlot,
    attempt: u8,
    family: AddressFamily,
    strategy: &StrategyDecision,
    racing_lanes: Option<u8>,
    generation: u64,
) -> bool {
    let mut runtime = slot.lock();
    if runtime.generation != generation
        || !matches!(
            runtime.state,
            PeerState::Connecting { .. } | PeerState::Racing { .. } | PeerState::Recovering { .. }
        )
    {
        return false;
    }
    let recovering = matches!(runtime.state, PeerState::Recovering { .. });
    runtime.state = match racing_lanes {
        Some(lanes) => PeerState::Racing { attempt, lanes },
        None if recovering => PeerState::Recovering { attempt },
        None => PeerState::Connecting { attempt, family },
    };
    runtime.counters.attempts = runtime.counters.attempts.saturating_add(1);
    match family {
        AddressFamily::Ipv4 => {
            runtime.counters.ipv4_attempts = runtime.counters.ipv4_attempts.saturating_add(1)
        }
        AddressFamily::Ipv6 => {
            runtime.counters.ipv6_attempts = runtime.counters.ipv6_attempts.saturating_add(1)
        }
    }
    let snapshot = StrategySnapshot {
        profile_status: strategy.profile_status,
        mapping: strategy.mapping,
        filtering: strategy.filtering,
        confidence: strategy.confidence,
        punch_interval_ms: strategy
            .punch_interval
            .as_millis()
            .min(u128::from(u64::MAX)) as u64,
        max_probes: strategy.max_probes_per_candidate,
        family_preference: strategy.family_preference,
        reason: strategy.reason,
    };
    runtime.strategy = Some(snapshot);
    slot.push_event(
        &mut runtime,
        inner.now_ms(),
        PeerEvent::Strategy {
            profile: strategy.profile_status,
            reason: strategy.reason,
            interval_ms: snapshot.punch_interval_ms,
            probes: snapshot.max_probes,
            family: snapshot.family_preference,
        },
    );
    slot.push_event(
        &mut runtime,
        inner.now_ms(),
        PeerEvent::AttemptStarted { attempt, family },
    );
    if recovering {
        slot.push_event(
            &mut runtime,
            inner.now_ms(),
            PeerEvent::RecoveryAttempt { attempt, family },
        );
    }
    let mut aggregate = inner.aggregate();
    aggregate.attempts = aggregate.attempts.saturating_add(1);
    true
}

fn record_attempt_finished(
    inner: &PeerManagerInner,
    slot: &PeerSlot,
    attempt: u8,
    family: AddressFamily,
    duration: Duration,
    outcome: Result<(), FailureClass>,
) {
    let mut runtime = slot.lock();
    runtime.counters.latency.record(duration);
    let class = outcome.err();
    if class.is_some() {
        runtime.counters.failures = runtime.counters.failures.saturating_add(1);
    }
    {
        let mut aggregate = inner.aggregate();
        if class.is_some() {
            aggregate.failures = aggregate.failures.saturating_add(1);
        }
        aggregate.latency.record(duration);
    }
    slot.push_event(
        &mut runtime,
        inner.now_ms(),
        PeerEvent::AttemptFinished {
            attempt,
            family,
            success: class.is_none(),
            duration_ms: duration.as_millis().min(u128::from(u64::MAX)) as u64,
            class,
        },
    );
}

fn record_fallback(
    inner: &PeerManagerInner,
    slot: &PeerSlot,
    from: AddressFamily,
    to: AddressFamily,
    reason: FamilyReason,
) {
    let mut runtime = slot.lock();
    runtime.counters.ipv4_fallbacks = runtime.counters.ipv4_fallbacks.saturating_add(1);
    {
        let mut aggregate = inner.aggregate();
        aggregate.fallbacks = aggregate.fallbacks.saturating_add(1);
    }
    slot.push_event(
        &mut runtime,
        inner.now_ms(),
        PeerEvent::FamilyFallback { from, to, reason },
    );
}

fn set_failed(slot: &PeerSlot, class: FailureClass, generation: u64) {
    let mut runtime = slot.lock();
    if runtime.generation != generation {
        return;
    }
    runtime.state = PeerState::Failed { class };
}

fn record_cancelled(inner: &PeerManagerInner, slot: &PeerSlot, generation: u64) {
    let mut runtime = slot.lock();
    if runtime.generation != generation {
        return;
    }
    runtime.state = PeerState::Cancelled;
    runtime.counters.cancellations = runtime.counters.cancellations.saturating_add(1);
    {
        let mut aggregate = inner.aggregate();
        aggregate.cancellations = aggregate.cancellations.saturating_add(1);
    }
    slot.push_event(&mut runtime, inner.now_ms(), PeerEvent::Cancelled);
}

fn record_race_lost(
    inner: &PeerManagerInner,
    slot: &PeerSlot,
    family: AddressFamily,
    class: Option<FailureClass>,
    duration: Duration,
) {
    let mut runtime = slot.lock();
    slot.push_event(
        &mut runtime,
        inner.now_ms(),
        PeerEvent::RaceLost {
            family,
            class,
            duration_ms: duration.as_millis().min(u128::from(u64::MAX)) as u64,
        },
    );
}

fn record_race_finished(
    inner: &PeerManagerInner,
    slot: &PeerSlot,
    winner: AddressFamily,
    losers: u8,
    duration: Duration,
) {
    let mut runtime = slot.lock();
    slot.push_event(
        &mut runtime,
        inner.now_ms(),
        PeerEvent::RaceFinished {
            winner,
            losers,
            duration_ms: duration.as_millis().min(u128::from(u64::MAX)) as u64,
        },
    );
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RaceOutcome {
    Won,
    Failed,
    Stale,
}

const RACE_SELECTION_MAGIC: &[u8] = b"VecSpear race selection v1";

fn race_selection_payload(lane: u8) -> Vec<u8> {
    let mut payload = Vec::with_capacity(RACE_SELECTION_MAGIC.len() + 1);
    payload.extend_from_slice(RACE_SELECTION_MAGIC);
    payload.push(lane);
    payload
}

fn parse_race_selection(message: &Message) -> Option<u8> {
    let rest = message.payload.strip_prefix(RACE_SELECTION_MAGIC)?;
    (rest.len() == 1).then(|| rest[0])
}

fn ticket_family(ticket: &Ticket, policy: &CandidatePolicy) -> Option<AddressFamily> {
    let verified = ticket.verify(policy, unix_now()).ok()?;
    let has_ipv6 = verified.candidates().iter().any(|c| c.addr.is_ipv6());
    let has_ipv4 = verified.candidates().iter().any(|c| c.addr.is_ipv4());
    match (has_ipv6, has_ipv4) {
        (true, _) => Some(AddressFamily::Ipv6),
        (false, true) => Some(AddressFamily::Ipv4),
        (false, false) => None,
    }
}

struct CoordinatedLane {
    lane: u8,
    family: AddressFamily,
    duration: Duration,
    result: Result<PeerSession, FailureClass>,
}

async fn collect_tickets<T>(
    receiver: &mut mpsc::Receiver<T>,
    want: usize,
    collect: Duration,
) -> Vec<T> {
    let mut tickets = Vec::with_capacity(want);
    let overall = Instant::now() + collect;
    let settle = Duration::from_millis(25).min(collect);
    let mut last_received: Option<Instant> = None;
    while tickets.len() < want {
        let deadline = last_received
            .map(|last| (last + settle).min(overall))
            .unwrap_or(overall);
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match timeout(remaining, receiver.recv()).await {
            Ok(Some(ticket)) => {
                tickets.push(ticket);
                last_received = Some(Instant::now());
            }
            _ => break,
        }
    }
    tickets
}

async fn await_race_selection(mut session: PeerSession, wait: Duration) -> Option<PeerSession> {
    let deadline = Instant::now() + wait;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            let _ = timeout(
                Duration::from_secs(1),
                session.close(0, "race selection timeout"),
            )
            .await;
            return None;
        }
        match timeout(remaining, session.recv_frame()).await {
            Ok(Ok(Frame::Message(message))) => {
                if parse_race_selection(&message).is_some() {
                    return Some(session);
                }
                let _ = timeout(
                    Duration::from_secs(1),
                    session.close(0, "unexpected race frame"),
                )
                .await;
                return None;
            }
            Ok(Ok(Frame::Ping(ping))) => {
                if session
                    .send_frame(&Frame::Pong(vecspear_protocol::Pong { nonce: ping.nonce }))
                    .await
                    .is_err()
                {
                    return None;
                }
            }
            Ok(Ok(Frame::Pong(_))) => {}
            _ => return None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn coordinated_dial_lane(
    inner: Arc<PeerManagerInner>,
    slot: Arc<PeerSlot>,
    node: Node,
    permit: OwnedSemaphorePermit,
    accept_ticket: Ticket,
    lane: u8,
    family: AddressFamily,
    attempt: u8,
) -> CoordinatedLane {
    let started = Instant::now();
    let duration_timeout = if family == AddressFamily::Ipv6 {
        inner.config.ipv6_attempt_timeout
    } else {
        inner.config.attempt_timeout
    };
    let outcome = timeout(duration_timeout, node.connect(&accept_ticket)).await;
    drop(permit);
    let duration = started.elapsed();
    let result = match outcome {
        Ok(Ok(session)) => Ok(session),
        Ok(Err(error)) => Err(error.failure_class()),
        Err(_) => Err(FailureClass::Timeout),
    };
    record_attempt_finished(
        &inner,
        &slot,
        attempt,
        family,
        duration,
        match result.as_ref().err().copied() {
            Some(class) => Err(class),
            None => Ok(()),
        },
    );
    CoordinatedLane {
        lane,
        family,
        duration,
        result,
    }
}

#[allow(clippy::too_many_arguments)]
async fn coordinated_accept_lane(
    inner: Arc<PeerManagerInner>,
    slot: Arc<PeerSlot>,
    node: Node,
    dial_ticket: Ticket,
    permit: OwnedSemaphorePermit,
    lane: u8,
    family: AddressFamily,
    attempt: u8,
) -> CoordinatedLane {
    let started = Instant::now();
    let duration_timeout = if family == AddressFamily::Ipv6 {
        inner.config.ipv6_attempt_timeout
    } else {
        inner.config.attempt_timeout
    };
    let outcome = timeout(duration_timeout, node.accept(&dial_ticket)).await;
    drop(permit);
    let duration = started.elapsed();
    let result = match outcome {
        Ok(Ok(session)) => Ok(session),
        Ok(Err(error)) => Err(error.failure_class()),
        Err(_) => Err(FailureClass::Timeout),
    };
    record_attempt_finished(
        &inner,
        &slot,
        attempt,
        family,
        duration,
        match result.as_ref().err().copied() {
            Some(class) => Err(class),
            None => Ok(()),
        },
    );
    CoordinatedLane {
        lane,
        family,
        duration,
        result,
    }
}

/// Race several paired lanes and arbitrate exactly one adopted session.
///
/// The dial side is the arbiter: the first authenticated dial lane sends a
/// selection message on its session and adopts it. Accept lanes authenticate
/// independently, then wait for that selection before exposing a session.
async fn run_coordinated_race(
    inner: &Arc<PeerManagerInner>,
    slot: &Arc<PeerSlot>,
    strategy: &StrategyDecision,
    attempt: u8,
    generation: u64,
    peer_tickets: &mut mpsc::Receiver<RaceTicket>,
) -> RaceOutcome {
    let candidates = slot.candidates();
    let has_ipv6 = candidates.iter().any(|c| c.addr.is_ipv6());
    let has_ipv4 = candidates.iter().any(|c| c.addr.is_ipv4());
    let families = plan_families(has_ipv6, has_ipv4, strategy.family_preference);
    let plan = lane_distribution(&families, inner.config.max_race_lanes);
    if plan.is_empty() {
        return RaceOutcome::Failed;
    }
    let lane_count = plan.len().min(u8::MAX as usize) as u8;
    let race_started = Instant::now();

    if slot.mode == PeerMode::Accept {
        let mut local: Vec<(u8, AddressFamily, Node, OwnedSemaphorePermit, Instant)> = Vec::new();
        for (index, (family, _, _)) in plan.iter().enumerate() {
            let lane = index.min(u8::MAX as usize) as u8;
            let permit = match Arc::clone(&inner.attempts).acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => break,
            };
            let config = node_config(inner, slot, *family, strategy);
            let started = Instant::now();
            match Node::bind_with_metrics(config, Arc::clone(&inner.metrics)).await {
                Ok(node) => {
                    if let Some(sender) = &slot.race_tickets {
                        if sender
                            .try_send(RaceTicket::new(lane, node.ticket().clone()))
                            .is_err()
                        {
                            drop(permit);
                            record_attempt_finished(
                                inner,
                                slot,
                                attempt,
                                *family,
                                started.elapsed(),
                                Err(FailureClass::Resource),
                            );
                            continue;
                        }
                    }
                    if record_attempt_started(
                        inner,
                        slot,
                        attempt,
                        *family,
                        strategy,
                        Some(lane_count),
                        generation,
                    ) {
                        local.push((lane, *family, node, permit, started));
                    } else {
                        drop(permit);
                    }
                }
                Err(error) => {
                    drop(permit);
                    record_attempt_finished(
                        inner,
                        slot,
                        attempt,
                        *family,
                        started.elapsed(),
                        Err(error.failure_class()),
                    );
                }
            }
        }
        if local.is_empty() {
            return RaceOutcome::Failed;
        }
        let mut paired: Vec<Option<RaceTicket>> = (0..lane_count as usize).map(|_| None).collect();
        for ticket in
            collect_tickets(peer_tickets, local.len(), inner.config.race_collect_timeout).await
        {
            if let Some(slot) = paired.get_mut(ticket.lane as usize) {
                if slot.is_none() {
                    *slot = Some(ticket);
                }
            }
        }
        let mut set = JoinSet::new();
        for (lane, family, node, permit, _) in local {
            let Some(dial_ticket) = paired[lane as usize].take() else {
                drop(node);
                drop(permit);
                record_attempt_finished(
                    inner,
                    slot,
                    attempt,
                    family,
                    Duration::ZERO,
                    Err(FailureClass::Timeout),
                );
                continue;
            };
            set.spawn(coordinated_accept_lane(
                Arc::clone(inner),
                Arc::clone(slot),
                node,
                dial_ticket.ticket,
                permit,
                lane,
                family,
                attempt,
            ));
        }
        if set.is_empty() {
            return RaceOutcome::Failed;
        }
        let mut readers: JoinSet<Option<(AddressFamily, PeerSession)>> = JoinSet::new();
        loop {
            if set.is_empty() && readers.is_empty() {
                return RaceOutcome::Failed;
            }
            tokio::select! {
                joined = set.join_next(), if !set.is_empty() => {
                    match joined {
                        Some(Ok(CoordinatedLane { family, result: Ok(session), .. })) => {
                            let wait = inner.config.command_timeout;
                            readers.spawn(async move {
                                await_race_selection(session, wait).await.map(|session| (family, session))
                            });
                        }
                        Some(Ok(CoordinatedLane { family, duration, result: Err(class), .. })) => {
                            record_race_lost(inner, slot, family, Some(class), duration);
                        }
                        Some(Err(_)) | None => {
                            if set.is_empty() && readers.is_empty() {
                                return RaceOutcome::Failed;
                            }
                        }
                    }
                }
                selected = readers.join_next(), if !readers.is_empty() => {
                    match selected {
                        Some(Ok(Some((family, session)))) => {
                            set.abort_all();
                            readers.abort_all();
                            while let Some(other) = set.join_next().await {
                                if let Ok(CoordinatedLane { family, duration, result, .. }) = other {
                                    match result {
                                        Ok(loser) => { loser.close(0, "race lost").await; record_race_lost(inner, slot, family, None, duration); }
                                        Err(class) => record_race_lost(inner, slot, family, Some(class), duration),
                                    }
                                }
                            }
                            while readers.join_next().await.is_some() {}
                            if establish_session(inner, slot, session, family, generation) {
                                record_race_finished(
                                    inner,
                                    slot,
                                    family,
                                    lane_count.saturating_sub(1),
                                    race_started.elapsed(),
                                );
                                return RaceOutcome::Won;
                            }
                            return RaceOutcome::Stale;
                        }
                        Some(Ok(None)) => {}
                        Some(Err(_)) => {}
                        None => {
                            if set.is_empty() {
                                return RaceOutcome::Failed;
                            }
                        }
                    }
                }
            }
        }
    }

    // Dial side: collect the accept side's lane tickets, bind one node per
    // lane index, publish the matching lane ticket, then connect.
    let accept_tickets = collect_tickets(
        peer_tickets,
        inner.config.max_race_lanes,
        inner.config.race_collect_timeout,
    )
    .await;
    if accept_tickets.is_empty() {
        return RaceOutcome::Failed;
    }
    let lanes = accept_tickets.len().min(u8::MAX as usize) as u8;
    let mut set = JoinSet::new();
    for accept in accept_tickets {
        let lane = accept.lane;
        let Some(family) = ticket_family(&accept.ticket, &inner.config.candidate_policy) else {
            continue;
        };
        let permit = match Arc::clone(&inner.attempts).acquire_owned().await {
            Ok(permit) => permit,
            Err(_) => break,
        };
        let config = node_config(inner, slot, family, strategy);
        let started = Instant::now();
        if !record_attempt_started(
            inner,
            slot,
            attempt,
            family,
            strategy,
            Some(lanes),
            generation,
        ) {
            drop(permit);
            continue;
        }
        let node = match Node::bind_with_metrics(config, Arc::clone(&inner.metrics)).await {
            Ok(node) => node,
            Err(error) => {
                drop(permit);
                record_attempt_finished(
                    inner,
                    slot,
                    attempt,
                    family,
                    started.elapsed(),
                    Err(error.failure_class()),
                );
                continue;
            }
        };
        let Some(sender) = &slot.race_tickets else {
            drop(permit);
            return RaceOutcome::Failed;
        };
        if sender
            .try_send(RaceTicket::new(lane, node.ticket().clone()))
            .is_err()
        {
            drop(permit);
            record_attempt_finished(
                inner,
                slot,
                attempt,
                family,
                started.elapsed(),
                Err(FailureClass::Resource),
            );
            continue;
        }
        set.spawn(coordinated_dial_lane(
            Arc::clone(inner),
            Arc::clone(slot),
            node,
            permit,
            accept.ticket,
            lane,
            family,
            attempt,
        ));
    }
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(CoordinatedLane {
                lane,
                family,
                duration,
                result: Ok(mut session),
            }) => {
                if session
                    .send_message(&race_selection_payload(lane))
                    .await
                    .is_err()
                {
                    continue;
                }
                set.abort_all();
                while let Some(other) = set.join_next().await {
                    if let Ok(CoordinatedLane {
                        family,
                        duration,
                        result,
                        ..
                    }) = other
                    {
                        match result {
                            Ok(loser) => {
                                loser.close(0, "race lost").await;
                                record_race_lost(inner, slot, family, None, duration);
                            }
                            Err(class) => {
                                record_race_lost(inner, slot, family, Some(class), duration)
                            }
                        }
                    }
                }
                if establish_session(inner, slot, session, family, generation) {
                    record_race_finished(inner, slot, family, lanes.saturating_sub(1), duration);
                    return RaceOutcome::Won;
                }
                return RaceOutcome::Stale;
            }
            Ok(CoordinatedLane {
                family,
                duration,
                result: Err(class),
                ..
            }) => {
                record_race_lost(inner, slot, family, Some(class), duration);
            }
            Err(_) => {}
        }
    }
    RaceOutcome::Failed
}

struct LaneOutcome {
    family: AddressFamily,
    duration: Duration,
    result: Result<PeerSession, FailureClass>,
}

/// Distribute bounded lanes across families, giving every family one lane and
/// the preferred family the extra lanes.
fn lane_distribution(
    families: &FamilySelection,
    max_lanes: usize,
) -> Vec<(AddressFamily, usize, usize)> {
    let families = families.plan.as_slice();
    if families.is_empty() {
        return Vec::new();
    }
    let total = max_lanes.min(MAX_RACE_LANES);
    if total < families.len() {
        return Vec::new();
    }
    let mut counts = vec![0usize; families.len()];
    for index in 0..total {
        counts[index % families.len()] += 1;
    }
    let mut lanes = Vec::with_capacity(total);
    for (index, family) in families.iter().enumerate() {
        for lane in 0..counts[index] {
            lanes.push((*family, lane, counts[index]));
        }
    }
    lanes
}

async fn race_attempt(
    inner: &Arc<PeerManagerInner>,
    slot: &Arc<PeerSlot>,
    strategy: &StrategyDecision,
    attempt: u8,
    families: &FamilySelection,
    generation: u64,
) -> RaceOutcome {
    let lanes = lane_distribution(families, inner.config.max_race_lanes);
    if lanes.is_empty() {
        return RaceOutcome::Failed;
    }
    let lane_count = lanes.len();
    let lane_label = lane_count.min(u8::MAX as usize) as u8;
    {
        let mut runtime = slot.lock();
        if runtime.generation != generation {
            return RaceOutcome::Stale;
        }
        runtime.state = PeerState::Racing {
            attempt,
            lanes: lane_label,
        };
        slot.push_event(
            &mut runtime,
            inner.now_ms(),
            PeerEvent::RaceStarted {
                attempt,
                lanes: lane_label,
            },
        );
    }

    let mut set = JoinSet::new();
    for (family, lane, family_lanes) in lanes {
        let inner = Arc::clone(inner);
        let slot = Arc::clone(slot);
        let peer_ticket = slot.ticket().ticket;
        let strategy = *strategy;
        set.spawn(async move {
            race_lane(
                inner,
                slot,
                peer_ticket,
                attempt,
                family,
                strategy,
                generation,
                lane,
                family_lanes,
            )
            .await
        });
    }

    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(LaneOutcome {
                family,
                duration,
                result: Ok(session),
            }) => {
                set.abort_all();
                while let Some(other) = set.join_next().await {
                    if let Ok(LaneOutcome {
                        family,
                        duration,
                        result,
                    }) = other
                    {
                        match result {
                            Ok(loser) => {
                                loser.close(0, "race lost").await;
                                record_race_lost(inner, slot, family, None, duration);
                            }
                            Err(class) => {
                                record_race_lost(inner, slot, family, Some(class), duration)
                            }
                        }
                    }
                }
                if establish_session(inner, slot, session, family, generation) {
                    record_race_finished(
                        inner,
                        slot,
                        family,
                        lane_count.saturating_sub(1) as u8,
                        duration,
                    );
                    return RaceOutcome::Won;
                }
                return RaceOutcome::Stale;
            }
            Ok(LaneOutcome {
                family,
                duration,
                result: Err(class),
            }) => record_race_lost(inner, slot, family, Some(class), duration),
            Err(error) if error.is_cancelled() => {}
            Err(_) => {}
        }
    }
    RaceOutcome::Failed
}

#[allow(clippy::too_many_arguments)]
async fn race_lane(
    inner: Arc<PeerManagerInner>,
    slot: Arc<PeerSlot>,
    peer_ticket: Ticket,
    attempt: u8,
    family: AddressFamily,
    strategy: StrategyDecision,
    generation: u64,
    lane: usize,
    lanes: usize,
) -> LaneOutcome {
    let started = Instant::now();
    let permit = match Arc::clone(&inner.attempts).acquire_owned().await {
        Ok(permit) => permit,
        Err(_) => {
            return LaneOutcome {
                family,
                duration: started.elapsed(),
                result: Err(FailureClass::Other),
            }
        }
    };
    if slot.lock().generation != generation {
        drop(permit);
        return LaneOutcome {
            family,
            duration: started.elapsed(),
            result: Err(FailureClass::Cancelled),
        };
    }
    let config = node_config(&inner, &slot, family, &strategy);
    if !record_attempt_started(
        &inner,
        &slot,
        attempt,
        family,
        &strategy,
        Some(lanes.min(u8::MAX as usize) as u8),
        generation,
    ) {
        drop(permit);
        return LaneOutcome {
            family,
            duration: started.elapsed(),
            result: Err(FailureClass::Cancelled),
        };
    }
    let node = match Node::bind_with_metrics(config, Arc::clone(&inner.metrics)).await {
        Ok(node) => node,
        Err(error) => {
            drop(permit);
            let duration = started.elapsed();
            let class = error.failure_class();
            record_attempt_finished(&inner, &slot, attempt, family, duration, Err(class));
            return LaneOutcome {
                family,
                duration,
                result: Err(class),
            };
        }
    };
    if let Some(sender) = &slot.local_tickets {
        if sender.try_send(node.ticket().clone()).is_err() {
            drop(permit);
            let duration = started.elapsed();
            record_attempt_finished(
                &inner,
                &slot,
                attempt,
                family,
                duration,
                Err(FailureClass::Resource),
            );
            return LaneOutcome {
                family,
                duration,
                result: Err(FailureClass::Resource),
            };
        }
    }
    let duration_timeout = if family == AddressFamily::Ipv6 {
        inner.config.ipv6_attempt_timeout
    } else {
        inner.config.attempt_timeout
    };
    let outcome = timeout(
        duration_timeout,
        node.connect_lane(&peer_ticket, lane, lanes),
    )
    .await;
    drop(permit);
    let duration = started.elapsed();
    let result = match outcome {
        Ok(Ok(session)) => Ok(session),
        Ok(Err(error)) => Err(error.failure_class()),
        Err(_) => Err(FailureClass::Timeout),
    };
    let class = result.as_ref().err().copied();
    record_attempt_finished(
        &inner,
        &slot,
        attempt,
        family,
        duration,
        match class {
            Some(class) => Err(class),
            None => Ok(()),
        },
    );
    LaneOutcome {
        family,
        duration,
        result,
    }
}

/// Bounded recovery round parameters.
#[derive(Debug, Clone, Copy)]
struct RecoveryRun {
    policy: ReconnectPolicy,
}

/// Discards any pending fresh ticket when one recovery run ends.
struct RecoveryTicketCleanup<'a> {
    book: &'a RecoveryTicketBook,
    peer_id: DeviceId,
    generation: u64,
}

impl Drop for RecoveryTicketCleanup<'_> {
    fn drop(&mut self) {
        self.book.discard(self.peer_id, self.generation);
    }
}

async fn run_peer(
    inner: Arc<PeerManagerInner>,
    slot: Arc<PeerSlot>,
    mut cancel: oneshot::Receiver<()>,
    generation: u64,
    recovery: Option<RecoveryRun>,
) {
    let mut peer_race_tickets = slot
        .peer_race_tickets
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    let mut attempt = 0u8;
    let max_attempts = recovery.map_or(u32::from(inner.config.max_attempts_per_peer), |run| {
        run.policy.max_attempts.min(u32::from(u8::MAX))
    });
    let mut last_class = FailureClass::Timeout;
    let mut fresh_ticket: Option<RecoveryTicketGrant> = None;
    let mut effective_mode = slot.mode;
    let _ticket_cleanup = recovery.map(|_| RecoveryTicketCleanup {
        book: &inner.recovery_tickets,
        peer_id: slot.peer_id,
        generation,
    });
    loop {
        attempt = attempt.saturating_add(1);
        if recovery.is_some() {
            // Drain a bounded number of application-delivered fresh tickets.
            // The channel itself bounds buffering; the app owns authentication.
            {
                let mut guard = slot
                    .recovery_tickets
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(receiver) = guard.as_mut() {
                    for _ in 0..8 {
                        match receiver.try_recv() {
                            Ok(ticket) => {
                                let _ = accept_recovery_ticket(&inner, &slot, generation, ticket);
                            }
                            Err(mpsc::error::TryRecvError::Empty) => break,
                            Err(mpsc::error::TryRecvError::Disconnected) => {
                                *guard = None;
                                break;
                            }
                        }
                    }
                }
            }
            if fresh_ticket.is_none() {
                match inner
                    .recovery_tickets
                    .take(slot.peer_id, generation, unix_now())
                {
                    Ok(Some(grant)) => {
                        slot.replace_ticket(grant.ticket().clone(), grant.verified().clone());
                        fresh_ticket = Some(grant);
                        let mut runtime = slot.lock();
                        slot.push_event(
                            &mut runtime,
                            inner.now_ms(),
                            PeerEvent::RecoveryTicketUsed { attempt },
                        );
                    }
                    Ok(None) => {}
                    Err(RecoveryTicketError::StaleGeneration { submitted, .. }) => {
                        inner.recovery_tickets.discard(slot.peer_id, submitted);
                        let mut runtime = slot.lock();
                        runtime.counters.recovery_tickets_rejected =
                            runtime.counters.recovery_tickets_rejected.saturating_add(1);
                        slot.push_event(
                            &mut runtime,
                            inner.now_ms(),
                            PeerEvent::RecoveryTicketRejected {
                                reason: RecoveryTicketRejectReason::Stale,
                            },
                        );
                    }
                    Err(error) => {
                        let mut runtime = slot.lock();
                        runtime.counters.recovery_tickets_rejected =
                            runtime.counters.recovery_tickets_rejected.saturating_add(1);
                        slot.push_event(
                            &mut runtime,
                            inner.now_ms(),
                            PeerEvent::RecoveryTicketRejected {
                                reason: RecoveryTicketRejectReason::from(&error),
                            },
                        );
                    }
                }
            }
            let stale_limit = inner.config.recovery.max_stale_ticket_attempts;
            if stale_limit > 0 && u32::from(attempt) > stale_limit && fresh_ticket.is_none() {
                let mut runtime = slot.lock();
                if runtime.generation == generation {
                    runtime.counters.recovery_failures =
                        runtime.counters.recovery_failures.saturating_add(1);
                    runtime.state = PeerState::Failed {
                        class: FailureClass::Timeout,
                    };
                    slot.push_event(
                        &mut runtime,
                        inner.now_ms(),
                        PeerEvent::RecoveryTicketUnavailable { attempt },
                    );
                    slot.push_event(
                        &mut runtime,
                        inner.now_ms(),
                        PeerEvent::RecoveryAbandoned {
                            class: FailureClass::Timeout,
                        },
                    );
                    let mut aggregate = inner.aggregate();
                    aggregate.recovery_failures = aggregate.recovery_failures.saturating_add(1);
                }
                return;
            }
            effective_mode = recovery_mode(&inner, &slot, attempt);
            if effective_mode != slot.mode && attempt > 1 {
                let mut runtime = slot.lock();
                slot.push_event(
                    &mut runtime,
                    inner.now_ms(),
                    PeerEvent::RecoveryRole {
                        mode: effective_mode,
                    },
                );
            }
        }
        let strategy = strategy_for(&inner, &slot);
        let candidates = slot.candidates();
        let has_ipv6 = candidates.iter().any(|c| c.addr.is_ipv6());
        let has_ipv4 = candidates.iter().any(|c| c.addr.is_ipv4());
        let families = plan_families(has_ipv6, has_ipv4, strategy.family_preference);
        if families.plan.as_slice().is_empty() {
            set_failed(&slot, FailureClass::NoCandidates, generation);
            return;
        }
        if inner.config.race_families && slot.race_tickets.is_some() {
            if let Some(peer_ticket_rx) = peer_race_tickets.as_mut() {
                let race = run_coordinated_race(
                    &inner,
                    &slot,
                    &strategy,
                    attempt,
                    generation,
                    peer_ticket_rx,
                );
                let outcome = tokio::select! {
                    _ = &mut cancel => {
                        record_cancelled(&inner, &slot, generation);
                        return;
                    }
                    outcome = race => outcome,
                };
                match outcome {
                    RaceOutcome::Won | RaceOutcome::Stale => return,
                    RaceOutcome::Failed => {
                        last_class = FailureClass::Timeout;
                        if recovery.is_none() {
                            set_failed(&slot, FailureClass::Timeout, generation);
                            return;
                        }
                    }
                }
            }
        }
        if inner.config.race_families
            && effective_mode == PeerMode::Dial
            && families.plan.as_slice().len() > 1
            && inner.config.max_race_lanes >= families.plan.as_slice().len()
        {
            let race = race_attempt(&inner, &slot, &strategy, attempt, &families, generation);
            let outcome = tokio::select! {
                _ = &mut cancel => {
                    // Dropping the race future aborts every lane.
                    record_cancelled(&inner, &slot, generation);
                    return;
                }
                outcome = race => outcome,
            };
            match outcome {
                RaceOutcome::Won | RaceOutcome::Stale => return,
                RaceOutcome::Failed => {}
            }
        } else {
            let mut tried_ipv6 = false;
            for family in families.plan.as_slice() {
                if *family == AddressFamily::Ipv4 && tried_ipv6 {
                    record_fallback(
                        &inner,
                        &slot,
                        AddressFamily::Ipv6,
                        AddressFamily::Ipv4,
                        families.reason,
                    );
                }
                if *family == AddressFamily::Ipv6 {
                    tried_ipv6 = true;
                }
                let permit = tokio::select! {
                    _ = &mut cancel => {
                        record_cancelled(&inner, &slot, generation);
                        return;
                    }
                    permit = Arc::clone(&inner.attempts).acquire_owned() => permit,
                };
                let Ok(permit) = permit else {
                    set_failed(&slot, FailureClass::Other, generation);
                    return;
                };
                let duration_timeout = if *family == AddressFamily::Ipv6 {
                    inner.config.ipv6_attempt_timeout
                } else {
                    inner.config.attempt_timeout
                };
                let config = node_config(&inner, &slot, *family, &strategy);
                let started = Instant::now();
                if !record_attempt_started(
                    &inner, &slot, attempt, *family, &strategy, None, generation,
                ) {
                    return;
                }
                let node = match Node::bind_with_metrics(config, Arc::clone(&inner.metrics)).await {
                    Ok(node) => node,
                    Err(error) => {
                        drop(permit);
                        last_class = error.failure_class();
                        record_attempt_finished(
                            &inner,
                            &slot,
                            attempt,
                            *family,
                            started.elapsed(),
                            Err(error.failure_class()),
                        );
                        continue;
                    }
                };
                if let Some(sender) = &slot.local_tickets {
                    if sender.try_send(node.ticket().clone()).is_err() {
                        drop(permit);
                        record_attempt_finished(
                            &inner,
                            &slot,
                            attempt,
                            *family,
                            started.elapsed(),
                            Err(FailureClass::Resource),
                        );
                        set_failed(&slot, FailureClass::Resource, generation);
                        return;
                    }
                }
                let peer_ticket = slot.ticket().ticket;
                let outcome = tokio::select! {
                    _ = &mut cancel => {
                        drop(permit);
                        record_cancelled(&inner, &slot, generation);
                        return;
                    }
                    result = timeout(duration_timeout, async {
                        match effective_mode {
                            PeerMode::Dial => node.connect(&peer_ticket).await,
                            PeerMode::Accept => node.accept(&peer_ticket).await,
                        }
                    }) => result,
                };
                drop(permit);
                match outcome {
                    Ok(Ok(session)) => {
                        record_attempt_finished(
                            &inner,
                            &slot,
                            attempt,
                            *family,
                            started.elapsed(),
                            Ok(()),
                        );
                        let _ = establish_session(&inner, &slot, session, *family, generation);
                        return;
                    }
                    Ok(Err(error)) => {
                        last_class = error.failure_class();
                        record_attempt_finished(
                            &inner,
                            &slot,
                            attempt,
                            *family,
                            started.elapsed(),
                            Err(error.failure_class()),
                        );
                    }
                    Err(_) => {
                        last_class = FailureClass::Timeout;
                        record_attempt_finished(
                            &inner,
                            &slot,
                            attempt,
                            *family,
                            started.elapsed(),
                            Err(FailureClass::Timeout),
                        );
                    }
                }
            }
        }
        if u32::from(attempt) >= max_attempts {
            match recovery {
                Some(_) => {
                    let mut runtime = slot.lock();
                    if runtime.generation == generation {
                        runtime.counters.recovery_failures =
                            runtime.counters.recovery_failures.saturating_add(1);
                        runtime.state = PeerState::Failed { class: last_class };
                        slot.push_event(
                            &mut runtime,
                            inner.now_ms(),
                            PeerEvent::RecoveryAbandoned { class: last_class },
                        );
                        let mut aggregate = inner.aggregate();
                        aggregate.recovery_failures = aggregate.recovery_failures.saturating_add(1);
                    }
                }
                None => set_failed(&slot, FailureClass::Timeout, generation),
            }
            return;
        }
        let delay = {
            let mut runtime = slot.lock();
            if runtime.generation != generation {
                return;
            }
            if recovery.is_some() {
                runtime.state = PeerState::Recovering {
                    attempt: attempt.saturating_add(1),
                };
            } else {
                runtime.state = PeerState::Reconnecting {
                    attempt: attempt.saturating_add(1),
                };
            }
            runtime.counters.reconnects = runtime.counters.reconnects.saturating_add(1);
            let delay = recovery.map_or(inner.config.retry_backoff, |run| {
                run.policy.backoff(u32::from(attempt.saturating_sub(1)))
            });
            slot.push_event(
                &mut runtime,
                inner.now_ms(),
                PeerEvent::ReconnectScheduled {
                    attempt: attempt.saturating_add(1),
                    delay_ms: delay.as_millis().min(u128::from(u64::MAX)) as u64,
                },
            );
            delay
        };
        tokio::select! {
            _ = &mut cancel => {
                record_cancelled(&inner, &slot, generation);
                return;
            }
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

fn establish_session(
    inner: &Arc<PeerManagerInner>,
    slot: &Arc<PeerSlot>,
    session: PeerSession,
    family: AddressFamily,
    generation: u64,
) -> bool {
    let (command_tx, command_rx) = mpsc::channel(inner.config.command_capacity);
    let mut runtime = slot.lock();
    let recovery_attempt = if runtime.generation == generation {
        match runtime.state {
            PeerState::Recovering { attempt } => Some(attempt),
            _ => None,
        }
    } else {
        None
    };
    let current = runtime.generation == generation
        && matches!(
            runtime.state,
            PeerState::Connecting { .. } | PeerState::Racing { .. } | PeerState::Recovering { .. }
        );
    if !current {
        if recovery_attempt.is_some() || matches!(runtime.state, PeerState::Recovering { .. }) {
            runtime.counters.stale_recoveries = runtime.counters.stale_recoveries.saturating_add(1);
        }
        slot.push_event(
            &mut runtime,
            inner.now_ms(),
            PeerEvent::StaleAttemptDiscarded { family },
        );
        // Close off the async path; no mutex guard may cross an await.
        tokio::spawn(async move {
            session.close(0, "stale attempt").await;
        });
        return false;
    }
    runtime.state = PeerState::Connected { family };
    runtime.command = Some(command_tx);
    runtime.counters.successes = runtime.counters.successes.saturating_add(1);
    match family {
        AddressFamily::Ipv4 => {
            runtime.counters.ipv4_successes = runtime.counters.ipv4_successes.saturating_add(1)
        }
        AddressFamily::Ipv6 => {
            runtime.counters.ipv6_successes = runtime.counters.ipv6_successes.saturating_add(1)
        }
    }
    slot.push_event(
        &mut runtime,
        inner.now_ms(),
        PeerEvent::SessionEstablished { family },
    );
    if let Some(attempt) = recovery_attempt {
        runtime.counters.recovery_successes = runtime.counters.recovery_successes.saturating_add(1);
        slot.push_event(
            &mut runtime,
            inner.now_ms(),
            PeerEvent::RecoveryFinished { attempt, family },
        );
    }
    let actor = tokio::spawn(session_actor(
        Arc::clone(inner),
        Arc::clone(slot),
        session,
        command_rx,
        generation,
    ));
    runtime.actor = Some(actor);
    drop(runtime);
    {
        let mut aggregate = inner.aggregate();
        aggregate.successes = aggregate.successes.saturating_add(1);
        if recovery_attempt.is_some() {
            aggregate.recovery_successes = aggregate.recovery_successes.saturating_add(1);
        }
    }
    true
}

async fn session_actor(
    inner: Arc<PeerManagerInner>,
    slot: Arc<PeerSlot>,
    session: PeerSession,
    mut commands: mpsc::Receiver<PeerCommand>,
    generation: u64,
) {
    let mut session = Some(session);
    let mut failure: Option<FailureClass> = None;
    let mut forced: Option<FailureClass> = None;
    let mut lost_deadline: Option<Instant> = None;
    let command_timeout = inner.config.command_timeout;
    let mut ticker = tokio::time::interval(Duration::from_millis(250));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // A replacement session resends every unacknowledged message with its
    // original id. Ambiguous entries stay ambiguous until a real ack.
    if let Some(live) = session.as_mut() {
        let pending: Vec<(MessageId, Vec<u8>)> = {
            let outbox = slot
                .outbox
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            outbox
                .resendable()
                .map(|entry| (entry.id(), entry.payload().to_vec()))
                .collect()
        };
        let mut resent = 0u16;
        let deadline = Instant::now() + command_timeout;
        for (id, payload) in pending {
            if Instant::now() >= deadline {
                break;
            }
            match timeout(command_timeout, live.send_message_with_id(id, &payload)).await {
                Ok(Ok(())) => {
                    if let Ok(mut outbox) = slot.outbox.lock() {
                        let _ = outbox.mark_resent(id);
                    }
                    resent = resent.saturating_add(1);
                }
                _ => break,
            }
        }
        if resent > 0 {
            let mut runtime = slot.lock();
            runtime.counters.reliable_resends = runtime
                .counters
                .reliable_resends
                .saturating_add(u64::from(resent));
            slot.push_event(
                &mut runtime,
                inner.now_ms(),
                PeerEvent::ReliableResent { count: resent },
            );
        }
    }
    loop {
        tokio::select! {
            command = commands.recv() => {
                let Some(command) = command else { break };
                match command {
                    PeerCommand::Send { payload, id, reply } => {
                        let Some(live) = session.as_mut() else {
                            let _ = reply.send(Err(PeerManagerError::ActorGone));
                            continue;
                        };
                        let result = match id {
                            Some(id) => match timeout(command_timeout, live.send_message_with_id(id, &payload)).await {
                                Ok(Ok(())) => Ok(id),
                                Ok(Err(error)) => {
                                    failure = Some(error.failure_class());
                                    Err(PeerManagerError::Node(error))
                                }
                                Err(_) => Err(PeerManagerError::CommandTimeout),
                            },
                            None => match timeout(command_timeout, live.send_message(&payload)).await {
                                Ok(Ok(id)) => Ok(id),
                                Ok(Err(error)) => {
                                    failure = Some(error.failure_class());
                                    Err(PeerManagerError::Node(error))
                                }
                                Err(_) => Err(PeerManagerError::CommandTimeout),
                            },
                        };
                        let closed = live.is_closed();
                        if result.is_ok() {
                            failure = None;
                        }
                        let _ = reply.send(result);
                        if closed { break; }
                    }
                    PeerCommand::Recv { reply } => {
                        let Some(live) = session.as_mut() else {
                            let _ = reply.send(Err(PeerManagerError::ActorGone));
                            continue;
                        };
                        let result = match timeout(command_timeout, live.recv_frame()).await {
                            Ok(Ok(frame)) => Ok(frame),
                            Ok(Err(error)) => {
                                failure = Some(error.failure_class());
                                Err(PeerManagerError::Node(error))
                            }
                            Err(_) => Err(PeerManagerError::CommandTimeout),
                        };
                        let closed = live.is_closed();
                        if result.is_ok() {
                            failure = None;
                        }
                        let _ = reply.send(result);
                        if closed { break; }
                    }
                    PeerCommand::Exchange { payload, reply } => {
                        let Some(live) = session.as_mut() else {
                            let _ = reply.send(Err(PeerManagerError::ActorGone));
                            continue;
                        };
                        let result = match timeout(command_timeout, live.exchange(&payload)).await {
                            Ok(Ok(message)) => Ok(message),
                            Ok(Err(error)) => {
                                failure = Some(error.failure_class());
                                Err(PeerManagerError::Node(error))
                            }
                            Err(_) => Err(PeerManagerError::CommandTimeout),
                        };
                        let closed = live.is_closed();
                        if result.is_ok() {
                            failure = None;
                        }
                        let _ = reply.send(result);
                        if closed { break; }
                    }
                    PeerCommand::SendReliable { id, payload, reply } => {
                        let Some(live) = session.as_mut() else {
                            let _ = reply.send(Err(PeerManagerError::ActorGone));
                            continue;
                        };
                        let prepared = {
                            let mut outbox = slot
                                .outbox
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let result = match outbox.payload(id) {
                                Some(existing) if existing != payload.as_slice() => {
                                    Err(PeerManagerError::MessageIdConflict)
                                }
                                Some(_) => outbox.mark_sent(id).map_err(PeerManagerError::Resume),
                                None if outbox.is_acknowledged(id) => Ok(()),
                                None => outbox
                                    .queue(id, &payload)
                                    .and_then(|()| outbox.mark_sent(id))
                                    .map_err(PeerManagerError::Resume),
                            };
                            result.map(|()| outbox.status(id).unwrap_or(OutboxStatus::Queued))
                        };
                        match prepared {
                            Ok(OutboxStatus::Acknowledged) => {
                                let _ = reply.send(Ok(OutboxStatus::Acknowledged));
                                continue;
                            }
                            Ok(_) => {}
                            Err(error) => {
                                let _ = reply.send(Err(error));
                                continue;
                            }
                        }
                        let result = match timeout(
                            command_timeout,
                            live.send_message_with_id(id, &payload),
                        )
                        .await
                        {
                            Ok(Ok(())) => {
                                let mut runtime = slot.lock();
                                runtime.counters.reliable_sends =
                                    runtime.counters.reliable_sends.saturating_add(1);
                                Ok(OutboxStatus::Sent)
                            }
                            Ok(Err(error)) => {
                                failure = Some(error.failure_class());
                                Err(PeerManagerError::Node(error))
                            }
                            Err(_) => Err(PeerManagerError::CommandTimeout),
                        };
                        let closed = live.is_closed();
                        if result.is_ok() {
                            failure = None;
                        }
                        let _ = reply.send(result);
                        if closed {
                            break;
                        }
                    }
                    PeerCommand::RecvReliable { reply } => {
                        let Some(live) = session.as_mut() else {
                            let _ = reply.send(Err(PeerManagerError::ActorGone));
                            continue;
                        };
                        let outcome = timeout(command_timeout, async {
                            loop {
                                let frame =
                                    live.recv_frame().await.map_err(PeerManagerError::Node)?;
                                match frame {
                                    Frame::Message(message) => {
                                        if let Some(acked) = parse_ack_control(&message) {
                                            let outstanding = {
                                                let mut outbox = slot.outbox.lock().unwrap_or_else(
                                                    std::sync::PoisonError::into_inner,
                                                );
                                                outbox.acknowledge(acked);
                                                outbox.len().min(usize::from(u16::MAX)) as u16
                                            };
                                            let mut runtime = slot.lock();
                                            runtime.counters.acknowledgements = runtime
                                                .counters
                                                .acknowledgements
                                                .saturating_add(1);
                                            slot.push_event(
                                                &mut runtime,
                                                inner.now_ms(),
                                                PeerEvent::AcknowledgementReceived { outstanding },
                                            );
                                            continue;
                                        }
                                        let dedup = {
                                            let mut inbound = slot.inbound.lock().unwrap_or_else(
                                                std::sync::PoisonError::into_inner,
                                            );
                                            inbound.check_and_record(message.id)
                                        };
                                        let ack_sent = live
                                            .send_frame(&Frame::Message(ack_control(message.id)))
                                            .await
                                            .is_ok();
                                        match dedup {
                                            DedupOutcome::Fresh => {
                                                return Ok(ReliableMessage {
                                                    id: message.id,
                                                    payload: message.payload,
                                                    ack_sent,
                                                })
                                            }
                                            DedupOutcome::Duplicate => {
                                                let mut runtime = slot.lock();
                                                runtime.counters.duplicates_suppressed = runtime
                                                    .counters
                                                    .duplicates_suppressed
                                                    .saturating_add(1);
                                                slot.push_event(
                                                    &mut runtime,
                                                    inner.now_ms(),
                                                    PeerEvent::DuplicateSuppressed,
                                                );
                                                continue;
                                            }
                                        }
                                    }
                                    Frame::Ping(ping) => {
                                        live.send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                                            .await
                                            .map_err(PeerManagerError::Node)?;
                                    }
                                    Frame::Pong(_) => {}
                                    Frame::Close(close) => {
                                        return Err(PeerManagerError::Node(NodeError::PeerClosed {
                                            code: close.code,
                                            reason: close.reason,
                                        }))
                                    }
                                    Frame::Error(error) => {
                                        return Err(PeerManagerError::Node(
                                            NodeError::PeerProtocolError {
                                                code: error.code,
                                                message: error.message,
                                            },
                                        ))
                                    }
                                    _ => {}
                                }
                            }
                        })
                        .await;
                        let closed = live.is_closed();
                        match outcome {
                            Ok(Ok(message)) => {
                                failure = None;
                                let _ = reply.send(Ok(message));
                            }
                            Ok(Err(error)) => {
                                if let PeerManagerError::Node(node) = &error {
                                    failure = Some(node.failure_class());
                                }
                                let _ = reply.send(Err(error));
                            }
                            Err(_) => {
                                let _ = reply.send(Err(PeerManagerError::CommandTimeout));
                            }
                        }
                        if closed {
                            break;
                        }
                    }
                    PeerCommand::Close { code, reason, reply } => {
                        if let Some(live) = session.take() {
                            let _ = timeout(Duration::from_secs(1), live.close(code, &reason)).await;
                        }
                        let _ = reply.send(());
                        break;
                    }
                    PeerCommand::Shutdown { reply } => {
                        if let Some(live) = session.take() {
                            let _ = timeout(Duration::from_secs(1), live.close(0, "manager shutdown")).await;
                        }
                        let _ = reply.send(());
                        break;
                    }
                    PeerCommand::Recover { reply } => {
                        let _ = reply.send(Ok(()));
                        forced = Some(FailureClass::Unreachable);
                        break;
                    }
                    PeerCommand::PathEvent { event, reply } => {
                        let Some(live) = session.as_mut() else {
                            let _ = reply.send(Err(PeerManagerError::ActorGone));
                            continue;
                        };
                        let local = match event {
                            PathEvent::LocalAddressChanged { local } => Some(local),
                            _ => None,
                        };
                        let diagnostics = match live.note_path_event(event) {
                            Ok(diagnostics) => diagnostics,
                            Err(error) => {
                                let _ = reply.send(Err(PeerManagerError::Node(error)));
                                continue;
                            }
                        };
                        {
                            let mut runtime = slot.lock();
                            slot.push_event(
                                &mut runtime,
                                inner.now_ms(),
                                PeerEvent::PathChanged {
                                    state: diagnostics.state,
                                },
                            );
                        }
                        match diagnostics.state {
                            PathState::ReconnectRequired => {
                                let _ = reply.send(Ok(diagnostics));
                                forced = Some(FailureClass::Unreachable);
                                break;
                            }
                            PathState::Suspended => {
                                lost_deadline = Some(Instant::now() + inner.config.recovery.grace);
                                let _ = reply.send(Ok(diagnostics));
                            }
                            PathState::Suspect => {
                                lost_deadline = None;
                                let Some(local) = local else {
                                    let _ = reply.send(Ok(diagnostics));
                                    continue;
                                };
                                if !live.can_migrate() {
                                    // The accept side cannot rebind its QUIC endpoint. A fresh
                                    // inbound session is the only direct recovery.
                                    let _ = reply.send(Ok(diagnostics));
                                    forced = Some(FailureClass::Unreachable);
                                    break;
                                }
                                let policy = PathPolicy {
                                    max_attempts: 1,
                                    validation_timeout: inner.config.recovery.path_validation_timeout,
                                };
                                match live.migrate_local_addr(local, policy).await {
                                    Ok(report) => {
                                        {
                                            let mut runtime = slot.lock();
                                            runtime.counters.path_migrations =
                                                runtime.counters.path_migrations.saturating_add(1);
                                            slot.push_event(
                                                &mut runtime,
                                                inner.now_ms(),
                                                PeerEvent::PathMigrated {
                                                    attempt: report.attempts,
                                                },
                                            );
                                        }
                                        let _ = reply.send(Ok(report.diagnostics));
                                    }
                                    Err(error) => {
                                        let reason = path_failure_of(&error);
                                        {
                                            let mut runtime = slot.lock();
                                            runtime.counters.path_migration_failures = runtime
                                                .counters
                                                .path_migration_failures
                                                .saturating_add(1);
                                            if let Some(reason) = reason {
                                                slot.push_event(
                                                    &mut runtime,
                                                    inner.now_ms(),
                                                    PeerEvent::PathRecoveryFailed { reason },
                                                );
                                            }
                                        }
                                        forced = Some(error.failure_class());
                                        let _ = reply.send(Err(PeerManagerError::Node(error)));
                                        break;
                                    }
                                }
                            }
                            PathState::Direct | PathState::Migrated => {
                                lost_deadline = None;
                                let _ = reply.send(Ok(diagnostics));
                            }
                            PathState::Migrating | PathState::Closed => {
                                let _ = reply.send(Ok(diagnostics));
                            }
                        }
                    }
                }
            }
            _ = ticker.tick() => {
                if session.as_ref().is_none_or(PeerSession::is_closed) {
                    break;
                }
                if lost_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    forced = Some(FailureClass::Timeout);
                    break;
                }
            }
        }
    }
    let close_reason = session.as_ref().and_then(PeerSession::close_reason);
    if let Some(live) = session.take() {
        let _ = timeout(
            Duration::from_secs(1),
            live.close(0, "manager session ended"),
        )
        .await;
    }
    // A write may have reached the peer even though the session is gone.
    // Keep those entries and label them ambiguous; only an ack clears them.
    {
        let mut outbox = slot
            .outbox
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        outbox.on_session_lost();
    }
    let class = failure
        .or(forced)
        .or_else(|| close_reason.as_ref().and_then(recovery_class));
    {
        let mut runtime = slot.lock();
        runtime.command = None;
        slot.push_event(
            &mut runtime,
            inner.now_ms(),
            PeerEvent::SessionClosed { class },
        );
    }
    let recovered = match class {
        Some(class) if recovery_allowed(class) => begin_recovery(&inner, &slot, generation, class),
        _ => false,
    };
    if !recovered {
        let mut runtime = slot.lock();
        if !matches!(runtime.state, PeerState::Cancelled | PeerState::Removed) {
            runtime.state = match class {
                Some(class) => PeerState::Failed { class },
                None => PeerState::Closed,
            };
        }
    }
}

/// Classify an observed QUIC close for recovery.
///
/// Only transport loss and a failed path migration are transient. An explicit
/// peer close, revocation, identity supersession and a local close are terminal.
fn recovery_class(reason: &CloseReason) -> Option<FailureClass> {
    match reason {
        CloseReason::TimedOut | CloseReason::Transport => Some(FailureClass::Unreachable),
        CloseReason::Peer { code, .. } if *code == u64::from(crate::PATH_MIGRATION_CLOSE_CODE) => {
            Some(FailureClass::Unreachable)
        }
        CloseReason::Peer { .. } | CloseReason::Local => None,
    }
}

fn recovery_allowed(class: FailureClass) -> bool {
    matches!(
        class,
        FailureClass::Timeout
            | FailureClass::Unreachable
            | FailureClass::NatRestriction
            | FailureClass::Resource
            | FailureClass::Other
    )
}

/// Deterministic role for a recovery attempt.
///
/// The first attempt keeps the registered role so a one-sided recovery still
/// matches a healthy peer. Later attempts resolve a simultaneous recovery by
/// device-id order: the lower id dials, the higher id accepts.
fn recovery_mode(inner: &PeerManagerInner, slot: &PeerSlot, attempt: u8) -> PeerMode {
    recovery_role(
        inner.identity.device_id(),
        slot.peer_id,
        slot.mode,
        attempt,
        inner.config.recovery.resolve_simultaneous,
    )
}

/// Resolve simultaneous recovery by device-id order after the first attempt.
///
/// The first attempt keeps the registered mode, so a one-sided recovery
/// against a healthy peer does not flip roles. Later attempts make the lower
/// device id dial and the higher one accept.
fn recovery_role(
    local: DeviceId,
    peer: DeviceId,
    base: PeerMode,
    attempt: u8,
    resolve: bool,
) -> PeerMode {
    if !resolve || attempt <= 1 {
        return base;
    }
    if local < peer {
        PeerMode::Dial
    } else {
        PeerMode::Accept
    }
}

fn path_failure_of(error: &NodeError) -> Option<PathFailureKind> {
    match error {
        NodeError::PathMigrationFailed { reason, .. } => Some(*reason),
        _ => None,
    }
}

/// Claim the peer generation and spawn one bounded recovery round.
fn begin_recovery(
    inner: &Arc<PeerManagerInner>,
    slot: &Arc<PeerSlot>,
    generation: u64,
    class: FailureClass,
) -> bool {
    if !inner.config.recovery.enabled || inner.shutting_down.load(Ordering::Acquire) {
        return false;
    }
    let (cancel_tx, cancel_rx) = oneshot::channel();
    let recovery_generation = {
        let mut runtime = slot.lock();
        if runtime.generation != generation
            || runtime.state.is_terminal()
            || matches!(runtime.state, PeerState::Cancelled | PeerState::Removed)
        {
            return false;
        }
        runtime.generation = runtime.generation.wrapping_add(1);
        let next = runtime.generation;
        runtime.cancel = Some(cancel_tx);
        runtime.state = PeerState::Recovering { attempt: 1 };
        runtime.actor = None;
        runtime.counters.recoveries = runtime.counters.recoveries.saturating_add(1);
        slot.push_event(
            &mut runtime,
            inner.now_ms(),
            PeerEvent::RecoveryStarted { attempt: 1, class },
        );
        let mut aggregate = inner.aggregate();
        aggregate.recoveries = aggregate.recoveries.saturating_add(1);
        next
    };
    let task = tokio::spawn(run_peer(
        Arc::clone(inner),
        Arc::clone(slot),
        cancel_rx,
        recovery_generation,
        Some(RecoveryRun {
            policy: inner.config.recovery.policy,
        }),
    ));
    let mut runtime = slot.lock();
    if runtime.generation == recovery_generation && !runtime.state.is_terminal() {
        runtime.task = Some(task);
        true
    } else {
        drop(runtime);
        task.abort();
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use vecspear_connectivity::candidate::CandidatePolicy;

    use crate::{Node, NodeConfig, NodeIdentity};

    fn id(seed: u8) -> DeviceId {
        NodeIdentity::from_key(vecspear_identity::DeviceKey::from_seed(&[seed; 32])).device_id()
    }

    #[test]
    fn simultaneous_recovery_is_resolved_by_device_id_order() {
        let first = id(1);
        let second = id(2);
        let (low, high) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        // The first attempt keeps the registered role.
        assert_eq!(
            recovery_role(low, high, PeerMode::Accept, 1, true),
            PeerMode::Accept
        );
        assert_eq!(
            recovery_role(high, low, PeerMode::Dial, 1, true),
            PeerMode::Dial
        );
        // Later attempts converge: lower dials, higher accepts.
        assert_eq!(
            recovery_role(low, high, PeerMode::Accept, 2, true),
            PeerMode::Dial
        );
        assert_eq!(
            recovery_role(high, low, PeerMode::Dial, 2, true),
            PeerMode::Accept
        );
        // With resolution disabled the registered role is kept.
        assert_eq!(
            recovery_role(low, high, PeerMode::Accept, 2, false),
            PeerMode::Accept
        );
    }

    fn loop_config(seed: u8) -> NodeConfig {
        let mut config = NodeConfig::new(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            vecspear_identity::DeviceKey::from_seed(&[seed; 32]),
        );
        config.candidate_policy = CandidatePolicy::loopback_for_tests();
        config
    }

    #[tokio::test]
    async fn stale_session_cannot_replace_newer_recovery_generation() {
        let config = PeerManagerConfig {
            candidate_policy: CandidatePolicy::loopback_for_tests(),
            ipv4_bind_ip: Some(Ipv4Addr::LOCALHOST),
            max_peers: 2,
            max_concurrent_attempts: 2,
            attempt_timeout: Duration::from_secs(2),
            command_timeout: Duration::from_secs(2),
            punch: PunchConfig {
                timeout: Duration::from_secs(1),
                probe_interval: Duration::from_millis(25),
                max_probes_per_candidate: 20,
            },
            ..PeerManagerConfig::default()
        };
        let manager = PeerManager::new(
            NodeIdentity::from_key(vecspear_identity::DeviceKey::from_seed(&[9; 32])),
            config,
        )
        .expect("manager");
        let remote = Node::bind(loop_config(10)).await.expect("remote");
        let peer_id = remote.device_id();
        manager
            .register(PeerRegistration::accept(peer_id, remote.ticket().clone()))
            .expect("register");
        let slot = manager.slot(peer_id).expect("slot");

        // A completed session from an older recovery generation must be
        // closed, never adopted over the newer generation. Repeat so the
        // check is not a single scheduling accident.
        for round in 0..30u64 {
            let dialer = Node::bind(loop_config(11)).await.expect("dialer");
            let listener = Node::bind(loop_config(12)).await.expect("listener");
            let dialer_ticket = dialer.ticket().clone();
            let listener_ticket = listener.ticket().clone();
            let accept = tokio::spawn(async move { listener.accept(&dialer_ticket).await });
            let session = dialer.connect(&listener_ticket).await.expect("session");
            let _accepted = accept.await.expect("join").expect("accept");

            let old_generation = {
                let mut runtime = slot.lock();
                runtime.state = PeerState::Recovering { attempt: 1 };
                let old = runtime.generation;
                runtime.generation = runtime.generation.wrapping_add(1);
                old
            };
            assert!(
                !establish_session(
                    &manager.inner,
                    &slot,
                    session,
                    AddressFamily::Ipv4,
                    old_generation
                ),
                "stale session adopted in round {round}"
            );
            let runtime = slot.lock();
            assert!(
                runtime.counters.stale_recoveries > round,
                "stale counter missing in round {round}"
            );
            assert!(
                !matches!(runtime.state, PeerState::Connected { .. }),
                "stale session replaced the newer state in round {round}"
            );
        }
        manager.shutdown().await;
    }
}

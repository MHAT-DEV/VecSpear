#![forbid(unsafe_code)]
//! Node runtime: binds a UDP socket, issues a pairing ticket, punches, and
//! establishes one authenticated direct QUIC session.
//!
//! One node owns one socket and establishes one session. `PeerManager` bounds
//! several such nodes under one shared identity. There is no relay path: if
//! direct punching or QUIC fails, a typed error is returned.

use std::collections::{BTreeSet, VecDeque};
use std::future::Future;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::net::UdpSocket;
use vecspear_connectivity::candidate::{
    dedupe_candidates, Candidate, CandidateError, CandidateKind, CandidatePolicy,
};
use vecspear_connectivity::pair::{CheckList, PairPolicy};
use vecspear_connectivity::punch::{
    punch, punch_cookie, punch_v3, punch_with_scheduler, PunchResult, PACKET_LEN, PACKET_V3_LEN,
};
pub use vecspear_connectivity::punch::{PunchConfig, PunchError, PunchWire};
use vecspear_connectivity::schedule::{PairOutcome, PairScheduler};
pub use vecspear_connectivity::schedule::{PairSchedulerSnapshot, PairScore};
use vecspear_connectivity::stun::{classify_mapping, discover_mapped_address, MappingBehavior};
use vecspear_connectivity::ticket::{
    unix_now, ReplayError, Ticket, TicketError, TicketReplayCache, VerifiedTicket,
};
use vecspear_identity::lifecycle::SessionBinding;
use vecspear_identity::signer::DeviceSigner;
use vecspear_identity::{DeviceId, DeviceKey, DevicePublicKey};
use vecspear_protocol::{Frame, Message, Ping, Pong};
use vecspear_transport::{
    PeerConnection, QuicTransport, SessionError, TransportConfig, TransportError,
};

pub mod manager;

pub use manager::{
    AdoptionRejectReason, AttemptCancelReason, AttemptDiagnostic, AttemptOutcome, AttemptStage,
    AttemptSummary, AttemptTimeout, ManagerAggregateSnapshot, NatEvidenceSnapshot,
    PathChangeReason, PathChangeSummary, PeerCountersSnapshot, PeerEvent, PeerEventRecord,
    PeerManager, PeerManagerConfig, PeerManagerError, PeerManagerSnapshot, PeerMode,
    PeerRegistration, PeerSnapshot, PeerState, RaceTicket, StrategySnapshot,
    DEFAULT_ATTEMPT_DIAGNOSTICS, DEFAULT_ATTEMPT_TIMEOUT, DEFAULT_COMMAND_CAPACITY,
    DEFAULT_COMMAND_TIMEOUT, DEFAULT_IPV6_ATTEMPT_TIMEOUT, DEFAULT_MAX_CONCURRENT_ATTEMPTS,
    DEFAULT_MAX_PATH_RESTARTS, DEFAULT_MAX_PAYLOAD, DEFAULT_MAX_PEERS, DEFAULT_PEER_EVENTS,
    DEFAULT_RETRY_BACKOFF, DEFAULT_RETRY_JITTER_PERMILLE, MAX_ATTEMPTS_PER_PEER,
    MAX_ATTEMPT_DIAGNOSTICS, MAX_COMMAND_CAPACITY, MAX_COMMAND_TIMEOUT, MAX_CONCURRENT_ATTEMPTS,
    MAX_PATH_RESTARTS, MAX_PAYLOAD, MAX_PEERS, MAX_PEER_EVENTS, MAX_RETRY_BACKOFF,
    MAX_RETRY_JITTER_PERMILLE, MIN_PEER_EVENTS,
};

/// QUIC transport counters exposed by [`PeerSession::stats`].
///
/// Re-exported from `vecspear-transport` so runtime users can name the type
/// without depending on the transport crate directly.
pub use vecspear_transport::SessionStats;

/// Shared, bounded registry of revoked device ids and their live sessions.
///
/// Re-exported from `vecspear-transport`: [`NodeConfig::revocation`] carries
/// one, and revoking a device closes every matching live [`PeerSession`].
pub use vecspear_transport::{
    RevocationError, RevocationRegistry, SessionRegistration, DEFAULT_REVOCATION_CAPACITY,
    REVOCATION_CLOSE_CODE, REVOCATION_CLOSE_REASON,
};

/// Application close code sent when a live session is superseded by an
/// identity-generation change.
pub const IDENTITY_SUPERSEDED_CLOSE_CODE: u16 = 2;

/// Non-secret close reason sent with [`IDENTITY_SUPERSEDED_CLOSE_CODE`].
pub const IDENTITY_SUPERSEDED_CLOSE_REASON: &str = "identity superseded";

/// Non-secret close reason sent with [`REVOCATION_CLOSE_CODE`] when the
/// revocation registry is exhausted.
pub const REVOCATION_EXHAUSTED_CLOSE_REASON: &str = "revocation registry exhausted";

/// Application close code sent when a path migration fails validation.
pub const PATH_MIGRATION_CLOSE_CODE: u16 = 3;

/// Non-secret close reason sent with [`PATH_MIGRATION_CLOSE_CODE`].
pub const PATH_MIGRATION_CLOSE_REASON: &str = "path migration failed";

/// Maximum inbound frames buffered during path validation.
pub const MAX_DEFERRED_FRAMES: usize = 16;

/// Path and resume types re-exported for runtime users.
pub use vecspear_transport::{
    DedupOutcome, DurableResumeStore, InboundDedup, ManualNetworkSource, MessageId, NetworkEvent,
    NetworkEventError, NetworkEventSource, OutboundState, Outbox, OutboxStatus, PathDiagnostics,
    PathEvent, PathFailureKind, PathPolicy, PathState, PathTransition, PlatformNetworkWatcher,
    ResumeError, ResumeStoreError, MAX_DEDUP_ENTRIES, MAX_OUTBOX_BYTES, MAX_OUTBOX_ENTRIES,
    MAX_PATH_HISTORY,
};

/// Connectivity observability types re-exported for runtime users.
pub use vecspear_connectivity::observability::{
    AddressFamily, ConnectivityEvent, ConnectivityMetrics, ConnectivitySnapshot, FailureClass,
    NatDiscoveryClass, ObservabilityConfig, RecoveryOutcome, TransportKind,
};

/// NAT behavior discovery types re-exported for runtime users.
pub use vecspear_connectivity::nat::{
    LifetimeProbe, NatDiscoverer, NatDiscoveryConfig, NatDiscoveryError, NatFiltering, NatMapping,
    NatProfile, Observation,
};

/// Adaptive strategy types re-exported for runtime users.
pub use vecspear_connectivity::strategy::{
    AdaptiveStrategyConfig, FamilyPreference, FamilyReason, ProfileStatus, StrategyDecision,
    StrategyReason,
};

/// Lifecycle state and close detail of a [`PeerSession`].
pub use vecspear_transport::{CloseReason, ConnectionStatus};

/// A shareable device identity for one or more nodes.
///
/// It wraps a [`DeviceSigner`] in an `Arc`, so a connection manager can build
/// several nodes with the same identity without exporting or duplicating the
/// private key. `Debug` shows only the public device id.
#[derive(Clone)]
pub struct NodeIdentity(Arc<dyn DeviceSigner>);

impl NodeIdentity {
    /// Share a software device key.
    pub fn from_key(key: DeviceKey) -> Self {
        Self(Arc::new(key))
    }

    /// Share an existing signer, for example a hardware-backed one.
    pub fn from_signer(signer: Arc<dyn DeviceSigner>) -> Self {
        Self(signer)
    }

    /// Public device id derived from the signer.
    pub fn device_id(&self) -> DeviceId {
        self.0.public_key().device_id()
    }

    /// Public device key derived from the signer.
    pub fn public_key(&self) -> DevicePublicKey {
        self.0.public_key()
    }

    /// The underlying signer.
    pub fn signer(&self) -> &Arc<dyn DeviceSigner> {
        &self.0
    }
}

impl std::fmt::Debug for NodeIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NodeIdentity")
            .field(&self.device_id())
            .finish()
    }
}

/// Node configuration.
#[derive(Debug)]
pub struct NodeConfig {
    /// UDP bind address. Use port 0 for an ephemeral port.
    pub bind_addr: SocketAddr,
    /// Optional IP advertised in host candidates instead of the bound IP.
    /// Useful when binding a wildcard address on a multi-homed host.
    pub advertise_ip: Option<std::net::IpAddr>,
    /// Device identity.
    pub identity: NodeIdentity,
    /// STUN servers used to learn the observed mapping.
    pub stun_servers: Vec<SocketAddr>,
    /// Per-STUN-server timeout.
    pub stun_timeout: Duration,
    /// Candidate validation policy.
    pub candidate_policy: CandidatePolicy,
    /// Pairing ticket lifetime.
    pub ticket_ttl: Duration,
    /// Hole-punch settings.
    pub punch: PunchConfig,
    /// Optional bounded target scheduler.
    ///
    /// When set, validated punch targets are reordered by evidence and every
    /// punch outcome is fed back. It never adds a target and never bypasses
    /// authentication.
    pub pair_scheduler: Option<Arc<PairScheduler>>,
    /// Per-ACK adaptation inside one V2 punch attempt.
    ///
    /// When a pair scheduler is also set, in-attempt ACK, probe and timeout
    /// evidence reorders targets and shifts extra probes to targets that showed
    /// evidence. It never adds a target or bypasses authentication. On by
    /// default; turn it off to compare plain Round 16 ordering.
    pub per_ack_punch: bool,
    /// Punch wire version. V2 is the default; V3 requires both peers to opt in.
    pub punch_wire: PunchWire,
    /// QUIC transport settings.
    pub transport: TransportConfig,
    /// Optional bounded replay cache shared across pairing attempts.
    ///
    /// A ticket is consumed after one successful session and released after a
    /// failed attempt, so retries and simultaneous pairing keep working.
    /// Disabled by default; the cache is in-memory and does not survive a
    /// process restart.
    pub replay: Option<Arc<TicketReplayCache>>,
    /// Peer device ids this node refuses to pair with.
    ///
    /// Checked by [`Node::connect`] and [`Node::accept`] after the peer ticket
    /// is verified and before a replay slot is taken, the socket is used, or
    /// any punch or QUIC work starts. The set is copied into the node's
    /// [`RevocationRegistry`] at bind, so it also rejects live sessions and
    /// reconnections. Empty by default.
    pub revoked_peers: BTreeSet<DeviceId>,
    /// Optional shared revocation registry.
    ///
    /// When set, the node uses this registry instead of a private one, and
    /// [`NodeConfig::revoked_peers`] is seeded into it at bind. Sharing one
    /// registry between nodes lets a [`RevocationRegistry::revoke`] call
    /// terminate live sessions on every side that uses it. When `None`, the
    /// node creates a private registry; live revocation is then only possible
    /// through the registry returned by [`Node::revocation`].
    ///
    /// A full registry fails closed: once it remembers
    /// [`RevocationRegistry::capacity`] device ids, every new session is
    /// refused with [`NodeError::RevocationRegistryExhausted`] and every live
    /// session becomes unusable with the same error. Nothing is evicted. A
    /// capacity of zero is therefore always exhausted.
    pub revocation: Option<Arc<RevocationRegistry>>,
    /// Optional session binding checked by [`Node::bind`].
    ///
    /// When set, `bind` requires it to name this node's device id and the
    /// generation in [`NodeConfig::identity_generation`]. The runtime does not
    /// own the lifecycle directory, so it cannot observe a rotation or
    /// revocation that happens after `bind`: rebuild the node to pick up an
    /// externally changed identity.
    pub session_binding: Option<SessionBinding>,
    /// Identity generation this node was built from.
    ///
    /// Defaults to 0. Reported by [`PeerSession::identity_generation`]. When
    /// [`NodeConfig::session_binding`] is set, `bind` requires the binding to
    /// carry this same generation.
    ///
    /// This is a static snapshot. To supersede a running session when the
    /// generation changes elsewhere in the process, also set
    /// [`NodeConfig::identity_generation_source`].
    pub identity_generation: u64,
    /// Optional shared identity generation observed by live sessions.
    ///
    /// When set, every [`PeerSession`] operation compares the current value
    /// with the generation captured when the session was established. On a
    /// mismatch the connection is closed with
    /// [`IDENTITY_SUPERSEDED_CLOSE_CODE`] and the operation returns
    /// [`NodeError::StaleSession`]. New sessions are refused the same way if
    /// the source already differs from [`NodeConfig::identity_generation`].
    ///
    /// This is an in-process signal only: it is not a remote revocation, not a
    /// durable lifecycle record, and the peer cannot observe it except through
    /// the resulting QUIC close. A bump does not wake a receive that is already
    /// blocked; the mismatch is observed on the next operation. `None` by
    /// default, which keeps the static [`NodeConfig::identity_generation`]
    /// snapshot behavior unchanged.
    pub identity_generation_source: Option<Arc<AtomicU64>>,
    /// Optional bounded phase channel for one connection attempt.
    ///
    /// When set, [`Node::connect`] and [`Node::accept`] report coarse
    /// [`AttemptPhase`] transitions through this sender. Sends are
    /// non-blocking and best effort: a full channel drops the phase instead of
    /// delaying the attempt. Phases carry no addresses, payloads, keys or
    /// credentials; they are local diagnostics only. `None` by default.
    pub attempt_phases: Option<tokio::sync::mpsc::Sender<AttemptPhase>>,
}

impl NodeConfig {
    /// Configuration with defaults for everything except the required fields.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use vecspear_identity::DeviceKey;
    /// use vecspear_runtime::NodeConfig;
    ///
    /// let identity = DeviceKey::from_seed(&[7; 32]);
    /// let mut config = NodeConfig::new("127.0.0.1:0".parse().unwrap(), identity);
    /// config.stun_timeout = Duration::from_millis(500);
    /// assert!(config.stun_servers.is_empty());
    /// ```
    pub fn new(bind_addr: SocketAddr, identity: DeviceKey) -> Self {
        Self::with_identity(bind_addr, NodeIdentity::from_key(identity))
    }

    /// Configuration that shares an already-wrapped identity.
    ///
    /// Several nodes or a [`PeerManager`] can use clones of the same
    /// [`NodeIdentity`], so they all authenticate as one device without
    /// duplicating key material.
    pub fn with_identity(bind_addr: SocketAddr, identity: NodeIdentity) -> Self {
        Self {
            bind_addr,
            advertise_ip: None,
            identity,
            stun_servers: Vec::new(),
            stun_timeout: Duration::from_secs(2),
            candidate_policy: CandidatePolicy::default(),
            ticket_ttl: Duration::from_secs(600),
            punch: PunchConfig::default(),
            pair_scheduler: None,
            per_ack_punch: true,
            punch_wire: PunchWire::default(),
            transport: TransportConfig::default(),
            replay: None,
            revoked_peers: BTreeSet::new(),
            revocation: None,
            session_binding: None,
            identity_generation: 0,
            identity_generation_source: None,
            attempt_phases: None,
        }
    }

    /// Reject a revoked local identity or a session binding that does not
    /// match this node's identity and configured generation.
    fn check_identity(&self) -> Result<(), NodeError> {
        let local_device = self.identity.device_id();
        if self.revoked_peers.contains(&local_device) {
            return Err(NodeError::LocalIdentityRevoked);
        }
        if let Some(binding) = &self.session_binding {
            if binding.device_id() != local_device
                || binding.generation() != self.identity_generation
            {
                return Err(NodeError::SessionBindingMismatch {
                    bound_device: binding.device_id(),
                    bound_generation: binding.generation(),
                    local_device,
                    local_generation: self.identity_generation,
                });
            }
        }
        Ok(())
    }

    fn validate(&self) -> Result<(), NodeError> {
        self.candidate_policy
            .validate()
            .map_err(|e| NodeError::BadConfig(e.to_string()))?;
        self.punch
            .validate()
            .map_err(|e| NodeError::BadConfig(e.to_string()))?;
        self.transport
            .validate()
            .map_err(|e| NodeError::BadConfig(e.to_string()))?;
        if self.ticket_ttl.is_zero() {
            return Err(NodeError::BadConfig("ticket ttl is zero".into()));
        }
        if !self.stun_servers.is_empty() && self.stun_timeout.is_zero() {
            return Err(NodeError::BadConfig("stun timeout is zero".into()));
        }
        Ok(())
    }
}

/// One structured, non-fatal diagnostic gathered while binding a node.
///
/// The human-readable summary is available through [`Node::diagnostics`];
/// the structured form is available through [`Node::diagnostics_structured`].
/// Diagnostics never contain payload bytes or key material.
///
/// This enum is not `#[non_exhaustive]`: a new variant is an API break and is
/// treated as one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeDiagnostic {
    /// The socket bound an unspecified address and no advertised IP was
    /// configured, so no host candidate could be produced.
    UnspecifiedBind {
        /// The address the socket was bound to.
        addr: SocketAddr,
    },
    /// A STUN server failed to answer or returned an unusable response.
    StunFailed {
        /// The server that failed.
        server: SocketAddr,
        /// Rendered cause. Never contains key material.
        error: String,
    },
    /// NAT mapping behavior inferred from at least two STUN observations.
    NatMapping {
        /// Classification of how the NAT allocates mappings.
        behavior: MappingBehavior,
    },
    /// A candidate was rejected by the configured policy.
    CandidateRejected {
        /// Rejected address.
        addr: SocketAddr,
        /// Why it was rejected.
        error: CandidateError,
    },
    /// The candidate policy limit was applied.
    CandidateLimit {
        /// Configured maximum number of candidates.
        limit: usize,
        /// Candidates dropped by the limit.
        dropped: usize,
    },
}

impl std::fmt::Display for NodeDiagnostic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnspecifiedBind { addr } => {
                write!(
                    f,
                    "bound to unspecified address {addr}; host candidate omitted"
                )
            }
            Self::StunFailed { server, error } => write!(f, "stun {server} failed: {error}"),
            Self::NatMapping { behavior } => write!(f, "nat mapping: {}", behavior.as_str()),
            Self::CandidateRejected { addr, error } => {
                write!(f, "candidate {addr} rejected: {error}")
            }
            Self::CandidateLimit { limit, dropped } => {
                write!(f, "candidate limit {limit} applied, {dropped} dropped")
            }
        }
    }
}

/// One successful STUN observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StunObservation {
    /// STUN server that answered.
    pub server: SocketAddr,
    /// External address the server observed for this node.
    pub mapped: SocketAddr,
}

/// Whether a registry has no room left for another revoked device id.
///
/// The transport registry has a fixed capacity and never evicts, so a
/// saturated registry is exactly the exhausted state: a further revocation
/// could not be remembered. Runtime admission and session usability checks
/// treat that state as fail-closed.
fn registry_exhausted(registry: &RevocationRegistry) -> bool {
    registry.revoked_len() >= registry.capacity()
}

/// A bound node holding an unconnected UDP socket and a signed ticket.
pub struct Node {
    config: NodeConfig,
    socket: Option<UdpSocket>,
    local_addr: SocketAddr,
    ticket: Ticket,
    verified: VerifiedTicket,
    mapping_behavior: MappingBehavior,
    diagnostics: Vec<String>,
    diagnostic_events: Vec<NodeDiagnostic>,
    stun_observations: Vec<StunObservation>,
    registry: Arc<RevocationRegistry>,
    metrics: Arc<ConnectivityMetrics>,
}

impl std::fmt::Debug for Node {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Node")
            .field("device_id", &self.config.identity.device_id())
            .field("local_addr", &self.local_addr)
            .field("diagnostics", &self.diagnostics)
            .finish_non_exhaustive()
    }
}

impl Node {
    /// Bind the UDP socket, gather candidates and sign this node's ticket.
    ///
    /// STUN failures and rejected candidates are non-fatal while at least one
    /// candidate survives; inspect [`Node::diagnostics_structured`] and
    /// [`Node::stun_observations`] afterwards. Returns
    /// [`NodeError::NoCandidates`] when none survive, carrying the rendered
    /// diagnostics.
    ///
    /// # Errors
    ///
    /// Returns [`NodeError::LocalIdentityRevoked`] when this node's own device
    /// id is listed in [`NodeConfig::revoked_peers`], and
    /// [`NodeError::SessionBindingMismatch`] when
    /// [`NodeConfig::session_binding`] does not match the local device id and
    /// [`NodeConfig::identity_generation`]. Both are checked before the socket
    /// is bound.
    pub async fn bind(config: NodeConfig) -> Result<Self, NodeError> {
        Self::bind_with_metrics(config, Arc::new(ConnectivityMetrics::with_defaults())).await
    }

    /// Bind with a caller-owned connectivity recorder.
    ///
    /// Use this when the default bounded retention is not what you want, or
    /// when several nodes should report into one recorder. The recorder never
    /// leaves the process by itself.
    pub async fn bind_with_metrics(
        mut config: NodeConfig,
        metrics: Arc<ConnectivityMetrics>,
    ) -> Result<Self, NodeError> {
        config.validate()?;
        let registry = match &config.revocation {
            Some(registry) => Arc::clone(registry),
            None => Arc::new(RevocationRegistry::new()),
        };
        for device_id in &config.revoked_peers {
            registry
                .revoke(*device_id)
                .map_err(|RevocationError::Full { capacity }| {
                    NodeError::RevocationRegistryExhausted { capacity }
                })?;
        }
        if registry.is_revoked(config.identity.device_id()) {
            return Err(NodeError::LocalIdentityRevoked);
        }
        config.revocation = Some(Arc::clone(&registry));
        config.check_identity()?;
        let socket = UdpSocket::bind(config.bind_addr).await?;
        let local_addr = socket.local_addr()?;

        let mut candidates = Vec::new();
        let mut events = Vec::new();
        let advertised_ip = config.advertise_ip.unwrap_or(local_addr.ip());
        if !advertised_ip.is_unspecified() {
            candidates.push(Candidate::host(SocketAddr::new(
                advertised_ip,
                local_addr.port(),
            )));
        } else {
            events.push(NodeDiagnostic::UnspecifiedBind { addr: local_addr });
        }

        let mut stun_observations = Vec::new();
        for server in &config.stun_servers {
            let started = Instant::now();
            match discover_mapped_address(&socket, *server, config.stun_timeout).await {
                Ok(mapped) => {
                    metrics.record(ConnectivityEvent::StunQuery {
                        duration_ms: elapsed_ms(started),
                        success: true,
                        family: AddressFamily::of(*server),
                    });
                    stun_observations.push((*server, mapped));
                    candidates.push(Candidate::server_reflexive(mapped));
                }
                Err(err) => {
                    metrics.record(ConnectivityEvent::StunQuery {
                        duration_ms: elapsed_ms(started),
                        success: false,
                        family: AddressFamily::of(*server),
                    });
                    events.push(NodeDiagnostic::StunFailed {
                        server: *server,
                        error: err.to_string(),
                    });
                }
            }
        }
        let mapping_behavior = classify_mapping(&stun_observations);
        if !stun_observations.is_empty() {
            metrics.record(ConnectivityEvent::NatDiscovery {
                class: match mapping_behavior {
                    MappingBehavior::Inconclusive => NatDiscoveryClass::Inconclusive,
                    _ => NatDiscoveryClass::Known,
                },
                mapping: match mapping_behavior {
                    MappingBehavior::EndpointIndependent => Some(NatMapping::EndpointIndependent),
                    MappingBehavior::AddressDependent => Some(NatMapping::AddressDependent),
                    MappingBehavior::AddressAndPortDependent => {
                        Some(NatMapping::AddressAndPortDependent)
                    }
                    MappingBehavior::NotEndpointIndependent | MappingBehavior::Inconclusive => None,
                },
                filtering: None,
            });
        }
        if stun_observations.len() >= 2 {
            events.push(NodeDiagnostic::NatMapping {
                behavior: mapping_behavior,
            });
        }
        let stun_observations: Vec<StunObservation> = stun_observations
            .into_iter()
            .map(|(server, mapped)| StunObservation { server, mapped })
            .collect();

        let mut valid = Vec::new();
        let mut rejected = 0usize;
        for candidate in candidates {
            match candidate.validate(&config.candidate_policy) {
                Ok(()) => valid.push(candidate),
                Err(err) => {
                    rejected += 1;
                    events.push(NodeDiagnostic::CandidateRejected {
                        addr: candidate.addr,
                        error: err,
                    });
                }
            }
        }
        // STUN can observe the same address as a host candidate, and several
        // STUN servers can agree. Keep the highest-priority entry per address.
        let mut valid = dedupe_candidates(valid);
        if valid.len() > config.candidate_policy.max_candidates {
            events.push(NodeDiagnostic::CandidateLimit {
                limit: config.candidate_policy.max_candidates,
                dropped: valid.len() - config.candidate_policy.max_candidates,
            });
            rejected += valid.len() - config.candidate_policy.max_candidates;
            valid.truncate(config.candidate_policy.max_candidates);
        }
        metrics.record(ConnectivityEvent::CandidatesGathered {
            host: valid
                .iter()
                .filter(|candidate| candidate.kind == CandidateKind::Host)
                .count()
                .min(u16::MAX as usize) as u16,
            server_reflexive: valid
                .iter()
                .filter(|candidate| candidate.kind == CandidateKind::ServerReflexive)
                .count()
                .min(u16::MAX as usize) as u16,
            accepted: valid.len().min(u16::MAX as usize) as u16,
            rejected: rejected.min(u16::MAX as usize) as u16,
        });
        let diagnostics: Vec<String> = events.iter().map(ToString::to_string).collect();
        if valid.is_empty() {
            return Err(NodeError::NoCandidates { diagnostics });
        }

        let mut nonce = [0u8; 16];
        {
            use rand::RngCore;
            rand::rng().fill_bytes(&mut nonce);
        }
        let now = unix_now();
        let ticket = Ticket::issue_with_signer(
            config.identity.signer().as_ref(),
            valid,
            nonce,
            now,
            config.ticket_ttl,
            &config.candidate_policy,
        )?;
        let verified = ticket.verify(&config.candidate_policy, now)?;

        Ok(Self {
            config,
            socket: Some(socket),
            local_addr,
            ticket,
            verified,
            mapping_behavior,
            diagnostics,
            diagnostic_events: events,
            stun_observations,
            registry,
            metrics,
        })
    }

    /// Shared revocation registry used by this node.
    ///
    /// It is the registry from [`NodeConfig::revocation`] when one was
    /// supplied, otherwise a private one seeded with
    /// [`NodeConfig::revoked_peers`].
    pub fn revocation(&self) -> &Arc<RevocationRegistry> {
        &self.registry
    }

    /// Whether the revocation registry is exhausted.
    ///
    /// When true, the registry cannot remember another revoked device id, so
    /// [`Node::connect`] and [`Node::accept`] refuse new sessions with
    /// [`NodeError::RevocationRegistryExhausted`] and live sessions fail the
    /// same way on their next operation. Nothing is evicted.
    pub fn revocation_exhausted(&self) -> bool {
        registry_exhausted(&self.registry)
    }

    /// This node's signed pairing ticket.
    pub fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// Local UDP address.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// This device's identifier.
    pub fn device_id(&self) -> DeviceId {
        self.config.identity.device_id()
    }

    /// Non-fatal diagnostics gathered while binding (for example STUN errors).
    ///
    /// This is the human-readable view; [`Node::diagnostics_structured`]
    /// returns the same records with typed fields.
    pub fn diagnostics(&self) -> &[String] {
        &self.diagnostics
    }

    /// Structured form of [`Node::diagnostics`], in the same order.
    pub fn diagnostics_structured(&self) -> &[NodeDiagnostic] {
        &self.diagnostic_events
    }

    /// Successful STUN observations, one per answering server.
    ///
    /// Empty when no STUN server was configured or none answered. The mapped
    /// address is what the server observed; it is not a reachability promise.
    pub fn stun_observations(&self) -> &[StunObservation] {
        &self.stun_observations
    }

    /// Candidates this node advertises in its ticket.
    ///
    /// They are validated, deduplicated by address and sorted by descending
    /// priority.
    pub fn candidates(&self) -> &[Candidate] {
        self.verified.candidates()
    }

    /// NAT mapping behavior inferred from the STUN observations.
    ///
    /// [`MappingBehavior::Inconclusive`] when fewer than two usable
    /// observations exist. This describes mapping allocation only; it does
    /// not predict whether a peer is reachable.
    pub fn mapping_behavior(&self) -> MappingBehavior {
        self.mapping_behavior
    }

    /// The bounded connectivity recorder owned by this node.
    ///
    /// It is local-only: nothing is transmitted or written by the recorder.
    pub fn connectivity_metrics(&self) -> Arc<ConnectivityMetrics> {
        Arc::clone(&self.metrics)
    }

    /// A bounded diagnostic snapshot of connectivity events and counters.
    pub fn connectivity_snapshot(&self) -> ConnectivitySnapshot {
        self.metrics.snapshot()
    }

    /// Run NAT behavior discovery on a fresh ephemeral UDP socket.
    ///
    /// This never uses or interferes with the node's punch socket, and it
    /// neither changes candidate selection nor claims that the profile makes a
    /// future connection possible. The profile is recorded in the node's
    /// connectivity snapshot and returned to the caller.
    ///
    /// # Errors
    ///
    /// [`NatDiscoveryError::BadConfig`] for unusable or unbounded settings,
    /// [`NatDiscoveryError::Socket`] when the ephemeral socket cannot be
    /// bound, and [`NatDiscoveryError::NoServerAnswered`] when no STUN server
    /// answers.
    pub async fn discover_nat_profile(
        &self,
        config: NatDiscoveryConfig,
    ) -> Result<NatProfile, NatDiscoveryError> {
        let discoverer = NatDiscoverer::new(config)?;
        let bind_addr: SocketAddr = if discoverer
            .config()
            .servers
            .first()
            .is_some_and(SocketAddr::is_ipv6)
        {
            "[::]:0".parse().expect("valid literal")
        } else {
            "0.0.0.0:0".parse().expect("valid literal")
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        let result = discoverer.discover(&socket).await;
        match &result {
            Ok(profile) => self.metrics.record(ConnectivityEvent::NatDiscovery {
                class: nat_discovery_class(profile),
                mapping: profile.mapping.known().copied(),
                filtering: profile.filtering.known().copied(),
            }),
            Err(_) => self.metrics.record(ConnectivityEvent::NatDiscovery {
                class: NatDiscoveryClass::Failed,
                mapping: None,
                filtering: None,
            }),
        }
        result
    }

    /// Verify a peer ticket against this node's policy.
    ///
    /// This checks signature, expiry, candidates and self-connection. Peer
    /// revocation is enforced by [`Node::connect`] and [`Node::accept`], which
    /// call this and then consult [`NodeConfig::revoked_peers`].
    pub fn verify_ticket(&self, ticket: &Ticket) -> Result<VerifiedTicket, NodeError> {
        let verified = ticket.verify(&self.config.candidate_policy, unix_now())?;
        if verified.device_id() == self.device_id() {
            return Err(NodeError::SelfConnection);
        }
        Ok(verified)
    }

    /// Reject a peer whose device id is revoked by local policy.
    fn check_peer_revoked(&self, peer: &VerifiedTicket) -> Result<(), NodeError> {
        let device_id = peer.device_id();
        if self.config.revoked_peers.contains(&device_id) || self.registry.is_revoked(device_id) {
            return Err(NodeError::PeerRevoked { device_id });
        }
        Ok(())
    }

    /// Fail closed when the registry cannot remember another revocation.
    fn check_registry_capacity(&self) -> Result<(), NodeError> {
        if registry_exhausted(&self.registry) {
            return Err(NodeError::RevocationRegistryExhausted {
                capacity: self.registry.capacity(),
            });
        }
        Ok(())
    }

    /// Fail closed when the live identity generation moved past this node.
    fn check_generation(&self) -> Result<(), NodeError> {
        let Some(source) = &self.config.identity_generation_source else {
            return Ok(());
        };
        let current = source.load(Ordering::Acquire);
        if current != self.config.identity_generation {
            return Err(NodeError::StaleSession {
                session_generation: self.config.identity_generation,
                current_generation: current,
            });
        }
        Ok(())
    }

    /// Policy checks that must pass before any network work.
    fn check_admission(&self, peer: &VerifiedTicket) -> Result<(), NodeError> {
        self.check_peer_revoked(peer)?;
        self.check_registry_capacity()?;
        self.check_generation()
    }

    /// Ordered punch targets for a peer, derived from a bounded check list.
    ///
    /// Pairs are ranked by the ICE-inspired heuristic in
    /// [`vecspear_connectivity::pair`]. A remote candidate that cannot be
    /// reached from the local socket family is dropped instead of producing a
    /// send error every round. An empty list is a typed error, never a silent
    /// fallback to an unvalidated address.
    fn punch_targets(
        &self,
        peer: &VerifiedTicket,
        lane: Option<(usize, usize)>,
    ) -> Result<Vec<SocketAddr>, NodeError> {
        let checklist =
            CheckList::build(self.candidates(), peer.candidates(), &PairPolicy::default())
                .map_err(|error| {
                    NodeError::BadConfig(format!("candidate pairing failed: {error}"))
                })?;
        let mut targets: Vec<SocketAddr> = checklist
            .snapshot()
            .pairs
            .iter()
            .map(|pair| pair.target)
            .collect();
        if targets.is_empty() {
            return Err(NodeError::NoCandidates {
                diagnostics: vec!["no candidate pair fits the local socket".into()],
            });
        }
        if let Some(scheduler) = &self.config.pair_scheduler {
            scheduler.order(&mut targets, Instant::now());
        }
        let targets = match lane {
            Some((lane, lanes)) if lanes > 1 => targets
                .into_iter()
                .skip(lane)
                .step_by(lanes)
                .collect::<Vec<_>>(),
            _ => targets,
        };
        if targets.is_empty() {
            return Err(NodeError::NoCandidates {
                diagnostics: vec!["race lane had no candidate pair".into()],
            });
        }
        Ok(targets)
    }

    /// Punch and record bounded diagnostics around the existing implementation.
    async fn punch_peer(
        &self,
        socket: &UdpSocket,
        targets: &[SocketAddr],
        cookie: [u8; 16],
        peer: &VerifiedTicket,
    ) -> Result<PunchResult, NodeError> {
        let had_server_reflexive = self
            .candidates()
            .iter()
            .any(|candidate| candidate.kind == CandidateKind::ServerReflexive);
        let started = Instant::now();
        let result = match self.config.punch_wire {
            PunchWire::V2 => match &self.config.pair_scheduler {
                Some(scheduler) if self.config.per_ack_punch => {
                    punch_with_scheduler(
                        socket,
                        targets,
                        cookie,
                        &self.config.punch,
                        Some(scheduler),
                    )
                    .await
                }
                _ => punch(socket, targets, cookie, &self.config.punch).await,
            },
            PunchWire::V3 => {
                punch_v3(
                    socket,
                    targets,
                    cookie,
                    self.config.identity.signer().as_ref(),
                    peer.public_key(),
                    &self.config.punch,
                )
                .await
            }
        };
        let duration_ms = elapsed_ms(started);
        if let Some(scheduler) = &self.config.pair_scheduler {
            let now = Instant::now();
            match &result {
                Ok(punch) => scheduler.record(punch.peer_addr, PairOutcome::Success, now),
                Err(_) => {
                    for target in targets {
                        scheduler.record(*target, PairOutcome::Failure, now);
                    }
                }
            }
        }
        match &result {
            Ok(punch) => {
                self.metrics.record(ConnectivityEvent::PunchFinished {
                    duration_ms,
                    success: true,
                    family: Some(AddressFamily::of(punch.peer_addr)),
                    had_server_reflexive,
                    had_nat_profile: false,
                });
                record_probe_traffic(
                    &self.metrics,
                    self.config.punch_wire,
                    u64::from(punch.probes_sent) + u64::from(punch.done_sent),
                    u64::from(punch.probes_received)
                        + u64::from(punch.acks_received)
                        + u64::from(punch.done_received)
                        + u64::from(punch.done_acks_received),
                );
            }
            Err(error) => {
                self.metrics.record(ConnectivityEvent::PunchFinished {
                    duration_ms,
                    success: false,
                    family: None,
                    had_server_reflexive,
                    had_nat_profile: false,
                });
                self.metrics.record(ConnectivityEvent::FailureClassified(
                    failure_class_of_punch(error),
                ));
                if let Some((sent, received)) = punch_error_packets(error) {
                    record_probe_traffic(&self.metrics, self.config.punch_wire, sent, received);
                }
            }
        }
        result.map_err(NodeError::Punch)
    }

    /// Hole punch towards the peer and dial a direct authenticated QUIC session.
    ///
    /// # Lifecycle
    ///
    /// This consumes the node and its socket. Punching uses the
    /// invocation-bound v2 handshake (ADR 0014); the same socket is then handed
    /// to QUIC unchanged. A failed or cancelled attempt aborts any in-flight
    /// replay attempt, so the peer ticket can be retried from another node.
    /// Dropping the returned future is cancellation-safe: the UDP socket and
    /// replay slot are released.
    ///
    /// The attempt has no single built-in deadline: punching is bounded by
    /// `punch.timeout`, QUIC by `transport.connect_timeout` and authentication
    /// by `transport.handshake_timeout`. Wrap the call in an outer timeout for
    /// a hard end-to-end bound.
    ///
    /// # Errors
    ///
    /// Returns a typed [`NodeError`]: ticket or replay rejection before any
    /// network work, [`NodeError::PeerRevoked`] when the peer is revoked by
    /// local policy, [`NodeError::Punch`] when no candidate answers (with
    /// probe, acknowledgement and completion counters), or
    /// [`NodeError::Transport`] when QUIC or authentication fails, including
    /// typed timeouts. There is no relay fallback.
    pub async fn connect(self, peer_ticket: &Ticket) -> Result<PeerSession, NodeError> {
        self.connect_inner(peer_ticket, None).await
    }

    /// Dial using only one lane of the ordered pair targets.
    ///
    /// The lane is a subset of the same validated target list, so it cannot
    /// introduce an address the peer did not advertise.
    pub(crate) async fn connect_lane(
        self,
        peer_ticket: &Ticket,
        lane: usize,
        lanes: usize,
    ) -> Result<PeerSession, NodeError> {
        self.connect_inner(peer_ticket, Some((lane, lanes.max(1))))
            .await
    }

    async fn connect_inner(
        mut self,
        peer_ticket: &Ticket,
        lane: Option<(usize, usize)>,
    ) -> Result<PeerSession, NodeError> {
        let started = Instant::now();
        let local_device_id = self.device_id();
        let identity_generation = self.config.identity_generation;
        let identity_generation_source = self.config.identity_generation_source.clone();
        let session_binding = self.config.session_binding;
        let registry = Arc::clone(&self.registry);
        let metrics = Arc::clone(&self.metrics);
        let verify_started = Instant::now();
        let peer = self.verify_ticket(peer_ticket)?;
        self.check_admission(&peer)?;
        note_attempt_phase(&self.config, AttemptPhase::TicketVerified);
        let ticket_verify = verify_started.elapsed();
        let replay = self.config.replay.clone();
        let attempt = match &replay {
            Some(cache) => Some(cache.begin(&peer, unix_now()).map_err(NodeError::Replay)?),
            None => None,
        };
        let socket = self.socket.take().ok_or(NodeError::SocketConsumed)?;
        let cookie = punch_cookie(&self.verified, &peer);
        let targets = self.punch_targets(&peer, lane)?;
        note_attempt_phase(&self.config, AttemptPhase::CandidatePrepared);
        note_attempt_phase(&self.config, AttemptPhase::PunchStarted);
        let punch = self.punch_peer(&socket, &targets, cookie, &peer).await?;
        if punch.acks_received > 0 {
            note_attempt_phase(&self.config, AttemptPhase::PunchAcknowledged);
        }
        note_attempt_phase(&self.config, AttemptPhase::PunchCompleted);

        let std_socket = socket.into_std()?;
        let transport = QuicTransport::new_with_signer(
            std_socket,
            Arc::clone(self.config.identity.signer()),
            self.config.transport.clone(),
        )?
        .with_revocation(Arc::clone(&registry));
        note_attempt_phase(&self.config, AttemptPhase::QuicStarted);
        let connection_started = Instant::now();
        let connection = match transport.connect(punch.peer_addr, peer.device_id()).await {
            Ok(connection) => connection,
            Err(error) => {
                metrics.record(ConnectivityEvent::ConnectionFinished {
                    duration_ms: elapsed_ms(connection_started),
                    success: false,
                    family: AddressFamily::of(punch.peer_addr),
                    transport: TransportKind::Quic,
                });
                metrics.record(ConnectivityEvent::FailureClassified(
                    failure_class_of_transport(&error),
                ));
                return Err(error.into());
            }
        };
        note_attempt_phase(&self.config, AttemptPhase::QuicConnected);
        let timings = connection.timings();
        if let Some(attempt) = attempt {
            attempt.commit();
        }
        let duration_ms = elapsed_ms(connection_started);
        let peer_addr = punch.peer_addr;
        match open_session(
            connection,
            local_device_id,
            identity_generation,
            identity_generation_source,
            session_binding,
            SessionMetrics {
                ticket_verify,
                punch,
                quic: timings.quic,
                auth: timings.auth,
                total: started.elapsed(),
            },
            registry,
            Arc::clone(&metrics),
        ) {
            Ok(session) => {
                note_attempt_phase(&self.config, AttemptPhase::Authenticated);
                metrics.record(ConnectivityEvent::ConnectionFinished {
                    duration_ms,
                    success: true,
                    family: AddressFamily::of(peer_addr),
                    transport: TransportKind::Quic,
                });
                Ok(session)
            }
            Err(error) => {
                metrics.record(ConnectivityEvent::ConnectionFinished {
                    duration_ms,
                    success: false,
                    family: AddressFamily::of(peer_addr),
                    transport: TransportKind::Quic,
                });
                metrics.record(ConnectivityEvent::FailureClassified(error.failure_class()));
                Err(error)
            }
        }
    }

    /// Hole punch towards the peer and accept a direct authenticated QUIC session.
    ///
    /// # Lifecycle
    ///
    /// This consumes the node and its socket. Punching uses the
    /// invocation-bound v2 handshake (ADR 0014); the same socket is then handed
    /// to QUIC unchanged. A failed or cancelled attempt aborts any in-flight
    /// replay attempt, so the peer ticket can be retried from another node.
    /// Dropping the returned future is cancellation-safe: the UDP socket and
    /// replay slot are released.
    ///
    /// The attempt has no single built-in deadline: punching is bounded by
    /// `punch.timeout`, QUIC by `transport.connect_timeout` and authentication
    /// by `transport.handshake_timeout`. Wrap the call in an outer timeout for
    /// a hard end-to-end bound.
    ///
    /// # Errors
    ///
    /// Returns a typed [`NodeError`]: ticket or replay rejection before any
    /// network work, [`NodeError::PeerRevoked`] when the peer is revoked by
    /// local policy, [`NodeError::Punch`] when no candidate answers (with
    /// probe, acknowledgement and completion counters), or
    /// [`NodeError::Transport`] when QUIC or authentication fails, including
    /// typed timeouts. There is no relay fallback.
    pub async fn accept(mut self, peer_ticket: &Ticket) -> Result<PeerSession, NodeError> {
        let started = Instant::now();
        let local_device_id = self.device_id();
        let identity_generation = self.config.identity_generation;
        let identity_generation_source = self.config.identity_generation_source.clone();
        let session_binding = self.config.session_binding;
        let registry = Arc::clone(&self.registry);
        let connectivity = Arc::clone(&self.metrics);
        let verify_started = Instant::now();
        let peer = self.verify_ticket(peer_ticket)?;
        self.check_admission(&peer)?;
        note_attempt_phase(&self.config, AttemptPhase::TicketVerified);
        let ticket_verify = verify_started.elapsed();
        let replay = self.config.replay.clone();
        let attempt = match &replay {
            Some(cache) => Some(cache.begin(&peer, unix_now()).map_err(NodeError::Replay)?),
            None => None,
        };
        let socket = self.socket.take().ok_or(NodeError::SocketConsumed)?;
        let cookie = punch_cookie(&self.verified, &peer);
        let targets = self.punch_targets(&peer, None)?;
        note_attempt_phase(&self.config, AttemptPhase::CandidatePrepared);
        note_attempt_phase(&self.config, AttemptPhase::PunchStarted);
        let punch = self.punch_peer(&socket, &targets, cookie, &peer).await?;
        if punch.acks_received > 0 {
            note_attempt_phase(&self.config, AttemptPhase::PunchAcknowledged);
        }
        note_attempt_phase(&self.config, AttemptPhase::PunchCompleted);

        let std_socket = socket.into_std()?;
        let transport = QuicTransport::new_with_signer(
            std_socket,
            Arc::clone(self.config.identity.signer()),
            self.config.transport.clone(),
        )?
        .with_revocation(Arc::clone(&registry));
        note_attempt_phase(&self.config, AttemptPhase::QuicStarted);
        let connection_started = Instant::now();
        let connection = match transport.accept(peer.device_id()).await {
            Ok(connection) => connection,
            Err(error) => {
                connectivity.record(ConnectivityEvent::ConnectionFinished {
                    duration_ms: elapsed_ms(connection_started),
                    success: false,
                    family: AddressFamily::of(punch.peer_addr),
                    transport: TransportKind::Quic,
                });
                connectivity.record(ConnectivityEvent::FailureClassified(
                    failure_class_of_transport(&error),
                ));
                return Err(error.into());
            }
        };
        note_attempt_phase(&self.config, AttemptPhase::QuicConnected);
        let timings = connection.timings();
        if let Some(attempt) = attempt {
            attempt.commit();
        }
        let duration_ms = elapsed_ms(connection_started);
        let peer_addr = punch.peer_addr;
        match open_session(
            connection,
            local_device_id,
            identity_generation,
            identity_generation_source,
            session_binding,
            SessionMetrics {
                ticket_verify,
                punch,
                quic: timings.quic,
                auth: timings.auth,
                total: started.elapsed(),
            },
            registry,
            Arc::clone(&connectivity),
        ) {
            Ok(session) => {
                note_attempt_phase(&self.config, AttemptPhase::Authenticated);
                connectivity.record(ConnectivityEvent::ConnectionFinished {
                    duration_ms,
                    success: true,
                    family: AddressFamily::of(peer_addr),
                    transport: TransportKind::Quic,
                });
                Ok(session)
            }
            Err(error) => {
                connectivity.record(ConnectivityEvent::ConnectionFinished {
                    duration_ms,
                    success: false,
                    family: AddressFamily::of(peer_addr),
                    transport: TransportKind::Quic,
                });
                connectivity.record(ConnectivityEvent::FailureClassified(error.failure_class()));
                Err(error)
            }
        }
    }
}

/// Best-effort phase report for one attempt. Never blocks or allocates.
fn note_attempt_phase(config: &NodeConfig, phase: AttemptPhase) {
    if let Some(tx) = &config.attempt_phases {
        let _ = tx.try_send(phase);
    }
}

/// Register an established connection and build its [`PeerSession`].
///
/// Registration happens before the revocation race check: if a revocation
/// lands between the transport check and this call, the registration closes
/// the connection and the session is refused instead of handed out. The same
/// fail-closed checks run again after registration for an exhausted registry
/// and a superseded identity generation.
#[allow(clippy::too_many_arguments)]
fn open_session(
    connection: PeerConnection,
    local_device_id: DeviceId,
    identity_generation: u64,
    identity_generation_source: Option<Arc<AtomicU64>>,
    session_binding: Option<SessionBinding>,
    metrics: SessionMetrics,
    registry: Arc<RevocationRegistry>,
    connectivity: Arc<ConnectivityMetrics>,
) -> Result<PeerSession, NodeError> {
    let peer_id = connection.peer_id();
    let registration = registry.register(local_device_id, peer_id, connection.closer());
    if registry.is_revoked(peer_id) {
        return Err(NodeError::PeerRevoked { device_id: peer_id });
    }
    if registry.is_revoked(local_device_id) {
        return Err(NodeError::LocalIdentityRevoked);
    }
    if registry_exhausted(&registry) {
        connection
            .closer()
            .close(REVOCATION_CLOSE_CODE, REVOCATION_EXHAUSTED_CLOSE_REASON);
        return Err(NodeError::RevocationRegistryExhausted {
            capacity: registry.capacity(),
        });
    }
    if let Some(source) = &identity_generation_source {
        let current = source.load(Ordering::Acquire);
        if current != identity_generation {
            connection.closer().close(
                IDENTITY_SUPERSEDED_CLOSE_CODE,
                IDENTITY_SUPERSEDED_CLOSE_REASON,
            );
            return Err(NodeError::StaleSession {
                session_generation: identity_generation,
                current_generation: current,
            });
        }
    }
    Ok(PeerSession {
        connection,
        local_device_id,
        identity_generation,
        identity_generation_source,
        session_binding,
        metrics,
        connectivity,
        registry,
        deferred: VecDeque::new(),
        _registration: registration,
    })
}

/// Coarse stage of one direct connection attempt.
///
/// Reported through [`NodeConfig::attempt_phases`] when a caller opts in.
/// The set is deliberately small and closed: it describes progress, never an
/// address, payload, key or credential. A failed attempt is described by the
/// returned [`NodeError`]; these values only say how far it got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AttemptPhase {
    /// The peer ticket was verified and admission checks passed.
    TicketVerified,
    /// Punch targets were validated for the selected family.
    CandidatePrepared,
    /// UDP hole punching started.
    PunchStarted,
    /// The peer acknowledged the punch.
    PunchAcknowledged,
    /// The punch handshake completed.
    PunchCompleted,
    /// QUIC connect/handshake started.
    QuicStarted,
    /// The QUIC connection is established.
    QuicConnected,
    /// VecSpear authentication completed.
    Authenticated,
}

impl AttemptPhase {
    /// Stable lower-case label used by diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TicketVerified => "ticket",
            Self::CandidatePrepared => "candidate",
            Self::PunchStarted => "punch-started",
            Self::PunchAcknowledged => "punch-ack",
            Self::PunchCompleted => "punch-completed",
            Self::QuicStarted => "quic-started",
            Self::QuicConnected => "quic-connected",
            Self::Authenticated => "authenticated",
        }
    }
}

/// Measured phases of one successful direct session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionMetrics {
    /// Ticket signature and policy verification.
    pub ticket_verify: Duration,
    /// UDP hole punching: probes and acknowledgements sent and received,
    /// completion datagrams, send errors and elapsed time.
    pub punch: PunchResult,
    /// QUIC handshake (includes waiting for the peer on the accept side).
    pub quic: Duration,
    /// VecSpear identity authentication.
    pub auth: Duration,
    /// Wall-clock total from ticket verification start to session established.
    pub total: Duration,
}

/// Result of a path migration that produced a validated path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMigrationReport {
    /// 1-based attempt that succeeded.
    pub attempts: u32,
    /// Bounded path state after validation.
    pub diagnostics: PathDiagnostics,
    /// Wall-clock time spent.
    pub elapsed: Duration,
}

/// One event returned by [`PeerSession::next_tracked`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrackedEvent {
    /// An acknowledgement for one outbound id was processed.
    Acknowledged {
        /// Acknowledged message id.
        id: MessageId,
    },
    /// First delivery of this id.
    Delivered {
        /// Stable message id.
        id: MessageId,
        /// Application payload.
        payload: Vec<u8>,
        /// Whether the local acknowledgement frame was written.
        ///
        /// This is not proof that the sender received it.
        ack_sent: bool,
    },
    /// The id is inside the bounded dedup window; payload is not returned.
    Duplicate {
        /// Stable message id.
        id: MessageId,
    },
}

/// An established authenticated direct peer session.
///
/// Wraps one authenticated QUIC connection carrying a single bidirectional
/// framed stream. The `&mut self` methods serialize sends and receives.
pub struct PeerSession {
    connection: PeerConnection,
    local_device_id: DeviceId,
    identity_generation: u64,
    identity_generation_source: Option<Arc<AtomicU64>>,
    session_binding: Option<SessionBinding>,
    metrics: SessionMetrics,
    connectivity: Arc<ConnectivityMetrics>,
    registry: Arc<RevocationRegistry>,
    /// Frames consumed while validating a new path, returned before new reads.
    deferred: VecDeque<Frame>,
    _registration: SessionRegistration,
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer_id", &self.peer_device_id())
            .field("local_device_id", &self.local_device_id)
            .field("identity_generation", &self.identity_generation)
            .field(
                "identity_generation_source",
                &self.identity_generation_source,
            )
            .field("session_binding", &self.session_binding)
            .field("local_addr", &self.local_addr())
            .field("remote_addr", &self.remote_addr())
            .field("metrics", &self.metrics)
            .finish()
    }
}

impl PeerSession {
    /// Authenticated peer device id.
    ///
    /// Derived from the peer's public key as authenticated by the VecSpear
    /// handshake, not from the pairing ticket alone. Equivalent to
    /// [`PeerSession::peer_device_id`].
    pub fn peer_id(&self) -> DeviceId {
        self.peer_device_id()
    }

    /// Authenticated peer device id, from the transport's authenticated
    /// public key.
    pub fn peer_device_id(&self) -> DeviceId {
        self.connection.peer_id()
    }

    /// Device id of the local node that established this session.
    pub fn local_device_id(&self) -> DeviceId {
        self.local_device_id
    }

    /// Identity generation the local node was bound with.
    ///
    /// Snapshot of [`NodeConfig::identity_generation`] at bind time. When
    /// [`NodeConfig::identity_generation_source`] is configured, a later
    /// rotation in that shared source supersedes this session: the next
    /// operation closes the connection and returns [`NodeError::StaleSession`].
    /// Without a source, rebuild the node to pick up a new generation.
    pub fn identity_generation(&self) -> u64 {
        self.identity_generation
    }

    /// Whether the shared revocation registry is exhausted.
    ///
    /// When true, the next send, receive or exchange fails with
    /// [`NodeError::RevocationRegistryExhausted`] after closing the
    /// connection. Nothing is evicted from the registry.
    pub fn revocation_exhausted(&self) -> bool {
        registry_exhausted(&self.registry)
    }

    /// Session binding this session was opened under, when one was configured.
    ///
    /// It is a snapshot of [`NodeConfig::session_binding`] at bind time. The
    /// runtime does not read the identity lifecycle directory, so it cannot
    /// notice a later rotation by itself: compare it with the current binding
    /// using [`PeerSession::check_binding`].
    pub fn session_binding(&self) -> Option<SessionBinding> {
        self.session_binding
    }

    /// Check this session against the identity's current binding.
    ///
    /// The caller supplies the binding it considers current (for example from
    /// `IdentityLifecycle::session_binding`). A device or generation mismatch
    /// means the session was superseded by a rotation or restore and must be
    /// closed and rebuilt from a fresh node. The runtime cannot read the
    /// lifecycle directory, but a configured
    /// [`NodeConfig::identity_generation_source`] is also checked by session
    /// operations, so a stale caller-supplied binding is not the only line of
    /// defense.
    pub fn check_binding(&self, current: &SessionBinding) -> Result<(), NodeError> {
        if current.device_id() != self.local_device_id
            || current.generation() != self.identity_generation
        {
            return Err(NodeError::SessionBindingMismatch {
                bound_device: current.device_id(),
                bound_generation: current.generation(),
                local_device: self.local_device_id,
                local_generation: self.identity_generation,
            });
        }
        Ok(())
    }

    /// Fail with [`NodeError::StaleSession`] when the shared identity
    /// generation moved past this session, closing the connection.
    fn check_generation(&self) -> Result<(), NodeError> {
        let Some(source) = &self.identity_generation_source else {
            return Ok(());
        };
        let current = source.load(Ordering::Acquire);
        if current != self.identity_generation {
            self.connection.closer().close(
                IDENTITY_SUPERSEDED_CLOSE_CODE,
                IDENTITY_SUPERSEDED_CLOSE_REASON,
            );
            return Err(NodeError::StaleSession {
                session_generation: self.identity_generation,
                current_generation: current,
            });
        }
        Ok(())
    }

    /// Fail with [`NodeError::PeerRevoked`] when this session's device ids are
    /// revoked, or with [`NodeError::RevocationRegistryExhausted`] when the
    /// registry can no longer remember a revocation.
    fn check_revoked(&self) -> Result<(), NodeError> {
        if self.registry.is_revoked(self.peer_device_id()) {
            return Err(NodeError::PeerRevoked {
                device_id: self.peer_device_id(),
            });
        }
        if self.registry.is_revoked(self.local_device_id) {
            return Err(NodeError::LocalIdentityRevoked);
        }
        if registry_exhausted(&self.registry) {
            self.connection
                .closer()
                .close(REVOCATION_CLOSE_CODE, REVOCATION_EXHAUSTED_CLOSE_REASON);
            return Err(NodeError::RevocationRegistryExhausted {
                capacity: self.registry.capacity(),
            });
        }
        Ok(())
    }

    /// Policy checks run before every session operation.
    fn check_usable(&self) -> Result<(), NodeError> {
        self.check_generation()?;
        self.check_revoked()
    }

    /// Current lifecycle state of the underlying QUIC connection.
    ///
    /// Cheap and non-blocking; stays safe to call after close. A revocation
    /// appears as [`ConnectionStatus::LocallyClosed`] on the revoked side and
    /// as [`ConnectionStatus::ClosedByPeer`] on the peer.
    pub fn status(&self) -> ConnectionStatus {
        self.connection.status()
    }

    /// Why the underlying QUIC connection ended, with bounded peer detail.
    ///
    /// Returns `None` while the connection is open. A peer's revocation close
    /// is reported as [`CloseReason::Peer`] with [`REVOCATION_CLOSE_CODE`].
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.connection.close_reason()
    }

    /// Local UDP address.
    pub fn local_addr(&self) -> SocketAddr {
        self.connection.local_addr()
    }

    /// Peer UDP address.
    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_addr()
    }

    /// Symmetric per-connection identifier derived from the TLS exporter.
    pub fn session_id(&self) -> [u8; 16] {
        self.connection.session_id()
    }

    /// Measured phase timings and probe statistics.
    pub fn metrics(&self) -> SessionMetrics {
        self.metrics
    }

    /// Snapshot of QUIC transport counters and current path estimates.
    ///
    /// Aggregate values only: no payload bytes, addresses or key material are
    /// included. The snapshot is cheap to copy and stays readable after the
    /// connection closes.
    pub fn stats(&self) -> SessionStats {
        self.connection.stats()
    }

    /// Whether the underlying QUIC connection has closed.
    ///
    /// Use [`PeerSession::wait_closed`] to wait for the transition.
    pub fn is_closed(&self) -> bool {
        self.connection.is_closed()
    }

    /// Wait until the underlying QUIC connection closes, from either side.
    ///
    /// Cancel-safe and returns immediately when the connection is already
    /// closed. It waits indefinitely otherwise, so bound it with a timeout
    /// when the peer may be unresponsive.
    pub async fn wait_closed(&self) {
        self.connection.wait_closed().await;
    }

    /// Send a protocol frame.
    ///
    /// Not cancellation-safe: a write cancelled after partial progress can
    /// leave a partial frame on the stream. Close the session after cancelling
    /// a send.
    pub async fn send_frame(&mut self, frame: &Frame) -> Result<(), NodeError> {
        self.check_usable()?;
        self.connection.send_frame(frame).await?;
        Ok(())
    }

    /// Receive a protocol frame.
    ///
    /// Cancellation-safe: bytes already read are retained, so a later call
    /// resumes the same frame. Frames consumed while validating a migrated
    /// path are returned first.
    pub async fn recv_frame(&mut self) -> Result<Frame, NodeError> {
        self.check_usable()?;
        if let Some(frame) = self.deferred.pop_front() {
            return Ok(frame);
        }
        Ok(self.connection.recv_frame().await?)
    }

    /// Send an application message and return its id.
    pub async fn send_message(&mut self, payload: &[u8]) -> Result<[u8; 16], NodeError> {
        self.check_usable()?;
        Ok(self.connection.send_message(payload).await?)
    }

    /// Send an application message with a caller-chosen stable id.
    ///
    /// A stable id lets a receiver deduplicate a resend after a reconnect. It
    /// is not a delivery acknowledgement.
    pub async fn send_message_with_id(
        &mut self,
        id: MessageId,
        payload: &[u8],
    ) -> Result<(), NodeError> {
        self.check_usable()?;
        self.connection.send_message_with_id(id, payload).await?;
        Ok(())
    }

    /// Queue and send one message tracked by a bounded [`Outbox`].
    ///
    /// The returned id stays in the outbox until an acknowledgement for it is
    /// processed by [`PeerSession::next_tracked`] or it is explicitly
    /// removed. A failed write keeps the entry queued.
    pub async fn send_tracked(
        &mut self,
        outbox: &mut Outbox,
        payload: &[u8],
    ) -> Result<MessageId, NodeError> {
        self.check_usable()?;
        let mut id = [0u8; 16];
        rand::rng().fill_bytes(&mut id);
        outbox.queue(id, payload)?;
        self.connection.send_message_with_id(id, payload).await?;
        outbox.mark_sent(id)?;
        Ok(id)
    }

    /// Resend every tracked message that is not acknowledged yet.
    ///
    /// Entries keep their original ids, so a receiver's bounded dedup window
    /// suppresses duplicates. Entries left over from a lost session stay
    /// labelled ambiguous until an acknowledgement actually arrives; this
    /// method never reports them as delivered. Returns how many were written.
    pub async fn resume_outbox(&mut self, outbox: &mut Outbox) -> Result<usize, NodeError> {
        self.check_usable()?;
        let pending: Vec<(MessageId, Vec<u8>)> = outbox
            .resendable()
            .map(|entry| (entry.id(), entry.payload().to_vec()))
            .collect();
        let mut resent = 0;
        for (id, payload) in pending {
            self.connection.send_message_with_id(id, &payload).await?;
            outbox.mark_resent(id)?;
            resent += 1;
        }
        Ok(resent)
    }

    /// Receive one tracked event while maintaining acknowledgements and dedup.
    ///
    /// Ack-control messages update `outbox` and are returned as
    /// [`TrackedEvent::Acknowledged`]. A fresh message is acknowledged
    /// best-effort and returned with `ack_sent` telling whether that
    /// acknowledgement was written. A duplicate is not returned as new
    /// payload; the caller sees only its id. Ping frames are answered and
    /// skipped.
    pub async fn next_tracked(
        &mut self,
        dedup: &mut InboundDedup,
        outbox: &mut Outbox,
    ) -> Result<TrackedEvent, NodeError> {
        loop {
            match self.recv_frame().await? {
                Frame::Message(message) => {
                    if let Some(acked) = vecspear_protocol::parse_ack_control(&message) {
                        outbox.acknowledge(acked);
                        return Ok(TrackedEvent::Acknowledged { id: acked });
                    }
                    let outcome = dedup.check_and_record(message.id);
                    let ack_sent = self
                        .send_frame(&Frame::Message(vecspear_protocol::ack_control(message.id)))
                        .await
                        .is_ok();
                    return match outcome {
                        DedupOutcome::Fresh => Ok(TrackedEvent::Delivered {
                            id: message.id,
                            payload: message.payload,
                            ack_sent,
                        }),
                        DedupOutcome::Duplicate => Ok(TrackedEvent::Duplicate { id: message.id }),
                    };
                }
                Frame::Ping(ping) => {
                    self.send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                        .await?;
                }
                Frame::Pong(_) => {}
                Frame::Close(close) => {
                    return Err(NodeError::PeerClosed {
                        code: close.code,
                        reason: close.reason,
                    })
                }
                Frame::Error(error) => {
                    return Err(NodeError::PeerProtocolError {
                        code: error.code,
                        message: error.message,
                    })
                }
                other => return Err(NodeError::UnexpectedFrame(format!("{:?}", other.kind()))),
            }
        }
    }

    /// Bounded path state and transition history.
    pub fn path_diagnostics(&self) -> PathDiagnostics {
        self.connection.path_diagnostics()
    }

    /// The bounded connectivity recorder shared with this session's node.
    ///
    /// It is local-only: nothing is transmitted or written by the recorder.
    pub fn connectivity_metrics(&self) -> Arc<ConnectivityMetrics> {
        Arc::clone(&self.connectivity)
    }

    /// A bounded diagnostic snapshot of connectivity events and counters.
    pub fn connectivity_snapshot(&self) -> ConnectivitySnapshot {
        self.connectivity.snapshot()
    }

    /// Feed an externally detected network change into the path state.
    ///
    /// The runtime does not watch OS interfaces itself; a platform adapter or
    /// the application supplies events. Illegal transitions are typed errors
    /// and change nothing.
    pub fn note_path_event(&mut self, event: PathEvent) -> Result<PathDiagnostics, NodeError> {
        Ok(self.connection.note_path_event(event)?)
    }

    /// Re-read the local and peer addresses and record any change.
    ///
    /// This marks the path suspect when an address moved. It never validates
    /// the new path by itself.
    pub fn refresh_path(&mut self) -> Result<PathDiagnostics, NodeError> {
        Ok(self.connection.refresh_path()?)
    }

    /// Whether this side can attempt QUIC path migration.
    ///
    /// Only the connection initiator can. The accept side must reconnect.
    pub fn can_migrate(&self) -> bool {
        self.connection.is_initiator()
    }

    /// Try to move this session to a new local UDP socket and validate it.
    ///
    /// Each attempt binds `bind_addr` (port 0 is allowed), rebinds the QUIC
    /// endpoint, then sends a ping and waits for a peer frame. The path is
    /// reported as migrated only after the peer's pong or another peer frame
    /// arrives. On failure the connection is closed with
    /// [`PATH_MIGRATION_CLOSE_CODE`] because a successful rebind cannot be
    /// rolled back portably; the error is retryable and the caller must build
    /// a fresh direct connection with [`connect_with_retry`].
    ///
    /// This works only when the new address can reach the peer without a new
    /// NAT mapping (for example a LAN address change) or when the NAT mapping
    /// is endpoint-independent. It is not proof that Wi-Fi to mobile-data
    /// switching works.
    pub async fn migrate_local_addr(
        &mut self,
        bind_addr: SocketAddr,
        policy: PathPolicy,
    ) -> Result<PathMigrationReport, NodeError> {
        self.check_usable()?;
        policy
            .validate()
            .map_err(|error| NodeError::BadConfig(error.to_string()))?;
        if !self.connection.is_initiator() {
            return Err(NodeError::PathMigrationUnsupported);
        }
        let started = Instant::now();
        let connectivity = Arc::clone(&self.connectivity);
        let mut last_reason = PathFailureKind::AttemptsExhausted;
        for attempt in 1..=policy.max_attempts {
            let socket = match StdUdpSocket::bind(bind_addr) {
                Ok(socket) => socket,
                Err(_) => {
                    last_reason = PathFailureKind::InvalidAddress;
                    break;
                }
            };
            if socket.set_nonblocking(true).is_err() {
                last_reason = PathFailureKind::InvalidAddress;
                break;
            }
            match self.connection.rebind_local(socket) {
                Ok(_) => {}
                Err(SessionError::PathMigrationUnsupported) => {
                    return Err(NodeError::PathMigrationUnsupported)
                }
                Err(_) => {
                    last_reason = PathFailureKind::RebindRejected;
                    continue;
                }
            }
            self.connection
                .note_path_event(PathEvent::MigrationStarted { attempt })?;
            let nonce = rand::rng().next_u64();
            self.connection
                .send_frame(&Frame::Ping(Ping { nonce }))
                .await?;
            match self
                .validate_new_path(nonce, policy.validation_timeout)
                .await
            {
                Ok(()) => {
                    self.connection
                        .note_path_event(PathEvent::MigrationValidated)?;
                    connectivity.record(ConnectivityEvent::RecoveryFinished {
                        duration_ms: elapsed_ms(started),
                        outcome: RecoveryOutcome::Succeeded,
                    });
                    return Ok(PathMigrationReport {
                        attempts: attempt,
                        diagnostics: self.connection.path_diagnostics(),
                        elapsed: started.elapsed(),
                    });
                }
                Err(reason) => {
                    last_reason = reason;
                    self.connection
                        .note_path_event(PathEvent::MigrationFailed { reason })?;
                    if !reason.is_retryable() {
                        break;
                    }
                }
            }
        }
        let _ = self
            .connection
            .note_path_event(PathEvent::ReconnectRequired);
        self.connection
            .closer()
            .close(PATH_MIGRATION_CLOSE_CODE, PATH_MIGRATION_CLOSE_REASON);
        connectivity.record(ConnectivityEvent::RecoveryFinished {
            duration_ms: elapsed_ms(started),
            outcome: RecoveryOutcome::ReconnectRequired,
        });
        Err(NodeError::PathMigrationFailed {
            attempts: policy.max_attempts,
            reason: last_reason,
        })
    }

    /// Wait for evidence that the rebound path works.
    ///
    /// A matching pong proves both directions. Other peer frames are kept for
    /// the next [`PeerSession::recv_frame`] call; the deferral is bounded.
    async fn validate_new_path(
        &mut self,
        nonce: u64,
        timeout: Duration,
    ) -> Result<(), PathFailureKind> {
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(PathFailureKind::ValidationTimeout);
            }
            let frame = match tokio::time::timeout(remaining, self.connection.recv_frame()).await {
                Err(_) => return Err(PathFailureKind::ValidationTimeout),
                Ok(Err(SessionError::Connection(_))) => return Err(PathFailureKind::PeerClosed),
                Ok(Err(_)) => return Err(PathFailureKind::PeerProtocolError),
                Ok(Ok(frame)) => frame,
            };
            match frame {
                Frame::Pong(pong) if pong.nonce == nonce => return Ok(()),
                Frame::Pong(_) => {}
                Frame::Ping(ping) => {
                    self.connection
                        .send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                        .await
                        .map_err(|_| PathFailureKind::PeerProtocolError)?;
                }
                Frame::Message(message) => {
                    if self.deferred.len() >= MAX_DEFERRED_FRAMES {
                        return Err(PathFailureKind::DeferredOverflow);
                    }
                    self.deferred.push_back(Frame::Message(message));
                }
                Frame::Close(_) => return Err(PathFailureKind::PeerClosed),
                Frame::Error(_) => return Err(PathFailureKind::PeerProtocolError),
                other => {
                    if self.deferred.len() >= MAX_DEFERRED_FRAMES {
                        return Err(PathFailureKind::DeferredOverflow);
                    }
                    self.deferred.push_back(other);
                }
            }
        }
    }

    /// Send a message and wait for the next message frame from the peer.
    ///
    /// Ping frames are answered, Pong frames are ignored, and Close/Error
    /// frames become typed errors. The returned message is simply the next
    /// `Message` frame, not necessarily a reply to this call, so concurrent
    /// senders can interleave. Bound the wait with a timeout when the peer may
    /// be unresponsive.
    pub async fn exchange(&mut self, payload: &[u8]) -> Result<Message, NodeError> {
        self.send_message(payload).await?;
        loop {
            match self.recv_frame().await? {
                Frame::Message(message) => return Ok(message),
                Frame::Ping(ping) => {
                    self.send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                        .await?;
                }
                Frame::Pong(_) => {}
                Frame::Close(close) => {
                    return Err(NodeError::PeerClosed {
                        code: close.code,
                        reason: close.reason,
                    })
                }
                Frame::Error(error) => {
                    return Err(NodeError::PeerProtocolError {
                        code: error.code,
                        message: error.message,
                    })
                }
                other => return Err(NodeError::UnexpectedFrame(format!("{:?}", other.kind()))),
            }
        }
    }

    /// Close the session.
    ///
    /// Sends a best-effort close frame, bounded so an unresponsive peer cannot
    /// block teardown, then closes the QUIC connection. Consumes the session;
    /// its registry registration is removed on drop.
    pub async fn close(self, code: u16, reason: &str) {
        self.connection.close(code, reason).await
    }
}

/// Explicit, bounded reconnection policy.
///
/// Backoff before retry `n` (0-based) is `initial_backoff * multiplier^n`,
/// capped at [`ReconnectPolicy::max_backoff`]. There is no relay fallback and
/// no unbounded retry: at most [`ReconnectPolicy::max_attempts`] attempts run.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconnectPolicy {
    /// Total attempts, including the first one. Must be at least one.
    pub max_attempts: u32,
    /// Delay before the second attempt.
    pub initial_backoff: Duration,
    /// Upper bound for any single delay.
    pub max_backoff: Duration,
    /// Growth factor per retry; values below one are treated as one.
    pub multiplier: f64,
}

impl Default for ReconnectPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_millis(200),
            max_backoff: Duration::from_secs(5),
            multiplier: 2.0,
        }
    }
}

impl ReconnectPolicy {
    /// Reject a policy that cannot make progress.
    pub fn validate(&self) -> Result<(), NodeError> {
        if self.max_attempts == 0 {
            return Err(NodeError::BadConfig(
                "reconnect max_attempts is zero".into(),
            ));
        }
        if self.initial_backoff.is_zero() {
            return Err(NodeError::BadConfig(
                "reconnect initial_backoff is zero".into(),
            ));
        }
        if self.max_backoff < self.initial_backoff {
            return Err(NodeError::BadConfig(
                "reconnect max_backoff is below initial_backoff".into(),
            ));
        }
        if !self.multiplier.is_finite() || self.multiplier < 1.0 {
            return Err(NodeError::BadConfig(
                "reconnect multiplier must be finite and at least one".into(),
            ));
        }
        Ok(())
    }

    /// Delay before retrying after failed attempt `attempt` (0-based).
    ///
    /// Defensive for unvalidated policies: a non-finite multiplier is treated
    /// as one and the result never exceeds [`ReconnectPolicy::max_backoff`].
    pub fn backoff(&self, attempt: u32) -> Duration {
        let multiplier = if self.multiplier.is_finite() {
            self.multiplier.max(1.0)
        } else {
            1.0
        };
        let factor = multiplier.powi(attempt.min(i32::MAX as u32) as i32);
        let seconds = self.initial_backoff.as_secs_f64() * factor;
        let capped = seconds.min(self.max_backoff.as_secs_f64()).max(0.0);
        Duration::try_from_secs_f64(capped).unwrap_or(self.max_backoff)
    }

    /// Delay before retrying after failed attempt `attempt` (0-based), with
    /// bounded jitter.
    ///
    /// `sample` is a value in `[0, 1]`; values outside that range (including
    /// NaN) are clamped to `[0, 1]`. The result is at least
    /// [`ReconnectPolicy::backoff`] and never above
    /// [`ReconnectPolicy::max_backoff`], so jitter only adds delay and cannot
    /// extend the configured bound. The same inputs always produce the same
    /// delay.
    pub fn jittered_backoff(&self, attempt: u32, jitter: Jitter, sample: f64) -> Duration {
        jitter.apply(self.backoff(attempt), self.max_backoff, sample)
    }
}

/// Bounded additive jitter for reconnect backoff.
///
/// The jittered delay is `base * (1 + ratio * sample)` capped at the policy's
/// `max_backoff`, where `sample` is drawn from `[0, 1]`. A ratio of zero (the
/// [`Jitter::NONE`] default) reproduces the plain backoff exactly.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Jitter {
    ratio: f64,
}

impl Jitter {
    /// No jitter: delays equal the plain exponential backoff.
    pub const NONE: Self = Self { ratio: 0.0 };

    /// Jitter adding up to `ratio` times the base delay.
    ///
    /// `ratio` must be finite and in `0..=1`; anything else is rejected as
    /// [`NodeError::BadConfig`]. At ratio 1.0 a sampled delay can be up to
    /// twice the base delay, still capped at `max_backoff`.
    pub fn new(ratio: f64) -> Result<Self, NodeError> {
        if !ratio.is_finite() || !(0.0..=1.0).contains(&ratio) {
            return Err(NodeError::BadConfig(format!(
                "jitter ratio must be finite and in 0..=1, got {ratio}"
            )));
        }
        Ok(Self { ratio })
    }

    /// Configured maximum added fraction of the base delay.
    pub fn ratio(&self) -> f64 {
        self.ratio
    }

    /// Apply this jitter to `base`, never exceeding `max`.
    fn apply(&self, base: Duration, max: Duration, sample: f64) -> Duration {
        let sample = if sample.is_finite() {
            sample.clamp(0.0, 1.0)
        } else {
            0.0
        };
        let seconds = base.as_secs_f64() * (1.0 + self.ratio * sample);
        let capped = seconds.min(max.as_secs_f64()).max(0.0);
        Duration::try_from_secs_f64(capped).unwrap_or(max)
    }
}

/// Run `attempt` with bounded exponential backoff between retryable failures.
///
/// `attempt` receives the 0-based attempt index. It is called at most
/// `policy.max_attempts` times (at least once). `is_retryable` decides whether
/// a failure is retried; the last failure, or the first non-retryable one, is
/// returned unchanged.
///
/// Cancellation-safe: no state is kept between attempts and the backoff is a
/// plain sleep, so dropping the future stops immediately.
pub async fn retry_with_backoff<T, E, F, Fut, R>(
    policy: &ReconnectPolicy,
    is_retryable: R,
    attempt: F,
) -> Result<T, E>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, E>>,
    R: FnMut(&E) -> bool,
{
    retry_with_jitter(policy, Jitter::NONE, || 0.0, is_retryable, attempt).await
}

/// Run `attempt` with bounded, jittered exponential backoff.
///
/// Same attempt and retry rules as [`retry_with_backoff`], but each delay is
/// produced by [`ReconnectPolicy::jittered_backoff`] with `jitter` and one
/// value from `sample`. `sample` is called once per retry, never before the
/// first attempt or after the last one, and is expected to return a value in
/// `[0, 1]` (out-of-range and NaN samples are clamped).
///
/// Bounds: at most `policy.max_attempts` attempts run and every delay is at
/// most `policy.max_backoff`. Jitter only spreads the delay; it cannot extend
/// the configured maximum.
///
/// Cancellation-safe: no state is kept between attempts and the backoff is a
/// plain sleep, so dropping the future stops immediately.
pub async fn retry_with_jitter<T, E, F, Fut, R, J>(
    policy: &ReconnectPolicy,
    jitter: Jitter,
    mut sample: J,
    mut is_retryable: R,
    mut attempt: F,
) -> Result<T, E>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T, E>>,
    R: FnMut(&E) -> bool,
    J: FnMut() -> f64,
{
    let max_attempts = policy.max_attempts.max(1);
    for index in 0..max_attempts {
        match attempt(index).await {
            Ok(value) => return Ok(value),
            Err(error) => {
                if index + 1 >= max_attempts || !is_retryable(&error) {
                    return Err(error);
                }
                let backoff = policy.jittered_backoff(index, jitter, sample());
                if !backoff.is_zero() {
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }
    unreachable!("max_attempts is at least one")
}

/// Bind a fresh node per attempt and connect, retrying retryable errors.
///
/// `make_config` is called for every attempt, and `Node::bind` runs inside the
/// attempt, so each try gets a fresh UDP socket, a fresh local address and a
/// fresh NAT mapping. A changed local address is therefore recovered simply by
/// retrying; the runtime does not detect interface changes and never retries by
/// itself. Only [`NodeError::is_retryable`] errors are retried; a revocation,
/// ticket rejection or binding mismatch fails immediately. The policy is
/// validated first and there is no relay fallback.
pub async fn connect_with_retry<F>(
    policy: &ReconnectPolicy,
    mut make_config: F,
    peer_ticket: &Ticket,
) -> Result<PeerSession, NodeError>
where
    F: FnMut() -> NodeConfig,
{
    policy.validate()?;
    retry_with_backoff(policy, NodeError::is_retryable, |_attempt| {
        let config = make_config();
        async move {
            let node = Node::bind(config).await?;
            node.connect(peer_ticket).await
        }
    })
    .await
}

/// Node and session failures.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// Invalid configuration.
    #[error("invalid node configuration: {0}")]
    BadConfig(String),
    /// UDP I/O failed.
    #[error("udp error: {0}")]
    Io(#[from] std::io::Error),
    /// No valid candidate could be advertised.
    #[error("no valid candidates: {diagnostics:?}")]
    NoCandidates {
        /// Why candidates were rejected.
        diagnostics: Vec<String>,
    },
    /// Ticket operation failed.
    #[error(transparent)]
    Ticket(#[from] TicketError),
    /// Replay policy rejected the ticket.
    #[error(transparent)]
    Replay(#[from] ReplayError),
    /// Hole punching failed.
    #[error(transparent)]
    Punch(#[from] vecspear_connectivity::PunchError),
    /// Transport establishment failed.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// Session framing failed.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// Peer ticket names this device.
    #[error("peer ticket is for this device")]
    SelfConnection,
    /// The peer device id is revoked by local policy.
    #[error("peer {device_id} is revoked")]
    PeerRevoked {
        /// Revoked peer device id.
        device_id: DeviceId,
    },
    /// The local identity is revoked by local policy.
    #[error("local identity is revoked")]
    LocalIdentityRevoked,
    /// Configured session binding does not match this node's identity.
    #[error(
        "session binding is {bound_device} generation {bound_generation}, \
         but the local identity is {local_device} generation {local_generation}"
    )]
    SessionBindingMismatch {
        /// Device id carried by the binding.
        bound_device: DeviceId,
        /// Generation carried by the binding.
        bound_generation: u64,
        /// Local device id.
        local_device: DeviceId,
        /// Generation supplied in [`NodeConfig::identity_generation`].
        local_generation: u64,
    },
    /// The revocation registry cannot remember another device id.
    ///
    /// Admission and session usability fail closed instead of forgetting a
    /// revocation: nothing is evicted from the registry.
    #[error("revocation registry is exhausted ({capacity} device ids); refusing session")]
    RevocationRegistryExhausted {
        /// Configured capacity of the exhausted registry.
        capacity: usize,
    },
    /// The live identity generation moved past this session's snapshot.
    ///
    /// Raised when [`NodeConfig::identity_generation_source`] no longer
    /// matches the generation the node or session was created with. The
    /// connection has been (or is being) closed with
    /// [`IDENTITY_SUPERSEDED_CLOSE_CODE`].
    #[error(
        "stale session: opened at identity generation {session_generation}, \
         current generation is {current_generation}"
    )]
    StaleSession {
        /// Generation captured when the node or session was created.
        session_generation: u64,
        /// Generation observed from the live source.
        current_generation: u64,
    },
    /// The node's socket was already handed to a session.
    #[error("node socket already consumed")]
    SocketConsumed,
    /// Peer closed the session with a protocol close frame.
    #[error("peer closed the session: code {code} ({reason})")]
    PeerClosed {
        /// Close code.
        code: u16,
        /// Close reason.
        reason: String,
    },
    /// Peer reported a protocol error.
    #[error("peer protocol error {code}: {message}")]
    PeerProtocolError {
        /// Error code.
        code: u16,
        /// Error message.
        message: String,
    },
    /// Frame was not expected in this position.
    #[error("unexpected frame {0}")]
    UnexpectedFrame(String),
    /// Path migration was requested on the QUIC server (accept) side.
    #[error("path migration is not supported on the QUIC server side; reconnect directly")]
    PathMigrationUnsupported,
    /// Path migration failed validation and the session was closed.
    ///
    /// The error is retryable through a fresh direct connection. The caller
    /// must not assume the old path still works.
    #[error("path migration failed after {attempts} attempt(s): {reason}")]
    PathMigrationFailed {
        /// Attempts made.
        attempts: u32,
        /// Classified reason.
        reason: PathFailureKind,
    },
    /// Resume bookkeeping failed.
    #[error(transparent)]
    Resume(#[from] vecspear_transport::ResumeError),
}

impl NodeError {
    /// Whether a fresh direct attempt can plausibly succeed after this error.
    ///
    /// Retryable: punch timeouts and QUIC connect/connection failures.
    /// Everything else (ticket, replay, revocation, binding, configuration,
    /// identity mismatch during authentication) is treated as permanent.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Punch(_) => true,
            Self::PathMigrationUnsupported | Self::PathMigrationFailed { .. } => true,
            Self::Transport(error) => matches!(
                error,
                TransportError::ConnectTimeout
                    | TransportError::HandshakeTimeout
                    | TransportError::Connect(_)
                    | TransportError::Connection(_)
                    | TransportError::Session(SessionError::Connection(_))
            ),
            _ => false,
        }
    }

    /// Coarse reachability classification of this error, when the error
    /// honestly identifies one.
    ///
    /// This is a best-effort label derived from the actual I/O, punch or
    /// transport error. It is not an active reachability probe and it does not
    /// detect interface changes; `None` means the error does not identify a
    /// reachability cause.
    pub fn reachability(&self) -> Option<Reachability> {
        match self {
            Self::Io(error) => Reachability::from_io_error(error),
            Self::Punch(PunchError::Io(error)) => Reachability::from_io_error(error),
            Self::Punch(PunchError::TimedOut { .. } | PunchError::V3TimedOut { .. }) => {
                Some(Reachability::TimedOut)
            }
            Self::Transport(TransportError::ConnectTimeout | TransportError::HandshakeTimeout) => {
                Some(Reachability::TimedOut)
            }
            Self::Transport(TransportError::Endpoint(error)) => Reachability::from_io_error(error),
            Self::PathMigrationFailed { reason, .. } => match reason {
                PathFailureKind::ValidationTimeout | PathFailureKind::AttemptsExhausted => {
                    Some(Reachability::TimedOut)
                }
                PathFailureKind::RebindRejected | PathFailureKind::InvalidAddress => {
                    Some(Reachability::Unreachable)
                }
                _ => None,
            },
            _ => None,
        }
    }

    /// Coarse failure class for bounded connectivity diagnostics.
    ///
    /// The class is derived from the actual error. It is not an active probe,
    /// carries no address and does not promise a retry will succeed.
    pub fn failure_class(&self) -> FailureClass {
        match self {
            Self::NoCandidates { .. } => FailureClass::NoCandidates,
            Self::PeerRevoked { .. } | Self::LocalIdentityRevoked => FailureClass::Revoked,
            Self::Punch(error) => failure_class_of_punch(error),
            Self::Transport(error) => failure_class_of_transport(error),
            Self::Ticket(_)
            | Self::Replay(_)
            | Self::SelfConnection
            | Self::SessionBindingMismatch { .. }
            | Self::StaleSession { .. }
            | Self::RevocationRegistryExhausted { .. }
            | Self::PathMigrationUnsupported => FailureClass::Rejected,
            Self::PeerClosed { .. } => FailureClass::Rejected,
            Self::PeerProtocolError { .. } | Self::UnexpectedFrame(_) | Self::Session(_) => {
                FailureClass::Malformed
            }
            Self::PathMigrationFailed { reason, .. } => match reason {
                PathFailureKind::ValidationTimeout | PathFailureKind::AttemptsExhausted => {
                    FailureClass::Timeout
                }
                PathFailureKind::RebindRejected
                | PathFailureKind::InvalidAddress
                | PathFailureKind::SessionClosed => FailureClass::Unreachable,
                PathFailureKind::PeerClosed | PathFailureKind::UnsupportedSide => {
                    FailureClass::Rejected
                }
                PathFailureKind::PeerProtocolError | PathFailureKind::DeferredOverflow => {
                    FailureClass::Malformed
                }
            },
            Self::Io(error) => match Reachability::from_io_error(error) {
                Some(Reachability::TimedOut) => FailureClass::Timeout,
                Some(Reachability::Refused) => FailureClass::Rejected,
                Some(Reachability::Offline | Reachability::Unreachable) => {
                    FailureClass::Unreachable
                }
                None => FailureClass::Other,
            },
            Self::BadConfig(_) | Self::SocketConsumed | Self::Resume(_) => FailureClass::Other,
        }
    }
}

/// Coarse reachability class derived from a session-establishment error.
///
/// Produced by [`NodeError::reachability`]. It summarizes the observed failure
/// only: no interface-change detection, no active probing and no promise that
/// a retry will succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reachability {
    /// The local network stack reports that the network is down.
    Offline,
    /// A route, host or local address is not reachable or not available.
    Unreachable,
    /// The peer or path actively refused the traffic.
    Refused,
    /// The attempt expired without an answer.
    TimedOut,
}

impl Reachability {
    /// Best-effort classification of an I/O error, or `None` when the error
    /// does not identify a reachability cause.
    ///
    /// `ConnectionReset` is classified as [`Reachability::Refused`] because a
    /// closed UDP port is commonly reported as a reset (ICMP port
    /// unreachable) on Windows; it can also come from a real peer, so the
    /// label stays coarse.
    pub fn from_io_error(error: &std::io::Error) -> Option<Self> {
        match error.kind() {
            std::io::ErrorKind::NetworkDown => Some(Self::Offline),
            std::io::ErrorKind::NetworkUnreachable
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::AddrNotAvailable => Some(Self::Unreachable),
            std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::ConnectionReset => {
                Some(Self::Refused)
            }
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => Some(Self::TimedOut),
            _ => None,
        }
    }
}

fn failure_class_of_punch(error: &PunchError) -> FailureClass {
    match error {
        PunchError::NoCandidates => FailureClass::NoCandidates,
        PunchError::BadConfig | PunchError::Signer(_) => FailureClass::Other,
        PunchError::Io(_) => FailureClass::Unreachable,
        PunchError::TimedOut { .. } | PunchError::V3TimedOut { .. } => FailureClass::Timeout,
    }
}

fn failure_class_of_session(error: &SessionError) -> FailureClass {
    match error {
        SessionError::PeerMismatch { .. } | SessionError::Identity(_) => FailureClass::Identity,
        SessionError::Revoked { .. } => FailureClass::Revoked,
        SessionError::SelfConnection | SessionError::PathMigrationUnsupported => {
            FailureClass::Rejected
        }
        SessionError::Codec(_) | SessionError::ProtocolViolation(_) => FailureClass::Malformed,
        SessionError::Connection(_) | SessionError::PathRebind(_) | SessionError::Path(_) => {
            FailureClass::Unreachable
        }
        _ => FailureClass::Other,
    }
}

fn failure_class_of_transport(error: &TransportError) -> FailureClass {
    match error {
        TransportError::PeerMismatch { .. } | TransportError::Identity(_) => FailureClass::Identity,
        TransportError::PeerRevoked { .. } => FailureClass::Revoked,
        TransportError::SelfConnection => FailureClass::Rejected,
        TransportError::ConnectTimeout | TransportError::HandshakeTimeout => FailureClass::Timeout,
        TransportError::Connect(_)
        | TransportError::Connection(_)
        | TransportError::Endpoint(_) => FailureClass::Unreachable,
        TransportError::ProtocolViolation(_) | TransportError::Codec(_) => FailureClass::Malformed,
        TransportError::Session(error) => failure_class_of_session(error),
        _ => FailureClass::Other,
    }
}

/// Count wire-visible punch datagrams. Acknowledgements we send are not in
/// [`PunchResult`], so `packets_sent` is a lower bound; QUIC traffic is not
/// included.
fn punch_error_packets(error: &PunchError) -> Option<(u64, u64)> {
    match error {
        PunchError::TimedOut {
            probes_sent,
            probes_received,
            acks_received,
            done_sent,
            done_received,
            done_acks_received,
            ..
        }
        | PunchError::V3TimedOut {
            probes_sent,
            probes_received,
            acks_received,
            done_sent,
            done_received,
            done_acks_received,
            ..
        } => Some((
            u64::from(*probes_sent) + u64::from(*done_sent),
            u64::from(*probes_received)
                + u64::from(*acks_received)
                + u64::from(*done_received)
                + u64::from(*done_acks_received),
        )),
        _ => None,
    }
}

fn record_probe_traffic(metrics: &ConnectivityMetrics, wire: PunchWire, sent: u64, received: u64) {
    let packet_len = match wire {
        PunchWire::V2 => PACKET_LEN as u64,
        PunchWire::V3 => PACKET_V3_LEN as u64,
    };
    metrics.record(ConnectivityEvent::ProbeTraffic {
        packets_sent: sent,
        packets_received: received,
        bytes_sent: sent.saturating_mul(packet_len),
        bytes_received: received.saturating_mul(packet_len),
    });
}

fn nat_discovery_class(profile: &NatProfile) -> NatDiscoveryClass {
    if profile.mapping.known().is_some() || profile.filtering.known().is_some() {
        NatDiscoveryClass::Known
    } else if matches!(profile.mapping, Observation::Unsupported(_))
        || matches!(profile.filtering, Observation::Unsupported(_))
    {
        NatDiscoveryClass::Unsupported
    } else if matches!(profile.mapping, Observation::Failed(_))
        || matches!(profile.filtering, Observation::Failed(_))
    {
        NatDiscoveryClass::Failed
    } else {
        NatDiscoveryClass::Inconclusive
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use vecspear_core::Limits;
    use vecspear_protocol::Frame;

    fn config(seed: u8, bind: SocketAddr) -> NodeConfig {
        let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
        config.candidate_policy = CandidatePolicy::loopback_for_tests();
        config.punch.timeout = Duration::from_secs(5);
        config
    }

    fn loopback() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)
    }

    async fn run_pair(bind: SocketAddr) -> Option<(PeerSession, PeerSession)> {
        let a = match Node::bind(config(11, bind)).await {
            Ok(node) => node,
            Err(_) if bind.is_ipv6() => return None,
            Err(err) => panic!("bind a failed: {err}"),
        };
        let a_addr = a.local_addr();
        let b = Node::bind(config(12, bind)).await.expect("bind b");
        let b_addr = b.local_addr();
        let a_ticket = a.ticket().clone();
        let b_ticket = b.ticket().clone();
        let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
        let accepted = accepted.expect("accept");
        let connected = connected.expect("connect");
        // QUIC must run on the exact socket that was punched.
        assert_eq!(accepted.local_addr(), a_addr);
        assert_eq!(connected.local_addr(), b_addr);
        assert_eq!(accepted.remote_addr(), b_addr);
        assert_eq!(connected.remote_addr(), a_addr);
        assert_eq!(accepted.metrics().punch.peer_addr, b_addr);
        assert_eq!(connected.metrics().punch.peer_addr, a_addr);
        assert_eq!(accepted.session_id(), connected.session_id());
        Some((accepted, connected))
    }

    async fn exchange_bidirectionally(mut a: PeerSession, mut b: PeerSession) {
        let from_a = b"hello from a";
        let from_b = b"hello from b";
        a.send_message(from_a).await.unwrap();
        b.send_message(from_b).await.unwrap();
        let received_b = a.exchange(b"second from a").await.unwrap();
        assert_eq!(received_b.payload, from_b);
        let received_a = b.exchange(b"second from b").await.unwrap();
        assert_eq!(received_a.payload, from_a);
        a.close(0, "done").await;
        b.close(0, "done").await;
    }

    #[tokio::test]
    async fn two_nodes_exchange_bidirectionally_over_ipv4_loopback() {
        let (accepted, connected) = run_pair(loopback()).await.expect("ipv4 available");
        assert!(accepted.local_addr().ip().is_loopback());
        assert_eq!(connected.remote_addr(), accepted.local_addr());
        exchange_bidirectionally(accepted, connected).await;
    }

    #[tokio::test]
    async fn two_nodes_exchange_bidirectionally_over_ipv6_loopback() {
        let bind = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0);
        let Some((accepted, connected)) = run_pair(bind).await else {
            eprintln!("IPv6 loopback unavailable; skipping");
            return;
        };
        assert!(accepted.local_addr().is_ipv6());
        exchange_bidirectionally(accepted, connected).await;
    }

    #[tokio::test]
    async fn connectivity_snapshot_records_a_direct_session_without_addresses() {
        let (accepted, connected) = run_pair(loopback()).await.expect("ipv4 available");
        let snapshot = connected.connectivity_snapshot();
        assert_eq!(snapshot.punch.unconditional.attempts, 1);
        assert_eq!(snapshot.punch.unconditional.successes, 1);
        assert_eq!(snapshot.connections.attempts, 1);
        assert_eq!(snapshot.connections.successes, 1);
        assert_eq!(snapshot.connections.family.ipv4.attempts, 1);
        assert!(snapshot.probes.packets_sent > 0);
        assert!(snapshot.probes.bytes_sent > 0);
        // Export is bounded and carries no raw address.
        let text = format!("{snapshot:?}");
        let local = accepted.local_addr().ip().to_string();
        assert!(!text.contains(&local), "snapshot leaked {local}");
        assert!(!text.contains("127.0.0.1"));
        assert!(!snapshot.to_cbor().unwrap().is_empty());
        exchange_bidirectionally(accepted, connected).await;
    }

    #[tokio::test]
    async fn failed_nat_discovery_is_recorded_honestly() {
        let node = Node::bind(config(31, loopback())).await.unwrap();
        let mut settings = NatDiscoveryConfig::new(vec!["127.0.0.1:1".parse().unwrap()]);
        settings.request_timeout = Duration::from_millis(20);
        settings.max_attempts_per_test = 1;
        settings.min_request_interval = Duration::ZERO;
        assert!(node.discover_nat_profile(settings).await.is_err());
        let snapshot = node.connectivity_snapshot();
        assert_eq!(snapshot.nat.discoveries, 1);
        assert_eq!(snapshot.nat.failed, 1);
        assert_eq!(snapshot.nat.known_mapping, 0);
    }

    #[tokio::test]
    async fn expired_ticket_rejected_without_fallback() {
        let now = unix_now();
        let key = DeviceKey::from_seed(&[21u8; 32]);
        let ticket = Ticket::issue(
            &key,
            vec![Candidate::host(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                5555,
            ))],
            [1u8; 16],
            now.saturating_sub(120),
            Duration::from_secs(60),
            &CandidatePolicy::loopback_for_tests(),
        )
        .unwrap();
        let node = Node::bind(config(22, loopback())).await.unwrap();
        assert!(matches!(
            node.verify_ticket(&ticket),
            Err(NodeError::Ticket(TicketError::Expired { .. }))
        ));
    }

    #[tokio::test]
    async fn self_ticket_rejected() {
        let node = Node::bind(config(23, loopback())).await.unwrap();
        let own = node.ticket().clone();
        assert!(matches!(
            node.verify_ticket(&own),
            Err(NodeError::SelfConnection)
        ));
    }

    #[tokio::test]
    async fn spoofed_punch_redirect_is_rejected_by_identity() {
        // An attacker answers the punch probe so the QUIC dial goes to it.
        // Authentication must reject the redirection because the expected
        // device id comes from the signed ticket.
        let attacker = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
        let attacker_addr = attacker.local_addr().unwrap();

        let mut dial_cfg = config(41, loopback());
        dial_cfg.punch.timeout = Duration::from_secs(3);
        let dialer = Node::bind(dial_cfg).await.unwrap();
        let dialer_id = dialer.device_id();
        let dialer_ticket = dialer.ticket().clone();
        let policy = CandidatePolicy::loopback_for_tests();
        let dialer_verified = dialer_ticket.verify(&policy, unix_now()).unwrap();

        let peer_key = DeviceKey::from_seed(&[42u8; 32]);
        let peer_ticket = Ticket::issue(
            &peer_key,
            vec![Candidate::host(attacker_addr)],
            [5u8; 16],
            unix_now(),
            Duration::from_secs(60),
            &policy,
        )
        .unwrap();
        let peer_verified = peer_ticket.verify(&policy, unix_now()).unwrap();
        let cookie = punch_cookie(&dialer_verified, &peer_verified);

        let attacker_task = tokio::spawn(async move {
            use vecspear_connectivity::punch::{PunchPacket, KIND_ACK, KIND_PROBE};

            // Answer a real probe so the punch selects this attacker. The ack
            // must echo the probe's invocation id and sequence; a stale or
            // guessed datagram is rejected by punch v2.
            let mut buf = [0u8; 64];
            let (len, from) = attacker.recv_from(&mut buf).await.unwrap();
            let probe = PunchPacket::decode(&buf[..len], &cookie).expect("dialer probe");
            assert_eq!(probe.kind, KIND_PROBE);
            let ack = PunchPacket {
                kind: KIND_ACK,
                sender_inv: [0xA5; 8],
                peer_inv: probe.sender_inv,
                seq: probe.seq,
            };
            attacker.send_to(&ack.encode(&cookie), from).await.unwrap();

            let std_socket = attacker.into_std().unwrap();
            let transport = QuicTransport::new(
                std_socket,
                DeviceKey::from_seed(&[99u8; 32]),
                TransportConfig::default(),
            )
            .unwrap();
            let _ = transport.accept(dialer_id).await;
        });

        let err = dialer.connect(&peer_ticket).await.unwrap_err();
        assert!(
            matches!(
                err,
                NodeError::Transport(TransportError::Session(SessionError::PeerMismatch { .. }))
            ),
            "unexpected error: {err:?}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(5), attacker_task).await;
    }

    #[tokio::test]
    async fn failed_direct_attempt_returns_typed_timeout_without_fallback() {
        let mut cfg = config(31, loopback());
        cfg.punch.timeout = Duration::from_millis(300);
        cfg.punch.probe_interval = Duration::from_millis(20);
        cfg.punch.max_probes_per_candidate = 20;
        let node = Node::bind(cfg).await.unwrap();

        // Reserve a port, then drop the socket so nothing listens there.
        let unused_port = {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap().port()
        };
        let peer_key = DeviceKey::from_seed(&[32u8; 32]);
        let nowhere = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), unused_port);
        let ticket = Ticket::issue(
            &peer_key,
            vec![Candidate::host(nowhere)],
            [9u8; 16],
            unix_now(),
            Duration::from_secs(60),
            &CandidatePolicy::loopback_for_tests(),
        )
        .unwrap();

        let err = node.connect(&ticket).await.unwrap_err();
        assert!(
            matches!(
                err,
                NodeError::Punch(vecspear_connectivity::PunchError::TimedOut { .. })
            ),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn diagnostic_display_keeps_legacy_message_shape() {
        let addr: SocketAddr = "192.0.2.1:1234".parse().unwrap();
        let server: SocketAddr = "192.0.2.2:3478".parse().unwrap();
        assert_eq!(
            NodeDiagnostic::UnspecifiedBind { addr }.to_string(),
            format!("bound to unspecified address {addr}; host candidate omitted")
        );
        assert_eq!(
            NodeDiagnostic::StunFailed {
                server,
                error: "timeout".into()
            }
            .to_string(),
            format!("stun {server} failed: timeout")
        );
        assert_eq!(
            NodeDiagnostic::NatMapping {
                behavior: MappingBehavior::AddressDependent
            }
            .to_string(),
            "nat mapping: address-dependent"
        );
        assert_eq!(
            NodeDiagnostic::CandidateRejected {
                addr,
                error: CandidateError::PortZero(addr)
            }
            .to_string(),
            format!("candidate {addr} rejected: candidate {addr} has port zero")
        );
        assert_eq!(
            NodeDiagnostic::CandidateLimit {
                limit: 4,
                dropped: 2
            }
            .to_string(),
            "candidate limit 4 applied, 2 dropped"
        );
    }

    #[tokio::test]
    async fn wildcard_bind_without_stun_has_no_candidates() {
        let bind = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        assert!(matches!(
            Node::bind(config(24, bind)).await,
            Err(NodeError::NoCandidates { .. })
        ));
    }

    async fn serve_stun_once(server: UdpSocket, mapped: SocketAddr) {
        use vecspear_connectivity::stun::{BINDING_SUCCESS, MAGIC_COOKIE};
        let mut buf = [0u8; 128];
        let (len, from) = server.recv_from(&mut buf).await.unwrap();
        assert!(len >= 20);
        let txid = &buf[8..20];
        let IpAddr::V4(ip) = mapped.ip() else {
            panic!("mock stun is ipv4 only")
        };
        let mut attr = Vec::new();
        attr.extend_from_slice(&0x0001u16.to_be_bytes()); // MAPPED-ADDRESS
        attr.extend_from_slice(&8u16.to_be_bytes());
        attr.push(0);
        attr.push(1);
        attr.extend_from_slice(&mapped.port().to_be_bytes());
        attr.extend_from_slice(&ip.octets());
        let mut packet = Vec::new();
        packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
        packet.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        packet.extend_from_slice(txid);
        packet.extend_from_slice(&attr);
        server.send_to(&packet, from).await.unwrap();
    }

    #[tokio::test]
    async fn duplicate_stun_candidates_are_deduplicated() {
        let server_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr_a = server_a.local_addr().unwrap();
        let addr_b = server_b.local_addr().unwrap();
        let mapped: SocketAddr = "203.0.113.7:4444".parse().unwrap();
        let handle_a = tokio::spawn(serve_stun_once(server_a, mapped));
        let handle_b = tokio::spawn(serve_stun_once(server_b, mapped));
        let mut cfg = config(31, loopback());
        cfg.stun_servers = vec![addr_a, addr_b];
        cfg.stun_timeout = Duration::from_secs(2);
        let node = Node::bind(cfg).await.unwrap();
        let verified = node
            .ticket()
            .verify(&CandidatePolicy::loopback_for_tests(), unix_now())
            .unwrap();
        assert_eq!(verified.candidates().len(), 2, "host plus one reflexive");
        assert_eq!(node.candidates(), verified.candidates());
        assert_eq!(node.stun_observations().len(), 2);
        assert!(
            node.diagnostics_structured().iter().any(|d| matches!(
                d,
                NodeDiagnostic::NatMapping {
                    behavior: MappingBehavior::Inconclusive
                }
            )),
            "structured diagnostics must report the mapping classification"
        );
        assert_eq!(node.mapping_behavior(), MappingBehavior::Inconclusive);
        handle_a.await.unwrap();
        handle_b.await.unwrap();
    }

    #[tokio::test]
    async fn unreachable_stun_server_is_reported_structurally() {
        // A bound-then-dropped loopback port: nothing answers the STUN request.
        let dead = {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            socket.local_addr().unwrap()
        };
        let mut cfg = config(71, loopback());
        cfg.stun_servers = vec![dead];
        cfg.stun_timeout = Duration::from_millis(200);
        let node = Node::bind(cfg).await.expect("host candidate survives");

        assert!(node.stun_observations().is_empty());
        assert_eq!(node.mapping_behavior(), MappingBehavior::Inconclusive);
        let (server, error) = node
            .diagnostics_structured()
            .iter()
            .find_map(|d| match d {
                NodeDiagnostic::StunFailed { server, error } => Some((*server, error.clone())),
                _ => None,
            })
            .expect("stun failure diagnostic");
        assert_eq!(server, dead);
        assert!(!error.is_empty());
        assert!(node
            .diagnostics()
            .iter()
            .any(|line| line == &format!("stun {dead} failed: {error}")));
    }

    #[tokio::test]
    async fn zero_stun_timeout_with_servers_is_rejected() {
        let mut cfg = config(72, loopback());
        cfg.stun_servers = vec!["127.0.0.1:3478".parse().unwrap()];
        cfg.stun_timeout = Duration::ZERO;
        assert!(matches!(
            Node::bind(cfg).await,
            Err(NodeError::BadConfig(_))
        ));
    }

    #[tokio::test]
    async fn candidate_limit_is_reported_structurally() {
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let mapped: SocketAddr = "203.0.113.9:5555".parse().unwrap();
        let handle = tokio::spawn(serve_stun_once(server, mapped));

        let mut cfg = config(61, loopback());
        cfg.stun_servers = vec![server_addr];
        cfg.candidate_policy.max_candidates = 1;
        let node = Node::bind(cfg).await.unwrap();

        assert_eq!(node.candidates().len(), 1);
        assert!(node.diagnostics_structured().iter().any(|d| matches!(
            d,
            NodeDiagnostic::CandidateLimit {
                limit: 1,
                dropped: 1
            }
        )));
        let rendered: Vec<String> = node
            .diagnostics_structured()
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(rendered, node.diagnostics());
        handle.await.unwrap();
    }

    #[tokio::test]
    async fn replayed_peer_ticket_is_rejected() {
        let cache = Arc::new(TicketReplayCache::with_defaults());
        let listener = Node::bind(config(51, loopback())).await.unwrap();
        let listener_ticket = listener.ticket().clone();

        let mut dial_config = config(52, loopback());
        dial_config.replay = Some(cache.clone());
        let dialer = Node::bind(dial_config).await.unwrap();
        let dialer_ticket = dialer.ticket().clone();
        let accept = tokio::spawn(async move { listener.accept(&dialer_ticket).await });
        let connected = dialer
            .connect(&listener_ticket)
            .await
            .expect("first pairing");
        let accepted = accept.await.unwrap().expect("accept");
        connected.close(0, "done").await;
        accepted.close(0, "done").await;

        // A second node sharing the cache must reject the consumed ticket
        // before any punching.
        let mut second_config = config(53, loopback());
        second_config.replay = Some(cache);
        let second = Node::bind(second_config).await.unwrap();
        let err = second.connect(&listener_ticket).await.unwrap_err();
        assert!(
            matches!(err, NodeError::Replay(ReplayError::Replayed)),
            "unexpected error: {err:?}"
        );
    }

    #[tokio::test]
    async fn frame_limits_are_enforced_on_session() {
        let (mut accepted, mut connected) = run_pair(loopback()).await.expect("ipv4");
        let oversized = vec![0u8; Limits::DEFAULT.max_payload_bytes + 1];
        assert!(connected.send_message(&oversized).await.is_err());
        // Session still usable for a valid frame.
        connected.send_message(b"ok").await.unwrap();
        match accepted.recv_frame().await.unwrap() {
            Frame::Message(message) => assert_eq!(message.payload, b"ok"),
            other => panic!("unexpected {other:?}"),
        }
        accepted.close(0, "done").await;
        connected.close(0, "done").await;
    }

    #[tokio::test]
    async fn attempt_phase_channel_reports_ordered_live_phases() {
        let mut a_config = config(21, loopback());
        let mut b_config = config(22, loopback());
        let (a_tx, a_rx) = tokio::sync::mpsc::channel(16);
        let (b_tx, b_rx) = tokio::sync::mpsc::channel(16);
        a_config.attempt_phases = Some(a_tx);
        b_config.attempt_phases = Some(b_tx);
        let a = Node::bind(a_config).await.expect("a");
        let b = Node::bind(b_config).await.expect("b");
        let a_ticket = a.ticket().clone();
        let b_ticket = b.ticket().clone();
        let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
        let accepted = accepted.expect("accept");
        let connected = connected.expect("connect");

        for mut rx in [a_rx, b_rx] {
            let mut phases = Vec::new();
            while let Ok(phase) = rx.try_recv() {
                phases.push(phase);
            }
            for required in [
                AttemptPhase::TicketVerified,
                AttemptPhase::CandidatePrepared,
                AttemptPhase::PunchStarted,
                AttemptPhase::PunchAcknowledged,
                AttemptPhase::PunchCompleted,
                AttemptPhase::QuicStarted,
                AttemptPhase::QuicConnected,
                AttemptPhase::Authenticated,
            ] {
                assert!(
                    phases.contains(&required),
                    "missing {required:?} in {phases:?}"
                );
            }
            assert!(
                phases.windows(2).all(|pair| pair[0] <= pair[1]),
                "phase order regressed: {phases:?}"
            );
        }
        accepted.close(0, "done").await;
        connected.close(0, "done").await;
    }
}

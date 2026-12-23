//! Network path state, migration decisions and bounded diagnostics.
//!
//! This module records the state of one direct session path and enforces
//! legal transitions. It does not move a socket: the transport performs the
//! actual endpoint rebind and the runtime validates the new path with an
//! application round trip.
//!
//! # Honest limits
//!
//! QUIC connection migration is asymmetric. A client (the connection
//! initiator) can change its address when the server permits migration; a
//! server address change is not generally supported. A rebind also changes the
//! socket for every connection on the endpoint. VecSpear currently runs one
//! session per endpoint, so this is acceptable, but it is a real constraint.
//!
//! A path is never reported as migrated before a frame from the peer arrives
//! on the new path. When validation fails, the state becomes
//! [`PathState::ReconnectRequired`]: the old socket has already been replaced
//! and there is no portable way to switch back.

use std::collections::VecDeque;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Maximum transitions kept in one manager's bounded history.
pub const MAX_PATH_HISTORY: usize = 16;

/// Default time allowed for a new path to produce a peer frame.
pub const DEFAULT_PATH_VALIDATION_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum migration attempts in one policy.
pub const MAX_PATH_MIGRATION_ATTEMPTS: u32 = 3;

/// State of the direct path used by one session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathState {
    /// A direct path is established and was validated.
    Direct,
    /// The local or remote address changed; the path is not validated yet.
    Suspect,
    /// A socket rebind was issued and validation is in progress.
    Migrating,
    /// The new path produced a peer frame and is usable.
    Migrated,
    /// The network was reported lost; no path is currently usable.
    Suspended,
    /// The current path cannot be used; a fresh direct connection is needed.
    ReconnectRequired,
    /// The session is closed.
    Closed,
}

impl PathState {
    /// Whether a session in this state can carry application frames.
    pub fn is_usable(self) -> bool {
        matches!(self, Self::Direct | Self::Migrated)
    }

    /// Whether this is a terminal state.
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Closed)
    }
}

/// Why a path migration did not produce a usable path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathFailureKind {
    /// The endpoint refused to switch sockets.
    RebindRejected,
    /// No peer frame arrived before the validation deadline.
    ValidationTimeout,
    /// The peer closed the connection during validation.
    PeerClosed,
    /// The peer sent a protocol error during validation.
    PeerProtocolError,
    /// The configured attempt bound was reached.
    AttemptsExhausted,
    /// This side of the connection cannot migrate (QUIC server side).
    UnsupportedSide,
    /// The requested local address is not usable.
    InvalidAddress,
    /// Inbound frames consumed during validation exceeded the deferral bound.
    DeferredOverflow,
    /// The session was already closed.
    SessionClosed,
}

impl PathFailureKind {
    /// Short stable label for diagnostics.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RebindRejected => "rebind-rejected",
            Self::ValidationTimeout => "validation-timeout",
            Self::PeerClosed => "peer-closed",
            Self::PeerProtocolError => "peer-protocol-error",
            Self::AttemptsExhausted => "attempts-exhausted",
            Self::UnsupportedSide => "unsupported-side",
            Self::InvalidAddress => "invalid-address",
            Self::DeferredOverflow => "deferred-overflow",
            Self::SessionClosed => "session-closed",
        }
    }

    /// Whether retrying on a fresh direct connection can plausibly help.
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::RebindRejected | Self::ValidationTimeout | Self::AttemptsExhausted
        )
    }
}

impl fmt::Display for PathFailureKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One recorded path transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathTransition {
    /// State before the transition.
    pub from: PathState,
    /// State after the transition.
    pub to: PathState,
    /// Event that caused it.
    pub event: PathEvent,
    /// Monotonic transition sequence, starting at 0 for the initial record.
    pub sequence: u64,
}

/// Events a path manager accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathEvent {
    /// Initial observation at session start.
    Initial,
    /// The local socket address changed.
    LocalAddressChanged {
        /// New local address.
        local: SocketAddr,
    },
    /// The peer address changed as observed by QUIC.
    RemoteAddressChanged {
        /// New remote address.
        remote: SocketAddr,
    },
    /// The platform reported that the network is gone.
    NetworkLost,
    /// The platform reported that a network is available again.
    NetworkRestored,
    /// A migration attempt started.
    MigrationStarted {
        /// 1-based attempt number.
        attempt: u32,
    },
    /// The new path produced a peer frame.
    MigrationValidated,
    /// A migration attempt failed.
    MigrationFailed {
        /// Classified reason.
        reason: PathFailureKind,
    },
    /// The path still works but its quality dropped.
    ///
    /// Recorded without forcing a reconnect; the application decides whether
    /// to start recovery.
    PathDegraded {
        /// Observed degradation class.
        reason: PathFailureKind,
    },
    /// A fresh direct connection is required.
    ReconnectRequired,
    /// The session closed.
    Closed,
}

impl fmt::Display for PathEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Initial => f.write_str("initial"),
            Self::LocalAddressChanged { local } => write!(f, "local-address-changed({local})"),
            Self::RemoteAddressChanged { remote } => {
                write!(f, "remote-address-changed({remote})")
            }
            Self::NetworkLost => f.write_str("network-lost"),
            Self::NetworkRestored => f.write_str("network-restored"),
            Self::MigrationStarted { attempt } => write!(f, "migration-started({attempt})"),
            Self::MigrationValidated => f.write_str("migration-validated"),
            Self::MigrationFailed { reason } => write!(f, "migration-failed({reason})"),
            Self::PathDegraded { reason } => write!(f, "path-degraded({reason})"),
            Self::ReconnectRequired => f.write_str("reconnect-required"),
            Self::Closed => f.write_str("closed"),
        }
    }
}

/// A legal-transition failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// The event is not legal in the current state.
    #[error("path event {event} is not legal in state {state:?}")]
    IllegalTransition {
        /// Current state.
        state: PathState,
        /// Rejected event.
        event: PathEvent,
    },
    /// The session already closed.
    #[error("session path is closed")]
    Closed,
    /// The attempt bound was reached.
    #[error("path migration attempt {attempt} exceeds the bound {max}")]
    AttemptsExhausted {
        /// Requested attempt.
        attempt: u32,
        /// Configured maximum.
        max: u32,
    },
}

/// Bounded, payload-free path diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathDiagnostics {
    /// Current state.
    pub state: PathState,
    /// Current local address, when known.
    pub local: Option<SocketAddr>,
    /// Current remote address, when known.
    pub remote: Option<SocketAddr>,
    /// Local address before the latest change.
    pub previous_local: Option<SocketAddr>,
    /// Whether the current path produced a peer frame.
    pub validated: bool,
    /// Attempts used for the current change.
    pub attempts: u32,
    /// Last failure, if any.
    pub last_failure: Option<PathFailureKind>,
    /// Monotonic transition counter.
    pub generation: u64,
    /// Number of retained transitions.
    pub history_len: usize,
}

/// Migration policy for one path change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathPolicy {
    /// Maximum attempts before giving up.
    pub max_attempts: u32,
    /// Validation deadline per attempt.
    pub validation_timeout: Duration,
}

impl Default for PathPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 1,
            validation_timeout: DEFAULT_PATH_VALIDATION_TIMEOUT,
        }
    }
}

impl PathPolicy {
    /// Validate the policy.
    pub fn validate(&self) -> Result<(), PathError> {
        if self.max_attempts == 0 || self.max_attempts > MAX_PATH_MIGRATION_ATTEMPTS {
            return Err(PathError::AttemptsExhausted {
                attempt: self.max_attempts,
                max: MAX_PATH_MIGRATION_ATTEMPTS,
            });
        }
        if self.validation_timeout.is_zero() {
            return Err(PathError::IllegalTransition {
                state: PathState::Direct,
                event: PathEvent::MigrationStarted { attempt: 0 },
            });
        }
        Ok(())
    }
}

/// Tracks one session path and its bounded transition history.
#[derive(Debug)]
pub struct PathManager {
    state: PathState,
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
    previous_local: Option<SocketAddr>,
    validated: bool,
    attempts: u32,
    last_failure: Option<PathFailureKind>,
    generation: u64,
    history: VecDeque<PathTransition>,
}

impl PathManager {
    /// Start at [`PathState::Direct`] for an established session.
    ///
    /// The initial path is considered validated because the authenticated
    /// handshake completed on it.
    pub fn new(local: SocketAddr, remote: SocketAddr) -> Self {
        let mut manager = Self {
            state: PathState::Direct,
            local: Some(local),
            remote: Some(remote),
            previous_local: None,
            validated: true,
            attempts: 0,
            last_failure: None,
            generation: 0,
            history: VecDeque::with_capacity(MAX_PATH_HISTORY),
        };
        manager.record(PathState::Direct, PathEvent::Initial);
        manager
    }

    /// Current state.
    pub fn state(&self) -> PathState {
        self.state
    }

    /// Current local address.
    pub fn local(&self) -> Option<SocketAddr> {
        self.local
    }

    /// Current remote address.
    pub fn remote(&self) -> Option<SocketAddr> {
        self.remote
    }

    /// Whether the current path produced a peer frame.
    pub fn is_validated(&self) -> bool {
        self.validated
    }

    /// Last failure, if any.
    pub fn last_failure(&self) -> Option<PathFailureKind> {
        self.last_failure
    }

    /// Snapshot for callers and diagnostics.
    pub fn diagnostics(&self) -> PathDiagnostics {
        PathDiagnostics {
            state: self.state,
            local: self.local,
            remote: self.remote,
            previous_local: self.previous_local,
            validated: self.validated,
            attempts: self.attempts,
            last_failure: self.last_failure,
            generation: self.generation,
            history_len: self.history.len(),
        }
    }

    /// Retained transitions, oldest first.
    pub fn history(&self) -> impl Iterator<Item = &PathTransition> {
        self.history.iter()
    }

    /// Apply an event and return the resulting state.
    ///
    /// Illegal events change nothing and return
    /// [`PathError::IllegalTransition`].
    pub fn apply(&mut self, event: PathEvent) -> Result<PathState, PathError> {
        if self.state.is_terminal() && event != PathEvent::Closed {
            return Err(PathError::Closed);
        }
        if let PathEvent::PathDegraded { reason } = event {
            self.last_failure = Some(reason);
            // Record the observation without claiming a state change.
            self.record(self.state, event);
            return Ok(self.state);
        }
        let next = match (self.state, event) {
            (_, PathEvent::Closed) => PathState::Closed,
            (
                PathState::Direct | PathState::Migrated | PathState::Suspect,
                PathEvent::NetworkLost,
            ) => {
                self.validated = false;
                PathState::Suspended
            }
            (PathState::Suspended, PathEvent::NetworkRestored) => PathState::Suspect,
            (
                PathState::Direct | PathState::Migrated | PathState::Suspect | PathState::Migrating,
                PathEvent::LocalAddressChanged { local },
            ) => {
                self.previous_local = self.local.replace(local);
                self.validated = false;
                PathState::Suspect
            }
            (
                PathState::Direct | PathState::Migrated | PathState::Suspect | PathState::Migrating,
                PathEvent::RemoteAddressChanged { remote },
            ) => {
                self.remote = Some(remote);
                self.validated = false;
                PathState::Suspect
            }
            (PathState::Suspect, PathEvent::MigrationStarted { attempt }) => {
                if attempt == 0 {
                    return Err(PathError::AttemptsExhausted { attempt, max: 0 });
                }
                self.attempts = attempt;
                PathState::Migrating
            }
            (PathState::Migrating, PathEvent::MigrationValidated) => {
                self.validated = true;
                self.last_failure = None;
                PathState::Migrated
            }
            (PathState::Migrating, PathEvent::MigrationFailed { reason }) => {
                self.validated = false;
                self.last_failure = Some(reason);
                if reason.is_retryable() {
                    PathState::Suspect
                } else {
                    PathState::ReconnectRequired
                }
            }
            (
                PathState::Direct | PathState::Migrated | PathState::Suspect,
                PathEvent::ReconnectRequired,
            ) => {
                self.validated = false;
                PathState::ReconnectRequired
            }
            (state, event) => {
                return Err(PathError::IllegalTransition { state, event });
            }
        };
        self.record(next, event);
        Ok(next)
    }

    /// Record a transition and advance the generation, keeping the history
    /// bounded.
    fn record(&mut self, to: PathState, event: PathEvent) {
        let from = self.state;
        let sequence = self.generation;
        self.history.push_back(PathTransition {
            from,
            to,
            event,
            sequence,
        });
        while self.history.len() > MAX_PATH_HISTORY {
            self.history.pop_front();
        }
        self.state = to;
        self.generation = self.generation.saturating_add(1);
    }
}

/// A source of path-change notifications.
///
/// Real operating-system interface notifications are not available in this
/// offline workspace. Callers can feed events from any source they have, for
/// example a platform adapter in a future round.
pub trait PathChangeSource {
    /// Take the next pending change, if any.
    fn poll_event(&mut self) -> Option<PathEvent>;
}

/// A bounded manual event queue, useful for tests and platform adapters.
#[derive(Debug, Default)]
pub struct ManualPathSource {
    queue: VecDeque<PathEvent>,
}

impl ManualPathSource {
    /// Empty source.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queue one event. Returns false when the bounded queue is full.
    pub fn push(&mut self, event: PathEvent) -> bool {
        if self.queue.len() >= MAX_PATH_HISTORY {
            return false;
        }
        self.queue.push_back(event);
        true
    }
}

impl PathChangeSource for ManualPathSource {
    fn poll_event(&mut self) -> Option<PathEvent> {
        self.queue.pop_front()
    }
}

/// Platform-neutral network observation.
///
/// Operating-system watchers translate their native notifications into this
/// type behind a [`NetworkEventSource`] adapter. The core never calls an OS
/// API directly, and platforms without an adapter keep working through
/// caller-supplied events.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkEvent {
    /// An interface became usable.
    InterfaceUp {
        /// OS interface index, opaque to the core.
        index: u32,
    },
    /// An interface disappeared or lost carrier.
    InterfaceDown {
        /// OS interface index.
        index: u32,
    },
    /// An address appeared on an interface.
    AddressAdded {
        /// OS interface index.
        index: u32,
        /// Added address.
        address: IpAddr,
    },
    /// An address disappeared from an interface.
    AddressRemoved {
        /// OS interface index.
        index: u32,
        /// Removed address.
        address: IpAddr,
    },
    /// General network availability changed.
    AvailabilityChanged {
        /// Whether a network is usable.
        available: bool,
    },
    /// The current path still works but degraded.
    PathDegraded {
        /// Observed degradation class.
        reason: PathFailureKind,
    },
    /// The source lost events and rebuilt its view from a full snapshot.
    ///
    /// Counts only: no address is carried, so telemetry cannot leak one.
    Resynchronized {
        /// Interfaces observed in the snapshot.
        interfaces: u16,
        /// Unicast addresses observed in the snapshot.
        addresses: u16,
    },
}

impl NetworkEvent {
    /// Translate into a path-manager event using the current addresses.
    ///
    /// Returns `None` for observations that carry no actionable address
    /// change, such as an address event with no known local address yet. The
    /// caller may still record the raw observation.
    pub fn to_path_event(
        self,
        local: Option<SocketAddr>,
        _remote: Option<SocketAddr>,
    ) -> Option<PathEvent> {
        match self {
            Self::InterfaceUp { .. } | Self::AddressAdded { .. } => match local {
                Some(local) => Some(PathEvent::LocalAddressChanged { local }),
                None => Some(PathEvent::NetworkRestored),
            },
            Self::InterfaceDown { .. } | Self::AddressRemoved { .. } => {
                Some(PathEvent::NetworkLost)
            }
            Self::AvailabilityChanged { available: true } => Some(PathEvent::NetworkRestored),
            Self::AvailabilityChanged { available: false } => Some(PathEvent::NetworkLost),
            Self::PathDegraded { reason } => Some(PathEvent::PathDegraded { reason }),
            Self::Resynchronized { .. } => None,
        }
    }

    /// Short stable label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InterfaceUp { .. } => "interface-up",
            Self::InterfaceDown { .. } => "interface-down",
            Self::AddressAdded { .. } => "address-added",
            Self::AddressRemoved { .. } => "address-removed",
            Self::AvailabilityChanged { available: true } => "availability-up",
            Self::AvailabilityChanged { available: false } => "availability-down",
            Self::PathDegraded { .. } => "path-degraded",
            Self::Resynchronized { .. } => "resynchronized",
        }
    }
}

/// Typed failure of a platform network event source.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NetworkEventError {
    /// This platform has no adapter in this build.
    #[error("network event monitoring is unsupported on {platform}")]
    Unsupported {
        /// Platform label.
        platform: &'static str,
    },
    /// The OS refused access to its notification API.
    #[error("network event monitoring permission denied")]
    PermissionDenied,
    /// An OS call failed. Only a static context and the error kind are kept.
    #[error("network event source failed in {context}: {kind:?}")]
    Io {
        /// What was being done.
        context: &'static str,
        /// OS error kind.
        kind: std::io::ErrorKind,
    },
    /// Kernel or OS notification buffers overflowed.
    ///
    /// The caller must call `resync` on the source before trusting further
    /// events.
    #[error("network event source lost {dropped} event(s); resynchronization required")]
    LostEvents {
        /// At least this many events were dropped.
        dropped: u64,
    },
    /// A notification could not be parsed and was discarded.
    #[error("malformed network notification: {detail}")]
    Malformed {
        /// Bounded static detail.
        detail: &'static str,
    },
    /// The source was already closed.
    #[error("network event source is closed")]
    Closed,
}

/// A source of platform-neutral network observations.
///
/// Implementations may poll an OS API, wrap a caller's queue or forward events
/// from a language binding. Implementations are non-blocking and never busy
/// poll. Dropping an OS-backed source unregisters it.
pub trait NetworkEventSource: Send {
    /// Take the next pending observation.
    ///
    /// `Ok(None)` means nothing is pending right now. Errors are typed and
    /// bounded; no error carries an address or other private detail.
    fn poll_network_event(&mut self) -> Result<Option<NetworkEvent>, NetworkEventError>;

    /// Rebuild state after [`NetworkEventError::LostEvents`].
    ///
    /// Sources that cannot resynchronize return
    /// [`NetworkEventError::Unsupported`].
    fn resync(&mut self) -> Result<(), NetworkEventError> {
        Err(NetworkEventError::Unsupported {
            platform: std::env::consts::OS,
        })
    }
}

/// Bounded caller-supplied network event queue.
#[derive(Debug)]
pub struct ManualNetworkSource {
    queue: VecDeque<NetworkEvent>,
    capacity: usize,
}

impl Default for ManualNetworkSource {
    fn default() -> Self {
        Self::new()
    }
}

impl ManualNetworkSource {
    /// Empty source bounded by [`MAX_PATH_HISTORY`].
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            capacity: MAX_PATH_HISTORY,
        }
    }

    /// Empty source with an explicit bound.
    ///
    /// # Panics
    ///
    /// Panics when `capacity` is zero or above [`MAX_PATH_HISTORY`].
    pub fn with_capacity(capacity: usize) -> Self {
        assert!(capacity > 0 && capacity <= MAX_PATH_HISTORY);
        Self {
            queue: VecDeque::new(),
            capacity,
        }
    }

    /// Queue one observation. Returns false when full.
    pub fn push(&mut self, event: NetworkEvent) -> bool {
        if self.queue.len() >= self.capacity {
            return false;
        }
        self.queue.push_back(event);
        true
    }

    /// Pending observations.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether nothing is queued.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

impl NetworkEventSource for ManualNetworkSource {
    fn poll_network_event(&mut self) -> Result<Option<NetworkEvent>, NetworkEventError> {
        Ok(self.queue.pop_front())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    #[test]
    fn starts_direct_and_validated() {
        let manager = PathManager::new(addr(1000), addr(2000));
        let diagnostics = manager.diagnostics();
        assert_eq!(diagnostics.state, PathState::Direct);
        assert!(diagnostics.validated);
        assert_eq!(diagnostics.history_len, 1);
    }

    #[test]
    fn local_change_requires_validation() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        manager
            .apply(PathEvent::LocalAddressChanged { local: addr(1001) })
            .unwrap();
        assert_eq!(manager.state(), PathState::Suspect);
        assert!(!manager.is_validated());
        manager
            .apply(PathEvent::MigrationStarted { attempt: 1 })
            .unwrap();
        assert_eq!(manager.state(), PathState::Migrating);
        manager.apply(PathEvent::MigrationValidated).unwrap();
        assert_eq!(manager.state(), PathState::Migrated);
        assert!(manager.is_validated());
    }

    #[test]
    fn failed_validation_requires_reconnect() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        manager
            .apply(PathEvent::LocalAddressChanged { local: addr(1001) })
            .unwrap();
        manager
            .apply(PathEvent::MigrationStarted { attempt: 1 })
            .unwrap();
        manager
            .apply(PathEvent::MigrationFailed {
                reason: PathFailureKind::PeerClosed,
            })
            .unwrap();
        assert_eq!(manager.state(), PathState::ReconnectRequired);
        assert_eq!(manager.last_failure(), Some(PathFailureKind::PeerClosed));
    }

    #[test]
    fn retryable_failure_returns_to_suspect() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        manager
            .apply(PathEvent::LocalAddressChanged { local: addr(1001) })
            .unwrap();
        manager
            .apply(PathEvent::MigrationStarted { attempt: 1 })
            .unwrap();
        manager
            .apply(PathEvent::MigrationFailed {
                reason: PathFailureKind::ValidationTimeout,
            })
            .unwrap();
        assert_eq!(manager.state(), PathState::Suspect);
    }

    #[test]
    fn network_loss_suspends_and_restore_marks_suspect() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        manager.apply(PathEvent::NetworkLost).unwrap();
        assert_eq!(manager.state(), PathState::Suspended);
        manager.apply(PathEvent::NetworkRestored).unwrap();
        assert_eq!(manager.state(), PathState::Suspect);
        assert!(!manager.is_validated());
    }

    #[test]
    fn illegal_transitions_change_nothing() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        let before = manager.diagnostics();
        let err = manager.apply(PathEvent::MigrationValidated).unwrap_err();
        assert!(matches!(err, PathError::IllegalTransition { .. }));
        assert_eq!(manager.diagnostics(), before);
    }

    #[test]
    fn zero_attempt_is_rejected() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        manager
            .apply(PathEvent::LocalAddressChanged { local: addr(1001) })
            .unwrap();
        assert!(manager
            .apply(PathEvent::MigrationStarted { attempt: 0 })
            .is_err());
    }

    #[test]
    fn closed_is_terminal() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        manager.apply(PathEvent::Closed).unwrap();
        assert_eq!(manager.state(), PathState::Closed);
        assert!(manager.apply(PathEvent::NetworkLost).is_err());
    }

    #[test]
    fn history_is_bounded() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        for port in 0..(MAX_PATH_HISTORY as u16 * 3) {
            manager.apply(PathEvent::NetworkLost).unwrap();
            manager.apply(PathEvent::NetworkRestored).unwrap();
            let _ = manager.apply(PathEvent::LocalAddressChanged {
                local: addr(3000 + port),
            });
        }
        assert_eq!(manager.diagnostics().history_len, MAX_PATH_HISTORY);
    }

    #[test]
    fn manual_source_is_bounded_and_fifo() {
        let mut source = ManualPathSource::new();
        assert!(source.push(PathEvent::NetworkLost));
        assert!(source.push(PathEvent::NetworkRestored));
        assert_eq!(source.poll_event(), Some(PathEvent::NetworkLost));
        assert_eq!(source.poll_event(), Some(PathEvent::NetworkRestored));
        assert_eq!(source.poll_event(), None);
        for _ in 0..MAX_PATH_HISTORY {
            assert!(source.push(PathEvent::NetworkLost));
        }
        assert!(!source.push(PathEvent::NetworkLost));
    }

    #[test]
    fn policy_validation() {
        assert!(PathPolicy::default().validate().is_ok());
        assert!(PathPolicy {
            max_attempts: 0,
            ..PathPolicy::default()
        }
        .validate()
        .is_err());
        assert!(PathPolicy {
            max_attempts: MAX_PATH_MIGRATION_ATTEMPTS + 1,
            ..PathPolicy::default()
        }
        .validate()
        .is_err());
        assert!(PathPolicy {
            validation_timeout: Duration::ZERO,
            ..PathPolicy::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn network_events_map_to_path_events() {
        let local = addr(1000);
        assert_eq!(
            NetworkEvent::AddressAdded {
                index: 3,
                address: local.ip()
            }
            .to_path_event(Some(local), None),
            Some(PathEvent::LocalAddressChanged { local })
        );
        assert_eq!(
            NetworkEvent::InterfaceDown { index: 3 }.to_path_event(Some(local), None),
            Some(PathEvent::NetworkLost)
        );
        assert_eq!(
            NetworkEvent::AvailabilityChanged { available: true }.to_path_event(None, None),
            Some(PathEvent::NetworkRestored)
        );
        assert_eq!(
            NetworkEvent::PathDegraded {
                reason: PathFailureKind::ValidationTimeout
            }
            .to_path_event(Some(local), None),
            Some(PathEvent::PathDegraded {
                reason: PathFailureKind::ValidationTimeout
            })
        );
    }

    #[test]
    fn degraded_event_is_recorded_without_state_change() {
        let mut manager = PathManager::new(addr(1000), addr(2000));
        let before = manager.diagnostics();
        manager
            .apply(PathEvent::PathDegraded {
                reason: PathFailureKind::ValidationTimeout,
            })
            .unwrap();
        let after = manager.diagnostics();
        assert_eq!(after.state, before.state);
        assert_eq!(after.generation, before.generation + 1);
        assert_eq!(after.last_failure, Some(PathFailureKind::ValidationTimeout));
    }

    #[test]
    fn manual_network_source_is_bounded() {
        let mut source = ManualNetworkSource::with_capacity(2);
        assert!(source.push(NetworkEvent::AvailabilityChanged { available: false }));
        assert!(source.push(NetworkEvent::AvailabilityChanged { available: true }));
        assert!(!source.push(NetworkEvent::AvailabilityChanged { available: false }));
        assert_eq!(source.len(), 2);
        assert_eq!(
            source.poll_network_event(),
            Ok(Some(NetworkEvent::AvailabilityChanged { available: false }))
        );
        assert_eq!(
            source.poll_network_event(),
            Ok(Some(NetworkEvent::AvailabilityChanged { available: true }))
        );
        assert_eq!(source.poll_network_event(), Ok(None));
    }
}

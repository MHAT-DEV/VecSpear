//! Direct QUIC transport with application-layer peer authentication.
//!
//! There is no relay, proxy or forwarder in this crate. QUIC runs over a
//! caller-provided UDP socket so the same socket can be hole-punched first.

// OS notification adapters need unsafe FFI. It is denied by default and
// allowed only inside the adapter module, where each call documents its
// invariants.
#![deny(unsafe_code)]

pub mod netwatch;
pub mod path;
pub mod resume;
pub mod session;
pub mod tls;
pub mod transport;

pub use netwatch::{
    NetworkEventCounters, PathEventPump, PlatformNetworkWatcher, DEFAULT_QUEUE_CAPACITY,
};
pub use path::{
    ManualNetworkSource, ManualPathSource, NetworkEvent, NetworkEventError, NetworkEventSource,
    PathChangeSource, PathDiagnostics, PathError, PathEvent, PathFailureKind, PathManager,
    PathPolicy, PathState, PathTransition, DEFAULT_PATH_VALIDATION_TIMEOUT, MAX_PATH_HISTORY,
    MAX_PATH_MIGRATION_ATTEMPTS,
};
pub use resume::{
    DedupOutcome, DurableResumeStore, InboundDedup, MessageId, OutboundEntry, OutboundState,
    Outbox, OutboxStatus, ResumeError, ResumeStoreError, MAX_DEDUP_ENTRIES, MAX_OUTBOX_BYTES,
    MAX_OUTBOX_ENTRIES,
};

pub use session::{
    CloseReason, ConnectionCloser, ConnectionStatus, DeliveryReport, DeliveryStatus,
    MessagingCloseReason, MessagingConfig, MessagingError, MessagingSession, MessagingStats,
    PeerConnection, RevocationError, RevocationRegistry, SessionError, SessionRegistration,
    SessionStats, TransportTimings, DEFAULT_REVOCATION_CAPACITY, REVOCATION_CLOSE_CODE,
    REVOCATION_CLOSE_REASON,
};
pub use transport::{AdmissionLimits, QuicTransport, TransportConfig, TransportError};

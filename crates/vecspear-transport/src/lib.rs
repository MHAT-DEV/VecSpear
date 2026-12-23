//! Direct QUIC transport with application-layer peer authentication.
//!
//! There is no relay, proxy or forwarder in this crate. QUIC runs over a
//! caller-provided UDP socket so the same socket can be hole-punched first.

#![forbid(unsafe_code)]

pub mod session;
pub mod tls;
pub mod transport;

pub use session::{
    CloseReason, ConnectionCloser, ConnectionStatus, DeliveryReport, DeliveryStatus,
    MessagingCloseReason, MessagingConfig, MessagingError, MessagingSession, MessagingStats,
    PeerConnection, RevocationError, RevocationRegistry, SessionError, SessionRegistration,
    SessionStats, TransportTimings, DEFAULT_REVOCATION_CAPACITY, REVOCATION_CLOSE_CODE,
    REVOCATION_CLOSE_REASON,
};
pub use transport::{AdmissionLimits, QuicTransport, TransportConfig, TransportError};

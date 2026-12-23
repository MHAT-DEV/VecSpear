//! Connectivity: candidates, signed pairing tickets, STUN and UDP hole punching.

#![forbid(unsafe_code)]

pub mod candidate;
pub mod punch;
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
pub use punch::{punch, punch_cookie, PunchConfig, PunchError, PunchResult, PunchWire};
pub use stun::{
    classify_mapping, discover_mapped_address, discover_mapping_behavior, MappingBehavior,
    StunError,
};
pub use ticket::{ReplayConfig, ReplayError, Ticket, TicketError, TicketReplayCache};

#![forbid(unsafe_code)]
//! Group messaging foundation for VecSpear.
//!
//! This crate owns the Rust-side group boundary: group and member identity
//! bound to authenticated device identities, epoch-based membership state,
//! replay rejection, versioned message envelopes, and a session that composes
//! state, a cipher boundary and a direct-only transport.
//!
//! # No group encryption yet
//!
//! OpenMLS is the intended cryptographic engine and is **not integrated**.
//! This crate provides **no cryptographic group protection**: messages are not
//! encrypted, membership changes are not cryptographically authenticated, and a
//! removed member is not cryptographically excluded from future epochs.
//! [`GroupCipher`] is the boundary a future MLS engine implements; the only
//! non-test implementation is [`UnavailableCipher`], which fails every
//! operation and never falls back to plaintext. A test-only identity codec
//! exists under `cfg(test)`.
//!
//! # What is implemented
//!
//! - Identity-bound credentials: a [`GroupCredential`] is rejected unless its
//!   [`MemberId`] is the [`vecspear_identity::DeviceId`] derived from its
//!   public key. A transport connection alone never proves membership.
//! - An epoch-CAS state machine ([`GroupState`]): every mutation carries the
//!   epoch it expects, a stale epoch changes nothing, and one commit advances
//!   the epoch exactly once. One authoritative replica serializes changes;
//!   competing commits at one epoch cannot both apply. Staged proposals are
//!   bounded and can carry creator metadata ([`Proposal`]), which is not yet
//!   authenticated.
//! - Replay rejection for application messages: current member, current
//!   epoch, correct group and a strictly increasing per-sender sequence.
//! - A versioned, bounded [`GroupEnvelope`] with fixed magic and an explicit
//!   header layout.
//! - [`GroupSession`]: send protected payloads to current members at the
//!   current epoch over a [`GroupTransport`], and receive frames through the
//!   same validation order plus the cipher.
//! - A direct-only transport contract plus an in-memory test transport.
//!   Runtime QUIC integration is not implemented. An offline member is never
//!   silently queued: sending to it is a typed transport error and retrying is
//!   the caller's job.
//! - Bounded topology planning ([`TopologyPlan`]) with per-kind policies,
//!   explicit direct-versus-forwarded routes and metrics. Forwarding is an
//!   experimental in-memory harness policy only: without MLS it has no
//!   end-to-end authentication and is not secure.
//!
//! # What is not implemented
//!
//! OpenMLS integration, real group encryption, MLS commits and welcomes,
//! epoch secrets, application AEAD, runtime QUIC transport integration, and
//! cryptographic removed-member tests remain out of scope. See
//! `docs/proposals/phase3-group-round9.md` for the blocked list and the exact
//! OpenMLS responsibilities.

pub mod cipher;
pub mod credential;
pub mod envelope;
pub mod id;
pub mod message;
pub mod policy;
pub mod session;
pub mod state;
pub mod topology;
pub mod transport;

pub use cipher::{GroupCipher, MessageContext, UnavailableCipher};
pub use credential::{CredentialError, GroupCredential, MAX_CREDENTIAL_BYTES};
pub use envelope::{
    GroupEnvelope, GROUP_ENVELOPE_HEADER_LEN, GROUP_ENVELOPE_MAGIC, GROUP_ENVELOPE_VERSION,
    MAX_ENVELOPE_PAYLOAD_BYTES,
};
pub use id::{Epoch, GroupId, MemberId, GROUP_ID_LEN};
pub use message::{GroupMessage, ReceivedMessage, MESSAGE_SEQUENCE_START};
pub use policy::{
    GroupPolicy, PolicyError, ABSOLUTE_MAX_MEMBERS, ABSOLUTE_MAX_PAYLOAD_BYTES,
    DEFAULT_MAX_MEMBERS, DEFAULT_MAX_PAYLOAD_BYTES,
};
pub use session::{GroupSession, SentMessage};
pub use state::{
    CommitSummary, GroupError, GroupState, PendingChange, Proposal, ProposalKind,
    MAX_PENDING_CHANGES,
};
pub use topology::{
    classify_delivery, DeliveryClass, ForwardFrame, ForwardingError, ForwardingPolicy,
    ForwardingQueue, ObservedDelivery, Route, TopologyError, TopologyKind, TopologyMetrics,
    TopologyPlan, TopologyPolicy, ABSOLUTE_MAX_CHILDREN, ABSOLUTE_MAX_CONNECTIONS,
    ABSOLUTE_MAX_DEPTH, ABSOLUTE_MAX_DIRECT_PEERS, ABSOLUTE_MAX_FORWARDING_HOPS,
    ABSOLUTE_MAX_QUEUE,
};
pub use transport::{
    GroupTransport, InMemoryDirectTransport, InMemoryTransportError, MAX_TRANSPORT_FRAME_BYTES,
};

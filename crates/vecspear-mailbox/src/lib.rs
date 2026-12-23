#![forbid(unsafe_code)]
//! Optional encrypted store-and-forward mailbox for VecSpear.
//!
//! The mailbox stores opaque ciphertext that was produced somewhere else. It
//! never decrypts, parses or forwards payloads, and it is not a live packet
//! relay: a stored message is not a delivery acknowledgement and no session is
//! notified when a message is stored.
//!
//! Access is authenticated with a domain-separated challenge-response built on
//! the existing Ed25519 identity primitives ([`vecspear_identity::DeviceKey`]
//! and [`vecspear_identity::DevicePublicKey`]). That envelope is authentication
//! only: it is not a new signature scheme and it is not encryption.
//!
//! Storage is opt-in. Two providers are included: [`InMemoryMailbox`] and the
//! self-hosted directory provider [`FileMailbox`]. A provider learns metadata
//! such as the owner device id, message size and timing, but it never sees
//! plaintext. End-to-end confidentiality of the payload is the caller's
//! responsibility; this crate only keeps bytes.
//!
//! The authentication envelope binds the owner, the action and the message id,
//! not the ciphertext bytes. It does not detect ciphertext substitution by a
//! malicious provider: end-to-end integrity (for example an AEAD tag produced
//! by the caller) is also the caller's responsibility. [`MailboxStore::stats`]
//! is unauthenticated provider metadata; a deployment that exposes it remotely
//! must add its own authorization and rate limiting.
//!
//! # Limits
//!
//! * Records are bounded ([`MAX_CIPHERTEXT_BYTES`], [`MAX_MESSAGES_PER_OWNER`],
//!   [`MAX_BYTES_PER_OWNER`], [`MAX_MESSAGE_TTL_SECS`]).
//! * Replay protection is a bounded in-process nonce set
//!   ([`NonceReplayGuard`]). A restarted process forgets old nonces, so
//!   challenges should stay short-lived.
//! * The file provider assumes one writer per mailbox directory. Atomic
//!   temp-file plus rename writes prevent torn records, not quota races between
//!   concurrent writers.
//! * No message is ever delivered to a session. A future transport would have
//!   to fetch and forward explicitly.

mod auth;
mod error;
mod file;
mod memory;
mod message;
mod store;

pub use auth::{
    MailboxAction, MailboxAuth, MailboxChallenge, NonceReplayGuard, MAX_CHALLENGE_TTL_SECS,
    MAX_SEEN_NONCES, NONCE_LEN,
};
pub use error::MailboxError;
pub use file::FileMailbox;
pub use memory::InMemoryMailbox;
pub use message::{
    MailboxMessage, MailboxPage, MailboxStats, MessageId, PageRequest, StoredMessage,
    MAX_BYTES_PER_OWNER, MAX_CIPHERTEXT_BYTES, MAX_MAILBOXES, MAX_MESSAGES_PER_OWNER,
    MAX_MESSAGE_TTL_SECS, MAX_PAGE_SIZE, MESSAGE_ID_LEN,
};
pub use store::MailboxStore;

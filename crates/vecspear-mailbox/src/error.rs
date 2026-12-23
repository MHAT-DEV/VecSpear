use std::path::PathBuf;

use vecspear_identity::DeviceId;

use crate::auth::MailboxAction;
use crate::message::MessageId;

/// Errors returned by mailbox providers and the authentication envelope.
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    /// The owner reached its message or byte quota.
    #[error("mailbox quota exceeded for owner {owner}")]
    QuotaExceeded {
        /// Owner whose quota was reached.
        owner: DeviceId,
    },
    /// The ciphertext is larger than [`crate::MAX_CIPHERTEXT_BYTES`].
    #[error("message {id} is {size} bytes; the maximum is {max}")]
    MessageTooLarge {
        /// Message that was rejected.
        id: MessageId,
        /// Requested ciphertext length.
        size: usize,
        /// Configured maximum.
        max: usize,
    },
    /// The message is past its expiry.
    #[error("message {id} has expired")]
    Expired {
        /// Expired message.
        id: MessageId,
    },
    /// The message does not exist (or was already deleted).
    #[error("message {id} was not found")]
    NotFound {
        /// Missing message.
        id: MessageId,
    },
    /// The request did not prove ownership of the mailbox.
    #[error("mailbox request is not authorized for owner {owner}")]
    Unauthorized {
        /// Owner the request claimed.
        owner: DeviceId,
    },
    /// The request nonce was already used.
    #[error("mailbox request nonce has already been used")]
    Replay,
    /// The authentication challenge is past its expiry.
    #[error("mailbox challenge has expired")]
    ChallengeExpired,
    /// The signed action does not match the operation being performed.
    #[error("mailbox request is for action {actual:?}, expected {expected:?}")]
    ActionMismatch {
        /// Action the operation requires.
        expected: MailboxAction,
        /// Action the request signed.
        actual: MailboxAction,
    },
    /// A stored record is malformed, truncated or internally inconsistent.
    #[error("mailbox record at {path} is corrupt: {detail}")]
    CorruptRecord {
        /// Record that failed validation.
        path: PathBuf,
        /// Why it was rejected.
        detail: &'static str,
    },
    /// A filesystem operation failed.
    #[error("mailbox I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying cause.
        #[source]
        source: std::io::Error,
    },
    /// Caller input is malformed or out of range.
    #[error("invalid mailbox input: {detail}")]
    InvalidInput {
        /// Why the input was rejected.
        detail: &'static str,
    },
    /// A message with the same id already exists in the mailbox.
    #[error("message {id} already exists")]
    DuplicateMessage {
        /// Duplicated message id.
        id: MessageId,
    },
    /// A page limit is zero or above [`crate::MAX_PAGE_SIZE`].
    #[error("mailbox page limit {limit} is outside 1..={max}")]
    InvalidPage {
        /// Requested limit.
        limit: usize,
        /// Configured maximum.
        max: usize,
    },
    /// A provider-wide bound was reached.
    #[error("mailbox provider capacity exceeded (maximum {max})")]
    CapacityExceeded {
        /// Configured bound.
        max: usize,
    },
}

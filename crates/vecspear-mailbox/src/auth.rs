use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use vecspear_identity::{DeviceId, DeviceKey, DevicePublicKey, SignatureBytes};

use crate::error::MailboxError;
use crate::message::MessageId;

/// Length of a caller nonce in bytes.
pub const NONCE_LEN: usize = 32;

/// Longest lifetime a mailbox challenge may have when it is verified.
pub const MAX_CHALLENGE_TTL_SECS: u64 = 5 * 60;

/// Largest number of request nonces a [`NonceReplayGuard`] remembers.
pub const MAX_SEEN_NONCES: usize = 1024;

const MAILBOX_AUTH_DOMAIN: &[u8] = b"vecspear-mailbox-auth-v1";

/// Operation a mailbox request authorizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MailboxAction {
    /// Store one message.
    Put,
    /// Read one message or list a page.
    Fetch,
    /// Delete one message.
    Delete,
    /// Remove every message of the owner.
    Purge,
}

impl MailboxAction {
    fn tag(self) -> u8 {
        match self {
            Self::Put => 1,
            Self::Fetch => 2,
            Self::Delete => 3,
            Self::Purge => 4,
        }
    }
}

impl fmt::Display for MailboxAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Put => "put",
            Self::Fetch => "fetch",
            Self::Delete => "delete",
            Self::Purge => "purge",
        };
        f.write_str(name)
    }
}

/// The unsigned half of a mailbox request.
///
/// The signed bytes are a domain-separated encoding of the owner device id,
/// the action, the optional message id, the caller nonce and the expiry. This
/// is an authentication envelope over existing Ed25519 primitives, not a new
/// signature scheme.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxChallenge {
    public_key: DevicePublicKey,
    action: MailboxAction,
    message_id: Option<MessageId>,
    nonce: [u8; NONCE_LEN],
    expires_at: u64,
}

impl MailboxChallenge {
    /// Build a challenge for `public_key`'s mailbox.
    ///
    /// `Put` and `Delete` require a message id, `Purge` requires none, and
    /// `Fetch` accepts either a single message id or none for a listing.
    pub fn new(
        public_key: DevicePublicKey,
        action: MailboxAction,
        message_id: Option<MessageId>,
        nonce: [u8; NONCE_LEN],
        expires_at: u64,
    ) -> Result<Self, MailboxError> {
        match action {
            MailboxAction::Put | MailboxAction::Delete if message_id.is_none() => {
                return Err(MailboxError::InvalidInput {
                    detail: "put and delete challenges must bind a message id",
                });
            }
            MailboxAction::Purge if message_id.is_some() => {
                return Err(MailboxError::InvalidInput {
                    detail: "purge challenges must not bind a message id",
                });
            }
            _ => {}
        }
        Ok(Self {
            public_key,
            action,
            message_id,
            nonce,
            expires_at,
        })
    }

    /// Mailbox owner, derived from the public key.
    pub fn owner(&self) -> DeviceId {
        self.public_key.device_id()
    }

    /// Public key that must sign the challenge.
    pub fn public_key(&self) -> DevicePublicKey {
        self.public_key
    }

    /// Action the challenge authorizes.
    pub fn action(&self) -> MailboxAction {
        self.action
    }

    /// Optional message id bound into the challenge.
    pub fn message_id(&self) -> Option<MessageId> {
        self.message_id
    }

    /// Caller nonce, recorded on successful verification.
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        &self.nonce
    }

    /// Expiry as Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Domain-separated bytes that are signed.
    pub fn message(&self) -> Vec<u8> {
        let id_len = if self.message_id.is_some() {
            MessageId::LEN
        } else {
            0
        };
        let mut message =
            Vec::with_capacity(MAILBOX_AUTH_DOMAIN.len() + 32 + 1 + 1 + id_len + 32 + 8);
        message.extend_from_slice(MAILBOX_AUTH_DOMAIN);
        message.extend_from_slice(self.owner().as_bytes());
        message.push(self.action.tag());
        match self.message_id {
            Some(id) => {
                message.push(1);
                message.extend_from_slice(id.as_bytes());
            }
            None => message.push(0),
        }
        message.extend_from_slice(&self.nonce);
        message.extend_from_slice(&self.expires_at.to_be_bytes());
        message
    }
}

/// A signed mailbox challenge: the authentication envelope for one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxAuth {
    challenge: MailboxChallenge,
    signature: SignatureBytes,
}

impl MailboxAuth {
    /// Sign `challenge` with the mailbox owner's device key.
    pub fn respond(key: &DeviceKey, challenge: MailboxChallenge) -> Result<Self, MailboxError> {
        if challenge.owner() != key.device_id() {
            return Err(MailboxError::Unauthorized {
                owner: challenge.owner(),
            });
        }
        let signature = key.sign(&challenge.message());
        Ok(Self {
            challenge,
            signature,
        })
    }

    /// Build and sign a challenge in one step.
    pub fn sign(
        key: &DeviceKey,
        action: MailboxAction,
        message_id: Option<MessageId>,
        nonce: [u8; NONCE_LEN],
        expires_at: u64,
    ) -> Result<Self, MailboxError> {
        let challenge =
            MailboxChallenge::new(key.public_key(), action, message_id, nonce, expires_at)?;
        Self::respond(key, challenge)
    }

    /// Mailbox owner that signed the request.
    pub fn owner(&self) -> DeviceId {
        self.challenge.owner()
    }

    /// Action the request signed.
    pub fn action(&self) -> MailboxAction {
        self.challenge.action()
    }

    /// Message id the request signed, if any.
    pub fn message_id(&self) -> Option<MessageId> {
        self.challenge.message_id()
    }

    /// Request expiry as Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.challenge.expires_at()
    }

    /// Nonce the request signed.
    pub fn nonce(&self) -> &[u8; NONCE_LEN] {
        self.challenge.nonce()
    }

    /// Verify the signature, expiry, action and message binding, then record
    /// the nonce against replay.
    ///
    /// `expected_message_id` must equal what the request signed: for example
    /// `Some(id)` for fetch/delete and `None` for a listing or purge. The nonce
    /// is recorded only after the signature verifies, so unauthenticated
    /// requests cannot fill the replay set.
    pub fn verify(
        &self,
        expected_action: MailboxAction,
        expected_message_id: Option<MessageId>,
        now: u64,
        replay: &mut NonceReplayGuard,
    ) -> Result<(), MailboxError> {
        if now >= self.challenge.expires_at {
            return Err(MailboxError::ChallengeExpired);
        }
        if self.challenge.expires_at > now.saturating_add(MAX_CHALLENGE_TTL_SECS) {
            return Err(MailboxError::InvalidInput {
                detail: "challenge lifetime exceeds the maximum",
            });
        }
        if self.challenge.action != expected_action {
            return Err(MailboxError::ActionMismatch {
                expected: expected_action,
                actual: self.challenge.action,
            });
        }
        if self.challenge.message_id != expected_message_id {
            return Err(MailboxError::Unauthorized {
                owner: self.challenge.owner(),
            });
        }
        self.challenge
            .public_key
            .verify(&self.challenge.message(), &self.signature)
            .map_err(|_| MailboxError::Unauthorized {
                owner: self.challenge.owner(),
            })?;
        replay.check_and_record(&self.challenge.nonce)
    }
}

/// Bounded set of request nonces that were already accepted.
///
/// The guard lives in one process. After a restart it is empty again, so
/// callers should keep challenges short-lived (see
/// [`MAX_CHALLENGE_TTL_SECS`]) and treat this as replay mitigation, not a
/// durable ledger.
#[derive(Debug)]
pub struct NonceReplayGuard {
    order: VecDeque<[u8; NONCE_LEN]>,
    seen: BTreeSet<[u8; NONCE_LEN]>,
    max: usize,
}

impl NonceReplayGuard {
    /// Guard holding at most [`MAX_SEEN_NONCES`] nonces.
    pub fn new() -> Self {
        Self::with_max(MAX_SEEN_NONCES)
    }

    /// Guard with an explicit bound, clamped to `1..=MAX_SEEN_NONCES`.
    pub fn with_max(max: usize) -> Self {
        Self {
            order: VecDeque::new(),
            seen: BTreeSet::new(),
            max: max.clamp(1, MAX_SEEN_NONCES),
        }
    }

    /// Record `nonce`, or fail if it was already accepted.
    ///
    /// When the bound is reached the oldest nonce is forgotten.
    pub fn check_and_record(&mut self, nonce: &[u8; NONCE_LEN]) -> Result<(), MailboxError> {
        if self.seen.contains(nonce) {
            return Err(MailboxError::Replay);
        }
        while self.order.len() >= self.max {
            match self.order.pop_front() {
                Some(oldest) => {
                    self.seen.remove(&oldest);
                }
                None => break,
            }
        }
        self.order.push_back(*nonce);
        self.seen.insert(*nonce);
        Ok(())
    }

    /// Number of remembered nonces.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// Whether no nonce is remembered.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

impl Default for NonceReplayGuard {
    fn default() -> Self {
        Self::new()
    }
}

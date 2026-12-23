use std::fmt;

use vecspear_identity::DeviceId;

use crate::error::MailboxError;

/// Length of a mailbox message id in bytes.
pub const MESSAGE_ID_LEN: usize = 16;

/// Largest ciphertext a mailbox accepts per message.
pub const MAX_CIPHERTEXT_BYTES: usize = 64 * 1024;

/// Largest number of messages one owner may store in one mailbox.
pub const MAX_MESSAGES_PER_OWNER: usize = 256;

/// Largest total ciphertext bytes one owner may store in one mailbox.
pub const MAX_BYTES_PER_OWNER: usize = 8 * 1024 * 1024;

/// Longest retention a caller may request when storing a message.
pub const MAX_MESSAGE_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Largest page a listing may return.
pub const MAX_PAGE_SIZE: usize = 64;

/// Largest number of owner mailboxes an in-memory provider keeps.
pub const MAX_MAILBOXES: usize = 1024;

/// Bounded identifier of a mailbox message.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId([u8; MESSAGE_ID_LEN]);

impl MessageId {
    /// Length of an id in bytes.
    pub const LEN: usize = MESSAGE_ID_LEN;

    /// Build an id from raw bytes.
    pub fn from_bytes(bytes: [u8; MESSAGE_ID_LEN]) -> Self {
        Self(bytes)
    }

    /// Raw id bytes.
    pub fn as_bytes(&self) -> &[u8; MESSAGE_ID_LEN] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(2 * MESSAGE_ID_LEN);
        for byte in self.0 {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// Parse a 32-character hexadecimal id.
    pub fn from_hex(input: &str) -> Result<Self, MailboxError> {
        if input.len() != 2 * MESSAGE_ID_LEN {
            return Err(MailboxError::InvalidInput {
                detail: "message id must be 32 hexadecimal characters",
            });
        }
        let raw = input.as_bytes();
        let mut out = [0u8; MESSAGE_ID_LEN];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(raw[2 * i])?;
            let lo = hex_nibble(raw[2 * i + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn hex_nibble(byte: u8) -> Result<u8, MailboxError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(MailboxError::InvalidInput {
            detail: "message id contains a non-hexadecimal character",
        }),
    }
}

impl fmt::Debug for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MessageId(")?;
        f.write_str(&self.to_hex())?;
        f.write_str(")")
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

/// A ciphertext message a caller wants to store.
///
/// The payload is opaque: the mailbox never inspects it. Debug output hides
/// the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct MailboxMessage {
    id: MessageId,
    ciphertext: Vec<u8>,
    expires_at: u64,
}

impl MailboxMessage {
    /// Build a message, rejecting ciphertext above [`MAX_CIPHERTEXT_BYTES`].
    pub fn new(id: MessageId, ciphertext: Vec<u8>, expires_at: u64) -> Result<Self, MailboxError> {
        if ciphertext.len() > MAX_CIPHERTEXT_BYTES {
            return Err(MailboxError::MessageTooLarge {
                id,
                size: ciphertext.len(),
                max: MAX_CIPHERTEXT_BYTES,
            });
        }
        Ok(Self {
            id,
            ciphertext,
            expires_at,
        })
    }

    /// Message id.
    pub fn id(&self) -> MessageId {
        self.id
    }

    /// Opaque ciphertext.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Explicit expiry as Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl fmt::Debug for MailboxMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailboxMessage")
            .field("id", &self.id)
            .field("ciphertext_len", &self.ciphertext.len())
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// A message as stored by a provider: owner, monotonic sequence and payload.
#[derive(Clone, PartialEq, Eq)]
pub struct StoredMessage {
    owner: DeviceId,
    id: MessageId,
    sequence: u64,
    expires_at: u64,
    ciphertext: Vec<u8>,
}

impl StoredMessage {
    pub(crate) fn new(
        owner: DeviceId,
        id: MessageId,
        sequence: u64,
        expires_at: u64,
        ciphertext: Vec<u8>,
    ) -> Self {
        Self {
            owner,
            id,
            sequence,
            expires_at,
            ciphertext,
        }
    }

    /// Owner of the mailbox that holds the message.
    pub fn owner(&self) -> DeviceId {
        self.owner
    }

    /// Message id.
    pub fn id(&self) -> MessageId {
        self.id
    }

    /// Per-mailbox insertion sequence.
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Explicit expiry as Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Whether the message is expired at `now` (Unix seconds).
    pub fn is_expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Opaque ciphertext.
    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Ciphertext length in bytes.
    pub fn ciphertext_len(&self) -> usize {
        self.ciphertext.len()
    }
}

impl fmt::Debug for StoredMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoredMessage")
            .field("owner", &self.owner)
            .field("id", &self.id)
            .field("sequence", &self.sequence)
            .field("expires_at", &self.expires_at)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

/// One bounded page of a mailbox listing, oldest sequence first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MailboxPage {
    messages: Vec<StoredMessage>,
    next_after_sequence: Option<u64>,
}

impl MailboxPage {
    pub(crate) fn new(messages: Vec<StoredMessage>, next_after_sequence: Option<u64>) -> Self {
        Self {
            messages,
            next_after_sequence,
        }
    }

    /// Messages in this page.
    pub fn messages(&self) -> &[StoredMessage] {
        &self.messages
    }

    /// Cursor for the next page, or `None` when this page is the last.
    pub fn next_after_sequence(&self) -> Option<u64> {
        self.next_after_sequence
    }

    /// Number of messages in this page.
    pub fn len(&self) -> usize {
        self.messages.len()
    }

    /// Whether the page is empty.
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty()
    }
}

/// Bounded page request for [`crate::MailboxStore::list`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRequest {
    /// Return messages with a strictly larger sequence.
    pub after_sequence: Option<u64>,
    /// Maximum messages to return, in `1..=MAX_PAGE_SIZE`.
    pub limit: usize,
}

impl PageRequest {
    /// First page of at most `limit` messages.
    pub fn first(limit: usize) -> Self {
        Self {
            after_sequence: None,
            limit,
        }
    }

    /// Next page after `sequence`.
    pub fn after(sequence: u64, limit: usize) -> Self {
        Self {
            after_sequence: Some(sequence),
            limit,
        }
    }
}

/// Point-in-time counters for one mailbox.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MailboxStats {
    /// Owner these counters describe.
    pub owner: DeviceId,
    /// Number of stored records, expired ones included.
    pub messages: usize,
    /// Total stored ciphertext bytes.
    pub bytes: usize,
    /// Records already expired at the time of the query.
    pub expired_messages: usize,
    /// Oldest stored sequence, if any.
    pub oldest_sequence: Option<u64>,
    /// Newest stored sequence, if any.
    pub newest_sequence: Option<u64>,
}

impl MailboxStats {
    /// Empty counters for an owner with no mailbox.
    pub fn empty(owner: DeviceId) -> Self {
        Self {
            owner,
            messages: 0,
            bytes: 0,
            expired_messages: 0,
            oldest_sequence: None,
            newest_sequence: None,
        }
    }

    pub(crate) fn from_messages<'a>(
        owner: DeviceId,
        messages: impl Iterator<Item = &'a StoredMessage>,
        now: u64,
    ) -> Self {
        let mut stats = Self::empty(owner);
        for message in messages {
            stats.messages += 1;
            stats.bytes = stats.bytes.saturating_add(message.ciphertext_len());
            if message.is_expired(now) {
                stats.expired_messages += 1;
            }
            stats.oldest_sequence = Some(
                stats
                    .oldest_sequence
                    .map_or(message.sequence(), |old| old.min(message.sequence())),
            );
            stats.newest_sequence = Some(
                stats
                    .newest_sequence
                    .map_or(message.sequence(), |new| new.max(message.sequence())),
            );
        }
        stats
    }
}

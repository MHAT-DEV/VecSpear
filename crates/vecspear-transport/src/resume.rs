//! Stable message ids, a bounded outbox and inbound deduplication.
//!
//! These types support application-level resume after a direct session is
//! lost and re-established. They do not deliver anything and they never report
//! a message as acknowledged unless an acknowledgement was actually received.
//!
//! # Bounded, not exactly-once
//!
//! Deduplication is a bounded window, not a guarantee. Once the window is
//! full, the oldest id is evicted and a very late duplicate can be delivered
//! again. Callers must treat this as at-least-once with a bounded duplicate
//! window, never as exactly-once delivery.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;

/// Message identifier carried in a protocol `Message` frame.
pub type MessageId = [u8; 16];

/// Absolute bound on outbox entries.
pub const MAX_OUTBOX_ENTRIES: usize = 4096;

/// Absolute bound on outbox payload bytes.
pub const MAX_OUTBOX_BYTES: usize = 16 * 1024 * 1024;

/// Absolute bound on remembered inbound ids.
pub const MAX_DEDUP_ENTRIES: usize = 16_384;

/// State of one outbound message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboundState {
    /// Queued but not written to a session yet.
    Queued,
    /// Written to a session; no acknowledgement received.
    Sent,
    /// A session was lost after sending; delivery is unknown.
    Ambiguous,
}

impl OutboundState {
    /// Whether the message may be sent again with the same id.
    pub fn is_resendable(self) -> bool {
        matches!(self, Self::Sent | Self::Ambiguous)
    }

    /// Short stable label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::Ambiguous => "ambiguous",
        }
    }
}

impl fmt::Display for OutboundState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One tracked outbound message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutboundEntry {
    id: MessageId,
    payload: Vec<u8>,
    state: OutboundState,
    attempts: u32,
}

impl OutboundEntry {
    /// Stable message id.
    pub fn id(&self) -> MessageId {
        self.id
    }

    /// Payload bytes.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Current state.
    pub fn state(&self) -> OutboundState {
        self.state
    }

    /// Number of times this message was written to a session.
    pub fn attempts(&self) -> u32 {
        self.attempts
    }
}

/// Resume bookkeeping failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResumeError {
    /// A bound is zero or above the absolute maximum.
    #[error("invalid {field} bound {value} (allowed 1..={max})")]
    BadBound {
        /// Field name.
        field: &'static str,
        /// Requested value.
        value: usize,
        /// Absolute maximum.
        max: usize,
    },
    /// The same id is already tracked.
    #[error("message id already tracked")]
    DuplicateId,
    /// The entry bound would be exceeded.
    #[error("outbox entry bound {max} reached")]
    OutboxFull {
        /// Configured bound.
        max: usize,
    },
    /// The byte bound would be exceeded.
    #[error("outbox byte bound {max} reached")]
    OutboxBytesFull {
        /// Configured bound.
        max: usize,
    },
    /// The id is unknown.
    #[error("unknown message id")]
    UnknownId,
    /// The payload is larger than the outbox can ever hold.
    #[error("payload of {len} bytes exceeds the outbox bound {max}")]
    PayloadTooLarge {
        /// Payload length.
        len: usize,
        /// Configured byte bound.
        max: usize,
    },
}

/// State of one tracked outbound message, including completed ones.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboxStatus {
    /// Queued but not written to a session yet.
    Queued,
    /// Written to a session; no acknowledgement received.
    Sent,
    /// A session was lost after sending; delivery is unknown.
    Ambiguous,
    /// The remote application acknowledged the id.
    Acknowledged,
}

impl OutboxStatus {
    /// Whether the message is still pending.
    pub fn is_pending(self) -> bool {
        !matches!(self, Self::Acknowledged)
    }

    /// Short stable label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::Ambiguous => "ambiguous",
            Self::Acknowledged => "acknowledged",
        }
    }
}

impl From<OutboundState> for OutboxStatus {
    fn from(state: OutboundState) -> Self {
        match state {
            OutboundState::Queued => Self::Queued,
            OutboundState::Sent => Self::Sent,
            OutboundState::Ambiguous => Self::Ambiguous,
        }
    }
}

/// Bounded outbox of messages that are not acknowledged yet.
#[derive(Debug)]
pub struct Outbox {
    entries: BTreeMap<MessageId, OutboundEntry>,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
    /// Recently acknowledged ids, oldest first. Payloads are already freed.
    completed: VecDeque<MessageId>,
    completed_set: BTreeSet<MessageId>,
}

impl Outbox {
    /// Create an outbox with explicit bounds.
    pub fn new(max_entries: usize, max_bytes: usize) -> Result<Self, ResumeError> {
        if max_entries == 0 || max_entries > MAX_OUTBOX_ENTRIES {
            return Err(ResumeError::BadBound {
                field: "outbox entries",
                value: max_entries,
                max: MAX_OUTBOX_ENTRIES,
            });
        }
        if max_bytes == 0 || max_bytes > MAX_OUTBOX_BYTES {
            return Err(ResumeError::BadBound {
                field: "outbox bytes",
                value: max_bytes,
                max: MAX_OUTBOX_BYTES,
            });
        }
        Ok(Self {
            entries: BTreeMap::new(),
            bytes: 0,
            max_entries,
            max_bytes,
            completed: VecDeque::new(),
            completed_set: BTreeSet::new(),
        })
    }

    /// Track a message that is about to be sent.
    ///
    /// The id must be unique. Re-queueing an id is rejected even when the
    /// payload is identical, because that would hide a caller bug.
    pub fn queue(&mut self, id: MessageId, payload: &[u8]) -> Result<(), ResumeError> {
        if self.entries.contains_key(&id) {
            return Err(ResumeError::DuplicateId);
        }
        if payload.len() > self.max_bytes {
            return Err(ResumeError::PayloadTooLarge {
                len: payload.len(),
                max: self.max_bytes,
            });
        }
        if self.entries.len() >= self.max_entries {
            return Err(ResumeError::OutboxFull {
                max: self.max_entries,
            });
        }
        if self.bytes.saturating_add(payload.len()) > self.max_bytes {
            return Err(ResumeError::OutboxBytesFull {
                max: self.max_bytes,
            });
        }
        self.bytes += payload.len();
        self.entries.insert(
            id,
            OutboundEntry {
                id,
                payload: payload.to_vec(),
                state: OutboundState::Queued,
                attempts: 0,
            },
        );
        Ok(())
    }

    /// Mark a queued message as written to a session.
    pub fn mark_sent(&mut self, id: MessageId) -> Result<(), ResumeError> {
        let entry = self.entries.get_mut(&id).ok_or(ResumeError::UnknownId)?;
        entry.state = OutboundState::Sent;
        entry.attempts = entry.attempts.saturating_add(1);
        Ok(())
    }

    /// Mark a message as sent again after a resume.
    pub fn mark_resent(&mut self, id: MessageId) -> Result<(), ResumeError> {
        self.mark_sent(id)
    }

    /// Remove an acknowledged message and return it.
    ///
    /// The id stays remembered (bounded by the outbox entry bound) so a later
    /// status query can still report [`OutboxStatus::Acknowledged`]. The
    /// payload is freed immediately.
    pub fn acknowledge(&mut self, id: MessageId) -> Option<OutboundEntry> {
        let entry = self.entries.remove(&id)?;
        self.bytes = self.bytes.saturating_sub(entry.payload.len());
        if self.completed.len() >= self.max_entries {
            if let Some(oldest) = self.completed.pop_front() {
                self.completed_set.remove(&oldest);
            }
        }
        if self.completed_set.insert(id) {
            self.completed.push_back(id);
        }
        Some(entry)
    }

    /// Mark every sent message as ambiguous after a session loss.
    ///
    /// Returns the number of entries that changed state. Queued messages stay
    /// queued: they were never written.
    pub fn on_session_lost(&mut self) -> usize {
        let mut changed = 0;
        for entry in self.entries.values_mut() {
            if entry.state == OutboundState::Sent {
                entry.state = OutboundState::Ambiguous;
                changed += 1;
            }
        }
        changed
    }

    /// Messages that may be sent again with the same id, in id order.
    pub fn resendable(&self) -> impl Iterator<Item = &OutboundEntry> {
        self.entries.values().filter(|e| e.state.is_resendable())
    }

    /// All tracked entries, in id order.
    pub fn entries(&self) -> impl Iterator<Item = &OutboundEntry> {
        self.entries.values()
    }

    /// State of one id.
    pub fn state(&self, id: MessageId) -> Option<OutboundState> {
        self.entries.get(&id).map(|e| e.state)
    }

    /// State of one id, including acknowledged history.
    pub fn status(&self, id: MessageId) -> Option<OutboxStatus> {
        if let Some(state) = self.state(id) {
            return Some(state.into());
        }
        self.completed_set
            .contains(&id)
            .then_some(OutboxStatus::Acknowledged)
    }

    /// Whether the id was acknowledged and is still in the bounded history.
    pub fn is_acknowledged(&self, id: MessageId) -> bool {
        self.completed_set.contains(&id)
    }

    /// Payload of a tracked (not yet acknowledged) id.
    pub fn payload(&self, id: MessageId) -> Option<&[u8]> {
        self.entries.get(&id).map(|entry| entry.payload.as_slice())
    }

    /// Acknowledged ids still remembered.
    pub fn completed_len(&self) -> usize {
        self.completed.len()
    }

    /// Number of tracked entries.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the outbox is empty.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Tracked payload bytes.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Configured entry bound.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Configured byte bound.
    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// Result of checking an inbound id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupOutcome {
    /// First sight of this id; deliver it.
    Fresh,
    /// The id is inside the remembered window; do not deliver again.
    Duplicate,
}

/// Bounded window of inbound message ids.
#[derive(Debug)]
pub struct InboundDedup {
    order: VecDeque<MessageId>,
    seen: BTreeSet<MessageId>,
    max_entries: usize,
    duplicates: u64,
    evicted: u64,
}

impl InboundDedup {
    /// Create a window with an explicit bound.
    pub fn new(max_entries: usize) -> Result<Self, ResumeError> {
        if max_entries == 0 || max_entries > MAX_DEDUP_ENTRIES {
            return Err(ResumeError::BadBound {
                field: "dedup entries",
                value: max_entries,
                max: MAX_DEDUP_ENTRIES,
            });
        }
        Ok(Self {
            order: VecDeque::new(),
            seen: BTreeSet::new(),
            max_entries,
            duplicates: 0,
            evicted: 0,
        })
    }

    /// Check an id and remember it when it is fresh.
    pub fn check_and_record(&mut self, id: MessageId) -> DedupOutcome {
        if self.seen.contains(&id) {
            self.duplicates = self.duplicates.saturating_add(1);
            return DedupOutcome::Duplicate;
        }
        if self.order.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.seen.remove(&oldest);
                self.evicted = self.evicted.saturating_add(1);
            }
        }
        self.seen.insert(id);
        self.order.push_back(id);
        DedupOutcome::Fresh
    }

    /// Whether an id is currently remembered.
    pub fn contains(&self, id: MessageId) -> bool {
        self.seen.contains(&id)
    }

    /// Remembered ids.
    pub fn len(&self) -> usize {
        self.seen.len()
    }

    /// Whether nothing is remembered yet.
    pub fn is_empty(&self) -> bool {
        self.seen.is_empty()
    }

    /// Configured bound.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Duplicates observed so far.
    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Ids evicted because the window was full.
    pub fn evicted(&self) -> u64 {
        self.evicted
    }
}

/// Failure of an application-supplied durable resume store.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ResumeStoreError {
    /// No secure store is configured on this platform.
    #[error("durable resume storage is unavailable")]
    Unavailable,
    /// Stored bytes failed authentication or decoding.
    #[error("durable resume record is corrupt")]
    Corrupt,
    /// The backing store failed.
    #[error("durable resume store failed: {0}")]
    Io(String),
}

/// Application-supplied durable storage for resume state.
///
/// # Security contract
///
/// `store` receives already-sealed bytes and must keep them confidential and
/// authenticated at rest: VecSpear does not write plaintext payloads to disk.
/// An implementation is expected to encrypt and authenticate the record with a
/// key it owns, write atomically (temporary file plus rename, or a transactional
/// database), detect corruption on load, and enforce its own retention bound.
///
/// No implementation is shipped in this round. The interface exists so an
/// application can plug in an OS vault or encrypted database without changing
/// the outbox/dedup semantics. A missing store means pending delivery is lost
/// on restart, which is reported as such and never converted into a false
/// "delivered" claim.
pub trait DurableResumeStore: Send + Sync {
    /// Load the last sealed record, if any.
    fn load(&self) -> Result<Option<Vec<u8>>, ResumeStoreError>;
    /// Atomically replace the sealed record.
    fn store(&self, sealed: &[u8]) -> Result<(), ResumeStoreError>;
    /// Remove the record.
    fn clear(&self) -> Result<(), ResumeStoreError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> MessageId {
        [n; 16]
    }

    #[test]
    fn outbox_tracks_and_acknowledges() {
        let mut outbox = Outbox::new(4, 64).unwrap();
        outbox.queue(id(1), b"one").unwrap();
        outbox.mark_sent(id(1)).unwrap();
        assert_eq!(outbox.state(id(1)), Some(OutboundState::Sent));
        let acked = outbox.acknowledge(id(1)).unwrap();
        assert_eq!(acked.payload(), b"one");
        assert!(outbox.is_empty());
        assert_eq!(outbox.bytes(), 0);
    }

    #[test]
    fn outbox_rejects_duplicates_and_bounds() {
        let mut outbox = Outbox::new(1, 4).unwrap();
        outbox.queue(id(1), b"abc").unwrap();
        assert_eq!(outbox.queue(id(1), b"abc"), Err(ResumeError::DuplicateId));
        assert_eq!(
            outbox.queue(id(2), b"abc"),
            Err(ResumeError::OutboxFull { max: 1 })
        );
        assert!(matches!(
            outbox.queue(id(2), b"abcdef"),
            Err(ResumeError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn session_loss_preserves_ambiguity() {
        let mut outbox = Outbox::new(4, 64).unwrap();
        outbox.queue(id(1), b"one").unwrap();
        outbox.queue(id(2), b"two").unwrap();
        outbox.mark_sent(id(1)).unwrap();
        assert_eq!(outbox.on_session_lost(), 1);
        assert_eq!(outbox.state(id(1)), Some(OutboundState::Ambiguous));
        assert_eq!(outbox.state(id(2)), Some(OutboundState::Queued));
        let resendable: Vec<_> = outbox.resendable().map(|e| e.id()).collect();
        assert_eq!(resendable, vec![id(1)]);
    }

    #[test]
    fn resend_increments_attempts() {
        let mut outbox = Outbox::new(4, 64).unwrap();
        outbox.queue(id(1), b"one").unwrap();
        outbox.mark_sent(id(1)).unwrap();
        outbox.on_session_lost();
        outbox.mark_resent(id(1)).unwrap();
        let entry = outbox.entries().next().unwrap();
        assert_eq!(entry.attempts(), 2);
        assert_eq!(entry.state(), OutboundState::Sent);
    }

    #[test]
    fn unknown_id_is_typed() {
        let mut outbox = Outbox::new(4, 64).unwrap();
        assert_eq!(outbox.mark_sent(id(9)), Err(ResumeError::UnknownId));
    }

    #[test]
    fn dedup_is_first_wins_and_bounded() {
        let mut dedup = InboundDedup::new(2).unwrap();
        assert_eq!(dedup.check_and_record(id(1)), DedupOutcome::Fresh);
        assert_eq!(dedup.check_and_record(id(1)), DedupOutcome::Duplicate);
        assert_eq!(dedup.check_and_record(id(2)), DedupOutcome::Fresh);
        assert_eq!(dedup.check_and_record(id(3)), DedupOutcome::Fresh);
        // id(1) was evicted, so a very late duplicate is fresh again.
        assert_eq!(dedup.check_and_record(id(1)), DedupOutcome::Fresh);
        assert_eq!(dedup.duplicates(), 1);
        assert_eq!(dedup.evicted(), 2);
        assert_eq!(dedup.len(), 2);
    }

    #[test]
    fn constructors_validate_bounds() {
        assert!(Outbox::new(0, 1).is_err());
        assert!(Outbox::new(1, 0).is_err());
        assert!(Outbox::new(MAX_OUTBOX_ENTRIES + 1, 1).is_err());
        assert!(InboundDedup::new(0).is_err());
        assert!(InboundDedup::new(MAX_DEDUP_ENTRIES + 1).is_err());
        assert!(Outbox::new(MAX_OUTBOX_ENTRIES, MAX_OUTBOX_BYTES).is_ok());
        assert!(InboundDedup::new(MAX_DEDUP_ENTRIES).is_ok());
    }

    #[test]
    fn acknowledgement_history_is_bounded_and_payload_free() {
        let mut outbox = Outbox::new(2, 64).unwrap();
        outbox.queue(id(1), b"one").unwrap();
        outbox.mark_sent(id(1)).unwrap();
        assert_eq!(outbox.status(id(1)), Some(OutboxStatus::Sent));
        outbox.acknowledge(id(1));
        assert_eq!(outbox.status(id(1)), Some(OutboxStatus::Acknowledged));
        assert!(outbox.is_acknowledged(id(1)));
        assert_eq!(outbox.payload(id(1)), None);
        assert_eq!(outbox.completed_len(), 1);

        // A third acknowledgement evicts the oldest remembered id.
        for n in 2..=3 {
            outbox.queue(id(n), b"x").unwrap();
            outbox.mark_sent(id(n)).unwrap();
            outbox.acknowledge(id(n));
        }
        assert_eq!(outbox.completed_len(), 2);
        assert!(!outbox.is_acknowledged(id(1)));
        assert_eq!(outbox.status(id(1)), None);
        assert_eq!(outbox.status(id(3)), Some(OutboxStatus::Acknowledged));
    }
}

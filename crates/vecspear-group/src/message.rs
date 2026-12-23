//! Application message envelopes and their acceptance rules.
//!
//! The envelope is metadata plus an opaque payload. Acceptance is decided by
//! [`GroupState::receive`](crate::GroupState::receive); a transport connection
//! is never evidence of membership.

use std::fmt;

use crate::id::{Epoch, GroupId, MemberId};
use crate::policy::ABSOLUTE_MAX_PAYLOAD_BYTES;
use crate::state::GroupError;

/// First sequence number a sender may use.
pub const MESSAGE_SEQUENCE_START: u64 = 1;

/// An application message addressed to one group epoch.
///
/// Construction enforces the absolute payload bound and a non-zero sequence.
/// The state machine additionally enforces the group's configured payload
/// limit and the per-sender replay rule.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupMessage {
    group_id: GroupId,
    epoch: Epoch,
    sender: MemberId,
    seq: u64,
    payload: Vec<u8>,
}

impl GroupMessage {
    /// Build a message envelope.
    pub fn new(
        group_id: GroupId,
        epoch: Epoch,
        sender: MemberId,
        seq: u64,
        payload: Vec<u8>,
    ) -> Result<Self, GroupError> {
        if seq == 0 {
            return Err(GroupError::ZeroSequence);
        }
        if payload.len() > ABSOLUTE_MAX_PAYLOAD_BYTES {
            return Err(GroupError::PayloadTooLarge {
                len: payload.len(),
                max: ABSOLUTE_MAX_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            group_id,
            epoch,
            sender,
            seq,
            payload,
        })
    }

    /// Group this message belongs to.
    pub fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Epoch the sender believes is current.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Member that sent the message.
    pub fn sender(&self) -> MemberId {
        self.sender
    }

    /// Per-sender strictly increasing sequence number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Opaque application payload.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Consume the envelope and return the payload.
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }
}

impl fmt::Debug for GroupMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupMessage")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("sender", &self.sender)
            .field("seq", &self.seq)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

/// A message accepted by [`GroupState::receive`](crate::GroupState::receive).
#[derive(Clone, PartialEq, Eq)]
pub struct ReceivedMessage {
    /// Group the message was accepted for.
    pub group_id: GroupId,
    /// Epoch the message was accepted in.
    pub epoch: Epoch,
    /// Authenticated member that sent it.
    pub sender: MemberId,
    /// Accepted sequence number.
    pub seq: u64,
    /// Opaque application payload.
    pub payload: Vec<u8>,
}

impl fmt::Debug for ReceivedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedMessage")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("sender", &self.sender)
            .field("seq", &self.seq)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

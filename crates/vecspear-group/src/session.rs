//! Group session: membership state, cipher boundary and direct transport.
//!
//! A [`GroupSession`] is one member's local view of one group. It composes:
//!
//! - [`GroupState`]: members, epoch, pending changes and per-sender replay
//!   high-water marks;
//! - a [`GroupCipher`]: the only cryptographic boundary;
//! - a [`GroupTransport`]: direct, single-hop delivery only.
//!
//! # Send
//!
//! [`GroupSession::send`] checks that the local member is still a member and
//! that the plaintext fits the group policy, protects the payload through the
//! cipher with a [`MessageContext`], wraps it in a [`GroupEnvelope`] and sends
//! the frame directly to every current member except the sender. There is no
//! relay and no store-and-forward: if a member is unreachable the transport
//! call fails with [`GroupError::TransportFailed`]. The sequence number is
//! consumed once a protected frame exists, because a partial fan-out cannot be
//! rolled back. Retrying after a failure is the caller's job and must use a
//! fresh sequence number.
//!
//! # Receive
//!
//! [`GroupSession::receive`] takes at most one frame from the transport and
//! delegates to [`GroupSession::receive_frame`], which checks, in order:
//! envelope structure and bounds, group id, epoch, delivered-by/sender
//! agreement, current membership and the replay sequence. Only then does it
//! call the cipher. A message whose cipher rejects it does not consume a
//! sequence number. The plaintext policy bound is enforced by
//! [`GroupState::receive`] after decryption.
//!
//! # No encryption
//!
//! This crate provides no group encryption. [`GroupCipher`] is the boundary a
//! future MLS engine implements; see [`crate::cipher`] for the exact list of
//! OpenMLS responsibilities that do not exist yet.

use std::fmt;

use crate::cipher::{GroupCipher, MessageContext};
use crate::envelope::GroupEnvelope;
use crate::id::{Epoch, MemberId};
use crate::message::{GroupMessage, ReceivedMessage};
use crate::state::{GroupError, GroupState};
use crate::transport::GroupTransport;

/// Result of a successful [`GroupSession::send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentMessage {
    /// Epoch the message was protected for.
    pub epoch: Epoch,
    /// Sequence number consumed by the message.
    pub seq: u64,
    /// Members the frame was delivered to, in member order.
    pub recipients: Vec<MemberId>,
}

/// One member's group session over a direct transport.
///
/// The session owns its state replica, cipher and transport endpoint. It is
/// not thread-safe by itself; wrap it in a synchronization primitive if it
/// must be shared.
pub struct GroupSession<C, T> {
    local: MemberId,
    state: GroupState,
    cipher: C,
    transport: T,
    next_seq: Option<u64>,
}

impl<C, T> GroupSession<C, T>
where
    C: GroupCipher,
    C::Error: Into<GroupError>,
    T: GroupTransport,
    T::Error: fmt::Display,
{
    /// Build a session for `local`, which must be a current member of `state`.
    ///
    /// The next outgoing sequence starts after the highest sequence this
    /// replica accepted from `local`. That is a local heuristic only: sequence
    /// state is not persisted, so a restarted session cannot know what peers
    /// have already accepted.
    pub fn new(
        local: MemberId,
        state: GroupState,
        cipher: C,
        transport: T,
    ) -> Result<Self, GroupError> {
        if !state.is_member(local) {
            return Err(GroupError::UnknownMember(local));
        }
        let next_seq = state
            .last_accepted_sequence(local)
            .unwrap_or(0)
            .checked_add(1);
        Ok(Self {
            local,
            state,
            cipher,
            transport,
            next_seq,
        })
    }

    /// The local member.
    pub fn local(&self) -> MemberId {
        self.local
    }

    /// The local membership state replica.
    pub fn state(&self) -> &GroupState {
        &self.state
    }

    /// Current epoch of the local replica.
    pub fn epoch(&self) -> Epoch {
        self.state.epoch()
    }

    /// Next sequence number that would be used, or `None` if exhausted.
    pub fn next_sequence(&self) -> Option<u64> {
        self.next_seq
    }

    /// The cipher used by this session.
    pub fn cipher(&self) -> &C {
        &self.cipher
    }

    /// The transport endpoint used by this session.
    pub fn transport(&self) -> &T {
        &self.transport
    }

    /// Mutable access to the transport endpoint.
    ///
    /// Frames pulled this way can be handed to [`Self::receive_frame`].
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    /// Protect `payload` and send it to every current member except `local`.
    ///
    /// The sequence number is consumed before fan-out. If a send fails part of
    /// the message may already have been delivered; retrying must use a new
    /// sequence number, which receivers accept because gaps are allowed.
    pub fn send(&mut self, payload: &[u8]) -> Result<SentMessage, GroupError> {
        if !self.state.is_member(self.local) {
            return Err(GroupError::UnknownMember(self.local));
        }
        let max = self.state.policy().max_payload_bytes;
        if payload.len() > max {
            return Err(GroupError::PayloadTooLarge {
                len: payload.len(),
                max,
            });
        }
        let seq = self.next_seq.ok_or(GroupError::SequenceExhausted)?;
        let context = MessageContext {
            group_id: self.state.group_id(),
            epoch: self.state.epoch(),
            sender: self.local,
            seq,
        };
        let protected = self.cipher.protect(&context, payload).map_err(Into::into)?;
        let frame = GroupEnvelope::new(
            context.group_id,
            context.epoch,
            context.sender,
            context.seq,
            protected,
        )?
        .encode();

        // A protected frame exists: the sequence can no longer be reused.
        self.next_seq = seq.checked_add(1);

        let mut recipients = Vec::new();
        for member in self.state.members().map(|(member, _)| *member) {
            if member == self.local {
                continue;
            }
            self.transport
                .send_direct(member, &frame)
                .map_err(|error| GroupError::TransportFailed {
                    peer: member,
                    detail: error.to_string(),
                })?;
            recipients.push(member);
        }
        Ok(SentMessage {
            epoch: context.epoch,
            seq,
            recipients,
        })
    }

    /// Take at most one frame from the transport and process it.
    ///
    /// Returns `Ok(None)` when nothing is available. A returned error does not
    /// advance replay state unless the message was fully accepted.
    pub fn receive(&mut self) -> Result<Option<ReceivedMessage>, GroupError> {
        match self.transport.receive_direct() {
            Some((from, frame)) => self.receive_frame(from, &frame).map(Some),
            None => Ok(None),
        }
    }

    /// Validate and accept one encoded envelope delivered by `from`.
    ///
    /// The cipher is called only after every structural and membership check
    /// passes. A cipher rejection leaves the replay high-water mark unchanged.
    pub fn receive_frame(
        &mut self,
        from: MemberId,
        frame: &[u8],
    ) -> Result<ReceivedMessage, GroupError> {
        let envelope = GroupEnvelope::decode(frame)?;
        if envelope.group_id() != self.state.group_id() {
            return Err(GroupError::WrongGroup {
                expected: self.state.group_id(),
                received: envelope.group_id(),
            });
        }
        if envelope.epoch() != self.state.epoch() {
            return Err(GroupError::EpochMismatch {
                current: self.state.epoch(),
                received: envelope.epoch(),
            });
        }
        let sender = envelope.sender();
        if sender != from {
            return Err(GroupError::SenderMismatch {
                claimed: sender,
                delivered_by: from,
            });
        }
        if !self.state.is_member(sender) {
            return Err(GroupError::UnknownSender(sender));
        }
        let last_seen = self.state.last_accepted_sequence(sender).unwrap_or(0);
        if envelope.seq() <= last_seen {
            return Err(GroupError::Replay {
                sender,
                seq: envelope.seq(),
                last_seen,
            });
        }

        let context = MessageContext {
            group_id: envelope.group_id(),
            epoch: envelope.epoch(),
            sender,
            seq: envelope.seq(),
        };
        let plaintext = self
            .cipher
            .unprotect(&context, envelope.payload())
            .map_err(Into::into)?;

        // Re-validates the same envelope fields and commits the sequence only
        // on success; also enforces the plaintext policy bound.
        let message = GroupMessage::new(
            envelope.group_id(),
            envelope.epoch(),
            sender,
            envelope.seq(),
            plaintext,
        )?;
        self.state.receive(message)
    }
}

impl<C, T> fmt::Debug for GroupSession<C, T>
where
    C: GroupCipher,
    C::Error: Into<GroupError>,
    T: GroupTransport,
    T::Error: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupSession")
            .field("local", &self.local)
            .field("group_id", &self.state.group_id())
            .field("epoch", &self.state.epoch())
            .field("members", &self.state.member_count())
            .field("next_seq", &self.next_seq)
            .finish()
    }
}

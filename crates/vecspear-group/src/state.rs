//! Epoch-CAS group membership state machine.
//!
//! Every mutation carries the epoch the caller believes is current. If the
//! expectation is stale the call returns [`GroupError::StaleEpoch`] and leaves
//! the state untouched. A successful commit advances the epoch exactly once,
//! so two commits racing from the same epoch cannot both win.
//!
//! # Single-authority model
//!
//! A [`GroupState`] is one replica, not a consensus protocol. At any time one
//! replica acts as the authority and serializes proposals and commits.
//! Concurrent commits that name the same epoch cannot both apply: the first
//! advances the epoch, and every later one - including a retry of the commit
//! that just applied - is rejected as [`GroupError::StaleEpoch`] without
//! changing state. Divergent replicas never merge; they must be reconciled
//! from an authenticated MLS commit, which is not implemented.
//!
//! Pending proposals are bounded: at most one change per member and at most
//! [`MAX_PENDING_CHANGES`] entries. There is no commit queue - a commit is
//! applied synchronously and atomically, or it changes nothing.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;

use crate::credential::GroupCredential;
use crate::id::{Epoch, GroupId, MemberId};
use crate::message::{GroupMessage, ReceivedMessage};
use crate::policy::{GroupPolicy, PolicyError, ABSOLUTE_MAX_MEMBERS};

/// Hard bound on staged proposals in one [`GroupState`].
///
/// One member can hold at most one staged change, and a group has at most
/// [`ABSOLUTE_MAX_MEMBERS`] members. A commit may both remove members and add
/// new ones, so the staged set can be at most twice the member ceiling. The
/// bound exists so no code path can grow the pending map without limit.
pub const MAX_PENDING_CHANGES: usize = 2 * ABSOLUTE_MAX_MEMBERS;

/// A staged membership operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProposalKind {
    /// An existing member proposes adding another device.
    Invite,
    /// A device proposes joining the group.
    Join,
    /// An existing member proposes removing another member.
    Remove,
    /// A member proposes leaving the group.
    Leave,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PendingOp {
    Add(Box<GroupCredential>),
    Remove,
}

/// One staged change, applied by the next commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingChange {
    kind: ProposalKind,
    operation: PendingOp,
    expected_epoch: Epoch,
    creator: Option<MemberId>,
}

impl PendingChange {
    fn add(
        kind: ProposalKind,
        credential: GroupCredential,
        expected_epoch: Epoch,
        creator: Option<MemberId>,
    ) -> Self {
        debug_assert!(matches!(kind, ProposalKind::Invite | ProposalKind::Join));
        Self {
            kind,
            operation: PendingOp::Add(Box::new(credential)),
            expected_epoch,
            creator,
        }
    }

    fn remove(kind: ProposalKind, expected_epoch: Epoch, creator: Option<MemberId>) -> Self {
        debug_assert!(matches!(kind, ProposalKind::Remove | ProposalKind::Leave));
        Self {
            kind,
            operation: PendingOp::Remove,
            expected_epoch,
            creator,
        }
    }

    /// What kind of proposal this is.
    pub fn kind(&self) -> ProposalKind {
        self.kind
    }

    /// Epoch this change was proposed for.
    pub fn expected_epoch(&self) -> Epoch {
        self.expected_epoch
    }

    /// Member that submitted the proposal, when the caller supplied one.
    ///
    /// This is bookkeeping, not authentication: until an MLS engine
    /// authorizes proposals, a caller can claim any current member.
    pub fn creator(&self) -> Option<MemberId> {
        self.creator
    }

    /// Whether this change adds a member.
    pub fn is_add(&self) -> bool {
        matches!(self.operation, PendingOp::Add(_))
    }

    /// The joining credential for add proposals.
    pub fn credential(&self) -> Option<&GroupCredential> {
        match &self.operation {
            PendingOp::Add(credential) => Some(credential.as_ref()),
            PendingOp::Remove => None,
        }
    }
}

/// A membership proposal carrying the epoch and creator it was built for.
///
/// A proposal is a value, so it can be created now and submitted later with
/// [`GroupState::propose`]. Submission is rejected when the group has committed
/// in the meantime, because the proposal names the old epoch.
///
/// The creator is checked against the group - a join creator must be the
/// joining device, every other kind needs a current member - but it is **not
/// authenticated**: until an MLS engine authorizes proposals, any caller can
/// claim any member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    kind: ProposalKind,
    creator: MemberId,
    expected_epoch: Epoch,
    operation: ProposalOp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProposalOp {
    Add(Box<GroupCredential>),
    Remove(MemberId),
}

impl Proposal {
    /// Propose adding a device to the group.
    pub fn invite(creator: MemberId, expected_epoch: Epoch, credential: GroupCredential) -> Self {
        Self::add(ProposalKind::Invite, creator, expected_epoch, credential)
    }

    /// Propose joining the group with `credential`.
    ///
    /// `creator` must be the joining device; it does not need to be a member
    /// yet. A group member can also invite the device with [`Self::invite`].
    pub fn join(creator: MemberId, expected_epoch: Epoch, credential: GroupCredential) -> Self {
        Self::add(ProposalKind::Join, creator, expected_epoch, credential)
    }

    /// Propose removing a current member.
    pub fn remove(creator: MemberId, expected_epoch: Epoch, member: MemberId) -> Self {
        Self::remove_member(ProposalKind::Remove, creator, expected_epoch, member)
    }

    /// Propose leaving the group.
    pub fn leave(creator: MemberId, expected_epoch: Epoch, member: MemberId) -> Self {
        Self::remove_member(ProposalKind::Leave, creator, expected_epoch, member)
    }

    fn add(
        kind: ProposalKind,
        creator: MemberId,
        expected_epoch: Epoch,
        credential: GroupCredential,
    ) -> Self {
        Self {
            kind,
            creator,
            expected_epoch,
            operation: ProposalOp::Add(Box::new(credential)),
        }
    }

    fn remove_member(
        kind: ProposalKind,
        creator: MemberId,
        expected_epoch: Epoch,
        member: MemberId,
    ) -> Self {
        Self {
            kind,
            creator,
            expected_epoch,
            operation: ProposalOp::Remove(member),
        }
    }

    /// What kind of proposal this is.
    pub fn kind(&self) -> ProposalKind {
        self.kind
    }

    /// Member that submitted the proposal.
    pub fn creator(&self) -> MemberId {
        self.creator
    }

    /// Epoch the proposal was built against.
    pub fn expected_epoch(&self) -> Epoch {
        self.expected_epoch
    }

    /// Member the proposal adds or removes.
    pub fn target(&self) -> MemberId {
        match &self.operation {
            ProposalOp::Add(credential) => credential.device_id(),
            ProposalOp::Remove(member) => *member,
        }
    }

    /// The joining credential for add proposals.
    pub fn credential(&self) -> Option<&GroupCredential> {
        match &self.operation {
            ProposalOp::Add(credential) => Some(credential.as_ref()),
            ProposalOp::Remove(_) => None,
        }
    }
}

/// Result of a successful [`GroupState::commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSummary {
    /// Epoch the commit was made from.
    pub previous_epoch: Epoch,
    /// Epoch after the commit; always `previous_epoch + 1`.
    pub new_epoch: Epoch,
    /// Members added by this commit, sorted.
    pub added: Vec<MemberId>,
    /// Members removed by this commit, sorted.
    pub removed: Vec<MemberId>,
}

/// One group's membership state.
///
/// The state is a replica: each member holds a copy and only commits that
/// advance from its current epoch can change it. Reconciliation of divergent
/// replicas is MLS work and is not implemented here.
#[derive(Debug, Clone)]
pub struct GroupState {
    group_id: GroupId,
    epoch: Epoch,
    policy: GroupPolicy,
    members: BTreeMap<MemberId, GroupCredential>,
    pending: BTreeMap<MemberId, PendingChange>,
    /// Highest accepted application sequence per current member.
    last_seq: BTreeMap<MemberId, u64>,
}

impl GroupState {
    /// Create a group with `creator` as the only member, at epoch zero.
    pub fn create(
        group_id: GroupId,
        policy: GroupPolicy,
        creator: GroupCredential,
    ) -> Result<Self, GroupError> {
        policy.validate()?;
        let creator_id = creator.device_id();
        let mut members = BTreeMap::new();
        members.insert(creator_id, creator);
        let mut last_seq = BTreeMap::new();
        last_seq.insert(creator_id, 0);
        Ok(Self {
            group_id,
            epoch: Epoch::INITIAL,
            policy,
            members,
            pending: BTreeMap::new(),
            last_seq,
        })
    }

    /// Group identifier.
    pub fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Current epoch.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Policy limits.
    pub fn policy(&self) -> GroupPolicy {
        self.policy
    }

    /// Number of current members.
    pub fn member_count(&self) -> usize {
        self.members.len()
    }

    /// Whether `member` is a current member.
    pub fn is_member(&self, member: MemberId) -> bool {
        self.members.contains_key(&member)
    }

    /// The credential of a current member.
    pub fn member(&self, member: MemberId) -> Option<&GroupCredential> {
        self.members.get(&member)
    }

    /// Current members in identifier order.
    pub fn members(&self) -> impl Iterator<Item = (&MemberId, &GroupCredential)> + '_ {
        self.members.iter()
    }

    /// Staged changes in identifier order.
    pub fn pending_changes(&self) -> impl Iterator<Item = (&MemberId, &PendingChange)> + '_ {
        self.pending.iter()
    }

    /// The staged change for one member, if any.
    pub fn pending_change(&self, member: MemberId) -> Option<&PendingChange> {
        self.pending.get(&member)
    }

    /// Highest sequence accepted from `member`, or `None` if not a member.
    ///
    /// A current member always has an entry; zero means no message accepted.
    pub fn last_accepted_sequence(&self, member: MemberId) -> Option<u64> {
        self.last_seq.get(&member).copied()
    }

    fn check_epoch(&self, expected: Epoch) -> Result<(), GroupError> {
        if expected == self.epoch {
            Ok(())
        } else {
            Err(GroupError::StaleEpoch {
                expected,
                current: self.epoch,
            })
        }
    }

    /// Submit a [`Proposal`] that carries its own epoch and creator.
    ///
    /// Checks, in order: the proposal's expected epoch, then the creator rule,
    /// then the same change rules as [`Self::invite`] or
    /// [`Self::remove_member`]. A [`ProposalKind::Join`] creator must be the
    /// joining member and need not be a member yet; every other kind requires
    /// a current member as creator. A proposal built before a commit is
    /// rejected with [`GroupError::StaleEpoch`] and changes nothing.
    pub fn propose(&mut self, proposal: Proposal) -> Result<(), GroupError> {
        self.check_epoch(proposal.expected_epoch)?;
        let creator = Some(proposal.creator);
        match proposal.operation {
            ProposalOp::Add(credential) => {
                if proposal.kind == ProposalKind::Join {
                    let target = credential.device_id();
                    if proposal.creator != target {
                        return Err(GroupError::JoinCreatorMismatch {
                            creator: proposal.creator,
                            target,
                        });
                    }
                } else if !self.members.contains_key(&proposal.creator) {
                    return Err(GroupError::UnknownProposalCreator(proposal.creator));
                }
                self.stage_add(proposal.expected_epoch, *credential, proposal.kind, creator)
            }
            ProposalOp::Remove(member) => {
                if !self.members.contains_key(&proposal.creator) {
                    return Err(GroupError::UnknownProposalCreator(proposal.creator));
                }
                self.stage_remove(proposal.expected_epoch, member, proposal.kind, creator)
            }
        }
    }

    /// Propose adding a device to the group.
    ///
    /// This does not change membership; the next matching commit does. It
    /// records no creator; use [`Self::propose`] with [`Proposal::invite`] when
    /// creator metadata matters.
    pub fn invite(
        &mut self,
        expected: Epoch,
        credential: GroupCredential,
    ) -> Result<(), GroupError> {
        self.stage_add(expected, credential, ProposalKind::Invite, None)
    }

    /// Propose joining the group with `credential`.
    ///
    /// This does not change membership; the next matching commit does. It
    /// records no creator; use [`Self::propose`] with [`Proposal::join`] when
    /// creator metadata matters.
    pub fn propose_join(
        &mut self,
        expected: Epoch,
        credential: GroupCredential,
    ) -> Result<(), GroupError> {
        self.stage_add(expected, credential, ProposalKind::Join, None)
    }

    fn stage_add(
        &mut self,
        expected: Epoch,
        credential: GroupCredential,
        kind: ProposalKind,
        creator: Option<MemberId>,
    ) -> Result<(), GroupError> {
        self.check_epoch(expected)?;
        let member = credential.device_id();
        if self.pending.contains_key(&member) {
            return Err(GroupError::PendingChangeExists(member));
        }
        if self.members.contains_key(&member) {
            return Err(GroupError::AlreadyMember(member));
        }
        let pending_adds = self
            .pending
            .values()
            .filter(|change| change.is_add())
            .count();
        let pending_removes = self.pending.len() - pending_adds;
        let projected = self.members.len() + pending_adds - pending_removes;
        if projected >= self.policy.max_members {
            return Err(GroupError::GroupFull {
                current: projected,
                max: self.policy.max_members,
            });
        }
        self.check_pending_capacity()?;
        self.pending.insert(
            member,
            PendingChange::add(kind, credential, expected, creator),
        );
        Ok(())
    }

    /// Propose removing a current member.
    ///
    /// This does not change membership; the next matching commit does. It
    /// records no creator; use [`Self::propose`] with [`Proposal::remove`] when
    /// creator metadata matters.
    pub fn remove_member(&mut self, expected: Epoch, member: MemberId) -> Result<(), GroupError> {
        self.stage_remove(expected, member, ProposalKind::Remove, None)
    }

    /// Propose leaving the group.
    ///
    /// The state machine cannot tell which member is local, so the caller must
    /// authenticate that the leaving member is the requester. This does not
    /// change membership; the next matching commit does. It records no creator;
    /// use [`Self::propose`] with [`Proposal::leave`] when creator metadata
    /// matters.
    pub fn leave(&mut self, expected: Epoch, member: MemberId) -> Result<(), GroupError> {
        self.stage_remove(expected, member, ProposalKind::Leave, None)
    }

    fn stage_remove(
        &mut self,
        expected: Epoch,
        member: MemberId,
        kind: ProposalKind,
        creator: Option<MemberId>,
    ) -> Result<(), GroupError> {
        self.check_epoch(expected)?;
        if self.pending.contains_key(&member) {
            return Err(GroupError::PendingChangeExists(member));
        }
        if !self.members.contains_key(&member) {
            return Err(GroupError::UnknownMember(member));
        }
        self.check_pending_capacity()?;
        self.pending
            .insert(member, PendingChange::remove(kind, expected, creator));
        Ok(())
    }

    fn check_pending_capacity(&self) -> Result<(), GroupError> {
        if self.pending.len() >= MAX_PENDING_CHANGES {
            return Err(GroupError::TooManyPendingChanges {
                max: MAX_PENDING_CHANGES,
            });
        }
        Ok(())
    }

    /// Apply all staged changes and advance the epoch by exactly one.
    ///
    /// The operation is atomic: the new members, replay counters and epoch are
    /// planned on copies and assigned only after every check passes. On any
    /// error the members, epoch, pending changes and replay counters are
    /// unchanged.
    ///
    /// A retried commit is rejected as [`GroupError::StaleEpoch`] because the
    /// epoch it names has already advanced. Nothing changes.
    pub fn commit(&mut self, expected: Epoch) -> Result<CommitSummary, GroupError> {
        self.check_epoch(expected)?;
        if self.pending.is_empty() {
            return Err(GroupError::NothingToCommit);
        }
        let new_epoch = self.epoch.checked_next().ok_or(GroupError::EpochOverflow)?;

        // Plan the whole commit on copies. Nothing below touches self until
        // every fallible check has passed.
        let mut members = self.members.clone();
        let mut last_seq = self.last_seq.clone();
        let mut removed = Vec::new();
        let mut added = Vec::new();

        for (member, change) in &self.pending {
            if matches!(change.operation, PendingOp::Remove) {
                if members.remove(member).is_none() {
                    return Err(GroupError::UnknownMember(*member));
                }
                last_seq.remove(member);
                removed.push(*member);
            }
        }

        for (member, change) in &self.pending {
            if let PendingOp::Add(credential) = &change.operation {
                if members.len() >= self.policy.max_members {
                    return Err(GroupError::GroupFull {
                        current: members.len(),
                        max: self.policy.max_members,
                    });
                }
                match members.entry(*member) {
                    Entry::Occupied(_) => return Err(GroupError::AlreadyMember(*member)),
                    Entry::Vacant(slot) => {
                        slot.insert(credential.as_ref().clone());
                    }
                }
                last_seq.insert(*member, 0);
                added.push(*member);
            }
        }

        if members.is_empty() {
            return Err(GroupError::LastMember);
        }

        // Single apply step: no fallible operation follows.
        self.members = members;
        self.last_seq = last_seq;
        self.epoch = new_epoch;
        self.pending.clear();

        Ok(CommitSummary {
            previous_epoch: expected,
            new_epoch,
            added,
            removed,
        })
    }

    /// Accept one application message.
    ///
    /// Checks, in order: group id, epoch, current membership, payload bound and
    /// the per-sender strictly increasing sequence. Nothing is recorded unless
    /// every check passes.
    pub fn receive(&mut self, message: GroupMessage) -> Result<ReceivedMessage, GroupError> {
        if message.group_id() != self.group_id {
            return Err(GroupError::WrongGroup {
                expected: self.group_id,
                received: message.group_id(),
            });
        }
        if message.epoch() != self.epoch {
            return Err(GroupError::EpochMismatch {
                current: self.epoch,
                received: message.epoch(),
            });
        }
        let sender = message.sender();
        let credential = self
            .members
            .get(&sender)
            .ok_or(GroupError::UnknownSender(sender))?;
        debug_assert_eq!(credential.device_id(), sender);
        if message.payload().len() > self.policy.max_payload_bytes {
            return Err(GroupError::PayloadTooLarge {
                len: message.payload().len(),
                max: self.policy.max_payload_bytes,
            });
        }
        let last_seen = self.last_seq.get(&sender).copied().unwrap_or(0);
        if message.seq() <= last_seen {
            return Err(GroupError::Replay {
                sender,
                seq: message.seq(),
                last_seen,
            });
        }
        self.last_seq.insert(sender, message.seq());
        Ok(ReceivedMessage {
            group_id: self.group_id,
            epoch: self.epoch,
            sender,
            seq: message.seq(),
            payload: message.into_payload(),
        })
    }
}

/// Why a group operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    /// The caller's expected epoch is not the current epoch.
    #[error("stale epoch: expected {expected}, current {current}")]
    StaleEpoch {
        /// Epoch supplied by the caller.
        expected: Epoch,
        /// Actual current epoch.
        current: Epoch,
    },
    /// The group already has the maximum number of members.
    #[error("group is full: {current} members, max {max}")]
    GroupFull {
        /// Count that would be reached.
        current: usize,
        /// Configured maximum.
        max: usize,
    },
    /// The device already belongs to the group.
    #[error("member {0} already belongs to the group")]
    AlreadyMember(MemberId),
    /// The device is not a current member.
    #[error("member {0} is not in the group")]
    UnknownMember(MemberId),
    /// A change is already staged for this member.
    #[error("member {0} already has a pending change")]
    PendingChangeExists(MemberId),
    /// The proposal names a creator that is not a current member.
    #[error("proposal creator {0} is not a current member")]
    UnknownProposalCreator(MemberId),
    /// A join proposal must be created by the device being added.
    #[error("join proposal creator {creator} is not the joining member {target}")]
    JoinCreatorMismatch {
        /// Creator named by the proposal.
        creator: MemberId,
        /// Member the proposal would add.
        target: MemberId,
    },
    /// The bounded pending-proposal map is full.
    #[error("pending change queue is full (max {max})")]
    TooManyPendingChanges {
        /// Hard bound.
        max: usize,
    },
    /// Commit was called with no staged changes.
    #[error("no pending changes to commit")]
    NothingToCommit,
    /// A commit cannot leave the group empty.
    #[error("commit would remove the last member")]
    LastMember,
    /// The epoch counter cannot advance further.
    #[error("group epoch overflow")]
    EpochOverflow,
    /// The message names another group.
    #[error("group id mismatch: expected {expected}, got {received}")]
    WrongGroup {
        /// Group the state belongs to.
        expected: GroupId,
        /// Group named by the message.
        received: GroupId,
    },
    /// The message was created for another epoch.
    #[error("message epoch {received} does not match current epoch {current}")]
    EpochMismatch {
        /// Current epoch.
        current: Epoch,
        /// Epoch named by the message.
        received: Epoch,
    },
    /// The sender is not a current member.
    #[error("sender {0} is not a current member")]
    UnknownSender(MemberId),
    /// The sequence number was already used or is older than the last one.
    #[error("replayed sequence {seq} from {sender} (last accepted {last_seen})")]
    Replay {
        /// Sender of the replayed message.
        sender: MemberId,
        /// Sequence number in the message.
        seq: u64,
        /// Highest accepted sequence.
        last_seen: u64,
    },
    /// Sequence numbers start at [`crate::MESSAGE_SEQUENCE_START`].
    #[error("message sequence must be greater than zero")]
    ZeroSequence,
    /// The payload exceeds a hard or configured bound.
    #[error("payload is {len} bytes, max {max}")]
    PayloadTooLarge {
        /// Provided length.
        len: usize,
        /// Applicable bound.
        max: usize,
    },
    /// No sequence number is left for this sender.
    #[error("message sequence is exhausted")]
    SequenceExhausted,
    /// The policy is unusable.
    #[error(transparent)]
    InvalidPolicy(#[from] PolicyError),
    /// The frame does not start with the group envelope magic.
    #[error("bad group envelope magic {found:?}")]
    BadMagic {
        /// Bytes found where the magic belongs.
        found: [u8; 4],
    },
    /// The envelope version is not supported.
    #[error("unsupported group envelope version {version}")]
    UnsupportedEnvelopeVersion {
        /// Version found in the frame.
        version: u8,
    },
    /// The frame is shorter than the envelope needs.
    #[error("truncated group envelope: need {needed} bytes, have {available}")]
    TruncatedEnvelope {
        /// Bytes the parser needs.
        needed: usize,
        /// Bytes actually available.
        available: usize,
    },
    /// The frame has bytes after the declared payload.
    #[error("group envelope has {extra} trailing bytes")]
    TrailingEnvelopeBytes {
        /// Bytes past the declared end of the envelope.
        extra: usize,
    },
    /// The sender field is not a valid device identifier.
    #[error("group envelope sender is not a valid device id")]
    InvalidEnvelopeSender,
    /// The envelope sender is not the peer that delivered the frame.
    #[error("envelope claims sender {claimed}, but {delivered_by} delivered it")]
    SenderMismatch {
        /// Sender named by the envelope.
        claimed: MemberId,
        /// Direct peer that delivered the frame.
        delivered_by: MemberId,
    },
    /// The cipher has no key material for this epoch.
    #[error("group cipher is unavailable")]
    CipherUnavailable,
    /// The cipher rejected the protected payload.
    #[error("group cipher rejected the payload: {detail}")]
    CipherRejected {
        /// Implementation detail, never containing key material.
        detail: String,
    },
    /// The direct transport failed.
    #[error("direct transport to {peer} failed: {detail}")]
    TransportFailed {
        /// Member the frame was addressed to.
        peer: MemberId,
        /// Transport detail, never containing secrets.
        detail: String,
    },
}

//! Epoch consistency, proposal metadata, commit atomicity and bounds.

use vecspear_group::{
    Epoch, GroupCredential, GroupEnvelope, GroupError, GroupId, GroupPolicy, GroupState, MemberId,
    PendingChange, Proposal, ProposalKind, GROUP_ID_LEN, MAX_PENDING_CHANGES,
};
use vecspear_identity::DeviceKey;

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn id(seed: u8) -> MemberId {
    MemberId::new(key(seed).device_id())
}

fn cred(seed: u8) -> GroupCredential {
    GroupCredential::from_public_key(key(seed).public_key(), vec![seed; 8])
        .expect("valid credential")
}

fn group_id() -> GroupId {
    GroupId::from_bytes([0x11; GROUP_ID_LEN])
}

fn policy(max_members: usize, max_payload_bytes: usize) -> GroupPolicy {
    GroupPolicy {
        max_members,
        max_payload_bytes,
    }
}

fn new_group() -> GroupState {
    GroupState::create(group_id(), GroupPolicy::DEFAULT, cred(1)).expect("valid group")
}

/// Everything a failed operation must leave untouched.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    epoch: Epoch,
    members: Vec<MemberId>,
    pending: Vec<(MemberId, PendingChange)>,
    sequences: Vec<(MemberId, Option<u64>)>,
}

fn snapshot(state: &GroupState) -> Snapshot {
    let members: Vec<MemberId> = state.members().map(|(member, _)| *member).collect();
    Snapshot {
        epoch: state.epoch(),
        sequences: members
            .iter()
            .map(|member| (*member, state.last_accepted_sequence(*member)))
            .collect(),
        pending: state
            .pending_changes()
            .map(|(member, change)| (*member, change.clone()))
            .collect(),
        members,
    }
}

#[test]
fn proposal_records_epoch_and_creator() {
    let mut state = new_group();
    let proposal = Proposal::invite(id(1), state.epoch(), cred(2));
    assert_eq!(proposal.kind(), ProposalKind::Invite);
    assert_eq!(proposal.creator(), id(1));
    assert_eq!(proposal.expected_epoch(), Epoch::INITIAL);
    assert_eq!(proposal.target(), id(2));

    state.propose(proposal).unwrap();
    let pending = state.pending_change(id(2)).unwrap();
    assert_eq!(pending.kind(), ProposalKind::Invite);
    assert_eq!(pending.expected_epoch(), Epoch::INITIAL);
    assert_eq!(pending.creator(), Some(id(1)));
}

#[test]
fn stale_proposal_rejected_after_commit() {
    let mut state = new_group();
    let stale = Proposal::invite(id(1), state.epoch(), cred(2));

    state.invite(state.epoch(), cred(3)).unwrap();
    state.commit(state.epoch()).unwrap();
    let before = snapshot(&state);

    assert!(matches!(
        state.propose(stale),
        Err(GroupError::StaleEpoch { expected, current })
            if expected == Epoch::INITIAL && current == Epoch::new(1)
    ));
    assert_eq!(snapshot(&state), before);
    assert!(!state.is_member(id(2)));
}

#[test]
fn duplicate_commit_rejected_without_state_change() {
    let mut state = new_group();
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    let summary = state.commit(Epoch::INITIAL).unwrap();
    assert_eq!(summary.new_epoch, Epoch::new(1));
    let before = snapshot(&state);

    assert!(matches!(
        state.commit(Epoch::INITIAL),
        Err(GroupError::StaleEpoch { expected, current })
            if expected == Epoch::INITIAL && current == Epoch::new(1)
    ));
    assert_eq!(snapshot(&state), before);

    // The epoch keeps advancing exactly once per successful commit.
    state.invite(Epoch::new(1), cred(3)).unwrap();
    assert_eq!(
        state.commit(Epoch::new(1)).unwrap().new_epoch,
        Epoch::new(2)
    );
    assert!(matches!(
        state.commit(Epoch::INITIAL),
        Err(GroupError::StaleEpoch { .. })
    ));
    assert_eq!(state.epoch(), Epoch::new(2));
}

#[test]
fn concurrent_commits_at_one_epoch_exactly_one_wins() {
    let mut authority =
        GroupState::create(group_id(), policy(4, 64), cred(1)).expect("valid group");
    let first = Proposal::invite(id(1), authority.epoch(), cred(2));
    let second = Proposal::invite(id(2), authority.epoch(), cred(3));

    authority.propose(first).unwrap();
    let winner = authority.commit(Epoch::INITIAL).unwrap();
    assert_eq!(winner.added, vec![id(2)]);

    assert!(matches!(
        authority.propose(second),
        Err(GroupError::StaleEpoch { .. })
    ));
    assert_eq!(authority.epoch(), Epoch::new(1));
    assert!(authority.is_member(id(2)));
    assert!(!authority.is_member(id(3)));
}

#[test]
fn failed_commit_is_atomic() {
    let mut state = new_group();
    state.leave(Epoch::INITIAL, id(1)).unwrap();
    let before = snapshot(&state);

    assert!(matches!(
        state.commit(Epoch::INITIAL),
        Err(GroupError::LastMember)
    ));
    assert_eq!(snapshot(&state), before);

    // The staged removal is still usable together with an add.
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    let summary = state.commit(Epoch::INITIAL).unwrap();
    assert_eq!(summary.removed, vec![id(1)]);
    assert_eq!(summary.added, vec![id(2)]);
    assert_eq!(state.member_count(), 1);
    assert!(state.is_member(id(2)));
}

#[test]
fn proposal_creator_must_be_current_member() {
    let mut state = new_group();
    assert!(matches!(
        state.propose(Proposal::invite(id(9), state.epoch(), cred(2))),
        Err(GroupError::UnknownProposalCreator(member)) if member == id(9)
    ));

    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    state.commit(Epoch::INITIAL).unwrap();
    state.remove_member(Epoch::new(1), id(2)).unwrap();
    state.commit(Epoch::new(1)).unwrap();

    // A removed member is not a valid creator in a later epoch.
    assert!(matches!(
        state.propose(Proposal::invite(id(2), state.epoch(), cred(3))),
        Err(GroupError::UnknownProposalCreator(member)) if member == id(2)
    ));
    assert!(!state.is_member(id(2)));
}

#[test]
fn join_proposal_creator_must_be_the_joining_member() {
    let mut state = new_group();

    // The joining device is not a member yet, which is valid for a join.
    state
        .propose(Proposal::join(id(2), state.epoch(), cred(2)))
        .unwrap();
    assert_eq!(
        state.pending_change(id(2)).unwrap().kind(),
        ProposalKind::Join
    );

    assert!(matches!(
        state.propose(Proposal::join(id(3), state.epoch(), cred(4))),
        Err(GroupError::JoinCreatorMismatch { creator, target })
            if creator == id(3) && target == id(4)
    ));
}

#[test]
fn pending_changes_stay_bounded() {
    let mut state = GroupState::create(group_id(), policy(4, 64), cred(1)).expect("valid group");
    for seed in 2..=4 {
        state.invite(Epoch::INITIAL, cred(seed)).unwrap();
    }
    state.commit(Epoch::INITIAL).unwrap();
    assert_eq!(state.member_count(), 4);

    // Removing every member and staging replacements is the largest pending
    // set this policy can produce.
    for seed in 1..=4 {
        state.remove_member(Epoch::new(1), id(seed)).unwrap();
    }
    for seed in 5..=7 {
        state.invite(Epoch::new(1), cred(seed)).unwrap();
    }
    let pending = state.pending_changes().count();
    assert!(pending <= 2 * state.policy().max_members);
    assert!(pending <= MAX_PENDING_CHANGES);

    let summary = state.commit(Epoch::new(1)).unwrap();
    assert_eq!(summary.removed.len(), 4);
    assert_eq!(summary.added.len(), 3);
    assert_eq!(state.member_count(), 3);
}

#[test]
fn malformed_envelope_prefixes_never_panic() {
    let frame = GroupEnvelope::new(group_id(), Epoch::new(1), id(1), 7, b"payload".to_vec())
        .unwrap()
        .encode();

    for len in 0..frame.len() {
        assert!(
            GroupEnvelope::decode(&frame[..len]).is_err(),
            "prefix of {len} bytes must be rejected"
        );
    }

    let mut trailing = frame;
    trailing.push(0);
    assert!(GroupEnvelope::decode(&trailing).is_err());
}

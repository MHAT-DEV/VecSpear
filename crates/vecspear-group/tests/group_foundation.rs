//! Foundation tests for the group state machine, message acceptance,
//! credentials and the direct-only test transport.

use vecspear_group::{
    CommitSummary, CredentialError, Epoch, GroupCredential, GroupError, GroupId, GroupMessage,
    GroupPolicy, GroupState, GroupTransport, InMemoryDirectTransport, InMemoryTransportError,
    MemberId, PendingChange, PolicyError, ProposalKind, ABSOLUTE_MAX_PAYLOAD_BYTES, GROUP_ID_LEN,
    MAX_CREDENTIAL_BYTES, MAX_TRANSPORT_FRAME_BYTES,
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

fn new_group(policy: GroupPolicy) -> GroupState {
    GroupState::create(group_id(), policy, cred(1)).expect("valid group")
}

fn message(state: &GroupState, sender: MemberId, seq: u64, payload: &[u8]) -> GroupMessage {
    GroupMessage::new(
        state.group_id(),
        state.epoch(),
        sender,
        seq,
        payload.to_vec(),
    )
    .expect("valid message")
}

fn sorted(mut members: Vec<MemberId>) -> Vec<MemberId> {
    members.sort();
    members
}

#[test]
fn three_member_create_join_commit_message() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    assert_eq!(state.epoch(), Epoch::INITIAL);
    assert_eq!(state.member_count(), 1);
    assert!(state.is_member(id(1)));

    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    state.propose_join(Epoch::INITIAL, cred(3)).unwrap();
    let summary: CommitSummary = state.commit(Epoch::INITIAL).unwrap();

    assert_eq!(summary.previous_epoch, Epoch::INITIAL);
    assert_eq!(summary.new_epoch, Epoch::new(1));
    assert_eq!(summary.added, sorted(vec![id(2), id(3)]));
    assert!(summary.removed.is_empty());
    assert_eq!(state.epoch(), Epoch::new(1));
    assert_eq!(state.member_count(), 3);

    for seed in 1..=3 {
        let msg = message(&state, id(seed), 1, b"hello");
        let received = state.receive(msg).unwrap();
        assert_eq!(received.sender, id(seed));
        assert_eq!(received.seq, 1);
        assert_eq!(received.payload, b"hello".to_vec());
        assert_eq!(state.last_accepted_sequence(id(seed)), Some(1));
    }
}

#[test]
fn epoch_advances_exactly_once_and_removal_advances_it() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    assert_eq!(
        state.commit(Epoch::INITIAL).unwrap().new_epoch,
        Epoch::new(1)
    );

    state.remove_member(Epoch::new(1), id(2)).unwrap();
    let summary = state.commit(Epoch::new(1)).unwrap();
    assert_eq!(summary.previous_epoch, Epoch::new(1));
    assert_eq!(summary.new_epoch, Epoch::new(2));
    assert_eq!(summary.removed, vec![id(2)]);
    assert!(!state.is_member(id(2)));
    assert_eq!(state.member_count(), 1);

    // The same expected epoch is now stale: a second commit cannot happen.
    assert!(matches!(
        state.commit(Epoch::new(1)),
        Err(GroupError::StaleEpoch {
            expected,
            current
        }) if expected == Epoch::new(1) && current == Epoch::new(2)
    ));
    assert_eq!(state.epoch(), Epoch::new(2));
}

#[test]
fn removed_member_rejected_for_future_messages() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    state.invite(Epoch::INITIAL, cred(3)).unwrap();
    state.commit(Epoch::INITIAL).unwrap();

    state.remove_member(Epoch::new(1), id(2)).unwrap();
    state.commit(Epoch::new(1)).unwrap();

    let future = message(&state, id(2), 1, b"still here?");
    assert!(matches!(
        state.receive(future),
        Err(GroupError::UnknownSender(sender)) if sender == id(2)
    ));

    let old_epoch = GroupMessage::new(
        state.group_id(),
        Epoch::new(1),
        id(2),
        1,
        b"old epoch".to_vec(),
    )
    .unwrap();
    assert!(matches!(
        state.receive(old_epoch),
        Err(GroupError::EpochMismatch { current, received })
            if current == Epoch::new(2) && received == Epoch::new(1)
    ));

    let msg = message(&state, id(3), 1, b"still a member");
    state.receive(msg).unwrap();
}

#[test]
fn stale_epoch_rejected_without_changes() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    state.commit(Epoch::INITIAL).unwrap();

    let pending_before = state.pending_changes().count();
    let members_before = state.member_count();

    assert!(matches!(
        state.invite(Epoch::INITIAL, cred(3)),
        Err(GroupError::StaleEpoch {
            expected,
            current
        }) if expected == Epoch::INITIAL && current == Epoch::new(1)
    ));
    assert!(matches!(
        state.remove_member(Epoch::INITIAL, id(2)),
        Err(GroupError::StaleEpoch { .. })
    ));
    assert!(matches!(
        state.leave(Epoch::INITIAL, id(1)),
        Err(GroupError::StaleEpoch { .. })
    ));

    assert_eq!(state.pending_changes().count(), pending_before);
    assert_eq!(state.member_count(), members_before);
    assert!(state.pending_change(id(3)).is_none());
    assert_eq!(state.epoch(), Epoch::new(1));
}

#[test]
fn replay_and_sequence_regression_rejected() {
    let mut state = new_group(GroupPolicy::DEFAULT);

    let first = message(&state, id(1), 1, b"one");
    state.receive(first).unwrap();

    let replay = message(&state, id(1), 1, b"one");
    assert!(matches!(
        state.receive(replay),
        Err(GroupError::Replay {
            sender,
            seq: 1,
            last_seen: 1
        }) if sender == id(1)
    ));

    let second = message(&state, id(1), 2, b"two");
    state.receive(second).unwrap();

    let older = message(&state, id(1), 1, b"old");
    assert!(matches!(
        state.receive(older),
        Err(GroupError::Replay {
            seq: 1,
            last_seen: 2,
            ..
        })
    ));

    // Gaps are allowed; the counter is monotonic, not contiguous.
    let fourth = message(&state, id(1), 4, b"four");
    state.receive(fourth).unwrap();
    assert_eq!(state.last_accepted_sequence(id(1)), Some(4));

    let zero = GroupMessage::new(state.group_id(), state.epoch(), id(1), 0, Vec::new());
    assert!(matches!(zero, Err(GroupError::ZeroSequence)));
}

#[test]
fn message_rejects_wrong_group_and_unknown_sender() {
    let mut state = new_group(GroupPolicy::DEFAULT);

    let other_group = GroupId::from_bytes([0x22; GROUP_ID_LEN]);
    let wrong_group =
        GroupMessage::new(other_group, state.epoch(), id(1), 1, b"x".to_vec()).unwrap();
    assert!(matches!(
        state.receive(wrong_group),
        Err(GroupError::WrongGroup { expected, received })
            if expected == group_id() && received == other_group
    ));

    let outsider =
        GroupMessage::new(state.group_id(), state.epoch(), id(4), 1, b"x".to_vec()).unwrap();
    assert!(matches!(
        state.receive(outsider),
        Err(GroupError::UnknownSender(sender)) if sender == id(4)
    ));
}

#[test]
fn invalid_credential_rejected() {
    let public = key(1).public_key();

    let mismatch = GroupCredential::new(id(9), public, vec![0u8; 4]).unwrap_err();
    assert!(matches!(
        mismatch,
        CredentialError::DeviceIdMismatch { claimed, derived }
            if claimed == id(9) && derived == id(1)
    ));

    let oversized =
        GroupCredential::from_public_key(public, vec![0u8; MAX_CREDENTIAL_BYTES + 1]).unwrap_err();
    assert!(matches!(
        oversized,
        CredentialError::TooLarge { len, max }
            if len == MAX_CREDENTIAL_BYTES + 1 && max == MAX_CREDENTIAL_BYTES
    ));

    let exact = GroupCredential::from_public_key(public, vec![0u8; MAX_CREDENTIAL_BYTES]).unwrap();
    assert_eq!(exact.credential_len(), MAX_CREDENTIAL_BYTES);
    assert_eq!(exact.device_id(), id(1));
    assert_eq!(exact.public_key(), public);
}

#[test]
fn concurrent_commits_from_same_epoch_exactly_one_wins() {
    // Two members build commits from the same epoch against one authority.
    let mut authority = new_group(GroupPolicy::DEFAULT);
    let mut first_view = authority.clone();
    let mut second_view = authority.clone();

    first_view.invite(Epoch::INITIAL, cred(2)).unwrap();
    second_view.invite(Epoch::INITIAL, cred(3)).unwrap();

    // The first commit reaches the authority.
    authority.invite(Epoch::INITIAL, cred(2)).unwrap();
    let winner = authority.commit(Epoch::INITIAL).unwrap();
    assert_eq!(winner.new_epoch, Epoch::new(1));
    assert!(authority.is_member(id(2)));

    // The second update is stale and cannot overwrite the winner.
    assert!(matches!(
        authority.invite(Epoch::INITIAL, cred(3)),
        Err(GroupError::StaleEpoch {
            expected,
            current
        }) if expected == Epoch::INITIAL && current == Epoch::new(1)
    ));
    assert!(matches!(
        authority.commit(Epoch::INITIAL),
        Err(GroupError::StaleEpoch { .. })
    ));
    assert_eq!(authority.epoch(), Epoch::new(1));
    assert!(!authority.is_member(id(3)));

    // The losing replicas remain stale until they receive the new epoch.
    // Reconciling them is MLS work and is not implemented.
    assert_eq!(first_view.epoch(), Epoch::INITIAL);
    assert_eq!(second_view.epoch(), Epoch::INITIAL);
}

#[test]
fn disconnected_member_cannot_silently_join_new_epoch() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    state.commit(Epoch::INITIAL).unwrap();

    // B's replica does not see the removal and stays at epoch 1.
    let stale_replica = state.clone();
    state.remove_member(Epoch::new(1), id(2)).unwrap();
    state.commit(Epoch::new(1)).unwrap();
    assert_eq!(state.epoch(), Epoch::new(2));
    assert!(!state.is_member(id(2)));

    // A join/invite proposal built on the stale epoch changes nothing.
    assert!(matches!(
        state.propose_join(Epoch::new(1), cred(2)),
        Err(GroupError::StaleEpoch {
            expected,
            current
        }) if expected == Epoch::new(1) && current == Epoch::new(2)
    ));
    assert!(!state.is_member(id(2)));
    assert_eq!(state.member_count(), 1);

    // A message from the stale replica is rejected for the new epoch.
    let stale_message = message(&stale_replica, id(2), 1, b"from the old epoch");
    assert!(matches!(
        state.receive(stale_message),
        Err(GroupError::EpochMismatch { current, received })
            if current == Epoch::new(2) && received == Epoch::new(1)
    ));
}

#[test]
fn max_members_enforced_with_swap_at_capacity() {
    let mut state = new_group(policy(2, 64));
    state.invite(Epoch::INITIAL, cred(2)).unwrap();

    assert!(matches!(
        state.invite(Epoch::INITIAL, cred(3)),
        Err(GroupError::GroupFull { current: 2, max: 2 })
    ));

    state.commit(Epoch::INITIAL).unwrap();
    assert_eq!(state.member_count(), 2);
    assert!(matches!(
        state.invite(Epoch::new(1), cred(3)),
        Err(GroupError::GroupFull { current: 2, max: 2 })
    ));

    // A pending removal frees the slot for a pending add in the same commit.
    state.remove_member(Epoch::new(1), id(2)).unwrap();
    state.invite(Epoch::new(1), cred(3)).unwrap();
    let summary = state.commit(Epoch::new(1)).unwrap();
    assert_eq!(summary.added, vec![id(3)]);
    assert_eq!(summary.removed, vec![id(2)]);
    assert_eq!(state.member_count(), 2);
    assert!(state.is_member(id(3)));
}

#[test]
fn payload_bounds_enforced() {
    let mut state = new_group(policy(4, 8));

    let hard = GroupMessage::new(
        state.group_id(),
        state.epoch(),
        id(1),
        1,
        vec![0u8; ABSOLUTE_MAX_PAYLOAD_BYTES + 1],
    );
    assert!(matches!(
        hard,
        Err(GroupError::PayloadTooLarge { len, max })
            if len == ABSOLUTE_MAX_PAYLOAD_BYTES + 1 && max == ABSOLUTE_MAX_PAYLOAD_BYTES
    ));

    let over_policy = message(&state, id(1), 1, &[0u8; 9]);
    assert!(matches!(
        state.receive(over_policy),
        Err(GroupError::PayloadTooLarge { len: 9, max: 8 })
    ));
    // Rejected messages do not consume a sequence number.
    assert_eq!(state.last_accepted_sequence(id(1)), Some(0));

    let at_limit = message(&state, id(1), 1, &[0u8; 8]);
    state.receive(at_limit).unwrap();
    assert_eq!(state.last_accepted_sequence(id(1)), Some(1));
}

#[test]
fn pending_changes_are_unique_and_validated() {
    let mut state = new_group(GroupPolicy::DEFAULT);

    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    assert_eq!(
        state.pending_change(id(2)).unwrap().kind(),
        ProposalKind::Invite
    );
    assert_eq!(
        state.pending_change(id(2)).unwrap().credential().unwrap(),
        &cred(2)
    );
    assert!(matches!(
        state.invite(Epoch::INITIAL, cred(2)),
        Err(GroupError::PendingChangeExists(member)) if member == id(2)
    ));
    assert!(matches!(
        state.remove_member(Epoch::INITIAL, id(2)),
        Err(GroupError::PendingChangeExists(member)) if member == id(2)
    ));
    assert!(matches!(
        state.invite(Epoch::INITIAL, cred(1)),
        Err(GroupError::AlreadyMember(member)) if member == id(1)
    ));
    assert!(matches!(
        state.remove_member(Epoch::INITIAL, id(4)),
        Err(GroupError::UnknownMember(member)) if member == id(4)
    ));
    state.commit(Epoch::INITIAL).unwrap();

    state.leave(Epoch::new(1), id(2)).unwrap();
    assert_eq!(
        state.pending_change(id(2)).unwrap().kind(),
        ProposalKind::Leave
    );
}

#[test]
fn commit_is_atomic_and_never_empties_group() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    state.leave(Epoch::INITIAL, id(1)).unwrap();

    assert!(matches!(
        state.commit(Epoch::INITIAL),
        Err(GroupError::LastMember)
    ));
    assert_eq!(state.epoch(), Epoch::INITIAL);
    assert_eq!(state.member_count(), 1);
    assert!(state.is_member(id(1)));
    assert!(state.pending_change(id(1)).is_some());

    // The staged removal can still be combined with an add.
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    let summary = state.commit(Epoch::INITIAL).unwrap();
    assert_eq!(summary.new_epoch, Epoch::new(1));
    assert_eq!(summary.removed, vec![id(1)]);
    assert_eq!(summary.added, vec![id(2)]);
    assert_eq!(state.member_count(), 1);
    assert!(state.is_member(id(2)));
}

#[test]
fn nothing_to_commit_and_policy_validation() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    assert!(matches!(
        state.commit(Epoch::INITIAL),
        Err(GroupError::NothingToCommit)
    ));

    let bad = GroupState::create(group_id(), policy(0, 1), cred(1)).unwrap_err();
    assert!(matches!(
        bad,
        GroupError::InvalidPolicy(PolicyError::ZeroMaxMembers)
    ));
}

#[test]
fn connection_alone_is_not_membership() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    let (_a_side, d_side) = InMemoryDirectTransport::connect(id(1), id(4)).unwrap();

    let impostor = GroupMessage::new(
        state.group_id(),
        state.epoch(),
        id(4),
        1,
        b"connected but not a member".to_vec(),
    )
    .unwrap();
    assert!(matches!(
        state.receive(impostor),
        Err(GroupError::UnknownSender(sender)) if sender == id(4)
    ));
    assert_eq!(state.member_count(), 1);

    // The transport itself works; only membership is missing.
    assert!(d_side.is_connected());
}

#[test]
fn in_memory_transport_is_direct_only() {
    let (mut a_to_b, mut b_from_a) = InMemoryDirectTransport::connect(id(1), id(2)).unwrap();
    let (mut b_to_c, mut c_from_b) = InMemoryDirectTransport::connect(id(2), id(3)).unwrap();

    a_to_b.send_direct(id(2), b"x").unwrap();
    assert_eq!(b_from_a.receive_direct().unwrap(), (id(1), b"x".to_vec()));

    // No relay: A cannot reach C through B's link.
    assert!(matches!(
        a_to_b.send_direct(id(3), b"x"),
        Err(InMemoryTransportError::NotConnected)
    ));

    b_to_c.send_direct(id(3), b"y").unwrap();
    assert_eq!(c_from_b.receive_direct().unwrap(), (id(2), b"y".to_vec()));

    // Closing drops buffered frames and refuses later sends.
    b_to_c.close();
    assert!(!c_from_b.is_connected());
    assert!(c_from_b.receive_direct().is_none());
    assert!(matches!(
        b_to_c.send_direct(id(3), b"z"),
        Err(InMemoryTransportError::NotConnected)
    ));

    assert!(matches!(
        InMemoryDirectTransport::connect(id(1), id(1)),
        Err(InMemoryTransportError::SelfConnect)
    ));

    let oversized = vec![0u8; MAX_TRANSPORT_FRAME_BYTES + 1];
    assert!(matches!(
        a_to_b.send_direct(id(2), &oversized),
        Err(InMemoryTransportError::FrameTooLarge { .. })
    ));
}

#[test]
fn three_member_harness_over_direct_links() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    state.invite(Epoch::INITIAL, cred(3)).unwrap();
    state.commit(Epoch::INITIAL).unwrap();

    let (mut a_to_b, mut b_from_a) = InMemoryDirectTransport::connect(id(1), id(2)).unwrap();
    let (mut b_to_c, mut c_from_b) = InMemoryDirectTransport::connect(id(2), id(3)).unwrap();

    // A -> B direct.
    a_to_b.send_direct(id(2), b"payload-a").unwrap();
    let (sender, frame) = b_from_a.receive_direct().unwrap();
    assert_eq!(sender, id(1));
    let msg = GroupMessage::new(state.group_id(), state.epoch(), sender, 1, frame).unwrap();
    state.receive(msg).unwrap();

    // B -> C direct.
    b_to_c.send_direct(id(3), b"payload-b").unwrap();
    let (sender, frame) = c_from_b.receive_direct().unwrap();
    assert_eq!(sender, id(2));
    let msg = GroupMessage::new(state.group_id(), state.epoch(), sender, 1, frame).unwrap();
    state.receive(msg).unwrap();

    // A -> C has no direct link and is not relayed.
    assert!(matches!(
        a_to_b.send_direct(id(3), b"no relay"),
        Err(InMemoryTransportError::NotConnected)
    ));

    assert_eq!(state.last_accepted_sequence(id(1)), Some(1));
    assert_eq!(state.last_accepted_sequence(id(2)), Some(1));
    assert_eq!(state.last_accepted_sequence(id(3)), Some(0));
}

#[test]
fn pending_change_accessors_do_not_expose_mutability() {
    let mut state = new_group(GroupPolicy::DEFAULT);
    state.invite(Epoch::INITIAL, cred(2)).unwrap();
    let change: &PendingChange = state.pending_change(id(2)).unwrap();
    assert!(change.is_add());
    assert_eq!(change.kind(), ProposalKind::Invite);
    assert_eq!(change.credential().unwrap().device_id(), id(2));
}

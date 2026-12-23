//! Session-level tests over the in-memory direct transport.
//!
//! The identity codec here is a test double: it provides no confidentiality
//! and no authentication. It is not encryption and is never shipped.

use vecspear_group::{
    Epoch, GroupCipher, GroupCredential, GroupEnvelope, GroupError, GroupId, GroupPolicy,
    GroupSession, GroupState, GroupTransport, InMemoryDirectTransport, MemberId, MessageContext,
    UnavailableCipher, GROUP_ID_LEN,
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

fn group_with(policy: GroupPolicy, seeds: &[u8]) -> GroupState {
    let mut state = GroupState::create(group_id(), policy, cred(seeds[0])).expect("valid group");
    for seed in &seeds[1..] {
        state.invite(Epoch::INITIAL, cred(*seed)).expect("invite");
    }
    if seeds.len() > 1 {
        state.commit(Epoch::INITIAL).expect("commit");
    }
    state
}

fn mesh(seeds: &[u8]) -> Vec<InMemoryDirectTransport> {
    let members: Vec<MemberId> = seeds.iter().map(|seed| id(*seed)).collect();
    InMemoryDirectTransport::mesh(&members).expect("distinct members")
}

fn sorted(mut members: Vec<MemberId>) -> Vec<MemberId> {
    members.sort();
    members
}

/// Identity transform for session plumbing only. Not encryption.
struct IdentityCodec;

impl GroupCipher for IdentityCodec {
    type Error = GroupError;

    fn protect(&self, _context: &MessageContext, plaintext: &[u8]) -> Result<Vec<u8>, Self::Error> {
        Ok(plaintext.to_vec())
    }

    fn unprotect(
        &self,
        _context: &MessageContext,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Ok(ciphertext.to_vec())
    }
}

/// Identity transform that rejects the literal payload `bad`.
struct SelectiveCodec;

impl GroupCipher for SelectiveCodec {
    type Error = GroupError;

    fn protect(&self, _context: &MessageContext, plaintext: &[u8]) -> Result<Vec<u8>, Self::Error> {
        if plaintext == b"bad" {
            return Err(GroupError::CipherRejected {
                detail: "selected failure".to_owned(),
            });
        }
        Ok(plaintext.to_vec())
    }

    fn unprotect(
        &self,
        _context: &MessageContext,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        if ciphertext == b"bad" {
            return Err(GroupError::CipherRejected {
                detail: "selected failure".to_owned(),
            });
        }
        Ok(ciphertext.to_vec())
    }
}

#[test]
fn three_member_session_messaging_over_direct_mesh() {
    let state = group_with(GroupPolicy::DEFAULT, &[1, 2, 3]);
    let mut links = mesh(&[1, 2, 3]).into_iter();
    let mut a =
        GroupSession::new(id(1), state.clone(), IdentityCodec, links.next().unwrap()).unwrap();
    let mut b =
        GroupSession::new(id(2), state.clone(), IdentityCodec, links.next().unwrap()).unwrap();
    let mut c =
        GroupSession::new(id(3), state.clone(), IdentityCodec, links.next().unwrap()).unwrap();

    let sent = a.send(b"from a").unwrap();
    assert_eq!(sent.epoch, state.epoch());
    assert_eq!(sent.seq, 1);
    assert_eq!(sent.recipients, sorted(vec![id(2), id(3)]));

    let received = b.receive().unwrap().unwrap();
    assert_eq!(received.sender, id(1));
    assert_eq!(received.payload, b"from a");
    let received = c.receive().unwrap().unwrap();
    assert_eq!(received.sender, id(1));
    assert_eq!(received.payload, b"from a");

    b.send(b"from b").unwrap();
    assert_eq!(a.receive().unwrap().unwrap().payload, b"from b");
    assert_eq!(c.receive().unwrap().unwrap().payload, b"from b");

    c.send(b"from c").unwrap();
    assert_eq!(a.receive().unwrap().unwrap().payload, b"from c");
    assert_eq!(b.receive().unwrap().unwrap().payload, b"from c");

    assert!(a.receive().unwrap().is_none());
    assert!(b.receive().unwrap().is_none());
    assert!(c.receive().unwrap().is_none());
}

#[test]
fn removed_member_is_rejected_by_membership() {
    let base = group_with(GroupPolicy::DEFAULT, &[1, 2, 3]);

    // A's replica removes C and advances to epoch 2.
    let mut a_state = base.clone();
    a_state.remove_member(Epoch::new(1), id(3)).unwrap();
    a_state.commit(Epoch::new(1)).unwrap();

    // C's replica diverged: it removed B instead, so it still believes it is
    // a member at the same epoch number.
    let mut c_state = base;
    c_state.remove_member(Epoch::new(1), id(2)).unwrap();
    c_state.commit(Epoch::new(1)).unwrap();
    assert_eq!(c_state.epoch(), Epoch::new(2));
    assert!(c_state.is_member(id(3)));

    let mut links = mesh(&[1, 3]).into_iter();
    let mut a = GroupSession::new(id(1), a_state, IdentityCodec, links.next().unwrap()).unwrap();
    let mut c = GroupSession::new(id(3), c_state, IdentityCodec, links.next().unwrap()).unwrap();

    c.send(b"removed but diverged").unwrap();
    assert!(matches!(
        a.receive(),
        Err(GroupError::UnknownSender(sender)) if sender == id(3)
    ));
    assert_eq!(a.epoch(), Epoch::new(2));
    assert!(!a.state().is_member(id(3)));
}

#[test]
fn stale_epoch_envelope_is_rejected_without_state_change() {
    let base = group_with(GroupPolicy::DEFAULT, &[1, 3]);
    let mut advanced = base.clone();
    advanced.remove_member(Epoch::new(1), id(3)).unwrap();
    advanced.commit(Epoch::new(1)).unwrap();
    assert_eq!(advanced.epoch(), Epoch::new(2));

    let mut links = mesh(&[1, 3]).into_iter();
    let mut a = GroupSession::new(id(1), advanced, IdentityCodec, links.next().unwrap()).unwrap();
    let mut c = GroupSession::new(id(3), base, IdentityCodec, links.next().unwrap()).unwrap();

    c.send(b"old epoch").unwrap();
    assert!(matches!(
        a.receive(),
        Err(GroupError::EpochMismatch { current, received })
            if current == Epoch::new(2) && received == Epoch::new(1)
    ));
    assert_eq!(a.epoch(), Epoch::new(2));
}

#[test]
fn replayed_envelope_is_rejected() {
    let state = group_with(GroupPolicy::DEFAULT, &[1, 2]);
    let mut links = mesh(&[1, 2]).into_iter();
    let mut a =
        GroupSession::new(id(1), state.clone(), IdentityCodec, links.next().unwrap()).unwrap();
    let mut b = GroupSession::new(id(2), state, IdentityCodec, links.next().unwrap()).unwrap();

    a.send(b"one").unwrap();
    let (from, frame) = b.transport_mut().receive_direct().unwrap();
    assert_eq!(from, id(1));
    let first = b.receive_frame(from, &frame).unwrap();
    assert_eq!(first.seq, 1);

    assert!(matches!(
        b.receive_frame(from, &frame),
        Err(GroupError::Replay {
            sender,
            seq: 1,
            last_seen: 1
        }) if sender == id(1)
    ));

    a.send(b"two").unwrap();
    assert_eq!(b.receive().unwrap().unwrap().payload, b"two");
    assert!(matches!(
        b.receive_frame(from, &frame),
        Err(GroupError::Replay { last_seen: 2, .. })
    ));
}

#[test]
fn oversized_payloads_are_rejected_on_send_and_receive() {
    let policy = GroupPolicy {
        max_members: 4,
        max_payload_bytes: 8,
    };
    let state = group_with(policy, &[1, 2]);
    let mut links = mesh(&[1, 2]).into_iter();
    let mut a =
        GroupSession::new(id(1), state.clone(), IdentityCodec, links.next().unwrap()).unwrap();
    let mut b = GroupSession::new(id(2), state, IdentityCodec, links.next().unwrap()).unwrap();

    // Send side: rejected before a sequence is consumed.
    assert!(matches!(
        a.send(&[0u8; 9]),
        Err(GroupError::PayloadTooLarge { len: 9, max: 8 })
    ));
    assert_eq!(a.next_sequence(), Some(1));

    // Receive side: the envelope is structurally valid, but the decrypted
    // plaintext exceeds the group policy.
    let frame = GroupEnvelope::new(group_id(), Epoch::new(1), id(1), 1, vec![0u8; 9])
        .unwrap()
        .encode();
    assert!(matches!(
        b.receive_frame(id(1), &frame),
        Err(GroupError::PayloadTooLarge { len: 9, max: 8 })
    ));
    assert_eq!(b.state().last_accepted_sequence(id(1)), Some(0));

    // The same sequence is still usable with an in-policy payload.
    a.send(&[0u8; 8]).unwrap();
    assert_eq!(b.receive().unwrap().unwrap().payload, vec![0u8; 8]);
    assert_eq!(b.state().last_accepted_sequence(id(1)), Some(1));
}

#[test]
fn cipher_failure_does_not_consume_sequence() {
    let state = group_with(GroupPolicy::DEFAULT, &[1, 2]);
    let mut links = mesh(&[1, 2]).into_iter();
    let mut a = GroupSession::new(
        id(1),
        state.clone(),
        UnavailableCipher,
        links.next().unwrap(),
    )
    .unwrap();
    let mut b = GroupSession::new(id(2), state, SelectiveCodec, links.next().unwrap()).unwrap();

    // No cipher at all: the session refuses to produce a frame.
    assert_eq!(
        a.send(b"anything").unwrap_err(),
        GroupError::CipherUnavailable
    );
    assert_eq!(a.next_sequence(), Some(1));

    // A rejecting cipher leaves the replay high-water mark untouched.
    let bad = GroupEnvelope::new(group_id(), Epoch::new(1), id(1), 1, b"bad".to_vec())
        .unwrap()
        .encode();
    assert!(matches!(
        b.receive_frame(id(1), &bad),
        Err(GroupError::CipherRejected { .. })
    ));
    assert_eq!(b.state().last_accepted_sequence(id(1)), Some(0));

    let good = GroupEnvelope::new(group_id(), Epoch::new(1), id(1), 1, b"good".to_vec())
        .unwrap()
        .encode();
    let received = b.receive_frame(id(1), &good).unwrap();
    assert_eq!(received.payload, b"good");
    assert_eq!(b.state().last_accepted_sequence(id(1)), Some(1));
}

#[test]
fn unreachable_member_returns_typed_transport_error() {
    let state = group_with(GroupPolicy::DEFAULT, &[1, 2]);
    let (a_link, mut b_link) = InMemoryDirectTransport::connect(id(1), id(2)).unwrap();
    b_link.close();
    let mut a = GroupSession::new(id(1), state, IdentityCodec, a_link).unwrap();

    match a.send(b"nobody home") {
        Err(GroupError::TransportFailed { peer, detail }) => {
            assert_eq!(peer, id(2));
            assert!(!detail.is_empty());
        }
        other => panic!("expected a transport failure, got {other:?}"),
    }

    // Nothing was queued for the unreachable member.
    assert!(b_link.receive_direct().is_none());
    // The caller owns the retry; the consumed sequence is not reused.
    assert_eq!(a.next_sequence(), Some(2));
}

#[test]
fn concurrent_epoch_change_cannot_be_overwritten_by_stale_envelope() {
    let base = group_with(GroupPolicy::DEFAULT, &[1, 2]);
    let mut advanced = base.clone();
    advanced.remove_member(Epoch::new(1), id(2)).unwrap();
    advanced.commit(Epoch::new(1)).unwrap();

    let mut links = mesh(&[1, 2]).into_iter();
    let mut a = GroupSession::new(id(1), advanced, IdentityCodec, links.next().unwrap()).unwrap();
    let mut b = GroupSession::new(id(2), base, IdentityCodec, links.next().unwrap()).unwrap();

    b.send(b"built on the old epoch").unwrap();
    assert!(matches!(
        a.receive(),
        Err(GroupError::EpochMismatch { current, received })
            if current == Epoch::new(2) && received == Epoch::new(1)
    ));

    // The newer replica is unchanged: the stale frame cannot roll it back.
    assert_eq!(a.epoch(), Epoch::new(2));
    assert!(!a.state().is_member(id(2)));
    assert_eq!(b.epoch(), Epoch::new(1));
}

#[test]
fn transport_failure_leaves_membership_epoch_and_replay_unchanged() {
    let state = group_with(GroupPolicy::DEFAULT, &[1, 2]);
    let (a_link, mut b_link) = InMemoryDirectTransport::connect(id(1), id(2)).unwrap();
    b_link.close();
    let mut a = GroupSession::new(id(1), state, IdentityCodec, a_link).unwrap();
    let epoch = a.epoch();
    let members: Vec<MemberId> = a.state().members().map(|(member, _)| *member).collect();
    let last_seq = a.state().last_accepted_sequence(id(1));

    assert!(matches!(
        a.send(b"nobody home"),
        Err(GroupError::TransportFailed { peer, .. }) if peer == id(2)
    ));

    assert_eq!(a.epoch(), epoch);
    assert_eq!(
        a.state()
            .members()
            .map(|(member, _)| *member)
            .collect::<Vec<_>>(),
        members
    );
    assert_eq!(a.state().last_accepted_sequence(id(1)), last_seq);
    assert!(b_link.receive_direct().is_none());
}

#[test]
fn cipher_failure_leaves_state_and_sequence_unchanged() {
    let state = group_with(GroupPolicy::DEFAULT, &[1, 2]);
    let (a_link, _b_link) = InMemoryDirectTransport::connect(id(1), id(2)).unwrap();
    let mut a = GroupSession::new(id(1), state, UnavailableCipher, a_link).unwrap();
    let epoch = a.epoch();
    let members: Vec<MemberId> = a.state().members().map(|(member, _)| *member).collect();

    assert_eq!(
        a.send(b"secret").unwrap_err(),
        GroupError::CipherUnavailable
    );
    assert_eq!(a.next_sequence(), Some(1));
    assert_eq!(a.epoch(), epoch);
    assert_eq!(
        a.state()
            .members()
            .map(|(member, _)| *member)
            .collect::<Vec<_>>(),
        members
    );
}

//! Fail-closed cipher boundary.
//!
//! [`UnavailableCipher`] is the only cipher in the crate outside tests. It
//! refuses every operation, so a session can be assembled before OpenMLS is
//! integrated but can never send plaintext. No group encryption exists yet.

use vecspear_group::{
    Epoch, GroupCredential, GroupEnvelope, GroupError, GroupId, GroupPolicy, GroupSession,
    GroupState, GroupTransport, InMemoryDirectTransport, MemberId, UnavailableCipher, GROUP_ID_LEN,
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
        .expect("a key-derived credential is valid")
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let group_id = GroupId::from_bytes([0x42; GROUP_ID_LEN]);
    let mut state = GroupState::create(group_id, GroupPolicy::DEFAULT, cred(1))?;
    state.invite(state.epoch(), cred(2))?;
    state.commit(state.epoch())?;

    let (a_link, b_link) = InMemoryDirectTransport::connect(id(1), id(2))?;
    let mut a = GroupSession::new(id(1), state.clone(), UnavailableCipher, a_link)?;
    let mut b = GroupSession::new(id(2), state, UnavailableCipher, b_link)?;

    // Sending is refused before any frame exists or any sequence is consumed.
    match a.send(b"must not leak") {
        Err(GroupError::CipherUnavailable) => println!("send refused: cipher unavailable"),
        other => return Err(format!("expected CipherUnavailable, got {other:?}").into()),
    }
    println!("sequence after the failed send: {:?}", a.next_sequence());
    println!(
        "frames queued for b: {}",
        usize::from(b.transport_mut().receive_direct().is_some())
    );

    // A structurally valid frame is still refused, and replay state does not move.
    let frame = GroupEnvelope::new(group_id, Epoch::new(1), id(1), 1, b"opaque".to_vec())?.encode();
    match b.receive_frame(id(1), &frame) {
        Err(GroupError::CipherUnavailable) => println!("receive refused: cipher unavailable"),
        other => return Err(format!("expected CipherUnavailable, got {other:?}").into()),
    }
    println!(
        "b's replay high-water mark for a: {:?}",
        b.state().last_accepted_sequence(id(1))
    );

    Ok(())
}

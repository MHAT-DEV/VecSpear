//! Three-member membership flow over direct in-memory links.
//!
//! This example exercises membership state and direct-only delivery. It is
//! **not** encryption: payloads travel as plaintext frames and the cipher
//! boundary is not used. See `unavailable_cipher` for the fail-closed session
//! behavior.

use vecspear_group::{
    Epoch, GroupCredential, GroupError, GroupId, GroupMessage, GroupPolicy, GroupState,
    GroupTransport, InMemoryDirectTransport, InMemoryTransportError, MemberId, Proposal,
    GROUP_ID_LEN,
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
    let mut authority = GroupState::create(group_id, GroupPolicy::DEFAULT, cred(1))?;
    println!(
        "created: epoch {} members {}",
        authority.epoch(),
        authority.member_count()
    );

    // Proposals carry the epoch and creator they were built for.
    let epoch = authority.epoch();
    authority.propose(Proposal::invite(id(1), epoch, cred(2)))?;
    authority.propose(Proposal::join(id(3), epoch, cred(3)))?;
    let summary = authority.commit(epoch)?;
    println!(
        "committed: epoch {} -> {}, added {:?}",
        summary.previous_epoch, summary.new_epoch, summary.added
    );

    // Every member holds a replica of the same epoch.
    let mut replica_b = authority.clone();
    let mut replica_c = authority.clone();

    // One endpoint per member, each directly linked to the others.
    let mut links = InMemoryDirectTransport::mesh(&[id(1), id(2), id(3)])?.into_iter();
    let mut a_side = links.next().ok_or("missing endpoint for a")?;
    let mut b_side = links.next().ok_or("missing endpoint for b")?;
    let mut c_side = links.next().ok_or("missing endpoint for c")?;

    let payload = b"hello from a";
    for peer in [id(2), id(3)] {
        a_side.send_direct(peer, payload)?;
    }
    let (from_b, frame_b) = b_side.receive_direct().ok_or("missing frame for b")?;
    let (from_c, frame_c) = c_side.receive_direct().ok_or("missing frame for c")?;
    let received_b = replica_b.receive(GroupMessage::new(
        group_id,
        replica_b.epoch(),
        from_b,
        1,
        frame_b,
    )?)?;
    let received_c = replica_c.receive(GroupMessage::new(
        group_id,
        replica_c.epoch(),
        from_c,
        1,
        frame_c,
    )?)?;
    println!(
        "delivered: b accepted {} bytes from {}, c accepted {} bytes from {}",
        received_b.payload.len(),
        received_b.sender,
        received_c.payload.len(),
        received_c.sender
    );

    // A proposal built at epoch 1 is rejected after the epoch advances.
    let stale = Proposal::remove(id(1), authority.epoch(), id(3));
    authority.remove_member(authority.epoch(), id(3))?;
    let summary = authority.commit(Epoch::new(1))?;
    println!(
        "removed: epoch {} -> {}",
        summary.previous_epoch, summary.new_epoch
    );
    match authority.propose(stale) {
        Err(GroupError::StaleEpoch { expected, current }) => {
            println!("stale proposal rejected: expected {expected}, current {current}");
        }
        other => return Err(format!("expected StaleEpoch, got {other:?}").into()),
    }

    // A frame from the removed member's old replica is rejected for the epoch.
    c_side.send_direct(id(2), b"still here?")?;
    let (from_c, frame_c) = b_side.receive_direct().ok_or("missing frame from c")?;
    let stale_message = GroupMessage::new(group_id, replica_c.epoch(), from_c, 2, frame_c)?;
    match authority.receive(stale_message) {
        Err(GroupError::EpochMismatch { current, received }) => {
            println!("stale member frame rejected: current {current}, received {received}");
        }
        other => return Err(format!("expected EpochMismatch, got {other:?}").into()),
    }

    // An offline member is never queued for: the send fails and b gets nothing.
    a_side.close();
    match a_side.send_direct(id(2), b"offline") {
        Err(InMemoryTransportError::NotConnected) => println!("offline send refused"),
        other => return Err(format!("expected NotConnected, got {other:?}").into()),
    }
    println!(
        "frames queued for b after the failed send: {}",
        usize::from(b_side.receive_direct().is_some())
    );

    Ok(())
}

//! Security regressions for punch protocol v2 and the ticket replay policy.
//!
//! Loopback only: these tests prove local state-machine behavior, not NAT
//! behavior. Every scenario is ordered by a datagram or a task handshake, not
//! by a wall-clock race.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::punch::{
    punch, PunchConfig, PunchError, PunchPacket, COOKIE_LEN, INVOCATION_LEN, KIND_ACK, KIND_DONE,
    KIND_DONE_ACK, KIND_PROBE,
};
use vecspear_connectivity::ticket::{ReplayConfig, ReplayError, Ticket, TicketReplayCache};
use vecspear_identity::DeviceKey;

const NOW: u64 = 1_000_000;

fn config(timeout: Duration, interval: Duration, max: u32) -> PunchConfig {
    PunchConfig {
        timeout,
        probe_interval: interval,
        max_probes_per_candidate: max,
    }
}

fn packet(
    kind: u8,
    sender_inv: [u8; INVOCATION_LEN],
    peer_inv: [u8; INVOCATION_LEN],
    seq: u32,
) -> PunchPacket {
    PunchPacket {
        kind,
        sender_inv,
        peer_inv,
        seq,
    }
}

async fn recv_packet(socket: &UdpSocket, cookie: &[u8; COOKIE_LEN]) -> (PunchPacket, SocketAddr) {
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        if let Some(packet) = PunchPacket::decode(&buf[..len], cookie) {
            return (packet, from);
        }
    }
}

async fn recv_kind(
    socket: &UdpSocket,
    cookie: &[u8; COOKIE_LEN],
    kind: u8,
) -> (PunchPacket, SocketAddr) {
    loop {
        let (packet, from) = recv_packet(socket, cookie).await;
        if packet.kind == kind {
            return (packet, from);
        }
    }
}

// ---------------------------------------------------------------------------
// Punch v2 completion checks
// ---------------------------------------------------------------------------

/// A reflected copy of our own ack is not evidence of a peer.
#[tokio::test]
async fn reflected_ack_with_our_own_invocation_is_rejected() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [0x31u8; COOKIE_LEN];

    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        // Echo the probe sender as both acker and target: a reflected packet.
        let reflected = packet(KIND_ACK, probe.sender_inv, probe.sender_inv, probe.seq);
        let bytes = reflected.encode(&cookie);
        for _ in 0..4 {
            let _ = peer.send_to(&bytes, from).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    let err = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_millis(300), Duration::from_millis(20), 20),
    )
    .await
    .unwrap_err();
    responder.abort();
    match err {
        PunchError::TimedOut { acks_received, .. } => assert_eq!(acks_received, 0),
        other => panic!("expected timeout, got {other:?}"),
    }
}

/// `DONE` from a source that never sent a valid probe is rejected even when it
/// echoes the right invocation and sequence.
#[tokio::test]
async fn done_from_a_source_that_never_probed_is_rejected() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [0x32u8; COOKIE_LEN];

    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        // The peer never probed the punch, so its source is not in
        // `probe_sources`.
        let done = packet(
            KIND_DONE,
            [0x41u8; INVOCATION_LEN],
            probe.sender_inv,
            probe.seq,
        );
        let _ = peer.send_to(&done.encode(&cookie), from).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    let err = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_millis(300), Duration::from_millis(20), 20),
    )
    .await
    .unwrap_err();
    responder.abort();
    match err {
        PunchError::TimedOut { done_received, .. } => assert_eq!(done_received, 0),
        other => panic!("expected timeout, got {other:?}"),
    }
}

/// `DONE` must echo a probe sequence this side actually answered.
#[tokio::test]
async fn done_with_a_sequence_this_side_never_answered_is_rejected() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [0x33u8; COOKIE_LEN];
    let peer_inv = [0x42u8; INVOCATION_LEN];

    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        // Send one probe so the punch answers sequence 1 and remembers us.
        let own = packet(KIND_PROBE, peer_inv, [0u8; INVOCATION_LEN], 1);
        let _ = peer.send_to(&own.encode(&cookie), from).await;
        let (ack, _) = recv_kind(&peer, &cookie, KIND_ACK).await;
        assert_eq!(ack.peer_inv, peer_inv);
        assert_eq!(ack.seq, 1);
        assert_eq!(ack.sender_inv, probe.sender_inv);
        // Sequence 2 was never answered.
        let done = packet(KIND_DONE, peer_inv, ack.sender_inv, 2);
        let _ = peer.send_to(&done.encode(&cookie), from).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    });

    let err = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_millis(300), Duration::from_millis(20), 20),
    )
    .await
    .unwrap_err();
    responder.abort();
    match err {
        PunchError::TimedOut { done_received, .. } => assert_eq!(done_received, 0),
        other => panic!("expected timeout, got {other:?}"),
    }
}

/// `DONE_ACK` must match the winner's source, invocation and sequence exactly.
#[tokio::test]
async fn done_ack_must_match_the_winner_exactly() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [0x34u8; COOKIE_LEN];
    let peer_inv = [0x43u8; INVOCATION_LEN];

    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        let ack = packet(KIND_ACK, peer_inv, probe.sender_inv, probe.seq);
        let _ = peer.send_to(&ack.encode(&cookie), from).await;
        // Receiving DONE proves the punch accepted the ack and set the winner.
        let _ = recv_kind(&peer, &cookie, KIND_DONE).await;
        // Same fields but a different source.
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let wrong_source = packet(KIND_DONE_ACK, peer_inv, probe.sender_inv, probe.seq);
        let _ = other.send_to(&wrong_source.encode(&cookie), from).await;
        // Right source, wrong sequence.
        let wrong_seq = packet(
            KIND_DONE_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq.wrapping_add(1),
        );
        let _ = peer.send_to(&wrong_seq.encode(&cookie), from).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    });

    let result = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_secs(1), Duration::from_millis(20), 50),
    )
    .await
    .unwrap();
    responder.abort();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.done_acks_received, 0);
}

// ---------------------------------------------------------------------------
// Punch v2 residual exposure
// ---------------------------------------------------------------------------

/// Any source that knows the cookie gets an ack for its probe, and that ack
/// discloses the punch invocation. With the invocation and a sent sequence,
/// the same unlisted source can win the punch and redirect the QUIC dial.
///
/// This pins the accepted denial of service from ADR 0007 and
/// `docs/security-model.md`: identity authentication rejects the impostor, but
/// the legitimate pairing attempt is consumed.
#[tokio::test]
async fn unlisted_source_can_learn_the_invocation_and_win() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let cookie = [0x35u8; COOKIE_LEN];
    let targets = [target_addr];
    let task = tokio::spawn(async move {
        punch(
            &punch_socket,
            &targets,
            cookie,
            &config(Duration::from_secs(1), Duration::from_millis(20), 50),
        )
        .await
    });

    // Not a punch target, but it knows the cookie.
    let source = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let source_addr = source.local_addr().unwrap();
    let source_inv = [0x44u8; INVOCATION_LEN];
    let probe = packet(KIND_PROBE, source_inv, [0u8; INVOCATION_LEN], 1);
    source
        .send_to(&probe.encode(&cookie), punch_addr)
        .await
        .unwrap();

    let (ack, _) = tokio::time::timeout(
        Duration::from_millis(500),
        recv_kind(&source, &cookie, KIND_ACK),
    )
    .await
    .expect("an unlisted source is answered");
    assert_eq!(ack.peer_inv, source_inv);
    assert_eq!(ack.seq, 1);
    assert_ne!(ack.sender_inv, [0u8; INVOCATION_LEN]);

    // The ack disclosed the invocation; sequence 1 was sent. The first ack
    // wins even though this source is not a peer candidate.
    let spoofed = packet(KIND_ACK, source_inv, ack.sender_inv, 1);
    source
        .send_to(&spoofed.encode(&cookie), punch_addr)
        .await
        .unwrap();

    let result = task.await.unwrap().unwrap();
    assert_eq!(result.peer_addr, source_addr);
}

/// A source that probes can complete this side with `DONE` alone, without the
/// punch ever accepting an ack from it. The echoed sequence is the prober's
/// own, which it knows without receiving the ack, so `DONE` proves only that
/// the datagram arrived; an active cookie holder can consume the attempt the
/// same way a redirected ack does.
#[tokio::test]
async fn probe_then_done_can_redirect_the_punch() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let cookie = [0x38u8; COOKIE_LEN];
    let targets = [target_addr];
    let task = tokio::spawn(async move {
        punch(
            &punch_socket,
            &targets,
            cookie,
            &config(Duration::from_secs(1), Duration::from_millis(20), 50),
        )
        .await
    });

    let source = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let source_addr = source.local_addr().unwrap();
    let source_inv = [0x47u8; INVOCATION_LEN];
    let probe = packet(KIND_PROBE, source_inv, [0u8; INVOCATION_LEN], 1);
    source
        .send_to(&probe.encode(&cookie), punch_addr)
        .await
        .unwrap();
    let (ack, _) = recv_kind(&source, &cookie, KIND_ACK).await;
    // No ack handshake is needed: DONE echoes the prober's own sequence.
    let done = packet(KIND_DONE, source_inv, ack.sender_inv, ack.seq);
    source
        .send_to(&done.encode(&cookie), punch_addr)
        .await
        .unwrap();

    let result = task.await.unwrap().unwrap();
    assert_eq!(result.peer_addr, source_addr);
    assert_eq!(result.done_received, 1);
}

/// One probe produces exactly one ack. A second probe's ack must be the next
/// datagram, not a duplicate of the first.
#[tokio::test]
async fn each_probe_is_answered_once() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let cookie = [0x39u8; COOKIE_LEN];
    let task = tokio::spawn(async move {
        punch(
            &punch_socket,
            &[target_addr],
            cookie,
            &config(Duration::from_millis(500), Duration::from_millis(20), 50),
        )
        .await
    });

    let source = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let source_inv = [0x48u8; INVOCATION_LEN];
    for seq in 1..=2u32 {
        let probe = packet(KIND_PROBE, source_inv, [0u8; INVOCATION_LEN], seq);
        source
            .send_to(&probe.encode(&cookie), punch_addr)
            .await
            .unwrap();
        let (ack, _) = recv_kind(&source, &cookie, KIND_ACK).await;
        assert_eq!(ack.seq, seq, "one ack per probe, in order");
    }
    task.abort();
}

/// The eight-entry source set is bounded and evicts oldest-first, so a flood of
/// valid probes can push the legitimate `DONE` sender out.
#[tokio::test]
async fn probe_flood_evicts_the_legitimate_done_source() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let target = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let cookie = [0x36u8; COOKIE_LEN];
    let targets = [target_addr];
    let task = tokio::spawn(async move {
        punch(
            &punch_socket,
            &targets,
            cookie,
            &config(Duration::from_millis(600), Duration::from_millis(20), 50),
        )
        .await
    });

    // The legitimate completer probes first and learns the punch invocation.
    let legit = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let legit_inv = [0x45u8; INVOCATION_LEN];
    let legit_probe = packet(KIND_PROBE, legit_inv, [0u8; INVOCATION_LEN], 1);
    legit
        .send_to(&legit_probe.encode(&cookie), punch_addr)
        .await
        .unwrap();
    let (ack, _) = recv_kind(&legit, &cookie, KIND_ACK).await;

    // Eight more sources evict the oldest entry (the legitimate one). Each ack
    // is awaited, so the receive order is deterministic.
    let mut attackers = Vec::new();
    for i in 0..8u8 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let inv = [0x50 + i; INVOCATION_LEN];
        let probe = packet(KIND_PROBE, inv, [0u8; INVOCATION_LEN], 1);
        socket
            .send_to(&probe.encode(&cookie), punch_addr)
            .await
            .unwrap();
        let _ = recv_kind(&socket, &cookie, KIND_ACK).await;
        attackers.push(socket);
    }

    let done = packet(KIND_DONE, legit_inv, ack.sender_inv, ack.seq);
    legit
        .send_to(&done.encode(&cookie), punch_addr)
        .await
        .unwrap();

    let err = task.await.unwrap().unwrap_err();
    drop(attackers);
    match err {
        PunchError::TimedOut { done_received, .. } => assert_eq!(done_received, 0),
        other => panic!("expected timeout, got {other:?}"),
    }
}

/// A captured ack from an earlier invocation is byte-valid but cannot win the
/// next invocation on the same socket.
#[tokio::test]
async fn stale_ack_from_a_previous_invocation_cannot_win_the_next() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let first_peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let first_addr = first_peer.local_addr().unwrap();
    let cookie = [0x37u8; COOKIE_LEN];

    let first_responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&first_peer, &cookie, KIND_PROBE).await;
        let ack = packet(
            KIND_ACK,
            [0x46u8; INVOCATION_LEN],
            probe.sender_inv,
            probe.seq,
        );
        let bytes = ack.encode(&cookie);
        first_peer.send_to(&bytes, from).await.unwrap();
        // Keep the socket alive while the first punch drains.
        tokio::time::sleep(Duration::from_millis(200)).await;
        bytes
    });
    punch(
        &punch_socket,
        &[first_addr],
        cookie,
        &config(Duration::from_millis(500), Duration::from_millis(20), 50),
    )
    .await
    .unwrap();
    let stale_ack = first_responder.await.unwrap();

    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let replayer = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        // Wait for the second invocation's first probe, then replay.
        let _ = silent.recv_from(&mut buf).await.unwrap();
        silent.send_to(&stale_ack, punch_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
    });

    let err = punch(
        &punch_socket,
        &[silent_addr],
        cookie,
        &config(Duration::from_millis(300), Duration::from_millis(20), 20),
    )
    .await
    .unwrap_err();
    replayer.abort();
    match err {
        PunchError::TimedOut { acks_received, .. } => assert_eq!(acks_received, 0),
        other => panic!("expected timeout, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Ticket nonce
// ---------------------------------------------------------------------------

/// `Ticket::issue` accepts an all-zero nonce, and the replay key is
/// `DeviceId + nonce`, so two distinct tickets with that nonce alias.
#[test]
fn zero_ticket_nonce_is_accepted_and_aliases_distinct_tickets() {
    let key = DeviceKey::from_seed(&[7u8; 32]);
    let policy = CandidatePolicy::loopback_for_tests();
    let candidate = Candidate::host("127.0.0.1:9".parse().unwrap());
    let short = Ticket::issue(
        &key,
        vec![candidate],
        [0u8; 16],
        NOW,
        Duration::from_secs(60),
        &policy,
    )
    .unwrap();
    let long = Ticket::issue(
        &key,
        vec![candidate],
        [0u8; 16],
        NOW,
        Duration::from_secs(120),
        &policy,
    )
    .unwrap();
    assert_ne!(short, long, "different lifetimes make different tickets");
    let short = short.verify(&policy, NOW).unwrap();
    let long = long.verify(&policy, NOW).unwrap();

    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 4,
        max_in_flight: 4,
    })
    .unwrap();
    cache.begin(&short, NOW).unwrap().commit();
    assert_eq!(cache.begin(&long, NOW).unwrap_err(), ReplayError::Replayed);
}

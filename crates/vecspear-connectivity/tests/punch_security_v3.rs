//! Security regressions for authenticated punch v3.
//!
//! Loopback only: these tests prove local state-machine behavior, not NAT
//! behavior. Scenarios are ordered by datagrams or task handshakes, not by
//! wall-clock races.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;
use vecspear_connectivity::punch::{
    punch, punch_v3, PunchConfig, PunchError, PunchPacket, PunchTimeoutClass, PunchV3Packet,
    COOKIE_LEN, INVOCATION_LEN, KIND_ACK, KIND_DONE, KIND_DONE_ACK, KIND_PROBE, PACKET_LEN,
    PACKET_V3_LEN, PUNCH_MAGIC, PUNCH_V3_MAGIC,
};
use vecspear_identity::{DeviceKey, SignatureBytes};

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn config(timeout: Duration, interval: Duration, max: u32) -> PunchConfig {
    PunchConfig {
        timeout,
        probe_interval: interval,
        max_probes_per_candidate: max,
    }
}

async fn bind() -> (UdpSocket, SocketAddr) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = socket.local_addr().unwrap();
    (socket, addr)
}

/// Receive one structurally valid v3 datagram, returning it with its raw bytes.
async fn recv_v3(
    socket: &UdpSocket,
    cookie: &[u8; COOKIE_LEN],
) -> (PunchV3Packet, SocketAddr, Vec<u8>) {
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        if let Some(packet) = PunchV3Packet::parse(&buf[..len], cookie) {
            return (packet, from, buf[..len].to_vec());
        }
    }
}

async fn recv_v3_kind(
    socket: &UdpSocket,
    cookie: &[u8; COOKIE_LEN],
    kind: u8,
) -> (PunchV3Packet, SocketAddr) {
    loop {
        let (packet, from, _) = recv_v3(socket, cookie).await;
        if packet.kind == kind {
            return (packet, from);
        }
    }
}

fn zero_signature() -> SignatureBytes {
    SignatureBytes::from_bytes(&[0u8; 64])
}

// ---------------------------------------------------------------------------
// Wire format
// ---------------------------------------------------------------------------

#[test]
fn v3_packets_are_109_bytes_and_never_v2() {
    let cookie = [0x42u8; COOKIE_LEN];
    let signer = key(0x01);
    let bytes = PunchV3Packet::sign(
        KIND_ACK,
        [1u8; INVOCATION_LEN],
        [2u8; INVOCATION_LEN],
        9,
        &cookie,
        &signer,
    )
    .unwrap();
    assert_eq!(bytes.len(), PACKET_V3_LEN);
    assert_eq!(PACKET_V3_LEN, 109);
    assert_eq!(&bytes[..8], PUNCH_V3_MAGIC);

    // A v2 datagram is 45 bytes with a different magic; neither parser
    // accepts the other format.
    let v2 = PunchPacket {
        kind: KIND_PROBE,
        sender_inv: [3u8; INVOCATION_LEN],
        peer_inv: [0u8; INVOCATION_LEN],
        seq: 1,
    }
    .encode(&cookie);
    assert_eq!(v2.len(), PACKET_LEN);
    assert_eq!(&v2[..8], PUNCH_MAGIC);
    assert!(PunchV3Packet::parse(&v2, &cookie).is_none());
    assert!(PunchPacket::decode(&bytes, &cookie).is_none());
}

#[test]
fn malformed_lengths_are_rejected() {
    let cookie = [0x44u8; COOKIE_LEN];
    let bytes = PunchV3Packet::sign(
        KIND_PROBE,
        [1u8; INVOCATION_LEN],
        [0u8; INVOCATION_LEN],
        1,
        &cookie,
        &key(0x02),
    )
    .unwrap();

    assert!(PunchV3Packet::parse(&bytes[..45], &cookie).is_none());
    assert!(PunchV3Packet::parse(&bytes[..108], &cookie).is_none());
    let mut longer = [0u8; PACKET_V3_LEN + 1];
    longer[..PACKET_V3_LEN].copy_from_slice(&bytes);
    assert!(PunchV3Packet::parse(&longer, &cookie).is_none());
    assert!(PunchV3Packet::parse(&bytes, &cookie).is_some());
}

#[test]
fn modified_body_fields_are_rejected() {
    let cookie = [0x42u8; COOKIE_LEN];
    let signer = key(0x03);
    let public = signer.public_key();
    let bytes = PunchV3Packet::sign(
        KIND_ACK,
        [1u8; INVOCATION_LEN],
        [2u8; INVOCATION_LEN],
        9,
        &cookie,
        &signer,
    )
    .unwrap();

    assert!(
        PunchV3Packet::parse(&bytes, &[0x43u8; COOKIE_LEN]).is_none(),
        "cookie"
    );
    for (offset, label) in [
        (8usize, "cookie byte"),
        (24, "kind"),
        (25, "sender inv"),
        (33, "peer inv"),
        (41, "seq"),
    ] {
        let mut tampered = bytes;
        tampered[offset] ^= 0xff;
        let acceptable = PunchV3Packet::parse(&tampered, &cookie)
            .is_some_and(|packet| packet.verify(&cookie, public));
        assert!(!acceptable, "{label} modification was accepted");
    }

    // Wrong key: structurally fine, cryptographically rejected.
    let packet = PunchV3Packet::parse(&bytes, &cookie).unwrap();
    assert!(!packet.verify(&cookie, key(0x04).public_key()));
}

// ---------------------------------------------------------------------------
// Completed exchanges
// ---------------------------------------------------------------------------

#[tokio::test]
async fn signed_v3_exchange_completes_both_sides() {
    let (a, a_addr) = bind().await;
    let (b, b_addr) = bind().await;
    let a_key = key(0x10);
    let b_key = key(0x11);
    let cookie = [0x31u8; COOKIE_LEN];
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);

    let a_targets = [b_addr];
    let b_targets = [a_addr];
    let (ra, rb) = tokio::join!(
        punch_v3(&a, &a_targets, cookie, &a_key, b_key.public_key(), &cfg),
        punch_v3(&b, &b_targets, cookie, &b_key, a_key.public_key(), &cfg)
    );
    let ra = ra.unwrap();
    let rb = rb.unwrap();
    assert_eq!(ra.peer_addr, b_addr);
    assert_eq!(rb.peer_addr, a_addr);
    assert!(ra.verifies > 0 && rb.verifies > 0);
    assert_eq!(ra.signature_rejections, 0);
    assert_eq!(rb.signature_rejections, 0);
}

#[tokio::test]
async fn duplicate_and_reordered_v3_packets_are_idempotent() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x32u8; COOKIE_LEN];
    let punch_key = key(0x12);
    let peer_key = key(0x13);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x61u8; INVOCATION_LEN];

    let responder = tokio::spawn(async move {
        let (first, from, _) = recv_v3(&peer, &cookie).await;
        let (second, _, _) = recv_v3(&peer, &cookie).await;
        // Reordered: the newer ack arrives first and wins, the older one is
        // still counted, and a duplicate changes nothing.
        let ack_second = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            second.sender_inv,
            second.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        let ack_first = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            first.sender_inv,
            first.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        for _ in 0..2 {
            let _ = peer.send_to(&ack_second, from).await;
        }
        let _ = peer.send_to(&ack_first, from).await;

        let (done, from) = recv_v3_kind(&peer, &cookie, KIND_DONE).await;
        let done_ack = PunchV3Packet::sign(
            KIND_DONE_ACK,
            peer_inv,
            done.sender_inv,
            done.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        for _ in 0..2 {
            let _ = peer.send_to(&done_ack, from).await;
        }
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    responder.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert!(
        result.acks_received >= 3,
        "reordered and duplicate acks are counted: {}",
        result.acks_received
    );
    assert!(result.done_acks_received >= 1);
}

#[tokio::test]
async fn one_sided_done_loss_completes_via_retransmission() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x33u8; COOKIE_LEN];
    let punch_key = key(0x14);
    let peer_key = key(0x15);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x62u8; INVOCATION_LEN];

    let responder = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        let _ = peer.send_to(&ack, from).await;

        // Lose the first DONE burst (2 copies), answer the retransmission.
        let mut seen = 0u32;
        loop {
            let (done, from) = recv_v3_kind(&peer, &cookie, KIND_DONE).await;
            seen += 1;
            if seen <= 2 {
                continue;
            }
            let done_ack = PunchV3Packet::sign(
                KIND_DONE_ACK,
                peer_inv,
                done.sender_inv,
                done.seq,
                &cookie,
                &peer_key,
            )
            .unwrap();
            let _ = peer.send_to(&done_ack, from).await;
            break;
        }
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    responder.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert!(
        result.done_sent > 2,
        "a lost burst is retransmitted: {} done sent",
        result.done_sent
    );
    assert!(result.done_acks_received >= 1);
}

// ---------------------------------------------------------------------------
// Forged, replayed and wrong-source packets
// ---------------------------------------------------------------------------

#[tokio::test]
async fn forged_signature_cannot_win() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x41u8; COOKIE_LEN];
    let peer_key = key(0x21);
    let peer_public = peer_key.public_key();

    let responder = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let mut ack = PunchV3Packet::sign(
            KIND_ACK,
            [0x51u8; INVOCATION_LEN],
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        // Structurally perfect ack with a corrupted signature.
        ack[PACKET_V3_LEN - 1] ^= 0xff;
        for _ in 0..4 {
            let _ = peer.send_to(&ack, from).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    });

    let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 20);
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &key(0x22),
        peer_public,
        &cfg,
    )
    .await
    .unwrap_err();
    responder.abort();
    match err {
        PunchError::V3TimedOut {
            acks_received,
            signature_rejections,
            ..
        } => {
            assert_eq!(acks_received, 0);
            assert!(signature_rejections >= 1);
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn wrong_peer_identity_is_rejected() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x43u8; COOKIE_LEN];
    let peer_key = key(0x23);
    let foreign = key(0x24);

    let responder = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            [0x52u8; INVOCATION_LEN],
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        for _ in 0..4 {
            let _ = peer.send_to(&ack, from).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    });

    let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 20);
    // The punch expects `foreign`, but the peer signs with `peer_key`.
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &key(0x25),
        foreign.public_key(),
        &cfg,
    )
    .await
    .unwrap_err();
    responder.abort();
    match err {
        PunchError::V3TimedOut {
            acks_received,
            signature_rejections,
            ..
        } => {
            assert_eq!(acks_received, 0);
            assert!(signature_rejections >= 1);
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn cross_invocation_replay_is_rejected() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x45u8; COOKIE_LEN];
    let punch_key = key(0x26);
    let peer_key = key(0x27);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x53u8; INVOCATION_LEN];

    // First invocation: capture a validly signed ack.
    let capture = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&ack, from).await.unwrap();
        (peer, ack)
    });
    let first = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &config(Duration::from_millis(300), Duration::from_millis(20), 100),
    )
    .await;
    assert!(first.is_ok(), "the first invocation completes: {first:?}");
    let (peer, stale_ack) = capture.await.unwrap();

    // Second invocation: replay the stale ack. Its peer_inv is from the old
    // invocation, so it is rejected by a state check before any verify.
    let replay = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let (len, from) = peer.recv_from(&mut buf).await.unwrap();
            if PunchV3Packet::parse(&buf[..len], &cookie).is_some() {
                for _ in 0..4 {
                    let _ = peer.send_to(&stale_ack, from).await;
                }
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    });
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &config(Duration::from_millis(200), Duration::from_millis(20), 10),
    )
    .await
    .unwrap_err();
    replay.abort();
    match err {
        PunchError::V3TimedOut {
            acks_received,
            verifies,
            ..
        } => {
            assert_eq!(acks_received, 0);
            assert_eq!(verifies, 0, "a stale invocation costs no verify");
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn done_from_a_source_that_never_probed_is_rejected() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x46u8; COOKIE_LEN];
    let punch_key = key(0x28);
    let peer_key = key(0x29);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x54u8; INVOCATION_LEN];

    let responder = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        // Valid signature and the right target, but this source never sent a
        // probe, so there is no answered sequence to echo.
        let done = PunchV3Packet::sign(
            KIND_DONE,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        for _ in 0..4 {
            let _ = peer.send_to(&done, from).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    });

    let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 20);
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap_err();
    responder.abort();
    match err {
        PunchError::V3TimedOut {
            done_received,
            verifies,
            ..
        } => {
            assert_eq!(done_received, 0);
            assert_eq!(verifies, 0, "state checks run before the signature");
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn forged_probe_does_not_become_a_done_source() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x47u8; COOKIE_LEN];
    let punch_key = key(0x2a);
    let peer_key = key(0x2b);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x55u8; INVOCATION_LEN];

    let responder = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        // Cookie-valid, structurally valid probe with a garbage signature.
        let forged = PunchV3Packet {
            kind: KIND_PROBE,
            sender_inv: peer_inv,
            peer_inv: [0u8; INVOCATION_LEN],
            seq: 1,
            signature: zero_signature(),
        };
        let _ = peer.send_to(&forged.encode(&cookie), from).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        // The same source and sequence, but validly signed and targeted.
        let done =
            PunchV3Packet::sign(KIND_DONE, peer_inv, probe.sender_inv, 1, &cookie, &peer_key)
                .unwrap();
        for _ in 0..4 {
            let _ = peer.send_to(&done, from).await;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    });

    let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 20);
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap_err();
    responder.abort();
    match err {
        PunchError::V3TimedOut {
            done_received,
            signature_rejections,
            ..
        } => {
            assert_eq!(done_received, 0);
            assert!(signature_rejections >= 1);
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }
}

#[tokio::test]
async fn reflected_v3_probe_is_not_answered() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x48u8; COOKIE_LEN];
    let punch_key = key(0x2c);

    let responder = tokio::spawn(async move {
        let (_, from, bytes) = recv_v3(&peer, &cookie).await;
        // Reflect the punch's own probe back at it.
        let _ = peer.send_to(&bytes, from).await;
        let no_ack = timeout(
            Duration::from_millis(150),
            recv_v3_kind(&peer, &cookie, KIND_ACK),
        )
        .await;
        assert!(no_ack.is_err(), "a reflected probe was answered");
    });

    let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 20);
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        key(0x2d).public_key(),
        &cfg,
    )
    .await
    .unwrap_err();
    responder.await.unwrap();
    assert!(matches!(err, PunchError::V3TimedOut { .. }));
}

// ---------------------------------------------------------------------------
// Timeout, cancellation and V2 compatibility
// ---------------------------------------------------------------------------

#[tokio::test]
async fn v3_without_a_peer_times_out() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let punch_key = key(0x2e);
    let cfg = config(Duration::from_millis(200), Duration::from_millis(20), 100);
    let started = tokio::time::Instant::now();
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        [0x49u8; COOKIE_LEN],
        &punch_key,
        key(0x2f).public_key(),
        &cfg,
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(150), "{elapsed:?}");
    assert!(elapsed < Duration::from_millis(600), "{elapsed:?}");
    match err {
        PunchError::V3TimedOut {
            acks_received,
            done_received,
            done_acks_received,
            ..
        } => {
            assert_eq!(acks_received, 0);
            assert_eq!(done_received, 0);
            assert_eq!(done_acks_received, 0);
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }
    drop(peer);
}

#[tokio::test]
async fn dropping_the_punch_future_is_cancellation_safe() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let punch_key = key(0x30);
    let cfg = config(Duration::from_secs(5), Duration::from_millis(20), 1000);
    let outcome = timeout(
        Duration::from_millis(100),
        punch_v3(
            &punch_socket,
            &[peer_addr],
            [0x4au8; COOKIE_LEN],
            &punch_key,
            key(0x31).public_key(),
            &cfg,
        ),
    )
    .await;
    assert!(outcome.is_err(), "the future was dropped by the timeout");

    // The socket was not closed and nothing leaked a task or a panic.
    let (other, other_addr) = bind().await;
    punch_socket
        .send_to(b"still usable", other_addr)
        .await
        .unwrap();
    let mut buf = [0u8; 32];
    let (len, _) = other.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..len], b"still usable");
    drop(peer);
}

#[tokio::test]
async fn v2_still_works_and_a_v2_socket_cannot_satisfy_v3() {
    // V2/V2 is unchanged.
    let (a, a_addr) = bind().await;
    let (b, b_addr) = bind().await;
    let cookie = [0x71u8; COOKIE_LEN];
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let a_targets = [b_addr];
    let b_targets = [a_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &a_targets, cookie, &cfg),
        punch(&b, &b_targets, cookie, &cfg)
    );
    assert!(ra.is_ok() && rb.is_ok());

    // A V2 responder never satisfies a V3 punch: the formats never mix.
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let peer_key = key(0x32);
    let responder = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, from)) = peer.recv_from(&mut buf).await else {
                break;
            };
            if let Some(probe) = PunchPacket::decode(&buf[..len], &cookie) {
                if probe.kind == KIND_PROBE {
                    let ack = PunchPacket {
                        kind: KIND_ACK,
                        sender_inv: [0x81u8; INVOCATION_LEN],
                        peer_inv: probe.sender_inv,
                        seq: probe.seq,
                    };
                    let _ = peer.send_to(&ack.encode(&cookie), from).await;
                }
            }
        }
    });
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &key(0x33),
        peer_key.public_key(),
        &config(Duration::from_millis(200), Duration::from_millis(20), 10),
    )
    .await
    .unwrap_err();
    responder.abort();
    assert!(matches!(err, PunchError::V3TimedOut { .. }), "{err:?}");
}

// ---------------------------------------------------------------------------
// Fair verification scheduling
// ---------------------------------------------------------------------------

/// Documented total verify bound: `MAX_VERIFIES_PER_ROUND` (32) per interval
/// window, plus slack for the lazy refill.
fn verify_bound(cfg: &PunchConfig) -> u128 {
    let windows = cfg.timeout.as_millis() / cfg.probe_interval.as_millis() + 2;
    32 * windows
}

/// Count datagrams of `kind` until one full window passes with none.
async fn count_kind(
    socket: &UdpSocket,
    cookie: &[u8; COOKIE_LEN],
    kind: u8,
    window: Duration,
) -> u32 {
    let mut count = 0;
    while timeout(window, recv_v3_kind(socket, cookie, kind))
        .await
        .is_ok()
    {
        count += 1;
    }
    count
}

/// A cookie-aware probe flood cannot starve a valid ack.
///
/// 128 forged probe-shaped datagrams are queued before one genuine ack. The
/// probe allowance (16 per interval) cannot verify them all, but the control
/// reserve is untouched by probes, so the ack still wins.
#[tokio::test]
async fn probe_flood_cannot_starve_a_valid_ack() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let (attacker, _) = bind().await;
    let cookie = [0x4fu8; COOKIE_LEN];
    let punch_key = key(0x3c);
    let peer_key = key(0x3d);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x5au8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        for seq in 1..=128u32 {
            let forged = PunchV3Packet {
                kind: KIND_PROBE,
                sender_inv: [0x91u8; INVOCATION_LEN],
                peer_inv: [0u8; INVOCATION_LEN],
                seq,
                signature: zero_signature(),
            };
            attacker
                .send_to(&forged.encode(&cookie), from)
                .await
                .unwrap();
        }
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&ack, from).await.unwrap();
        // No DONE_ACK: the punch drains, which also drains the flood.
        peer
    });

    let cfg = config(Duration::from_secs(1), Duration::from_millis(200), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    let _peer = peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.acks_received, 1, "only the genuine ack was accepted");
    assert!(
        result.verify_budget_drops > 0,
        "the probe flood must exhaust the probe allowance"
    );
    assert_eq!(
        result.control_budget_drops, 0,
        "the control reserve must survive a probe flood"
    );
    assert!(
        u128::from(result.verifies) <= verify_bound(&cfg),
        "verifies {} exceeded the documented bound",
        result.verifies
    );
    assert_eq!(result.done_received, 0);
}

/// A cookie-aware probe flood cannot starve a valid completion.
///
/// The peer first proves the inbound direction with one genuine probe, then
/// 128 forged probes are queued, then the genuine `DONE`. The completion
/// reserve is untouched by probes, so `DONE` still completes.
#[tokio::test]
async fn probe_flood_cannot_starve_a_valid_done() {
    let (punch_socket, punch_addr) = bind().await;
    let (peer, peer_addr) = bind().await;
    let (attacker, _) = bind().await;
    let cookie = [0x50u8; COOKIE_LEN];
    let punch_key = key(0x3e);
    let peer_key = key(0x3f);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x5bu8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let probe = PunchV3Packet::sign(
            KIND_PROBE,
            peer_inv,
            [0u8; INVOCATION_LEN],
            1,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&probe, punch_addr).await.unwrap();
        let (ack, from) = recv_v3_kind(&peer, &cookie, KIND_ACK).await;
        for seq in 1..=128u32 {
            let forged = PunchV3Packet {
                kind: KIND_PROBE,
                sender_inv: [0x92u8; INVOCATION_LEN],
                peer_inv: [0u8; INVOCATION_LEN],
                seq,
                signature: zero_signature(),
            };
            attacker
                .send_to(&forged.encode(&cookie), from)
                .await
                .unwrap();
        }
        // Let the punch work through the queued flood first.
        tokio::time::sleep(Duration::from_millis(150)).await;
        let done = PunchV3Packet::sign(
            KIND_DONE,
            peer_inv,
            ack.sender_inv,
            ack.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&done, from).await.unwrap();
        peer
    });

    let cfg = config(Duration::from_secs(1), Duration::from_millis(200), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    let _peer = peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.done_received, 1, "the genuine DONE completed");
    assert!(
        result.verify_budget_drops > 0,
        "the probe flood must exhaust the probe allowance"
    );
    assert_eq!(result.control_budget_drops, 0);
    assert!(
        u128::from(result.verifies) <= verify_bound(&cfg),
        "verifies {} exceeded the documented bound",
        result.verifies
    );
}

/// Control-shaped garbage that passes the state checks is still bounded by the
/// control reserve, and exhausting that reserve is observable.
///
/// This is the residual starvation risk: forging these needs the live punch
/// invocation id and a source the punch answered, which an off-path attacker
/// does not have (an on-path attacker can drop traffic anyway).
#[tokio::test]
async fn control_reserve_exhaustion_is_counted() {
    let (punch_socket, punch_addr) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x51u8; COOKIE_LEN];
    let punch_key = key(0x40);
    let peer_key = key(0x41);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x5cu8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let probe = PunchV3Packet::sign(
            KIND_PROBE,
            peer_inv,
            [0u8; INVOCATION_LEN],
            1,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&probe, punch_addr).await.unwrap();
        let (ack, from) = recv_v3_kind(&peer, &cookie, KIND_ACK).await;
        // DONE-shaped, source and sequence valid, signature garbage.
        for _ in 0..128 {
            let forged = PunchV3Packet {
                kind: KIND_DONE,
                sender_inv: peer_inv,
                peer_inv: ack.sender_inv,
                seq: ack.seq,
                signature: zero_signature(),
            };
            peer.send_to(&forged.encode(&cookie), from).await.unwrap();
        }
        peer
    });

    let cfg = config(Duration::from_millis(500), Duration::from_millis(100), 100);
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap_err();
    let _peer = peer_task.await.unwrap();
    match err {
        PunchError::V3TimedOut {
            done_received,
            control_budget_drops,
            ..
        } => {
            assert_eq!(done_received, 0, "garbage signatures change no state");
            assert!(
                control_budget_drops > 0,
                "reserve exhaustion must be observable"
            );
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Amplification and retransmission bounds
// ---------------------------------------------------------------------------

/// One probe is answered once and one `DONE` is answered by exactly the burst.
#[tokio::test]
async fn amplification_ratios_are_bounded() {
    let (punch_socket, punch_addr) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x52u8; COOKIE_LEN];
    let punch_key = key(0x42);
    let peer_key = key(0x43);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x5du8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let probe = PunchV3Packet::sign(
            KIND_PROBE,
            peer_inv,
            [0u8; INVOCATION_LEN],
            1,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&probe, punch_addr).await.unwrap();
        let (ack, from) = recv_v3_kind(&peer, &cookie, KIND_ACK).await;
        assert_eq!(ack.seq, 1, "the ack echoes the probe sequence");
        assert_eq!(
            count_kind(&peer, &cookie, KIND_ACK, Duration::from_millis(150)).await,
            0,
            "probe->ack is 1.0"
        );
        let done = PunchV3Packet::sign(KIND_DONE, peer_inv, ack.sender_inv, 1, &cookie, &peer_key)
            .unwrap();
        peer.send_to(&done, from).await.unwrap();
        for copy in 0..2 {
            timeout(
                Duration::from_secs(1),
                recv_v3_kind(&peer, &cookie, KIND_DONE_ACK),
            )
            .await
            .unwrap_or_else(|_| panic!("done-ack copy {copy} missing"));
        }
        assert_eq!(
            count_kind(&peer, &cookie, KIND_DONE_ACK, Duration::from_millis(150)).await,
            0,
            "done->done-ack is 2.0"
        );
        peer
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    let _peer = peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.done_received, 1);
}

/// The first ack starts at most the documented `DONE` burst inside the drain.
#[tokio::test]
async fn first_ack_starts_a_bounded_done_burst() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x53u8; COOKIE_LEN];
    let punch_key = key(0x44);
    let peer_key = key(0x45);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x5eu8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&ack, from).await.unwrap();
        // No DONE_ACK: the punch drains three intervals. Count `DONE` copies.
        count_kind(&peer, &cookie, KIND_DONE, Duration::from_millis(400)).await
    });

    let cfg = config(Duration::from_secs(1), Duration::from_millis(100), 100);
    let started = tokio::time::Instant::now();
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();
    let dones = peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.done_acks_received, 0);
    // 2 initial copies plus 2 retransmissions of 2, all inside the
    // three-interval drain: first ack->done is at most 6.0.
    assert!((2..=6).contains(&dones), "first ack->done copies: {dones}");
    assert!(
        elapsed >= Duration::from_millis(250),
        "the bounded drain must not be skipped: {elapsed:?}"
    );
    assert!(elapsed < Duration::from_millis(800), "{elapsed:?}");
}

// ---------------------------------------------------------------------------
// Oversized datagrams
// ---------------------------------------------------------------------------

#[tokio::test]
async fn oversized_datagram_does_not_abort_v3() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x54u8; COOKIE_LEN];
    let punch_key = key(0x46);
    let peer_key = key(0x47);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x5fu8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        // Larger than the receive buffer: on Windows this is WSAEMSGSIZE.
        peer.send_to(&vec![0u8; 4096], from).await.unwrap();
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        for _ in 0..4 {
            let _ = peer.send_to(&ack, from).await;
        }
        let (done, from) = recv_v3_kind(&peer, &cookie, KIND_DONE).await;
        let done_ack = PunchV3Packet::sign(
            KIND_DONE_ACK,
            peer_inv,
            done.sender_inv,
            done.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&done_ack, from).await.unwrap();
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 10);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
}

// ---------------------------------------------------------------------------
// On-path delay and drop through a deterministic relay
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RelaySide {
    PunchToPeer,
    PeerToPunch,
}

#[derive(Clone, Copy, Debug)]
enum RelayStep {
    Forward,
    Drop,
    Delay(Duration),
}

/// Forward between `punch` and `peer`, deciding every datagram with `rule`.
///
/// The rule sees the direction and the decoded v3 kind (0 when the datagram is
/// not a valid v3 packet), so drops and delays are decided by datagram, not by
/// a wall-clock race.
fn spawn_v3_relay(
    relay: UdpSocket,
    punch_addr: SocketAddr,
    peer_addr: SocketAddr,
    cookie: [u8; COOKIE_LEN],
    mut rule: impl FnMut(RelaySide, u8) -> RelayStep + Send + 'static,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            let (side, dest) = if from == punch_addr {
                (RelaySide::PunchToPeer, peer_addr)
            } else if from == peer_addr {
                (RelaySide::PeerToPunch, punch_addr)
            } else {
                continue;
            };
            let kind = PunchV3Packet::parse(&buf[..len], &cookie)
                .map(|packet| packet.kind)
                .unwrap_or(0);
            match rule(side, kind) {
                RelayStep::Forward => {
                    let _ = relay.send_to(&buf[..len], dest).await;
                }
                RelayStep::Drop => {}
                RelayStep::Delay(delay) => {
                    tokio::time::sleep(delay).await;
                    let _ = relay.send_to(&buf[..len], dest).await;
                }
            }
        }
    })
}

/// Delaying every datagram still completes both sides.
#[tokio::test]
async fn on_path_delay_still_completes_v3() {
    let (a, a_addr) = bind().await;
    let (b, b_addr) = bind().await;
    let (relay, relay_addr) = bind().await;
    let cookie = [0x55u8; COOKIE_LEN];
    let relay_task = spawn_v3_relay(relay, a_addr, b_addr, cookie, |_, _| {
        RelayStep::Delay(Duration::from_millis(5))
    });

    let cfg = config(Duration::from_secs(3), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let a_key = key(0x48);
    let b_key = key(0x49);
    let (ra, rb) = tokio::join!(
        punch_v3(&a, &targets, cookie, &a_key, b_key.public_key(), &cfg),
        punch_v3(&b, &targets, cookie, &b_key, a_key.public_key(), &cfg)
    );
    relay_task.abort();
    assert_eq!(ra.unwrap().peer_addr, relay_addr);
    assert_eq!(rb.unwrap().peer_addr, relay_addr);
}

/// An on-path attacker can always drop acks and force a timeout.
///
/// Signatures prove who sent a datagram; they cannot make a dropped datagram
/// arrive. The result is the ordinary bounded timeout, never a false
/// completion.
#[tokio::test]
async fn on_path_ack_drop_is_a_bounded_timeout() {
    let (punch_socket, punch_addr) = bind().await;
    let (peer, peer_addr) = bind().await;
    let (relay, relay_addr) = bind().await;
    let cookie = [0x56u8; COOKIE_LEN];
    let relay_task = spawn_v3_relay(relay, punch_addr, peer_addr, cookie, |side, kind| {
        if side == RelaySide::PeerToPunch && kind == KIND_ACK {
            RelayStep::Drop
        } else {
            RelayStep::Forward
        }
    });
    let peer_key = key(0x4a);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x60u8; INVOCATION_LEN];
    let responder = tokio::spawn(async move {
        loop {
            let (packet, from, _) = recv_v3(&peer, &cookie).await;
            if packet.kind == KIND_PROBE {
                let ack = PunchV3Packet::sign(
                    KIND_ACK,
                    peer_inv,
                    packet.sender_inv,
                    packet.seq,
                    &cookie,
                    &peer_key,
                )
                .unwrap();
                let _ = peer.send_to(&ack, from).await;
            }
        }
    });

    let cfg = config(Duration::from_millis(400), Duration::from_millis(20), 100);
    let started = std::time::Instant::now();
    let err = punch_v3(
        &punch_socket,
        &[relay_addr],
        cookie,
        &key(0x4b),
        peer_public,
        &cfg,
    )
    .await
    .unwrap_err();
    let elapsed = started.elapsed();
    relay_task.abort();
    responder.abort();
    assert!(
        matches!(
            err,
            PunchError::V3TimedOut {
                acks_received: 0,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(elapsed >= Duration::from_millis(350), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

// ---------------------------------------------------------------------------
// Control-flood fairness and timeout classification
// ---------------------------------------------------------------------------

/// One source flooding control shapes cannot exhaust the whole reserve.
///
/// The attacker learns the live invocation and sequence from a probe and sends
/// 128 `ACK` shapes with garbage signatures. The per-source share stops it, so
/// the genuine ack from the peer still verifies and wins.
#[tokio::test]
async fn single_source_control_flood_cannot_starve_a_valid_ack() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let (attacker, _) = bind().await;
    let cookie = [0x57u8; COOKIE_LEN];
    let punch_key = key(0x50);
    let peer_key = key(0x51);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x70u8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        for _ in 0..128 {
            let forged = PunchV3Packet {
                kind: KIND_ACK,
                sender_inv: peer_inv,
                peer_inv: probe.sender_inv,
                seq: probe.seq,
                signature: zero_signature(),
            };
            attacker
                .send_to(&forged.encode(&cookie), from)
                .await
                .unwrap();
        }
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&ack, from).await.unwrap();
        // Keep the socket alive so DONE retransmissions have somewhere to go.
        peer
    });

    let cfg = config(Duration::from_secs(1), Duration::from_millis(100), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    let _peer = peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.acks_received, 1, "only the genuine ack was accepted");
    assert!(
        result.control_budget_drops > 0,
        "the single-source flood must hit its per-source share"
    );
    assert!(
        u128::from(result.verifies) <= verify_bound(&cfg),
        "verifies {} exceeded the documented bound",
        result.verifies
    );
}

/// One source flooding control shapes cannot starve a genuine `DONE`.
#[tokio::test]
async fn single_source_control_flood_cannot_starve_a_valid_done() {
    let (punch_socket, punch_addr) = bind().await;
    let (peer, peer_addr) = bind().await;
    let (attacker, _) = bind().await;
    let cookie = [0x58u8; COOKIE_LEN];
    let punch_key = key(0x52);
    let peer_key = key(0x53);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x71u8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        // Prove the inbound direction so the punch remembers this source.
        let probe = PunchV3Packet::sign(
            KIND_PROBE,
            peer_inv,
            [0u8; INVOCATION_LEN],
            1,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&probe, punch_addr).await.unwrap();
        let (ack, from) = recv_v3_kind(&peer, &cookie, KIND_ACK).await;
        for _ in 0..128 {
            let forged = PunchV3Packet {
                kind: KIND_ACK,
                sender_inv: peer_inv,
                peer_inv: ack.sender_inv,
                seq: ack.seq,
                signature: zero_signature(),
            };
            attacker
                .send_to(&forged.encode(&cookie), from)
                .await
                .unwrap();
        }
        let done = PunchV3Packet::sign(
            KIND_DONE,
            peer_inv,
            ack.sender_inv,
            ack.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&done, from).await.unwrap();
        peer
    });

    let cfg = config(Duration::from_secs(1), Duration::from_millis(100), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    let _peer = peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.done_received, 1, "the genuine DONE completed");
    assert!(result.control_budget_drops > 0);
}

/// Byte-identical control datagrams cost at most one verification per window.
///
/// Twenty copies of the same signed ack are applied (the winner is selected
/// once, the rest are counted idempotently) but verified once.
#[tokio::test]
async fn duplicate_control_packets_cost_one_verify_per_window() {
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let cookie = [0x59u8; COOKIE_LEN];
    let punch_key = key(0x54);
    let peer_key = key(0x55);
    let peer_public = peer_key.public_key();
    let peer_inv = [0x72u8; INVOCATION_LEN];

    let peer_task = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        for _ in 0..20 {
            peer.send_to(&ack, from).await.unwrap();
        }
        peer
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(500), 100);
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &cfg,
    )
    .await
    .unwrap();
    let _peer = peer_task.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(
        result.acks_received, 20,
        "duplicates are still applied idempotently"
    );
    assert_eq!(
        result.verifies, 1,
        "identical controls cost one verify per window"
    );
    assert_eq!(
        result.control_budget_drops, 0,
        "duplicates do not spend the per-source share"
    );
}

/// The timeout class follows the counters, and an accepted ack is a success.
#[tokio::test]
async fn timeout_classification_matches_counters() {
    let cookie = [0x5au8; COOKIE_LEN];
    let punch_key = key(0x56);
    let peer_public = key(0x57).public_key();
    let peer_inv = [0x73u8; INVOCATION_LEN];

    // 1. Nothing from the peer: NoResponse.
    let (punch_socket, _) = bind().await;
    let (silent, silent_addr) = bind().await;
    let err = punch_v3(
        &punch_socket,
        &[silent_addr],
        cookie,
        &punch_key,
        peer_public,
        &config(Duration::from_millis(200), Duration::from_millis(20), 100),
    )
    .await
    .unwrap_err();
    drop(silent);
    match err {
        PunchError::V3TimedOut {
            class,
            probes_received,
            acks_received,
            ..
        } => {
            assert_eq!(class, PunchTimeoutClass::NoResponse);
            assert_eq!(probes_received, 0);
            assert_eq!(acks_received, 0);
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }

    // 2. Peer probes arrive but no ack: ProbesSeenNoAck.
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let peer_task = tokio::spawn(async move {
        let peer_key = key(0x57);
        let (_, from, _) = recv_v3(&peer, &cookie).await;
        let own = PunchV3Packet::sign(
            KIND_PROBE,
            peer_inv,
            [0u8; INVOCATION_LEN],
            1,
            &cookie,
            &peer_key,
        )
        .unwrap();
        for _ in 0..4 {
            peer.send_to(&own, from).await.unwrap();
        }
        peer
    });
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &config(Duration::from_millis(300), Duration::from_millis(20), 100),
    )
    .await
    .unwrap_err();
    let _peer = peer_task.await.unwrap();
    match err {
        PunchError::V3TimedOut {
            class,
            probes_received,
            acks_received,
            ..
        } => {
            assert_eq!(class, PunchTimeoutClass::ProbesSeenNoAck);
            assert!(probes_received > 0);
            assert_eq!(acks_received, 0);
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }

    // 3. Datagrams that never verify: UnverifiedTraffic.
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let peer_task = tokio::spawn(async move {
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let forged = PunchV3Packet {
            kind: KIND_PROBE,
            sender_inv: peer_inv,
            peer_inv: [0u8; INVOCATION_LEN],
            seq: probe.seq,
            signature: zero_signature(),
        };
        for _ in 0..4 {
            peer.send_to(&forged.encode(&cookie), from).await.unwrap();
        }
        peer
    });
    let err = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &config(Duration::from_millis(200), Duration::from_millis(20), 100),
    )
    .await
    .unwrap_err();
    let _peer = peer_task.await.unwrap();
    match err {
        PunchError::V3TimedOut {
            class,
            probes_received,
            signature_rejections,
            ..
        } => {
            assert_eq!(class, PunchTimeoutClass::UnverifiedTraffic);
            assert_eq!(probes_received, 0);
            assert!(signature_rejections > 0);
        }
        other => panic!("expected v3 timeout, got {other:?}"),
    }

    // 4. An accepted ack ends in a successful drain result, never a timeout.
    let (punch_socket, _) = bind().await;
    let (peer, peer_addr) = bind().await;
    let peer_task = tokio::spawn(async move {
        let peer_key = key(0x57);
        let (probe, from, _) = recv_v3(&peer, &cookie).await;
        let ack = PunchV3Packet::sign(
            KIND_ACK,
            peer_inv,
            probe.sender_inv,
            probe.seq,
            &cookie,
            &peer_key,
        )
        .unwrap();
        peer.send_to(&ack, from).await.unwrap();
        peer
    });
    let result = punch_v3(
        &punch_socket,
        &[peer_addr],
        cookie,
        &punch_key,
        peer_public,
        &config(Duration::from_millis(500), Duration::from_millis(20), 100),
    )
    .await
    .unwrap();
    let _peer = peer_task.await.unwrap();
    assert_eq!(result.acks_received, 1);
    assert_eq!(
        result.done_acks_received, 0,
        "completion was lost but the path is proven"
    );
}

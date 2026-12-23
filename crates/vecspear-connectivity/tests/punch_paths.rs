//! Public-API regression tests for the UDP hole punch: loss, jitter, delay,
//! duplicate and dead targets, IPv6, oversized and malformed datagrams, the
//! wrong cookie and the deadline.
//!
//! All sockets are loopback. These tests prove state-machine resilience on a
//! local path only; they are not NAT evidence.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use vecspear_connectivity::punch::{
    punch, PunchConfig, PunchError, PunchPacket, COOKIE_LEN, KIND_ACK, KIND_PROBE, PACKET_LEN,
};

fn config(timeout: Duration, interval: Duration, max: u32) -> PunchConfig {
    PunchConfig {
        timeout,
        probe_interval: interval,
        max_probes_per_candidate: max,
    }
}

/// Build one punch v2 datagram.
fn packet(
    cookie: &[u8; COOKIE_LEN],
    kind: u8,
    sender_inv: [u8; 8],
    peer_inv: [u8; 8],
    seq: u32,
) -> [u8; PACKET_LEN] {
    PunchPacket {
        kind,
        sender_inv,
        peer_inv,
        seq,
    }
    .encode(cookie)
}

/// Wait for a specific packet kind, ignoring the others.
async fn recv_kind(
    socket: &UdpSocket,
    cookie: &[u8; COOKIE_LEN],
    kind: u8,
) -> (PunchPacket, SocketAddr) {
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        if let Some(packet) = PunchPacket::decode(&buf[..len], cookie) {
            if packet.kind == kind {
                return (packet, from);
            }
        }
    }
}

fn dead_loopback_addr() -> SocketAddr {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.local_addr().unwrap()
}

/// Keep answering probes from `socket` like one side of a punch. A full
/// second punch would stop acknowledging once it wins, which makes relay
/// tests racy.
fn spawn_acker(
    socket: UdpSocket,
    cookie: [u8; COOKIE_LEN],
    inv: [u8; 8],
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        loop {
            let Ok((len, from)) = socket.recv_from(&mut buf).await else {
                break;
            };
            if let Some(probe) = PunchPacket::decode(&buf[..len], &cookie) {
                if probe.kind == KIND_PROBE {
                    let ack = PunchPacket {
                        kind: KIND_ACK,
                        sender_inv: inv,
                        peer_inv: probe.sender_inv,
                        seq: probe.seq,
                    };
                    let _ = socket.send_to(&ack.encode(&cookie), from).await;
                }
            }
        }
    })
}

#[tokio::test]
async fn duplicate_and_dead_candidates_still_reach_live_peer() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b_addr = b.local_addr().unwrap();
    let dead = dead_loopback_addr();
    let cookie = [11u8; COOKIE_LEN];
    let acker = spawn_acker(b, cookie, [0x11u8; 8]);
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    // Duplicates are probed once and the dead target must not block the live
    // one.
    let targets = [dead, b_addr, dead, b_addr, b_addr];
    let result = punch(&a, &targets, cookie, &cfg).await.unwrap();
    acker.abort();
    assert_eq!(result.peer_addr, b_addr);
    assert!(result.probes_sent >= 1);
}

#[tokio::test]
async fn ipv6_loopback_punch_through() {
    let a = match UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await {
        Ok(socket) => socket,
        Err(_) => {
            eprintln!("IPv6 loopback unavailable; skipping");
            return;
        }
    };
    let b = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
    let b_addr = b.local_addr().unwrap();
    let cookie = [12u8; COOKIE_LEN];
    let acker = spawn_acker(b, cookie, [0x12u8; 8]);
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [b_addr];
    let result = punch(&a, &targets, cookie, &cfg).await.unwrap();
    acker.abort();
    assert_eq!(result.peer_addr, b_addr);
}

#[tokio::test]
async fn punch_survives_lossy_jittery_relay() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [13u8; COOKIE_LEN];
    let acker = spawn_acker(b, cookie, [0x13u8; 8]);
    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let mut seen = 0u32;
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            seen = seen.wrapping_add(1);
            // Deterministic one-in-three loss plus scheduling jitter.
            if seen.is_multiple_of(3) {
                continue;
            }
            let dest = if from == a_addr {
                b_addr
            } else if from == b_addr {
                a_addr
            } else {
                continue;
            };
            tokio::time::sleep(Duration::from_millis(2)).await;
            if relay.send_to(&buf[..len], dest).await.is_err() {
                break;
            }
        }
    });
    let cfg = config(Duration::from_secs(3), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let result = punch(&a, &targets, cookie, &cfg).await.unwrap();
    relay_task.abort();
    acker.abort();
    assert_eq!(result.peer_addr, relay_addr);
    assert!(result.probes_sent >= 1);
}

#[tokio::test]
async fn delayed_ack_and_duplicate_acks_succeed() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder_addr = responder.local_addr().unwrap();
    let cookie = [14u8; COOKIE_LEN];
    let responder_inv = [0x14u8; 8];
    let handle = tokio::spawn(async move {
        let (probe, from) = recv_kind(&responder, &cookie, KIND_PROBE).await;
        tokio::time::sleep(Duration::from_millis(80)).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: responder_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        let bytes = ack.encode(&cookie);
        for _ in 0..3 {
            let _ = responder.send_to(&bytes, from).await;
        }
    });
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let result = punch(&punch_socket, &[responder_addr], cookie, &cfg)
        .await
        .unwrap();
    assert_eq!(result.peer_addr, responder_addr);
    assert!(result.acks_received >= 1);
    handle.await.unwrap();
}

#[tokio::test]
async fn oversized_datagram_does_not_abort_punch() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let sender_addr = sender.local_addr().unwrap();
    let cookie = [15u8; COOKIE_LEN];
    // Larger than the punch receive buffer: WSAEMSGSIZE on Windows,
    // truncation elsewhere. Either way it must be ignored.
    sender.send_to(&[0u8; 4096], punch_addr).await.unwrap();
    let sender_inv = [0x15u8; 8];
    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&sender, &cookie, KIND_PROBE).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        sender.send_to(&ack.encode(&cookie), from).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 10);
    let result = punch(&punch_socket, &[sender_addr], cookie, &cfg)
        .await
        .unwrap();
    responder.abort();
    assert_eq!(result.peer_addr, sender_addr);
}

#[tokio::test]
async fn malformed_and_wrong_cookie_datagrams_are_ignored() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let sender_addr = sender.local_addr().unwrap();
    let cookie = [17u8; COOKIE_LEN];
    let sender_inv = [0x17u8; 8];
    let valid = packet(&cookie, KIND_PROBE, sender_inv, [0u8; 8], 1);

    // Structurally valid probe with the wrong cookie.
    let wrong_cookie = packet(&[18u8; COOKIE_LEN], KIND_PROBE, sender_inv, [0u8; 8], 1);
    sender.send_to(&wrong_cookie, punch_addr).await.unwrap();
    // Truncated and overlong datagrams.
    sender
        .send_to(&valid[..PACKET_LEN - 1], punch_addr)
        .await
        .unwrap();
    let mut overlong = vec![0u8; PACKET_LEN + 1];
    overlong[..PACKET_LEN].copy_from_slice(&valid);
    sender.send_to(&overlong, punch_addr).await.unwrap();
    // Corrupted magic, unknown kind, zero sender invocation, zero sequence.
    let mut bad_magic = valid;
    bad_magic[0] ^= 0xff;
    let mut bad_kind = valid;
    bad_kind[24] = 9;
    let mut zero_sender = valid;
    zero_sender[25..33].fill(0);
    let mut zero_seq = valid;
    zero_seq[41..45].fill(0);
    for bad in [bad_magic, bad_kind, zero_sender, zero_seq] {
        sender.send_to(&bad, punch_addr).await.unwrap();
    }

    // A real probe is still answered and the punch succeeds.
    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&sender, &cookie, KIND_PROBE).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        sender.send_to(&ack.encode(&cookie), from).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
    });
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let result = punch(&punch_socket, &[sender_addr], cookie, &cfg)
        .await
        .unwrap();
    responder.abort();
    assert_eq!(result.peer_addr, sender_addr);
}

#[tokio::test]
async fn deadline_cancels_punch_under_continuous_probes() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let flooder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let flooder_addr = flooder.local_addr().unwrap();
    let cookie = [16u8; COOKIE_LEN];
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let sent = Arc::new(AtomicU32::new(0));
    let sent_count = Arc::clone(&sent);
    let flood = tokio::spawn(async move {
        while !stop_flag.load(Ordering::Relaxed) {
            let probe = packet(&cookie, KIND_PROBE, [0x16u8; 8], [0u8; 8], 1);
            if flooder.send_to(&probe, punch_addr).await.is_err() {
                break;
            }
            sent_count.fetch_add(1, Ordering::Relaxed);
            tokio::task::yield_now().await;
        }
    });

    let timeout = Duration::from_millis(250);
    // A high probe budget so the deadline, not the budget, ends the punch.
    let cfg = config(timeout, Duration::from_millis(20), u32::MAX);
    let started = std::time::Instant::now();
    let err = punch(&punch_socket, &[flooder_addr], cookie, &cfg)
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    flood.await.unwrap();

    assert!(matches!(err, PunchError::TimedOut { .. }), "{err:?}");
    // A steady stream of probes must not extend the punch past its deadline.
    assert!(elapsed >= timeout, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    assert!(sent.load(Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn invalid_config_is_rejected() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let cookie = [0u8; COOKIE_LEN];
    for cfg in [
        config(Duration::ZERO, Duration::from_millis(10), 1),
        config(Duration::from_millis(10), Duration::ZERO, 1),
        config(Duration::from_millis(10), Duration::from_millis(20), 1),
        config(Duration::from_secs(1), Duration::from_millis(10), 0),
    ] {
        let err = punch(&socket, &[target], cookie, &cfg).await.unwrap_err();
        assert!(matches!(err, PunchError::BadConfig), "{err:?}");
    }
}

#[tokio::test]
async fn no_usable_targets_is_rejected() {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let cfg = config(Duration::from_millis(100), Duration::from_millis(10), 1);
    let target = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let err = punch(&socket, &[target], [0u8; COOKIE_LEN], &cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, PunchError::NoCandidates), "{err:?}");
}

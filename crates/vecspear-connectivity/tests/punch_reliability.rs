//! Punch reliability under deterministic, asymmetric loss.
//!
//! Every path is loopback and every drop or delay is decided by a counter, not
//! by a random number or a sleep race, so a failure points at the punch state
//! machine. These tests prove local behavior only; they are not NAT evidence.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::net::UdpSocket;
use vecspear_connectivity::punch::{
    punch, PunchConfig, PunchError, PunchPacket, COOKIE_LEN, KIND_ACK, KIND_DONE, KIND_DONE_ACK,
    KIND_PROBE,
};

fn config(timeout: Duration, interval: Duration, max: u32) -> PunchConfig {
    PunchConfig {
        timeout,
        probe_interval: interval,
        max_probes_per_candidate: max,
    }
}

/// Kind of a decodable punch datagram.
fn kind_of(datagram: &[u8], cookie: &[u8; COOKIE_LEN]) -> Option<u8> {
    PunchPacket::decode(datagram, cookie).map(|packet| packet.kind)
}

/// Receive the next decodable punch datagram.
async fn recv_packet(socket: &UdpSocket, cookie: &[u8; COOKIE_LEN]) -> (PunchPacket, SocketAddr) {
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf).await.unwrap();
        if let Some(packet) = PunchPacket::decode(&buf[..len], cookie) {
            return (packet, from);
        }
    }
}

/// Wait for a specific packet kind, ignoring the others.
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

fn dead_loopback_addr() -> SocketAddr {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.local_addr().unwrap()
}

/// Answer probes from `socket` until aborted, like a peer that never completes.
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

/// A clean path returns on the peer's `DONE_ACK`, not after a quiet interval.
///
/// The probe interval is 2 s, far longer than the test bound: without the
/// explicit completion the drain could not return in time.
#[tokio::test]
async fn peer_done_ack_ends_the_drain() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [37u8; COOKIE_LEN];
    let peer_inv = [0x37u8; 8];
    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        peer.send_to(&ack.encode(&cookie), from).await.unwrap();
        let (done, from) = recv_kind(&peer, &cookie, KIND_DONE).await;
        assert_eq!(done.peer_inv, peer_inv);
        let done_ack = PunchPacket {
            kind: KIND_DONE_ACK,
            sender_inv: peer_inv,
            peer_inv: done.sender_inv,
            seq: done.seq,
        };
        peer.send_to(&done_ack.encode(&cookie), from).await.unwrap();
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let cfg = config(Duration::from_secs(5), Duration::from_secs(2), 100);
    let result = tokio::time::timeout(
        Duration::from_millis(500),
        punch(&punch_socket, &[peer_addr], cookie, &cfg),
    )
    .await
    .expect("a proven DONE_ACK must end the drain before a 2 s quiet interval")
    .unwrap();
    responder.abort();
    assert_eq!(result.peer_addr, peer_addr);
    assert!(result.done_acks_received >= 1);
}

/// An ack alone is not completion: without `DONE_ACK` the punch keeps draining.
///
/// The punch has to keep waiting through the quiet interval; the test bound is
/// far shorter than the 2 s interval, so it observes the waiting state.
#[tokio::test]
async fn an_ack_without_done_ack_does_not_end_the_drain() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [38u8; COOKIE_LEN];
    let peer_inv = [0x38u8; 8];
    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        // One ack, then silence: the peer never acknowledges the DONE.
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        let _ = peer.send_to(&ack.encode(&cookie), from).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let cfg = config(Duration::from_secs(5), Duration::from_secs(2), 100);
    let result = tokio::time::timeout(
        Duration::from_millis(200),
        punch(&punch_socket, &[peer_addr], cookie, &cfg),
    )
    .await;
    responder.abort();
    assert!(result.is_err(), "drain ended without a DONE_ACK");
}

/// One-sided ack loss recovers because the successful side keeps answering.
///
/// The relay drops every ack from `a` until it has delivered one ack to `a`,
/// then drops two more. `a` succeeds on the delivered ack; its retransmitted
/// `DONE` reaches `b`, which completes without ever seeing an ack itself.
#[tokio::test]
async fn asymmetric_ack_loss_recovers_through_ack_drain() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [31u8; COOKIE_LEN];

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let mut armed = false;
        let mut dropped = 0u32;
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            let ack = kind_of(&buf[..len], &cookie) == Some(KIND_ACK);
            let dest = if from == a_addr {
                if ack {
                    let drop = if armed { dropped < 2 } else { true };
                    if drop {
                        if armed {
                            dropped += 1;
                        }
                        continue;
                    }
                }
                b_addr
            } else if from == b_addr {
                if ack {
                    armed = true;
                }
                a_addr
            } else {
                continue;
            };
            if relay.send_to(&buf[..len], dest).await.is_err() {
                break;
            }
        }
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    let ra = ra.expect("a has a working inbound path");
    let rb = rb.expect("b completes through a's drain acks");
    assert_eq!(ra.peer_addr, relay_addr);
    assert_eq!(rb.peer_addr, relay_addr);
    assert!(ra.acks_received >= 1);
    // `b` never received an ack (the relay dropped them all until `a` won);
    // its completion evidence is `a`'s explicit DONE.
    assert!(rb.done_received >= 1);
}

/// Complete one-way ack loss completes both sides through `DONE`.
///
/// `a` receives acks and completes; `b` never does because every ack from `a`
/// is dropped. But `a`'s `DONE` crosses the working direction and proves both
/// directions to `b`, so `b` completes too instead of timing out. The old
/// ack-count heuristic stranded `b`.
#[tokio::test]
async fn one_way_ack_loss_completes_both_sides_via_done() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [32u8; COOKIE_LEN];

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            if from == a_addr && kind_of(&buf[..len], &cookie) == Some(KIND_ACK) {
                continue;
            }
            let dest = if from == a_addr { b_addr } else { a_addr };
            if relay.send_to(&buf[..len], dest).await.is_err() {
                break;
            }
        }
    });

    let timeout = Duration::from_millis(400);
    let cfg = config(timeout, Duration::from_millis(20), 100);
    let started = std::time::Instant::now();
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    let elapsed = started.elapsed();
    relay_task.abort();

    assert_eq!(ra.expect("a's ack direction works").peer_addr, relay_addr);
    assert_eq!(rb.expect("DONE proves the path to b").peer_addr, relay_addr);
    assert!(
        elapsed < timeout + Duration::from_millis(250),
        "{elapsed:?}"
    );
}

/// Deterministic delay on every other datagram and loss on every fifth probe.
#[tokio::test]
async fn delayed_and_lossy_path_still_completes() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [33u8; COOKIE_LEN];

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let mut seen = 0u32;
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            seen = seen.wrapping_add(1);
            let probe = kind_of(&buf[..len], &cookie) == Some(KIND_PROBE);
            if probe && seen.is_multiple_of(5) {
                continue;
            }
            if seen.is_multiple_of(2) {
                tokio::time::sleep(Duration::from_millis(7)).await;
            }
            let dest = if from == a_addr {
                b_addr
            } else if from == b_addr {
                a_addr
            } else {
                continue;
            };
            if relay.send_to(&buf[..len], dest).await.is_err() {
                break;
            }
        }
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 200);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    assert_eq!(ra.unwrap().peer_addr, relay_addr);
    assert_eq!(rb.unwrap().peer_addr, relay_addr);
}

/// Duplicated acks do not change the winner and are idempotent.
#[tokio::test]
async fn duplicate_acks_are_idempotent() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [34u8; COOKIE_LEN];

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 64];
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            let dest = if from == a_addr {
                b_addr
            } else if from == b_addr {
                a_addr
            } else {
                continue;
            };
            if relay.send_to(&buf[..len], dest).await.is_err() {
                break;
            }
            if kind_of(&buf[..len], &cookie) == Some(KIND_ACK) {
                let _ = relay.send_to(&buf[..len], dest).await;
            }
        }
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    let ra = ra.unwrap();
    let rb = rb.unwrap();
    // The first ack wins and is never replaced by a duplicate.
    assert_eq!(ra.peer_addr, relay_addr);
    assert_eq!(rb.peer_addr, relay_addr);
    assert!(ra.acks_received >= 1);
    assert!(rb.acks_received >= 1);
}

/// Dead, duplicated and wrong-family candidates do not block the live one,
/// and a list with no usable target is a typed `NoCandidates`.
#[tokio::test]
async fn unusable_candidates_are_dropped_without_blocking() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b_addr = b.local_addr().unwrap();
    let cookie = [35u8; COOKIE_LEN];
    let acker = spawn_acker(b, cookie, [0x35u8; 8]);

    let dead = dead_loopback_addr();
    let wrong_family: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let result = punch(
        &a,
        &[wrong_family, dead, b_addr, dead, b_addr],
        cookie,
        &cfg,
    )
    .await
    .unwrap();
    acker.abort();
    assert_eq!(result.peer_addr, b_addr);

    // Nothing on this socket can reach a native IPv6 target.
    let err = punch(&a, &[wrong_unreachable_v6()], cookie, &cfg)
        .await
        .unwrap_err();
    assert!(matches!(err, PunchError::NoCandidates), "{err:?}");
}

fn wrong_unreachable_v6() -> SocketAddr {
    SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        9,
    )
}

/// A peer that acks late still completes, and the drain stays inside the
/// deadline.
#[tokio::test]
async fn late_ack_completes_within_the_deadline() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [36u8; COOKIE_LEN];
    let peer_inv = [0x36u8; 8];
    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        tokio::time::sleep(Duration::from_millis(40)).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        let _ = peer.send_to(&ack.encode(&cookie), from).await;
    });

    let timeout = Duration::from_millis(300);
    let cfg = config(timeout, Duration::from_millis(20), 100);
    let started = std::time::Instant::now();
    let result = punch(&punch_socket, &[peer_addr], cookie, &cfg)
        .await
        .unwrap();
    let elapsed = started.elapsed();
    responder.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert!(elapsed >= Duration::from_millis(40), "{elapsed:?}");
    assert!(elapsed < timeout, "{elapsed:?}");
}

//! Adversarial punch tests: duplicated, reordered, delayed, stale and
//! wrong-source datagrams; asymmetric completion; burst and one-way loss;
//! deadline, cancellation and socket-closure boundaries.
//!
//! Every drop, duplicate, delay and reorder is decided by a counter or an
//! explicit task handshake, never by a race. All paths are loopback; these
//! tests prove local state-machine behavior only, not NAT behavior.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use vecspear_connectivity::punch::{
    punch, PunchConfig, PunchError, PunchPacket, COOKIE_LEN, KIND_ACK, KIND_DONE, KIND_DONE_ACK,
    KIND_PROBE, PACKET_LEN,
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

/// Direction of a relayed datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    AToB,
    BToA,
}

/// One deterministic relay decision.
#[derive(Clone, Copy, Debug)]
enum Step {
    Forward,
    Drop,
    Duplicate(u32),
    Delay(Duration),
    /// Keep the datagram until a later [`Step::Release`].
    Hold,
    /// Send held datagrams, then this one.
    Release,
}

/// Forward between `a` and `b`, deciding every datagram with `rule`.
///
/// `rule` sees the direction, the decoded punch kind (when the datagram is a
/// valid punch packet) and a per-direction sequence number, so tests can drop,
/// duplicate, delay, hold or release exact datagrams instead of racing a wall
/// clock.
fn spawn_relay(
    relay: UdpSocket,
    a: SocketAddr,
    b: SocketAddr,
    cookie: [u8; COOKIE_LEN],
    mut rule: impl FnMut(Side, Option<u8>, u32) -> Step + Send + 'static,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buf = [0u8; 64];
        let mut seq = [0u32; 2];
        let mut held: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            let (side, dest) = if from == a {
                (Side::AToB, b)
            } else if from == b {
                (Side::BToA, a)
            } else {
                continue;
            };
            let slot = match side {
                Side::AToB => 0,
                Side::BToA => 1,
            };
            let n = seq[slot];
            seq[slot] = seq[slot].wrapping_add(1);
            match rule(side, kind_of(&buf[..len], &cookie), n) {
                Step::Forward => {
                    let _ = relay.send_to(&buf[..len], dest).await;
                }
                Step::Drop => {}
                Step::Duplicate(copies) => {
                    for _ in 0..copies {
                        let _ = relay.send_to(&buf[..len], dest).await;
                    }
                }
                Step::Delay(delay) => {
                    tokio::time::sleep(delay).await;
                    let _ = relay.send_to(&buf[..len], dest).await;
                }
                Step::Hold => held.push((buf[..len].to_vec(), dest)),
                Step::Release => {
                    for (datagram, dest) in held.drain(..) {
                        let _ = relay.send_to(&datagram, dest).await;
                    }
                    let _ = relay.send_to(&buf[..len], dest).await;
                }
            }
        }
    })
}

/// Duplicated acks are idempotent and never end the drain.
///
/// The old heuristic exited once the ack count passed a threshold. Under v2
/// only a matching `DONE_ACK` completes the punch, so a peer that only sends
/// acks (even ten copies of one) leaves the punch in the bounded drain.
#[tokio::test]
async fn duplicated_acks_do_not_end_the_drain() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [51u8; COOKIE_LEN];
    let peer_inv = [0x51u8; 8];

    let responder = tokio::spawn(async move {
        let (probe, _) = recv_kind(&b, &cookie, KIND_PROBE).await;
        // One genuine ack; the relay turns it into ten copies.
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        let _ = b.send_to(&ack.encode(&cookie), relay_addr).await;
        // No DONE_ACK: completion was never proven, so the punch must drain.
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let mut acks = 0u32;
    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |side, kind, _| {
        if side == Side::BToA && kind == Some(KIND_ACK) {
            acks += 1;
            if acks == 1 {
                return Step::Duplicate(10);
            }
        }
        Step::Forward
    });

    let started = std::time::Instant::now();
    let result = punch(
        &a,
        &[relay_addr],
        cookie,
        &config(Duration::from_millis(800), Duration::from_millis(100), 100),
    )
    .await;
    let elapsed = started.elapsed();
    relay_task.abort();
    responder.abort();

    let result = result.expect("an ack still proves a path even without completion");
    assert_eq!(result.peer_addr, relay_addr);
    assert_eq!(result.done_acks_received, 0);
    assert!(
        result.acks_received >= 10,
        "duplicates were not delivered: {}",
        result.acks_received
    );
    // The drain is three probe intervals; an ack-count early exit is immediate.
    assert!(
        elapsed >= Duration::from_millis(250),
        "duplicated acks ended the drain early: {elapsed:?}"
    );
}

/// Held-then-released acks still complete both sides.
#[tokio::test]
async fn reordered_acks_still_complete_both_sides() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [52u8; COOKIE_LEN];

    let mut b_acks = 0u32;
    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |side, kind, _| {
        if side == Side::BToA && kind == Some(KIND_ACK) {
            b_acks += 1;
            match b_acks {
                1 => return Step::Hold,
                2 => return Step::Forward,
                3 => return Step::Release,
                _ => {}
            }
        }
        Step::Forward
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    assert_eq!(ra.unwrap().peer_addr, relay_addr);
    assert_eq!(rb.unwrap().peer_addr, relay_addr);
}

/// A probe held until after a later probe (and ack) still completes both.
#[tokio::test]
async fn reordered_probes_still_complete_both_sides() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [53u8; COOKIE_LEN];

    let mut probes = 0u32;
    let mut released = false;
    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |side, kind, _| {
        if side == Side::AToB && kind == Some(KIND_PROBE) {
            probes += 1;
            if probes == 1 {
                return Step::Hold;
            }
        }
        if side == Side::BToA && kind == Some(KIND_ACK) && !released {
            released = true;
            return Step::Release;
        }
        Step::Forward
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    assert_eq!(ra.unwrap().peer_addr, relay_addr);
    assert_eq!(rb.unwrap().peer_addr, relay_addr);
}

/// Acks left over from an earlier invocation on the same socket are rejected.
///
/// The first punch learns a probe invocation id and sequence from a peer and
/// completes through the drain. Ten copies of that ack are then queued before
/// the second punch starts. Under v2 the invocation id no longer matches, so
/// the stale burst is ignored and the second punch times out instead of
/// winning from traffic of a previous invocation.
#[tokio::test]
async fn stale_acks_from_a_previous_invocation_are_ignored() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [54u8; COOKIE_LEN];
    let peer_inv = [0x54u8; 8];

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [peer_addr];
    let first_punch = punch(&punch_socket, &targets, cookie, &cfg);
    let first_peer = async {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        peer.send_to(&ack.encode(&cookie), from).await.unwrap();
        (probe, from)
    };
    let (first, (probe, from)) = tokio::join!(first_punch, first_peer);
    first.expect("the first punch completes through the drain");

    // A stale burst far beyond the old early-exit threshold.
    let stale = PunchPacket {
        kind: KIND_ACK,
        sender_inv: peer_inv,
        peer_inv: probe.sender_inv,
        seq: probe.seq,
    };
    for _ in 0..10 {
        peer.send_to(&stale.encode(&cookie), from).await.unwrap();
    }

    let started = std::time::Instant::now();
    let second = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_millis(400), Duration::from_millis(100), 100),
    )
    .await;
    let elapsed = started.elapsed();
    let err = second.expect_err("stale acks must not win the new invocation");
    assert!(
        matches!(
            err,
            PunchError::TimedOut {
                acks_received: 0,
                ..
            }
        ),
        "{err:?}"
    );
    assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
}

/// Acks replayed from a stranger never replace the winner.
///
/// The winner answers a real probe, so it learns the punch invocation and the
/// acknowledged sequence. Only after the punch has accepted that ack (proven
/// by the `DONE` it sends) does the stranger replay the same fields from a
/// different source. The punch counts them idempotently but keeps the winner
/// and only completes on the winner's `DONE_ACK`.
#[tokio::test]
async fn acks_from_a_stranger_do_not_replace_the_winner() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let winner = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let winner_addr = winner.local_addr().unwrap();
    let stranger = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let cookie = [55u8; COOKIE_LEN];
    let winner_inv = [0x55u8; 8];

    let (learn_tx, learn_rx) = oneshot::channel();
    let (replayed_tx, replayed_rx) = oneshot::channel();
    let winner_task = tokio::spawn(async move {
        let (probe, from) = recv_kind(&winner, &cookie, KIND_PROBE).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: winner_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        winner.send_to(&ack.encode(&cookie), from).await.unwrap();
        // DONE is only sent after the punch accepted our ack.
        let (done, from) = recv_kind(&winner, &cookie, KIND_DONE).await;
        assert_eq!(done.peer_inv, winner_inv);
        let _ = learn_tx.send((done.sender_inv, done.peer_inv, done.seq));
        // Let the stranger replay before completing.
        let _ = replayed_rx.await;
        let done_ack = PunchPacket {
            kind: KIND_DONE_ACK,
            sender_inv: winner_inv,
            peer_inv: done.sender_inv,
            seq: done.seq,
        };
        winner
            .send_to(&done_ack.encode(&cookie), from)
            .await
            .unwrap();
    });
    let stranger_task = tokio::spawn(async move {
        let (punch_inv, peer_inv, seq) = learn_rx.await.unwrap();
        // Identical to the winner's ack, but from an unlisted source.
        let replayed = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: punch_inv,
            seq,
        };
        for _ in 0..10 {
            stranger
                .send_to(&replayed.encode(&cookie), punch_addr)
                .await
                .unwrap();
        }
        let _ = replayed_tx.send(());
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let result = punch(
        &punch_socket,
        &[winner_addr],
        cookie,
        &config(Duration::from_secs(2), Duration::from_millis(50), 100),
    )
    .await
    .unwrap();
    winner_task.await.unwrap();
    stranger_task.abort();
    assert_eq!(result.peer_addr, winner_addr);
    assert!(result.acks_received >= 1);
    assert!(result.done_acks_received >= 1);
}

/// One side completes first; delayed acks let the other side complete too.
#[tokio::test]
async fn asymmetric_completion_still_completes_both_sides() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [56u8; COOKIE_LEN];

    let mut delayed = 0u32;
    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |side, kind, _| {
        if side == Side::AToB && kind == Some(KIND_ACK) && delayed < 2 {
            delayed += 1;
            return Step::Delay(Duration::from_millis(10));
        }
        Step::Forward
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    assert_eq!(ra.unwrap().peer_addr, relay_addr);
    assert_eq!(rb.unwrap().peer_addr, relay_addr);
}

/// Losing the peer's `DONE_ACK` still completes through the bounded drain.
#[tokio::test]
async fn lost_done_ack_still_completes_through_the_drain() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [57u8; COOKIE_LEN];

    // Drop the first DONE_ACK burst from b: a must retransmit DONE or drain.
    let mut b_done_acks = 0u32;
    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |side, kind, _| {
        if side == Side::BToA && kind == Some(KIND_DONE_ACK) {
            b_done_acks += 1;
            if b_done_acks <= 2 {
                return Step::Drop;
            }
        }
        Step::Forward
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    assert_eq!(ra.unwrap().peer_addr, relay_addr);
    assert_eq!(rb.unwrap().peer_addr, relay_addr);
}

/// Dropping every ack from one side until it has received one, then two more,
/// still completes both: the winner keeps answering probes while draining.
#[tokio::test]
async fn one_sided_ack_loss_recovers() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [58u8; COOKIE_LEN];

    let mut armed = false;
    let mut dropped = 0u32;
    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |side, kind, _| {
        if side == Side::AToB && kind == Some(KIND_ACK) && (!armed || dropped < 2) {
            if armed {
                dropped += 1;
            }
            return Step::Drop;
        }
        if side == Side::BToA && kind == Some(KIND_ACK) {
            armed = true;
        }
        Step::Forward
    });

    let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    assert!(ra.is_ok());
    assert!(rb.is_ok());
}

/// Delaying every ack still completes both sides.
#[tokio::test]
async fn delayed_packets_still_complete_both_sides() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [59u8; COOKIE_LEN];

    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |_, kind, _| {
        if kind == Some(KIND_ACK) {
            Step::Delay(Duration::from_millis(5))
        } else {
            Step::Forward
        }
    });

    let cfg = config(Duration::from_secs(3), Duration::from_millis(50), 100);
    let targets = [relay_addr];
    let (ra, rb) = tokio::join!(
        punch(&a, &targets, cookie, &cfg),
        punch(&b, &targets, cookie, &cfg)
    );
    relay_task.abort();
    assert_eq!(ra.unwrap().peer_addr, relay_addr);
    assert_eq!(rb.unwrap().peer_addr, relay_addr);
}

/// Permanent one-way ack loss no longer strands the peer.
///
/// Every ack from `a` to `b` is dropped, so `b` never sees an ack. `a` still
/// learns the path from `b`'s acks and sends `DONE`, which crosses the working
/// direction and proves both directions to `b`. Under the old ack-count
/// heuristic `b` could only time out; v2 completes both sides.
#[tokio::test]
async fn one_way_ack_loss_completes_both_sides() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();
    let cookie = [60u8; COOKIE_LEN];

    let relay_task = spawn_relay(relay, a_addr, b_addr, cookie, move |side, kind, _| {
        if side == Side::AToB && kind == Some(KIND_ACK) {
            Step::Drop
        } else {
            Step::Forward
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
    assert_eq!(
        ra.expect("a has a working inbound path").peer_addr,
        relay_addr
    );
    assert_eq!(
        rb.expect("DONE crosses the dropped-ack direction")
            .peer_addr,
        relay_addr
    );
    assert!(
        elapsed < timeout + Duration::from_millis(250),
        "{elapsed:?}"
    );
}

/// A steady stream of probes cannot extend the punch past its deadline.
#[tokio::test]
async fn deadline_bounds_a_probe_flood() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let flooder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let flooder_addr = flooder.local_addr().unwrap();
    let cookie = [61u8; COOKIE_LEN];
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);
    let flood = tokio::spawn(async move {
        while !stop_flag.load(Ordering::Relaxed) {
            let probe = packet(&cookie, KIND_PROBE, [0x61u8; 8], [0u8; 8], 1);
            if flooder.send_to(&probe, punch_addr).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
    });

    let timeout = Duration::from_millis(250);
    let cfg = config(timeout, Duration::from_millis(20), u32::MAX);
    let started = std::time::Instant::now();
    let err = punch(&punch_socket, &[flooder_addr], cookie, &cfg)
        .await
        .unwrap_err();
    let elapsed = started.elapsed();
    stop.store(true, Ordering::Relaxed);
    flood.await.unwrap();
    assert!(matches!(err, PunchError::TimedOut { .. }), "{err:?}");
    assert!(elapsed >= timeout, "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

/// Cancelling a punch leaves the socket usable for the next one.
#[tokio::test]
async fn cancelled_punch_leaves_the_socket_usable() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let cookie = [62u8; COOKIE_LEN];

    let cancelled = tokio::time::timeout(
        Duration::from_millis(60),
        punch(
            &punch_socket,
            &[silent_addr],
            cookie,
            &config(Duration::from_secs(5), Duration::from_secs(2), 100),
        ),
    )
    .await;
    assert!(cancelled.is_err(), "punch must not finish early");
    // The silent socket stays open: a closed port would add ICMP resets to
    // the next punch and blur this test's cancellation boundary.

    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let peer_inv = [0x62u8; 8];
    let responder = tokio::spawn(async move {
        loop {
            let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
            let ack = PunchPacket {
                kind: KIND_ACK,
                sender_inv: peer_inv,
                peer_inv: probe.sender_inv,
                seq: probe.seq,
            };
            let _ = peer.send_to(&ack.encode(&cookie), from).await;
        }
    });
    let result = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_secs(2), Duration::from_millis(20), 100),
    )
    .await;
    responder.abort();
    assert!(result.is_ok(), "{result:?}");
}

/// A closed peer port is a bounded typed timeout, not a hang or an I/O abort.
#[tokio::test]
async fn peer_socket_closure_is_a_typed_timeout() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    drop(peer);
    let cookie = [63u8; COOKIE_LEN];

    let started = std::time::Instant::now();
    let result = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_millis(300), Duration::from_millis(20), 100),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(
        matches!(result, Err(PunchError::TimedOut { .. })),
        "{result:?}"
    );
    assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
}

/// An ack with a wrong invocation echo or an impossible sequence is ignored;
/// the first fully valid ack still wins.
#[tokio::test]
async fn ack_with_wrong_invocation_or_sequence_is_ignored() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [64u8; COOKIE_LEN];
    let peer_inv = [0x64u8; 8];

    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        let mut wrong_inv = probe.sender_inv;
        wrong_inv[0] ^= 0x01;
        if wrong_inv == [0u8; 8] {
            wrong_inv[7] = 0x01;
        }
        let wrong = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: wrong_inv,
            seq: probe.seq,
        };
        peer.send_to(&wrong.encode(&cookie), from).await.unwrap();
        // Far beyond any sequence this punch can have sent.
        let beyond = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: u32::MAX,
        };
        peer.send_to(&beyond.encode(&cookie), from).await.unwrap();
        // Only this one may be accepted.
        let valid = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        peer.send_to(&valid.encode(&cookie), from).await.unwrap();
        let (done, from) = recv_kind(&peer, &cookie, KIND_DONE).await;
        let done_ack = PunchPacket {
            kind: KIND_DONE_ACK,
            sender_inv: peer_inv,
            peer_inv: done.sender_inv,
            seq: done.seq,
        };
        peer.send_to(&done_ack.encode(&cookie), from).await.unwrap();
    });

    let result = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_secs(1), Duration::from_millis(20), 50),
    )
    .await
    .unwrap();
    responder.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.acks_received, 1, "only the valid ack is accepted");
}

/// Duplicate acks after the winner is chosen change nothing: without a
/// matching `DONE_ACK` the punch still drains for the full bound.
#[tokio::test]
async fn duplicated_acks_after_the_winner_do_not_complete_the_drain() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [65u8; COOKIE_LEN];
    let peer_inv = [0x65u8; 8];

    let responder = tokio::spawn(async move {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        let bytes = ack.encode(&cookie);
        peer.send_to(&bytes, from).await.unwrap();
        // DONE proves the ack was accepted and the winner is set.
        let _ = recv_kind(&peer, &cookie, KIND_DONE).await;
        for _ in 0..10 {
            peer.send_to(&bytes, from).await.unwrap();
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    });

    let started = std::time::Instant::now();
    let result = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_millis(800), Duration::from_millis(50), 100),
    )
    .await
    .unwrap();
    let elapsed = started.elapsed();
    responder.abort();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.done_acks_received, 0);
    assert!(result.acks_received >= 2, "{}", result.acks_received);
    // An ack-count early exit would return at once; the drain is three
    // probe intervals after the winner.
    assert!(
        elapsed >= Duration::from_millis(100),
        "duplicates ended the drain early: {elapsed:?}"
    );
}

/// Run one complete punch against a scripted peer and return the `DONE` and
/// `DONE_ACK` datagrams it produced, for replay in a later invocation.
async fn capture_completion_datagrams(
    cookie: [u8; COOKIE_LEN],
) -> ([u8; PACKET_LEN], [u8; PACKET_LEN]) {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let peer_inv = [0x66u8; 8];
    let cfg = config(Duration::from_secs(1), Duration::from_millis(20), 50);
    let targets = [peer_addr];
    let punch_task = punch(&punch_socket, &targets, cookie, &cfg);
    let peer_task = async {
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        let ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: peer_inv,
            peer_inv: probe.sender_inv,
            seq: probe.seq,
        };
        peer.send_to(&ack.encode(&cookie), from).await.unwrap();
        let (done, from) = recv_kind(&peer, &cookie, KIND_DONE).await;
        let done_ack = PunchPacket {
            kind: KIND_DONE_ACK,
            sender_inv: peer_inv,
            peer_inv: done.sender_inv,
            seq: done.seq,
        };
        peer.send_to(&done_ack.encode(&cookie), from).await.unwrap();
        (done.encode(&cookie), done_ack.encode(&cookie))
    };
    let (result, captured) = tokio::join!(punch_task, peer_task);
    result.unwrap();
    captured
}

/// A `DONE` captured from an earlier invocation is ignored even when the
/// source and the answered sequence are valid in the new one.
#[tokio::test]
async fn stale_done_from_a_previous_invocation_is_ignored() {
    let cookie = [67u8; COOKIE_LEN];
    let (stale_done_bytes, _) = capture_completion_datagrams(cookie).await;
    let stale_done = PunchPacket::decode(&stale_done_bytes, &cookie).unwrap();

    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let source = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let source_addr = source.local_addr().unwrap();
    let replayer = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        // Wait for the second invocation's first probe.
        let _ = source.recv_from(&mut buf).await.unwrap();
        // Seed the source and the answered sequence so only the invocation
        // check can reject the stale DONE.
        let probe = PunchPacket {
            kind: KIND_PROBE,
            sender_inv: [0x67u8; 8],
            peer_inv: [0u8; 8],
            seq: stale_done.seq,
        };
        source
            .send_to(&probe.encode(&cookie), punch_addr)
            .await
            .unwrap();
        let _ = recv_kind(&source, &cookie, KIND_ACK).await;
        for _ in 0..3 {
            source.send_to(&stale_done_bytes, punch_addr).await.unwrap();
        }
    });

    let err = punch(
        &punch_socket,
        &[source_addr],
        cookie,
        &config(Duration::from_millis(300), Duration::from_millis(20), 20),
    )
    .await
    .unwrap_err();
    replayer.abort();
    match err {
        PunchError::TimedOut { done_received, .. } => assert_eq!(done_received, 0),
        other => panic!("expected timeout, got {other:?}"),
    }
}

/// A `DONE_ACK` from an earlier invocation is ignored even when every other
/// field matches the current winner (source, sender invocation, sequence).
#[tokio::test]
async fn stale_done_ack_from_a_previous_invocation_is_ignored() {
    let cookie = [68u8; COOKIE_LEN];
    let (_, stale_done_ack_bytes) = capture_completion_datagrams(cookie).await;
    let stale_done_ack = PunchPacket::decode(&stale_done_ack_bytes, &cookie).unwrap();

    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let punch_addr = punch_socket.local_addr().unwrap();
    let source = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let source_addr = source.local_addr().unwrap();
    let source_inv = [0x68u8; 8];
    let replayer = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let _ = source.recv_from(&mut buf).await.unwrap();
        let probe = PunchPacket {
            kind: KIND_PROBE,
            sender_inv: source_inv,
            peer_inv: [0u8; 8],
            seq: 1,
        };
        source
            .send_to(&probe.encode(&cookie), punch_addr)
            .await
            .unwrap();
        let (ack, _) = recv_kind(&source, &cookie, KIND_ACK).await;
        let winner_ack = PunchPacket {
            kind: KIND_ACK,
            sender_inv: source_inv,
            peer_inv: ack.sender_inv,
            seq: ack.seq,
        };
        source
            .send_to(&winner_ack.encode(&cookie), punch_addr)
            .await
            .unwrap();
        // DONE proves the winner is set before the stale completion arrives.
        let _ = recv_kind(&source, &cookie, KIND_DONE).await;
        // Current winner fields, stale target invocation.
        let replayed = PunchPacket {
            kind: KIND_DONE_ACK,
            sender_inv: source_inv,
            peer_inv: stale_done_ack.peer_inv,
            seq: stale_done_ack.seq,
        };
        for _ in 0..3 {
            source
                .send_to(&replayed.encode(&cookie), punch_addr)
                .await
                .unwrap();
        }
    });

    let result = punch(
        &punch_socket,
        &[source_addr],
        cookie,
        &config(Duration::from_millis(500), Duration::from_millis(20), 50),
    )
    .await
    .unwrap();
    replayer.abort();
    assert_eq!(result.peer_addr, source_addr);
    assert_eq!(result.done_acks_received, 0);
}

/// A `DONE` that arrives before the probe it depends on is ignored; the same
/// `DONE` after the probe was answered completes.
#[tokio::test]
async fn done_before_its_probe_is_rejected_and_a_later_done_completes() {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let peer_addr = peer.local_addr().unwrap();
    let cookie = [69u8; COOKIE_LEN];
    let peer_inv = [0x69u8; 8];

    let responder = tokio::spawn(async move {
        // Learn the punch invocation from its probe.
        let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
        let punch_inv = probe.sender_inv;
        let early = PunchPacket {
            kind: KIND_DONE,
            sender_inv: peer_inv,
            peer_inv: punch_inv,
            seq: 1,
        };
        peer.send_to(&early.encode(&cookie), from).await.unwrap();
        // Now send the probe that the early DONE referred to.
        let own = PunchPacket {
            kind: KIND_PROBE,
            sender_inv: peer_inv,
            peer_inv: [0u8; 8],
            seq: 1,
        };
        peer.send_to(&own.encode(&cookie), from).await.unwrap();
        let (ack, _) =
            tokio::time::timeout(Duration::from_secs(1), recv_kind(&peer, &cookie, KIND_ACK))
                .await
                .expect("the early DONE must not end the punch");
        assert_eq!(ack.seq, 1);
        let valid = PunchPacket {
            kind: KIND_DONE,
            sender_inv: peer_inv,
            peer_inv: punch_inv,
            seq: 1,
        };
        peer.send_to(&valid.encode(&cookie), from).await.unwrap();
        let _ = recv_kind(&peer, &cookie, KIND_DONE_ACK).await;
    });

    let result = punch(
        &punch_socket,
        &[peer_addr],
        cookie,
        &config(Duration::from_secs(1), Duration::from_millis(20), 50),
    )
    .await
    .unwrap();
    responder.await.unwrap();
    assert_eq!(result.peer_addr, peer_addr);
    assert_eq!(result.done_received, 1);
}

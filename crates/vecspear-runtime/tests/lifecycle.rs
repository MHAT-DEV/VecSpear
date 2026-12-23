//! End-to-end lifecycle of a direct session: bind, punch, QUIC, auth,
//! bidirectional messaging, close, cancellation and resource release.
//!
//! Every session here is loopback-only. The socket-release assertions rebind
//! the exact address a node held; on platforms that allow duplicate UDP binds
//! that check is weaker but never wrong. No NAT, firewall or interface-change
//! behavior is claimed.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};
use vecspear_connectivity::ticket::unix_now;
use vecspear_connectivity::{
    punch_cookie, Candidate, CandidatePolicy, PunchError, Ticket, TicketReplayCache,
};
use vecspear_identity::DeviceKey;
use vecspear_protocol::{Frame, Ping};
use vecspear_runtime::{Node, NodeConfig, NodeError, PeerSession};
use vecspear_transport::TransportError;

fn v4_loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn config(seed: u8, bind: SocketAddr) -> NodeConfig {
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_secs(5);
    config.punch.probe_interval = Duration::from_millis(20);
    config.punch.max_probes_per_candidate = 500;
    config.transport.connect_timeout = Duration::from_secs(5);
    config.transport.handshake_timeout = Duration::from_secs(5);
    config
}

async fn establish_pair(seed_a: u8, seed_b: u8) -> (PeerSession, PeerSession) {
    let a = Node::bind(config(seed_a, v4_loopback())).await.unwrap();
    let b = Node::bind(config(seed_b, v4_loopback())).await.unwrap();
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    (accepted.unwrap(), connected.unwrap())
}

fn ticket_to(addr: SocketAddr, nonce: [u8; 16]) -> Ticket {
    Ticket::issue(
        &DeviceKey::from_seed(&[77u8; 32]),
        vec![Candidate::host(addr)],
        nonce,
        unix_now(),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .unwrap()
}

/// A loopback address with no socket behind it.
fn dead_addr() -> SocketAddr {
    let socket = std::net::UdpSocket::bind(v4_loopback()).unwrap();
    socket.local_addr().unwrap()
}

fn verified(ticket: &Ticket) -> vecspear_connectivity::ticket::VerifiedTicket {
    ticket
        .verify(&CandidatePolicy::loopback_for_tests(), unix_now())
        .unwrap()
}

/// Answer one real punch v2 probe, as a peer would.
///
/// The acknowledgement echoes the observed invocation id and probe sequence;
/// v2 rejects stale or guessed datagrams, so a test peer must read a probe
/// instead of fabricating a fixed packet.
async fn answer_probe(socket: &UdpSocket, cookie: &[u8; 16]) {
    use vecspear_connectivity::punch::{PunchPacket, KIND_ACK, KIND_PROBE};

    let mut buf = [0u8; 64];
    let (len, from) = socket.recv_from(&mut buf).await.unwrap();
    let probe = PunchPacket::decode(&buf[..len], cookie).expect("punch probe decodes");
    assert_eq!(probe.kind, KIND_PROBE);
    let ack = PunchPacket {
        kind: KIND_ACK,
        sender_inv: [0xA5; 8],
        peer_inv: probe.sender_inv,
        seq: probe.seq,
    };
    socket.send_to(&ack.encode(cookie), from).await.unwrap();
}

/// Wait until `addr` can be bound again, proving the previous socket closed.
async fn wait_for_udp_release(addr: SocketAddr) {
    wait_for_udp_release_within(addr, Duration::from_secs(5)).await;
}

/// Wait up to `limit` for `addr` to become bindable again.
async fn wait_for_udp_release_within(addr: SocketAddr, limit: Duration) {
    let deadline = Instant::now() + limit;
    loop {
        match std::net::UdpSocket::bind(addr) {
            Ok(socket) => {
                drop(socket);
                return;
            }
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                sleep(Duration::from_millis(10)).await;
            }
            Err(err) => panic!("UDP address {addr} was not released: {err}"),
        }
    }
}

#[tokio::test]
async fn full_direct_lifecycle_from_bind_to_bidirectional_close() {
    let a = Node::bind(config(1, v4_loopback())).await.unwrap();
    let b = Node::bind(config(2, v4_loopback())).await.unwrap();
    let a_id = a.device_id();
    let b_id = b.device_id();
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    let mut accepted = accepted.unwrap();
    let mut connected = connected.unwrap();

    assert_eq!(accepted.peer_id(), b_id);
    assert_eq!(connected.peer_id(), a_id);
    assert_eq!(accepted.session_id(), connected.session_id());
    assert_eq!(accepted.remote_addr(), connected.local_addr());
    assert_eq!(connected.remote_addr(), accepted.local_addr());
    assert!(!accepted.is_closed());

    let metrics = accepted.metrics();
    assert!(metrics.punch.probes_sent >= 1);
    assert!(metrics.punch.acks_received >= 1);
    assert!(metrics.total >= metrics.punch.elapsed);

    // Bidirectional messaging, with aggregate QUIC counters as evidence.
    let before = connected.stats();
    connected.send_message(b"ping from dialer").await.unwrap();
    match accepted.recv_frame().await.unwrap() {
        Frame::Message(message) => assert_eq!(message.payload, b"ping from dialer"),
        other => panic!("unexpected {other:?}"),
    }
    accepted.send_message(b"pong from listener").await.unwrap();
    match connected.recv_frame().await.unwrap() {
        Frame::Message(message) => assert_eq!(message.payload, b"pong from listener"),
        other => panic!("unexpected {other:?}"),
    }
    let after = connected.stats();
    assert!(after.udp_datagrams_sent >= before.udp_datagrams_sent);
    assert!(after.udp_bytes_sent > 0);

    // Graceful close: the waiting peer gets a typed close, not a hang.
    let waiter = tokio::spawn(async move { accepted.exchange(b"after close").await });
    connected.recv_frame().await.unwrap(); // the in-flight message
    connected.close(7, "lifecycle done").await;
    let err = timeout(Duration::from_secs(5), waiter)
        .await
        .expect("exchange hung after close")
        .expect("waiter panicked")
        .expect_err("exchange unexpectedly succeeded");
    assert!(
        matches!(
            err,
            NodeError::PeerClosed { code: 7, .. } | NodeError::Session(_)
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn cancelled_connect_releases_socket_and_replay_slot() {
    let cache = Arc::new(TicketReplayCache::with_defaults());
    let mut cfg = config(3, v4_loopback());
    cfg.replay = Some(cache.clone());
    cfg.punch.timeout = Duration::from_secs(10); // cancelled long before this
    let node = Node::bind(cfg).await.unwrap();
    let addr = node.local_addr();
    let ticket = ticket_to(dead_addr(), [7u8; 16]);

    let dial_ticket = ticket.clone();
    let task = tokio::spawn(async move { node.connect(&dial_ticket).await });
    let deadline = Instant::now() + Duration::from_secs(5);
    while cache.metrics().in_flight != 1 {
        assert!(
            Instant::now() < deadline,
            "connect never admitted the ticket"
        );
        sleep(Duration::from_millis(5)).await;
    }
    task.abort();
    let _ = task.await;

    // The attempt guard aborts on drop: the slot is free and the ticket is
    // retryable.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let metrics = cache.metrics();
        if metrics.in_flight == 0 && metrics.aborts == 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "replay attempt was not aborted: {metrics:?}"
        );
        sleep(Duration::from_millis(5)).await;
    }
    cache
        .begin(&verified(&ticket), unix_now())
        .expect("ticket must be retryable after cancellation")
        .abort();

    wait_for_udp_release(addr).await;
}

#[tokio::test]
async fn failed_connect_releases_socket_and_replay_slot() {
    let cache = Arc::new(TicketReplayCache::with_defaults());
    let mut cfg = config(4, v4_loopback());
    cfg.replay = Some(cache.clone());
    cfg.punch.timeout = Duration::from_millis(250);
    cfg.punch.probe_interval = Duration::from_millis(20);
    cfg.punch.max_probes_per_candidate = 50;
    let node = Node::bind(cfg).await.unwrap();
    let addr = node.local_addr();
    let ticket = ticket_to(dead_addr(), [8u8; 16]);

    let err = node.connect(&ticket).await.unwrap_err();
    // Windows may surface the ICMP reset as an I/O error, Unix as a timeout.
    assert!(
        matches!(
            err,
            NodeError::Punch(PunchError::TimedOut { .. }) | NodeError::Punch(PunchError::Io(_))
        ),
        "unexpected error: {err:?}"
    );

    let metrics = cache.metrics();
    assert_eq!(metrics.commits, 0, "{metrics:?}");
    assert_eq!(metrics.aborts, 1, "{metrics:?}");
    assert_eq!(metrics.in_flight, 0, "{metrics:?}");
    cache
        .begin(&verified(&ticket), unix_now())
        .expect("ticket must be retryable after failure")
        .abort();

    wait_for_udp_release(addr).await;
}

#[tokio::test]
async fn recv_frame_survives_repeated_cancellation() {
    let (mut accepted, mut connected) = establish_pair(5, 6).await;
    connected
        .send_message(b"cancel-safe payload")
        .await
        .unwrap();

    let mut received = None;
    for _ in 0..1_000 {
        if let Ok(frame) = timeout(Duration::from_micros(1), accepted.recv_frame()).await {
            received = Some(frame.unwrap());
            break;
        }
    }
    let frame = match received {
        Some(frame) => frame,
        None => timeout(Duration::from_secs(5), accepted.recv_frame())
            .await
            .expect("recv did not complete after cancellations")
            .unwrap(),
    };
    match frame {
        Frame::Message(message) => assert_eq!(message.payload, b"cancel-safe payload"),
        other => panic!("unexpected {other:?}"),
    }

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn accept_deadline_is_typed_and_releases_socket() {
    let cache = Arc::new(TicketReplayCache::with_defaults());
    let mut cfg = config(9, v4_loopback());
    cfg.transport.connect_timeout = Duration::from_millis(400);
    cfg.transport.handshake_timeout = Duration::from_millis(400);
    cfg.replay = Some(cache.clone());
    let node = Node::bind(cfg).await.unwrap();
    let addr = node.local_addr();

    // A peer that answers the punch probe but never speaks QUIC.
    let attacker = UdpSocket::bind(v4_loopback()).await.unwrap();
    let attacker_addr = attacker.local_addr().unwrap();
    let peer_ticket = ticket_to(attacker_addr, [9u8; 16]);
    let cookie = punch_cookie(&verified(node.ticket()), &verified(&peer_ticket));
    let ack_task = tokio::spawn(async move {
        answer_probe(&attacker, &cookie).await;
    });

    let started = Instant::now();
    let err = node.accept(&peer_ticket).await.unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        matches!(
            err,
            NodeError::Transport(TransportError::ConnectTimeout)
                | NodeError::Transport(TransportError::Connection(_))
        ),
        "unexpected error: {err:?}"
    );
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");

    // The punch completed but QUIC never did: the replay attempt must abort,
    // not commit, so the ticket stays retryable.
    let metrics = cache.metrics();
    assert_eq!(metrics.commits, 0, "{metrics:?}");
    assert_eq!(metrics.aborts, 1, "{metrics:?}");
    assert_eq!(metrics.in_flight, 0, "{metrics:?}");

    let _ = timeout(Duration::from_secs(2), ack_task).await;

    wait_for_udp_release(addr).await;
}

#[tokio::test]
async fn dropping_sessions_releases_sockets() {
    let (accepted, connected) = establish_pair(10, 11).await;
    let a_addr = accepted.local_addr();
    let b_addr = connected.local_addr();
    drop(accepted);
    drop(connected);
    wait_for_udp_release(a_addr).await;
    wait_for_udp_release(b_addr).await;
}

#[tokio::test]
async fn connect_punch_success_then_quic_failure_releases_socket_and_replay_slot() {
    let cache = Arc::new(TicketReplayCache::with_defaults());
    let mut cfg = config(12, v4_loopback());
    cfg.replay = Some(cache.clone());
    cfg.punch.timeout = Duration::from_secs(2);
    cfg.transport.connect_timeout = Duration::from_millis(400);
    cfg.transport.handshake_timeout = Duration::from_millis(400);
    let node = Node::bind(cfg).await.unwrap();
    let addr = node.local_addr();

    // A peer that completes the punch but never speaks QUIC. Keeping the
    // socket alive avoids an ICMP refusal, so the failure is a deadline.
    let fake = UdpSocket::bind(v4_loopback()).await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let ticket = ticket_to(fake_addr, [10u8; 16]);
    let cookie = punch_cookie(&verified(node.ticket()), &verified(&ticket));
    let ack_task = tokio::spawn(async move {
        answer_probe(&fake, &cookie).await;
        sleep(Duration::from_secs(2)).await;
    });

    let started = Instant::now();
    let err = node.connect(&ticket).await.unwrap_err();
    let elapsed = started.elapsed();
    assert!(
        matches!(
            err,
            NodeError::Transport(TransportError::ConnectTimeout)
                | NodeError::Transport(TransportError::HandshakeTimeout)
                | NodeError::Transport(TransportError::Connection(_))
        ),
        "unexpected error: {err:?}"
    );
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");

    // Punching succeeded; the replay attempt must still abort on the later
    // QUIC failure, not commit.
    let metrics = cache.metrics();
    assert_eq!(metrics.commits, 0, "{metrics:?}");
    assert_eq!(metrics.aborts, 1, "{metrics:?}");
    assert_eq!(metrics.in_flight, 0, "{metrics:?}");

    ack_task.abort();
    let _ = ack_task.await;
    wait_for_udp_release(addr).await;
}

#[tokio::test]
async fn cancelled_connect_during_quic_releases_replay_slot_and_socket() {
    let cache = Arc::new(TicketReplayCache::with_defaults());
    let mut cfg = config(25, v4_loopback());
    cfg.replay = Some(cache.clone());
    cfg.punch.timeout = Duration::from_secs(2);
    cfg.transport.connect_timeout = Duration::from_secs(30);
    cfg.transport.handshake_timeout = Duration::from_secs(30);
    let node = Node::bind(cfg).await.unwrap();
    let addr = node.local_addr();

    // The peer completes the punch but never speaks QUIC, so the connect
    // future parks inside the QUIC handshake when it is cancelled.
    let fake = UdpSocket::bind(v4_loopback()).await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let ticket = ticket_to(fake_addr, [11u8; 16]);
    let cookie = punch_cookie(&verified(node.ticket()), &verified(&ticket));
    let (quic_started, quic_started_rx) = tokio::sync::oneshot::channel();
    let ack_task = tokio::spawn(async move {
        answer_probe(&fake, &cookie).await;
        let mut buf = [0u8; 2048];
        // Anything larger than a punch datagram is QUIC: the handoff happened.
        while let Ok((len, _)) = fake.recv_from(&mut buf).await {
            if len > vecspear_connectivity::punch::PACKET_LEN {
                let _ = quic_started.send(());
                break;
            }
        }
        sleep(Duration::from_secs(30)).await;
    });

    let dial_ticket = ticket.clone();
    let task = tokio::spawn(async move { node.connect(&dial_ticket).await });
    timeout(Duration::from_secs(5), quic_started_rx)
        .await
        .expect("QUIC never started after the punch")
        .expect("fake peer task ended");
    task.abort();
    let _ = task.await;

    // The attempt guard aborts synchronously when the future is dropped.
    let metrics = cache.metrics();
    assert_eq!(metrics.commits, 0, "{metrics:?}");
    assert_eq!(metrics.aborts, 1, "{metrics:?}");
    assert_eq!(metrics.in_flight, 0, "{metrics:?}");

    // The socket is owned by quinn's in-flight attempt after the handoff, so
    // release is bounded by quinn's own timeout rather than by this future.
    // The generous limit only rejects unbounded retention.
    wait_for_udp_release_within(addr, Duration::from_secs(15)).await;
    ack_task.abort();
    let _ = ack_task.await;
}

#[tokio::test]
async fn wait_closed_observes_peer_close_and_stats_stay_readable() {
    let (accepted, connected) = establish_pair(13, 14).await;
    let a_addr = accepted.local_addr();
    let b_addr = connected.local_addr();
    let before = accepted.stats();
    assert!(!accepted.is_closed());

    connected.close(0, "peer done").await;
    timeout(Duration::from_secs(5), accepted.wait_closed())
        .await
        .expect("wait_closed did not observe the peer close");
    assert!(accepted.is_closed());

    // A closed connection keeps its final counters: stats remain a readable
    // snapshot for post-mortem accounting.
    let after = accepted.stats();
    assert!(after.udp_datagrams_received >= before.udp_datagrams_received);
    assert!(after.udp_bytes_received >= before.udp_bytes_received);

    accepted.close(0, "done").await;
    wait_for_udp_release(a_addr).await;
    wait_for_udp_release(b_addr).await;
}

#[tokio::test]
async fn wait_closed_survives_repeated_cancellation() {
    let (accepted, connected) = establish_pair(19, 20).await;
    for _ in 0..5 {
        assert!(
            timeout(Duration::from_millis(1), accepted.wait_closed())
                .await
                .is_err(),
            "peer closed unexpectedly"
        );
    }
    connected.close(0, "done").await;
    timeout(Duration::from_secs(5), accepted.wait_closed())
        .await
        .expect("wait_closed hung after cancellations");
    assert!(accepted.is_closed());
    accepted.close(0, "done").await;
}

#[tokio::test]
async fn bidirectional_messages_preserve_ids_and_order() {
    let (mut accepted, mut connected) = establish_pair(15, 16).await;
    const N: usize = 8;

    let mut sent = Vec::with_capacity(N);
    for i in 0..N {
        let from_accepted = accepted.send_message(&[b'a', i as u8]).await.unwrap();
        let from_connected = connected.send_message(&[b'b', i as u8]).await.unwrap();
        sent.push((from_accepted, from_connected));
    }

    let mut ids = BTreeSet::new();
    for (i, (accepted_id, connected_id)) in sent.iter().enumerate() {
        match connected.recv_frame().await.unwrap() {
            Frame::Message(message) => {
                assert_eq!(message.id, *accepted_id);
                assert_eq!(message.payload, vec![b'a', i as u8]);
                assert!(ids.insert(message.id), "duplicate message id");
            }
            other => panic!("unexpected {other:?}"),
        }
        match accepted.recv_frame().await.unwrap() {
            Frame::Message(message) => {
                assert_eq!(message.id, *connected_id);
                assert_eq!(message.payload, vec![b'b', i as u8]);
                assert!(ids.insert(message.id), "duplicate message id");
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(ids.len(), 2 * N);

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn exchange_answers_ping_while_waiting_for_a_message() {
    let (mut accepted, mut connected) = establish_pair(17, 18).await;

    // exchange sends one message, then reads until a Message arrives.
    let exchange = tokio::spawn(async move {
        let result = accepted.exchange(b"question").await;
        (accepted, result)
    });

    match connected.recv_frame().await.unwrap() {
        Frame::Message(message) => assert_eq!(message.payload, b"question"),
        other => panic!("unexpected {other:?}"),
    }
    connected
        .send_frame(&Frame::Ping(Ping { nonce: 42 }))
        .await
        .unwrap();
    connected.send_message(b"answer").await.unwrap();

    let (accepted, reply) = timeout(Duration::from_secs(5), exchange)
        .await
        .expect("exchange hung")
        .expect("exchange task panicked");
    assert_eq!(reply.expect("exchange failed").payload, b"answer");

    match connected.recv_frame().await.unwrap() {
        Frame::Pong(pong) => assert_eq!(pong.nonce, 42),
        other => panic!("unexpected {other:?}"),
    }

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn punch_v3_wire_establishes_pair() {
    use vecspear_connectivity::punch::PunchWire;

    let mut config_a = config(60, v4_loopback());
    config_a.punch_wire = PunchWire::V3;
    let mut config_b = config(61, v4_loopback());
    config_b.punch_wire = PunchWire::V3;

    let a = Node::bind(config_a).await.unwrap();
    let b = Node::bind(config_b).await.unwrap();
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    accepted.unwrap();
    connected.unwrap();
}

#[tokio::test]
async fn mixed_punch_wire_times_out_without_fallback() {
    use vecspear_connectivity::punch::PunchWire;

    let mut config_a = config(62, v4_loopback());
    config_a.punch_wire = PunchWire::V2;
    config_a.punch.timeout = Duration::from_millis(400);
    let mut config_b = config(63, v4_loopback());
    config_b.punch_wire = PunchWire::V3;
    config_b.punch.timeout = Duration::from_millis(400);

    let a = Node::bind(config_a).await.unwrap();
    let b = Node::bind(config_b).await.unwrap();
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));

    assert!(
        matches!(accepted, Err(NodeError::Punch(PunchError::TimedOut { .. }))),
        "v2 side must time out, not fall back: {accepted:?}"
    );
    assert!(
        matches!(
            connected,
            Err(NodeError::Punch(PunchError::V3TimedOut { .. }))
        ),
        "v3 side must time out, not downgrade: {connected:?}"
    );
}

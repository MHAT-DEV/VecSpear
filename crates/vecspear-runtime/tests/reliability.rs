//! Cross-platform reliability of direct session establishment in the runtime.
//!
//! Every session here is loopback-only. IPv6 tests skip cleanly when the host
//! cannot bind `::1`. No NAT, firewall or interface-change behavior is claimed.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::time::timeout;
use vecspear_connectivity::ticket::unix_now;
use vecspear_connectivity::{Candidate, CandidatePolicy, PunchError, Ticket};
use vecspear_identity::DeviceKey;
use vecspear_protocol::{ErrorFrame, Frame};
use vecspear_runtime::{Node, NodeConfig, NodeError, PeerSession};

fn config(seed: u8, bind: SocketAddr) -> NodeConfig {
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_secs(10);
    config.punch.probe_interval = Duration::from_millis(20);
    config.punch.max_probes_per_candidate = 500;
    config.transport.connect_timeout = Duration::from_secs(10);
    config.transport.handshake_timeout = Duration::from_secs(10);
    config
}

fn v4_loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn v6_loopback() -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
}

/// Establish one accept/connect pair, or return None when IPv6 is unavailable.
async fn establish(seed_a: u8, seed_b: u8, bind: SocketAddr) -> Option<(PeerSession, PeerSession)> {
    let a = match Node::bind(config(seed_a, bind)).await {
        Ok(node) => node,
        Err(err) if bind.is_ipv6() => {
            eprintln!("IPv6 loopback unavailable ({err}); skipping");
            return None;
        }
        Err(err) => panic!("bind a failed: {err}"),
    };
    let b = Node::bind(config(seed_b, bind)).await.expect("bind b");
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    Some((accepted.expect("accept"), connected.expect("connect")))
}

async fn exchange(accepted: &mut PeerSession, connected: &mut PeerSession) {
    connected.send_message(b"from connected").await.unwrap();
    accepted.send_message(b"from accepted").await.unwrap();
    let got_by_accepted = accepted.exchange(b"second from accepted").await.unwrap();
    assert_eq!(got_by_accepted.payload, b"from connected");
    let got_by_connected = connected.exchange(b"second from connected").await.unwrap();
    assert_eq!(got_by_connected.payload, b"from accepted");
}

#[tokio::test]
async fn ipv4_loopback_session_exchanges_messages() {
    let (mut accepted, mut connected) = establish(11, 12, v4_loopback())
        .await
        .expect("IPv4 loopback must be available");
    assert!(accepted.local_addr().ip().is_loopback());
    assert_eq!(accepted.remote_addr(), connected.local_addr());
    assert_eq!(connected.remote_addr(), accepted.local_addr());
    assert_eq!(accepted.session_id(), connected.session_id());
    assert!(accepted.metrics().punch.probes_sent >= 1);
    assert!(accepted.metrics().punch.acks_received >= 1);

    exchange(&mut accepted, &mut connected).await;
    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn ipv6_loopback_session_exchanges_messages_when_available() {
    let Some((mut accepted, mut connected)) = establish(13, 14, v6_loopback()).await else {
        return;
    };
    assert!(accepted.local_addr().is_ipv6());
    assert_eq!(accepted.remote_addr(), connected.local_addr());
    assert_eq!(accepted.session_id(), connected.session_id());

    exchange(&mut accepted, &mut connected).await;
    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn closed_port_dial_is_typed_and_bounded() {
    let mut cfg = config(31, v4_loopback());
    cfg.punch.timeout = Duration::from_millis(300);
    cfg.punch.probe_interval = Duration::from_millis(20);
    cfg.punch.max_probes_per_candidate = 100;
    let node = Node::bind(cfg).await.unwrap();

    let dead_port = {
        let socket = UdpSocket::bind(v4_loopback()).await.unwrap();
        socket.local_addr().unwrap().port()
    };
    let peer_key = DeviceKey::from_seed(&[32u8; 32]);
    let ticket = Ticket::issue(
        &peer_key,
        vec![Candidate::host(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            dead_port,
        )))],
        [9u8; 16],
        unix_now(),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .unwrap();

    let started = Instant::now();
    let err = node.connect(&ticket).await.unwrap_err();
    let elapsed = started.elapsed();
    // Windows may surface the ICMP reset as an I/O error, Unix as a timeout.
    assert!(
        matches!(
            err,
            NodeError::Punch(PunchError::TimedOut { .. }) | NodeError::Punch(PunchError::Io(_))
        ),
        "unexpected error: {err:?}"
    );
    assert!(elapsed < Duration::from_secs(10), "took {elapsed:?}");
}

#[tokio::test]
async fn peer_close_mid_exchange_is_typed_not_hang() {
    let (mut accepted, mut connected) = establish(21, 22, v4_loopback())
        .await
        .expect("IPv4 loopback");
    let waiter = tokio::spawn(async move { accepted.exchange(b"waiting").await });

    // Wait until the exchange request is in flight, then close.
    match connected.recv_frame().await.unwrap() {
        Frame::Message(message) => assert_eq!(message.payload, b"waiting"),
        other => panic!("unexpected frame {other:?}"),
    }
    connected.close(7, "bye").await;

    let outcome = timeout(Duration::from_secs(5), waiter)
        .await
        .expect("exchange hung after peer close")
        .expect("waiter panicked");
    let err = outcome.expect_err("exchange unexpectedly succeeded");
    assert!(
        matches!(
            err,
            NodeError::PeerClosed { code: 7, .. } | NodeError::Session(_)
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn peer_error_frame_mid_exchange_is_typed() {
    let (mut accepted, mut connected) = establish(23, 24, v4_loopback())
        .await
        .expect("IPv4 loopback");
    connected
        .send_frame(&Frame::Error(ErrorFrame {
            code: 42,
            message: "boom".into(),
        }))
        .await
        .unwrap();

    let err = timeout(Duration::from_secs(5), accepted.exchange(b"still there"))
        .await
        .expect("exchange hung after peer error")
        .expect_err("exchange unexpectedly succeeded");
    assert!(
        matches!(err, NodeError::PeerProtocolError { code: 42, .. }),
        "unexpected error: {err:?}"
    );

    connected.close(0, "done").await;
    accepted.close(0, "done").await;
}

async fn one_pair(index: u8) -> [u8; 16] {
    let (mut accepted, mut connected) = establish(40 + index * 2, 41 + index * 2, v4_loopback())
        .await
        .expect("IPv4 loopback");
    let id = accepted.session_id();
    assert_eq!(id, connected.session_id());

    connected.send_message(&[index]).await.unwrap();
    let message = accepted.exchange(b"ack").await.unwrap();
    assert_eq!(message.payload, vec![index]);

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
    id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_node_pairs_are_independent() {
    let (a, b, c, d) = tokio::join!(one_pair(0), one_pair(1), one_pair(2), one_pair(3));
    let ids: BTreeSet<[u8; 16]> = [a, b, c, d].into_iter().collect();
    assert_eq!(
        ids.len(),
        4,
        "session ids must be unique across concurrent pairs"
    );
}

#[tokio::test]
async fn outer_deadline_cancels_connect() {
    let mut cfg = config(51, v4_loopback());
    cfg.punch.timeout = Duration::from_secs(30);
    cfg.punch.probe_interval = Duration::from_millis(50);
    let node = Node::bind(cfg).await.unwrap();

    // Bound but silent peer: no ack, no ICMP unreachable.
    let silent = UdpSocket::bind(v4_loopback()).await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let peer_key = DeviceKey::from_seed(&[52u8; 32]);
    let ticket = Ticket::issue(
        &peer_key,
        vec![Candidate::host(silent_addr)],
        [3u8; 16],
        unix_now(),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .unwrap();

    let started = Instant::now();
    let outcome = timeout(Duration::from_millis(300), node.connect(&ticket)).await;
    assert!(outcome.is_err(), "outer deadline did not fire: {outcome:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
}

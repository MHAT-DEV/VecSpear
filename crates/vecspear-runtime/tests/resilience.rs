//! Round 11 resilience: fail-closed registry capacity, live identity
//! generations, bounded jitter and reachability classification.
//!
//! Every session here is loopback-only. No NAT, firewall or interface-change
//! behavior is claimed.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::time::timeout;
use vecspear_connectivity::ticket::unix_now;
use vecspear_connectivity::{Candidate, CandidatePolicy, Ticket};
use vecspear_identity::lifecycle::SessionBinding;
use vecspear_identity::DeviceKey;
use vecspear_protocol::Frame;
use vecspear_runtime::{
    connect_with_retry, retry_with_backoff, retry_with_jitter, CloseReason, ConnectionStatus,
    Jitter, Node, NodeConfig, NodeError, PeerSession, PunchError, Reachability, ReconnectPolicy,
    RevocationRegistry, IDENTITY_SUPERSEDED_CLOSE_CODE, IDENTITY_SUPERSEDED_CLOSE_REASON,
    REVOCATION_EXHAUSTED_CLOSE_REASON,
};
use vecspear_transport::TransportError;

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn config(seed: u8) -> NodeConfig {
    let mut config = NodeConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), key(seed));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_secs(5);
    config.punch.probe_interval = Duration::from_millis(20);
    config.punch.max_probes_per_candidate = 500;
    config.transport.connect_timeout = Duration::from_secs(5);
    config.transport.handshake_timeout = Duration::from_secs(5);
    config
}

/// A signed ticket whose only candidate is a bound but unresponsive loopback
/// socket. The socket is returned so the port stays reserved.
fn unreachable_ticket(identity: &DeviceKey) -> (Ticket, std::net::UdpSocket) {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve port");
    let addr = socket.local_addr().expect("reserved address");
    let ticket = Ticket::issue(
        identity,
        vec![Candidate::host(addr)],
        [7u8; 16],
        unix_now(),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .expect("issue ticket");
    (ticket, socket)
}

async fn pair(a: Node, b: Node) -> (PeerSession, PeerSession) {
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    (accepted.expect("accept"), connected.expect("connect"))
}

#[tokio::test]
async fn exhausted_registry_blocks_new_sessions() {
    let registry = Arc::new(RevocationRegistry::with_capacity(1));
    registry.revoke(key(90).device_id()).expect("fits");
    let (ticket, _reserved) = unreachable_ticket(&key(2));

    let mut cfg = config(1);
    cfg.revocation = Some(Arc::clone(&registry));
    cfg.punch.timeout = Duration::from_millis(100);
    let node = Node::bind(cfg).await.expect("bind dialer");
    assert!(node.revocation_exhausted());
    match node.connect(&ticket).await {
        Err(NodeError::RevocationRegistryExhausted { capacity }) => assert_eq!(capacity, 1),
        other => panic!("unexpected connect result: {other:?}"),
    }

    let mut cfg = config(3);
    cfg.revocation = Some(registry);
    cfg.punch.timeout = Duration::from_millis(100);
    let node = Node::bind(cfg).await.expect("bind acceptor");
    match node.accept(&ticket).await {
        Err(NodeError::RevocationRegistryExhausted { capacity }) => assert_eq!(capacity, 1),
        other => panic!("unexpected accept result: {other:?}"),
    }
}

#[tokio::test]
async fn exhausted_registry_makes_live_sessions_unusable() {
    let registry = Arc::new(RevocationRegistry::with_capacity(1));
    let mut a_cfg = config(4);
    a_cfg.revocation = Some(Arc::clone(&registry));
    let mut b_cfg = config(5);
    b_cfg.revocation = Some(Arc::clone(&registry));
    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(b_cfg).await.expect("bind b");
    let (mut accepted, mut connected) = pair(a, b).await;

    // Healthy while the registry still has room.
    accepted.send_message(b"before").await.expect("send before");
    match connected.recv_frame().await.expect("receive before") {
        Frame::Message(message) => assert_eq!(message.payload, b"before"),
        other => panic!("unexpected frame: {other:?}"),
    }

    registry
        .revoke(key(91).device_id())
        .expect("fills capacity");
    assert!(accepted.revocation_exhausted());

    match accepted.send_message(b"after").await {
        Err(NodeError::RevocationRegistryExhausted { capacity }) => assert_eq!(capacity, 1),
        other => panic!("unexpected send result: {other:?}"),
    }
    assert!(accepted.is_closed(), "exhaustion must close the connection");
    assert!(matches!(
        accepted.recv_frame().await,
        Err(NodeError::RevocationRegistryExhausted { .. })
    ));
    // The peer shares the registry, so its next operation fails closed too.
    assert!(matches!(
        connected.send_message(b"peer after").await,
        Err(NodeError::RevocationRegistryExhausted { .. })
    ));
}

#[tokio::test]
async fn generation_source_bump_closes_live_session_and_fails_typed() {
    let generation = Arc::new(AtomicU64::new(5));
    let mut a_cfg = config(6);
    a_cfg.identity_generation = 5;
    a_cfg.identity_generation_source = Some(Arc::clone(&generation));
    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(config(7)).await.expect("bind b");
    let (mut accepted, mut connected) = pair(a, b).await;

    accepted.send_message(b"before").await.expect("send before");
    connected.recv_frame().await.expect("receive before");

    generation.store(6, Ordering::Release);

    match accepted.send_message(b"after").await {
        Err(NodeError::StaleSession {
            session_generation: 5,
            current_generation: 6,
        }) => {}
        other => panic!("unexpected send result: {other:?}"),
    }
    assert!(
        accepted.is_closed(),
        "stale session must close the connection"
    );
    assert_eq!(accepted.status(), ConnectionStatus::LocallyClosed);
    assert!(matches!(
        accepted.recv_frame().await,
        Err(NodeError::StaleSession { .. })
    ));

    timeout(Duration::from_secs(5), connected.wait_closed())
        .await
        .expect("peer did not observe the supersession close");
    assert_eq!(connected.status(), ConnectionStatus::ClosedByPeer);
    assert_eq!(
        connected.close_reason(),
        Some(CloseReason::Peer {
            code: u64::from(IDENTITY_SUPERSEDED_CLOSE_CODE),
            reason: IDENTITY_SUPERSEDED_CLOSE_REASON.to_string(),
        })
    );
}

#[tokio::test]
async fn generation_source_bump_before_connect_refuses_admission() {
    let generation = Arc::new(AtomicU64::new(3));
    let mut cfg = config(8);
    cfg.identity_generation = 3;
    cfg.identity_generation_source = Some(Arc::clone(&generation));
    cfg.punch.timeout = Duration::from_millis(100);
    let node = Node::bind(cfg).await.expect("bind");
    generation.store(4, Ordering::Release);

    let (ticket, _reserved) = unreachable_ticket(&key(9));
    match node.connect(&ticket).await {
        Err(NodeError::StaleSession {
            session_generation: 3,
            current_generation: 4,
        }) => {}
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn static_generation_without_source_still_works() {
    let local = key(10).device_id();
    let mut a_cfg = config(10);
    a_cfg.identity_generation = 9;
    a_cfg.session_binding = Some(SessionBinding::new(local, 9));
    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(config(11)).await.expect("bind b");
    let (mut accepted, mut connected) = pair(a, b).await;

    assert_eq!(accepted.identity_generation(), 9);
    assert_eq!(connected.identity_generation(), 0);
    accepted
        .check_binding(&SessionBinding::new(local, 9))
        .expect("current binding matches");
    accepted.send_message(b"still works").await.expect("send");
    connected.recv_frame().await.expect("receive");

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[test]
fn jitter_ratio_is_validated() {
    assert!(Jitter::new(0.0).is_ok());
    assert!(Jitter::new(1.0).is_ok());
    for bad in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
        assert!(
            matches!(Jitter::new(bad), Err(NodeError::BadConfig(_))),
            "ratio {bad} must be rejected"
        );
    }
}

#[test]
fn jittered_backoff_stays_in_bounds_and_is_deterministic() {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(100),
        max_backoff: Duration::from_millis(250),
        multiplier: 2.0,
    };
    let jitter = Jitter::new(0.75).expect("valid jitter");
    for attempt in 0..12 {
        let base = policy.backoff(attempt);
        for sample in [0.0, 0.25, 0.5, 0.75, 1.0] {
            let delay = policy.jittered_backoff(attempt, jitter, sample);
            assert!(delay >= base, "jitter must not shorten the backoff");
            assert!(
                delay <= policy.max_backoff,
                "attempt {attempt} sample {sample} exceeded max_backoff: {delay:?}"
            );
            assert_eq!(delay, policy.jittered_backoff(attempt, jitter, sample));
        }
    }

    for attempt in 0..5 {
        assert_eq!(
            policy.jittered_backoff(attempt, Jitter::NONE, 0.9),
            policy.backoff(attempt),
            "Jitter::NONE must reproduce the plain backoff"
        );
    }

    // Out-of-range and non-finite samples clamp instead of escaping bounds.
    assert_eq!(
        policy.jittered_backoff(0, jitter, -1.0),
        policy.jittered_backoff(0, jitter, 0.0)
    );
    assert_eq!(
        policy.jittered_backoff(0, jitter, 2.0),
        policy.jittered_backoff(0, jitter, 1.0)
    );
    assert_eq!(
        policy.jittered_backoff(0, jitter, f64::NAN),
        policy.jittered_backoff(0, jitter, 0.0)
    );
}

#[tokio::test]
async fn jittered_retry_retries_dead_address_then_succeeds() {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(40),
        multiplier: 2.0,
    };
    let jitter = Jitter::new(1.0).expect("valid jitter");
    let samples = [0.0, 1.0, 0.5];
    let mut sample_index = 0usize;
    let mut attempts = Vec::new();
    let (dead_ticket, _reserved) = unreachable_ticket(&key(30));

    let session = retry_with_jitter(
        &policy,
        jitter,
        || {
            let sample = samples[sample_index.min(samples.len() - 1)];
            sample_index += 1;
            sample
        },
        NodeError::is_retryable,
        |attempt| {
            attempts.push(attempt);
            let dead_ticket = dead_ticket.clone();
            async move {
                if attempt == 0 {
                    let mut cfg = config(12);
                    cfg.punch.timeout = Duration::from_millis(100);
                    let node = Node::bind(cfg).await?;
                    return node.connect(&dead_ticket).await;
                }
                let listener = Node::bind(config(13)).await?;
                let dialer = Node::bind(config(14)).await?;
                let listener_ticket = listener.ticket().clone();
                let dialer_ticket = dialer.ticket().clone();
                let (accepted, connected) = tokio::join!(
                    listener.accept(&dialer_ticket),
                    dialer.connect(&listener_ticket)
                );
                let _accepted = accepted?;
                connected
            }
        },
    )
    .await
    .expect("second attempt succeeds");

    assert_eq!(attempts, vec![0, 1]);
    assert_eq!(sample_index, 1, "one jitter sample per retry");
    session.close(0, "done").await;
}

#[tokio::test]
async fn jittered_retry_stops_at_max_attempts() {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(2),
        multiplier: 2.0,
    };
    let jitter = Jitter::new(0.5).expect("valid jitter");
    let samples = Arc::new(AtomicUsize::new(0));
    let samples_in = Arc::clone(&samples);
    let mut attempts = 0u32;

    let result: Result<(), NodeError> = retry_with_jitter(
        &policy,
        jitter,
        move || {
            samples_in.fetch_add(1, Ordering::SeqCst);
            0.5
        },
        |_: &NodeError| true,
        |_| {
            attempts += 1;
            async {
                let mut cfg = config(15);
                cfg.punch.timeout = Duration::from_millis(50);
                let node = Node::bind(cfg).await?;
                let (dead_ticket, _reserved) = unreachable_ticket(&key(16));
                node.connect(&dead_ticket).await.map(|_| ())
            }
        },
    )
    .await;

    assert!(matches!(result, Err(NodeError::Punch(_))));
    assert_eq!(attempts, 3, "must stop at max_attempts");
    assert_eq!(
        samples.load(Ordering::SeqCst),
        2,
        "no jitter sample is drawn after the last attempt"
    );
}

#[tokio::test]
async fn jittered_retry_is_cancellation_safe() {
    let policy = ReconnectPolicy {
        max_attempts: 5,
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(30),
        multiplier: 1.0,
    };
    let jitter = Jitter::new(1.0).expect("valid jitter");
    let started = Instant::now();
    let outcome = timeout(
        Duration::from_millis(100),
        retry_with_jitter(
            &policy,
            jitter,
            || 0.5,
            |_: &NodeError| true,
            |_| async { Err::<(), NodeError>(NodeError::SelfConnection) },
        ),
    )
    .await;

    assert!(
        outcome.is_err(),
        "retry must still be sleeping: {outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "dropping the future must stop the backoff"
    );
}

#[tokio::test]
async fn each_retry_attempt_binds_a_fresh_node_socket() {
    let policy = ReconnectPolicy {
        max_attempts: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(1),
        multiplier: 1.0,
    };
    let bound: Arc<Mutex<Vec<Node>>> = Arc::new(Mutex::new(Vec::new()));
    let bound_in = Arc::clone(&bound);

    let result: Result<(), NodeError> = retry_with_backoff(
        &policy,
        |_: &NodeError| true,
        move |_| {
            let bound = Arc::clone(&bound_in);
            async move {
                let node = Node::bind(config(17)).await?;
                bound.lock().expect("lock").push(node);
                Err(NodeError::SelfConnection)
            }
        },
    )
    .await;

    assert!(matches!(result, Err(NodeError::SelfConnection)));
    let bound = bound.lock().expect("lock");
    assert_eq!(bound.len(), 2);
    assert_ne!(
        bound[0].local_addr(),
        bound[1].local_addr(),
        "each attempt must bind a fresh socket, so a changed address is picked up"
    );
}

#[tokio::test]
async fn connect_with_retry_rebuilds_config_per_attempt() {
    let policy = ReconnectPolicy {
        max_attempts: 2,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(1),
        multiplier: 1.0,
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_in = Arc::clone(&calls);
    let (ticket, _reserved) = unreachable_ticket(&key(18));

    let result = connect_with_retry(
        &policy,
        move || {
            calls_in.fetch_add(1, Ordering::SeqCst);
            let mut cfg = config(19);
            cfg.punch.timeout = Duration::from_millis(50);
            cfg.punch.probe_interval = Duration::from_millis(10);
            cfg
        },
        &ticket,
    )
    .await;

    assert!(matches!(result, Err(NodeError::Punch(_))));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        2,
        "one fresh config (and node) per attempt"
    );
}

#[test]
fn reachability_is_classified_from_actual_errors() {
    let io = |kind| NodeError::Io(io::Error::from(kind));
    assert_eq!(
        io(io::ErrorKind::NetworkDown).reachability(),
        Some(Reachability::Offline)
    );
    assert_eq!(
        io(io::ErrorKind::NetworkUnreachable).reachability(),
        Some(Reachability::Unreachable)
    );
    assert_eq!(
        io(io::ErrorKind::HostUnreachable).reachability(),
        Some(Reachability::Unreachable)
    );
    assert_eq!(
        io(io::ErrorKind::AddrNotAvailable).reachability(),
        Some(Reachability::Unreachable)
    );
    assert_eq!(
        io(io::ErrorKind::ConnectionRefused).reachability(),
        Some(Reachability::Refused)
    );
    assert_eq!(
        io(io::ErrorKind::ConnectionReset).reachability(),
        Some(Reachability::Refused)
    );
    assert_eq!(
        io(io::ErrorKind::TimedOut).reachability(),
        Some(Reachability::TimedOut)
    );
    assert_eq!(
        NodeError::Punch(PunchError::TimedOut {
            probes_sent: 0,
            probes_received: 0,
            acks_received: 0,
            done_sent: 0,
            done_received: 0,
            done_acks_received: 0,
            send_errors: 0,
        })
        .reachability(),
        Some(Reachability::TimedOut)
    );
    assert_eq!(
        NodeError::Transport(TransportError::ConnectTimeout).reachability(),
        Some(Reachability::TimedOut)
    );
    assert_eq!(
        NodeError::Transport(TransportError::HandshakeTimeout).reachability(),
        Some(Reachability::TimedOut)
    );
    assert_eq!(NodeError::SelfConnection.reachability(), None);
    assert_eq!(
        NodeError::PeerRevoked {
            device_id: key(20).device_id()
        }
        .reachability(),
        None
    );
}

#[tokio::test]
async fn dead_address_error_gets_a_reachability_class() {
    let mut cfg = config(21);
    cfg.punch.timeout = Duration::from_millis(300);
    cfg.punch.probe_interval = Duration::from_millis(20);
    cfg.punch.max_probes_per_candidate = 100;
    let node = Node::bind(cfg).await.expect("bind");
    let (ticket, _reserved) = unreachable_ticket(&key(22));

    let err = node.connect(&ticket).await.expect_err("dead address");
    assert!(
        matches!(
            err.reachability(),
            Some(Reachability::TimedOut | Reachability::Refused | Reachability::Unreachable)
        ),
        "unexpected reachability for {err:?}"
    );
}

#[tokio::test]
async fn exhausted_registry_close_reason_is_visible_to_the_peer() {
    // One node owns the exhausted registry; the peer only observes the close.
    let registry = Arc::new(RevocationRegistry::with_capacity(1));
    let mut a_cfg = config(23);
    a_cfg.revocation = Some(Arc::clone(&registry));
    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(config(24)).await.expect("bind b");
    let (mut accepted, connected) = pair(a, b).await;

    registry
        .revoke(key(92).device_id())
        .expect("fills capacity");
    assert!(matches!(
        accepted.send_message(b"blocked").await,
        Err(NodeError::RevocationRegistryExhausted { .. })
    ));

    timeout(Duration::from_secs(5), connected.wait_closed())
        .await
        .expect("peer did not observe the exhaustion close");
    assert_eq!(
        connected.close_reason(),
        Some(CloseReason::Peer {
            code: u64::from(vecspear_runtime::REVOCATION_CLOSE_CODE),
            reason: REVOCATION_EXHAUSTED_CLOSE_REASON.to_string(),
        })
    );
}

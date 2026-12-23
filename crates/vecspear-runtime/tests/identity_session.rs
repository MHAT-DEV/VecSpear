//! Identity policy and session-binding integration.
//!
//! Covers peer and local revocation, the authenticated device ids exposed by
//! [`PeerSession`], and the generation carried by a [`SessionBinding`].
//!
//! Loopback only. The runtime does not own the identity lifecycle directory:
//! these tests exercise the values supplied through [`NodeConfig`], not an
//! external rotation or a durable lifecycle record.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use vecspear_connectivity::ticket::unix_now;
use vecspear_connectivity::{Candidate, CandidatePolicy, Ticket};
use vecspear_identity::lifecycle::SessionBinding;
use vecspear_identity::DeviceKey;
use vecspear_protocol::Frame;
use vecspear_runtime::{
    retry_with_backoff, CloseReason, ConnectionStatus, Node, NodeConfig, NodeError, PeerSession,
    ReconnectPolicy, RevocationError, RevocationRegistry, REVOCATION_CLOSE_CODE,
    REVOCATION_CLOSE_REASON,
};
use vecspear_transport::TransportError;

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn config(seed: u8) -> NodeConfig {
    let mut config = NodeConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), key(seed));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_secs(5);
    config
}

/// A signed ticket whose only candidate is a bound but unresponsive loopback
/// socket. The socket is returned so the port stays reserved: if a punch ran,
/// it would time out instead of reaching a peer.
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
async fn revoked_peer_is_rejected_on_connect_before_punching() {
    let peer_key = key(2);
    let peer_id = peer_key.device_id();
    let (ticket, _reserved) = unreachable_ticket(&peer_key);

    let mut cfg = config(1);
    cfg.revoked_peers.insert(peer_id);
    // A punch that ran would fail in this window; the typed error must arrive
    // first.
    cfg.punch.timeout = Duration::from_millis(100);
    let node = Node::bind(cfg).await.expect("bind");

    match node.connect(&ticket).await {
        Err(NodeError::PeerRevoked { device_id }) => assert_eq!(device_id, peer_id),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn revoked_peer_is_rejected_on_accept_before_punching() {
    let peer_key = key(3);
    let peer_id = peer_key.device_id();
    let (ticket, _reserved) = unreachable_ticket(&peer_key);

    let mut cfg = config(4);
    cfg.revoked_peers.insert(peer_id);
    cfg.punch.timeout = Duration::from_millis(100);
    let node = Node::bind(cfg).await.expect("bind");

    match node.accept(&ticket).await {
        Err(NodeError::PeerRevoked { device_id }) => assert_eq!(device_id, peer_id),
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn revoked_local_identity_is_rejected_at_bind() {
    let mut cfg = config(5);
    let local = cfg.identity.device_id();
    cfg.revoked_peers.insert(local);

    match Node::bind(cfg).await {
        Err(NodeError::LocalIdentityRevoked) => {}
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn non_revoked_loopback_pair_still_works() {
    let mut a_cfg = config(6);
    a_cfg.revoked_peers.insert(key(90).device_id());
    let mut b_cfg = config(7);
    b_cfg.revoked_peers.insert(key(91).device_id());

    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(b_cfg).await.expect("bind b");
    let (mut accepted, mut connected) = pair(a, b).await;

    connected.send_message(b"hello").await.expect("send");
    match accepted.recv_frame().await.expect("receive") {
        Frame::Message(message) => assert_eq!(message.payload, b"hello"),
        other => panic!("unexpected frame: {other:?}"),
    }

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn peer_device_id_matches_ticket_identity() {
    let a_id = key(10).device_id();
    let b_id = key(11).device_id();
    let a = Node::bind(config(10)).await.expect("bind a");
    let b = Node::bind(config(11)).await.expect("bind b");
    let b_ticket = b.ticket().clone();
    let ticket_identity = a
        .verify_ticket(&b_ticket)
        .expect("peer ticket verifies")
        .device_id();

    let (accepted, connected) = pair(a, b).await;
    assert_eq!(ticket_identity, b_id);
    assert_eq!(accepted.peer_device_id(), b_id);
    assert_eq!(accepted.peer_id(), accepted.peer_device_id());
    assert_eq!(accepted.local_device_id(), a_id);
    assert_eq!(connected.peer_device_id(), a_id);
    assert_eq!(connected.local_device_id(), b_id);

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn matching_session_binding_is_accepted_and_generation_is_exposed() {
    let a_id = key(12).device_id();
    let mut a_cfg = config(12);
    a_cfg.identity_generation = 7;
    a_cfg.session_binding = Some(SessionBinding::new(a_id, 7));

    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(config(13)).await.expect("bind b");
    let (accepted, connected) = pair(a, b).await;

    assert_eq!(accepted.identity_generation(), 7);
    assert_eq!(connected.identity_generation(), 0);

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn session_binding_generation_mismatch_is_rejected_at_bind() {
    let local = key(14).device_id();
    let mut cfg = config(14);
    cfg.identity_generation = 4;
    cfg.session_binding = Some(SessionBinding::new(local, 3));

    match Node::bind(cfg).await {
        Err(NodeError::SessionBindingMismatch {
            bound_device,
            bound_generation,
            local_device,
            local_generation,
        }) => {
            assert_eq!(bound_device, local);
            assert_eq!(bound_generation, 3);
            assert_eq!(local_device, local);
            assert_eq!(local_generation, 4);
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn session_binding_device_mismatch_is_rejected_at_bind() {
    let local = key(15).device_id();
    let foreign = key(16).device_id();
    let mut cfg = config(15);
    cfg.session_binding = Some(SessionBinding::new(foreign, 0));

    match Node::bind(cfg).await {
        Err(NodeError::SessionBindingMismatch {
            bound_device,
            local_device,
            ..
        }) => {
            assert_eq!(bound_device, foreign);
            assert_eq!(local_device, local);
        }
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn revoked_peers_seed_the_registry() {
    let peer = key(20).device_id();
    let mut cfg = config(21);
    cfg.revoked_peers.insert(peer);
    let node = Node::bind(cfg).await.expect("bind");

    assert!(node.revocation().is_revoked(peer));
    assert_eq!(node.revocation().revoked_len(), 1);
}

#[tokio::test]
async fn registry_local_revocation_is_rejected_at_bind() {
    let mut cfg = config(22);
    let registry = Arc::new(RevocationRegistry::new());
    registry
        .revoke(cfg.identity.device_id())
        .expect("within capacity");
    cfg.revocation = Some(registry);

    assert!(matches!(
        Node::bind(cfg).await,
        Err(NodeError::LocalIdentityRevoked)
    ));
}

#[tokio::test]
async fn registry_revocation_is_rejected_before_connect_and_accept() {
    let peer_key = key(23);
    let peer_id = peer_key.device_id();
    let (ticket, _reserved) = unreachable_ticket(&peer_key);

    let registry = Arc::new(RevocationRegistry::new());
    registry.revoke(peer_id).expect("within capacity");

    let mut cfg = config(24);
    cfg.revocation = Some(Arc::clone(&registry));
    cfg.punch.timeout = Duration::from_millis(100);
    let node = Node::bind(cfg).await.expect("bind dialer");
    match node.connect(&ticket).await {
        Err(NodeError::PeerRevoked { device_id }) => assert_eq!(device_id, peer_id),
        other => panic!("unexpected connect result: {other:?}"),
    }

    let mut cfg = config(25);
    cfg.revocation = Some(registry);
    cfg.punch.timeout = Duration::from_millis(100);
    let node = Node::bind(cfg).await.expect("bind acceptor");
    match node.accept(&ticket).await {
        Err(NodeError::PeerRevoked { device_id }) => assert_eq!(device_id, peer_id),
        other => panic!("unexpected accept result: {other:?}"),
    }
}

#[tokio::test]
async fn registry_revocation_closes_live_session_and_fails_typed() {
    let registry = Arc::new(RevocationRegistry::new());
    let mut a_cfg = config(26);
    a_cfg.revocation = Some(Arc::clone(&registry));
    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(config(27)).await.expect("bind b");
    let (mut accepted, mut connected) = pair(a, b).await;
    let peer_id = accepted.peer_device_id();

    assert_eq!(accepted.status(), ConnectionStatus::Open);
    assert_eq!(accepted.close_reason(), None);
    assert_eq!(registry.session_count(), 1);

    registry.revoke(peer_id).expect("within capacity");

    assert_eq!(
        registry.session_count(),
        0,
        "revoke removes the registration"
    );
    assert_eq!(accepted.status(), ConnectionStatus::LocallyClosed);
    assert!(accepted.is_closed());
    assert!(matches!(
        accepted.send_message(b"after revoke").await,
        Err(NodeError::PeerRevoked { device_id }) if device_id == peer_id
    ));
    assert!(matches!(
        accepted.recv_frame().await,
        Err(NodeError::PeerRevoked { device_id }) if device_id == peer_id
    ));

    // The peer observes the typed QUIC close code and non-secret reason.
    tokio::time::timeout(Duration::from_secs(5), connected.wait_closed())
        .await
        .expect("peer did not observe the revocation close");
    assert_eq!(connected.status(), ConnectionStatus::ClosedByPeer);
    assert_eq!(
        connected.close_reason(),
        Some(CloseReason::Peer {
            code: u64::from(REVOCATION_CLOSE_CODE),
            reason: REVOCATION_CLOSE_REASON.to_string(),
        })
    );
    assert!(connected.recv_frame().await.is_err());

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn registry_deregisters_closed_session() {
    let registry = Arc::new(RevocationRegistry::new());
    let mut a_cfg = config(28);
    a_cfg.revocation = Some(Arc::clone(&registry));
    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(config(29)).await.expect("bind b");
    let (accepted, connected) = pair(a, b).await;

    assert_eq!(registry.session_count(), 1);
    accepted.close(0, "done").await;
    assert_eq!(registry.session_count(), 0, "drop must deregister");
    connected.close(0, "done").await;
}

#[test]
fn revocation_registry_is_capacity_bounded() {
    let registry = RevocationRegistry::with_capacity(2);
    let first = key(30).device_id();
    let second = key(31).device_id();
    let third = key(32).device_id();

    registry.revoke(first).expect("first fits");
    registry.revoke(second).expect("second fits");
    assert_eq!(registry.revoked_len(), 2);
    assert_eq!(registry.capacity(), 2);

    assert!(matches!(
        registry.revoke(third),
        Err(RevocationError::Full { capacity: 2 })
    ));
    assert_eq!(registry.revoked_len(), 2, "a full registry must not grow");
    assert!(registry.is_revoked(first));
    assert!(registry.is_revoked(second));
    assert!(!registry.is_revoked(third));

    // Re-revoking a known id is idempotent and needs no capacity.
    registry.revoke(first).expect("already revoked");
    assert_eq!(registry.revoked_len(), 2);
}

#[tokio::test]
async fn reconnect_policy_retries_dead_address_then_succeeds() {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(10),
        max_backoff: Duration::from_millis(40),
        multiplier: 2.0,
    };
    assert_eq!(policy.backoff(0), Duration::from_millis(10));
    assert_eq!(policy.backoff(1), Duration::from_millis(20));
    assert_eq!(policy.backoff(2), Duration::from_millis(40));
    assert_eq!(
        policy.backoff(9),
        Duration::from_millis(40),
        "backoff must be capped"
    );

    // A reserved but unresponsive port: the first attempt can only time out.
    let (dead_ticket, _reserved) = unreachable_ticket(&key(33));
    let mut attempts = Vec::new();
    let session = retry_with_backoff(&policy, NodeError::is_retryable, |attempt| {
        attempts.push(attempt);
        let dead_ticket = dead_ticket.clone();
        async move {
            if attempt == 0 {
                let mut cfg = config(34);
                cfg.punch.timeout = Duration::from_millis(100);
                let node = Node::bind(cfg).await?;
                return node.connect(&dead_ticket).await;
            }
            let listener = Node::bind(config(35)).await?;
            let dialer = Node::bind(config(36)).await?;
            let listener_ticket = listener.ticket().clone();
            let dialer_ticket = dialer.ticket().clone();
            let (accepted, connected) = tokio::join!(
                listener.accept(&dialer_ticket),
                dialer.connect(&listener_ticket)
            );
            let _accepted = accepted?;
            connected
        }
    })
    .await
    .expect("second attempt succeeds");

    assert_eq!(attempts, vec![0, 1]);
    session.close(0, "done").await;
}

#[tokio::test]
async fn reconnect_policy_gives_up_after_max_attempts() {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(1),
        max_backoff: Duration::from_millis(2),
        multiplier: 2.0,
    };
    let mut attempts = 0u32;
    let result: Result<(), NodeError> =
        retry_with_backoff(&policy, NodeError::is_retryable, |_| {
            attempts += 1;
            async {
                let mut cfg = config(37);
                cfg.punch.timeout = Duration::from_millis(100);
                let node = Node::bind(cfg).await?;
                let (dead_ticket, _reserved) = unreachable_ticket(&key(38));
                node.connect(&dead_ticket).await.map(|_| ())
            }
        })
        .await;

    assert!(
        matches!(&result, Err(NodeError::Punch(_))),
        "unexpected result: {result:?}"
    );
    assert_eq!(attempts, 3, "must stop at max_attempts");
}

#[test]
fn only_transient_node_errors_are_retryable() {
    let peer = key(39).device_id();
    assert!(!NodeError::PeerRevoked { device_id: peer }.is_retryable());
    assert!(!NodeError::SelfConnection.is_retryable());
    assert!(!NodeError::LocalIdentityRevoked.is_retryable());
    assert!(NodeError::Transport(TransportError::ConnectTimeout).is_retryable());
    assert!(!NodeError::Transport(TransportError::PeerRevoked { device_id: peer }).is_retryable());
}

#[tokio::test]
async fn session_binding_check_detects_superseded_generation() {
    let local = key(40).device_id();
    let mut a_cfg = config(40);
    a_cfg.identity_generation = 3;
    a_cfg.session_binding = Some(SessionBinding::new(local, 3));
    let a = Node::bind(a_cfg).await.expect("bind a");
    let b = Node::bind(config(41)).await.expect("bind b");
    let (accepted, connected) = pair(a, b).await;

    assert_eq!(
        accepted.session_binding(),
        Some(SessionBinding::new(local, 3))
    );
    accepted
        .check_binding(&SessionBinding::new(local, 3))
        .expect("current binding matches");
    assert!(matches!(
        accepted.check_binding(&SessionBinding::new(local, 4)),
        Err(NodeError::SessionBindingMismatch {
            bound_generation: 4,
            local_generation: 3,
            ..
        })
    ));

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

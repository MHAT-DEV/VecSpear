//! Round 12 path migration and message resume over direct loopback sessions.
//!
//! These tests prove the local mechanism only: rebinding a QUIC client socket
//! on loopback and resuming stable message ids. They say nothing about Wi-Fi,
//! mobile data, NAT rebinding or interface-change detection on a real device.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::time::timeout;
use vecspear_connectivity::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::{Frame, Pong};
use vecspear_runtime::{
    InboundDedup, Node, NodeConfig, NodeError, OutboundState, Outbox, PathEvent, PathFailureKind,
    PathPolicy, PathState, PeerSession, TrackedEvent,
};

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

async fn pair(a: Node, b: Node) -> (PeerSession, PeerSession) {
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    (accepted.expect("accept"), connected.expect("connect"))
}

fn loopback_policy(timeout: Duration) -> PathPolicy {
    PathPolicy {
        max_attempts: 1,
        validation_timeout: timeout,
    }
}

#[tokio::test]
async fn initiator_migrates_and_session_keeps_working() {
    let a = Node::bind(config(1)).await.expect("bind a");
    let b = Node::bind(config(2)).await.expect("bind b");
    let (mut accepted, mut connected) = pair(a, b).await;
    assert!(connected.can_migrate(), "initiator can migrate");
    assert!(!accepted.can_migrate(), "accept side cannot migrate");
    assert_eq!(connected.path_diagnostics().state, PathState::Direct);

    let peer = async {
        // Answer the migration ping.
        match timeout(Duration::from_secs(10), accepted.recv_frame())
            .await
            .expect("peer ping timeout")
            .expect("peer receive")
        {
            Frame::Ping(ping) => {
                accepted
                    .send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                    .await
                    .expect("pong");
            }
            other => panic!("unexpected pre-migration frame: {other:?}"),
        }
        // Receive the post-migration message and answer it.
        match timeout(Duration::from_secs(10), accepted.recv_frame())
            .await
            .expect("peer message timeout")
            .expect("peer receive")
        {
            Frame::Message(message) => {
                assert_eq!(message.payload, b"after-migration");
                accepted.send_message(b"reply").await.expect("reply");
            }
            other => panic!("unexpected post-migration frame: {other:?}"),
        }
    };

    let migrated = async {
        let report = connected
            .migrate_local_addr(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                loopback_policy(Duration::from_secs(5)),
            )
            .await
            .expect("migration");
        assert_eq!(report.attempts, 1);
        assert_eq!(report.diagnostics.state, PathState::Migrated);
        assert!(report.diagnostics.validated);
        connected
            .send_message(b"after-migration")
            .await
            .expect("send after migration");
        match connected.recv_frame().await.expect("receive reply") {
            Frame::Message(message) => assert_eq!(message.payload, b"reply"),
            other => panic!("unexpected reply frame: {other:?}"),
        }
        report
    };

    let (report, ()) = tokio::join!(migrated, peer);
    assert_eq!(report.diagnostics.state, PathState::Migrated);
    assert_eq!(connected.path_diagnostics().state, PathState::Migrated);
    assert!(connected.path_diagnostics().validated);
}

#[tokio::test]
async fn accept_side_rejects_migration_with_typed_error() {
    let a = Node::bind(config(3)).await.expect("bind a");
    let b = Node::bind(config(4)).await.expect("bind b");
    let (mut accepted, _connected) = pair(a, b).await;
    match accepted
        .migrate_local_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            loopback_policy(Duration::from_millis(200)),
        )
        .await
    {
        Err(NodeError::PathMigrationUnsupported) => {}
        other => panic!("expected typed unsupported error, got {other:?}"),
    }
}

#[tokio::test]
async fn unusable_bind_address_fails_closed() {
    let a = Node::bind(config(5)).await.expect("bind a");
    let b = Node::bind(config(6)).await.expect("bind b");
    let (_accepted, mut connected) = pair(a, b).await;

    // Reserve an address so the migration bind is guaranteed to fail.
    let reserved = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("reserve");
    let taken = reserved.local_addr().expect("reserved address");

    match connected
        .migrate_local_addr(taken, loopback_policy(Duration::from_millis(200)))
        .await
    {
        Err(error @ NodeError::PathMigrationFailed { reason, .. }) => {
            assert_eq!(reason, PathFailureKind::InvalidAddress);
            assert!(error.is_retryable());
        }
        other => panic!("expected typed migration failure, got {other:?}"),
    }
    assert!(
        connected.is_closed(),
        "failure must not pretend the path works"
    );
    assert_eq!(
        connected.path_diagnostics().state,
        PathState::ReconnectRequired
    );
}

#[tokio::test]
async fn unvalidated_path_is_never_reported_as_migrated() {
    let a = Node::bind(config(7)).await.expect("bind a");
    let b = Node::bind(config(8)).await.expect("bind b");
    let (_accepted, mut connected) = pair(a, b).await;

    // The peer never reads, so it cannot answer the validation ping.
    match connected
        .migrate_local_addr(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            loopback_policy(Duration::from_millis(250)),
        )
        .await
    {
        Err(NodeError::PathMigrationFailed { reason, attempts }) => {
            assert_eq!(reason, PathFailureKind::ValidationTimeout);
            assert_eq!(attempts, 1);
        }
        other => panic!("expected validation timeout, got {other:?}"),
    }
    let diagnostics = connected.path_diagnostics();
    assert_eq!(diagnostics.state, PathState::ReconnectRequired);
    assert!(!diagnostics.validated);
    assert_eq!(
        diagnostics.last_failure,
        Some(PathFailureKind::ValidationTimeout)
    );
}

#[tokio::test]
async fn network_events_are_typed_and_never_claim_validation() {
    let a = Node::bind(config(13)).await.expect("bind a");
    let b = Node::bind(config(14)).await.expect("bind b");
    let (_accepted, mut connected) = pair(a, b).await;

    let diagnostics = connected
        .note_path_event(PathEvent::NetworkLost)
        .expect("network lost");
    assert_eq!(diagnostics.state, PathState::Suspended);
    assert!(!diagnostics.validated);

    let diagnostics = connected
        .note_path_event(PathEvent::NetworkRestored)
        .expect("network restored");
    assert_eq!(diagnostics.state, PathState::Suspect);
    assert!(!diagnostics.validated, "restore is not validation");

    assert!(matches!(
        connected.note_path_event(PathEvent::MigrationValidated),
        Err(NodeError::Session(_))
    ));
    assert_eq!(
        connected.path_diagnostics().state,
        PathState::Suspect,
        "illegal event changes nothing"
    );
}

#[tokio::test]
async fn outbox_resume_dedups_and_never_fakes_acknowledgement() {
    let a = Node::bind(config(9)).await.expect("bind a");
    let b = Node::bind(config(10)).await.expect("bind b");
    let (mut accepted, mut connected) = pair(a, b).await;

    let mut outbox = Outbox::new(8, 1024).expect("outbox");
    let mut dedup = InboundDedup::new(8).expect("dedup");
    let mut peer_outbox = Outbox::new(8, 1024).expect("peer outbox");
    let mut peer_dedup = InboundDedup::new(8).expect("peer dedup");

    let id = connected
        .send_tracked(&mut outbox, b"hello")
        .await
        .expect("send tracked");
    match accepted
        .next_tracked(&mut peer_dedup, &mut peer_outbox)
        .await
        .expect("receive tracked")
    {
        TrackedEvent::Delivered {
            id: received,
            payload,
            ack_sent,
        } => {
            assert_eq!(received, id);
            assert_eq!(payload, b"hello");
            assert!(ack_sent);
        }
        other => panic!("expected delivery, got {other:?}"),
    }

    // Lose the session before the acknowledgement is processed.
    outbox.on_session_lost();
    assert_eq!(outbox.state(id), Some(OutboundState::Ambiguous));
    connected.close(0, "test loss").await;
    accepted.wait_closed().await;

    // A fresh direct session resumes the same stable id.
    let a2 = Node::bind(config(11)).await.expect("bind a2");
    let b2 = Node::bind(config(12)).await.expect("bind b2");
    let (mut accepted2, mut connected2) = pair(a2, b2).await;
    assert_eq!(
        connected2.resume_outbox(&mut outbox).await.expect("resume"),
        1
    );

    // The receiver remembers the id and suppresses the duplicate payload.
    match accepted2
        .next_tracked(&mut peer_dedup, &mut peer_outbox)
        .await
        .expect("receive duplicate")
    {
        TrackedEvent::Duplicate { id: received } => assert_eq!(received, id),
        other => panic!("expected duplicate, got {other:?}"),
    }

    // Only the real acknowledgement clears the outbox.
    assert!(!outbox.is_empty());
    match connected2
        .next_tracked(&mut dedup, &mut outbox)
        .await
        .expect("receive ack")
    {
        TrackedEvent::Acknowledged { id: acked } => assert_eq!(acked, id),
        other => panic!("expected acknowledgement, got {other:?}"),
    }
    assert!(outbox.is_empty());
}

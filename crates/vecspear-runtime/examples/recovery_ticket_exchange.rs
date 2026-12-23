//! Fresh-ticket exchange through an application-owned bounded channel.
//!
//! Run:
//!
//! ```text
//! cargo run -p vecspear-runtime --example recovery_ticket_exchange
//! ```
//!
//! The peer changes its UDP address. A new signed ticket is delivered through
//! an in-process channel (standing in for the application's authenticated
//! signaling path, which VecSpear does not provide). Recovery binds that ticket
//! to the current generation, reconnects, resends an unacknowledged message
//! with the same id and clears it only after a real acknowledgement.
//!
//! This is loopback evidence only. It is not NAT traversal evidence.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::timeout;
use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::{ack_control, Frame};
use vecspear_runtime::{
    Node, NodeConfig, NodeIdentity, OutboxStatus, PeerEvent, PeerManager, PeerManagerConfig,
    PeerRegistration, PeerState,
};

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn node_config(seed: u8) -> NodeConfig {
    let mut config = NodeConfig::new(loopback(), key(seed));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_millis(150);
    config.punch.probe_interval = Duration::from_millis(25);
    config.punch.max_probes_per_candidate = 20;
    config
}

async fn wait_connected(manager: &PeerManager, peer: vecspear_identity::DeviceId) {
    timeout(Duration::from_secs(10), async {
        loop {
            if matches!(manager.peer_state(peer), Some(PeerState::Connected { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("peer did not connect");
}

async fn wait_recovering(manager: &PeerManager, peer: vecspear_identity::DeviceId) {
    timeout(Duration::from_secs(10), async {
        loop {
            if matches!(manager.peer_state(peer), Some(PeerState::Recovering { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("peer did not start recovering");
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = PeerManagerConfig {
        candidate_policy: CandidatePolicy::loopback_for_tests(),
        ipv4_bind_ip: Some(Ipv4Addr::LOCALHOST),
        attempt_timeout: Duration::from_secs(2),
        ipv6_attempt_timeout: Duration::from_millis(200),
        command_timeout: Duration::from_secs(3),
        punch: vecspear_runtime::PunchConfig {
            timeout: Duration::from_millis(100),
            probe_interval: Duration::from_millis(25),
            max_probes_per_candidate: 20,
        },
        ..PeerManagerConfig::default()
    };
    config.recovery.max_stale_ticket_attempts = 1;
    config.recovery.resolve_simultaneous = false;
    config.recovery.policy.max_attempts = 3;
    config.recovery.policy.initial_backoff = Duration::from_millis(20);
    config.recovery.policy.max_backoff = Duration::from_millis(40);

    let manager = PeerManager::new(NodeIdentity::from_key(key(90)), config)?;

    // First address of the peer.
    let first_peer = Node::bind(node_config(91)).await?;
    let peer = first_peer.device_id();
    let (local_sender, mut local_tickets) = mpsc::channel(16);
    // This channel is the application-owned signaling handoff. It is bounded
    // and separate from the payload transport.
    let (fresh_sender, fresh_receiver) = mpsc::channel(2);
    manager.register(
        PeerRegistration::accept(peer, first_peer.ticket().clone())
            .with_local_tickets(local_sender)
            .with_recovery_tickets(fresh_receiver),
    )?;

    manager.start(peer).await?;
    let first_local = local_tickets.recv().await.expect("first local ticket");
    let mut first_session = first_peer.connect(&first_local).await?;
    wait_connected(&manager, peer).await;

    // A message written but not acknowledged before the peer moves.
    let id = [0x42u8; 16];
    assert_eq!(
        manager.send_reliable(peer, id, b"survive").await?,
        OutboxStatus::Sent
    );
    match timeout(Duration::from_secs(2), first_session.recv_frame()).await?? {
        Frame::Message(message) => assert_eq!(message.id, id),
        other => return Err(format!("unexpected frame {other:?}").into()),
    }

    // Same identity, new address.
    let second_peer = Node::bind(node_config(91)).await?;
    manager.recover(peer).await?;
    wait_recovering(&manager, peer).await;
    fresh_sender.send(second_peer.ticket().clone()).await?;

    // Attempt 1 used the old ticket; attempt 2 gets the fresh one.
    let _stale = local_tickets.recv().await.expect("stale attempt ticket");
    let fresh_local = local_tickets.recv().await.expect("fresh attempt ticket");
    let mut second_session = second_peer.connect(&fresh_local).await?;
    wait_connected(&manager, peer).await;

    // The replacement session resends the same id.
    match timeout(Duration::from_secs(2), second_session.recv_frame()).await?? {
        Frame::Message(message) => {
            assert_eq!(message.id, id);
            assert_eq!(message.payload, b"survive");
        }
        other => return Err(format!("unexpected frame {other:?}").into()),
    }
    second_session
        .send_frame(&Frame::Message(ack_control(id)))
        .await?;
    second_session
        .send_message_with_id([0x43u8; 16], b"marker")
        .await?;
    let marker = manager.recv_reliable(peer).await?;
    assert_eq!(marker.id, [0x43u8; 16]);
    assert_eq!(
        manager.delivery_state(peer, id),
        Some(OutboxStatus::Acknowledged)
    );

    let snapshot = manager.peer_snapshot(peer).expect("peer snapshot");
    println!(
        "recovered: state={:?} recovery_successes={} tickets_accepted={} outbox={:?}",
        snapshot.state,
        snapshot.counters.recovery_successes,
        snapshot.counters.recovery_tickets_accepted,
        manager.outbox_snapshot(peer),
    );
    assert!(snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::RecoveryFinished { .. })));

    manager.shutdown().await;
    Ok(())
}

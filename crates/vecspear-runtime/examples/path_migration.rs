//! Path migration and tracked-message resume over one direct session.
//!
//! Run with: `cargo run -p vecspear-runtime --example path_migration`
//!
//! Everything here is loopback. The migration proves the local rebind and
//! validation mechanism, not Wi-Fi to mobile-data continuity. The tracked
//! exchange shows a stable message id and a real acknowledgement; it does not
//! promise exactly-once delivery.

use std::net::SocketAddr;
use std::time::Duration;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::{Frame, Pong};
use vecspear_runtime::{
    InboundDedup, Node, NodeConfig, Outbox, PathPolicy, PeerSession, TrackedEvent,
};

fn loopback_config(seed: u8) -> NodeConfig {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid address");
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = CandidatePolicy {
        allow_loopback: true,
        ..CandidatePolicy::default()
    };
    config
}

/// Answer the migration ping, then hand the session back.
async fn answer_migration_ping(
    mut accepted: PeerSession,
) -> Result<PeerSession, Box<dyn std::error::Error>> {
    match accepted.recv_frame().await? {
        Frame::Ping(ping) => {
            accepted
                .send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                .await?;
            Ok(accepted)
        }
        other => Err(format!("unexpected pre-migration frame: {other:?}").into()),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Node::bind(loopback_config(83)).await?;
    let bob = Node::bind(loopback_config(84)).await?;
    let alice_ticket = alice.ticket().clone();
    let bob_ticket = bob.ticket().clone();
    let (accepted, connected) = tokio::join!(alice.accept(&bob_ticket), bob.connect(&alice_ticket));
    let accepted = accepted?;
    let mut connected = connected?;

    println!("path before migration: {:?}", connected.path_diagnostics());
    println!(
        "initiator can migrate: {}, accept side can migrate: {}",
        connected.can_migrate(),
        accepted.can_migrate()
    );

    let policy = PathPolicy {
        max_attempts: 1,
        validation_timeout: Duration::from_secs(5),
    };
    let migration =
        connected.migrate_local_addr("127.0.0.1:0".parse().expect("valid bind address"), policy);
    let (report, accepted) = tokio::join!(migration, answer_migration_ping(accepted));
    let report = report?;
    let mut accepted = accepted?;
    println!(
        "migrated after {} attempt(s) in {:?}: {:?}",
        report.attempts, report.elapsed, report.diagnostics
    );

    let mut outbox = Outbox::new(8, 1024)?;
    let mut dedup = InboundDedup::new(8)?;
    let mut peer_outbox = Outbox::new(8, 1024)?;
    let mut peer_dedup = InboundDedup::new(8)?;

    let id = connected
        .send_tracked(&mut outbox, b"hello after migration")
        .await?;
    match accepted
        .next_tracked(&mut peer_dedup, &mut peer_outbox)
        .await?
    {
        TrackedEvent::Delivered {
            id: received,
            payload,
            ack_sent,
        } => println!(
            "peer delivered id={:?} payload={:?} ack_sent={ack_sent}",
            received, payload
        ),
        other => return Err(format!("expected delivery, got {other:?}").into()),
    }
    match connected.next_tracked(&mut dedup, &mut outbox).await? {
        TrackedEvent::Acknowledged { id: acked } => {
            println!(
                "sender acknowledged id={acked:?}, outbox empty={}",
                outbox.is_empty()
            );
        }
        other => return Err(format!("expected acknowledgement, got {other:?}").into()),
    }
    println!("stable message id was {id:?}");

    connected.close(0, "demo done").await;
    accepted.close(0, "demo done").await;
    Ok(())
}

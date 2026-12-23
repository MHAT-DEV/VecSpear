//! Two nodes, one direct session, one message each way.
//!
//! Run with: `cargo run -p vecspear-runtime --example loopback_direct`
//!
//! Both nodes live in one process on 127.0.0.1, so tickets are exchanged in
//! memory. A real app exchanges ticket text out of band with
//! `Ticket::encode` / `Ticket::decode`.

use std::net::SocketAddr;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::Frame;
use vecspear_runtime::{Node, NodeConfig};

fn loopback_config(seed: u8) -> NodeConfig {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid address");
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    // Loopback candidates are rejected by default. Allow them for this
    // same-host demo only, never for a real deployment.
    config.candidate_policy = CandidatePolicy {
        allow_loopback: true,
        ..CandidatePolicy::default()
    };
    config
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Node::bind(loopback_config(1)).await?;
    let bob = Node::bind(loopback_config(2)).await?;
    println!(
        "alice on {}, bob on {}",
        alice.local_addr(),
        bob.local_addr()
    );

    // In a real app these tickets travel out of band (paste, QR, file).
    let alice_ticket = alice.ticket().clone();
    let bob_ticket = bob.ticket().clone();

    // accept() waits for the peer's QUIC handshake while connect() dials, so
    // both futures must run concurrently.
    let (accepted, connected) = tokio::join!(alice.accept(&bob_ticket), bob.connect(&alice_ticket));
    let mut alice_session = accepted?;
    let mut bob_session = connected?;
    println!(
        "authenticated: alice sees {}, bob sees {}",
        alice_session.peer_id(),
        bob_session.peer_id()
    );

    // One application message from alice to bob.
    alice_session.send_message(b"hello from alice").await?;
    match bob_session.recv_frame().await? {
        Frame::Message(message) => {
            assert_eq!(message.payload, b"hello from alice");
            println!(
                "bob received: {}",
                String::from_utf8_lossy(&message.payload)
            );
        }
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    }

    // And one back from bob to alice.
    bob_session.send_message(b"hello from bob").await?;
    match alice_session.recv_frame().await? {
        Frame::Message(message) => {
            assert_eq!(message.payload, b"hello from bob");
            println!(
                "alice received: {}",
                String::from_utf8_lossy(&message.payload)
            );
        }
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    }

    alice_session.close(0, "done").await;
    bob_session.close(0, "done").await;
    Ok(())
}

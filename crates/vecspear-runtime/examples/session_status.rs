//! Session status, close detail and transport counters.
//!
//! Run with: `cargo run -p vecspear-runtime --example session_status`
//!
//! `send_message` returns a 16-byte message id, but the runtime has no
//! application delivery acknowledgement: a message is delivered when the QUIC
//! stream carries it, and the id is only a deduplication handle. This example
//! shows the status surface that does exist: connection status, close reason,
//! `wait_closed` and QUIC path counters.

use std::net::SocketAddr;
use std::time::Duration;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::Frame;
use vecspear_runtime::{Node, NodeConfig};

fn loopback_config(seed: u8) -> NodeConfig {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid address");
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = CandidatePolicy {
        allow_loopback: true,
        ..CandidatePolicy::default()
    };
    config
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Node::bind(loopback_config(81)).await?;
    let bob = Node::bind(loopback_config(82)).await?;
    let alice_ticket = alice.ticket().clone();
    let bob_ticket = bob.ticket().clone();
    let (accepted, connected) = tokio::join!(alice.accept(&bob_ticket), bob.connect(&alice_ticket));
    let mut alice = accepted?;
    let mut bob = connected?;

    println!("alice status before close: {:?}", alice.status());
    println!("bob status before close:   {:?}", bob.status());
    println!("close reason while open:   {:?}", alice.close_reason());

    // The id is generated locally and carried in the Message frame. It is a
    // deduplication handle, not an acknowledgement.
    let id = alice.send_message(b"tracked message").await?;
    let received = match bob.recv_frame().await? {
        Frame::Message(message) => message,
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    };
    println!(
        "message id sent={} received={} (match: {})",
        hex16(&id),
        hex16(&received.id),
        id == received.id
    );

    let stats = alice.stats();
    println!(
        "transport counters: rtt={:?} min_rtt={:?} sent_packets={} received_datagrams={}",
        stats.rtt, stats.min_rtt, stats.sent_packets, stats.udp_datagrams_received
    );

    // Explicit close: the peer observes it as a QUIC close with code/reason.
    alice.close(7, "status demo").await;
    tokio::time::timeout(Duration::from_secs(5), bob.wait_closed())
        .await
        .map_err(|_| "peer did not close in time")?;
    println!("bob status after peer close: {:?}", bob.status());
    println!("bob close reason: {:?}", bob.close_reason());
    println!(
        "bob is_closed: {}, stats still readable: rtt={:?}",
        bob.is_closed(),
        bob.stats().rtt
    );
    bob.close(0, "ack").await;
    Ok(())
}

fn hex16(id: &[u8; 16]) -> String {
    id.iter().map(|byte| format!("{byte:02x}")).collect()
}

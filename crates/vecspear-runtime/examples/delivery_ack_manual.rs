//! Manual application-level acknowledgement.
//!
//! Run with: `cargo run -p vecspear-runtime --example delivery_ack_manual`
//!
//! `send_message` returns a message id, but the runtime has no built-in
//! delivery acknowledgement. The protocol provides a reserved acknowledgement
//! control message (`ack_control` / `parse_ack_control`), so an application can
//! implement the convention itself: the receiver echoes the id, the sender
//! matches it. This is an application convention, not a runtime guarantee.
//!
//! The transport messaging layer has a built-in acknowledged mode, but the
//! runtime does not expose it yet; do not claim runtime delivery acks.

use std::net::SocketAddr;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::{ack_control, parse_ack_control, Frame};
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

fn short_id(id: &[u8; 16]) -> String {
    id.iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Node::bind(loopback_config(111)).await?;
    let bob = Node::bind(loopback_config(112)).await?;
    let alice_ticket = alice.ticket().clone();
    let bob_ticket = bob.ticket().clone();
    let (accepted, connected) = tokio::join!(alice.accept(&bob_ticket), bob.connect(&alice_ticket));
    let mut alice = accepted?;
    let mut bob = connected?;

    // Alice sends an application message and keeps its id.
    let id = alice.send_message(b"please acknowledge me").await?;
    println!("alice sent message {}", short_id(&id));

    // Bob receives it and decides to acknowledge it.
    let received = match bob.recv_frame().await? {
        Frame::Message(message) => message,
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    };
    assert_eq!(received.id, id);
    println!(
        "bob received {:?} (id {})",
        String::from_utf8_lossy(&received.payload),
        short_id(&received.id)
    );
    bob.send_frame(&Frame::Message(ack_control(received.id)))
        .await?;

    // Alice parses the acknowledgement. Ordinary messages return None, so the
    // reserved control payload cannot be confused with application data.
    let ack = match alice.recv_frame().await? {
        Frame::Message(message) => message,
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    };
    match parse_ack_control(&ack) {
        Some(acknowledged) if acknowledged == id => {
            println!("alice: message {} acknowledged by bob", short_id(&id));
        }
        other => return Err(format!("expected an ack for the sent id, got {other:?}").into()),
    }

    alice.close(0, "done").await;
    bob.close(0, "done").await;
    Ok(())
}

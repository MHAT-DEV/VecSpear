//! Punch wire V2 (default) versus V3 (opt-in, authenticated), plus the mixed
//! pair that times out with no downgrade and no fallback.
//!
//! Run with: `cargo run -p vecspear-runtime --example punch_wire`

use std::net::SocketAddr;
use std::time::Duration;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_connectivity::punch::PunchWire;
use vecspear_connectivity::PunchError;
use vecspear_identity::DeviceKey;
use vecspear_runtime::{Node, NodeConfig, NodeError};

fn loopback_config(seed: u8, wire: PunchWire, punch_timeout: Duration) -> NodeConfig {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid address");
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = CandidatePolicy {
        allow_loopback: true,
        ..CandidatePolicy::default()
    };
    config.punch_wire = wire;
    config.punch.timeout = punch_timeout;
    config
}

async fn establish(wire: PunchWire) -> Result<(), NodeError> {
    let a = Node::bind(loopback_config(31, wire, Duration::from_secs(5))).await?;
    let b = Node::bind(loopback_config(32, wire, Duration::from_secs(5))).await?;
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    let (accepted, connected) = (accepted?, connected?);
    let punch = accepted.metrics().punch;
    println!(
        "{wire:?}: established, verifies={}, signature_rejections={}",
        punch.verifies, punch.signature_rejections
    );
    accepted.close(0, "done").await;
    connected.close(0, "done").await;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // V2 is the default: invocation-bound datagrams, no identity signatures.
    assert_eq!(PunchWire::default(), PunchWire::V2);
    establish(PunchWire::V2).await?;

    // V3 signs every datagram with the device key. Both peers must opt in.
    establish(PunchWire::V3).await?;

    // A mixed pair cannot talk: V2 cannot verify V3 and V3 refuses V2.
    // Both sides end in typed timeouts instead of falling back.
    let short = Duration::from_millis(400);
    let a = Node::bind(loopback_config(33, PunchWire::V2, short)).await?;
    let b = Node::bind(loopback_config(34, PunchWire::V3, short)).await?;
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    match (accepted, connected) {
        (
            Err(NodeError::Punch(PunchError::TimedOut { .. })),
            Err(NodeError::Punch(PunchError::V3TimedOut { .. })),
        ) => println!("mixed V2/V3: both sides timed out, no fallback"),
        other => return Err(format!("unexpected mixed-pair result: {other:?}").into()),
    }

    Ok(())
}

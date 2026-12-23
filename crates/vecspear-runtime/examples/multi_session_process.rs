//! Multi-peer pattern: several independent direct sessions in one process.
//!
//! Run with: `cargo run -p vecspear-runtime --example multi_session_process`
//!
//! The runtime establishes one session per `Node`: `connect`/`accept` consume
//! the node and its socket. There is no peer multiplexing on one node yet, so
//! the supported multi-peer pattern is one pair of nodes per session, run
//! concurrently. This example runs two pairs side by side.

use std::net::SocketAddr;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::Frame;
use vecspear_runtime::{Node, NodeConfig, NodeError, PeerSession};

fn loopback_config(seed: u8) -> NodeConfig {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid address");
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = CandidatePolicy {
        allow_loopback: true,
        ..CandidatePolicy::default()
    };
    config
}

/// Pair two nodes: the acceptor waits while the connector dials.
async fn pair(a: Node, b: Node) -> Result<(PeerSession, PeerSession), NodeError> {
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    Ok((accepted?, connected?))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Two independent pairs, four nodes, one process.
    let (pair_one, pair_two) = tokio::join!(
        pair(
            Node::bind(loopback_config(71)).await?,
            Node::bind(loopback_config(72)).await?
        ),
        pair(
            Node::bind(loopback_config(73)).await?,
            Node::bind(loopback_config(74)).await?
        )
    );
    let (mut one_a, mut one_b) = pair_one?;
    let (mut two_a, mut two_b) = pair_two?;
    println!(
        "two sessions established: pair one {} <-> {}, pair two {} <-> {}",
        one_a.peer_id(),
        one_b.peer_id(),
        two_a.peer_id(),
        two_b.peer_id()
    );

    // Each pair is fully independent: separate sockets, identities and QUIC
    // connections.
    one_a.send_message(b"pair one: a to b").await?;
    one_b.send_message(b"pair one: b to a").await?;
    two_a.send_message(b"pair two: a to b").await?;
    two_b.send_message(b"pair two: b to a").await?;

    for (label, session) in [
        ("pair one a<-b", &mut one_a),
        ("pair one b<-a", &mut one_b),
        ("pair two a<-b", &mut two_a),
        ("pair two b<-a", &mut two_b),
    ] {
        match session.recv_frame().await? {
            Frame::Message(message) => {
                println!("{label}: {:?}", String::from_utf8_lossy(&message.payload))
            }
            other => return Err(format!("expected a message frame, got {other:?}").into()),
        }
    }

    one_a.close(0, "done").await;
    one_b.close(0, "done").await;
    two_a.close(0, "done").await;
    two_b.close(0, "done").await;
    Ok(())
}

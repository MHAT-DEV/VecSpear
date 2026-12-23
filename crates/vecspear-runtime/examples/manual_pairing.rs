//! Manual pairing: ticket text exchange, an explicit end-to-end timeout,
//! simultaneous bidirectional messaging and session metrics.
//!
//! Run with: `cargo run -p vecspear-runtime --example manual_pairing`
//!
//! Both nodes live in one process on 127.0.0.1, so the ticket text is handed
//! over in memory. A real app transfers the `vecspear1:...` string out of band
//! (paste, QR, file) and calls `Ticket::decode` on the peer.

use std::net::SocketAddr;
use std::time::Duration;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_connectivity::ticket::Ticket;
use vecspear_identity::DeviceKey;
use vecspear_runtime::{Node, NodeConfig};

fn loopback_config(seed: u8) -> NodeConfig {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid address");
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    // Loopback is rejected by default; allowed for this same-host demo only.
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
    let alice = Node::bind(loopback_config(61)).await?;
    let bob = Node::bind(loopback_config(62)).await?;
    println!(
        "alice {} ({}), {} candidate(s)",
        alice.local_addr(),
        alice.device_id(),
        alice.candidates().len()
    );
    println!(
        "bob   {} ({}), {} candidate(s)",
        bob.local_addr(),
        bob.device_id(),
        bob.candidates().len()
    );

    // Manual ticket exchange: encode on one side, decode on the other.
    let alice_text = alice.ticket().encode()?;
    let bob_text = bob.ticket().encode()?;
    let alice_ticket = Ticket::decode(&alice_text)?;
    let bob_ticket = Ticket::decode(&bob_text)?;
    println!(
        "ticket text: alice {} chars, bob {} chars",
        alice_text.len(),
        bob_text.len()
    );

    // Verify before any network work: signature, expiry, candidate policy and
    // self-connection are all checked here.
    alice.verify_ticket(&bob_ticket)?;
    bob.verify_ticket(&alice_ticket)?;

    // accept() waits for the peer while connect() dials, and one attempt has
    // no single built-in deadline, so run the pair under one outer timeout.
    let (accepted, connected) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(alice.accept(&bob_ticket), bob.connect(&alice_ticket))
    })
    .await
    .map_err(|_| "pairing timed out")?;
    let mut alice_session = accepted?;
    let mut bob_session = connected?;
    println!(
        "authenticated: alice sees {}, bob sees {}",
        alice_session.peer_id(),
        bob_session.peer_id()
    );
    println!(
        "session ids match: {}",
        alice_session.session_id() == bob_session.session_id()
    );

    // Send in both directions at once; exchange() sends, then returns the next
    // message frame.
    let (reply_to_alice, reply_to_bob) = tokio::join!(
        alice_session.exchange(b"ping from alice"),
        bob_session.exchange(b"ping from bob"),
    );
    let reply_to_alice = reply_to_alice?;
    let reply_to_bob = reply_to_bob?;
    println!(
        "alice received {:?} (id {})",
        String::from_utf8_lossy(&reply_to_alice.payload),
        short_id(&reply_to_alice.id)
    );
    println!(
        "bob received {:?} (id {})",
        String::from_utf8_lossy(&reply_to_bob.payload),
        short_id(&reply_to_bob.id)
    );

    let metrics = alice_session.metrics();
    println!(
        "metrics: punch probes={} acks={} done={} | quic={:?} auth={:?} total={:?}",
        metrics.punch.probes_sent,
        metrics.punch.acks_received,
        metrics.punch.done_received,
        metrics.quic,
        metrics.auth,
        metrics.total
    );
    let stats = alice_session.stats();
    println!(
        "stats: rtt={:?} sent_packets={} received_datagrams={}",
        stats.rtt, stats.sent_packets, stats.udp_datagrams_received
    );

    alice_session.close(0, "done").await;
    bob_session.close(0, "done").await;
    Ok(())
}

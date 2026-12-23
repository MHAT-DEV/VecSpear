//! Ticket exchange and typed error handling, without establishing a session.
//!
//! Run with: `cargo run -p vecspear-runtime --example ticket_errors`
//!
//! Every failure is a typed variant: match on it instead of parsing strings.

use std::net::SocketAddr;
use std::time::Duration;

use vecspear_connectivity::candidate::{Candidate, CandidateError, CandidatePolicy};
use vecspear_connectivity::ticket::{unix_now, Ticket, TicketError};
use vecspear_identity::DeviceKey;
use vecspear_runtime::{Node, NodeConfig, NodeError};

fn loopback_policy() -> CandidatePolicy {
    CandidatePolicy {
        allow_loopback: true,
        ..CandidatePolicy::default()
    }
}

fn loopback_config(seed: u8) -> NodeConfig {
    let bind: SocketAddr = "127.0.0.1:0".parse().expect("valid address");
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = loopback_policy();
    config
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let node = Node::bind(loopback_config(11)).await?;

    // Ticket exchange: the signed ticket travels as text and is decoded by
    // the peer. Verification (signature, expiry, candidate policy) is a
    // separate step, done by Node::verify_ticket or Node::connect/accept.
    let text = node.ticket().encode()?;
    println!("ticket text: {} chars", text.len());
    let decoded = Ticket::decode(&text)?;
    assert_eq!(decoded, *node.ticket());

    // A ticket from this same device would be a connection to itself.
    match node.verify_ticket(&decoded) {
        Err(NodeError::SelfConnection) => println!("self ticket: rejected as expected"),
        other => return Err(format!("expected SelfConnection, got {other:?}").into()),
    }

    // Parsing fails before any crypto: the prefix is part of the format.
    match Ticket::decode("not-a-ticket") {
        Err(TicketError::MissingPrefix) => println!("malformed ticket: missing prefix"),
        other => return Err(format!("expected MissingPrefix, got {other:?}").into()),
    }

    // A well-formed but expired ticket is rejected during verification.
    let peer = DeviceKey::from_seed(&[21; 32]);
    let expired = Ticket::issue(
        &peer,
        vec![Candidate::host("127.0.0.1:4000".parse()?)],
        [7; 16],
        unix_now().saturating_sub(120),
        Duration::from_secs(60),
        &loopback_policy(),
    )?;
    match node.verify_ticket(&expired) {
        Err(NodeError::Ticket(TicketError::Expired { expires_at, now })) => {
            println!("expired ticket: expired at {expires_at}, now {now}");
        }
        other => return Err(format!("expected Expired, got {other:?}").into()),
    }

    // Candidate policy is enforced too: this node's loopback ticket is
    // valid for the loopback policy but rejected by the default policy.
    match node
        .ticket()
        .verify(&CandidatePolicy::default(), unix_now())
    {
        Err(TicketError::Candidate(CandidateError::Loopback(addr))) => {
            println!("policy rejected loopback candidate {addr}");
        }
        other => return Err(format!("expected Loopback rejection, got {other:?}").into()),
    }

    Ok(())
}

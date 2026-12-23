//! Reconnection after an interrupted attempt.
//!
//! Run with: `cargo run -p vecspear-runtime --example reconnect_retry`
//!
//! The first attempt dials a reserved address where no peer answers, so it ends
//! in a retryable punch timeout. `retry_with_backoff` waits, then a
//! self-contained second attempt binds a fresh listener and dialer pair and
//! succeeds. The policy is explicit: bounded attempts, capped exponential
//! backoff and no relay fallback. Afterwards the example closes that session
//! and reconnects with a new pair.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::ticket::{unix_now, Ticket};
use vecspear_identity::DeviceKey;
use vecspear_protocol::Frame;
use vecspear_runtime::{
    retry_with_backoff, Node, NodeConfig, NodeError, PeerSession, ReconnectPolicy,
};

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

/// Pair a fresh listener and dialer, returning both established sessions.
async fn pair(seed_listener: u8, seed_dialer: u8) -> Result<(PeerSession, PeerSession), NodeError> {
    let listener = Node::bind(loopback_config(seed_listener)).await?;
    let dialer = Node::bind(loopback_config(seed_dialer)).await?;
    let listener_ticket = listener.ticket().clone();
    let dialer_ticket = dialer.ticket().clone();
    let (accepted, connected) = tokio::join!(
        listener.accept(&dialer_ticket),
        dialer.connect(&listener_ticket)
    );
    Ok((accepted?, connected?))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let policy = ReconnectPolicy {
        max_attempts: 3,
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
        multiplier: 2.0,
    };
    policy.validate()?;
    println!(
        "backoff before retry 0/1/2: {:?} / {:?} / {:?}",
        policy.backoff(0),
        policy.backoff(1),
        policy.backoff(2)
    );

    // Hold a loopback port open but silent: a punch toward it can only time out.
    let reserved = UdpSocket::bind("127.0.0.1:0")?;
    let dead_ticket = Ticket::issue(
        &DeviceKey::from_seed(&[90; 32]),
        vec![Candidate::host(reserved.local_addr()?)],
        [3; 16],
        unix_now(),
        Duration::from_secs(60),
        &loopback_policy(),
    )?;

    let mut attempts = Vec::new();
    let (mut accepted, mut connected) =
        retry_with_backoff(&policy, NodeError::is_retryable, |attempt| {
            attempts.push(attempt);
            let dead_ticket = dead_ticket.clone();
            async move {
                if attempt == 0 {
                    let mut config = loopback_config(91);
                    config.punch.timeout = Duration::from_millis(150);
                    let node = Node::bind(config).await?;
                    println!("attempt {attempt}: dialing a reserved, silent address");
                    node.connect(&dead_ticket).await?;
                    unreachable!("a reserved silent address cannot complete a punch");
                }
                println!("attempt {attempt}: binding a fresh listener and dialer pair");
                pair(92, 93).await
            }
        })
        .await?;
    println!("retry succeeded after attempts {attempts:?}");

    // The retried session is a normal session: use it, then close it.
    connected
        .send_message(b"hello over the retried session")
        .await?;
    match accepted.recv_frame().await? {
        Frame::Message(message) => println!(
            "listener received: {:?}",
            String::from_utf8_lossy(&message.payload)
        ),
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    }
    accepted.close(0, "done").await;
    connected.close(0, "done").await;

    // Reconnect after the session ended: a new pair, a new session.
    let (mut accepted, mut connected) = pair(94, 95).await?;
    connected.send_message(b"reconnected").await?;
    match accepted.recv_frame().await? {
        Frame::Message(message) => println!(
            "reconnected session received: {:?}",
            String::from_utf8_lossy(&message.payload)
        ),
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    }
    accepted.close(0, "done").await;
    connected.close(0, "done").await;
    Ok(())
}

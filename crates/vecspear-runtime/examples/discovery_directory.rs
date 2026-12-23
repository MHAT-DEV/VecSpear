//! Peer discovery records, and the remaining gap between discovery and dialing.
//!
//! Run with: `cargo run -p vecspear-runtime --example discovery_directory`
//!
//! `vecspear-connectivity` has a bounded peer directory fed by discovery
//! sources. The runtime does not dial from it yet: `Node::connect` still needs
//! a signed ticket exchanged out of band. This example exercises the directory
//! API, then pairs with a ticket and compares the discovered address hint with
//! the authenticated session address.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use vecspear_connectivity::{
    CandidatePolicy, DiscoveryOrigin, DiscoveryRecord, DiscoverySource, MemoryDiscoverySource,
    PeerDirectory, PeerEvent,
};
use vecspear_identity::DeviceKey;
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
    let listener = Node::bind(loopback_config(101)).await?;
    let listener_addr = listener.local_addr();
    let listener_ticket = listener.ticket().clone();
    let listener_key = DeviceKey::from_seed(&[101; 32]);

    let directory = PeerDirectory::with_capacity(8);
    let mut events = directory.subscribe();

    // A manual record: explicitly configured by the user, never expires.
    let manual = DiscoveryRecord::new(
        listener_key.public_key(),
        vec![listener_addr],
        Some("_vecspear._udp.local".to_string()),
        DiscoveryOrigin::Manual,
        Duration::from_secs(60),
    )?;
    directory.register_manual(manual.clone())?;
    println!(
        "manual record for {} at {:?}, verified={}",
        manual.device_id(),
        manual.addresses(),
        manual.verified()
    );
    match events.recv().await? {
        PeerEvent::Added(record) => println!("event: added {}", record.device_id()),
        other => return Err(format!("unexpected event: {other:?}").into()),
    }

    // A source produces discovered metadata. It is a hint, not a credential.
    let mut source = MemoryDiscoverySource::new();
    source.push(DiscoveryRecord::new(
        listener_key.public_key(),
        vec!["192.168.1.10:4321".parse()?],
        None,
        DiscoveryOrigin::Mdns,
        Duration::from_millis(50),
    )?)?;
    source.push(DiscoveryRecord::new(
        DeviceKey::from_seed(&[102; 32]).public_key(),
        vec!["192.168.1.20:4321".parse()?],
        None,
        DiscoveryOrigin::Mdns,
        Duration::from_millis(50),
    )?)?;
    for record in source.drain() {
        // Manual entries win over discovered ones for the same device.
        println!(
            "discovered upsert for {}: {:?}",
            record.device_id(),
            directory.upsert_discovered(record, Instant::now())?
        );
    }
    println!(
        "directory: {} entries {:?}",
        directory.len(),
        directory
            .list()
            .iter()
            .map(|record| record.device_id())
            .collect::<Vec<_>>()
    );

    // Expiry is explicit: nothing purges in the background.
    tokio::time::sleep(Duration::from_millis(60)).await;
    println!(
        "purged {} expired discovered entries; manual entries stay",
        directory.purge_expired(Instant::now())
    );

    // Discovery does not replace the ticket: pair with the signed ticket and
    // compare the authenticated address with the discovered hint.
    let dialer = Node::bind(loopback_config(103)).await?;
    let dialer_ticket = dialer.ticket().clone();
    let (accepted, connected) = tokio::join!(
        listener.accept(&dialer_ticket),
        dialer.connect(&listener_ticket)
    );
    let mut accepted = accepted?;
    let mut connected = connected?;
    println!(
        "session remote addr {} equals the discovery hint: {}",
        connected.remote_addr(),
        connected.remote_addr() == listener_addr
    );

    accepted.send_message(b"discovered, then verified").await?;
    match connected.recv_frame().await? {
        vecspear_protocol::Frame::Message(message) => println!(
            "message received: {:?}",
            String::from_utf8_lossy(&message.payload)
        ),
        other => return Err(format!("expected a message frame, got {other:?}").into()),
    }
    accepted.close(0, "done").await;
    connected.close(0, "done").await;
    Ok(())
}

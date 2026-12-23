//! Four concurrent direct peer sessions under one device identity.
//!
//! Run with:
//!
//! ```text
//! cargo run -p vecspear-runtime --example peer_manager
//! ```
//!
//! Every peer shares the manager's `NodeIdentity`; the remote side is a
//! separate device identity per peer. Loopback only.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::sync::mpsc;
use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_runtime::{
    Node, NodeConfig, NodeIdentity, PeerManager, PeerManagerConfig, PeerRegistration, PeerState,
    PunchConfig,
};

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn manager_config() -> PeerManagerConfig {
    PeerManagerConfig {
        candidate_policy: CandidatePolicy::loopback_for_tests(),
        ipv4_bind_ip: Some(Ipv4Addr::LOCALHOST),
        attempt_timeout: Duration::from_secs(3),
        ipv6_attempt_timeout: Duration::from_millis(250),
        retry_backoff: Duration::from_millis(10),
        command_timeout: Duration::from_secs(2),
        race_families: true,
        max_race_lanes: 2,
        punch: PunchConfig {
            timeout: Duration::from_secs(1),
            probe_interval: Duration::from_millis(25),
            max_probes_per_candidate: 20,
        },
        ..PeerManagerConfig::default()
    }
}

#[tokio::main]
async fn main() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(100)), manager_config()).expect("manager");
    let manager_id = manager.identity().device_id();
    println!("manager device: {manager_id}");

    let mut peers = Vec::new();
    let mut remotes = Vec::new();
    for seed in 1..=4u8 {
        let mut remote_config = NodeConfig::new(loopback(), key(seed));
        remote_config.candidate_policy = CandidatePolicy::loopback_for_tests();
        remote_config.punch.timeout = Duration::from_secs(1);
        let remote = Node::bind(remote_config).await.expect("remote bind");
        let peer_id = remote.device_id();
        let remote_ticket = remote.ticket().clone();
        let (sender, mut receiver) = mpsc::channel(4);
        manager
            .register(PeerRegistration::accept(peer_id, remote_ticket).with_local_tickets(sender))
            .expect("register");
        peers.push(peer_id);
        remotes.push(tokio::spawn(async move {
            let manager_ticket = receiver.recv().await.expect("manager ticket");
            remote
                .connect(&manager_ticket)
                .await
                .expect("remote connect")
        }));
    }

    for peer in &peers {
        manager.start(*peer).await.expect("start");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let mut sessions = Vec::new();
    for remote in remotes {
        sessions.push(remote.await.expect("remote join"));
    }
    for peer in &peers {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !matches!(manager.peer_state(*peer), Some(PeerState::Connected { .. })) {
            if tokio::time::Instant::now() > deadline {
                panic!("peer {peer} did not connect");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    for (index, peer) in peers.iter().enumerate() {
        let message = format!("message {}", index + 1);
        manager.send(*peer, message.as_bytes()).await.expect("send");
        let frame = sessions[index].recv_frame().await.expect("recv");
        println!("peer {} received {:?}", index + 1, frame.kind());
    }

    let snapshot = manager.snapshot();
    println!(
        "peers={} connected={} attempts={} successes={} failures={} ipv4-fallbacks={} p50={}us",
        snapshot.peers,
        snapshot.connected,
        snapshot.aggregate.attempts,
        snapshot.aggregate.successes,
        snapshot.aggregate.failures,
        snapshot.aggregate.fallbacks,
        snapshot.aggregate.latency.p50_us
    );
    println!(
        "aggregate connectivity event ring: {}",
        snapshot.connectivity.events_retained
    );

    // Recovery is explicit and typed: request it, observe the state, then
    // cancel. A real deployment would let the bounded attempts run or feed a
    // path event first.
    manager.recover(peers[0]).await.expect("recover request");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let observed = loop {
        let state = manager.peer_state(peers[0]).expect("peer state");
        if !matches!(state, PeerState::Connected { .. }) || tokio::time::Instant::now() > deadline {
            break state;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    println!("recovery state after request: {observed:?}");
    manager.cancel(peers[0]).await.expect("cancel recovery");
    println!(
        "recovery state after cancel: {:?}",
        manager.peer_state(peers[0])
    );

    manager.shutdown().await;
    println!("manager shut down; all sessions closed");
}

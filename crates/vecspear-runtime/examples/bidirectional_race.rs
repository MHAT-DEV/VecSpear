//! Coordinated bidirectional racing between two peer managers.
//!
//! Run with:
//!
//! ```text
//! cargo run -p vecspear-runtime --example bidirectional_race
//! ```
//!
//! Both managers share their own identity across their lanes, exchange bounded
//! ticket sets, race, and adopt exactly one session. Loopback only.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use tokio::sync::mpsc;
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::ticket::{unix_now, Ticket};
use vecspear_identity::DeviceKey;
use vecspear_runtime::{
    AddressFamily, NodeIdentity, PeerManager, PeerManagerConfig, PeerRegistration, PeerState,
    PunchConfig,
};

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

#[tokio::main]
async fn main() {
    let policy = CandidatePolicy::loopback_for_tests();
    let mut config = PeerManagerConfig {
        candidate_policy: policy,
        ipv4_bind_ip: Some(Ipv4Addr::LOCALHOST),
        ipv6_bind_ip: Some(Ipv6Addr::LOCALHOST),
        race_families: true,
        max_race_lanes: 2,
        race_collect_timeout: Duration::from_millis(300),
        max_concurrent_attempts: 2,
        command_timeout: Duration::from_secs(2),
        punch: PunchConfig {
            timeout: Duration::from_secs(1),
            probe_interval: Duration::from_millis(25),
            max_probes_per_candidate: 20,
        },
        ..PeerManagerConfig::default()
    };
    config.max_peers = 2;

    let accept_identity = NodeIdentity::from_key(key(120));
    let dial_identity = NodeIdentity::from_key(key(121));
    let accept_id = accept_identity.device_id();
    let dial_id = dial_identity.device_id();
    let accept_manager = PeerManager::new(accept_identity, config.clone()).expect("accept manager");
    let dial_manager = PeerManager::new(dial_identity, config).expect("dial manager");

    let initial = |seed: u8, nonce: u8| {
        Ticket::issue(
            &key(seed),
            vec![
                Candidate::host(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1)),
                Candidate::host(SocketAddr::from((Ipv4Addr::LOCALHOST, 1))),
            ],
            [nonce; 16],
            unix_now(),
            Duration::from_secs(60),
            &CandidatePolicy::loopback_for_tests(),
        )
        .expect("initial ticket")
    };
    let (dial_out, accept_in) = mpsc::channel(8);
    let (accept_out, dial_in) = mpsc::channel(8);
    accept_manager
        .register(
            PeerRegistration::accept(dial_id, initial(121, 31))
                .with_race_tickets(accept_out)
                .with_peer_race_tickets(accept_in),
        )
        .expect("register accept");
    dial_manager
        .register(
            PeerRegistration::dial(accept_id, initial(120, 32))
                .with_race_tickets(dial_out)
                .with_peer_race_tickets(dial_in),
        )
        .expect("register dial");

    accept_manager.start(dial_id).await.expect("start accept");
    dial_manager.start(accept_id).await.expect("start dial");
    for _ in 0..500 {
        let accept_done = matches!(
            accept_manager.peer_state(dial_id),
            Some(PeerState::Connected { .. })
        );
        let dial_done = matches!(
            dial_manager.peer_state(accept_id),
            Some(PeerState::Connected { .. })
        );
        if accept_done && dial_done {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let accept_snapshot = accept_manager
        .peer_snapshot(dial_id)
        .expect("accept snapshot");
    let dial_snapshot = dial_manager
        .peer_snapshot(accept_id)
        .expect("dial snapshot");
    let family = |state: PeerState| match state {
        PeerState::Connected { family } => family,
        other => panic!("not connected: {other:?}"),
    };
    println!(
        "accept: family={:?} successes={}",
        family(accept_snapshot.state),
        accept_snapshot.counters.successes
    );
    println!(
        "dial: family={:?} successes={}",
        family(dial_snapshot.state),
        dial_snapshot.counters.successes
    );
    assert!(matches!(
        family(accept_snapshot.state),
        AddressFamily::Ipv4 | AddressFamily::Ipv6
    ));

    dial_manager
        .send(accept_id, b"hello over the adopted session")
        .await
        .expect("send");
    let frame = accept_manager.recv(dial_id).await.expect("recv");
    println!("accepted message: {:?}", frame.kind());

    accept_manager.shutdown().await;
    dial_manager.shutdown().await;
    println!("both managers shut down");
}

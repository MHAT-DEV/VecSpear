//! Sequential versus racing family-lane establishment with a dead IPv6 path.
//!
//! Run with: `cargo bench -p vecspear-runtime --bench race`
//!
//! Loopback only. It measures the mechanism (racing starts the live IPv4 lane
//! without waiting for the bounded IPv6 timeout), not real NAT traversal.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::timeout;
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::ticket::{unix_now, Ticket};
use vecspear_identity::DeviceKey;
use vecspear_runtime::{
    Node, NodeConfig, NodeIdentity, PeerManager, PeerManagerConfig, PeerRegistration, PeerState,
    PunchConfig,
};

const SAMPLES: usize = 5;
const IPV6_TIMEOUT: Duration = Duration::from_millis(300);

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn manager_config(race: bool) -> PeerManagerConfig {
    PeerManagerConfig {
        candidate_policy: CandidatePolicy::loopback_for_tests(),
        ipv4_bind_ip: Some(Ipv4Addr::LOCALHOST),
        ipv6_bind_ip: Some(Ipv6Addr::LOCALHOST),
        race_families: race,
        max_race_lanes: 2,
        ipv6_attempt_timeout: IPV6_TIMEOUT,
        attempt_timeout: Duration::from_secs(2),
        retry_backoff: Duration::from_millis(10),
        punch: PunchConfig {
            timeout: Duration::from_millis(500),
            probe_interval: Duration::from_millis(25),
            max_probes_per_candidate: 20,
        },
        ..PeerManagerConfig::default()
    }
}

fn has_ipv4_candidate(ticket: &Ticket, policy: &CandidatePolicy) -> bool {
    ticket
        .verify(policy, unix_now())
        .map(|verified| verified.candidates().iter().any(|c| c.addr.is_ipv4()))
        .unwrap_or(false)
}

async fn one_run(race: bool, seed: u8) -> Duration {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(seed)), manager_config(race)).expect("manager");
    let mut remote_config = NodeConfig::new(loopback(), key(seed.wrapping_add(1)));
    remote_config.candidate_policy = CandidatePolicy::loopback_for_tests();
    remote_config.punch.timeout = Duration::from_secs(1);
    let remote = Node::bind(remote_config).await.expect("remote");
    let remote_id = remote.device_id();
    let policy = CandidatePolicy::loopback_for_tests();
    let remote_nonce = remote
        .ticket()
        .verify(&policy, unix_now())
        .expect("remote ticket")
        .nonce();
    let peer_ticket = Ticket::issue(
        &key(seed.wrapping_add(1)),
        vec![
            Candidate::host(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1)),
            Candidate::host(remote.local_addr()),
        ],
        remote_nonce,
        unix_now(),
        Duration::from_secs(60),
        &policy,
    )
    .expect("peer ticket");
    let (sender, mut receiver) = mpsc::channel(8);
    manager
        .register(PeerRegistration::dial(remote_id, peer_ticket).with_local_tickets(sender))
        .expect("register");
    let accept = tokio::spawn(async move {
        loop {
            let ticket = receiver.recv().await.expect("ticket");
            if has_ipv4_candidate(&ticket, &policy) {
                return remote.accept(&ticket).await;
            }
        }
    });
    let started = Instant::now();
    manager.start(remote_id).await.expect("start");
    let _session = timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept join")
        .expect("accept task")
        .expect("remote accept");
    let deadline = Instant::now() + Duration::from_secs(5);
    while !matches!(
        manager.peer_state(remote_id),
        Some(PeerState::Connected { .. })
    ) {
        assert!(Instant::now() < deadline, "peer did not connect");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let elapsed = started.elapsed();
    manager.shutdown().await;
    elapsed
}

fn report(label: &str, samples: &mut [Duration]) {
    samples.sort_unstable();
    let percentile = |q: f64| {
        let index = ((q / 100.0) * samples.len() as f64).ceil() as usize;
        samples[index.saturating_sub(1).min(samples.len() - 1)]
    };
    println!(
        "{label}: samples={} p50={:.1}ms p95={:.1}ms p99={:.1}ms max={:.1}ms",
        samples.len(),
        percentile(50.0).as_secs_f64() * 1e3,
        percentile(95.0).as_secs_f64() * 1e3,
        percentile(99.0).as_secs_f64() * 1e3,
        samples[samples.len() - 1].as_secs_f64() * 1e3,
    );
}

#[tokio::main]
async fn main() {
    if UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).await.is_err() {
        println!("IPv6 loopback unavailable; race benchmark skipped");
        return;
    }
    let mut sequential = Vec::with_capacity(SAMPLES);
    let mut racing = Vec::with_capacity(SAMPLES);
    for sample in 0..SAMPLES {
        let seed = 40 + (sample as u8) * 4;
        sequential.push(one_run(false, seed).await);
        racing.push(one_run(true, seed + 2).await);
    }
    report("sequential", &mut sequential);
    report("racing", &mut racing);
}

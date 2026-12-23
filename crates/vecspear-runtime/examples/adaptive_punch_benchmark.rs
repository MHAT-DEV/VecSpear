//! Loopback benchmark for per-ACK punch adaptation.
//!
//! Run in release mode:
//!
//! ```text
//! cargo run -p vecspear-runtime --release --example adaptive_punch_benchmark
//! ```
//!
//! Three strategies are compared:
//! - static: ticket order, no scheduler;
//! - round16: `PairScheduler` ordering only;
//! - round17: ordering plus per-ACK adaptation inside the punch.
//!
//! The peer has two dead candidates and one live loopback candidate. The live
//! side delays its QUIC answer, so probe scheduling has time to matter. This is
//! loopback evidence only: no NAT, carrier or field claim.

//! Round 18 adds a static V3 mode. V3 keeps its authenticated packet format
//! and static target order: no scheduler is attached, so this is a baseline,
//! not evidence that per-ACK adaptation is safe for V3.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use tokio::time::timeout;
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::schedule::{PairOutcome, PairScheduler};
use vecspear_connectivity::ticket::{unix_now, Ticket};
use vecspear_connectivity::PunchWire;
use vecspear_identity::DeviceKey;
use vecspear_runtime::{Node, NodeConfig, SessionMetrics};

const TRIALS: usize = 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Static,
    Round16,
    Round17,
    V3Static,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Round16 => "round16",
            Self::Round17 => "round17",
            Self::V3Static => "v3-static",
        }
    }

    fn is_v3(self) -> bool {
        self == Self::V3Static
    }
}

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn config(seed: u8) -> NodeConfig {
    let mut config = NodeConfig::new(loopback(), key(seed));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_secs(2);
    config.punch.probe_interval = Duration::from_millis(20);
    config.punch.max_probes_per_candidate = 40;
    config.transport.connect_timeout = Duration::from_secs(5);
    config.transport.handshake_timeout = Duration::from_secs(5);
    config
}

struct Sample {
    elapsed: Duration,
    metrics: SessionMetrics,
}

async fn trial(mode: Mode) -> Result<Sample, String> {
    let mut remote_config = config(40);
    if mode.is_v3() {
        remote_config.punch_wire = PunchWire::V3;
    }
    let remote = Node::bind(remote_config)
        .await
        .map_err(|error| format!("remote bind: {error}"))?;
    let remote_ticket = remote.ticket().clone();
    let policy = CandidatePolicy::loopback_for_tests();
    let nonce = remote_ticket
        .verify(&policy, unix_now())
        .map_err(|error| format!("remote ticket: {error}"))?
        .nonce();
    let dead_a = UdpSocket::bind(loopback())
        .await
        .map_err(|error| format!("dead a: {error}"))?;
    let dead_b = UdpSocket::bind(loopback())
        .await
        .map_err(|error| format!("dead b: {error}"))?;
    let candidates = vec![
        Candidate::host(dead_a.local_addr().map_err(|error| error.to_string())?),
        Candidate::host(dead_b.local_addr().map_err(|error| error.to_string())?),
        Candidate::host(remote.local_addr()),
    ];
    let peer_ticket = Ticket::issue(
        &key(40),
        candidates,
        nonce,
        unix_now(),
        Duration::from_secs(60),
        &policy,
    )
    .map_err(|error| format!("peer ticket: {error}"))?;
    let mut local = config(41);
    if mode.is_v3() {
        local.punch_wire = PunchWire::V3;
    }
    if mode != Mode::Static && !mode.is_v3() {
        let scheduler = Arc::new(PairScheduler::new());
        let now = std::time::Instant::now();
        scheduler.record(
            dead_a.local_addr().map_err(|error| error.to_string())?,
            PairOutcome::Failure,
            now,
        );
        scheduler.record(
            dead_b.local_addr().map_err(|error| error.to_string())?,
            PairOutcome::Failure,
            now,
        );
        local.pair_scheduler = Some(scheduler);
        local.per_ack_punch = mode == Mode::Round17;
    }
    let node = Node::bind(local)
        .await
        .map_err(|error| format!("local bind: {error}"))?;
    let local_ticket = node.ticket().clone();
    let accept = tokio::spawn(async move { remote.accept(&local_ticket).await });
    let started = Instant::now();
    let session = timeout(Duration::from_secs(10), node.connect(&peer_ticket))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|error| format!("connect: {error}"))?;
    let elapsed = started.elapsed();
    let metrics = session.metrics();
    let _remote = timeout(Duration::from_secs(10), accept)
        .await
        .map_err(|_| "accept timeout".to_string())?
        .map_err(|error| format!("accept task: {error}"))?
        .map_err(|error| format!("accept: {error}"))?;
    Ok(Sample { elapsed, metrics })
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

fn summarize(mode: Mode, samples: &[Sample]) {
    let mut times: Vec<u64> = samples
        .iter()
        .map(|sample| sample.elapsed.as_micros().min(u128::from(u64::MAX)) as u64)
        .collect();
    times.sort_unstable();
    let probes: u64 = samples
        .iter()
        .map(|sample| u64::from(sample.metrics.punch.probes_sent))
        .sum();
    let bytes: u64 = samples
        .iter()
        .map(|sample| {
            let p = &sample.metrics.punch;
            u64::from(
                p.probes_sent
                    + p.done_sent
                    + p.probes_received
                    + p.acks_received
                    + p.done_received
                    + p.done_acks_received,
            ) * 45
        })
        .sum();
    let timeouts = samples
        .iter()
        .filter(|sample| sample.metrics.punch.acks_received == 0)
        .count();
    println!(
        "{} n={} p50={}us p95={}us probes={} avg_probes={:.1} bytes={} timeouts={}",
        mode.label(),
        samples.len(),
        percentile(&times, 50.0),
        percentile(&times, 95.0),
        probes,
        probes as f64 / samples.len().max(1) as f64,
        bytes,
        timeouts
    );
}

fn scheduling_overhead() {
    let targets: Vec<SocketAddr> = (1..=8)
        .map(|last| SocketAddr::from((Ipv4Addr::LOCALHOST, 40000 + last)))
        .collect();
    let scheduler = PairScheduler::new();
    let now = std::time::Instant::now();
    let rounds = 10_000u32;
    let started = Instant::now();
    for _ in 0..rounds {
        let mut ordered = targets.clone();
        scheduler.order(&mut ordered, now);
    }
    let order_ns = started.elapsed().as_nanos() / u128::from(rounds);
    let started = Instant::now();
    for _ in 0..rounds {
        let mut attempt = scheduler.begin_attempt(&targets, 40, now);
        for index in attempt.order() {
            attempt.record_probe(index);
        }
        attempt.end_round();
    }
    let attempt_ns = started.elapsed().as_nanos() / u128::from(rounds);
    println!(
        "scheduling overhead: round16_order={order_ns}ns/op round17_attempt={attempt_ns}ns/op"
    );
}

#[tokio::main]
async fn main() {
    println!("loopback per-ACK punch benchmark, {TRIALS} trials per strategy");
    scheduling_overhead();
    for mode in [Mode::Static, Mode::Round16, Mode::Round17, Mode::V3Static] {
        let mut samples = Vec::with_capacity(TRIALS);
        for _ in 0..TRIALS {
            match trial(mode).await {
                Ok(sample) => samples.push(sample),
                Err(error) => println!("{} trial failed: {error}", mode.label()),
            }
        }
        summarize(mode, &samples);
    }
    println!(
        "scope: loopback only; times include punch, QUIC handshake and VecSpear authentication"
    );
}

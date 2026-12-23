//! Loopback punch benchmark with delayed ACK evidence.
//!
//! Run in release mode:
//!
//! ```text
//! cargo run -p vecspear-connectivity --release --example per_ack_punch
//! ```
//!
//! A responder waits for several probes before acknowledging, and two dead
//! candidates never answer. This gives per-ACK adaptation real timeout and
//! probe-seen evidence to react to. It is a loopback model, not NAT evidence.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use vecspear_connectivity::punch::{
    punch, punch_with_scheduler, PunchConfig, PunchPacket, COOKIE_LEN, KIND_ACK, KIND_PROBE,
};
use vecspear_connectivity::schedule::{PairOutcome, PairScheduler};

const TRIALS: usize = 30;

fn config() -> PunchConfig {
    PunchConfig {
        timeout: Duration::from_secs(2),
        probe_interval: Duration::from_millis(20),
        max_probes_per_candidate: 40,
    }
}

async fn spawn_responder(socket: UdpSocket, cookie: [u8; COOKIE_LEN], ack_after: u32) {
    tokio::spawn(async move {
        let inv = [0x5au8; 8];
        let mut buf = [0u8; 2048];
        let mut received = 0u32;
        loop {
            let Ok((len, source)) = socket.recv_from(&mut buf).await else {
                return;
            };
            let Some(packet) = PunchPacket::decode(&buf[..len], &cookie) else {
                continue;
            };
            if packet.kind != KIND_PROBE {
                continue;
            }
            received = received.saturating_add(1);
            if received == 1 {
                let probe = PunchPacket {
                    kind: KIND_PROBE,
                    sender_inv: inv,
                    peer_inv: [0u8; 8],
                    seq: 1,
                };
                let _ = socket.send_to(&probe.encode(&cookie), source).await;
            }
            if received >= ack_after {
                let ack = PunchPacket {
                    kind: KIND_ACK,
                    sender_inv: inv,
                    peer_inv: packet.sender_inv,
                    seq: packet.seq,
                };
                let _ = socket.send_to(&ack.encode(&cookie), source).await;
                return;
            }
        }
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Static,
    Round16,
    Round17,
}

impl Mode {
    fn label(self) -> &'static str {
        match self {
            Self::Static => "static",
            Self::Round16 => "round16-order",
            Self::Round17 => "round17-per-ack",
        }
    }
}

struct Sample {
    elapsed: Duration,
    probes: u32,
    acks: u32,
}

async fn trial(mode: Mode) -> Sample {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder_addr = responder.local_addr().unwrap();
    let dead_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dead_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dead = [dead_a.local_addr().unwrap(), dead_b.local_addr().unwrap()];
    let targets = [dead[0], dead[1], responder_addr];
    let cookie = [7u8; COOKIE_LEN];
    spawn_responder(responder, cookie, 5).await;
    let started = Instant::now();
    let result = match mode {
        Mode::Static => punch(&punch_socket, &targets, cookie, &config()).await,
        Mode::Round16 => {
            let scheduler = PairScheduler::new();
            let now = std::time::Instant::now();
            for target in dead {
                scheduler.record(target, PairOutcome::Failure, now);
            }
            let mut ordered = targets;
            scheduler.order(&mut ordered, now);
            punch(&punch_socket, &ordered, cookie, &config()).await
        }
        Mode::Round17 => {
            let scheduler = PairScheduler::new();
            let now = std::time::Instant::now();
            for target in dead {
                scheduler.record(target, PairOutcome::Failure, now);
            }
            punch_with_scheduler(&punch_socket, &targets, cookie, &config(), Some(&scheduler)).await
        }
    }
    .expect("punch succeeds");
    Sample {
        elapsed: started.elapsed(),
        probes: result.probes_sent,
        acks: result.acks_received,
    }
}

fn percentile(sorted: &[u64], p: f64) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

#[tokio::main]
async fn main() {
    println!("loopback punch benchmark with delayed ACK, {TRIALS} trials per strategy");
    for mode in [Mode::Static, Mode::Round16, Mode::Round17] {
        let mut samples = Vec::with_capacity(TRIALS);
        for _ in 0..TRIALS {
            samples.push(trial(mode).await);
        }
        let mut times: Vec<u64> = samples
            .iter()
            .map(|sample| sample.elapsed.as_micros().min(u128::from(u64::MAX)) as u64)
            .collect();
        times.sort_unstable();
        let probes: u32 = samples.iter().map(|sample| sample.probes).sum();
        let acks: u32 = samples.iter().map(|sample| sample.acks).sum();
        let successes = samples.iter().filter(|sample| sample.acks > 0).count();
        println!(
            "{} n={} success={} p50={}us p95={}us probes={} avg_probes={:.1} bytes={}",
            mode.label(),
            samples.len(),
            successes,
            percentile(&times, 50.0),
            percentile(&times, 95.0),
            probes,
            probes as f64 / samples.len().max(1) as f64,
            u64::from(probes + acks) * 45
        );
    }
    println!("scope: loopback only; time ends at punch completion, before the QUIC handshake");
}

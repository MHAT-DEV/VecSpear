//! Loopback session establishment and message throughput benchmark.
//!
//! Run with: `cargo bench -p vecspear-runtime --bench loopback`
//!
//! This measures the same-host loopback path only. It says nothing about NAT
//! traversal success or latency on real networks.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_protocol::Frame;
use vecspear_runtime::{Node, NodeConfig, PeerSession};

const ESTABLISH_SAMPLES: usize = 50;
const MESSAGES: usize = 2_000;
const MESSAGE_BYTES: usize = 1024;

fn config(seed: u8) -> NodeConfig {
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut config = NodeConfig::new(bind, DeviceKey::from_seed(&[seed; 32]));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_secs(5);
    config
}

async fn establish(seed: u8) -> (PeerSession, PeerSession) {
    let a = Node::bind(config(seed)).await.expect("bind a");
    let b = Node::bind(config(seed.wrapping_add(1)))
        .await
        .expect("bind b");
    let a_ticket = a.ticket().clone();
    let b_ticket = b.ticket().clone();
    let (accepted, connected) = tokio::join!(a.accept(&b_ticket), b.connect(&a_ticket));
    (accepted.expect("accept"), connected.expect("connect"))
}

fn report_ms(label: &str, samples: &mut [Duration]) {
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
    let mut samples = Vec::with_capacity(ESTABLISH_SAMPLES);
    for i in 0..ESTABLISH_SAMPLES {
        let seed = (i % 100) as u8 * 2 + 1;
        let started = Instant::now();
        let (a, b) = establish(seed).await;
        samples.push(started.elapsed());
        a.close(0, "bench").await;
        b.close(0, "bench").await;
    }
    report_ms("establish", &mut samples);

    let (mut sender, mut receiver) = establish(201).await;
    let payload = vec![0x5Au8; MESSAGE_BYTES];
    let started = Instant::now();
    let send = async {
        for _ in 0..MESSAGES {
            sender.send_message(&payload).await.expect("send");
        }
    };
    let recv = async {
        for _ in 0..MESSAGES {
            match receiver.recv_frame().await.expect("recv") {
                Frame::Message(_) => {}
                other => panic!("unexpected frame {}", other.kind() as u8),
            }
        }
    };
    tokio::join!(send, recv);
    let elapsed = started.elapsed();
    let bytes = (MESSAGES * MESSAGE_BYTES) as f64;
    println!(
        "throughput: messages={} payload={}B elapsed={:.1}ms {:.1} MiB/s {:.0} msg/s",
        MESSAGES,
        MESSAGE_BYTES,
        elapsed.as_secs_f64() * 1e3,
        bytes / elapsed.as_secs_f64() / (1024.0 * 1024.0),
        MESSAGES as f64 / elapsed.as_secs_f64(),
    );
    sender.close(0, "bench").await;
    receiver.close(0, "bench").await;
}

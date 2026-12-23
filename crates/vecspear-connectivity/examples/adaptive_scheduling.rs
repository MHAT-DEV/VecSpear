//! Bounded pair scheduling from observed evidence.
//!
//! Run with:
//!
//! ```text
//! cargo run -p vecspear-connectivity --example adaptive_scheduling
//! ```
//!
//! Labels are printed instead of addresses. Scores are evidence, not a
//! reachability guarantee.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use vecspear_connectivity::schedule::{PairOutcome, PairScheduler, FAILURE_COOLDOWN};

fn addr(last: u8) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), 40000)
}

fn label(target: SocketAddr) -> &'static str {
    match target.ip() {
        IpAddr::V4(v4) => match v4.octets()[3] {
            1 => "peer-a",
            2 => "peer-b",
            3 => "peer-c",
            _ => "unknown",
        },
        IpAddr::V6(_) => "unknown",
    }
}

fn show(scheduler: &PairScheduler, targets: &mut [SocketAddr], now: Instant) {
    scheduler.order(targets, now);
    let labels: Vec<&str> = targets.iter().map(|target| label(*target)).collect();
    println!("order: {labels:?}");
    for target in targets.iter() {
        let score = scheduler.score(*target, now);
        println!(
            "  {} score={} state={:?} attempts={} successes={} failures={}",
            label(*target),
            score.score,
            score.state,
            score.attempts,
            score.successes,
            score.failures
        );
    }
}

fn main() {
    let scheduler = PairScheduler::new();
    let now = Instant::now();
    let a = addr(1);
    let b = addr(2);
    let c = addr(3);
    let mut targets = [c, a, b];

    println!("no evidence:");
    show(&scheduler, &mut targets, now);

    // Peer A succeeded, peer B failed twice recently, peer C is unknown.
    scheduler.record(a, PairOutcome::Success, now);
    scheduler.record(b, PairOutcome::Failure, now);
    scheduler.record(b, PairOutcome::Failure, now);
    println!("after evidence:");
    show(&scheduler, &mut targets, now);

    let later = now + FAILURE_COOLDOWN + Duration::from_millis(1);
    println!("after the failure cooldown:");
    show(&scheduler, &mut targets, later);
    println!("snapshot: {:?}", scheduler.snapshot(later));
}

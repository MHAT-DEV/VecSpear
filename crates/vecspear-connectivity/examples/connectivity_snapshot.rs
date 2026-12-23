//! Bounded, local-only connectivity snapshot.
//!
//! Run with:
//!
//! ```text
//! cargo run -p vecspear-connectivity --example connectivity_snapshot
//! ```
//!
//! The recorder performs no I/O. This example prints the snapshot and the
//! length of its CBOR encoding; nothing is transmitted or written to disk.

use vecspear_connectivity::observability::{
    AddressFamily, ConnectivityEvent, ConnectivityMetrics, FailureClass, NatDiscoveryClass,
    ObservabilityConfig, RecoveryOutcome, TransportKind,
};

fn main() {
    // Retention is explicit and bounded: at most 16 events and 32 latency
    // samples per metric. Older events are dropped and counted.
    let metrics = ConnectivityMetrics::new(ObservabilityConfig {
        event_capacity: 16,
        latency_sample_capacity: 32,
    })
    .expect("bounded configuration");

    for index in 0..12u64 {
        metrics.record(ConnectivityEvent::StunQuery {
            duration_ms: 3 + index,
            success: index % 4 != 0,
            family: if index % 2 == 0 {
                AddressFamily::Ipv4
            } else {
                AddressFamily::Ipv6
            },
        });
    }
    // Conditional statistics: two attempts had a server-reflexive candidate
    // (one succeeded) and one attempt had neither.
    metrics.record(ConnectivityEvent::PunchFinished {
        duration_ms: 25,
        success: true,
        family: Some(AddressFamily::Ipv4),
        had_server_reflexive: true,
        had_nat_profile: true,
    });
    metrics.record(ConnectivityEvent::PunchFinished {
        duration_ms: 90,
        success: false,
        family: None,
        had_server_reflexive: true,
        had_nat_profile: true,
    });
    metrics.record(ConnectivityEvent::PunchFinished {
        duration_ms: 12,
        success: true,
        family: Some(AddressFamily::Ipv6),
        had_server_reflexive: false,
        had_nat_profile: false,
    });
    metrics.record(ConnectivityEvent::FailureClassified(FailureClass::Timeout));
    metrics.record(ConnectivityEvent::FailureClassified(
        FailureClass::NatRestriction,
    ));
    metrics.record(ConnectivityEvent::NatDiscovery {
        class: NatDiscoveryClass::Unsupported,
        mapping: None,
        filtering: None,
    });
    metrics.record(ConnectivityEvent::ConnectionFinished {
        duration_ms: 40,
        success: true,
        family: AddressFamily::Ipv4,
        transport: TransportKind::Quic,
    });
    metrics.record(ConnectivityEvent::RecoveryFinished {
        duration_ms: 15,
        outcome: RecoveryOutcome::ReconnectRequired,
    });
    metrics.record(ConnectivityEvent::ProbeTraffic {
        packets_sent: 8,
        packets_received: 5,
        bytes_sent: 8 * 45,
        bytes_received: 5 * 45,
    });

    let snapshot = metrics.snapshot();
    println!("{snapshot}");
    println!(
        "unconditional punch success: {:?}/1000",
        snapshot.punch.unconditional.success_permille()
    );
    println!(
        "with server-reflexive candidate: {:?}/1000",
        snapshot.punch.with_server_reflexive.success_permille()
    );
    println!(
        "with NAT profile: {:?}/1000",
        snapshot.punch.with_nat_profile.success_permille()
    );
    println!(
        "timeout failures: {}",
        snapshot.failure_count(FailureClass::Timeout)
    );
    println!(
        "event ring: recorded={} retained={} dropped={}",
        snapshot.events_recorded, snapshot.events_retained, snapshot.events_dropped
    );
    let bytes = snapshot.to_cbor().expect("serializable snapshot");
    println!(
        "cbor snapshot: {} bytes (local only; this example sends nothing)",
        bytes.len()
    );
    // Latency samples are bounded too; the summary reports the window size.
    println!(
        "stun latency: observations={} retained={} p50={}us p95={}us p99={}us",
        snapshot.stun.duration.observations,
        snapshot.stun.duration.retained,
        snapshot.stun.duration.p50_us,
        snapshot.stun.duration.p95_us,
        snapshot.stun.duration.p99_us
    );
}

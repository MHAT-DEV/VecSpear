//! Scalability and resource report for the peer manager.
//!
//! This is a measurement, not a capacity claim: every session is loopback-only
//! and the numbers describe this process on this host. Run it explicitly:
//!
//! ```text
//! cargo test -p vecspear-runtime --test scale -- --ignored --nocapture
//! VS_SCALE_PEERS=2,4,8,16,32 VS_SCALE_REPEATS=3 cargo test ...
//! ```
//!
//! The default suite only compiles it. One run per size is labelled `smoke`;
//! `VS_SCALE_REPEATS` above one is labelled `repeated`. Neither is a
//! production-capacity claim.

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use vecspear_connectivity::candidate::CandidatePolicy;
use vecspear_identity::{DeviceId, DeviceKey};
use vecspear_runtime::{
    Node, NodeConfig, NodeIdentity, PeerManager, PeerManagerConfig, PeerRegistration, PeerState,
};

struct Counting;

static CURRENT: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

#[global_allocator]
static ALLOCATOR: Counting = Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() {
            let current = CURRENT.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(current, Ordering::Relaxed);
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        CURRENT.fetch_sub(layout.size(), Ordering::Relaxed);
        System.dealloc(ptr, layout);
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new = System.realloc(ptr, layout, new_size);
        if !new.is_null() {
            if new_size >= layout.size() {
                let delta = new_size - layout.size();
                let current = CURRENT.fetch_add(delta, Ordering::Relaxed) + delta;
                PEAK.fetch_max(current, Ordering::Relaxed);
            } else {
                CURRENT.fetch_sub(layout.size() - new_size, Ordering::Relaxed);
            }
        }
        new
    }
}

fn reset_peak() -> usize {
    let current = CURRENT.load(Ordering::Relaxed);
    PEAK.store(current, Ordering::Relaxed);
    current
}

/// Process CPU time. Linux reads its own scheduler accounting; Windows asks
/// the OS for the process total. This runs only in the ignored report.
#[cfg(target_os = "linux")]
fn cpu_time() -> Duration {
    let text = std::fs::read_to_string("/proc/self/schedstat").unwrap_or_default();
    let nanos: u64 = text
        .split_whitespace()
        .next()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    Duration::from_nanos(nanos)
}

#[cfg(windows)]
fn cpu_time() -> Duration {
    let pid = std::process::id();
    let script = format!("(Get-Process -Id {pid}).TotalProcessorTime.TotalMilliseconds");
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output();
    match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<f64>()
            .map(|millis| Duration::from_secs_f64(millis / 1000.0))
            .unwrap_or_default(),
        Err(_) => Duration::default(),
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn cpu_time() -> Duration {
    Duration::default()
}

/// Count UDP sockets owned by this process. Linux inspects `/proc/self/fd`;
/// Windows asks `Get-NetUDPEndpoint`. Other platforms report `0` (unknown).
#[cfg(target_os = "linux")]
fn active_sockets() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .map(|entries| {
            entries
                .flatten()
                .filter(|entry| {
                    std::fs::read_link(entry.path())
                        .map(|target| target.to_string_lossy().starts_with("socket:"))
                        .unwrap_or(false)
                })
                .count()
        })
        .unwrap_or(0)
}

#[cfg(windows)]
fn active_sockets() -> usize {
    let pid = std::process::id();
    let script =
        format!("(Get-NetUDPEndpoint -OwningProcess {pid} -ErrorAction SilentlyContinue | Measure-Object).Count");
    let output = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .output();
    match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<usize>()
            .unwrap_or(0),
        Err(_) => 0,
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn active_sockets() -> usize {
    0
}

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn loopback_v6() -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
}

fn remote_config(seed: u8, bind: SocketAddr) -> NodeConfig {
    let mut config = NodeConfig::new(bind, key(seed));
    config.candidate_policy = CandidatePolicy::loopback_for_tests();
    config.punch.timeout = Duration::from_millis(200);
    config.punch.probe_interval = Duration::from_millis(25);
    config.punch.max_probes_per_candidate = 20;
    config.transport.connect_timeout = Duration::from_secs(2);
    config.transport.handshake_timeout = Duration::from_secs(2);
    config
}

fn manager_config(peers: usize) -> PeerManagerConfig {
    let mut config = PeerManagerConfig {
        candidate_policy: CandidatePolicy::loopback_for_tests(),
        ipv4_bind_ip: Some(Ipv4Addr::LOCALHOST),
        ipv6_bind_ip: Some(Ipv6Addr::LOCALHOST),
        max_peers: peers,
        max_concurrent_attempts: peers.min(8),
        attempt_timeout: Duration::from_millis(800),
        ipv6_attempt_timeout: Duration::from_millis(500),
        retry_backoff: Duration::from_millis(10),
        command_timeout: Duration::from_secs(2),
        peer_events: 16,
        ..PeerManagerConfig::default()
    };
    config.punch.timeout = Duration::from_millis(200);
    config.punch.probe_interval = Duration::from_millis(25);
    config.punch.max_probes_per_candidate = 20;
    // One stale attempt, then the fresh ticket submitted by the peer.
    config.recovery.max_stale_ticket_attempts = 1;
    config.recovery_tickets.max_outstanding = peers.clamp(4, 16);
    config.recovery.resolve_simultaneous = false;
    config.recovery.policy.max_attempts = 3;
    config.recovery.policy.initial_backoff = Duration::from_millis(10);
    config.recovery.policy.max_backoff = Duration::from_millis(20);
    config
}

/// Register one accept-mode peer and keep its remote end alive. After the
/// initial session is established, the remote task answers one `recover()`
/// request with a fresh ticket from a new socket, discards the stale attempt's
/// local ticket, and connects on the fresh attempt's ticket.
async fn register_draining_peer(
    manager: Arc<PeerManager>,
    seed: u8,
    bind: SocketAddr,
) -> (
    DeviceId,
    oneshot::Receiver<vecspear_runtime::PeerSession>,
    JoinHandle<()>,
    usize,
) {
    let remote = Node::bind(remote_config(seed, bind))
        .await
        .expect("remote bind");
    let peer_id = remote.device_id();
    let remote_ticket = remote.ticket().clone();
    let ticket_bytes = remote_ticket.encode().expect("encode ticket").len();
    let (tickets, mut receiver) = mpsc::channel(64);
    let (session_tx, session_rx) = oneshot::channel();
    manager
        .register(PeerRegistration::accept(peer_id, remote_ticket).with_local_tickets(tickets))
        .expect("register");
    let drain = tokio::spawn(async move {
        let first = receiver.recv().await.expect("first manager ticket");
        let session = remote.connect(&first).await.expect("remote connect");
        let _ = session_tx.send(session);
        loop {
            if receiver.is_closed() {
                return;
            }
            if matches!(
                manager.peer_state(peer_id),
                Some(PeerState::Recovering { .. })
            ) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let Ok(fresh) = Node::bind(remote_config(seed, bind)).await else {
            return;
        };
        let mut submitted = false;
        for _ in 0..600 {
            match manager.submit_recovery_ticket(peer_id, fresh.ticket().clone()) {
                Ok(_) => {
                    submitted = true;
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(5)).await,
            }
        }
        if !submitted {
            return;
        }
        // Attempt 1 uses the stale registered ticket; attempt 2 uses the
        // fresh ticket and publishes a new local ticket.
        let Some(_stale_manager_ticket) = receiver.recv().await else {
            return;
        };
        let Some(fresh_manager_ticket) = receiver.recv().await else {
            return;
        };
        let Ok(mut recovered) = fresh.connect(&fresh_manager_ticket).await else {
            return;
        };
        let _ = recovered.recv_frame().await;
    });
    (peer_id, session_rx, drain, ticket_bytes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "measurement: run explicitly with --ignored --nocapture"]
async fn peer_scale_report() {
    let peers: Vec<usize> = std::env::var("VS_SCALE_PEERS")
        .unwrap_or_else(|_| "2,4,8,16,32".to_string())
        .split(',')
        .filter_map(|value| value.trim().parse().ok())
        .filter(|value: &usize| *value > 0 && *value <= vecspear_runtime::MAX_PEERS)
        .collect();
    let repeats: usize = std::env::var("VS_SCALE_REPEATS")
        .ok()
        .and_then(|value| value.parse().ok())
        .filter(|value: &usize| *value > 0 && *value <= 10)
        .unwrap_or(1);
    let run_recovery = std::env::var("VS_SCALE_RECOVERY").map_or(true, |value| value != "0");
    let mode = if repeats == 1 { "smoke" } else { "repeated" };
    println!(
        "# mode={mode} (opt-in measurement on this host; not a production-capacity claim; \
         recovery_ms is one peer's fresh-ticket recovery while the other sessions stay up)"
    );
    println!(
        "mode trial peers peak_heap steady_heap elapsed_ms cpu_ms tasks sockets lanes attempts \
         succeeded adopted timed_out invalidated rejected probes bytes_per_attempt \
         attempts_per_conn ticket_bytes queue_cap queue_rejected recovery_ms success_pct timeout_pct"
    );
    for &count in &peers {
        for round in 0..repeats {
            let baseline = reset_peak();
            let cpu_start = cpu_time();
            let started = Instant::now();
            let config = manager_config(count);
            let queue_cap = (config.command_capacity + config.resume.outbox_entries) * count;

            let manager = Arc::new(
                PeerManager::new(
                    NodeIdentity::from_key(key(200u8.wrapping_add(count as u8))),
                    config,
                )
                .expect("manager"),
            );
            let mut sessions = Vec::with_capacity(count);
            let mut drains = Vec::with_capacity(count);
            let mut peers = Vec::with_capacity(count);
            let mut ticket_bytes = 0usize;
            for index in 0..count {
                let seed = 40u8
                    .wrapping_add(index as u8)
                    .wrapping_add(round as u8 * 64);
                let (peer, session_rx, drain, bytes) =
                    register_draining_peer(Arc::clone(&manager), seed, loopback()).await;
                peers.push(peer);
                sessions.push(session_rx);
                drains.push(drain);
                ticket_bytes = ticket_bytes.max(bytes);
            }
            for peer in &peers {
                manager.start(*peer).await.expect("start");
            }
            timeout(Duration::from_secs(60), async {
                loop {
                    if manager.snapshot().connected == count {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("all peers connected");

            let elapsed = started.elapsed();
            let cpu = cpu_time().saturating_sub(cpu_start);
            let snapshot = manager.snapshot();
            let steady = CURRENT.load(Ordering::Relaxed).saturating_sub(baseline);
            let peak = PEAK.load(Ordering::Relaxed).saturating_sub(baseline);
            let tasks = tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks();
            let sockets = active_sockets();
            let recovery_ms = if run_recovery {
                let recovery_started = Instant::now();
                let probe_peer = peers[0];
                manager.recover(probe_peer).await.expect("recover request");
                match timeout(Duration::from_secs(60), async {
                    loop {
                        let snapshot = manager.snapshot();
                        if snapshot.connected == count && snapshot.aggregate.recovery_successes >= 1
                        {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                {
                    Ok(()) => {}
                    Err(_) => {
                        let snapshot = manager.snapshot();
                        let states: Vec<PeerState> = snapshot
                            .peer_snapshots
                            .iter()
                            .map(|peer| peer.state)
                            .collect();
                        panic!(
                            "recovery timeout: connected={} recoveries={} recovery_successes={} \
                             records={} tickets={:?} states={states:?}",
                            snapshot.connected,
                            snapshot.aggregate.recoveries,
                            snapshot.aggregate.recovery_successes,
                            snapshot.aggregate.attempt_summary.recorded,
                            manager.recovery_ticket_snapshot(),
                        );
                    }
                }
                recovery_started.elapsed().as_millis()
            } else {
                0
            };

            let summary = snapshot.aggregate.attempt_summary;
            let recorded = summary.recorded.max(1);
            let success_pct = 100.0 * summary.adopted as f64 / recorded as f64;
            let timeout_pct = 100.0 * summary.timed_out as f64 / recorded as f64;
            let attempts_per_conn = snapshot.aggregate.attempts as f64 / count as f64;
            println!(
                "{mode} {trial} {count} {peak} {steady} {elapsed} {cpu} {tasks} {sockets} \
                 {lanes} {attempts} {successes} {adopted} {timed_out} {invalidated} {rejected} \
                 {probes} {bytes_per_attempt} {attempts_per_conn:.2} {ticket_bytes} {queue_cap} \
                 {queue_rejected} {recovery_ms} {success_pct:.1} {timeout_pct:.1}",
                trial = round + 1,
                elapsed = elapsed.as_millis(),
                cpu = cpu.as_millis(),
                lanes = summary.max_lanes,
                attempts = snapshot.aggregate.attempts,
                successes = snapshot.aggregate.successes,
                adopted = summary.adopted,
                timed_out = summary.timed_out,
                invalidated = summary.invalidated,
                rejected = snapshot.aggregate.queue_rejections,
                probes = snapshot.connectivity.probes.packets_sent,
                bytes_per_attempt =
                    snapshot.connectivity.probes.bytes_sent / snapshot.aggregate.attempts.max(1),
                queue_rejected = snapshot.aggregate.queue_rejections,
            );

            assert_eq!(snapshot.peers, count);
            assert_eq!(snapshot.connected, count);
            assert_eq!(snapshot.active_attempts, 0, "attempts left running");
            assert_eq!(snapshot.active_lanes, 0, "lanes left running");
            assert_eq!(summary.adopted as usize, count);
            assert_eq!(summary.adoption_rejected, 0);
            assert!(summary.recorded >= count as u64);
            assert_eq!(snapshot.aggregate.queue_rejections, 0);
            assert!(ticket_bytes > 0, "ticket encoding overhead is measurable");
            if sockets > 0 {
                assert!(
                    sockets >= count && sockets <= 4 * count + 32,
                    "unexpected socket count {sockets} for {count} peers"
                );
            }
            assert!(
                tasks <= 8 * count + 64,
                "unexpected task count {tasks} for {count} peers"
            );
            if run_recovery {
                let after = manager.snapshot();
                assert_eq!(after.connected, count);
                assert_eq!(after.active_attempts, 0);
                assert!(after.aggregate.recovery_successes >= 1);
                assert_eq!(after.aggregate.attempt_summary.adoption_rejected, 0);
            }

            manager.shutdown().await;
            drop(sessions);
            for drain in drains {
                drain.abort();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "measurement: run explicitly with --ignored --nocapture"]
async fn ipv6_scale_smoke() {
    let manager = Arc::new(
        PeerManager::new(NodeIdentity::from_key(key(99)), manager_config(2)).expect("manager"),
    );
    let mut peers = Vec::new();
    let mut sessions = Vec::new();
    let mut drains = Vec::new();
    for index in 0..2u8 {
        let (peer, session_rx, drain, _) =
            register_draining_peer(Arc::clone(&manager), 80 + index, loopback_v6()).await;
        peers.push(peer);
        sessions.push(session_rx);
        drains.push(drain);
    }
    for peer in &peers {
        manager.start(*peer).await.expect("start");
    }
    timeout(Duration::from_secs(20), async {
        loop {
            if manager.snapshot().connected == 2 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("ipv6 peers connected");
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.connected, 2);
    assert_eq!(snapshot.aggregate.attempt_summary.adopted, 2);
    manager.shutdown().await;
    drop(sessions);
    for drain in drains {
        drain.abort();
    }
}

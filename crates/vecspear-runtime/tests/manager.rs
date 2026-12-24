//! Multi-peer manager integration tests on loopback.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::nat::{
    Confidence, MessageIntegrity, NatFiltering, NatMapping, NatProfile, Observation, UnknownReason,
};
use vecspear_connectivity::strategy::{ProfileStatus, StrategyReason};
use vecspear_connectivity::ticket::{unix_now, Ticket};
use vecspear_identity::{DeviceId, DeviceKey};
use vecspear_runtime::{
    AttemptCancelReason, AttemptOutcome, AttemptStage, AttemptTimeout, FailureClass, NetworkEvent,
    Node, NodeConfig, NodeIdentity, OutboxStatus, PathChangeReason, PathEvent, PathState,
    PeerEvent, PeerManager, PeerManagerConfig, PeerManagerError, PeerMode, PeerRegistration,
    PeerState, REVOCATION_CLOSE_CODE,
};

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
    config.punch.timeout = Duration::from_secs(2);
    config.punch.probe_interval = Duration::from_millis(25);
    config.punch.max_probes_per_candidate = 20;
    config
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

fn nat_profile(mapping: NatMapping, filtering: NatFiltering) -> NatProfile {
    NatProfile {
        mapping: Observation::Known(mapping),
        filtering: Observation::Known(filtering),
        lifetime: Observation::Unknown(UnknownReason::NotRequested),
        message_integrity: MessageIntegrity::NotPresent,
        confidence: Confidence::High,
        observed_at_unix_ms: now_ms(),
        servers_configured: 2,
        servers_answered: 2,
        change_request_supported: true,
        other_address_available: true,
    }
}

fn manager_config() -> PeerManagerConfig {
    PeerManagerConfig {
        candidate_policy: CandidatePolicy::loopback_for_tests(),
        ipv4_bind_ip: Some(Ipv4Addr::LOCALHOST),
        ipv6_bind_ip: Some(Ipv6Addr::LOCALHOST),
        attempt_timeout: Duration::from_secs(3),
        ipv6_attempt_timeout: Duration::from_millis(250),
        retry_backoff: Duration::from_millis(10),
        command_timeout: Duration::from_secs(2),
        punch: vecspear_runtime::PunchConfig {
            timeout: Duration::from_secs(1),
            probe_interval: Duration::from_millis(25),
            max_probes_per_candidate: 20,
        },
        peer_events: 16,
        ..PeerManagerConfig::default()
    }
}

async fn wait_connected(manager: &PeerManager, peer: DeviceId) {
    timeout(Duration::from_secs(10), async {
        loop {
            if matches!(manager.peer_state(peer), Some(PeerState::Connected { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "peer {peer} did not connect: {:?}",
            manager.peer_snapshot(peer)
        )
    });
}

async fn wait_failed(manager: &PeerManager, peer: DeviceId) {
    timeout(Duration::from_secs(10), async {
        loop {
            if matches!(manager.peer_state(peer), Some(PeerState::Failed { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "peer {peer} did not fail: {:?}",
            manager.peer_snapshot(peer)
        )
    });
}

async fn wait_recovering(manager: &PeerManager, peer: DeviceId) {
    timeout(Duration::from_secs(10), async {
        loop {
            if matches!(manager.peer_state(peer), Some(PeerState::Recovering { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "peer {peer} did not start recovering: {:?}",
            manager.peer_snapshot(peer)
        )
    });
}

async fn wait_closed(manager: &PeerManager, peer: DeviceId) {
    timeout(Duration::from_secs(10), async {
        loop {
            if matches!(
                manager.peer_state(peer),
                Some(PeerState::Closed | PeerState::Failed { .. })
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "peer {peer} did not close: {:?}",
            manager.peer_snapshot(peer)
        )
    });
}

async fn accept_peer(
    manager: &PeerManager,
    seed: u8,
    bind: SocketAddr,
) -> (DeviceId, JoinHandle<vecspear_runtime::PeerSession>) {
    accept_peer_with_profile(manager, seed, bind, None).await
}

/// Register an accept peer whose local-ticket channel stays open after the
/// first session, so recovery attempts can still publish tickets.
async fn register_draining_peer(
    manager: &PeerManager,
    seed: u8,
    bind: SocketAddr,
) -> (
    DeviceId,
    tokio::sync::oneshot::Receiver<vecspear_runtime::PeerSession>,
    JoinHandle<()>,
) {
    let remote = Node::bind(remote_config(seed, bind))
        .await
        .expect("remote bind");
    let peer_id = remote.device_id();
    let remote_ticket = remote.ticket().clone();
    let (tickets, mut receiver) = mpsc::channel(8);
    let (session_tx, session_rx) = tokio::sync::oneshot::channel();
    manager
        .register(PeerRegistration::accept(peer_id, remote_ticket).with_local_tickets(tickets))
        .expect("register");
    let drain = tokio::spawn(async move {
        let first = receiver.recv().await.expect("first manager ticket");
        let session = remote.connect(&first).await.expect("remote connect");
        let _ = session_tx.send(session);
        while receiver.recv().await.is_some() {}
    });
    (peer_id, session_rx, drain)
}

async fn accept_peer_with_profile(
    manager: &PeerManager,
    seed: u8,
    bind: SocketAddr,
    profile: Option<vecspear_connectivity::nat::NatProfile>,
) -> (DeviceId, JoinHandle<vecspear_runtime::PeerSession>) {
    let remote = Node::bind(remote_config(seed, bind))
        .await
        .expect("remote bind");
    let peer_id = remote.device_id();
    let remote_ticket = remote.ticket().clone();
    let (sender, mut receiver) = mpsc::channel(8);
    let mut registration =
        PeerRegistration::accept(peer_id, remote_ticket).with_local_tickets(sender);
    if let Some(profile) = profile {
        registration = registration.with_nat_profile(profile);
    }
    manager.register(registration).expect("register");
    let handle = tokio::spawn(async move {
        let manager_ticket = receiver.recv().await.expect("manager local ticket");
        remote
            .connect(&manager_ticket)
            .await
            .expect("remote connect")
    });
    (peer_id, handle)
}

#[tokio::test]
async fn four_peers_share_one_identity_and_remain_independent() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(100)), manager_config()).expect("manager");
    let manager_id = manager.identity().device_id();
    let mut peers = Vec::new();
    let mut remotes = Vec::new();
    for seed in 1..=4u8 {
        let (peer_id, handle) = accept_peer(&manager, seed, loopback()).await;
        peers.push(peer_id);
        remotes.push(handle);
    }
    for peer in &peers {
        manager.start(*peer).await.expect("start");
    }
    let mut sessions = Vec::new();
    for handle in remotes {
        sessions.push(
            timeout(Duration::from_secs(10), handle)
                .await
                .expect("remote join")
                .expect("remote task"),
        );
    }
    for peer in &peers {
        wait_connected(&manager, *peer).await;
    }
    for session in &sessions {
        assert_eq!(session.peer_device_id(), manager_id);
    }
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.peers, 4);
    assert_eq!(snapshot.connected, 4);
    assert_eq!(snapshot.aggregate.successes, 4);
    assert_eq!(snapshot.aggregate.failures, 0);

    // One peer's session is usable independently of the others.
    manager
        .send(peers[0], b"hello peer zero")
        .await
        .expect("send");
    let frame = timeout(Duration::from_secs(2), sessions[0].recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv");
    assert!(matches!(frame, vecspear_protocol::Frame::Message(_)));

    // Removing one peer leaves the rest connected and usable.
    manager.remove(peers[0]).await.expect("remove");
    assert_eq!(manager.peer_state(peers[0]), None);
    for peer in &peers[1..] {
        assert!(matches!(
            manager.peer_state(*peer),
            Some(PeerState::Connected { .. })
        ));
    }
    manager.send(peers[1], b"still here").await.expect("send");
    timeout(Duration::from_secs(2), sessions[1].recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv");

    // Shutdown closes the remaining sessions and drains the registry.
    manager.shutdown().await;
    assert_eq!(manager.snapshot().peers, 0);
    for session in &sessions[1..] {
        timeout(Duration::from_secs(2), session.wait_closed())
            .await
            .expect("remote close");
    }
}

#[test]
fn manager_configuration_bounds_are_enforced() {
    let identity = || NodeIdentity::from_key(key(112));
    let config = PeerManagerConfig {
        max_peers: 0,
        ..PeerManagerConfig::default()
    };
    assert!(matches!(
        PeerManager::new(identity(), config),
        Err(PeerManagerError::BadConfig(_))
    ));
    let config = PeerManagerConfig {
        max_concurrent_attempts: 9,
        ..PeerManagerConfig::default()
    };
    assert!(matches!(
        PeerManager::new(identity(), config),
        Err(PeerManagerError::BadConfig(_))
    ));
    let config = PeerManagerConfig {
        attempt_timeout: Duration::ZERO,
        ..PeerManagerConfig::default()
    };
    assert!(matches!(
        PeerManager::new(identity(), config),
        Err(PeerManagerError::BadConfig(_))
    ));
}

#[tokio::test]
async fn pair_scheduler_learns_from_real_attempts() {
    let scheduler = Arc::new(vecspear_connectivity::schedule::PairScheduler::new());
    let mut config = manager_config();
    config.pair_scheduler = Some(Arc::clone(&scheduler));
    let manager = PeerManager::new(NodeIdentity::from_key(key(118)), config).expect("manager");
    let (peer, remote) = accept_peer(&manager, 32, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;
    let snapshot = manager.snapshot();
    let scheduling = snapshot.pair_scheduling.expect("scheduler snapshot");
    assert!(scheduling.tracked >= 1, "{scheduling:?}");
    assert!(scheduling.promoted >= 1, "{scheduling:?}");
    manager.shutdown().await;
}

#[tokio::test]
async fn bidirectional_racing_adopts_one_session_on_both_sides() {
    let policy = CandidatePolicy::loopback_for_tests();
    let replay = Arc::new(vecspear_connectivity::ticket::TicketReplayCache::with_defaults());
    let mut config = manager_config();
    config.race_families = true;
    config.max_race_lanes = 2;
    config.race_collect_timeout = Duration::from_millis(300);
    config.replay = Some(Arc::clone(&replay));
    config.max_concurrent_attempts = 4;
    config.max_peers = 4;

    let accept_identity = NodeIdentity::from_key(key(114));
    let dial_identity = NodeIdentity::from_key(key(115));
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
            &policy,
        )
        .expect("initial ticket")
    };
    let accept_initial = initial(114, 21);
    let dial_initial = initial(115, 22);

    let (dial_out, accept_in) = mpsc::channel(8);
    let (accept_out, dial_in) = mpsc::channel(8);
    accept_manager
        .register(
            PeerRegistration::accept(dial_id, dial_initial)
                .with_race_tickets(accept_out)
                .with_peer_race_tickets(accept_in),
        )
        .expect("register accept");
    dial_manager
        .register(
            PeerRegistration::dial(accept_id, accept_initial)
                .with_race_tickets(dial_out)
                .with_peer_race_tickets(dial_in),
        )
        .expect("register dial");

    accept_manager.start(dial_id).await.expect("start accept");
    dial_manager.start(accept_id).await.expect("start dial");
    wait_connected(&accept_manager, dial_id).await;
    wait_connected(&dial_manager, accept_id).await;

    dial_manager
        .send(accept_id, b"bidirectional")
        .await
        .expect("send");
    let frame = timeout(Duration::from_secs(2), accept_manager.recv(dial_id))
        .await
        .expect("recv timeout")
        .expect("recv");
    match frame {
        vecspear_protocol::Frame::Message(message) => assert_eq!(message.payload, b"bidirectional"),
        other => panic!("unexpected frame {other:?}"),
    }

    let accept_snapshot = accept_manager
        .peer_snapshot(dial_id)
        .expect("accept snapshot");
    let dial_snapshot = dial_manager
        .peer_snapshot(accept_id)
        .expect("dial snapshot");
    assert_eq!(accept_snapshot.counters.successes, 1);
    assert_eq!(dial_snapshot.counters.successes, 1);
    assert!(matches!(accept_snapshot.state, PeerState::Connected { .. }));
    assert!(matches!(dial_snapshot.state, PeerState::Connected { .. }));
    let replay_metrics = replay.metrics();
    assert!(replay_metrics.begins >= 2, "{replay_metrics:?}");
    assert!(replay_metrics.commits >= 1, "{replay_metrics:?}");
    assert_eq!(replay_metrics.replayed, 0, "{replay_metrics:?}");

    accept_manager.shutdown().await;
    dial_manager.shutdown().await;
}

#[tokio::test]
async fn bidirectional_race_cancellation_is_bounded() {
    let policy = CandidatePolicy::loopback_for_tests();
    let mut config = manager_config();
    config.race_families = true;
    config.max_race_lanes = 2;
    config.race_collect_timeout = Duration::from_millis(300);
    config.max_concurrent_attempts = 4;
    config.max_peers = 4;

    let accept_identity = NodeIdentity::from_key(key(116));
    let dial_identity = NodeIdentity::from_key(key(117));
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
            &policy,
        )
        .expect("initial ticket")
    };
    let (dial_out, accept_in) = mpsc::channel(8);
    let (accept_out, dial_in) = mpsc::channel(8);
    accept_manager
        .register(
            PeerRegistration::accept(dial_id, initial(117, 23))
                .with_race_tickets(accept_out)
                .with_peer_race_tickets(accept_in),
        )
        .expect("register accept");
    dial_manager
        .register(
            PeerRegistration::dial(accept_id, initial(116, 24))
                .with_race_tickets(dial_out)
                .with_peer_race_tickets(dial_in),
        )
        .expect("register dial");

    accept_manager.start(dial_id).await.expect("start accept");
    dial_manager.start(accept_id).await.expect("start dial");
    tokio::time::sleep(Duration::from_millis(30)).await;
    timeout(Duration::from_secs(3), accept_manager.cancel(dial_id))
        .await
        .expect("accept cancel timed out")
        .expect("accept cancel");
    timeout(Duration::from_secs(3), dial_manager.cancel(accept_id))
        .await
        .expect("dial cancel timed out")
        .expect("dial cancel");
    assert_eq!(
        accept_manager.peer_state(dial_id),
        Some(PeerState::Cancelled)
    );
    assert_eq!(
        dial_manager.peer_state(accept_id),
        Some(PeerState::Cancelled)
    );
    accept_manager.shutdown().await;
    dial_manager.shutdown().await;
}

#[tokio::test]
async fn duplicate_registration_and_capacity_are_typed() {
    let mut config = manager_config();
    config.max_peers = 1;
    config.max_concurrent_attempts = 1;
    let manager = PeerManager::new(NodeIdentity::from_key(key(101)), config).expect("manager");
    let remote = Node::bind(remote_config(10, loopback()))
        .await
        .expect("remote");
    let ticket = remote.ticket().clone();
    let peer = remote.device_id();
    manager
        .register(PeerRegistration::dial(peer, ticket.clone()))
        .expect("first");
    assert!(matches!(
        manager.register(PeerRegistration::dial(
            manager.identity().device_id(),
            ticket.clone()
        )),
        Err(PeerManagerError::SelfPeer)
    ));
    assert!(matches!(
        manager.register(PeerRegistration::dial(peer, ticket.clone())),
        Err(PeerManagerError::DuplicatePeer(id)) if id == peer
    ));
    let other = Node::bind(remote_config(11, loopback()))
        .await
        .expect("remote");
    assert!(matches!(
        manager.register(PeerRegistration::dial(
            other.device_id(),
            other.ticket().clone()
        )),
        Err(PeerManagerError::Capacity { max: 1 })
    ));
    manager.shutdown().await;
}

#[tokio::test]
async fn one_peer_failure_does_not_stop_another() {
    let mut config = manager_config();
    config.max_attempts_per_peer = 1;
    config.attempt_timeout = Duration::from_millis(600);
    config.ipv6_attempt_timeout = Duration::from_millis(300);
    config.punch.timeout = Duration::from_millis(200);
    let manager = PeerManager::new(NodeIdentity::from_key(key(102)), config).expect("manager");

    let (good, remote) = accept_peer(&manager, 12, loopback()).await;
    let bad_key = key(13);
    let bad_ticket = Ticket::issue(
        &bad_key,
        vec![Candidate::host(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)))],
        [7u8; 16],
        unix_now(),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .expect("bad ticket");
    let bad = bad_key.device_id();
    manager
        .register(PeerRegistration::dial(bad, bad_ticket))
        .expect("register bad");

    manager.start(good).await.expect("start good");
    manager.start(bad).await.expect("start bad");
    let remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("remote join")
        .expect("remote task");
    wait_connected(&manager, good).await;
    wait_failed(&manager, bad).await;
    assert!(matches!(
        manager.peer_state(good),
        Some(PeerState::Connected { .. })
    ));
    let bad_snapshot = manager.peer_snapshot(bad).expect("bad snapshot");
    assert!(bad_snapshot.counters.failures >= 1);
    assert!(bad_snapshot.counters.attempts <= 1);
    assert!(matches!(
        bad_snapshot.state,
        PeerState::Failed {
            class: FailureClass::Timeout
        }
    ));
    manager.send(good, b"still works").await.expect("send");
    manager.shutdown().await;
    timeout(Duration::from_secs(2), remote.wait_closed())
        .await
        .expect("remote close");
}

#[tokio::test]
async fn cancellation_releases_the_attempt_slot() {
    let mut config = manager_config();
    config.max_peers = 2;
    config.max_concurrent_attempts = 1;
    config.max_attempts_per_peer = 2;
    config.attempt_timeout = Duration::from_secs(5);
    config.punch.timeout = Duration::from_secs(5);
    let manager = PeerManager::new(NodeIdentity::from_key(key(103)), config).expect("manager");

    let bad_key = key(14);
    let bad_ticket = Ticket::issue(
        &bad_key,
        vec![Candidate::host(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)))],
        [8u8; 16],
        unix_now(),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .expect("ticket");
    let bad = bad_key.device_id();
    manager
        .register(PeerRegistration::dial(bad, bad_ticket))
        .expect("register");
    manager.start(bad).await.expect("start");
    timeout(Duration::from_secs(2), async {
        loop {
            if matches!(manager.peer_state(bad), Some(PeerState::Connecting { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("connecting");
    manager.cancel(bad).await.expect("cancel");
    assert_eq!(manager.peer_state(bad), Some(PeerState::Cancelled));

    // The attempt permit is free again, so a new peer can start.
    let (good, remote) = accept_peer(&manager, 15, loopback()).await;
    manager.start(good).await.expect("start good");
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, good).await;
    manager.shutdown().await;
}

#[tokio::test]
async fn path_change_restarts_an_in_flight_attempt() {
    let mut config = manager_config();
    config.max_attempts_per_peer = 3;
    config.max_path_restarts = 2;
    config.punch.timeout = Duration::from_secs(5);
    config.attempt_timeout = Duration::from_secs(5);
    let manager = PeerManager::new(NodeIdentity::from_key(key(120)), config).expect("manager");

    let silent = Node::bind(remote_config(121, loopback()))
        .await
        .expect("silent peer");
    let peer = silent.device_id();
    manager
        .register(PeerRegistration::dial(peer, silent.ticket().clone()))
        .expect("register");
    manager.start(peer).await.expect("start");

    timeout(Duration::from_secs(2), async {
        loop {
            if matches!(
                manager.peer_state(peer),
                Some(PeerState::Connecting { .. } | PeerState::Racing { .. })
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("attempt running");
    // Let the attempt reach its in-flight select before invalidating it.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = manager.peer_snapshot(peer).expect("snapshot");

    let summary =
        manager.note_network_event(NetworkEvent::AvailabilityChanged { available: false });
    assert_eq!(summary.peers, 1);

    timeout(Duration::from_secs(3), async {
        loop {
            let snapshot = manager.peer_snapshot(peer).expect("snapshot");
            if snapshot.counters.attempt_summary.path_restarts >= 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("path restart recorded");

    let after = manager.peer_snapshot(peer).expect("snapshot");
    assert!(after.path_epoch > before.path_epoch);
    let invalidated = after
        .recent_attempts
        .iter()
        .find(|diagnostic| diagnostic.outcome == AttemptOutcome::Invalidated)
        .expect("invalidated attempt recorded");
    assert_eq!(invalidated.path_epoch, before.path_epoch);
    assert_eq!(invalidated.cancel, Some(AttemptCancelReason::PathChanged));
    assert!(matches!(
        invalidated.stage,
        AttemptStage::Punch | AttemptStage::PunchAck | AttemptStage::QuicConnect
    ));
    assert!(!matches!(after.state, PeerState::Connected { .. }));
    assert_eq!(
        snapshot_attempt_count(&manager, peer),
        after.recent_attempts.len()
    );
    manager.shutdown().await;
}

fn snapshot_attempt_count(manager: &PeerManager, peer: DeviceId) -> usize {
    manager
        .attempt_diagnostics(peer)
        .map_or(0, |items| items.len())
}

#[tokio::test]
async fn cancellation_records_exactly_one_terminal_diagnostic() {
    let mut config = manager_config();
    config.max_attempts_per_peer = 3;
    config.punch.timeout = Duration::from_secs(5);
    config.attempt_timeout = Duration::from_secs(5);
    let manager = PeerManager::new(NodeIdentity::from_key(key(127)), config).expect("manager");
    let silent = Node::bind(remote_config(128, loopback()))
        .await
        .expect("silent");
    let peer = silent.device_id();
    manager
        .register(PeerRegistration::dial(peer, silent.ticket().clone()))
        .expect("register");
    manager.start(peer).await.expect("start");
    timeout(Duration::from_secs(2), async {
        loop {
            if matches!(manager.peer_state(peer), Some(PeerState::Connecting { .. })) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("attempt running");
    tokio::time::sleep(Duration::from_millis(50)).await;
    manager.cancel(peer).await.expect("cancel");
    timeout(Duration::from_secs(2), async {
        loop {
            if manager.peer_state(peer) == Some(PeerState::Cancelled) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("cancelled");
    tokio::time::sleep(Duration::from_millis(100)).await;
    let diagnostics = manager.attempt_diagnostics(peer).expect("diagnostics");
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    assert_eq!(diagnostics[0].outcome, AttemptOutcome::Cancelled);
    assert_eq!(diagnostics[0].cancel, Some(AttemptCancelReason::Requested));
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.counters.cancellations, 1);
    assert_eq!(snapshot.counters.attempt_summary.cancelled, 1);
    assert_eq!(snapshot.counters.attempt_summary.recorded, 1);
    assert_eq!(snapshot.counters.attempt_summary.path_restarts, 0);
    manager.shutdown().await;
}

#[tokio::test]
async fn success_diagnostic_records_punch_quic_and_auth_metrics() {
    let config = manager_config();
    let manager = PeerManager::new(NodeIdentity::from_key(key(131)), config).expect("manager");
    let (peer, remote) = accept_peer(&manager, 132, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("remote task");
    wait_connected(&manager, peer).await;
    let diagnostics = manager.attempt_diagnostics(peer).expect("diagnostics");
    assert_eq!(diagnostics.len(), 1, "{diagnostics:?}");
    let diagnostic = diagnostics[0];
    assert_eq!(diagnostic.outcome, AttemptOutcome::Succeeded);
    assert_eq!(diagnostic.stage, AttemptStage::Adoption);
    assert_eq!(diagnostic.adoption, Some(Ok(())));
    assert_eq!(diagnostic.cancel, None);
    assert_eq!(diagnostic.timeout, None);
    assert_eq!(diagnostic.peer_id, peer);
    assert_eq!(diagnostic.attempt, 1);
    assert_eq!(diagnostic.lane, None);
    assert_eq!(diagnostic.lanes, 1);
    assert!(diagnostic.family.is_some());
    assert!(diagnostic.duration_ms >= diagnostic.punch_ms.max(diagnostic.quic_ms));
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.counters.attempt_summary.succeeded, 1);
    assert_eq!(snapshot.counters.attempt_summary.adopted, 1);
    assert_eq!(snapshot.counters.attempt_summary.adoption_rejected, 0);
    manager.shutdown().await;
}

#[tokio::test]
async fn attempt_diagnostic_ring_is_bounded_and_private() {
    let mut config = manager_config();
    config.attempt_diagnostics = 2;
    config.max_attempts_per_peer = 5;
    config.retry_backoff = Duration::from_millis(5);
    config.punch.timeout = Duration::from_millis(40);
    let manager = PeerManager::new(NodeIdentity::from_key(key(129)), config).expect("manager");
    let silent = Node::bind(remote_config(130, loopback()))
        .await
        .expect("silent");
    let peer = silent.device_id();
    manager
        .register(PeerRegistration::dial(peer, silent.ticket().clone()))
        .expect("register");
    manager.start(peer).await.expect("start");
    wait_failed(&manager, peer).await;

    let diagnostics = manager.attempt_diagnostics(peer).expect("diagnostics");
    assert_eq!(diagnostics.len(), 2, "fixed ring discarded older records");
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.recent_attempts.len(), 2);
    assert_eq!(snapshot.counters.attempts, 5);
    assert_eq!(snapshot.counters.attempt_summary.recorded, 5);
    assert_eq!(snapshot.counters.attempt_summary.failed, 0);
    assert_eq!(snapshot.counters.attempt_summary.timed_out, 5);
    assert!(diagnostics.iter().all(|diagnostic| {
        diagnostic.outcome == AttemptOutcome::TimedOut
            && diagnostic.timeout == Some(AttemptTimeout::Punch)
            && matches!(
                diagnostic.stage,
                AttemptStage::Punch | AttemptStage::PunchAck
            )
            && diagnostic.peer_id == peer
            && diagnostic.generation >= 1
    }));
    let text = format!("{snapshot:?} {:?}", manager.attempt_diagnostics(peer));
    for forbidden in ["127.0.0.1", "::1", "seed", "secret", "payload"] {
        assert!(
            !text.contains(forbidden),
            "diagnostic leaked {forbidden}: {text}"
        );
    }
    manager.shutdown().await;
}

#[tokio::test]
async fn path_restarts_stop_at_the_budget() {
    let mut config = manager_config();
    config.max_attempts_per_peer = 4;
    config.max_path_restarts = 1;
    config.punch.timeout = Duration::from_secs(5);
    config.attempt_timeout = Duration::from_secs(5);
    let manager = PeerManager::new(NodeIdentity::from_key(key(122)), config).expect("manager");
    let silent = Node::bind(remote_config(123, loopback()))
        .await
        .expect("silent");
    let peer = silent.device_id();
    manager
        .register(PeerRegistration::dial(peer, silent.ticket().clone()))
        .expect("register");
    manager.start(peer).await.expect("start");
    tokio::time::sleep(Duration::from_millis(100)).await;

    manager.note_network_event(NetworkEvent::AvailabilityChanged { available: false });
    timeout(Duration::from_secs(3), async {
        loop {
            if manager
                .peer_snapshot(peer)
                .is_some_and(|snapshot| snapshot.counters.attempt_summary.path_restarts >= 1)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("first restart");

    // Wait for the restarted attempt to be in flight, then invalidate again.
    timeout(Duration::from_secs(3), async {
        loop {
            if matches!(
                manager.peer_state(peer),
                Some(PeerState::Connecting { attempt: 2, .. })
            ) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("second attempt running");
    tokio::time::sleep(Duration::from_millis(100)).await;
    manager.note_network_event(NetworkEvent::AvailabilityChanged { available: false });
    timeout(Duration::from_secs(3), async {
        loop {
            if manager.peer_snapshot(peer).is_some_and(|snapshot| {
                snapshot.counters.attempt_summary.path_restarts_exhausted >= 1
            }) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("budget exhaustion");
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.counters.attempt_summary.path_restarts, 1);
    assert!(snapshot.path_epoch >= 2);
    manager.shutdown().await;
}

#[tokio::test]
async fn path_change_reaches_every_in_flight_peer_under_pressure() {
    let mut config = manager_config();
    config.max_peers = 4;
    config.max_concurrent_attempts = 1;
    config.max_attempts_per_peer = 3;
    config.max_path_restarts = 2;
    config.punch.timeout = Duration::from_secs(5);
    config.attempt_timeout = Duration::from_secs(5);
    let manager = PeerManager::new(NodeIdentity::from_key(key(124)), config).expect("manager");

    let mut peers = Vec::new();
    let mut silent = Vec::new();
    for seed in 125..128u8 {
        let node = Node::bind(remote_config(seed, loopback()))
            .await
            .expect("silent");
        let peer = node.device_id();
        manager
            .register(PeerRegistration::dial(peer, node.ticket().clone()))
            .expect("register");
        peers.push(peer);
        silent.push(node);
    }
    for peer in &peers {
        manager.start(*peer).await.expect("start");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let summary =
        manager.note_network_event(NetworkEvent::AvailabilityChanged { available: false });
    assert_eq!(summary.peers, peers.len());
    for peer in &peers {
        let snapshot = manager.peer_snapshot(*peer).expect("snapshot");
        assert!(snapshot.path_epoch >= 1);
        assert_eq!(
            snapshot.last_path_change,
            Some(PathChangeReason::InterfaceLost)
        );
    }
    manager.shutdown().await;
}

#[tokio::test]
async fn ipv6_success_is_recorded() {
    if UdpSocket::bind(loopback_v6()).await.is_err() {
        return;
    }
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(104)), manager_config()).expect("manager");
    let (peer, remote) = accept_peer(&manager, 16, loopback_v6()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert!(matches!(
        snapshot.state,
        PeerState::Connected {
            family: vecspear_runtime::AddressFamily::Ipv6
        }
    ));
    assert_eq!(snapshot.counters.ipv6_attempts, 1);
    assert_eq!(snapshot.counters.ipv4_attempts, 0);
    manager.shutdown().await;
}

fn has_ipv4_candidate(ticket: &Ticket, policy: &CandidatePolicy) -> bool {
    ticket
        .verify(policy, unix_now())
        .map(|verified| verified.candidates().iter().any(|c| c.addr.is_ipv4()))
        .unwrap_or(false)
}

/// Remote accept loop that ignores family-mismatched manager tickets.
fn spawn_family_aware_accept(
    remote: Node,
    mut receiver: mpsc::Receiver<Ticket>,
    policy: CandidatePolicy,
) -> JoinHandle<Result<vecspear_runtime::PeerSession, vecspear_runtime::NodeError>> {
    tokio::spawn(async move {
        loop {
            let ticket = receiver.recv().await.expect("ticket");
            let ipv4 = has_ipv4_candidate(&ticket, &policy);
            if ipv4 {
                let result = remote.accept(&ticket).await;
                return result;
            }
            // The IPv6 attempt has no live peer; let its bounded timeout run.
        }
    })
}

#[tokio::test]
async fn ipv6_timeout_falls_back_to_ipv4() {
    if UdpSocket::bind(loopback_v6()).await.is_err() {
        return;
    }
    let mut config = manager_config();
    config.ipv6_attempt_timeout = Duration::from_millis(200);
    config.punch.timeout = Duration::from_millis(800);
    config.max_attempts_per_peer = 1;
    let manager = PeerManager::new(NodeIdentity::from_key(key(105)), config).expect("manager");

    let remote = Node::bind(remote_config(17, loopback()))
        .await
        .expect("remote");
    let remote_id = remote.device_id();
    let policy = CandidatePolicy::loopback_for_tests();
    let remote_nonce = remote
        .ticket()
        .verify(&policy, unix_now())
        .expect("remote ticket")
        .nonce();
    let dead_v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1);
    let peer_ticket = Ticket::issue(
        &key(17),
        vec![
            Candidate::host(dead_v6),
            Candidate::host(remote.local_addr()),
        ],
        remote_nonce,
        unix_now(),
        Duration::from_secs(60),
        &policy,
    )
    .expect("peer ticket");
    let (sender, receiver) = mpsc::channel(8);
    manager
        .register(PeerRegistration::dial(remote_id, peer_ticket).with_local_tickets(sender))
        .expect("register");
    let accept = spawn_family_aware_accept(remote, receiver, policy);
    manager.start(remote_id).await.expect("start");
    let result = timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept join")
        .expect("accept task");
    let _session = result.expect("remote accept");
    wait_connected(&manager, remote_id).await;
    let snapshot = manager.peer_snapshot(remote_id).expect("snapshot");
    assert!(matches!(
        snapshot.state,
        PeerState::Connected {
            family: vecspear_runtime::AddressFamily::Ipv4
        }
    ));
    assert_eq!(snapshot.counters.ipv6_attempts, 1);
    assert_eq!(snapshot.counters.ipv4_attempts, 1);
    assert_eq!(snapshot.counters.ipv4_fallbacks, 1);
    assert!(snapshot.recent_events.iter().any(|record| matches!(
        record.event,
        vecspear_runtime::PeerEvent::FamilyFallback { .. }
    )));
    manager.shutdown().await;
}

/// One dead-IPv6, live-IPv4 manager run. Returns elapsed time, the manager and
/// the peer id, or `None` when IPv6 loopback is unavailable.
async fn run_fallback(race: bool, seed: u8) -> Option<(Duration, PeerManager, DeviceId)> {
    if UdpSocket::bind(loopback_v6()).await.is_err() {
        return None;
    }
    let mut config = manager_config();
    config.race_families = race;
    config.max_race_lanes = 2;
    config.ipv6_attempt_timeout = Duration::from_millis(300);
    config.attempt_timeout = Duration::from_secs(2);
    config.punch.timeout = Duration::from_millis(500);
    config.max_attempts_per_peer = 1;
    let manager = PeerManager::new(NodeIdentity::from_key(key(seed)), config).expect("manager");
    let remote = Node::bind(remote_config(seed.wrapping_add(1), loopback()))
        .await
        .expect("remote");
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
    let (sender, receiver) = mpsc::channel(8);
    manager
        .register(PeerRegistration::dial(remote_id, peer_ticket).with_local_tickets(sender))
        .expect("register");
    let accept = spawn_family_aware_accept(remote, receiver, policy);
    let started = Instant::now();
    manager.start(remote_id).await.expect("start");
    let _session = timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept join")
        .expect("accept task")
        .expect("remote accept");
    wait_connected(&manager, remote_id).await;
    Some((started.elapsed(), manager, remote_id))
}

#[tokio::test]
async fn racing_families_is_faster_than_sequential_with_dead_ipv6() {
    let Some((sequential, sequential_manager, _)) = run_fallback(false, 25).await else {
        return;
    };
    let Some((racing, racing_manager, racing_peer)) = run_fallback(true, 27).await else {
        return;
    };
    sequential_manager.shutdown().await;
    println!("sequential={sequential:?} racing={racing:?}");
    assert!(
        racing + Duration::from_millis(100) < sequential,
        "racing={racing:?} sequential={sequential:?}"
    );

    let snapshot = racing_manager
        .peer_snapshot(racing_peer)
        .expect("racing snapshot");
    assert!(matches!(
        snapshot.state,
        PeerState::Connected {
            family: vecspear_runtime::AddressFamily::Ipv4
        }
    ));
    assert_eq!(snapshot.counters.successes, 1);
    assert!(snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::RaceStarted { .. })));
    assert!(snapshot.recent_events.iter().any(|record| matches!(
        record.event,
        PeerEvent::RaceFinished {
            winner: vecspear_runtime::AddressFamily::Ipv4,
            ..
        }
    )));
    racing_manager.shutdown().await;
}

#[tokio::test]
async fn racing_lanes_are_bounded_by_configuration() {
    if UdpSocket::bind(loopback_v6()).await.is_err() {
        return;
    }
    let mut config = manager_config();
    config.race_families = true;
    config.max_race_lanes = 4;
    config.ipv6_attempt_timeout = Duration::from_millis(200);
    config.attempt_timeout = Duration::from_secs(2);
    config.punch.timeout = Duration::from_millis(500);
    config.max_attempts_per_peer = 1;
    let manager = PeerManager::new(NodeIdentity::from_key(key(29)), config).expect("manager");
    let remote = Node::bind(remote_config(30, loopback()))
        .await
        .expect("remote");
    let remote_id = remote.device_id();
    let policy = CandidatePolicy::loopback_for_tests();
    let remote_nonce = remote
        .ticket()
        .verify(&policy, unix_now())
        .expect("remote ticket")
        .nonce();
    let peer_ticket = Ticket::issue(
        &key(30),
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
    let (sender, receiver) = mpsc::channel(8);
    manager
        .register(PeerRegistration::dial(remote_id, peer_ticket).with_local_tickets(sender))
        .expect("register");
    let accept = spawn_family_aware_accept(remote, receiver, policy);
    manager.start(remote_id).await.expect("start");
    let _session = timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept join")
        .expect("accept task")
        .expect("remote accept");
    wait_connected(&manager, remote_id).await;
    let snapshot = manager.peer_snapshot(remote_id).expect("snapshot");
    // Four lanes: three IPv6 (preferred family gets the extra lanes) and one
    // IPv4. Only the winner is adopted.
    assert!(snapshot.counters.attempts <= 4);
    assert_eq!(snapshot.counters.successes, 1);
    manager.shutdown().await;
}

#[tokio::test]
async fn ipv6_bind_failure_still_reaches_ipv4() {
    let mut config = manager_config();
    // An address that cannot be bound on this host forces the IPv6 attempt to fail.
    config.ipv6_bind_ip = Some("2001:db8::1".parse().unwrap());
    config.max_attempts_per_peer = 1;
    let manager = PeerManager::new(NodeIdentity::from_key(key(106)), config).expect("manager");

    let remote = Node::bind(remote_config(18, loopback()))
        .await
        .expect("remote");
    let remote_id = remote.device_id();
    let policy = CandidatePolicy::loopback_for_tests();
    let remote_nonce = remote
        .ticket()
        .verify(&policy, unix_now())
        .expect("remote ticket")
        .nonce();
    let peer_ticket = Ticket::issue(
        &key(18),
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
    let (sender, receiver) = mpsc::channel(8);
    manager
        .register(PeerRegistration::dial(remote_id, peer_ticket).with_local_tickets(sender))
        .expect("register");
    let accept = spawn_family_aware_accept(remote, receiver, policy);
    manager.start(remote_id).await.expect("start");
    let result = timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept join")
        .expect("accept task");
    let _session = result.expect("remote accept");
    wait_connected(&manager, remote_id).await;
    let snapshot = manager.peer_snapshot(remote_id).expect("snapshot");
    assert_eq!(snapshot.counters.ipv4_fallbacks, 1);
    assert!(matches!(
        snapshot.state,
        PeerState::Connected {
            family: vecspear_runtime::AddressFamily::Ipv4
        }
    ));
    manager.shutdown().await;
}

#[tokio::test]
async fn bounded_fallback_exhaustion_ends_in_a_typed_failure() {
    let mut config = manager_config();
    config.max_attempts_per_peer = 1;
    config.ipv6_attempt_timeout = Duration::from_millis(150);
    config.attempt_timeout = Duration::from_millis(300);
    config.punch.timeout = Duration::from_millis(150);
    let manager = PeerManager::new(NodeIdentity::from_key(key(107)), config).expect("manager");
    let dead_key = key(19);
    let policy = CandidatePolicy::loopback_for_tests();
    let ticket = Ticket::issue(
        &dead_key,
        vec![
            Candidate::host(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1)),
            Candidate::host(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1)),
        ],
        [11u8; 16],
        unix_now(),
        Duration::from_secs(60),
        &policy,
    )
    .expect("ticket");
    let peer = dead_key.device_id();
    manager
        .register(PeerRegistration::dial(peer, ticket))
        .expect("register");
    let started = Instant::now();
    manager.start(peer).await.expect("start");
    wait_failed(&manager, peer).await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    assert!(matches!(
        manager.peer_state(peer),
        Some(PeerState::Failed { .. })
    ));
    assert!(
        manager
            .peer_snapshot(peer)
            .expect("snapshot")
            .counters
            .attempts
            <= 2
    );
    manager.shutdown().await;
}

#[tokio::test]
async fn reconnection_after_failure_reuses_the_peer_identity() {
    let mut config = manager_config();
    config.max_attempts_per_peer = 1;
    config.attempt_timeout = Duration::from_millis(400);
    config.punch.timeout = Duration::from_millis(150);
    let manager = PeerManager::new(NodeIdentity::from_key(key(109)), config).expect("manager");
    let dead_key = key(21);
    let dead_ticket = Ticket::issue(
        &dead_key,
        vec![Candidate::host(SocketAddr::from((Ipv4Addr::LOCALHOST, 1)))],
        [12u8; 16],
        unix_now(),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .expect("dead ticket");
    let peer = dead_key.device_id();
    manager
        .register(PeerRegistration::dial(peer, dead_ticket))
        .expect("register dead");
    manager.start(peer).await.expect("start dead");
    wait_failed(&manager, peer).await;

    manager.remove(peer).await.expect("remove");
    let (again, remote) = accept_peer(&manager, 21, loopback()).await;
    assert_eq!(again, peer);
    manager.start(again).await.expect("start again");
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;
    let snapshot = manager.snapshot();
    assert!(snapshot.aggregate.attempts >= 2);
    assert!(snapshot.aggregate.failures >= 1);
    assert!(snapshot.aggregate.successes >= 1);
    manager.shutdown().await;
}

#[tokio::test]
async fn removing_a_connected_peer_invalidates_its_session() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(113)), manager_config()).expect("manager");
    let (peer, remote_task) = accept_peer(&manager, 31, loopback()).await;
    manager.start(peer).await.expect("start");
    let old = timeout(Duration::from_secs(10), remote_task)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;

    manager.remove(peer).await.expect("remove connected");
    timeout(Duration::from_secs(2), old.wait_closed())
        .await
        .expect("old session closed");

    // The same peer id can be registered again with a fresh ticket. The old
    // task generation must not be able to replace the new session.
    let (again, remote_task) = accept_peer(&manager, 31, loopback()).await;
    assert_eq!(again, peer);
    manager.start(again).await.expect("start again");
    let mut new = timeout(Duration::from_secs(10), remote_task)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;
    manager.send(peer, b"new session").await.expect("send");
    let frame = timeout(Duration::from_secs(2), new.recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv");
    assert!(matches!(frame, vecspear_protocol::Frame::Message(_)));
    manager.shutdown().await;
}

#[tokio::test]
async fn repeated_start_is_typed() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(111)), manager_config()).expect("manager");
    let (peer, remote) = accept_peer(&manager, 24, loopback()).await;
    manager.start(peer).await.expect("first start");
    assert!(matches!(
        manager.start(peer).await,
        Err(PeerManagerError::AlreadyActive { .. })
    ));
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;
    assert!(matches!(
        manager.start(peer).await,
        Err(PeerManagerError::AlreadyActive { .. })
    ));
    manager.shutdown().await;
}

#[tokio::test]
async fn nat_profile_changes_applied_punch_cadence() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(110)), manager_config()).expect("manager");
    let (restrictive, restrictive_remote) = accept_peer_with_profile(
        &manager,
        22,
        loopback(),
        Some(nat_profile(
            NatMapping::AddressAndPortDependent,
            NatFiltering::AddressAndPortDependent,
        )),
    )
    .await;
    let (permissive, permissive_remote) = accept_peer_with_profile(
        &manager,
        23,
        loopback(),
        Some(nat_profile(
            NatMapping::EndpointIndependent,
            NatFiltering::EndpointIndependent,
        )),
    )
    .await;
    manager.start(restrictive).await.expect("start restrictive");
    manager.start(permissive).await.expect("start permissive");
    // Keep both remote sessions alive: dropping one closes the manager's
    // session, and wait_connected would then race with SessionClosed.
    let mut remotes = Vec::new();
    for remote in [restrictive_remote, permissive_remote] {
        remotes.push(
            timeout(Duration::from_secs(10), remote)
                .await
                .expect("join")
                .expect("task"),
        );
    }
    wait_connected(&manager, restrictive).await;
    wait_connected(&manager, permissive).await;

    let restrictive_strategy = manager
        .peer_snapshot(restrictive)
        .expect("restrictive snapshot")
        .strategy
        .expect("strategy");
    assert_eq!(restrictive_strategy.profile_status, ProfileStatus::Fresh);
    assert_eq!(
        restrictive_strategy.reason,
        StrategyReason::ProfileRestrictive
    );
    assert_eq!(restrictive_strategy.punch_interval_ms, 500);
    assert_eq!(restrictive_strategy.max_probes, 5);

    let permissive_strategy = manager
        .peer_snapshot(permissive)
        .expect("permissive snapshot")
        .strategy
        .expect("strategy");
    assert_eq!(
        permissive_strategy.reason,
        StrategyReason::ProfilePermissive
    );
    assert_eq!(permissive_strategy.punch_interval_ms, 25);
    assert_eq!(permissive_strategy.max_probes, 50);
    manager.shutdown().await;
}

#[tokio::test]
async fn snapshot_is_bounded_private_and_aggregated() {
    let mut config = manager_config();
    config.peer_events = 8;
    let manager = PeerManager::new(NodeIdentity::from_key(key(108)), config).expect("manager");
    let (peer, remote) = accept_peer(&manager, 20, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.connected, 1);
    assert!(snapshot.aggregate.attempts >= 1);
    assert!(snapshot.aggregate.successes >= 1);
    let detail = &snapshot.peer_snapshots[0];
    assert!(detail.recent_events.len() <= 8);
    assert_eq!(detail.counters.successes, 1);
    assert!(detail.strategy.is_some());
    // No raw address, payload or seed text is exported.
    let text = format!("{snapshot:?}");
    assert!(!text.contains("127.0.0.1"), "{text}");
    assert!(!text.contains("::1"), "{text}");
    assert!(!text.contains("hello"));
    manager.shutdown().await;
}

#[tokio::test]
async fn eight_peer_recovery_stays_bounded() {
    let mut config = manager_config();
    config.max_peers = 8;
    config.max_concurrent_attempts = 2;
    config.recovery.policy.max_attempts = 2;
    config.recovery.policy.initial_backoff = Duration::from_millis(10);
    config.recovery.policy.max_backoff = Duration::from_millis(20);
    config.punch.timeout = Duration::from_secs(1);
    config.attempt_timeout = Duration::from_secs(2);
    let manager = PeerManager::new(NodeIdentity::from_key(key(126)), config).expect("manager");
    let mut peers = Vec::new();
    let mut sessions = Vec::new();
    let mut drains = Vec::new();
    for seed in 60..68u8 {
        let (peer, session_rx, drain) = register_draining_peer(&manager, seed, loopback()).await;
        peers.push(peer);
        sessions.push(session_rx);
        drains.push(drain);
    }
    for peer in &peers {
        manager.start(*peer).await.expect("start");
    }
    let mut live = Vec::new();
    for session in sessions {
        live.push(
            timeout(Duration::from_secs(10), session)
                .await
                .expect("join")
                .expect("session"),
        );
    }
    for peer in &peers {
        wait_connected(&manager, *peer).await;
    }
    for peer in &peers {
        manager.recover(*peer).await.expect("recover");
    }
    for peer in &peers {
        wait_recovering(&manager, *peer).await;
    }
    for peer in &peers[..4] {
        manager.cancel(*peer).await.expect("cancel");
        assert_eq!(manager.peer_state(*peer), Some(PeerState::Cancelled));
    }
    for peer in &peers[4..] {
        wait_failed(&manager, *peer).await;
    }
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.peers, 8);
    assert_eq!(snapshot.aggregate.recoveries, 8);
    assert!(snapshot.aggregate.recovery_failures >= 4);
    drop(live);
    manager.shutdown().await;
    for drain in drains {
        drain.abort();
    }
}

#[tokio::test]
#[ignore = "resource-heavy: run explicitly for the 16-peer stress record"]
async fn sixteen_peer_recovery_stays_bounded() {
    let mut config = manager_config();
    config.max_peers = 16;
    config.max_concurrent_attempts = 4;
    config.recovery.policy.max_attempts = 2;
    config.recovery.policy.initial_backoff = Duration::from_millis(10);
    config.recovery.policy.max_backoff = Duration::from_millis(20);
    config.punch.timeout = Duration::from_secs(1);
    config.attempt_timeout = Duration::from_secs(2);
    let manager = PeerManager::new(NodeIdentity::from_key(key(127)), config).expect("manager");
    let mut peers = Vec::new();
    let mut sessions = Vec::new();
    let mut drains = Vec::new();
    for seed in 70..86u8 {
        let (peer, session_rx, drain) = register_draining_peer(&manager, seed, loopback()).await;
        peers.push(peer);
        sessions.push(session_rx);
        drains.push(drain);
    }
    for peer in &peers {
        manager.start(*peer).await.expect("start");
    }
    let mut live = Vec::new();
    for session in sessions {
        live.push(
            timeout(Duration::from_secs(15), session)
                .await
                .expect("join")
                .expect("session"),
        );
    }
    for peer in &peers {
        wait_connected(&manager, *peer).await;
    }
    for peer in &peers {
        manager.recover(*peer).await.expect("recover");
    }
    for peer in &peers[..8] {
        wait_recovering(&manager, *peer).await;
        manager.cancel(*peer).await.expect("cancel");
    }
    for peer in &peers[8..] {
        wait_recovering(&manager, *peer).await;
    }
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.peers, 16);
    assert_eq!(snapshot.aggregate.recoveries, 16);
    drop(live);
    manager.shutdown().await;
    for drain in drains {
        drain.abort();
    }
}

#[tokio::test]
#[ignore = "resource-heavy: run explicitly for the maximum-peer stress record"]
async fn maximum_peer_recovery_stays_bounded() {
    let mut config = manager_config();
    config.max_peers = vecspear_runtime::manager::MAX_PEERS;
    config.max_concurrent_attempts = 8;
    config.recovery.policy.max_attempts = 2;
    config.recovery.policy.initial_backoff = Duration::from_millis(10);
    config.recovery.policy.max_backoff = Duration::from_millis(20);
    config.punch.timeout = Duration::from_secs(1);
    config.attempt_timeout = Duration::from_secs(2);
    let manager = PeerManager::new(NodeIdentity::from_key(key(250)), config).expect("manager");
    let mut peers = Vec::new();
    let mut sessions = Vec::new();
    let mut drains = Vec::new();
    for seed in 100..132u8 {
        let (peer, session_rx, drain) = register_draining_peer(&manager, seed, loopback()).await;
        peers.push(peer);
        sessions.push(session_rx);
        drains.push(drain);
    }
    for peer in &peers {
        manager.start(*peer).await.expect("start");
    }
    let mut live = Vec::new();
    for session in sessions {
        live.push(
            timeout(Duration::from_secs(30), session)
                .await
                .expect("join")
                .expect("session"),
        );
    }
    for peer in &peers {
        wait_connected(&manager, *peer).await;
    }
    for peer in &peers {
        manager.recover(*peer).await.expect("recover");
    }
    for peer in &peers[..16] {
        wait_recovering(&manager, *peer).await;
        manager.cancel(*peer).await.expect("cancel");
    }
    for peer in &peers[16..] {
        wait_recovering(&manager, *peer).await;
    }
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.peers, vecspear_runtime::manager::MAX_PEERS);
    assert_eq!(snapshot.aggregate.recoveries, 32);
    drop(live);
    manager.shutdown().await;
    for drain in drains {
        drain.abort();
    }
}

#[tokio::test]
async fn expired_recovery_ticket_is_rejected() {
    let mut config = manager_config();
    config.recovery.max_stale_ticket_attempts = 1;
    config.recovery.resolve_simultaneous = false;
    config.recovery.policy.max_attempts = 2;
    config.recovery.policy.initial_backoff = Duration::from_millis(10);
    config.recovery.policy.max_backoff = Duration::from_millis(20);
    config.punch.timeout = Duration::from_millis(100);
    config.attempt_timeout = Duration::from_millis(300);
    let manager = PeerManager::new(NodeIdentity::from_key(key(133)), config).expect("manager");
    let (peer, session_rx, drain) = register_draining_peer(&manager, 54, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), session_rx)
        .await
        .expect("join")
        .expect("session");
    wait_connected(&manager, peer).await;
    manager.recover(peer).await.expect("recover");
    wait_recovering(&manager, peer).await;

    let now = unix_now();
    let expired = Ticket::issue(
        &key(54),
        vec![Candidate::host(SocketAddr::from((
            Ipv4Addr::LOCALHOST,
            4321,
        )))],
        [0xEEu8; 16],
        now.saturating_sub(120),
        Duration::from_secs(60),
        &CandidatePolicy::loopback_for_tests(),
    )
    .expect("expired ticket");
    assert!(matches!(
        manager.submit_recovery_ticket(peer, expired),
        Err(PeerManagerError::RecoveryTicket(
            vecspear_connectivity::recovery::RecoveryTicketError::Ticket(
                vecspear_connectivity::ticket::TicketError::Expired { .. }
            )
        ))
    ));
    manager.shutdown().await;
    drain.abort();
}

#[tokio::test]
async fn removal_during_recovery_is_terminal_and_reregistration_works() {
    let mut config = manager_config();
    config.recovery.max_stale_ticket_attempts = 1;
    config.recovery.resolve_simultaneous = false;
    config.recovery.policy.max_attempts = 2;
    config.recovery.policy.initial_backoff = Duration::from_millis(10);
    config.recovery.policy.max_backoff = Duration::from_millis(20);
    config.punch.timeout = Duration::from_millis(100);
    config.attempt_timeout = Duration::from_millis(300);
    let manager = PeerManager::new(NodeIdentity::from_key(key(134)), config).expect("manager");
    let (peer, session_rx, drain) = register_draining_peer(&manager, 55, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), session_rx)
        .await
        .expect("join")
        .expect("session");
    wait_connected(&manager, peer).await;
    manager.recover(peer).await.expect("recover");
    wait_recovering(&manager, peer).await;
    manager.remove(peer).await.expect("remove");
    assert_eq!(manager.peer_state(peer), None);
    assert!(matches!(
        manager.submit_recovery_ticket(
            peer,
            Ticket::issue(
                &key(55),
                vec![Candidate::host(SocketAddr::from((
                    Ipv4Addr::LOCALHOST,
                    4322
                )))],
                [0xEFu8; 16],
                unix_now(),
                Duration::from_secs(60),
                &CandidatePolicy::loopback_for_tests(),
            )
            .expect("ticket")
        ),
        Err(PeerManagerError::UnknownPeer(_))
    ));

    // The same peer id can be registered again with a new ticket.
    let remote = Node::bind(remote_config(55, loopback()))
        .await
        .expect("second remote");
    let (sender, mut receiver) = mpsc::channel(8);
    manager
        .register(
            PeerRegistration::accept(peer, remote.ticket().clone()).with_local_tickets(sender),
        )
        .expect("re-register");
    manager.start(peer).await.expect("restart");
    let local = receiver.recv().await.expect("local ticket");
    let _session = timeout(Duration::from_secs(5), remote.connect(&local))
        .await
        .expect("connect timeout")
        .expect("connect");
    wait_connected(&manager, peer).await;
    manager.shutdown().await;
    drain.abort();
}

#[tokio::test]
async fn reliable_messaging_acknowledges_and_deduplicates() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(131)), manager_config()).expect("manager");
    let (peer, remote) = accept_peer(&manager, 52, loopback()).await;
    manager.start(peer).await.expect("start");
    let mut remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;

    let outbound = [0x51u8; 16];
    assert_eq!(
        manager
            .send_reliable(peer, outbound, b"one")
            .await
            .expect("send"),
        OutboxStatus::Sent
    );
    let sent = timeout(Duration::from_secs(2), remote.recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv");
    match sent {
        vecspear_protocol::Frame::Message(message) => {
            assert_eq!(message.id, outbound);
            assert_eq!(message.payload, b"one");
        }
        other => panic!("unexpected frame {other:?}"),
    }
    // Genuine remote acknowledgement of the outbound id.
    remote
        .send_frame(&vecspear_protocol::Frame::Message(
            vecspear_protocol::ack_control(outbound),
        ))
        .await
        .expect("ack");

    // The same inbound id twice, then a fresh one.
    remote
        .send_message_with_id([0x60u8; 16], b"dup")
        .await
        .expect("dup1");
    remote
        .send_message_with_id([0x60u8; 16], b"dup")
        .await
        .expect("dup2");
    remote
        .send_message_with_id([0x61u8; 16], b"fresh")
        .await
        .expect("fresh");

    let first = manager.recv_reliable(peer).await.expect("first");
    assert_eq!(first.id, [0x60u8; 16]);
    assert!(first.ack_sent);
    let second = manager.recv_reliable(peer).await.expect("second");
    assert_eq!(second.id, [0x61u8; 16]);

    assert_eq!(
        manager.delivery_state(peer, outbound),
        Some(OutboxStatus::Acknowledged)
    );
    let outbox = manager.outbox_snapshot(peer).expect("outbox");
    assert_eq!(outbox.entries, 0);
    assert_eq!(outbox.acknowledged, 1);
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert!(snapshot.counters.acknowledgements >= 1);
    assert_eq!(snapshot.counters.duplicates_suppressed, 1);
    assert!(snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::DuplicateSuppressed)));
    manager.shutdown().await;
}

#[tokio::test]
async fn reliable_outbox_is_bounded_and_rejects_id_reuse() {
    let mut config = manager_config();
    config.resume.outbox_entries = 1;
    let manager = PeerManager::new(NodeIdentity::from_key(key(132)), config).expect("manager");
    let (peer, remote) = accept_peer(&manager, 53, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;

    let first = [0x31u8; 16];
    manager
        .send_reliable(peer, first, b"one")
        .await
        .expect("first");
    assert!(matches!(
        manager.send_reliable(peer, first, b"changed").await,
        Err(PeerManagerError::MessageIdConflict)
    ));
    assert!(matches!(
        manager.send_reliable(peer, [0x32u8; 16], b"two").await,
        Err(PeerManagerError::Resume(
            vecspear_transport::ResumeError::OutboxFull { max: 1 }
        ))
    ));
    let outbox = manager.outbox_snapshot(peer).expect("outbox");
    assert_eq!(outbox.entries, 1);
    assert_eq!(outbox.sent, 1);
    manager.shutdown().await;
}

#[tokio::test]
async fn manager_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PeerManager>();
    assert_send_sync::<Arc<PeerManager>>();
    assert_send_sync::<PeerMode>();
}

#[tokio::test]
async fn manager_migrates_initiator_path_after_address_change() {
    let mut config = manager_config();
    config.command_timeout = Duration::from_secs(5);
    config.recovery.path_validation_timeout = Duration::from_secs(1);
    let manager = PeerManager::new(NodeIdentity::from_key(key(120)), config).expect("manager");
    let remote = Node::bind(remote_config(40, loopback()))
        .await
        .expect("remote");
    let peer = remote.device_id();
    let ticket = remote.ticket().clone();
    let (sender, mut receiver) = mpsc::channel(8);
    manager
        .register(PeerRegistration::dial(peer, ticket).with_local_tickets(sender))
        .expect("register");

    let remote_task = tokio::spawn(async move {
        let local = receiver.recv().await.expect("manager ticket");
        let mut session = remote.accept(&local).await.expect("remote accept");
        loop {
            match session.recv_frame().await {
                Ok(vecspear_protocol::Frame::Ping(ping)) => {
                    if session
                        .send_frame(&vecspear_protocol::Frame::Pong(vecspear_protocol::Pong {
                            nonce: ping.nonce,
                        }))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Ok(vecspear_protocol::Frame::Message(message)) => {
                    if session.send_message(&message.payload).await.is_err() {
                        break;
                    }
                }
                Ok(_) => {}
                Err(_) => break,
            }
        }
    });

    manager.start(peer).await.expect("start");
    wait_connected(&manager, peer).await;
    let diagnostics = manager
        .note_path_event(peer, PathEvent::LocalAddressChanged { local: loopback() })
        .await
        .expect("validated migration");
    assert_eq!(diagnostics.state, PathState::Migrated);
    assert!(diagnostics.validated);

    manager.send(peer, b"after-migration").await.expect("send");
    let frame = timeout(Duration::from_secs(2), manager.recv(peer))
        .await
        .expect("recv timeout")
        .expect("recv");
    match frame {
        vecspear_protocol::Frame::Message(message) => {
            assert_eq!(message.payload, b"after-migration")
        }
        other => panic!("unexpected frame {other:?}"),
    }
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.counters.path_migrations, 1);
    assert!(snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::PathMigrated { .. })));
    manager.shutdown().await;
    remote_task.abort();
}

#[tokio::test]
async fn forced_recovery_is_typed_and_bounded() {
    let mut config = manager_config();
    config.recovery.policy.max_attempts = 2;
    config.recovery.policy.initial_backoff = Duration::from_millis(20);
    config.recovery.policy.max_backoff = Duration::from_millis(50);
    config.punch.timeout = Duration::from_millis(150);
    config.attempt_timeout = Duration::from_millis(300);
    let manager = PeerManager::new(NodeIdentity::from_key(key(121)), config).expect("manager");
    let (peer, session_rx, drain) = register_draining_peer(&manager, 42, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), session_rx)
        .await
        .expect("join")
        .expect("session");
    wait_connected(&manager, peer).await;

    manager.recover(peer).await.expect("recover request");
    wait_recovering(&manager, peer).await;
    assert!(matches!(
        manager.recover(peer).await,
        Err(PeerManagerError::NotConnected { .. })
    ));
    wait_failed(&manager, peer).await;
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.counters.recoveries, 1);
    assert_eq!(snapshot.counters.recovery_failures, 1);
    assert!(snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::RecoveryStarted { .. })));
    assert!(snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::RecoveryAbandoned { .. })));
    manager.shutdown().await;
    drain.abort();
}

#[tokio::test]
async fn recovery_is_cancelled_and_never_overwrites_cancellation() {
    let mut config = manager_config();
    config.recovery.policy.max_attempts = 3;
    config.recovery.policy.initial_backoff = Duration::from_millis(50);
    config.recovery.policy.max_backoff = Duration::from_millis(100);
    config.punch.timeout = Duration::from_millis(200);
    let manager = PeerManager::new(NodeIdentity::from_key(key(122)), config).expect("manager");
    let (peer, session_rx, drain) = register_draining_peer(&manager, 43, loopback()).await;
    manager.start(peer).await.expect("start");
    let _remote = timeout(Duration::from_secs(10), session_rx)
        .await
        .expect("join")
        .expect("session");
    wait_connected(&manager, peer).await;

    manager.recover(peer).await.expect("recover request");
    wait_recovering(&manager, peer).await;
    manager.cancel(peer).await.expect("cancel");
    assert_eq!(manager.peer_state(peer), Some(PeerState::Cancelled));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(manager.peer_state(peer), Some(PeerState::Cancelled));
    manager.shutdown().await;
    drain.abort();
}

#[tokio::test]
async fn peer_revocation_close_does_not_start_recovery() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(123)), manager_config()).expect("manager");
    let (peer, remote) = accept_peer(&manager, 44, loopback()).await;
    manager.start(peer).await.expect("start");
    let remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;

    remote.close(REVOCATION_CLOSE_CODE, "peer revoked").await;
    wait_closed(&manager, peer).await;
    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.counters.recoveries, 0);
    assert!(!snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::RecoveryStarted { .. })));
    manager.shutdown().await;
}

#[tokio::test]
async fn multi_peer_recovery_stays_bounded_under_load() {
    let mut config = manager_config();
    config.max_peers = 4;
    config.max_concurrent_attempts = 2;
    config.recovery.policy.max_attempts = 2;
    config.recovery.policy.initial_backoff = Duration::from_millis(10);
    config.recovery.policy.max_backoff = Duration::from_millis(20);
    config.punch.timeout = Duration::from_millis(100);
    config.attempt_timeout = Duration::from_millis(400);
    let manager = PeerManager::new(NodeIdentity::from_key(key(125)), config).expect("manager");
    let mut peers = Vec::new();
    let mut sessions = Vec::new();
    let mut drains = Vec::new();
    for seed in 46..50u8 {
        let (peer, session_rx, drain) = register_draining_peer(&manager, seed, loopback()).await;
        peers.push(peer);
        sessions.push(session_rx);
        drains.push(drain);
    }
    for peer in &peers {
        manager.start(*peer).await.expect("start");
    }
    let mut live_sessions = Vec::new();
    for session in sessions {
        live_sessions.push(
            timeout(Duration::from_secs(10), session)
                .await
                .expect("join")
                .expect("session"),
        );
    }
    for peer in &peers {
        wait_connected(&manager, *peer).await;
    }
    for peer in &peers {
        manager.recover(*peer).await.expect("recover");
    }
    for peer in &peers {
        wait_recovering(&manager, *peer).await;
    }
    // Half are cancelled while the others exhaust their bounded attempts.
    for peer in &peers[..2] {
        manager.cancel(*peer).await.expect("cancel");
    }
    for peer in &peers[..2] {
        assert_eq!(manager.peer_state(*peer), Some(PeerState::Cancelled));
    }
    for peer in &peers[2..] {
        wait_failed(&manager, *peer).await;
    }
    let snapshot = manager.snapshot();
    assert_eq!(snapshot.peers, 4);
    assert_eq!(snapshot.aggregate.recoveries, 4);
    assert!(snapshot.aggregate.recovery_failures >= 2);
    drop(live_sessions);
    manager.shutdown().await;
    for drain in drains {
        drain.abort();
    }
}

#[tokio::test]
async fn send_with_id_preserves_a_caller_chosen_id() {
    let manager =
        PeerManager::new(NodeIdentity::from_key(key(124)), manager_config()).expect("manager");
    let (peer, remote) = accept_peer(&manager, 45, loopback()).await;
    manager.start(peer).await.expect("start");
    let mut remote = timeout(Duration::from_secs(10), remote)
        .await
        .expect("join")
        .expect("task");
    wait_connected(&manager, peer).await;

    let id = [0x42u8; 16];
    assert_eq!(
        manager
            .send_with_id(peer, id, b"stable")
            .await
            .expect("send"),
        id
    );
    match timeout(Duration::from_secs(2), remote.recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv")
    {
        vecspear_protocol::Frame::Message(message) => {
            assert_eq!(message.id, id);
            assert_eq!(message.payload, b"stable");
        }
        other => panic!("unexpected frame {other:?}"),
    }
    manager.shutdown().await;
}

#[tokio::test]
async fn fresh_ticket_recovery_reconnects_and_rejects_bad_tickets() {
    let mut config = manager_config();
    config.recovery.max_stale_ticket_attempts = 1;
    config.recovery.resolve_simultaneous = false;
    config.recovery.policy.max_attempts = 3;
    config.recovery.policy.initial_backoff = Duration::from_millis(20);
    config.recovery.policy.max_backoff = Duration::from_millis(40);
    config.punch.timeout = Duration::from_millis(100);
    config.attempt_timeout = Duration::from_millis(400);
    config.command_timeout = Duration::from_secs(3);
    let manager = PeerManager::new(NodeIdentity::from_key(key(130)), config).expect("manager");

    let remote1 = Node::bind(remote_config(50, loopback()))
        .await
        .expect("remote1");
    let peer = remote1.device_id();
    let (sender, mut receiver) = mpsc::channel(16);
    manager
        .register(
            PeerRegistration::accept(peer, remote1.ticket().clone()).with_local_tickets(sender),
        )
        .expect("register");
    manager.start(peer).await.expect("start");
    let first_manager_ticket = receiver.recv().await.expect("first manager ticket");
    let mut old_session = remote1
        .connect(&first_manager_ticket)
        .await
        .expect("first session");
    wait_connected(&manager, peer).await;

    // A message written but not acknowledged before the loss.
    let in_flight = [0x77u8; 16];
    assert_eq!(
        manager
            .send_reliable(peer, in_flight, b"in-flight")
            .await
            .expect("send in flight"),
        OutboxStatus::Sent
    );
    match timeout(Duration::from_secs(2), old_session.recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv")
    {
        vecspear_protocol::Frame::Message(message) => assert_eq!(message.id, in_flight),
        other => panic!("unexpected frame {other:?}"),
    }

    // Same identity, new address: the old ticket no longer reaches it.
    let mut remote2_config = remote_config(50, loopback());
    remote2_config.punch.timeout = Duration::from_millis(100);
    let remote2 = Node::bind(remote2_config).await.expect("remote2");
    assert_eq!(remote2.device_id(), peer);
    let fresh_ticket = remote2.ticket().clone();

    manager.recover(peer).await.expect("recover request");
    wait_recovering(&manager, peer).await;
    // The in-flight write is ambiguous, never "definitely undelivered".
    assert_eq!(
        manager.delivery_state(peer, in_flight),
        Some(OutboxStatus::Ambiguous)
    );

    // A ticket from another device is rejected.
    let stranger = Node::bind(remote_config(51, loopback()))
        .await
        .expect("stranger");
    assert!(matches!(
        manager.submit_recovery_ticket(peer, stranger.ticket().clone()),
        Err(PeerManagerError::RecoveryTicket(
            vecspear_connectivity::recovery::RecoveryTicketError::IdentityMismatch { .. }
        ))
    ));
    // The same nonce cannot be submitted twice.
    manager
        .submit_recovery_ticket(peer, fresh_ticket.clone())
        .expect("fresh ticket");
    assert!(matches!(
        manager.submit_recovery_ticket(peer, fresh_ticket.clone()),
        Err(PeerManagerError::RecoveryTicket(
            vecspear_connectivity::recovery::RecoveryTicketError::DuplicateNonce { .. }
        ))
    ));

    // Attempt 1 keeps the registered accept role and the stale ticket.
    let stale_manager_ticket = receiver.recv().await.expect("stale attempt ticket");
    let _ = stale_manager_ticket;
    // Attempt 2 uses the fresh ticket and publishes a new local ticket.
    let fresh_manager_ticket = receiver.recv().await.expect("fresh attempt ticket");
    let mut new_session = timeout(
        Duration::from_secs(5),
        remote2.connect(&fresh_manager_ticket),
    )
    .await
    .expect("fresh connect timeout")
    .expect("fresh connect");
    wait_connected(&manager, peer).await;

    // The replacement session resends the same id; only a real ack clears it.
    match timeout(Duration::from_secs(2), new_session.recv_frame())
        .await
        .expect("resend timeout")
        .expect("resend")
    {
        vecspear_protocol::Frame::Message(message) => {
            assert_eq!(message.id, in_flight);
            assert_eq!(message.payload, b"in-flight");
        }
        other => panic!("unexpected frame {other:?}"),
    }
    new_session
        .send_frame(&vecspear_protocol::Frame::Message(
            vecspear_protocol::ack_control(in_flight),
        ))
        .await
        .expect("ack");
    new_session
        .send_message_with_id([0x78u8; 16], b"after-ack")
        .await
        .expect("marker");
    let marker = manager.recv_reliable(peer).await.expect("marker");
    assert_eq!(marker.id, [0x78u8; 16]);
    // The receive path acknowledged the marker back to the peer.
    match timeout(Duration::from_secs(2), new_session.recv_frame())
        .await
        .expect("ack timeout")
        .expect("ack frame")
    {
        vecspear_protocol::Frame::Message(message) => {
            assert_eq!(
                vecspear_protocol::parse_ack_control(&message),
                Some([0x78u8; 16])
            )
        }
        other => panic!("unexpected frame {other:?}"),
    }
    assert_eq!(
        manager.delivery_state(peer, in_flight),
        Some(OutboxStatus::Acknowledged)
    );

    // The old session cannot carry traffic or replace the new one.
    assert!(old_session.send_message(b"old").await.is_err());

    manager
        .send(peer, b"after-recovery")
        .await
        .expect("send after recovery");
    match timeout(Duration::from_secs(2), new_session.recv_frame())
        .await
        .expect("recv timeout")
        .expect("recv")
    {
        vecspear_protocol::Frame::Message(message) => {
            assert_eq!(message.payload, b"after-recovery")
        }
        other => panic!("unexpected frame {other:?}"),
    }

    let snapshot = manager.peer_snapshot(peer).expect("snapshot");
    assert_eq!(snapshot.counters.recovery_successes, 1);
    assert_eq!(snapshot.counters.recovery_tickets_accepted, 1);
    assert_eq!(snapshot.counters.recovery_tickets_rejected, 2);
    assert!(snapshot
        .recent_events
        .iter()
        .any(|record| matches!(record.event, PeerEvent::RecoveryTicketUsed { .. })));
    // Recovery is over: the API refuses a late ticket instead of caching it.
    assert!(matches!(
        manager.submit_recovery_ticket(peer, fresh_ticket),
        Err(PeerManagerError::NotRecovering { .. })
    ));
    let tickets = manager.recovery_ticket_snapshot();
    assert_eq!(tickets.accepted, 1);
    assert_eq!(tickets.duplicate_rejections, 1);
    assert_eq!(tickets.identity_rejections, 1);

    manager.shutdown().await;
}

//! Per-ACK adaptation inside one punch attempt, on loopback only.
//!
//! These tests prove bounded scheduling behavior with real UDP ACK/timeout
//! evidence. They say nothing about NAT traversal or carrier networks.

use std::net::Ipv4Addr;
use std::time::Duration;

use tokio::net::UdpSocket;
use vecspear_connectivity::punch::{
    punch, punch_with_scheduler, PunchConfig, PunchPacket, COOKIE_LEN, KIND_ACK, KIND_PROBE,
};
use vecspear_connectivity::schedule::PairScheduler;

fn config() -> PunchConfig {
    PunchConfig {
        timeout: Duration::from_secs(2),
        probe_interval: Duration::from_millis(20),
        max_probes_per_candidate: 40,
    }
}

/// Answer only after `ack_after` probes, and send one probe back after the
/// first so the punch has inbound evidence for this target.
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

async fn run_once(scheduler: bool) -> u32 {
    let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let responder_addr = responder.local_addr().unwrap();
    let dead_a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let dead_b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let targets = [
        dead_a.local_addr().unwrap(),
        dead_b.local_addr().unwrap(),
        responder_addr,
    ];
    let cookie = [7u8; COOKIE_LEN];
    spawn_responder(responder, cookie, 5).await;
    let result = if scheduler {
        let evidence = PairScheduler::new();
        let now = std::time::Instant::now();
        evidence.record(
            targets[0],
            vecspear_connectivity::schedule::PairOutcome::Failure,
            now,
        );
        evidence.record(
            targets[1],
            vecspear_connectivity::schedule::PairOutcome::Failure,
            now,
        );
        punch_with_scheduler(&punch_socket, &targets, cookie, &config(), Some(&evidence)).await
    } else {
        punch(&punch_socket, &targets, cookie, &config()).await
    }
    .expect("punch succeeds");
    assert_eq!(result.peer_addr, responder_addr);
    result.probes_sent
}

#[tokio::test]
async fn per_ack_adaptation_uses_fewer_probes_than_static_rounds() {
    for _ in 0..3 {
        let static_probes = run_once(false).await;
        let adaptive_probes = run_once(true).await;
        assert!(
            adaptive_probes < static_probes,
            "adaptive={adaptive_probes} static={static_probes}"
        );
    }
}

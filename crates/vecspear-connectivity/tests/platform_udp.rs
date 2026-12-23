//! Cross-platform UDP behavior through the public connectivity API.
//!
//! Everything here runs on loopback. The relay test forwards datagrams
//! between a punch socket and a responder with a deterministic drop/delay
//! pattern; it models packet loss and jitter, not NAT behavior. No NAT,
//! firewall or physical-device result is claimed.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;
use vecspear_connectivity::punch::{
    punch, PunchConfig, PunchError, PunchPacket, KIND_ACK, KIND_PROBE,
};
use vecspear_connectivity::ticket::{unix_now, VerifiedTicket};
use vecspear_connectivity::{punch_cookie, Candidate, CandidatePolicy, Ticket};
use vecspear_identity::DeviceKey;

const COOKIE: [u8; 16] = [0x5a; 16];

/// Kind of a decodable punch datagram.
fn kind_of(datagram: &[u8], cookie: &[u8; 16]) -> Option<u8> {
    PunchPacket::decode(datagram, cookie).map(|packet| packet.kind)
}

fn config(timeout: Duration) -> PunchConfig {
    PunchConfig {
        timeout,
        probe_interval: Duration::from_millis(20),
        max_probes_per_candidate: 500,
    }
}

fn v4_loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn v6_loopback() -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
}

/// Build a verified ticket for `addr` through the public ticket API.
fn verified(addr: SocketAddr, seed: u8, nonce: [u8; 16]) -> VerifiedTicket {
    let policy = CandidatePolicy::loopback_for_tests();
    let key = DeviceKey::from_seed(&[seed; 32]);
    let now = unix_now();
    Ticket::issue(
        &key,
        vec![Candidate::host(addr)],
        nonce,
        now,
        Duration::from_secs(60),
        &policy,
    )
    .expect("issue ticket")
    .verify(&policy, now)
    .expect("verify ticket")
}

#[tokio::test]
async fn punch_survives_lossy_delaying_relay() {
    let a = UdpSocket::bind(v4_loopback()).await.expect("bind a");
    let b = UdpSocket::bind(v4_loopback()).await.expect("bind b");
    let relay = UdpSocket::bind(v4_loopback()).await.expect("bind relay");
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let relay_addr = relay.local_addr().unwrap();

    // Cookie derived through the public ticket API, and symmetric.
    let a_ticket = verified(a_addr, 1, [1u8; 16]);
    let b_ticket = verified(b_addr, 2, [2u8; 16]);
    let cookie = punch_cookie(&a_ticket, &b_ticket);
    assert_eq!(cookie, punch_cookie(&b_ticket, &a_ticket));

    // One punch plus a responder. Two simultaneous punches can complete
    // unilaterally and strand the slower side by design, which would make
    // this test flaky; the responder keeps answering until the punch ends.
    let responder = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        let inv = [0x5au8; 8];
        loop {
            let Ok((len, from)) = b.recv_from(&mut buf).await else {
                break;
            };
            let Some(probe) = PunchPacket::decode(&buf[..len], &cookie) else {
                continue;
            };
            if probe.kind != KIND_PROBE {
                continue;
            }
            let ack = PunchPacket {
                kind: KIND_ACK,
                sender_inv: inv,
                peer_inv: probe.sender_inv,
                seq: probe.seq,
            };
            if b.send_to(&ack.encode(&cookie), from).await.is_err() {
                break;
            }
        }
    });

    let relay_task = tokio::spawn(async move {
        let mut buf = [0u8; 128];
        let mut seen: u32 = 0;
        let mut probes_seen: u32 = 0;
        loop {
            let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                break;
            };
            seen = seen.wrapping_add(1);
            let is_probe = kind_of(&buf[..len], &cookie) == Some(KIND_PROBE);
            if is_probe {
                probes_seen = probes_seen.wrapping_add(1);
                // The first probe is always lost and then one in three.
                // Acks are forwarded.
                if probes_seen == 1 || probes_seen.is_multiple_of(3) {
                    continue;
                }
            }
            let dest = if from == a_addr {
                b_addr
            } else if from == b_addr {
                a_addr
            } else {
                continue;
            };
            // Deterministic 1-4 ms delay instead of random jitter.
            tokio::time::sleep(Duration::from_millis(1 + u64::from(seen % 4))).await;
            if relay.send_to(&buf[..len], dest).await.is_err() {
                break;
            }
        }
    });

    let cfg = config(Duration::from_secs(5));
    let a_targets = [relay_addr];
    let ra = punch(&a, &a_targets, cookie, &cfg).await.expect("punch a");
    relay_task.abort();
    responder.abort();

    assert_eq!(ra.peer_addr, relay_addr);
    assert!(ra.probes_sent >= 2, "expected retries under loss");
    assert!(ra.acks_received >= 1, "no ack received");
    assert!(ra.elapsed < cfg.timeout, "took {:?}", ra.elapsed);
}

#[tokio::test]
async fn punch_over_ipv4_loopback() {
    let a = UdpSocket::bind(v4_loopback()).await.expect("bind a");
    let b = UdpSocket::bind(v4_loopback()).await.expect("bind b");
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let cfg = config(Duration::from_secs(2));
    let a_targets = [b_addr];
    let b_targets = [a_addr];

    let (ra, rb) = tokio::join!(
        punch(&a, &a_targets, COOKIE, &cfg),
        punch(&b, &b_targets, COOKIE, &cfg)
    );
    let ra = ra.expect("punch a");
    let rb = rb.expect("punch b");
    assert_eq!(ra.peer_addr, b_addr);
    assert_eq!(rb.peer_addr, a_addr);
}

#[tokio::test]
async fn cross_family_candidate_does_not_abort_punch() {
    let a = UdpSocket::bind(v4_loopback()).await.expect("bind a");
    let b = UdpSocket::bind(v4_loopback()).await.expect("bind b");
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    // An IPv6 target from an IPv4 socket fails to send on Windows and Linux;
    // a platform that accepts it still gets no ack from the dead port. Either
    // way the live IPv4 candidate must win.
    let cross_family = SocketAddr::from((Ipv6Addr::LOCALHOST, 9));
    let cfg = config(Duration::from_secs(2));
    let a_targets = [cross_family, b_addr];
    let b_targets = [a_addr];

    let (ra, rb) = tokio::join!(
        punch(&a, &a_targets, COOKIE, &cfg),
        punch(&b, &b_targets, COOKIE, &cfg)
    );
    assert_eq!(ra.expect("punch a").peer_addr, b_addr);
    assert_eq!(rb.expect("punch b").peer_addr, a_addr);
}

#[tokio::test]
async fn punch_over_ipv6_loopback_when_available() {
    let a = match UdpSocket::bind(v6_loopback()).await {
        Ok(socket) => socket,
        Err(err) => {
            eprintln!("IPv6 loopback unavailable ({err}); skipping");
            return;
        }
    };
    let b = match UdpSocket::bind(v6_loopback()).await {
        Ok(socket) => socket,
        Err(err) => {
            eprintln!("IPv6 loopback unavailable for second socket ({err}); skipping");
            return;
        }
    };
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    assert!(a_addr.is_ipv6() && b_addr.is_ipv6());
    let cfg = config(Duration::from_secs(2));
    let a_targets = [b_addr];
    let b_targets = [a_addr];

    let (ra, rb) = tokio::join!(
        punch(&a, &a_targets, COOKIE, &cfg),
        punch(&b, &b_targets, COOKIE, &cfg)
    );
    let ra = ra.expect("punch a");
    let rb = rb.expect("punch b");
    assert_eq!(ra.peer_addr, b_addr);
    assert_eq!(rb.peer_addr, a_addr);
}

#[tokio::test]
async fn punch_deadline_is_honored() {
    let a = UdpSocket::bind(v4_loopback()).await.expect("bind a");
    // Bound but silent: no ICMP unreachable, no ack.
    let silent = UdpSocket::bind(v4_loopback()).await.expect("bind silent");
    let silent_addr = silent.local_addr().unwrap();
    let cfg = PunchConfig {
        timeout: Duration::from_millis(250),
        probe_interval: Duration::from_millis(20),
        max_probes_per_candidate: 100,
    };

    let started = Instant::now();
    let err = punch(&a, &[silent_addr], COOKIE, &cfg)
        .await
        .expect_err("punch must time out");
    let elapsed = started.elapsed();
    assert!(matches!(err, PunchError::TimedOut { .. }), "{err:?}");
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
}

#[tokio::test]
async fn outer_deadline_cancels_punch_and_leaves_socket_usable() {
    let a = UdpSocket::bind(v4_loopback()).await.expect("bind a");
    let silent = UdpSocket::bind(v4_loopback()).await.expect("bind silent");
    let silent_addr = silent.local_addr().unwrap();
    let cfg = config(Duration::from_secs(30));

    let outcome = tokio::time::timeout(
        Duration::from_millis(250),
        punch(&a, &[silent_addr], COOKIE, &cfg),
    )
    .await;
    assert!(outcome.is_err(), "outer deadline did not fire: {outcome:?}");

    // Cancellation must not poison the socket.
    let peer = UdpSocket::bind(v4_loopback()).await.expect("bind peer");
    peer.send_to(b"still alive", a.local_addr().unwrap())
        .await
        .expect("send after cancel");
    let mut buf = [0u8; 32];
    let (len, from) = tokio::time::timeout(Duration::from_secs(2), a.recv_from(&mut buf))
        .await
        .expect("socket unusable after cancellation")
        .expect("recv after cancel");
    assert_eq!(&buf[..len], b"still alive");
    assert_eq!(from, peer.local_addr().unwrap());
}

#[tokio::test]
async fn punch_to_closed_port_is_typed_and_bounded() {
    let a = UdpSocket::bind(v4_loopback()).await.expect("bind a");
    let dead_port = {
        let socket = std::net::UdpSocket::bind(v4_loopback()).expect("reserve port");
        socket.local_addr().unwrap().port()
    };
    let dead = SocketAddr::from((Ipv4Addr::LOCALHOST, dead_port));
    let cfg = PunchConfig {
        timeout: Duration::from_millis(300),
        probe_interval: Duration::from_millis(20),
        max_probes_per_candidate: 100,
    };

    let started = Instant::now();
    let err = punch(&a, &[dead], COOKIE, &cfg)
        .await
        .expect_err("punch to closed port must fail");
    let elapsed = started.elapsed();
    // Windows reports ICMP port unreachable as a connection reset; Linux and
    // macOS usually report refused. A single dead candidate may therefore end
    // as a timeout or as an I/O error, but never as success or a hang.
    assert!(
        matches!(err, PunchError::TimedOut { .. } | PunchError::Io(_)),
        "{err:?}"
    );
    assert!(elapsed < Duration::from_secs(5), "took {elapsed:?}");
}

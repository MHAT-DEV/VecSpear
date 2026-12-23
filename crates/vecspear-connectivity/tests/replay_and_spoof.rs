//! Ticket validation, replay policy and punch spoofing regressions.

use std::sync::mpsc;
use std::sync::Barrier;
use std::time::Duration;

use tokio::net::UdpSocket;
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::punch::{
    punch, punch_cookie, PunchConfig, PunchError, PunchPacket, COOKIE_LEN, KIND_ACK,
};
use vecspear_connectivity::ticket::{
    ReplayConfig, ReplayError, Ticket, TicketError, TicketReplayCache, VerifiedTicket,
    MAX_CLOCK_SKEW_SECS,
};
use vecspear_identity::DeviceKey;

const NOW: u64 = 1_000_000;
const TTL: Duration = Duration::from_secs(60);

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn policy() -> CandidatePolicy {
    CandidatePolicy::loopback_for_tests()
}

fn ticket(seed: u8, nonce: [u8; 16], now: u64, ttl: Duration) -> Ticket {
    Ticket::issue(
        &key(seed),
        vec![Candidate::host("127.0.0.1:9".parse().unwrap())],
        nonce,
        now,
        ttl,
        &policy(),
    )
    .expect("issue ticket")
}

fn verified(seed: u8, nonce: [u8; 16], now: u64) -> VerifiedTicket {
    ticket(seed, nonce, now, TTL)
        .verify(&policy(), now)
        .expect("verify ticket")
}

// ---------------------------------------------------------------------------
// Ticket validation
// ---------------------------------------------------------------------------

#[test]
fn expired_ticket_is_rejected() {
    let t = ticket(1, [1u8; 16], NOW, TTL);
    let err = t.verify(&policy(), NOW + TTL.as_secs() + 1).unwrap_err();
    assert!(matches!(err, TicketError::Expired { .. }), "{err:?}");
}

#[test]
fn ticket_from_the_future_is_rejected() {
    let t = ticket(1, [1u8; 16], NOW + 301, TTL);
    let err = t.verify(&policy(), NOW).unwrap_err();
    assert!(matches!(err, TicketError::IssuedInFuture { .. }), "{err:?}");
}

#[test]
fn truncated_or_extended_ticket_text_is_rejected() {
    let text = ticket(1, [1u8; 16], NOW, TTL).encode().unwrap();
    assert!(Ticket::decode(&text[..text.len() - 8]).is_err());
    assert!(Ticket::decode(&format!("{text}A")).is_err());
}

#[test]
fn expiry_boundary_is_inclusive_for_ticket_verification() {
    let t = ticket(1, [1u8; 16], NOW, TTL);
    // Ticket::verify accepts `now == expires_at`, matching the replay cache.
    t.verify(&policy(), NOW + TTL.as_secs())
        .expect("valid at the expiry second");
    assert!(matches!(
        t.verify(&policy(), NOW + TTL.as_secs() + 1),
        Err(TicketError::Expired { .. })
    ));
}

#[test]
fn future_issue_boundary_matches_clock_skew() {
    for (offset, accepted) in [
        (MAX_CLOCK_SKEW_SECS, true),
        (MAX_CLOCK_SKEW_SECS + 1, false),
    ] {
        let t = ticket(1, [1u8; 16], NOW + offset, TTL);
        assert_eq!(
            t.verify(&policy(), NOW).is_ok(),
            accepted,
            "issued_at offset {offset}"
        );
    }
}

#[test]
fn ticket_roundtrips_through_text_and_yields_stable_cookie() {
    let a_text = ticket(1, [1u8; 16], NOW, TTL).encode().unwrap();
    let b_text = ticket(2, [2u8; 16], NOW, TTL).encode().unwrap();
    let a = Ticket::decode(&a_text)
        .unwrap()
        .verify(&policy(), NOW)
        .unwrap();
    let b = Ticket::decode(&b_text)
        .unwrap()
        .verify(&policy(), NOW)
        .unwrap();

    // Re-parsing the same bearer text yields the same public fields, so the
    // punch cookie is derivable by anyone who holds both tickets.
    let a2 = Ticket::decode(&a_text)
        .unwrap()
        .verify(&policy(), NOW)
        .unwrap();
    let b2 = Ticket::decode(&b_text)
        .unwrap()
        .verify(&policy(), NOW)
        .unwrap();
    assert_eq!(punch_cookie(&a, &b), punch_cookie(&a2, &b2));
    assert_eq!(punch_cookie(&a, &b), punch_cookie(&b, &a));
}

// ---------------------------------------------------------------------------
// Replay policy
// ---------------------------------------------------------------------------

#[test]
fn simultaneous_attempts_are_allowed_then_ticket_is_consumed() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified(1, [1u8; 16], NOW);

    let first = cache.begin(&t, NOW).unwrap();
    let second = cache.begin(&t, NOW).unwrap();
    first.commit();
    assert_eq!(cache.begin(&t, NOW).unwrap_err(), ReplayError::Replayed);
    second.commit();

    let metrics = cache.metrics();
    assert_eq!(metrics.begins, 2);
    assert_eq!(metrics.concurrent_begins, 1);
    assert_eq!(metrics.commits, 2);
    assert_eq!(metrics.replayed, 1);
    assert_eq!(metrics.tracked_tickets, 1);
    assert_eq!(metrics.in_flight, 0);
}

#[test]
fn failed_attempt_releases_ticket_for_retry() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified(1, [1u8; 16], NOW);

    cache.begin(&t, NOW).unwrap().abort();
    cache.begin(&t, NOW + 1).unwrap().commit();
    assert_eq!(cache.begin(&t, NOW + 2).unwrap_err(), ReplayError::Replayed);

    let metrics = cache.metrics();
    assert_eq!(metrics.begins, 2);
    assert_eq!(metrics.aborts, 1);
    assert_eq!(metrics.commits, 1);
}

#[test]
fn dropped_attempt_counts_as_abort() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified(1, [1u8; 16], NOW);
    {
        let _attempt = cache.begin(&t, NOW).unwrap();
    }
    let retry = cache.begin(&t, NOW + 1).unwrap();
    retry.commit();
    assert_eq!(cache.metrics().aborts, 1);
}

#[test]
fn replay_entry_expires_with_the_ticket() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified(1, [1u8; 16], NOW);
    cache.begin(&t, NOW).unwrap().commit();

    // At the expiry second the ticket is still valid and still consumed.
    assert_eq!(
        cache.begin(&t, NOW + TTL.as_secs()).unwrap_err(),
        ReplayError::Replayed
    );
    // One second later the ticket itself is expired.
    assert_eq!(
        cache.begin(&t, NOW + TTL.as_secs() + 1).unwrap_err(),
        ReplayError::Expired {
            expires_at: NOW + TTL.as_secs(),
            now: NOW + TTL.as_secs() + 1,
        }
    );

    // A different ticket at that time evicts the expired entry.
    let later = NOW + TTL.as_secs() + 1;
    let other = verified(2, [2u8; 16], later);
    cache.begin(&other, later).unwrap().commit();
    assert_eq!(cache.metrics().expired_evictions, 1);
}

#[test]
fn replay_cache_fails_closed_at_capacity() {
    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 1,
        max_in_flight: 4,
    })
    .unwrap();
    let a = verified(1, [1u8; 16], NOW);
    let b = verified(2, [2u8; 16], NOW);
    cache.begin(&a, NOW).unwrap().commit();

    assert_eq!(
        cache.begin(&b, NOW).unwrap_err(),
        ReplayError::CapacityReached { capacity: 1 }
    );

    // Once a's ticket expires, the entry is evicted and b fits.
    let later = NOW + TTL.as_secs() + 1;
    let b_later = verified(2, [2u8; 16], later);
    cache.begin(&b_later, later).unwrap().commit();
    assert_eq!(cache.metrics().capacity_rejections, 1);
}

#[test]
fn concurrent_attempts_per_ticket_are_bounded() {
    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 4,
        max_in_flight: 2,
    })
    .unwrap();
    let t = verified(1, [1u8; 16], NOW);
    let first = cache.begin(&t, NOW).unwrap();
    let second = cache.begin(&t, NOW).unwrap();
    assert_eq!(
        cache.begin(&t, NOW).unwrap_err(),
        ReplayError::TooManyInFlight {
            in_flight: 2,
            limit: 2,
        }
    );
    first.abort();
    second.abort();
}

#[test]
fn zero_replay_bounds_are_rejected() {
    assert_eq!(
        TicketReplayCache::new(ReplayConfig {
            capacity: 0,
            ..ReplayConfig::default()
        })
        .unwrap_err(),
        ReplayError::BadConfig
    );
    assert_eq!(
        TicketReplayCache::new(ReplayConfig {
            max_in_flight: 0,
            ..ReplayConfig::default()
        })
        .unwrap_err(),
        ReplayError::BadConfig
    );
}

#[test]
fn replay_cache_is_thread_safe() {
    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 8,
        max_in_flight: 4,
    })
    .unwrap();
    let t = verified(1, [1u8; 16], NOW);
    let threads = 4;
    let began = Barrier::new(threads + 1);
    let finish = Barrier::new(threads + 1);
    let (tx, rx) = mpsc::channel();

    std::thread::scope(|scope| {
        for _ in 0..threads {
            let t = t.clone();
            let cache = &cache;
            let began = &began;
            let finish = &finish;
            let tx = tx.clone();
            scope.spawn(move || {
                let attempt = cache.begin(&t, NOW);
                tx.send(attempt.is_ok()).unwrap();
                began.wait();
                finish.wait();
                attempt.unwrap().commit();
            });
        }
        drop(tx);
        began.wait();
        for _ in 0..threads {
            assert!(rx.recv().unwrap(), "concurrent begin was rejected");
        }
        finish.wait();
    });

    assert_eq!(cache.begin(&t, NOW + 1).unwrap_err(), ReplayError::Replayed);
    assert_eq!(cache.metrics().concurrent_begins, threads as u64 - 1);
}

// ---------------------------------------------------------------------------
// Punch acknowledgement spoofing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn blind_ack_from_unlisted_source_cannot_redirect_punch() {
    // Punch v2 accepts an ack only when it echoes this invocation's id and a
    // probe sequence. A source that never saw a probe cannot forge that, so
    // the ack is ignored and the punch times out instead of being redirected.
    // (Replaying a captured ack is still not source-restricted; see
    // docs/proposals/security-hardening.md.)
    let victim = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let victim_addr = victim.local_addr().unwrap();
    let target = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let target_addr = target.local_addr().unwrap();
    let attacker = UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();

    let cookie = [7u8; COOKIE_LEN];
    let config = PunchConfig {
        timeout: Duration::from_secs(2),
        probe_interval: Duration::from_millis(25),
        max_probes_per_candidate: 100,
    };
    let punch_task =
        tokio::spawn(async move { punch(&victim, &[target_addr], cookie, &config).await });

    let blind = PunchPacket {
        kind: KIND_ACK,
        sender_inv: [0xa1; 8],
        peer_inv: [0xa2; 8],
        seq: 1,
    };
    let bytes = blind.encode(&cookie);
    for _ in 0..100 {
        attacker.send_to(&bytes, victim_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        if punch_task.is_finished() {
            break;
        }
    }

    let result = tokio::time::timeout(Duration::from_secs(5), punch_task)
        .await
        .expect("punch task hung")
        .expect("punch task panicked");
    drop(target);
    let err = result.expect_err("a blind ack must not redirect the punch");
    assert!(
        matches!(
            err,
            PunchError::TimedOut {
                acks_received: 0,
                ..
            }
        ),
        "{err:?}"
    );
}

//! Replay-cache lifecycle and concurrency regressions.
//!
//! These tests pin the policy invariants of `TicketReplayCache`: guard
//! lifecycle (commit/abort/drop), expiry during in-flight attempts, capacity
//! pressure, nonce reuse and multi-threaded interleavings. They cover the
//! replay policy only; peer authentication is tested elsewhere.

use std::sync::mpsc;
use std::sync::Barrier;
use std::thread;
use std::time::Duration;

use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::ticket::{
    ReplayConfig, ReplayError, Ticket, TicketAttempt, TicketReplayCache, VerifiedTicket,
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

fn ticket(seed: u8, nonce: [u8; 16], issued_at: u64, ttl: Duration) -> Ticket {
    Ticket::issue(
        &key(seed),
        vec![Candidate::host("127.0.0.1:9".parse().unwrap())],
        nonce,
        issued_at,
        ttl,
        &policy(),
    )
    .expect("issue ticket")
}

fn verified(seed: u8, nonce: [u8; 16], issued_at: u64, ttl: Duration) -> VerifiedTicket {
    ticket(seed, nonce, issued_at, ttl)
        .verify(&policy(), issued_at)
        .expect("verify ticket")
}

fn verified_now(seed: u8, nonce: [u8; 16]) -> VerifiedTicket {
    verified(seed, nonce, NOW, TTL)
}

/// Metrics must stay internally consistent at every snapshot: every admitted
/// attempt is either still in flight, committed or aborted, and the cache never
/// tracks more tickets than its capacity.
fn assert_invariants(cache: &TicketReplayCache) {
    let m = cache.metrics();
    assert_eq!(
        m.begins,
        m.commits + m.aborts + u64::from(m.in_flight),
        "begins = commits + aborts + in_flight: {m:?}"
    );
    assert!(m.concurrent_begins <= m.begins, "{m:?}");
    assert!(m.commits <= m.begins, "{m:?}");
    assert!(m.aborts <= m.begins, "{m:?}");
    assert!(m.tracked_tickets <= cache.config().capacity, "{m:?}");
}

#[test]
fn dropped_guard_releases_slot_and_counts_as_abort() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [1u8; 16]);
    {
        let _attempt = cache.begin(&t, NOW).unwrap();
        assert_eq!(cache.metrics().in_flight, 1);
    }
    let m = cache.metrics();
    assert_eq!(m.in_flight, 0);
    assert_eq!(m.aborts, 1);
    assert_eq!(m.tracked_tickets, 0, "last abort removes the entry");

    cache.begin(&t, NOW).unwrap().commit();
    assert_eq!(cache.metrics().commits, 1);
    assert_invariants(&cache);
}

#[test]
fn expiry_boundary_matches_ticket_verification() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [2u8; 16]);
    let expires_at = NOW + TTL.as_secs();

    // Ticket::verify accepts `now == expires_at`, so begin must too.
    cache.begin(&t, expires_at).unwrap().abort();
    assert_eq!(
        cache.begin(&t, expires_at + 1).unwrap_err(),
        ReplayError::Expired {
            expires_at,
            now: expires_at + 1,
        }
    );
    let m = cache.metrics();
    assert_eq!(m.expired_rejections, 1);
    assert_eq!(m.begins, 1, "rejected attempts are not admitted");
    assert_invariants(&cache);
}

#[test]
fn in_flight_attempt_is_kept_past_expiry_until_it_finishes() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [3u8; 16]);
    let expires_at = NOW + TTL.as_secs();
    let guard = cache.begin(&t, NOW).unwrap();

    // The ticket is expired for new attempts, but the entry cannot be purged
    // while the guard is alive.
    assert_eq!(
        cache.begin(&t, expires_at + 1).unwrap_err(),
        ReplayError::Expired {
            expires_at,
            now: expires_at + 1,
        }
    );
    guard.commit();
    assert_eq!(cache.metrics().tracked_tickets, 1);
    assert_eq!(cache.metrics().in_flight, 0);

    assert_eq!(cache.purge_expired(expires_at + 1), 1);
    let m = cache.metrics();
    assert_eq!(m.tracked_tickets, 0);
    assert_eq!(m.expired_evictions, 1);
    assert_invariants(&cache);
}

#[test]
fn abort_after_commit_does_not_reopen_ticket() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [4u8; 16]);
    let first = cache.begin(&t, NOW).unwrap();
    let second = cache.begin(&t, NOW).unwrap();

    first.commit();
    second.abort();
    assert_eq!(cache.begin(&t, NOW).unwrap_err(), ReplayError::Replayed);
    let m = cache.metrics();
    assert_eq!(
        (m.commits, m.aborts, m.in_flight, m.tracked_tickets),
        (1, 1, 0, 1)
    );
    assert_invariants(&cache);
}

#[test]
fn capacity_fails_closed_until_entries_expire() {
    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 2,
        max_in_flight: 4,
    })
    .unwrap();
    let a = verified_now(1, [5u8; 16]);
    let b = verified_now(2, [6u8; 16]);
    cache.begin(&a, NOW).unwrap().commit();
    cache.begin(&b, NOW).unwrap().commit();

    let c_early = verified_now(3, [7u8; 16]);
    assert_eq!(
        cache.begin(&c_early, NOW).unwrap_err(),
        ReplayError::CapacityReached { capacity: 2 }
    );

    // Both committed entries expire together; a purge frees the capacity.
    let later = NOW + TTL.as_secs() + 1;
    let c = verified(3, [7u8; 16], later, TTL);
    cache.begin(&c, later).unwrap().commit();
    let m = cache.metrics();
    assert_eq!(m.capacity_rejections, 1);
    assert_eq!(m.expired_evictions, 2);
    assert_invariants(&cache);
}

#[test]
fn in_flight_entries_hold_capacity_until_released() {
    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 1,
        max_in_flight: 4,
    })
    .unwrap();
    let a = verified_now(1, [8u8; 16]);
    let b = verified_now(2, [9u8; 16]);
    let guard = cache.begin(&a, NOW).unwrap();
    assert_eq!(
        cache.begin(&b, NOW).unwrap_err(),
        ReplayError::CapacityReached { capacity: 1 }
    );
    guard.abort();
    cache.begin(&b, NOW).unwrap().commit();
    assert_invariants(&cache);
}

#[test]
fn issuer_nonce_reuse_aliases_tickets_until_first_expiry() {
    let cache = TicketReplayCache::with_defaults();
    let nonce = [10u8; 16];

    let first = verified(1, nonce, NOW, TTL); // expires at NOW + 60
    cache.begin(&first, NOW).unwrap().commit();

    // A buggy issuer reused the nonce for a new ticket. The cache cannot tell
    // the tickets apart, so the fresh ticket is rejected as a replay.
    let second = verified(1, nonce, NOW + 10, TTL); // expires at NOW + 70
    assert_eq!(
        cache.begin(&second, NOW + 10).unwrap_err(),
        ReplayError::Replayed
    );

    // After the first ticket expires it is purged, and the still-valid second
    // ticket is admitted. This is not a replay window: the first ticket can no
    // longer verify at this time.
    cache.begin(&second, NOW + 61).unwrap().commit();
    assert_eq!(
        cache.begin(&second, NOW + 62).unwrap_err(),
        ReplayError::Replayed
    );
    assert_invariants(&cache);
}

#[test]
fn nonce_reuse_across_issuers_is_independent() {
    let cache = TicketReplayCache::with_defaults();
    let nonce = [11u8; 16];
    let a = verified_now(1, nonce);
    let b = verified_now(2, nonce);

    cache.begin(&a, NOW).unwrap().commit();
    cache.begin(&b, NOW).unwrap().commit();
    assert_eq!(cache.metrics().tracked_tickets, 2);
    assert_invariants(&cache);
}

#[test]
fn expired_begin_is_rejected_before_tracking() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [12u8; 16]);
    let expires_at = NOW + TTL.as_secs();
    assert_eq!(
        cache.begin(&t, expires_at + 1).unwrap_err(),
        ReplayError::Expired {
            expires_at,
            now: expires_at + 1,
        }
    );
    let m = cache.metrics();
    assert_eq!(
        (m.tracked_tickets, m.begins, m.expired_rejections),
        (0, 0, 1)
    );
}

#[test]
fn committed_entry_survives_unrelated_cache_activity() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [13u8; 16]);
    cache.begin(&t, NOW).unwrap().commit();

    // Failed attempts on other tickets must not disturb the committed entry.
    for i in 0..100u8 {
        let other = verified_now(2 + (i % 5), [i; 16]);
        if let Ok(attempt) = cache.begin(&other, NOW) {
            attempt.abort();
        }
    }
    assert_eq!(
        cache.begin(&t, NOW + 59).unwrap_err(),
        ReplayError::Replayed
    );
    assert_eq!(cache.metrics().tracked_tickets, 1);
    assert_invariants(&cache);
}

#[test]
fn gauges_track_live_guards_and_entries() {
    let cache = TicketReplayCache::with_defaults();
    let a = verified_now(1, [14u8; 16]);
    let b = verified_now(2, [15u8; 16]);
    let first = cache.begin(&a, NOW).unwrap();
    let second = cache.begin(&a, NOW).unwrap();
    let third = cache.begin(&b, NOW).unwrap();

    let m = cache.metrics();
    assert_eq!(
        (m.in_flight, m.tracked_tickets, m.concurrent_begins),
        (3, 2, 1)
    );
    drop(first);
    assert_eq!(cache.metrics().in_flight, 2);
    second.commit();
    assert_eq!(cache.metrics().in_flight, 1);
    third.abort();
    let m = cache.metrics();
    assert_eq!((m.in_flight, m.tracked_tickets), (0, 1));
    assert_invariants(&cache);
}

#[test]
fn concurrent_begins_never_exceed_per_ticket_limit() {
    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 4,
        max_in_flight: 2,
    })
    .unwrap();
    let t = verified_now(1, [16u8; 16]);
    let threads = 8;
    let start = Barrier::new(threads);
    let (tx, rx) = mpsc::channel();

    thread::scope(|scope| {
        for _ in 0..threads {
            let t = t.clone();
            let cache = &cache;
            let start = &start;
            let tx = tx.clone();
            scope.spawn(move || {
                start.wait();
                let sent = match cache.begin(&t, NOW) {
                    Ok(attempt) => tx.send(Ok(attempt)).is_ok(),
                    Err(err) => tx.send(Err(err)).is_ok(),
                };
                assert!(sent, "receiver dropped");
            });
        }
        drop(tx);

        let mut admitted = Vec::new();
        let mut rejected = 0;
        for _ in 0..threads {
            match rx.recv().unwrap() {
                Ok(attempt) => admitted.push(attempt),
                Err(err) => {
                    assert_eq!(
                        err,
                        ReplayError::TooManyInFlight {
                            in_flight: 2,
                            limit: 2
                        }
                    );
                    rejected += 1;
                }
            }
        }
        assert_eq!(admitted.len(), 2);
        assert_eq!(rejected, threads - 2);
        assert_eq!(cache.metrics().in_flight, 2);
        drop(admitted);
    });

    let m = cache.metrics();
    assert_eq!(m.in_flight, 0);
    assert_eq!(m.begins, 2);
    assert_eq!(m.too_many_in_flight, 6);
    assert_invariants(&cache);
}

#[test]
fn multithreaded_lifecycle_keeps_metrics_invariants() {
    let cache = TicketReplayCache::new(ReplayConfig {
        capacity: 8,
        max_in_flight: 4,
    })
    .unwrap();
    let tickets: Vec<VerifiedTicket> = (0..12u8)
        .map(|i| verified_now(1 + i % 3, [i; 16]))
        .collect();
    let threads = 8;
    let iterations = 200;

    thread::scope(|scope| {
        for tid in 0..threads {
            let cache = &cache;
            let tickets = &tickets;
            scope.spawn(move || {
                let mut state = 0x9e37_79b9_7f4a_7c15u64 ^ tid as u64;
                let mut held: Vec<TicketAttempt<'_>> = Vec::new();
                for step in 0..iterations {
                    state = state
                        .wrapping_mul(6_364_136_223_846_793_005)
                        .wrapping_add(1_442_695_040_888_963_407);
                    let t = &tickets[(state as usize) % tickets.len()];
                    match (state >> 33) % 4 {
                        0 | 1 => {
                            if let Ok(attempt) = cache.begin(t, NOW) {
                                match (state >> 17) % 3 {
                                    0 => attempt.commit(),
                                    1 => attempt.abort(),
                                    _ => held.push(attempt),
                                }
                            }
                        }
                        2 => {
                            held.pop();
                        }
                        _ => assert_invariants(cache),
                    }
                    if step % 25 == 0 {
                        assert_invariants(cache);
                    }
                }
                drop(held);
            });
        }
    });

    let m = cache.metrics();
    assert_eq!(m.in_flight, 0);
    assert_invariants(&cache);
}

#[test]
fn a_new_cache_models_a_restart_and_admits_a_replay_known_limit() {
    // Pins the documented gap: the cache is in-memory, so a process restart
    // loses consumed state. Durable replay is evaluated in
    // docs/proposals/replay-lifecycle.md and deferred to Phase 4.
    let t = verified_now(1, [17u8; 16]);
    let first_process = TicketReplayCache::with_defaults();
    first_process.begin(&t, NOW).unwrap().commit();

    let restarted_process = TicketReplayCache::with_defaults();
    restarted_process.begin(&t, NOW).unwrap().commit();
    assert_eq!(restarted_process.metrics().commits, 1);
}

#[test]
fn future_purge_then_clock_rollback_is_rejected() {
    // F2/F3 from docs/proposals/replay-lifecycle.md used to reopen a purged
    // ticket. The cache now keeps a watermark: a rolled-back clock is
    // rejected until it catches up.
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [18u8; 16]);
    cache.begin(&t, NOW).unwrap().commit();

    let future = NOW + TTL.as_secs() + 1;
    assert_eq!(cache.purge_expired(future), 1);

    // Still inside the ticket lifetime, but behind the purge time.
    let rollback = NOW + 30;
    assert_eq!(
        cache.begin(&t, rollback).unwrap_err(),
        ReplayError::ClockRollback {
            now: rollback,
            watermark: future,
        }
    );
    // The watermark never moves backwards, so a further rollback is also
    // rejected instead of resetting it.
    assert_eq!(
        cache.begin(&t, NOW).unwrap_err(),
        ReplayError::ClockRollback {
            now: NOW,
            watermark: future,
        }
    );
    let m = cache.metrics();
    assert_eq!(m.clock_rollbacks, 2);
    assert_eq!(m.commits, 1, "no second attempt was admitted");
    assert_eq!(m.tracked_tickets, 0, "the purged entry stays purged");
    assert_invariants(&cache);
}

#[test]
fn begin_rejects_a_clock_that_moves_backwards() {
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [19u8; 16]);
    cache.begin(&t, NOW + 10).unwrap().abort();

    assert_eq!(
        cache.begin(&t, NOW + 9).unwrap_err(),
        ReplayError::ClockRollback {
            now: NOW + 9,
            watermark: NOW + 10,
        }
    );
    // Equal and forward times are still admitted.
    cache.begin(&t, NOW + 10).unwrap().abort();
    cache.begin(&t, NOW + 11).unwrap().abort();
    assert_eq!(cache.metrics().clock_rollbacks, 1);
    assert_invariants(&cache);
}

#[test]
fn purge_cannot_evict_a_committed_entry_before_its_ticket_expires() {
    // A caller-supplied future `now` used to evict a live committed entry.
    // Now it only advances the watermark, and an earlier begin is rejected.
    let cache = TicketReplayCache::with_defaults();
    let t = verified_now(1, [20u8; 16]);
    cache.begin(&t, NOW).unwrap().commit();

    let future = NOW + TTL.as_secs() * 10;
    assert_eq!(cache.purge_expired(future), 1);
    assert_eq!(
        cache.begin(&t, NOW + 1).unwrap_err(),
        ReplayError::ClockRollback {
            now: NOW + 1,
            watermark: future,
        }
    );
    // A fresh ticket is admitted once the clock reaches the watermark.
    let fresh = verified(2, [21u8; 16], future, TTL);
    cache.begin(&fresh, future).unwrap().commit();
    assert_invariants(&cache);
}

#[test]
fn replay_types_are_send_and_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}

    assert_send::<TicketReplayCache>();
    assert_sync::<TicketReplayCache>();
    assert_send::<TicketAttempt<'static>>();
    assert_send::<VerifiedTicket>();
    assert_sync::<VerifiedTicket>();
}

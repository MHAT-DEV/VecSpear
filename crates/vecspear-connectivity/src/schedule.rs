//! Bounded per-target scheduling evidence.
//!
//! The scheduler remembers a small, expiring window of candidate outcomes and
//! orders targets for the next punch. It never stores addresses in exported
//! snapshots: the map is internal to the process, and the snapshot reports only
//! counts.
//!
//! Evidence is deliberately weak and reversible. One success promotes a
//! target; repeated recent failures demote it only for a cooldown; after the
//! TTL every entry is forgotten and ordering returns to the deterministic pair
//! order.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Maximum tracked targets.
pub const MAX_TRACKED_PAIRS: usize = 32;
/// Default lifetime of one observation.
pub const DEFAULT_PAIR_TTL: Duration = Duration::from_secs(600);
/// How long repeated failures keep a target demoted.
pub const FAILURE_COOLDOWN: Duration = Duration::from_secs(30);
/// Neutral score for an unknown target.
pub const NEUTRAL_SCORE: i32 = 500;

/// One observed outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairOutcome {
    /// A valid punch acknowledgement or authenticated session from the target.
    Success,
    /// The target did not answer within the bounded attempt.
    Failure,
}

/// Classification of the current evidence for one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairEvidenceState {
    /// Never observed.
    Unknown,
    /// At least one success, no recent failure outweighing it.
    Promoted,
    /// Repeated recent failures.
    Demoted,
    /// Old or mixed evidence.
    Neutral,
}

/// Address-free score for one target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairScore {
    /// Higher is tried first.
    pub score: i32,
    /// Observed attempts.
    pub attempts: u32,
    /// Observed successes.
    pub successes: u32,
    /// Observed failures.
    pub failures: u32,
    /// Evidence state.
    pub state: PairEvidenceState,
}

/// Address-free scheduler snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairSchedulerSnapshot {
    /// Tracked entries after expiry.
    pub tracked: usize,
    /// Entries currently promoted.
    pub promoted: usize,
    /// Entries currently demoted.
    pub demoted: usize,
    /// Configured capacity.
    pub capacity: usize,
}

/// Invalid scheduler bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ScheduleError {
    /// TTL must be non-zero and bounded.
    #[error("pair evidence ttl out of bounds")]
    Ttl,
    /// Capacity must be non-zero and bounded.
    #[error("pair evidence capacity out of bounds")]
    Capacity,
}

#[derive(Debug)]
struct Entry {
    attempts: u32,
    successes: u32,
    failures: u32,
    last_failure: Option<Instant>,
    last_seen: Instant,
}

/// Thread-safe bounded target scheduler.
#[derive(Debug)]
pub struct PairScheduler {
    ttl: Duration,
    capacity: usize,
    entries: Mutex<HashMap<SocketAddr, Entry>>,
}

impl Default for PairScheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl PairScheduler {
    /// Scheduler with default TTL and capacity.
    pub fn new() -> Self {
        Self {
            ttl: DEFAULT_PAIR_TTL,
            capacity: MAX_TRACKED_PAIRS,
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Scheduler with explicit bounds.
    pub fn with_bounds(ttl: Duration, capacity: usize) -> Result<Self, ScheduleError> {
        if ttl.is_zero() || ttl > DEFAULT_PAIR_TTL {
            return Err(ScheduleError::Ttl);
        }
        if capacity == 0 || capacity > MAX_TRACKED_PAIRS {
            return Err(ScheduleError::Capacity);
        }
        Ok(Self {
            ttl,
            capacity,
            entries: Mutex::new(HashMap::new()),
        })
    }

    /// Record one outcome.
    pub fn record(&self, target: SocketAddr, outcome: PairOutcome, now: Instant) {
        let mut entries = self.lock();
        self.expire(&mut entries, now);
        if !entries.contains_key(&target) && entries.len() >= self.capacity {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_seen)
                .map(|(address, _)| *address)
            {
                entries.remove(&oldest);
            }
        }
        let entry = entries.entry(target).or_insert(Entry {
            attempts: 0,
            successes: 0,
            failures: 0,
            last_failure: None,
            last_seen: now,
        });
        entry.attempts = entry.attempts.saturating_add(1);
        entry.last_seen = now;
        match outcome {
            PairOutcome::Success => {
                entry.successes = entry.successes.saturating_add(1);
            }
            PairOutcome::Failure => {
                entry.failures = entry.failures.saturating_add(1);
                entry.last_failure = Some(now);
            }
        }
    }

    /// Score one target.
    pub fn score(&self, target: SocketAddr, now: Instant) -> PairScore {
        let mut entries = self.lock();
        self.expire(&mut entries, now);
        entries
            .get(&target)
            .map(|entry| score_entry(entry, now))
            .unwrap_or(PairScore {
                score: NEUTRAL_SCORE,
                attempts: 0,
                successes: 0,
                failures: 0,
                state: PairEvidenceState::Unknown,
            })
    }

    /// Stable-sort targets by descending score.
    ///
    /// Equal scores keep the caller's deterministic order.
    pub fn order(&self, targets: &mut [SocketAddr], now: Instant) {
        let mut entries = self.lock();
        self.expire(&mut entries, now);
        targets.sort_by(|a, b| {
            let score_a = entries
                .get(a)
                .map(|entry| score_entry(entry, now).score)
                .unwrap_or(NEUTRAL_SCORE);
            let score_b = entries
                .get(b)
                .map(|entry| score_entry(entry, now).score)
                .unwrap_or(NEUTRAL_SCORE);
            score_b.cmp(&score_a)
        });
    }

    /// Address-free snapshot.
    pub fn snapshot(&self, now: Instant) -> PairSchedulerSnapshot {
        let mut entries = self.lock();
        self.expire(&mut entries, now);
        let mut promoted = 0;
        let mut demoted = 0;
        for entry in entries.values() {
            match score_entry(entry, now).state {
                PairEvidenceState::Promoted => promoted += 1,
                PairEvidenceState::Demoted => demoted += 1,
                PairEvidenceState::Unknown | PairEvidenceState::Neutral => {}
            }
        }
        PairSchedulerSnapshot {
            tracked: entries.len(),
            promoted,
            demoted,
            capacity: self.capacity,
        }
    }

    /// Forget all evidence.
    pub fn clear(&self) {
        self.lock().clear();
    }

    fn expire(&self, entries: &mut HashMap<SocketAddr, Entry>, now: Instant) {
        entries.retain(|_, entry| now.saturating_duration_since(entry.last_seen) < self.ttl);
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<SocketAddr, Entry>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn score_entry(entry: &Entry, now: Instant) -> PairScore {
    let recent_failure = entry
        .last_failure
        .is_some_and(|last| now.saturating_duration_since(last) < FAILURE_COOLDOWN);
    let (score, state) = if entry.successes > 0 {
        let bonus = entry.successes.min(4) as i32 * 50;
        let penalty = entry.failures.min(8) as i32 * 20;
        (
            (800 + bonus - penalty).clamp(600, 1000),
            PairEvidenceState::Promoted,
        )
    } else if entry.failures >= 2 && recent_failure {
        (100, PairEvidenceState::Demoted)
    } else if entry.failures > 0 {
        (400, PairEvidenceState::Neutral)
    } else {
        (NEUTRAL_SCORE, PairEvidenceState::Unknown)
    };
    PairScore {
        score,
        attempts: entry.attempts,
        successes: entry.successes,
        failures: entry.failures,
        state,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn addr(last: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)), 40000)
    }

    #[test]
    fn success_promotes_and_recent_failure_demotes() {
        let scheduler = PairScheduler::new();
        let now = Instant::now();
        let good = addr(1);
        let bad = addr(2);
        assert_eq!(scheduler.score(good, now).state, PairEvidenceState::Unknown);
        scheduler.record(good, PairOutcome::Success, now);
        assert_eq!(
            scheduler.score(good, now).state,
            PairEvidenceState::Promoted
        );
        scheduler.record(bad, PairOutcome::Failure, now);
        scheduler.record(bad, PairOutcome::Failure, now);
        assert_eq!(scheduler.score(bad, now).state, PairEvidenceState::Demoted);
        assert!(scheduler.score(good, now).score > scheduler.score(bad, now).score);
    }

    #[test]
    fn demotion_expires_after_cooldown_and_ttl() {
        let scheduler = PairScheduler::new();
        let now = Instant::now();
        let bad = addr(3);
        scheduler.record(bad, PairOutcome::Failure, now);
        scheduler.record(bad, PairOutcome::Failure, now);
        assert_eq!(scheduler.score(bad, now).state, PairEvidenceState::Demoted);
        let after_cooldown = now + FAILURE_COOLDOWN + Duration::from_millis(1);
        assert_eq!(
            scheduler.score(bad, after_cooldown).state,
            PairEvidenceState::Neutral
        );
        let after_ttl = now + DEFAULT_PAIR_TTL + Duration::from_millis(1);
        assert_eq!(
            scheduler.score(bad, after_ttl).state,
            PairEvidenceState::Unknown
        );
    }

    #[test]
    fn ordering_is_stable_and_evidence_driven() {
        let scheduler = PairScheduler::new();
        let now = Instant::now();
        let good = addr(4);
        let bad = addr(5);
        let unknown_a = addr(6);
        let unknown_b = addr(7);
        scheduler.record(good, PairOutcome::Success, now);
        scheduler.record(bad, PairOutcome::Failure, now);
        scheduler.record(bad, PairOutcome::Failure, now);
        let mut targets = [bad, unknown_a, good, unknown_b];
        scheduler.order(&mut targets, now);
        assert_eq!(targets[0], good);
        assert_eq!(targets[1], unknown_a);
        assert_eq!(targets[2], unknown_b);
        assert_eq!(targets[3], bad);
    }

    #[test]
    fn capacity_evicts_the_oldest_entry() {
        let scheduler = PairScheduler::with_bounds(Duration::from_secs(60), 2).unwrap();
        let now = Instant::now();
        scheduler.record(addr(8), PairOutcome::Success, now);
        scheduler.record(
            addr(9),
            PairOutcome::Success,
            now + Duration::from_millis(1),
        );
        scheduler.record(
            addr(10),
            PairOutcome::Success,
            now + Duration::from_millis(2),
        );
        let snapshot = scheduler.snapshot(now + Duration::from_millis(3));
        assert_eq!(snapshot.tracked, 2);
        assert_eq!(
            scheduler
                .score(addr(8), now + Duration::from_millis(3))
                .state,
            PairEvidenceState::Unknown
        );
    }

    #[test]
    fn bounds_are_enforced() {
        assert!(PairScheduler::with_bounds(Duration::ZERO, 2).is_err());
        assert!(PairScheduler::with_bounds(DEFAULT_PAIR_TTL + Duration::from_secs(1), 2).is_err());
        assert!(PairScheduler::with_bounds(Duration::from_secs(1), 0).is_err());
        assert!(PairScheduler::with_bounds(Duration::from_secs(1), MAX_TRACKED_PAIRS + 1).is_err());
    }

    #[test]
    fn model_reduces_probes_after_failure_evidence() {
        // Deterministic model, not a network measurement: a per-round budget
        // of one probe and a dead target ahead of a live one.
        let scheduler = PairScheduler::new();
        let now = Instant::now();
        let dead = addr(11);
        let live = addr(12);
        let mut targets = [dead, live];
        scheduler.order(&mut targets, now);
        assert_eq!(targets, [dead, live]);
        // Two observed failures demote the dead target.
        scheduler.record(dead, PairOutcome::Failure, now);
        scheduler.record(dead, PairOutcome::Failure, now);
        scheduler.order(&mut targets, now);
        assert_eq!(targets, [live, dead]);
    }
}

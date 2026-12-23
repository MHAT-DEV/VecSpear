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
/// Maximum targets tracked inside one punch attempt.
pub const MAX_ATTEMPT_TARGETS: usize = 16;
/// Consecutive unanswered rounds before a target's remaining probes are cut.
pub const ATTEMPT_STALE_AFTER: u32 = 3;
/// Maximum evidence updates applied by one attempt scheduler.
pub const MAX_ATTEMPT_UPDATES: u32 = 512;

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

#[derive(Debug)]
struct AttemptEntry {
    target: SocketAddr,
    seed_score: i32,
    sent: u32,
    limit: u32,
    unanswered_rounds: u32,
    probe_seen: bool,
    acked: bool,
    probed_this_round: bool,
    evidence_this_round: bool,
}

/// Address-free summary of one per-attempt scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptSchedulerSnapshot {
    /// Tracked targets.
    pub targets: usize,
    /// Completed probe rounds.
    pub rounds: u32,
    /// Probes handed to the socket.
    pub probes: u32,
    /// Targets whose remaining probes were reduced after silence.
    pub reduced: usize,
    /// Targets that acknowledged this attempt.
    pub acknowledged: usize,
    /// Targets that sent us a valid probe.
    pub heard: usize,
}

/// Bounded evidence view for one punch attempt.
///
/// It is seeded by the long-lived [`PairScheduler`] order and consumes only
/// in-attempt evidence: ACKs, valid probes seen, and unanswered rounds. It can
/// reorder targets and shift extra probes toward targets that showed evidence.
/// It never adds a target, never changes a packet format and never authenticates
/// a peer.
#[derive(Debug)]
pub struct AttemptScheduler<'a> {
    scheduler: Option<&'a PairScheduler>,
    entries: Vec<AttemptEntry>,
    cap: u32,
    now: Instant,
    round: u32,
    updates: u32,
}

impl PairScheduler {
    /// Open a bounded per-attempt view over already validated targets.
    ///
    /// At most [`MAX_ATTEMPT_TARGETS`] are tracked; later ones are ignored by
    /// the view and stay available to the caller's static loop.
    pub fn begin_attempt(
        &self,
        targets: &[SocketAddr],
        per_target_cap: u32,
        now: Instant,
    ) -> AttemptScheduler<'_> {
        let mut entries = Vec::with_capacity(targets.len().min(MAX_ATTEMPT_TARGETS));
        let mut seen = std::collections::BTreeSet::new();
        for target in targets.iter().copied().take(MAX_ATTEMPT_TARGETS) {
            if !seen.insert(target) {
                continue;
            }
            let seed_score = self.score(target, now).score;
            entries.push(AttemptEntry {
                target,
                seed_score,
                sent: 0,
                limit: per_target_cap,
                unanswered_rounds: 0,
                probe_seen: false,
                acked: false,
                probed_this_round: false,
                evidence_this_round: false,
            });
        }
        AttemptScheduler {
            scheduler: Some(self),
            entries,
            cap: per_target_cap,
            now,
            round: 0,
            updates: 0,
        }
    }
}

impl<'a> AttemptScheduler<'a> {
    /// View without a long-lived scheduler; useful for tests and callers that
    /// only want intra-attempt adaptation.
    pub fn standalone(targets: &[SocketAddr], per_target_cap: u32, now: Instant) -> Self {
        let mut entries = Vec::with_capacity(targets.len().min(MAX_ATTEMPT_TARGETS));
        let mut seen = std::collections::BTreeSet::new();
        for target in targets.iter().copied().take(MAX_ATTEMPT_TARGETS) {
            if !seen.insert(target) {
                continue;
            }
            entries.push(AttemptEntry {
                target,
                seed_score: NEUTRAL_SCORE,
                sent: 0,
                limit: per_target_cap,
                unanswered_rounds: 0,
                probe_seen: false,
                acked: false,
                probed_this_round: false,
                evidence_this_round: false,
            });
        }
        AttemptScheduler {
            scheduler: None,
            entries,
            cap: per_target_cap,
            now,
            round: 0,
            updates: 0,
        }
    }

    /// Tracked target count.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no target is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Current target order, most promising first.
    pub fn order(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.entries.len()).collect();
        indices.sort_by(|a, b| {
            let left = &self.entries[*a];
            let right = &self.entries[*b];
            let (left_class, left_silent) = rank(left);
            let (right_class, right_silent) = rank(right);
            right_class
                .cmp(&left_class)
                .then_with(|| left_silent.cmp(&right_silent))
                .then_with(|| right.seed_score.cmp(&left.seed_score))
                .then_with(|| a.cmp(b))
        });
        indices
    }

    /// Remaining probe allowance for one tracked index.
    pub fn remaining(&self, index: usize) -> u32 {
        self.entries
            .get(index)
            .map_or(0, |entry| entry.limit.saturating_sub(entry.sent))
    }

    /// Record that one probe was sent to `index`.
    pub fn record_probe(&mut self, index: usize) {
        if self.updates >= MAX_ATTEMPT_UPDATES {
            return;
        }
        if let Some(entry) = self.entries.get_mut(index) {
            entry.sent = entry.sent.saturating_add(1);
            entry.probed_this_round = true;
            self.updates = self.updates.saturating_add(1);
        }
    }

    /// Record a valid probe from `source`.
    pub fn record_probe_seen(&mut self, source: SocketAddr) {
        if self.updates >= MAX_ATTEMPT_UPDATES {
            return;
        }
        let cap = self.cap;
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.target == source) {
            entry.probe_seen = true;
            entry.evidence_this_round = true;
            entry.unanswered_rounds = 0;
            // New evidence revives the full bounded allowance.
            entry.limit = cap;
            self.updates = self.updates.saturating_add(1);
        }
    }

    /// Record an accepted acknowledgement from `source`.
    pub fn record_ack(&mut self, source: SocketAddr) {
        if self.updates >= MAX_ATTEMPT_UPDATES {
            return;
        }
        if let Some(entry) = self.entries.iter_mut().find(|entry| entry.target == source) {
            entry.acked = true;
            entry.probe_seen = true;
            entry.evidence_this_round = true;
            entry.unanswered_rounds = 0;
            self.updates = self.updates.saturating_add(1);
            if let Some(scheduler) = self.scheduler {
                scheduler.record(source, PairOutcome::Success, self.now);
            }
        }
    }

    /// Close one probe round and reduce the allowance of silent targets.
    ///
    /// A target keeps a two-probe tail so it can recover after a temporary
    /// outage; it is never permanently blacklisted inside the attempt.
    pub fn end_round(&mut self) {
        for entry in &mut self.entries {
            if entry.probed_this_round && !entry.evidence_this_round && !entry.acked {
                entry.unanswered_rounds = entry.unanswered_rounds.saturating_add(1);
                if entry.unanswered_rounds >= ATTEMPT_STALE_AFTER && !entry.probe_seen {
                    entry.limit = entry.limit.min(entry.sent.saturating_add(2));
                }
            }
            entry.probed_this_round = false;
            entry.evidence_this_round = false;
        }
        self.round = self.round.saturating_add(1);
    }

    /// Indices that deserve an extra probe this round.
    pub fn promising(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = self
            .entries
            .iter()
            .enumerate()
            .filter(|(index, entry)| entry.probe_seen && !entry.acked && self.remaining(*index) > 0)
            .map(|(index, _)| index)
            .collect();
        indices.sort_by_key(|index| self.entries[*index].sent);
        indices
    }

    /// Whether every tracked target used its allowance.
    pub fn exhausted(&self) -> bool {
        self.entries.iter().all(|entry| entry.sent >= entry.limit)
    }

    /// Address-free snapshot.
    pub fn snapshot(&self) -> AttemptSchedulerSnapshot {
        AttemptSchedulerSnapshot {
            targets: self.entries.len(),
            rounds: self.round,
            probes: self.entries.iter().map(|entry| entry.sent).sum(),
            reduced: self
                .entries
                .iter()
                .filter(|entry| entry.unanswered_rounds >= ATTEMPT_STALE_AFTER && !entry.probe_seen)
                .count(),
            acknowledged: self.entries.iter().filter(|entry| entry.acked).count(),
            heard: self.entries.iter().filter(|entry| entry.probe_seen).count(),
        }
    }
}

fn rank(entry: &AttemptEntry) -> (u8, u32) {
    let class = if entry.acked {
        4
    } else if entry.probe_seen {
        3
    } else if entry.sent == 0 {
        2
    } else if entry.unanswered_rounds == 0 {
        1
    } else {
        0
    };
    (class, entry.unanswered_rounds)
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

    #[test]
    fn attempt_prioritizes_heard_targets_and_reduces_silent_ones() {
        let now = Instant::now();
        let silent = addr(20);
        let heard = addr(21);
        let mut attempt = AttemptScheduler::standalone(&[silent, heard], 20, now);
        for _ in 0..ATTEMPT_STALE_AFTER {
            attempt.record_probe(0);
            attempt.record_probe(1);
            attempt.record_probe_seen(heard);
            attempt.end_round();
        }
        let order = attempt.order();
        assert_eq!(order[0], 1, "heard target is tried first");
        assert!(
            attempt.remaining(0) <= 2,
            "silent target keeps only a recovery tail"
        );
        assert!(attempt.promising().contains(&1));
        let snapshot = attempt.snapshot();
        assert_eq!(snapshot.targets, 2);
        assert_eq!(snapshot.heard, 1);
        assert_eq!(snapshot.reduced, 1);
    }

    #[test]
    fn attempt_seeds_order_from_long_lived_evidence() {
        let scheduler = PairScheduler::new();
        let now = Instant::now();
        let good = addr(22);
        let unknown = addr(23);
        scheduler.record(good, PairOutcome::Success, now);
        let attempt = scheduler.begin_attempt(&[unknown, good], 5, now);
        assert_eq!(attempt.order(), vec![1, 0]);
    }

    #[test]
    fn attempt_revives_a_reduced_target_when_evidence_arrives() {
        let now = Instant::now();
        let target = addr(25);
        let mut attempt = AttemptScheduler::standalone(&[target], 20, now);
        for _ in 0..ATTEMPT_STALE_AFTER {
            attempt.record_probe(0);
            attempt.end_round();
        }
        let reduced = attempt.remaining(0);
        assert!(reduced <= 2);
        attempt.record_probe_seen(target);
        assert!(attempt.remaining(0) > reduced);
    }

    #[test]
    fn attempt_updates_are_bounded() {
        let now = Instant::now();
        let target = addr(24);
        let mut attempt = AttemptScheduler::standalone(&[target], 1000, now);
        for _ in 0..(MAX_ATTEMPT_UPDATES * 2) {
            attempt.record_probe(0);
        }
        assert!(attempt.snapshot().probes <= MAX_ATTEMPT_UPDATES);
    }

    #[test]
    fn attempt_tracks_at_most_the_target_bound() {
        let now = Instant::now();
        let targets: Vec<SocketAddr> = (0..(MAX_ATTEMPT_TARGETS as u8 + 4))
            .map(|index| addr(100 + index))
            .collect();
        let attempt = AttemptScheduler::standalone(&targets, 5, now);
        assert_eq!(attempt.len(), MAX_ATTEMPT_TARGETS);
    }
}

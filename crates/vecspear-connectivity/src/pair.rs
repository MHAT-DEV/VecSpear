//! ICE-inspired candidate pairing and bounded check-list scheduling.
//!
//! This module is additive to the punch V2/V3 wire formats. It ranks and
//! schedules candidate pairs; it does not perform NAT traversal by itself.
//! Pair ordering is a heuristic: a higher-ranked pair is tried first, but the
//! ranking is not a reachability claim. No relay transport exists, so relay
//! pairs can only be built when a policy explicitly allows them, and even then
//! they cannot carry payload.

use std::collections::btree_map::Entry;
use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{IpAddr, SocketAddr};

use crate::candidate::{
    dedupe_candidates, fit_target_family, Candidate, CandidateError, CandidateKind,
};

/// Maximum candidates considered per side when building a check list.
///
/// Callers may pass larger slices, but only the first entries are inspected so
/// pair construction stays bounded regardless of untrusted counts.
pub const MAX_PAIR_CANDIDATES: usize = 64;

/// Hard bound on pairs kept in one check list.
pub const MAX_PAIRS: usize = 256;

/// Hard bound on concurrently in-progress checks.
pub const MAX_IN_PROGRESS: usize = 64;

/// Hard bound on attempts per pair.
pub const MAX_ATTEMPTS_PER_PAIR: u8 = 8;

/// Conservative default pair limit.
pub const DEFAULT_MAX_PAIRS: usize = 32;

/// Conservative default in-progress limit.
pub const DEFAULT_MAX_IN_PROGRESS: usize = 4;

/// Conservative default attempt limit.
pub const DEFAULT_MAX_ATTEMPTS_PER_PAIR: u8 = 3;

/// Bounds applied to a check list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PairPolicy {
    /// Maximum pairs kept after sorting and truncation.
    pub max_pairs: usize,
    /// Maximum checks in progress at the same time.
    pub max_in_progress: usize,
    /// Maximum attempts per pair.
    pub max_attempts_per_pair: u8,
    /// Whether relay candidates may be paired.
    ///
    /// Off by default. Enabling it only permits the pairing; no relay
    /// transport is added, so a relay pair still cannot carry traffic.
    pub allow_relay: bool,
}

impl Default for PairPolicy {
    fn default() -> Self {
        Self {
            max_pairs: DEFAULT_MAX_PAIRS,
            max_in_progress: DEFAULT_MAX_IN_PROGRESS,
            max_attempts_per_pair: DEFAULT_MAX_ATTEMPTS_PER_PAIR,
            allow_relay: false,
        }
    }
}

impl PairPolicy {
    /// Check that the bounds are usable.
    pub fn validate(&self) -> Result<(), PairError> {
        if self.max_pairs == 0 || self.max_pairs > MAX_PAIRS {
            return Err(PairError::BadPairLimit(self.max_pairs));
        }
        if self.max_in_progress == 0 || self.max_in_progress > self.max_pairs {
            return Err(PairError::BadInProgressLimit(self.max_in_progress));
        }
        if self.max_attempts_per_pair == 0 || self.max_attempts_per_pair > MAX_ATTEMPTS_PER_PAIR {
            return Err(PairError::BadAttemptsLimit(self.max_attempts_per_pair));
        }
        Ok(())
    }
}

/// Integer priority of one candidate pair.
///
/// The computation is heuristic and uses only integer math. Higher values are
/// checked first. Components, most significant first:
///
/// 1. Candidate type preference (host over server-reflexive over relay) for
///    both sides.
/// 2. Address-family preference: a pair whose addresses share an effective
///    family ranks above a mixed pair. This expresses a preference, not a
///    reachability claim.
/// 3. Local candidate priority.
/// 4. Remote candidate priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PairPriority(u64);

impl PairPriority {
    /// Compute the priority of a local/remote pair.
    pub fn compute(local: &Candidate, remote: &Candidate) -> Self {
        let type_score =
            u64::from(kind_preference(local.kind)) * 3 + u64::from(kind_preference(remote.kind));
        let family_score = u64::from(u8::from(same_address_family(local.addr, remote.addr)));
        let local_score = u64::from(local.priority);
        let remote_score = u64::from(remote.priority);
        Self((type_score << 32) | (family_score << 24) | (local_score << 8) | remote_score)
    }

    /// Raw integer value.
    pub fn value(self) -> u64 {
        self.0
    }
}

fn kind_preference(kind: CandidateKind) -> u8 {
    match kind {
        CandidateKind::Host => 3,
        CandidateKind::ServerReflexive => 2,
        CandidateKind::Relay => 1,
    }
}

/// Effective IP family, folding IPv4-mapped IPv6 into IPv4.
///
/// This mirrors candidate validation: a mapped address reaches the same IPv4
/// destination on a dual-stack socket.
fn effective_ip(addr: SocketAddr) -> IpAddr {
    match addr.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        ip => ip,
    }
}

/// Whether two addresses share an effective address family.
///
/// IPv4-mapped IPv6 counts as IPv4, consistent with candidate validation.
pub fn same_address_family(a: SocketAddr, b: SocketAddr) -> bool {
    effective_ip(a).is_ipv4() == effective_ip(b).is_ipv4()
}

/// State of one candidate pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PairState {
    /// Known pair, not yet queued.
    Frozen,
    /// Queued and ready for a check.
    Waiting,
    /// A check is running.
    InProgress,
    /// A check succeeded.
    Succeeded,
    /// The pair exhausted its attempts or hit a non-retryable failure.
    Failed,
    /// The pair was cancelled.
    Cancelled,
}

impl PairState {
    /// Whether a transition from this state to `next` is legal.
    pub fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Frozen,
                Self::Waiting | Self::InProgress | Self::Cancelled
            ) | (Self::Waiting, Self::InProgress | Self::Cancelled)
                | (
                    Self::InProgress,
                    Self::Succeeded | Self::Failed | Self::Waiting | Self::Cancelled
                )
                | (Self::Failed, Self::Waiting | Self::Cancelled)
        )
    }

    /// Apply a transition, or return a typed error when it is illegal.
    pub fn transition(self, next: Self) -> Result<Self, PairError> {
        if self.can_transition_to(next) {
            Ok(next)
        } else {
            Err(PairError::IllegalTransition {
                from: self,
                to: next,
            })
        }
    }
}

/// One local/remote candidate pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePair {
    /// Local candidate.
    pub local: Candidate,
    /// Remote candidate as advertised.
    pub remote: Candidate,
    /// Remote address rewritten into the local socket's family.
    ///
    /// This is the address a caller would send to. It is informational: no
    /// check is sent by this module.
    pub target: SocketAddr,
    /// Integer priority; higher is checked first.
    pub priority: PairPriority,
    /// Current state.
    pub state: PairState,
    /// Number of checks started for this pair.
    pub attempts: u8,
    /// Most recent failure, if any.
    pub failure: Option<PairFailure>,
}

/// Why a check failed.
///
/// Classification is diagnostic only. It helps a caller log or retry, but it
/// never decides whether a punch succeeded; a valid acknowledgement from the
/// peer remains the success authority.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairFailure {
    /// No response before the check deadline.
    #[error("check timed out with no response")]
    Timeout,
    /// The remote endpoint refused the check.
    #[error("connection refused")]
    Refused,
    /// The network is unreachable.
    #[error("network unreachable")]
    NetworkUnreachable,
    /// The host is unreachable.
    #[error("host unreachable")]
    HostUnreachable,
    /// The operating system denied the operation.
    #[error("permission denied")]
    PermissionDenied,
    /// The local address is not available.
    #[error("address not available")]
    AddressNotAvailable,
    /// The address family cannot be used with this socket.
    #[error("address family mismatch")]
    AddressFamilyMismatch,
    /// A relay pair was requested while relay support is disabled.
    #[error("relay candidates are disabled")]
    RelayDisabled,
    /// A candidate was rejected by validation.
    #[error("candidate rejected: {0}")]
    CandidateRejected(CandidateError),
    /// An I/O error outside the classified set.
    #[error("unclassified I/O error: {0:?}")]
    Other(ErrorKind),
}

impl PairFailure {
    /// Whether retrying the same pair can plausibly help.
    ///
    /// This is a heuristic. A non-retryable classification moves the pair to
    /// [`PairState::Failed`] immediately.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Timeout
                | Self::Refused
                | Self::NetworkUnreachable
                | Self::HostUnreachable
                | Self::PermissionDenied
                | Self::AddressNotAvailable
        )
    }
}

/// Classify an I/O error into a diagnostic failure.
///
/// The mapping is a heuristic and platform-dependent for uncommon codes.
/// Windows `WSAE*` and common Unix `errno` values are recognized as a
/// fallback. The result is for diagnostics and retry policy only.
pub fn classify_io_error(err: &std::io::Error) -> PairFailure {
    match err.kind() {
        ErrorKind::TimedOut | ErrorKind::WouldBlock => PairFailure::Timeout,
        ErrorKind::ConnectionRefused => PairFailure::Refused,
        ErrorKind::NetworkUnreachable => PairFailure::NetworkUnreachable,
        ErrorKind::HostUnreachable => PairFailure::HostUnreachable,
        ErrorKind::PermissionDenied => PairFailure::PermissionDenied,
        ErrorKind::AddrNotAvailable => PairFailure::AddressNotAvailable,
        ErrorKind::Unsupported => PairFailure::AddressFamilyMismatch,
        _ => match err.raw_os_error() {
            // Windows WSAETIMEDOUT / Unix ETIMEDOUT.
            Some(10060) | Some(110) => PairFailure::Timeout,
            // Windows WSAECONNREFUSED / Unix ECONNREFUSED.
            Some(10061) | Some(111) => PairFailure::Refused,
            // Windows WSAENETUNREACH / Unix ENETUNREACH.
            Some(10051) | Some(101) => PairFailure::NetworkUnreachable,
            // Windows WSAEHOSTUNREACH / Unix EHOSTUNREACH.
            Some(10065) | Some(113) => PairFailure::HostUnreachable,
            // Windows WSAEACCES / Unix EACCES, EPERM.
            Some(10013) | Some(13) | Some(1) => PairFailure::PermissionDenied,
            // Windows WSAEADDRNOTAVAIL / Unix EADDRNOTAVAIL.
            Some(10049) | Some(99) => PairFailure::AddressNotAvailable,
            // Windows WSAEAFNOSUPPORT / Unix EAFNOSUPPORT.
            Some(10047) | Some(97) => PairFailure::AddressFamilyMismatch,
            _ => PairFailure::Other(err.kind()),
        },
    }
}

/// Check-list operation failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PairError {
    /// Pair limit is zero or above the hard bound.
    #[error("invalid pair limit {0}")]
    BadPairLimit(usize),
    /// In-progress limit is zero or above the pair limit.
    #[error("invalid in-progress limit {0}")]
    BadInProgressLimit(usize),
    /// Attempt limit is zero or above the hard bound.
    #[error("invalid attempts limit {0}")]
    BadAttemptsLimit(u8),
    /// Pair index is out of range.
    #[error("pair index {0} out of range")]
    PairIndex(usize),
    /// The requested state transition is illegal.
    #[error("illegal pair state transition {from:?} -> {to:?}")]
    IllegalTransition { from: PairState, to: PairState },
    /// The in-progress bound is reached.
    #[error("in-progress check limit reached")]
    InProgressLimit,
    /// The pair exhausted its attempts.
    #[error("attempt limit reached for pair {0}")]
    AttemptsExhausted(usize),
}

/// Bounded counters describing a check list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CheckListDiagnostics {
    /// Pairs currently held.
    pub pairs: usize,
    /// Pairs in [`PairState::Frozen`].
    pub frozen: usize,
    /// Pairs in [`PairState::Waiting`].
    pub waiting: usize,
    /// Pairs in [`PairState::InProgress`].
    pub in_progress: usize,
    /// Pairs in [`PairState::Succeeded`].
    pub succeeded: usize,
    /// Pairs in [`PairState::Failed`].
    pub failed: usize,
    /// Pairs in [`PairState::Cancelled`].
    pub cancelled: usize,
    /// Checks started since construction (saturating).
    pub checks_started: u32,
    /// Checks that succeeded since construction (saturating).
    pub checks_succeeded: u32,
    /// Checks that failed since construction (saturating).
    pub checks_failed: u32,
}

/// Bounded copy of a check list and its counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckListSnapshot {
    /// Pairs in priority order.
    pub pairs: Vec<CandidatePair>,
    /// Bounded counters.
    pub diagnostics: CheckListDiagnostics,
}

/// Bounded ICE-inspired check list.
///
/// Construction deduplicates each side by address, drops relay candidates
/// unless allowed, rewrites remote addresses into the local socket family,
/// deduplicates pairs by `(local address, target)`, sorts by priority, and
/// truncates to the policy bound. Every collection is bounded by a constant or
/// a validated policy value.
#[derive(Debug, Clone)]
pub struct CheckList {
    pairs: Vec<CandidatePair>,
    policy: PairPolicy,
    checks_started: u32,
    checks_succeeded: u32,
    checks_failed: u32,
}

impl CheckList {
    /// Build a check list from local and remote candidates.
    ///
    /// At most [`MAX_PAIR_CANDIDATES`] entries per side are considered, in
    /// caller order. Pairs whose remote family cannot be fitted to the local
    /// socket are dropped. Relay pairs are dropped unless
    /// [`PairPolicy::allow_relay`] is set.
    pub fn build(
        local: &[Candidate],
        remote: &[Candidate],
        policy: &PairPolicy,
    ) -> Result<Self, PairError> {
        policy.validate()?;
        let locals = prepare_side(local, policy.allow_relay);
        let remotes = prepare_side(remote, policy.allow_relay);

        let mut best: BTreeMap<(SocketAddr, SocketAddr), CandidatePair> = BTreeMap::new();
        for local in &locals {
            for remote in &remotes {
                let Some(target) = fit_target_family(local.addr.ip(), remote.addr) else {
                    continue;
                };
                let priority = PairPriority::compute(local, remote);
                let pair = CandidatePair {
                    local: *local,
                    remote: *remote,
                    target,
                    priority,
                    state: PairState::Waiting,
                    attempts: 0,
                    failure: None,
                };
                match best.entry((local.addr, target)) {
                    Entry::Occupied(mut existing) => {
                        if pair.priority > existing.get().priority {
                            existing.insert(pair);
                        }
                    }
                    Entry::Vacant(slot) => {
                        slot.insert(pair);
                    }
                }
            }
        }

        let mut pairs: Vec<CandidatePair> = best.into_values().collect();
        pairs.sort_by(|a, b| {
            b.priority
                .cmp(&a.priority)
                .then_with(|| a.local.addr.cmp(&b.local.addr))
                .then_with(|| a.target.cmp(&b.target))
                .then_with(|| a.remote.addr.cmp(&b.remote.addr))
        });
        pairs.truncate(policy.max_pairs);

        Ok(Self {
            pairs,
            policy: *policy,
            checks_started: 0,
            checks_succeeded: 0,
            checks_failed: 0,
        })
    }

    /// Policy this list was built with.
    pub fn policy(&self) -> &PairPolicy {
        &self.policy
    }

    /// Pairs in priority order.
    pub fn pairs(&self) -> &[CandidatePair] {
        &self.pairs
    }

    /// Number of checks currently in progress.
    pub fn in_progress(&self) -> usize {
        self.pairs
            .iter()
            .filter(|pair| pair.state == PairState::InProgress)
            .count()
    }

    /// Index of the next pair to check, in priority order.
    pub fn next_check(&self) -> Option<usize> {
        self.pairs
            .iter()
            .position(|pair| matches!(pair.state, PairState::Waiting | PairState::Frozen))
    }

    /// Start a check on a pair.
    pub fn mark_in_progress(&mut self, index: usize) -> Result<(), PairError> {
        if self.in_progress() >= self.policy.max_in_progress {
            return Err(PairError::InProgressLimit);
        }
        let max_attempts = self.policy.max_attempts_per_pair;
        let pair = self
            .pairs
            .get_mut(index)
            .ok_or(PairError::PairIndex(index))?;
        if pair.attempts >= max_attempts {
            return Err(PairError::AttemptsExhausted(index));
        }
        pair.state = pair.state.transition(PairState::InProgress)?;
        pair.attempts += 1;
        self.checks_started = self.checks_started.saturating_add(1);
        Ok(())
    }

    /// Mark a running check as succeeded.
    pub fn mark_succeeded(&mut self, index: usize) -> Result<(), PairError> {
        let pair = self
            .pairs
            .get_mut(index)
            .ok_or(PairError::PairIndex(index))?;
        pair.state = pair.state.transition(PairState::Succeeded)?;
        pair.failure = None;
        self.checks_succeeded = self.checks_succeeded.saturating_add(1);
        Ok(())
    }

    /// Mark a running check as failed.
    ///
    /// A retryable failure returns the pair to [`PairState::Waiting`] while
    /// attempts remain. Otherwise the pair becomes [`PairState::Failed`].
    pub fn mark_failed(&mut self, index: usize, failure: PairFailure) -> Result<(), PairError> {
        let max_attempts = self.policy.max_attempts_per_pair;
        let pair = self
            .pairs
            .get_mut(index)
            .ok_or(PairError::PairIndex(index))?;
        let retry = failure.is_retryable() && pair.attempts < max_attempts;
        let next = if retry {
            PairState::Waiting
        } else {
            PairState::Failed
        };
        pair.state = pair.state.transition(next)?;
        pair.failure = Some(failure);
        self.checks_failed = self.checks_failed.saturating_add(1);
        Ok(())
    }

    /// Cancel a pair that is not already terminal.
    pub fn cancel(&mut self, index: usize) -> Result<(), PairError> {
        let pair = self
            .pairs
            .get_mut(index)
            .ok_or(PairError::PairIndex(index))?;
        pair.state = pair.state.transition(PairState::Cancelled)?;
        Ok(())
    }

    /// Bounded counters for this list.
    pub fn diagnostics(&self) -> CheckListDiagnostics {
        let mut diagnostics = CheckListDiagnostics {
            pairs: self.pairs.len(),
            checks_started: self.checks_started,
            checks_succeeded: self.checks_succeeded,
            checks_failed: self.checks_failed,
            ..CheckListDiagnostics::default()
        };
        for pair in &self.pairs {
            match pair.state {
                PairState::Frozen => diagnostics.frozen += 1,
                PairState::Waiting => diagnostics.waiting += 1,
                PairState::InProgress => diagnostics.in_progress += 1,
                PairState::Succeeded => diagnostics.succeeded += 1,
                PairState::Failed => diagnostics.failed += 1,
                PairState::Cancelled => diagnostics.cancelled += 1,
            }
        }
        diagnostics
    }

    /// Bounded copy of the pairs and counters.
    pub fn snapshot(&self) -> CheckListSnapshot {
        CheckListSnapshot {
            pairs: self.pairs.clone(),
            diagnostics: self.diagnostics(),
        }
    }
}

fn prepare_side(candidates: &[Candidate], allow_relay: bool) -> Vec<Candidate> {
    dedupe_candidates(
        candidates
            .iter()
            .take(MAX_PAIR_CANDIDATES)
            .copied()
            .filter(|candidate| allow_relay || candidate.kind != CandidateKind::Relay),
    )
}

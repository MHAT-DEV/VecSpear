//! Fresh-ticket bookkeeping for connection recovery.
//!
//! A recovery ticket is an ordinary signed [`Ticket`] that the peer issued
//! after a path or session failure. Tickets carry connection metadata only and
//! are delivered by an application-supplied out-of-band channel; this module
//! never invents, relays or forwards one.
//!
//! [`RecoveryTicketBook`] binds each accepted ticket to:
//!
//! - the authenticated device that signed it, which must equal the peer being
//!   recovered;
//! - the recovery generation of the local manager at submission time, so a
//!   ticket for an older recovery can never steer a newer one;
//! - a single-use nonce, remembered after the ticket is consumed or replaced.
//!
//! Every collection is bounded: at most one outstanding ticket per peer, a
//! configured global outstanding bound and a bounded nonce history per peer.
//! At capacity the book fails closed instead of evicting a live ticket.

use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use vecspear_identity::DeviceId;

use crate::candidate::CandidatePolicy;
use crate::ticket::{Ticket, TicketError, VerifiedTicket};

/// Default number of peers with an outstanding recovery ticket.
pub const DEFAULT_MAX_OUTSTANDING: usize = 4;
/// Hard bound on outstanding recovery tickets.
pub const MAX_OUTSTANDING: usize = 16;
/// Default remembered nonces per peer.
pub const DEFAULT_MAX_SEEN_PER_PEER: usize = 8;
/// Hard bound on remembered nonces per peer.
pub const MAX_SEEN_PER_PEER: usize = 32;
/// Default cap on how long a submitted ticket stays usable.
pub const DEFAULT_MAX_TICKET_AGE: Duration = Duration::from_secs(120);
/// Hard cap on how long a submitted ticket stays usable.
pub const MAX_TICKET_AGE: Duration = Duration::from_secs(600);

/// Bounds of a [`RecoveryTicketBook`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryTicketConfig {
    /// Maximum peers with one outstanding ticket.
    pub max_outstanding: usize,
    /// Remembered consumed/replaced nonces per peer.
    pub max_seen_per_peer: usize,
    /// Maximum usable age of a submitted ticket, independent of its own TTL.
    pub max_ticket_age: Duration,
}

impl Default for RecoveryTicketConfig {
    fn default() -> Self {
        Self {
            max_outstanding: DEFAULT_MAX_OUTSTANDING,
            max_seen_per_peer: DEFAULT_MAX_SEEN_PER_PEER,
            max_ticket_age: DEFAULT_MAX_TICKET_AGE,
        }
    }
}

impl RecoveryTicketConfig {
    /// Reject unusable bounds.
    pub fn validate(&self) -> Result<(), RecoveryTicketError> {
        if self.max_outstanding == 0 || self.max_outstanding > MAX_OUTSTANDING {
            return Err(RecoveryTicketError::BadConfig(
                "max_outstanding out of bounds",
            ));
        }
        if self.max_seen_per_peer == 0 || self.max_seen_per_peer > MAX_SEEN_PER_PEER {
            return Err(RecoveryTicketError::BadConfig(
                "max_seen_per_peer out of bounds",
            ));
        }
        if self.max_ticket_age.is_zero() || self.max_ticket_age > MAX_TICKET_AGE {
            return Err(RecoveryTicketError::BadConfig(
                "max_ticket_age out of bounds",
            ));
        }
        Ok(())
    }
}

/// One accepted fresh ticket, bound to a peer and recovery generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryTicketGrant {
    peer_id: DeviceId,
    generation: u64,
    ticket: Ticket,
    verified: VerifiedTicket,
    nonce: [u8; 16],
    accepted_at: u64,
    expires_at: u64,
}

impl RecoveryTicketGrant {
    /// Authenticated peer this ticket belongs to.
    pub fn peer_id(&self) -> DeviceId {
        self.peer_id
    }

    /// Recovery generation this ticket was accepted for.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Signed ticket to hand to a connection attempt.
    pub fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    /// Validated ticket fields.
    pub fn verified(&self) -> &VerifiedTicket {
        &self.verified
    }

    /// Single-use ticket nonce.
    pub fn nonce(&self) -> [u8; 16] {
        self.nonce
    }

    /// Submission time, Unix seconds.
    pub fn accepted_at(&self) -> u64 {
        self.accepted_at
    }

    /// Effective expiry: the ticket's own expiry capped by the book policy.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

/// Fresh-ticket bookkeeping failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RecoveryTicketError {
    /// Invalid book configuration.
    #[error("invalid recovery ticket configuration: {0}")]
    BadConfig(&'static str),
    /// Signature, lifetime or candidate validation failed.
    #[error(transparent)]
    Ticket(#[from] TicketError),
    /// The ticket was signed by another device than the peer being recovered.
    #[error("recovery ticket identity mismatch: expected {expected}, got {actual}")]
    IdentityMismatch {
        /// Registered peer.
        expected: DeviceId,
        /// Signing device of the submitted ticket.
        actual: DeviceId,
    },
    /// No recovery is active for this peer.
    #[error("peer {peer_id} is not recovering")]
    NotRecovering {
        /// Peer.
        peer_id: DeviceId,
    },
    /// The ticket belongs to a different recovery generation.
    #[error(
        "recovery ticket generation {submitted} does not match current {current} for {peer_id}"
    )]
    StaleGeneration {
        /// Peer.
        peer_id: DeviceId,
        /// Generation carried by the ticket entry.
        submitted: u64,
        /// Generation the caller asked for.
        current: u64,
    },
    /// The nonce was already consumed or replaced.
    #[error("recovery ticket nonce was already used for {peer_id}")]
    DuplicateNonce {
        /// Peer.
        peer_id: DeviceId,
    },
    /// The outstanding bound is reached.
    #[error("recovery ticket capacity {max} reached")]
    Capacity {
        /// Configured bound.
        max: usize,
    },
    /// The ticket is expired or the effective age cap has passed.
    #[error("recovery ticket for {peer_id} expired at {expires_at}, current time {now}")]
    Expired {
        /// Peer.
        peer_id: DeviceId,
        /// Effective expiry.
        expires_at: u64,
        /// Current time.
        now: u64,
    },
}

/// Counters of one book. Monotonic except the outstanding gauge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RecoveryTicketMetrics {
    /// Tickets accepted.
    pub accepted: u64,
    /// Tickets handed to a recovery attempt.
    pub taken: u64,
    /// Tickets discarded because their recovery ended.
    pub discarded: u64,
    /// Rejected because the identity did not match.
    pub identity_rejections: u64,
    /// Rejected because the generation was stale.
    pub stale_rejections: u64,
    /// Rejected because the nonce was already seen.
    pub duplicate_rejections: u64,
    /// Rejected because the book was full.
    pub capacity_rejections: u64,
    /// Entries dropped after expiry.
    pub expired: u64,
    /// Peers with an outstanding ticket right now (gauge).
    pub outstanding: usize,
}

#[derive(Debug)]
struct Entry {
    grant: RecoveryTicketGrant,
}

#[derive(Debug)]
struct Inner {
    entries: HashMap<DeviceId, Entry>,
    /// Consumed or replaced nonces, with the time they stop mattering.
    history: HashMap<DeviceId, VecDeque<([u8; 16], u64)>>,
    history_order: VecDeque<DeviceId>,
    max_history_peers: usize,
    /// Highest time observed. Prevents a clock rollback from resurrecting an
    /// expired ticket.
    watermark: u64,
    metrics: RecoveryTicketMetrics,
}

impl Inner {
    fn effective_now(&mut self, now: u64) -> u64 {
        let now = now.max(self.watermark);
        self.watermark = now;
        now
    }

    /// Drop expired pending entries and nonce history.
    fn purge(&mut self, now: u64) {
        let mut removed = 0u64;
        self.entries.retain(|_, entry| {
            if entry.grant.expires_at >= now {
                true
            } else {
                removed = removed.saturating_add(1);
                false
            }
        });
        self.metrics.expired = self.metrics.expired.saturating_add(removed);
        for seen in self.history.values_mut() {
            seen.retain(|(_, expires_at)| *expires_at >= now);
        }
        self.history.retain(|_, seen| !seen.is_empty());
    }

    fn nonce_seen(&self, peer_id: DeviceId, nonce: [u8; 16]) -> bool {
        self.history
            .get(&peer_id)
            .is_some_and(|seen| seen.iter().any(|(known, _)| *known == nonce))
    }

    /// Remember a nonce, keeping bounded per-peer and global history.
    fn remember_nonce(
        &mut self,
        peer_id: DeviceId,
        nonce: [u8; 16],
        expires_at: u64,
        max_seen: usize,
    ) {
        if !self.history.contains_key(&peer_id) {
            while self.history.len() >= self.max_history_peers {
                let Some(victim) = self.history_order.pop_front() else {
                    break;
                };
                if self.entries.contains_key(&victim) {
                    self.history_order.push_back(victim);
                    continue;
                }
                self.history.remove(&victim);
            }
            self.history_order.push_back(peer_id);
        }
        let seen = self.history.entry(peer_id).or_default();
        if seen.len() >= max_seen {
            seen.pop_front();
        }
        seen.push_back((nonce, expires_at));
    }
}

/// Bounded, generation-bound book of fresh peer tickets.
///
/// Thread-safe: all state is behind one mutex.
#[derive(Debug)]
pub struct RecoveryTicketBook {
    config: RecoveryTicketConfig,
    inner: Mutex<Inner>,
}

impl RecoveryTicketBook {
    /// Create a book with explicit bounds.
    pub fn new(config: RecoveryTicketConfig) -> Result<Self, RecoveryTicketError> {
        config.validate()?;
        Ok(Self {
            config,
            inner: Mutex::new(Inner {
                entries: HashMap::new(),
                history: HashMap::new(),
                history_order: VecDeque::new(),
                max_history_peers: config.max_outstanding.saturating_mul(2).max(1),
                watermark: 0,
                metrics: RecoveryTicketMetrics::default(),
            }),
        })
    }

    /// Create a book with default bounds.
    pub fn with_defaults() -> Self {
        Self::new(RecoveryTicketConfig::default()).expect("default recovery ticket config is valid")
    }

    /// Effective bounds.
    pub fn config(&self) -> RecoveryTicketConfig {
        self.config
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Submit a fresh ticket for `peer_id` during recovery `generation`.
    ///
    /// The ticket must verify against `policy` at `now`, be signed by
    /// `peer_id`, carry a nonce never seen for that peer, and belong to the
    /// current or a newer generation than any pending entry. A valid newer
    /// ticket replaces the pending one; the replaced nonce stays remembered.
    pub fn submit(
        &self,
        peer_id: DeviceId,
        ticket: Ticket,
        generation: u64,
        now: u64,
        policy: &CandidatePolicy,
    ) -> Result<RecoveryTicketGrant, RecoveryTicketError> {
        // Never verify against a clock that moved backwards past an entry this
        // book already expired.
        let now = {
            let inner = self.lock();
            now.max(inner.watermark)
        };
        let verified = ticket.verify(policy, now)?;
        if verified.device_id() != peer_id {
            let mut inner = self.lock();
            inner.metrics.identity_rejections = inner.metrics.identity_rejections.saturating_add(1);
            return Err(RecoveryTicketError::IdentityMismatch {
                expected: peer_id,
                actual: verified.device_id(),
            });
        }
        let nonce = verified.nonce();
        let expires_at = verified
            .expires_at()
            .min(now.saturating_add(self.config.max_ticket_age.as_secs()));
        if expires_at < now {
            return Err(RecoveryTicketError::Expired {
                peer_id,
                expires_at,
                now,
            });
        }

        let mut inner = self.lock();
        let now = inner.effective_now(now);
        inner.purge(now);
        if let Some(pending_generation) = inner
            .entries
            .get(&peer_id)
            .map(|entry| entry.grant.generation)
        {
            if pending_generation > generation {
                inner.metrics.stale_rejections = inner.metrics.stale_rejections.saturating_add(1);
                return Err(RecoveryTicketError::StaleGeneration {
                    peer_id,
                    submitted: pending_generation,
                    current: generation,
                });
            }
        }
        if inner.nonce_seen(peer_id, nonce)
            || inner
                .entries
                .get(&peer_id)
                .is_some_and(|entry| entry.grant.nonce == nonce)
        {
            inner.metrics.duplicate_rejections =
                inner.metrics.duplicate_rejections.saturating_add(1);
            return Err(RecoveryTicketError::DuplicateNonce { peer_id });
        }
        if !inner.entries.contains_key(&peer_id)
            && inner.entries.len() >= self.config.max_outstanding
        {
            inner.metrics.capacity_rejections = inner.metrics.capacity_rejections.saturating_add(1);
            return Err(RecoveryTicketError::Capacity {
                max: self.config.max_outstanding,
            });
        }

        let grant = RecoveryTicketGrant {
            peer_id,
            generation,
            ticket,
            verified,
            nonce,
            accepted_at: now,
            expires_at,
        };
        let max_seen = self.config.max_seen_per_peer;
        if let Some(entry) = inner.entries.get(&peer_id) {
            let replaced = entry.grant.nonce;
            let replaced_expiry = entry.grant.expires_at;
            inner.remember_nonce(peer_id, replaced, replaced_expiry, max_seen);
        }
        inner.remember_nonce(peer_id, nonce, expires_at, max_seen);
        inner.entries.insert(
            peer_id,
            Entry {
                grant: grant.clone(),
            },
        );
        inner.metrics.accepted = inner.metrics.accepted.saturating_add(1);
        inner.metrics.outstanding = inner.entries.len();
        Ok(grant)
    }

    /// Take the pending ticket for `peer_id` when it belongs to `generation`.
    ///
    /// A taken ticket is consumed: its nonce stays remembered. An entry for a
    /// different generation is reported as stale and left in place for the
    /// caller to discard.
    pub fn take(
        &self,
        peer_id: DeviceId,
        generation: u64,
        now: u64,
    ) -> Result<Option<RecoveryTicketGrant>, RecoveryTicketError> {
        let mut inner = self.lock();
        let now = inner.effective_now(now);
        if let Some((submitted, expires_at)) = inner
            .entries
            .get(&peer_id)
            .map(|entry| (entry.grant.generation, entry.grant.expires_at))
        {
            if submitted != generation {
                inner.metrics.stale_rejections = inner.metrics.stale_rejections.saturating_add(1);
                return Err(RecoveryTicketError::StaleGeneration {
                    peer_id,
                    submitted,
                    current: generation,
                });
            }
            if expires_at < now {
                inner.entries.remove(&peer_id);
                inner.metrics.expired = inner.metrics.expired.saturating_add(1);
                inner.metrics.outstanding = inner.entries.len();
                return Err(RecoveryTicketError::Expired {
                    peer_id,
                    expires_at,
                    now,
                });
            }
        }
        inner.purge(now);
        if !inner.entries.contains_key(&peer_id) {
            return Ok(None);
        }
        let grant = inner
            .entries
            .remove(&peer_id)
            .expect("entry checked above")
            .grant;
        inner.metrics.taken = inner.metrics.taken.saturating_add(1);
        inner.metrics.outstanding = inner.entries.len();
        Ok(Some(grant))
    }

    /// Discard the pending ticket for a finished recovery generation.
    pub fn discard(&self, peer_id: DeviceId, generation: u64) -> bool {
        let mut inner = self.lock();
        let remove = inner
            .entries
            .get(&peer_id)
            .is_some_and(|entry| entry.grant.generation == generation);
        if remove {
            inner.entries.remove(&peer_id);
            inner.metrics.discarded = inner.metrics.discarded.saturating_add(1);
            inner.metrics.outstanding = inner.entries.len();
        }
        remove
    }

    /// Pending ticket generation for a peer, without consuming it.
    pub fn pending_generation(&self, peer_id: DeviceId) -> Option<u64> {
        self.lock()
            .entries
            .get(&peer_id)
            .map(|entry| entry.grant.generation)
    }

    /// Current counters and gauges.
    pub fn metrics(&self) -> RecoveryTicketMetrics {
        let inner = self.lock();
        let mut metrics = inner.metrics;
        metrics.outstanding = inner.entries.len();
        metrics
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use vecspear_identity::DeviceKey;

    use super::*;
    use crate::candidate::Candidate;

    fn key(seed: u8) -> DeviceKey {
        DeviceKey::from_seed(&[seed; 32])
    }

    fn candidate() -> Candidate {
        Candidate::host(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4242))
    }

    fn ticket(seed: u8, nonce: u8, now: u64) -> Ticket {
        Ticket::issue(
            &key(seed),
            vec![candidate()],
            [nonce; 16],
            now,
            Duration::from_secs(60),
            &CandidatePolicy::loopback_for_tests(),
        )
        .unwrap()
    }

    fn policy() -> CandidatePolicy {
        CandidatePolicy::loopback_for_tests()
    }

    const NOW: u64 = 1_000_000;

    #[test]
    fn submit_take_is_single_use() {
        let book = RecoveryTicketBook::with_defaults();
        let peer = key(1).device_id();
        let grant = book
            .submit(peer, ticket(1, 1, NOW), 7, NOW, &policy())
            .expect("submit");
        assert_eq!(grant.generation(), 7);
        let taken = book.take(peer, 7, NOW).unwrap().expect("taken");
        assert_eq!(taken.nonce(), [1u8; 16]);
        assert!(book.take(peer, 7, NOW).unwrap().is_none());
        let err = book
            .submit(peer, ticket(1, 1, NOW), 7, NOW, &policy())
            .unwrap_err();
        assert_eq!(err, RecoveryTicketError::DuplicateNonce { peer_id: peer });
        assert_eq!(book.metrics().taken, 1);
        assert_eq!(book.metrics().duplicate_rejections, 1);
    }

    #[test]
    fn identity_mismatch_is_rejected() {
        let book = RecoveryTicketBook::with_defaults();
        let peer = key(1).device_id();
        let err = book
            .submit(peer, ticket(2, 1, NOW), 1, NOW, &policy())
            .unwrap_err();
        assert!(matches!(err, RecoveryTicketError::IdentityMismatch { .. }));
        assert_eq!(book.metrics().identity_rejections, 1);
    }

    #[test]
    fn older_generation_cannot_replace_newer() {
        let book = RecoveryTicketBook::with_defaults();
        let peer = key(1).device_id();
        book.submit(peer, ticket(1, 1, NOW), 5, NOW, &policy())
            .unwrap();
        let err = book
            .submit(peer, ticket(1, 2, NOW), 4, NOW, &policy())
            .unwrap_err();
        assert!(matches!(
            err,
            RecoveryTicketError::StaleGeneration {
                submitted: 5,
                current: 4,
                ..
            }
        ));
        let err = book.take(peer, 4, NOW).unwrap_err();
        assert!(matches!(
            err,
            RecoveryTicketError::StaleGeneration {
                submitted: 5,
                current: 4,
                ..
            }
        ));
    }

    #[test]
    fn newer_ticket_replaces_and_old_nonce_stays_consumed() {
        let book = RecoveryTicketBook::with_defaults();
        let peer = key(1).device_id();
        book.submit(peer, ticket(1, 1, NOW), 5, NOW, &policy())
            .unwrap();
        book.submit(peer, ticket(1, 2, NOW), 5, NOW, &policy())
            .unwrap();
        let err = book
            .submit(peer, ticket(1, 1, NOW), 5, NOW, &policy())
            .unwrap_err();
        assert_eq!(err, RecoveryTicketError::DuplicateNonce { peer_id: peer });
        let grant = book.take(peer, 5, NOW).unwrap().unwrap();
        assert_eq!(grant.nonce(), [2u8; 16]);
    }

    #[test]
    fn expiry_is_capped_by_policy_and_reported() {
        let book = RecoveryTicketBook::new(RecoveryTicketConfig {
            max_ticket_age: Duration::from_secs(5),
            ..RecoveryTicketConfig::default()
        })
        .unwrap();
        let peer = key(1).device_id();
        book.submit(peer, ticket(1, 1, NOW), 1, NOW, &policy())
            .unwrap();
        let err = book.take(peer, 1, NOW + 6).unwrap_err();
        assert!(matches!(err, RecoveryTicketError::Expired { .. }));
        assert_eq!(book.metrics().expired, 1);
    }

    #[test]
    fn capacity_fails_closed() {
        let book = RecoveryTicketBook::new(RecoveryTicketConfig {
            max_outstanding: 1,
            ..RecoveryTicketConfig::default()
        })
        .unwrap();
        book.submit(key(1).device_id(), ticket(1, 1, NOW), 1, NOW, &policy())
            .unwrap();
        let err = book
            .submit(key(2).device_id(), ticket(2, 1, NOW), 1, NOW, &policy())
            .unwrap_err();
        assert_eq!(err, RecoveryTicketError::Capacity { max: 1 });
        assert_eq!(book.metrics().capacity_rejections, 1);
    }

    #[test]
    fn discard_only_matches_generation() {
        let book = RecoveryTicketBook::with_defaults();
        let peer = key(1).device_id();
        book.submit(peer, ticket(1, 1, NOW), 3, NOW, &policy())
            .unwrap();
        assert!(!book.discard(peer, 2));
        assert_eq!(book.pending_generation(peer), Some(3));
        assert!(book.discard(peer, 3));
        assert_eq!(book.pending_generation(peer), None);
        assert_eq!(book.metrics().discarded, 1);
    }

    #[test]
    fn clock_rollback_does_not_resurrect_an_expired_ticket() {
        let book = RecoveryTicketBook::with_defaults();
        let peer = key(1).device_id();
        book.submit(peer, ticket(1, 1, NOW), 1, NOW, &policy())
            .unwrap();
        // A later observation expires the entry.
        assert!(book.take(peer, 1, NOW + 61).is_err());
        // The clock moving back cannot make a new submission of the same
        // nonce valid again: history is time-clamped, not erased.
        let err = book
            .submit(peer, ticket(1, 1, NOW), 1, NOW, &policy())
            .unwrap_err();
        assert!(matches!(
            err,
            RecoveryTicketError::DuplicateNonce { .. }
                | RecoveryTicketError::Expired { .. }
                | RecoveryTicketError::Ticket(_)
        ));
    }

    #[test]
    fn bad_config_is_rejected() {
        assert!(RecoveryTicketBook::new(RecoveryTicketConfig {
            max_outstanding: 0,
            ..RecoveryTicketConfig::default()
        })
        .is_err());
        assert!(RecoveryTicketBook::new(RecoveryTicketConfig {
            max_seen_per_peer: MAX_SEEN_PER_PEER + 1,
            ..RecoveryTicketConfig::default()
        })
        .is_err());
        assert!(RecoveryTicketBook::new(RecoveryTicketConfig {
            max_ticket_age: MAX_TICKET_AGE + Duration::from_secs(1),
            ..RecoveryTicketConfig::default()
        })
        .is_err());
    }
}

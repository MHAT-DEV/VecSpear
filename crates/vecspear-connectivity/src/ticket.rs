//! Signed out-of-band pairing tickets.
//!
//! A ticket is a signed, expiring list of candidate addresses plus the
//! issuing device's public key and a random nonce. Tickets are exchanged by
//! any out-of-band channel (QR code, clipboard, file). They carry connection
//! metadata only, never application payloads.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use vecspear_identity::signer::DeviceSigner;
use vecspear_identity::{DeviceId, DeviceKey, DevicePublicKey, SignatureBytes};

use crate::candidate::{Candidate, CandidatePolicy};

/// Prefix of the textual ticket representation.
pub const TICKET_PREFIX: &str = "vecspear1:";
/// Ticket format version.
pub const TICKET_VERSION: u16 = 1;
/// Maximum encoded ticket length in characters.
pub const MAX_TICKET_CHARS: usize = 8192;
/// Maximum ticket lifetime.
pub const MAX_TICKET_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Allowed clock skew when checking `issued_at`.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;

const TICKET_SIGNING_DOMAIN: &[u8] = b"VecSpear ticket v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketBody {
    version: u16,
    device_public_key: DevicePublicKey,
    #[serde(with = "serde_bytes")]
    nonce: [u8; 16],
    issued_at: u64,
    expires_at: u64,
    candidates: Vec<Candidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TicketEnvelope {
    body: TicketBody,
    signature: SignatureBytes,
}

/// A signed pairing ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket {
    body: TicketBody,
    signature: SignatureBytes,
}

/// A ticket whose signature, lifetime and candidates have been verified.
///
/// Fields are private so dependent crates cannot fabricate a "verified"
/// ticket and bypass expiry or candidate policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedTicket {
    device_id: DeviceId,
    public_key: DevicePublicKey,
    nonce: [u8; 16],
    candidates: Vec<Candidate>,
    expires_at: u64,
}

impl VerifiedTicket {
    /// Authenticated device identifier.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Authenticated device public key.
    pub fn public_key(&self) -> DevicePublicKey {
        self.public_key
    }

    /// Random ticket nonce, also mixed into hole-punch cookies.
    pub fn nonce(&self) -> [u8; 16] {
        self.nonce
    }

    /// Validated candidates, highest priority first.
    pub fn candidates(&self) -> &[Candidate] {
        &self.candidates
    }

    /// Expiry as Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }
}

impl Ticket {
    /// Create and sign a ticket.
    ///
    /// `nonce` is caller-supplied and is the ticket's replay-cache identity
    /// together with the issuing device id. It must be unpredictable and
    /// unique per issuer: never reuse a nonce for another ticket. Prefer
    /// filling it from the OS CSPRNG.
    pub fn issue(
        key: &DeviceKey,
        candidates: Vec<Candidate>,
        nonce: [u8; 16],
        issued_at: u64,
        ttl: Duration,
        policy: &CandidatePolicy,
    ) -> Result<Self, TicketError> {
        Self::issue_with_signer(key, candidates, nonce, issued_at, ttl, policy)
    }

    /// Create and sign a ticket with any [`DeviceSigner`].
    ///
    /// This is the shared-identity form: several nodes or a connection manager
    /// can sign tickets with one in-process or hardware-backed signer. The
    /// nonce rules of [`Ticket::issue`] are unchanged.
    pub fn issue_with_signer(
        signer: &dyn DeviceSigner,
        candidates: Vec<Candidate>,
        nonce: [u8; 16],
        issued_at: u64,
        ttl: Duration,
        policy: &CandidatePolicy,
    ) -> Result<Self, TicketError> {
        policy.validate()?;
        if ttl.is_zero() || ttl > MAX_TICKET_TTL {
            return Err(TicketError::BadTtl(ttl));
        }
        if candidates.is_empty() {
            return Err(TicketError::NoCandidates);
        }
        if candidates.len() > policy.max_candidates {
            return Err(TicketError::TooManyCandidates {
                got: candidates.len(),
                limit: policy.max_candidates,
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        for candidate in &candidates {
            candidate.validate(policy)?;
            if !seen.insert(candidate.addr) {
                return Err(TicketError::Candidate(
                    crate::candidate::CandidateError::Duplicate(candidate.addr),
                ));
            }
        }
        let expires_at = issued_at
            .checked_add(ttl.as_secs())
            .ok_or(TicketError::TimeOverflow)?;
        let body = TicketBody {
            version: TICKET_VERSION,
            device_public_key: signer.public_key(),
            nonce,
            issued_at,
            expires_at,
            candidates,
        };
        let signature = signer.sign(&signing_input(&body)?)?;
        Ok(Self { body, signature })
    }

    /// Verify signature, lifetime and candidates.
    pub fn verify(
        &self,
        policy: &CandidatePolicy,
        now: u64,
    ) -> Result<VerifiedTicket, TicketError> {
        policy.validate()?;
        if self.body.version != TICKET_VERSION {
            return Err(TicketError::UnsupportedVersion(self.body.version));
        }
        if self.body.expires_at < self.body.issued_at {
            return Err(TicketError::ExpiryBeforeIssue);
        }
        if self.body.expires_at - self.body.issued_at > MAX_TICKET_TTL.as_secs() {
            return Err(TicketError::TtlTooLong);
        }
        if self.body.issued_at > now.saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err(TicketError::IssuedInFuture {
                issued_at: self.body.issued_at,
                now,
            });
        }
        if now > self.body.expires_at {
            return Err(TicketError::Expired {
                expires_at: self.body.expires_at,
                now,
            });
        }
        if self.body.candidates.is_empty() {
            return Err(TicketError::NoCandidates);
        }
        // Authenticate the body before trusting any field for policy work.
        self.body
            .device_public_key
            .verify(&signing_input(&self.body)?, &self.signature)?;
        if self.body.candidates.len() > policy.max_candidates {
            return Err(TicketError::TooManyCandidates {
                got: self.body.candidates.len(),
                limit: policy.max_candidates,
            });
        }
        let mut seen = std::collections::BTreeSet::new();
        for candidate in &self.body.candidates {
            candidate.validate(policy)?;
            if !seen.insert(candidate.addr) {
                return Err(TicketError::Candidate(
                    crate::candidate::CandidateError::Duplicate(candidate.addr),
                ));
            }
        }
        let mut candidates = self.body.candidates.clone();
        candidates.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.addr.cmp(&b.addr)));
        Ok(VerifiedTicket {
            device_id: self.body.device_public_key.device_id(),
            public_key: self.body.device_public_key,
            nonce: self.body.nonce,
            candidates,
            expires_at: self.body.expires_at,
        })
    }

    /// Textual form: `vecspear1:` followed by unpadded base64url CBOR.
    pub fn encode(&self) -> Result<String, TicketError> {
        let envelope = TicketEnvelope {
            body: self.body.clone(),
            signature: self.signature,
        };
        let mut bytes = Vec::new();
        ciborium::into_writer(&envelope, &mut bytes)
            .map_err(|e| TicketError::Encode(e.to_string()))?;
        let encoded = URL_SAFE_NO_PAD.encode(bytes);
        if encoded.len() + TICKET_PREFIX.len() > MAX_TICKET_CHARS {
            return Err(TicketError::TooLong);
        }
        Ok(format!("{TICKET_PREFIX}{encoded}"))
    }

    /// Parse a textual ticket. Signature verification happens in [`Self::verify`].
    pub fn decode(text: &str) -> Result<Self, TicketError> {
        if text.len() > MAX_TICKET_CHARS {
            return Err(TicketError::TooLong);
        }
        let Some(rest) = text.strip_prefix(TICKET_PREFIX) else {
            return Err(TicketError::MissingPrefix);
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(rest)
            .map_err(|e| TicketError::Base64(e.to_string()))?;
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let envelope: TicketEnvelope = ciborium::from_reader(&mut cursor)
            .map_err(|e| TicketError::Malformed(e.to_string()))?;
        if cursor.position() as usize != bytes.len() {
            return Err(TicketError::TrailingBytes(
                bytes.len() - cursor.position() as usize,
            ));
        }
        Ok(Self {
            body: envelope.body,
            signature: envelope.signature,
        })
    }

    /// Public key claimed by the ticket. Only meaningful after [`Self::verify`].
    pub fn claimed_public_key(&self) -> DevicePublicKey {
        self.body.device_public_key
    }
}

fn signing_input(body: &TicketBody) -> Result<Vec<u8>, TicketError> {
    let mut out = Vec::with_capacity(256);
    out.extend_from_slice(TICKET_SIGNING_DOMAIN);
    out.push(0);
    ciborium::into_writer(body, &mut out).map_err(|e| TicketError::Encode(e.to_string()))?;
    Ok(out)
}

/// Ticket issuing, parsing and verification failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TicketError {
    /// Candidate validation failed.
    #[error(transparent)]
    Candidate(#[from] crate::candidate::CandidateError),
    /// Signature verification failed.
    #[error(transparent)]
    Identity(#[from] vecspear_identity::IdParseError),
    /// The device signer could not sign the ticket.
    #[error(transparent)]
    Signer(#[from] vecspear_identity::signer::SignerError),
    /// Ticket has no candidates.
    #[error("ticket has no candidates")]
    NoCandidates,
    /// Candidate count exceeds the policy.
    #[error("ticket carries {got} candidates, limit is {limit}")]
    TooManyCandidates {
        /// Actual count.
        got: usize,
        /// Policy limit.
        limit: usize,
    },
    /// Unsupported ticket version.
    #[error("unsupported ticket version {0}")]
    UnsupportedVersion(u16),
    /// Expiry precedes issue time.
    #[error("ticket expiry precedes issue time")]
    ExpiryBeforeIssue,
    /// Lifetime exceeds the maximum.
    #[error("ticket lifetime exceeds the maximum")]
    TtlTooLong,
    /// Requested TTL is zero or too large.
    #[error("invalid ticket ttl {0:?}")]
    BadTtl(Duration),
    /// Ticket has expired.
    #[error("ticket expired at {expires_at}, current time {now}")]
    Expired {
        /// Expiry seconds.
        expires_at: u64,
        /// Current seconds.
        now: u64,
    },
    /// Ticket was issued too far in the future.
    #[error("ticket issued at {issued_at}, current time {now}")]
    IssuedInFuture {
        /// Issue seconds.
        issued_at: u64,
        /// Current seconds.
        now: u64,
    },
    /// Time arithmetic overflow.
    #[error("ticket time overflow")]
    TimeOverflow,
    /// Ticket text exceeds the size limit.
    #[error("ticket text too long")]
    TooLong,
    /// Prefix missing.
    #[error("ticket does not start with vecspear1:")]
    MissingPrefix,
    /// Base64 decoding failed.
    #[error("ticket base64 invalid: {0}")]
    Base64(String),
    /// CBOR decoding failed.
    #[error("ticket encoding invalid: {0}")]
    Malformed(String),
    /// Extra bytes after the CBOR envelope.
    #[error("ticket has {0} trailing bytes")]
    TrailingBytes(usize),
    /// Encoding failed.
    #[error("ticket encoding failed: {0}")]
    Encode(String),
}

/// Current Unix time in seconds.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Bearer-ticket replay policy
// ---------------------------------------------------------------------------

/// Default number of tickets a [`TicketReplayCache`] tracks.
pub const DEFAULT_REPLAY_CAPACITY: usize = 1024;
/// Default number of simultaneous attempts allowed per ticket.
pub const DEFAULT_MAX_IN_FLIGHT: u32 = 4;

/// Bounds for a [`TicketReplayCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplayConfig {
    /// Maximum number of tracked tickets.
    pub capacity: usize,
    /// Maximum simultaneous in-flight attempts per ticket.
    pub max_in_flight: u32,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            capacity: DEFAULT_REPLAY_CAPACITY,
            max_in_flight: DEFAULT_MAX_IN_FLIGHT,
        }
    }
}

impl ReplayConfig {
    /// Reject unusable bounds.
    pub fn validate(&self) -> Result<(), ReplayError> {
        if self.capacity == 0 || self.max_in_flight == 0 {
            return Err(ReplayError::BadConfig);
        }
        Ok(())
    }
}

/// Stable identifier of one pairing ticket: issuing device plus ticket nonce.
///
/// Both values are public ticket fields. Using them keeps the key stable
/// across re-encoding of the same ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TicketReplayKey {
    device_id: DeviceId,
    nonce: [u8; 16],
}

impl TicketReplayKey {
    /// Build a key from an already verified ticket.
    pub fn from_verified(ticket: &VerifiedTicket) -> Self {
        Self {
            device_id: ticket.device_id,
            nonce: ticket.nonce,
        }
    }

    /// Issuing device.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Ticket nonce.
    pub fn nonce(&self) -> [u8; 16] {
        self.nonce
    }
}

/// Monotonic counters plus current gauges of a [`TicketReplayCache`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReplayMetrics {
    /// Attempts admitted.
    pub begins: u64,
    /// Attempts admitted while another attempt for the same ticket was in
    /// flight (legitimate simultaneous pairing).
    pub concurrent_begins: u64,
    /// Attempts rejected because the ticket already completed successfully.
    pub replayed: u64,
    /// Attempts rejected because too many attempts were in flight.
    pub too_many_in_flight: u64,
    /// Attempts rejected because the cache was full.
    pub capacity_rejections: u64,
    /// Attempts rejected because the ticket had expired.
    pub expired_rejections: u64,
    /// Attempts committed as successful.
    pub commits: u64,
    /// Attempts released after failure.
    pub aborts: u64,
    /// Entries dropped because their ticket expired.
    pub expired_evictions: u64,
    /// Attempts rejected because the caller's clock was behind the cache
    /// watermark (a rollback after entries were purged).
    pub clock_rollbacks: u64,
    /// Tickets tracked right now (gauge).
    pub tracked_tickets: usize,
    /// Attempts in flight right now (gauge).
    pub in_flight: u32,
}

/// Replay policy failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ReplayError {
    /// Invalid cache bounds.
    #[error("invalid replay cache configuration")]
    BadConfig,
    /// The ticket is past its expiry.
    #[error("ticket expired at {expires_at}, current time {now}")]
    Expired {
        /// Expiry seconds.
        expires_at: u64,
        /// Current seconds.
        now: u64,
    },
    /// The caller's clock is earlier than a time this cache already observed.
    ///
    /// This is the fail-closed answer to a clock rollback: an entry purged at
    /// the later time must not be re-admitted at the earlier one.
    #[error("clock moved backwards: now {now}, cache watermark {watermark}")]
    ClockRollback {
        /// The caller's current time.
        now: u64,
        /// The highest time this cache has observed.
        watermark: u64,
    },
    /// The ticket was already used successfully.
    #[error("ticket was already used successfully")]
    Replayed,
    /// Too many simultaneous attempts for one ticket.
    #[error("ticket has {in_flight} attempts in flight, limit is {limit}")]
    TooManyInFlight {
        /// Attempts currently in flight.
        in_flight: u32,
        /// Configured limit.
        limit: u32,
    },
    /// The cache cannot track another ticket without evicting a live entry.
    #[error("replay cache is full ({capacity} entries)")]
    CapacityReached {
        /// Configured capacity.
        capacity: usize,
    },
}

#[derive(Debug, Clone, Copy)]
struct ReplayEntry {
    in_flight: u32,
    committed: bool,
    expires_at: u64,
}

#[derive(Debug)]
struct ReplayInner {
    entries: HashMap<TicketReplayKey, ReplayEntry>,
    /// Highest `now` ever passed to this cache. Purges never move it backwards,
    /// so a clock rollback cannot resurrect an evicted entry.
    watermark: u64,
    metrics: ReplayMetrics,
}

impl ReplayInner {
    /// Drop entries whose ticket expired and that have no attempt in flight.
    ///
    /// An in-flight attempt is kept until it commits or aborts so its guard
    /// always finds its entry. `now` is clamped to the watermark: a caller
    /// clock that jumped back cannot evict at a lower time than one already
    /// observed.
    fn purge_expired(&mut self, now: u64) -> usize {
        let now = now.max(self.watermark);
        self.watermark = now;
        let before = self.entries.len();
        self.entries
            .retain(|_, entry| entry.in_flight > 0 || entry.expires_at >= now);
        let removed = before - self.entries.len();
        self.metrics.expired_evictions = self
            .metrics
            .expired_evictions
            .saturating_add(removed as u64);
        removed
    }
}

/// Bounded, TTL-scoped replay policy for bearer pairing tickets.
///
/// Semantics:
///
/// - [`Self::begin`] admits an attempt. Several attempts may be in flight for
///   one ticket (up to [`ReplayConfig::max_in_flight`]), so two peers pairing
///   at the same time are not broken by each other.
/// - [`TicketAttempt::commit`] marks the ticket consumed after a successful
///   pairing. Later attempts are rejected with [`ReplayError::Replayed`]
///   until the ticket expires.
/// - [`TicketAttempt::abort`] releases the attempt after a failure, so the
///   peer can retry immediately. Dropping an unfinished attempt aborts it.
/// - Entries never outlive the ticket expiry. Expired entries are evicted on
///   the next operation.
/// - The cache remembers the highest time it has seen. A caller clock that
///   moves backwards is rejected ([`ReplayError::ClockRollback`]) instead of
///   reopening an evicted entry.
/// - At capacity the cache fails closed ([`ReplayError::CapacityReached`])
///   instead of evicting a committed entry, which would reopen a replay
///   window. Callers should treat that as backpressure.
///
/// Thread-safe: all state is behind one mutex.
#[derive(Debug)]
pub struct TicketReplayCache {
    config: ReplayConfig,
    inner: Mutex<ReplayInner>,
}

impl TicketReplayCache {
    /// Create a cache with explicit bounds.
    pub fn new(config: ReplayConfig) -> Result<Self, ReplayError> {
        config.validate()?;
        Ok(Self {
            config,
            inner: Mutex::new(ReplayInner {
                entries: HashMap::new(),
                watermark: 0,
                metrics: ReplayMetrics::default(),
            }),
        })
    }

    /// Create a cache with [`ReplayConfig::default`] bounds.
    pub fn with_defaults() -> Self {
        Self::new(ReplayConfig::default()).expect("default replay config is valid")
    }

    /// Effective bounds.
    pub fn config(&self) -> ReplayConfig {
        self.config
    }

    /// Admit one attempt to use `ticket`.
    ///
    /// The returned guard must be finished with [`TicketAttempt::commit`] or
    /// [`TicketAttempt::abort`].
    ///
    /// `now` must come from a trusted wall clock. The cache remembers the
    /// highest time it has seen: a later call with an earlier `now` (a clock
    /// rollback) is rejected with [`ReplayError::ClockRollback`] instead of
    /// reopening a window for an entry that was already evicted. The cache is
    /// still in-memory, so a restart forgets everything.
    pub fn begin(
        &self,
        ticket: &VerifiedTicket,
        now: u64,
    ) -> Result<TicketAttempt<'_>, ReplayError> {
        let key = TicketReplayKey::from_verified(ticket);
        let expires_at = ticket.expires_at;
        let mut inner = self.lock();
        if now > expires_at {
            inner.metrics.expired_rejections = inner.metrics.expired_rejections.saturating_add(1);
            return Err(ReplayError::Expired { expires_at, now });
        }
        if now < inner.watermark {
            // A rollback after a purge would otherwise let a consumed ticket
            // be admitted again. Fail closed until the clock catches up.
            inner.metrics.clock_rollbacks = inner.metrics.clock_rollbacks.saturating_add(1);
            return Err(ReplayError::ClockRollback {
                now,
                watermark: inner.watermark,
            });
        }
        inner.purge_expired(now);

        if let Some(existing) = inner.entries.get(&key).copied() {
            if existing.committed {
                inner.metrics.replayed = inner.metrics.replayed.saturating_add(1);
                return Err(ReplayError::Replayed);
            }
            if existing.in_flight >= self.config.max_in_flight {
                inner.metrics.too_many_in_flight =
                    inner.metrics.too_many_in_flight.saturating_add(1);
                return Err(ReplayError::TooManyInFlight {
                    in_flight: existing.in_flight,
                    limit: self.config.max_in_flight,
                });
            }
            if let Some(entry) = inner.entries.get_mut(&key) {
                entry.in_flight = entry.in_flight.saturating_add(1);
                entry.expires_at = entry.expires_at.max(expires_at);
            }
            inner.metrics.begins = inner.metrics.begins.saturating_add(1);
            if existing.in_flight > 0 {
                inner.metrics.concurrent_begins = inner.metrics.concurrent_begins.saturating_add(1);
            }
        } else {
            if inner.entries.len() >= self.config.capacity {
                inner.metrics.capacity_rejections =
                    inner.metrics.capacity_rejections.saturating_add(1);
                return Err(ReplayError::CapacityReached {
                    capacity: self.config.capacity,
                });
            }
            inner.entries.insert(
                key,
                ReplayEntry {
                    in_flight: 1,
                    committed: false,
                    expires_at,
                },
            );
            inner.metrics.begins = inner.metrics.begins.saturating_add(1);
        }
        Ok(TicketAttempt {
            cache: self,
            key,
            finished: false,
        })
    }

    /// Current counters and gauges.
    pub fn metrics(&self) -> ReplayMetrics {
        let inner = self.lock();
        let mut metrics = inner.metrics;
        metrics.tracked_tickets = inner.entries.len();
        metrics.in_flight = inner
            .entries
            .values()
            .fold(0u32, |sum, entry| sum.saturating_add(entry.in_flight));
        metrics
    }

    /// Evict entries whose ticket expired. Returns the number evicted.
    ///
    /// `now` is clamped to the cache watermark (the highest time it has
    /// already observed), so a future `now` cannot evict a committed entry and
    /// a later [`Self::begin`] with an earlier `now` cannot admit a replay.
    /// Passing a far-future `now` still advances the watermark: begins then
    /// fail closed with [`ReplayError::ClockRollback`] until the clock catches
    /// up. Callers must pass the same trusted clock used for `begin`.
    pub fn purge_expired(&self, now: u64) -> usize {
        self.lock().purge_expired(now)
    }

    fn commit(&self, key: TicketReplayKey) {
        let mut inner = self.lock();
        inner.metrics.commits = inner.metrics.commits.saturating_add(1);
        if let Some(entry) = inner.entries.get_mut(&key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            entry.committed = true;
        }
    }

    fn abort(&self, key: TicketReplayKey) {
        let mut inner = self.lock();
        inner.metrics.aborts = inner.metrics.aborts.saturating_add(1);
        let remove = if let Some(entry) = inner.entries.get_mut(&key) {
            entry.in_flight = entry.in_flight.saturating_sub(1);
            !entry.committed && entry.in_flight == 0
        } else {
            false
        };
        if remove {
            inner.entries.remove(&key);
        }
    }

    fn lock(&self) -> MutexGuard<'_, ReplayInner> {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// One admitted attempt to use a ticket.
///
/// Finish it explicitly. Dropping it unfinished counts as an abort, so a
/// cancelled task never leaks a slot.
#[must_use = "an admitted attempt must be committed or aborted; dropping it aborts"]
#[derive(Debug)]
pub struct TicketAttempt<'a> {
    cache: &'a TicketReplayCache,
    key: TicketReplayKey,
    finished: bool,
}

impl TicketAttempt<'_> {
    /// The pairing succeeded: consume the ticket until it expires.
    pub fn commit(mut self) {
        self.finished = true;
        self.cache.commit(self.key);
    }

    /// The pairing failed: release the ticket so the peer can retry.
    pub fn abort(mut self) {
        self.finished = true;
        self.cache.abort(self.key);
    }
}

impl Drop for TicketAttempt<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.cache.abort(self.key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn key() -> DeviceKey {
        DeviceKey::from_seed(&[3u8; 32])
    }

    fn candidate() -> Candidate {
        Candidate::host(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            5555,
        ))
    }

    fn ticket(now: u64) -> Ticket {
        Ticket::issue(
            &key(),
            vec![candidate()],
            [1u8; 16],
            now,
            Duration::from_secs(60),
            &CandidatePolicy::default(),
        )
        .unwrap()
    }

    #[test]
    fn encode_decode_verify_roundtrip() {
        let now = 1_000_000;
        let original = ticket(now);
        let text = original.encode().unwrap();
        assert!(text.starts_with(TICKET_PREFIX));
        let decoded = Ticket::decode(&text).unwrap();
        assert_eq!(decoded, original);
        let verified = decoded
            .verify(&CandidatePolicy::default(), now + 1)
            .unwrap();
        assert_eq!(verified.device_id, key().device_id());
        assert_eq!(verified.candidates, vec![candidate()]);
        assert_eq!(verified.nonce, [1u8; 16]);
    }

    #[test]
    fn tampered_ticket_rejected() {
        let now = 1_000_000;
        let original = ticket(now);
        let mut envelope: TicketEnvelope = {
            let text = original.encode().unwrap();
            let bytes = URL_SAFE_NO_PAD
                .decode(text.strip_prefix(TICKET_PREFIX).unwrap())
                .unwrap();
            ciborium::from_reader(bytes.as_slice()).unwrap()
        };
        envelope.body.candidates[0].addr.set_port(6666);
        let mut bytes = Vec::new();
        ciborium::into_writer(&envelope, &mut bytes).unwrap();
        let text = format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
        let tampered = Ticket::decode(&text).unwrap();
        assert!(matches!(
            tampered.verify(&CandidatePolicy::default(), now),
            Err(TicketError::Identity(_))
        ));
    }

    #[test]
    fn expired_ticket_rejected() {
        let now = 1_000_000;
        let t = ticket(now);
        assert!(matches!(
            t.verify(&CandidatePolicy::default(), now + 61),
            Err(TicketError::Expired { .. })
        ));
    }

    #[test]
    fn future_ticket_rejected_beyond_skew() {
        let now = 1_000_000;
        let t = ticket(now + MAX_CLOCK_SKEW_SECS + 1);
        assert!(matches!(
            t.verify(&CandidatePolicy::default(), now),
            Err(TicketError::IssuedInFuture { .. })
        ));
    }

    #[test]
    fn loopback_requires_policy_on_verify() {
        let now = 1_000_000;
        let t = Ticket::issue(
            &key(),
            vec![Candidate::host(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                7777,
            ))],
            [2u8; 16],
            now,
            Duration::from_secs(60),
            &CandidatePolicy::loopback_for_tests(),
        )
        .unwrap();
        assert!(matches!(
            t.verify(&CandidatePolicy::default(), now),
            Err(TicketError::Candidate(_))
        ));
        t.verify(&CandidatePolicy::loopback_for_tests(), now)
            .unwrap();
    }

    #[test]
    fn duplicate_candidates_rejected() {
        let now = 1_000_000;
        let err = Ticket::issue(
            &key(),
            vec![candidate(), candidate()],
            [1u8; 16],
            now,
            Duration::from_secs(60),
            &CandidatePolicy::default(),
        )
        .unwrap_err();
        assert!(matches!(err, TicketError::Candidate(_)));
    }

    #[test]
    fn ttl_bounds_enforced() {
        assert!(matches!(
            Ticket::issue(
                &key(),
                vec![candidate()],
                [1u8; 16],
                0,
                Duration::ZERO,
                &CandidatePolicy::default()
            ),
            Err(TicketError::BadTtl(_))
        ));
        assert!(matches!(
            Ticket::issue(
                &key(),
                vec![candidate()],
                [1u8; 16],
                0,
                MAX_TICKET_TTL + Duration::from_secs(1),
                &CandidatePolicy::default()
            ),
            Err(TicketError::BadTtl(_))
        ));
    }

    #[test]
    fn malformed_text_rejected() {
        assert_eq!(
            Ticket::decode("nope").unwrap_err(),
            TicketError::MissingPrefix
        );
        assert!(matches!(
            Ticket::decode("vecspear1:!!!!").unwrap_err(),
            TicketError::Base64(_)
        ));
        assert!(matches!(
            Ticket::decode("vecspear1:AAAA").unwrap_err(),
            TicketError::Malformed(_)
        ));
    }

    #[test]
    fn unsupported_version_rejected() {
        let now = 1_000_000;
        let mut t = ticket(now);
        t.body.version = 99;
        assert!(matches!(
            t.verify(&CandidatePolicy::default(), now),
            Err(TicketError::UnsupportedVersion(99))
        ));
    }

    #[test]
    fn crafted_lifetime_fields_rejected() {
        let now = 1_000_000;
        let policy = CandidatePolicy::default();
        let mut too_long = ticket(now);
        too_long.body.expires_at = too_long.body.issued_at + MAX_TICKET_TTL.as_secs() + 1;
        assert!(matches!(
            too_long.verify(&policy, now),
            Err(TicketError::TtlTooLong)
        ));
        let mut backwards = ticket(now);
        backwards.body.expires_at = backwards.body.issued_at - 1;
        assert!(matches!(
            backwards.verify(&policy, now),
            Err(TicketError::ExpiryBeforeIssue)
        ));
    }

    #[test]
    fn signature_covers_every_body_field() {
        let now = 1_000_000;
        let policy = CandidatePolicy::default();
        let original = ticket(now);
        let other_key = DeviceKey::from_seed(&[4u8; 32]);
        let mut cases = Vec::new();
        let mut body = original.body.clone();
        body.nonce[0] ^= 1;
        cases.push(("nonce", body));
        let mut body = original.body.clone();
        body.expires_at -= 1;
        cases.push(("expires_at", body));
        let mut body = original.body.clone();
        body.candidates[0].priority ^= 1;
        cases.push(("candidate priority", body));
        let mut body = original.body.clone();
        body.device_public_key = other_key.public_key();
        cases.push(("device key", body));
        for (label, body) in cases {
            let forged = Ticket {
                body,
                signature: original.signature,
            };
            let err = forged.verify(&policy, now).unwrap_err();
            assert!(
                matches!(err, TicketError::Identity(_)),
                "{label} was not covered by the signature: {err:?}"
            );
        }
    }

    #[test]
    fn trailing_bytes_after_envelope_rejected() {
        let t = ticket(1_000_000);
        let text = t.encode().unwrap();
        let mut bytes = URL_SAFE_NO_PAD
            .decode(text.strip_prefix(TICKET_PREFIX).unwrap())
            .unwrap();
        bytes.push(0);
        let text = format!("{TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes));
        assert!(matches!(
            Ticket::decode(&text),
            Err(TicketError::TrailingBytes(1))
        ));
    }

    #[test]
    fn candidate_limit_enforced_on_issue_and_verify() {
        let now = 1_000_000;
        let tight = CandidatePolicy {
            max_candidates: 1,
            ..CandidatePolicy::default()
        };
        let two = vec![
            candidate(),
            Candidate::host("192.168.1.21:4322".parse().unwrap()),
        ];
        assert!(matches!(
            Ticket::issue(
                &key(),
                two.clone(),
                [1u8; 16],
                now,
                Duration::from_secs(60),
                &tight
            ),
            Err(TicketError::TooManyCandidates { got: 2, limit: 1 })
        ));
        let t = Ticket::issue(
            &key(),
            two,
            [1u8; 16],
            now,
            Duration::from_secs(60),
            &CandidatePolicy::default(),
        )
        .unwrap();
        assert!(matches!(
            t.verify(&tight, now),
            Err(TicketError::TooManyCandidates { got: 2, limit: 1 })
        ));
    }

    #[test]
    fn oversized_ticket_text_rejected() {
        let text = format!("{}{}", TICKET_PREFIX, "A".repeat(MAX_TICKET_CHARS));
        assert!(matches!(Ticket::decode(&text), Err(TicketError::TooLong)));
    }
}

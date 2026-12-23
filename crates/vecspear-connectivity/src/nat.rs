//! NAT behavior discovery from bounded STUN observations.
//!
//! The module follows the spirit of RFC 5780: it observes how a NAT allocates
//! mappings and, when the STUN server supports `CHANGE-REQUEST` and
//! `OTHER-ADDRESS`, how it filters inbound datagrams. It is deliberately
//! conservative:
//!
//! - A NAT profile describes observations at one point in time. It is never a
//!   promise that a peer can connect, and it is never used to invent port
//!   predictions or to probe aggressively.
//! - A server that ignores `CHANGE-REQUEST` is reported as
//!   [`ServerCapability::ChangeRequest`] unsupported, not as a filtering
//!   result.
//! - When every change test times out, the result is inconclusive rather than
//!   "address-and-port-dependent": a silent or dropping server cannot be
//!   distinguished from a filtering NAT without more evidence.
//! - `MESSAGE-INTEGRITY` presence is reported, but never treated as verified.
//!   VecSpear has no STUN credentials and does not implement HMAC-SHA1.
//!
//! Every request is bounded by [`MAX_STUN_SERVERS`], [`MAX_DISCOVERY_TESTS`],
//! [`MAX_ATTEMPTS_PER_TEST`] and a minimum request interval. Discovery holds no
//! lock across an await point, so dropping the future is cancellation-safe.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::time::{timeout, Instant as TokioInstant};

use crate::stun::{
    build_binding_request_with_change, parse_binding_response_full, BindingResponse, ChangeRequest,
};

/// Maximum number of configured STUN servers.
pub const MAX_STUN_SERVERS: usize = 8;
/// Maximum number of logical STUN tests per discovery run.
pub const MAX_DISCOVERY_TESTS: u8 = 16;
/// Maximum attempts for one logical test.
pub const MAX_ATTEMPTS_PER_TEST: u8 = 3;
/// Maximum cached profiles.
pub const MAX_CACHE_ENTRIES: usize = 8;
/// Maximum accepted request timeout.
pub const MAX_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum accepted minimum interval between requests.
pub const MAX_MIN_REQUEST_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum accepted cache TTL.
pub const MAX_CACHE_TTL: Duration = Duration::from_secs(3600);
/// Maximum binding-lifetime observation window.
pub const MAX_LIFETIME_PROBE: Duration = Duration::from_secs(60);
/// Minimum binding-lifetime probe interval.
pub const MIN_LIFETIME_INTERVAL: Duration = Duration::from_millis(10);
/// Maximum binding-lifetime probe interval.
pub const MAX_LIFETIME_INTERVAL: Duration = Duration::from_secs(10);
/// Maximum binding-lifetime probes.
pub const MAX_LIFETIME_PROBES: u8 = 16;

/// Receive buffer: a STUN response larger than this is discarded by the OS.
const RECV_BUFFER: usize = 1500;
/// Maximum distinct server addresses queried in one run (configured plus
/// `OTHER-ADDRESS` targets).
const MAX_OBSERVATIONS: usize = MAX_STUN_SERVERS + 4;

/// How a NAT allocates external mappings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum NatMapping {
    /// One mapping is reused for every destination.
    EndpointIndependent,
    /// The mapping depends on the destination IP.
    AddressDependent,
    /// The mapping depends on the destination IP and port.
    AddressAndPortDependent,
}

impl NatMapping {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "endpoint-independent",
            Self::AddressDependent => "address-dependent",
            Self::AddressAndPortDependent => "address-and-port-dependent",
        }
    }
}

/// How a NAT filters unsolicited inbound datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum NatFiltering {
    /// Any source may send once a mapping exists.
    EndpointIndependent,
    /// Only the same source IP may send.
    AddressDependent,
    /// Only the same source IP and port may send.
    AddressAndPortDependent,
}

impl NatFiltering {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EndpointIndependent => "endpoint-independent",
            Self::AddressDependent => "address-dependent",
            Self::AddressAndPortDependent => "address-and-port-dependent",
        }
    }
}

/// A named STUN capability needed by one behavior test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerCapability {
    /// `CHANGE-REQUEST` is ignored or rejected.
    ChangeRequest,
    /// No usable `OTHER-ADDRESS` was advertised.
    OtherAddress,
    /// `MESSAGE-INTEGRITY` cannot be verified without credentials and an
    /// HMAC-SHA1 implementation.
    MessageIntegrityCredentials,
}

impl ServerCapability {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChangeRequest => "change-request",
            Self::OtherAddress => "other-address",
            Self::MessageIntegrityCredentials => "message-integrity-credentials",
        }
    }
}

/// Why an observation could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InconclusiveReason {
    /// Too few distinct servers answered.
    InsufficientObservations,
    /// Observations contradict each other (for example a NAT pool).
    ConflictingObservations,
    /// A change test timed out, so filtering could not be distinguished from
    /// a server that silently drops `CHANGE-REQUEST`.
    ChangeRequestUnverified,
    /// The mapping changed between observations.
    MappingChanged,
}

impl InconclusiveReason {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InsufficientObservations => "insufficient-observations",
            Self::ConflictingObservations => "conflicting-observations",
            Self::ChangeRequestUnverified => "change-request-unverified",
            Self::MappingChanged => "mapping-changed",
        }
    }
}

/// Why a behavior was not requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnknownReason {
    /// The caller disabled the test.
    NotRequested,
}

impl UnknownReason {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotRequested => "not-requested",
        }
    }
}

/// Typed outcome of one behavior observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation<T> {
    /// The behavior was measured.
    Known(T),
    /// The test was not requested.
    Unknown(UnknownReason),
    /// The test ran but could not decide.
    Inconclusive(InconclusiveReason),
    /// The STUN server does not support what the test needs.
    Unsupported(ServerCapability),
    /// The network probe failed.
    Failed(NatProbeFailure),
}

impl<T> Observation<T> {
    /// Stable state label: `known`, `unknown`, `inconclusive`, `unsupported` or
    /// `failed`.
    pub fn state_label(&self) -> &'static str {
        match self {
            Self::Known(_) => "known",
            Self::Unknown(_) => "unknown",
            Self::Inconclusive(_) => "inconclusive",
            Self::Unsupported(_) => "unsupported",
            Self::Failed(_) => "failed",
        }
    }

    /// The measured value, if any.
    pub fn known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            _ => None,
        }
    }
}

/// Typed failure of one STUN probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NatProbeFailure {
    /// No valid response before the deadline.
    #[error("stun probe timed out")]
    Timeout,
    /// UDP send or receive failed.
    #[error("stun probe io error: {0:?}")]
    Io(std::io::ErrorKind),
    /// A response arrived but did not parse.
    #[error("stun probe returned a malformed response")]
    MalformedResponse,
    /// A response came from an address the probe did not contact.
    #[error("stun probe response came from an unexpected source")]
    WrongSource,
    /// The target address family does not fit the socket.
    #[error("stun probe address family does not fit the socket")]
    AddressFamilyMismatch,
}

impl NatProbeFailure {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Io(_) => "io",
            Self::MalformedResponse => "malformed-response",
            Self::WrongSource => "wrong-source",
            Self::AddressFamilyMismatch => "address-family-mismatch",
        }
    }
}

/// Binding lifetime observation.
///
/// This is a lower bound, not the NAT's configured lifetime: a stable mapping
/// through the observation window only proves it lived that long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BindingLifetime {
    /// Successful probes after the baseline.
    pub probes: u8,
    /// Time the mapping was observed to stay stable.
    pub stable_for: Duration,
    /// Time after which the mapping had changed, when it did.
    pub changed_after: Option<Duration>,
}

/// Bounded lifetime probe settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LifetimeProbe {
    /// Observation window. A probe attempt may overrun it by at most
    /// `max_attempts * request_timeout`.
    pub max_duration: Duration,
    /// Delay between probes.
    pub interval: Duration,
}

/// One NAT behavior discovery configuration.
#[derive(Debug, Clone)]
pub struct NatDiscoveryConfig {
    /// STUN servers. At least one, at most [`MAX_STUN_SERVERS`].
    ///
    /// Servers whose address family differs from the probing socket are not
    /// queried; if none fits, discovery returns
    /// [`NatProbeFailure::AddressFamilyMismatch`].
    pub servers: Vec<SocketAddr>,
    /// Wait for one response.
    pub request_timeout: Duration,
    /// Attempts per logical test, including the first.
    pub max_attempts_per_test: u8,
    /// Minimum delay between outgoing requests.
    pub min_request_interval: Duration,
    /// How long a successful profile is cached.
    pub cache_ttl: Duration,
    /// Run filtering tests. They need `CHANGE-REQUEST` and `OTHER-ADDRESS`.
    pub filtering: bool,
    /// Optional binding-lifetime observation. Off by default.
    pub lifetime: Option<LifetimeProbe>,
}

impl Default for NatDiscoveryConfig {
    fn default() -> Self {
        Self {
            servers: Vec::new(),
            request_timeout: Duration::from_secs(2),
            max_attempts_per_test: 2,
            min_request_interval: Duration::from_millis(50),
            cache_ttl: Duration::from_secs(600),
            filtering: true,
            lifetime: None,
        }
    }
}

impl NatDiscoveryConfig {
    /// Configuration with default bounds for `servers`.
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Self {
            servers,
            ..Self::default()
        }
    }

    /// Reject unusable or unbounded settings.
    pub fn validate(&self) -> Result<(), NatDiscoveryError> {
        if self.servers.is_empty() {
            return Err(NatDiscoveryError::BadConfig("no stun servers"));
        }
        if self.servers.len() > MAX_STUN_SERVERS {
            return Err(NatDiscoveryError::BadConfig("too many stun servers"));
        }
        for server in &self.servers {
            if !usable_unicast(*server) {
                return Err(NatDiscoveryError::BadConfig(
                    "stun server is not a usable unicast address",
                ));
            }
        }
        if self.request_timeout.is_zero() || self.request_timeout > MAX_REQUEST_TIMEOUT {
            return Err(NatDiscoveryError::BadConfig(
                "request timeout out of bounds",
            ));
        }
        if self.max_attempts_per_test == 0 || self.max_attempts_per_test > MAX_ATTEMPTS_PER_TEST {
            return Err(NatDiscoveryError::BadConfig(
                "attempts per test out of bounds",
            ));
        }
        if self.min_request_interval > MAX_MIN_REQUEST_INTERVAL {
            return Err(NatDiscoveryError::BadConfig(
                "minimum request interval out of bounds",
            ));
        }
        if self.cache_ttl.is_zero() || self.cache_ttl > MAX_CACHE_TTL {
            return Err(NatDiscoveryError::BadConfig("cache ttl out of bounds"));
        }
        if let Some(lifetime) = self.lifetime {
            if lifetime.interval < MIN_LIFETIME_INTERVAL
                || lifetime.interval > MAX_LIFETIME_INTERVAL
            {
                return Err(NatDiscoveryError::BadConfig(
                    "lifetime interval out of bounds",
                ));
            }
            if lifetime.max_duration < lifetime.interval
                || lifetime.max_duration > MAX_LIFETIME_PROBE
            {
                return Err(NatDiscoveryError::BadConfig(
                    "lifetime duration out of bounds",
                ));
            }
        }
        Ok(())
    }
}

/// Discovery setup or total failure.
#[derive(Debug, thiserror::Error)]
pub enum NatDiscoveryError {
    /// The configuration is unusable or unbounded.
    #[error("invalid nat discovery configuration: {0}")]
    BadConfig(&'static str),
    /// The local socket could not be inspected.
    #[error("nat discovery socket error: {0}")]
    Socket(#[from] std::io::Error),
    /// No STUN server answered.
    #[error("no stun server answered ({attempts} attempts, last failure: {last_failure})")]
    NoServerAnswered {
        /// Logical tests attempted.
        attempts: u32,
        /// Last probe failure.
        last_failure: NatProbeFailure,
    },
}

/// How much confidence the profile deserves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Confidence {
    /// Both mapping and filtering were measured, or mapping was measured from
    /// multiple server IPs.
    High,
    /// Mapping was measured, but filtering was not.
    Medium,
    /// Neither behavior was measured.
    Low,
}

impl Confidence {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// What was observed about `MESSAGE-INTEGRITY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageIntegrity {
    /// No `MESSAGE-INTEGRITY` attribute was seen.
    NotPresent,
    /// At least one response had it, but it was not verified.
    PresentUnverified,
}

impl MessageIntegrity {
    /// Stable lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotPresent => "not-present",
            Self::PresentUnverified => "present-unverified",
        }
    }
}

/// A point-in-time NAT behavior profile.
///
/// It contains no IP addresses, no payload bytes and no key material. It is
/// descriptive evidence, not a reachability guarantee.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatProfile {
    /// Mapping allocation behavior.
    pub mapping: Observation<NatMapping>,
    /// Inbound filtering behavior.
    pub filtering: Observation<NatFiltering>,
    /// Mapping lifetime observation, when requested.
    pub lifetime: Observation<BindingLifetime>,
    /// `MESSAGE-INTEGRITY` presence.
    pub message_integrity: MessageIntegrity,
    /// Confidence in the profile.
    pub confidence: Confidence,
    /// Wall-clock observation time in Unix milliseconds.
    pub observed_at_unix_ms: u64,
    /// Configured server count.
    pub servers_configured: u8,
    /// Servers that answered at least once.
    pub servers_answered: u8,
    /// Whether a change-request response proved server support.
    pub change_request_supported: bool,
    /// Whether a usable `OTHER-ADDRESS` was advertised.
    pub other_address_available: bool,
}

impl NatProfile {
    /// Whether this profile says anything about mapping or filtering.
    pub fn has_known_behavior(&self) -> bool {
        self.mapping.known().is_some() || self.filtering.known().is_some()
    }
}

impl std::fmt::Display for NatProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn value<T: std::fmt::Debug>(observation: &Observation<T>) -> String {
            match observation {
                Observation::Known(v) => format!("known({v:?})"),
                Observation::Unknown(r) => format!("unknown({})", r.as_str()),
                Observation::Inconclusive(r) => format!("inconclusive({})", r.as_str()),
                Observation::Unsupported(c) => format!("unsupported({})", c.as_str()),
                Observation::Failed(e) => format!("failed({})", e.as_str()),
            }
        }
        write!(
            f,
            "nat profile: mapping={} filtering={} lifetime={} integrity={} confidence={} servers={}/{} change-request={} other-address={}",
            value(&self.mapping),
            value(&self.filtering),
            value(&self.lifetime),
            self.message_integrity.as_str(),
            self.confidence.as_str(),
            self.servers_answered,
            self.servers_configured,
            self.change_request_supported,
            self.other_address_available,
        )
    }
}

/// Bounded TTL cache of successful profiles.
#[derive(Debug)]
struct NatProfileCache {
    capacity: usize,
    ttl: Duration,
    entries: Vec<CacheEntry>,
}

#[derive(Debug)]
struct CacheEntry {
    key: Vec<SocketAddr>,
    profile: NatProfile,
    inserted: Instant,
}

impl NatProfileCache {
    fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity,
            ttl,
            entries: Vec::new(),
        }
    }

    fn get(&mut self, key: &[SocketAddr], now: Instant) -> Option<NatProfile> {
        self.entries
            .retain(|entry| now.saturating_duration_since(entry.inserted) < self.ttl);
        self.entries
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| entry.profile.clone())
    }

    fn insert(&mut self, key: Vec<SocketAddr>, profile: NatProfile, now: Instant) {
        self.entries.retain(|entry| entry.key != key);
        if self.entries.len() >= self.capacity {
            if let Some((oldest, _)) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.inserted)
            {
                self.entries.remove(oldest);
            }
        }
        self.entries.push(CacheEntry {
            key,
            profile,
            inserted: now,
        });
    }

    fn clear(&mut self) {
        self.entries.clear();
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Bounded NAT behavior discoverer with a TTL cache.
#[derive(Debug)]
pub struct NatDiscoverer {
    config: NatDiscoveryConfig,
    cache: Mutex<NatProfileCache>,
}

impl NatDiscoverer {
    /// Build a discoverer after validating `config`.
    pub fn new(config: NatDiscoveryConfig) -> Result<Self, NatDiscoveryError> {
        config.validate()?;
        let cache = NatProfileCache::new(MAX_CACHE_ENTRIES, config.cache_ttl);
        Ok(Self {
            config,
            cache: Mutex::new(cache),
        })
    }

    /// The validated configuration.
    pub fn config(&self) -> &NatDiscoveryConfig {
        &self.config
    }

    /// A fresh cached profile for the configured servers, if any.
    pub fn cached(&self) -> Option<NatProfile> {
        let key = cache_key(&self.config.servers);
        self.lock_cache().get(&key, Instant::now())
    }

    /// Number of cached profiles, including expired entries not yet evicted.
    pub fn cache_len(&self) -> usize {
        self.lock_cache().len()
    }

    /// Drop every cached profile.
    pub fn clear_cache(&self) {
        self.lock_cache().clear();
    }

    /// Observe NAT behavior over `socket`.
    ///
    /// A cached profile is returned without network traffic while it is fresh.
    /// Otherwise at least one server must answer; a profile is returned even
    /// when mapping or filtering stay inconclusive. Dropping the future is
    /// safe: no lock is held across an await and the cache is only written
    /// after the run completes.
    pub async fn discover(&self, socket: &UdpSocket) -> Result<NatProfile, NatDiscoveryError> {
        let key = cache_key(&self.config.servers);
        if let Some(profile) = self.lock_cache().get(&key, Instant::now()) {
            return Ok(profile);
        }
        let mut run = DiscoveryRun::new(&self.config, socket);
        let profile = run.execute().await?;
        self.lock_cache()
            .insert(key, profile.clone(), Instant::now());
        Ok(profile)
    }

    fn lock_cache(&self) -> MutexGuard<'_, NatProfileCache> {
        self.cache
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// Canonical cache key: sorted, deduplicated server addresses.
fn cache_key(servers: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut key = servers.to_vec();
    key.sort_unstable();
    key.dedup();
    key
}

/// Whether an address is a usable unicast target.
fn usable_unicast(addr: SocketAddr) -> bool {
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return false;
    }
    !matches!(addr.ip(), IpAddr::V4(v4) if v4.is_broadcast())
}

/// Whether `other` is a usable alternate address for `primary`.
fn usable_alternate(primary: SocketAddr, other: SocketAddr) -> bool {
    usable_unicast(other) && other != primary
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

/// Minimum spacing between outgoing requests.
struct RateLimiter {
    next: Option<TokioInstant>,
    interval: Duration,
}

impl RateLimiter {
    fn new(interval: Duration) -> Self {
        Self {
            next: None,
            interval,
        }
    }

    async fn wait(&mut self) {
        if self.interval.is_zero() {
            return;
        }
        if let Some(next) = self.next {
            let now = TokioInstant::now();
            if next > now {
                tokio::time::sleep_until(next).await;
            }
        }
        self.next = Some(TokioInstant::now() + self.interval);
    }
}

/// One logical test budget.
#[derive(Debug, Clone, Copy)]
struct TestBudget {
    remaining: u8,
}

impl TestBudget {
    fn new(limit: u8) -> Self {
        Self { remaining: limit }
    }

    fn take(&mut self) -> bool {
        if self.remaining == 0 {
            false
        } else {
            self.remaining -= 1;
            true
        }
    }
}

/// Successful probe.
#[derive(Debug, Clone, Copy)]
struct ProbeReply {
    response: BindingResponse,
    source: SocketAddr,
}

/// One server that answered a plain binding request.
#[derive(Debug, Clone, Copy)]
struct ServerReply {
    server: SocketAddr,
    mapped: SocketAddr,
    other: Option<SocketAddr>,
}

/// State of one discovery run. All addresses stay internal.
struct DiscoveryRun<'a> {
    socket: &'a UdpSocket,
    config: &'a NatDiscoveryConfig,
    limiter: RateLimiter,
    budget: TestBudget,
    observations: Vec<(SocketAddr, SocketAddr)>,
    failures: Vec<NatProbeFailure>,
    primary: Option<ServerReply>,
    filter_server: Option<ServerReply>,
    integrity_present: bool,
    change_supported: bool,
    other_available: bool,
}

impl<'a> DiscoveryRun<'a> {
    fn new(config: &'a NatDiscoveryConfig, socket: &'a UdpSocket) -> Self {
        Self {
            socket,
            config,
            limiter: RateLimiter::new(config.min_request_interval),
            budget: TestBudget::new(MAX_DISCOVERY_TESTS),
            observations: Vec::new(),
            failures: Vec::new(),
            primary: None,
            filter_server: None,
            integrity_present: false,
            change_supported: false,
            other_available: false,
        }
    }

    async fn execute(&mut self) -> Result<NatProfile, NatDiscoveryError> {
        // The socket family limits which configured servers can be reached.
        let socket_is_v4 = self
            .socket
            .local_addr()
            .map(|addr| addr.is_ipv4())
            .map_err(NatDiscoveryError::Socket)?;

        let mut targets: Vec<SocketAddr> = cache_key(&self.config.servers)
            .into_iter()
            .filter(|server| server.is_ipv4() == socket_is_v4)
            .collect();
        if targets.is_empty() {
            return Err(NatDiscoveryError::NoServerAnswered {
                attempts: 0,
                last_failure: NatProbeFailure::AddressFamilyMismatch,
            });
        }

        let mut queried: Vec<SocketAddr> = Vec::new();
        let mut index = 0;
        while index < targets.len() && targets.len() <= MAX_OBSERVATIONS {
            let target = targets[index];
            index += 1;
            if queried.contains(&target) {
                continue;
            }
            if !self.budget.take() {
                break;
            }
            queried.push(target);
            match self.probe(target, ChangeRequest::NONE, &[target]).await {
                Ok(reply) => {
                    self.integrity_present |= reply.response.has_message_integrity;
                    self.observations.push((target, reply.response.mapped));
                    let other = reply
                        .response
                        .other_address
                        .filter(|other| usable_alternate(target, *other));
                    if other.is_some() {
                        self.other_available = true;
                    }
                    if let Some(other) = other {
                        if self.filter_server.is_none() {
                            self.filter_server = Some(ServerReply {
                                server: target,
                                mapped: reply.response.mapped,
                                other: Some(other),
                            });
                        }
                        if !targets.contains(&other) && targets.len() < MAX_OBSERVATIONS {
                            targets.push(other);
                        }
                    }
                    if self.primary.is_none() {
                        self.primary = Some(ServerReply {
                            server: target,
                            mapped: reply.response.mapped,
                            other,
                        });
                    }
                }
                Err(failure) => self.failures.push(failure),
            }
        }

        if self.observations.is_empty() {
            return Err(NatDiscoveryError::NoServerAnswered {
                attempts: queried.len() as u32,
                last_failure: self
                    .failures
                    .last()
                    .copied()
                    .unwrap_or(NatProbeFailure::Timeout),
            });
        }

        let mapping = classify_nat_mapping(&self.observations);
        let filtering = if self.config.filtering {
            self.discover_filtering().await
        } else {
            Observation::Unknown(UnknownReason::NotRequested)
        };
        let lifetime = match self.config.lifetime {
            Some(probe) => self.discover_lifetime(probe).await,
            None => Observation::Unknown(UnknownReason::NotRequested),
        };
        let confidence = classify_confidence(&mapping, &filtering);
        let servers_answered = self
            .observations
            .iter()
            .map(|(server, _)| *server)
            .collect::<Vec<_>>();
        let mut distinct = servers_answered.clone();
        distinct.sort_unstable();
        distinct.dedup();

        Ok(NatProfile {
            mapping,
            filtering,
            lifetime,
            message_integrity: if self.integrity_present {
                MessageIntegrity::PresentUnverified
            } else {
                MessageIntegrity::NotPresent
            },
            confidence,
            observed_at_unix_ms: unix_now_ms(),
            servers_configured: self.config.servers.len().min(u8::MAX as usize) as u8,
            servers_answered: distinct.len().min(u8::MAX as usize) as u8,
            change_request_supported: self.change_supported,
            other_address_available: self.other_available,
        })
    }

    /// One logical test with bounded retries.
    async fn probe(
        &mut self,
        target: SocketAddr,
        change: ChangeRequest,
        expected: &[SocketAddr],
    ) -> Result<ProbeReply, NatProbeFailure> {
        let mut last = NatProbeFailure::Timeout;
        for _ in 0..self.config.max_attempts_per_test {
            self.limiter.wait().await;
            match probe_once(
                self.socket,
                target,
                change,
                expected,
                self.config.request_timeout,
            )
            .await
            {
                Ok(reply) => return Ok(reply),
                Err(failure) => last = failure,
            }
        }
        Err(last)
    }

    async fn discover_filtering(&mut self) -> Observation<NatFiltering> {
        let Some(primary) = self.filter_server else {
            return Observation::Unsupported(ServerCapability::OtherAddress);
        };
        let Some(other) = primary.other else {
            return Observation::Unsupported(ServerCapability::OtherAddress);
        };
        if !self.budget.take() {
            return Observation::Inconclusive(InconclusiveReason::InsufficientObservations);
        }
        // Test both changes. A response from the alternate address proves
        // endpoint-independent filtering.
        match self
            .probe(
                primary.server,
                ChangeRequest::BOTH,
                &[primary.server, other],
            )
            .await
        {
            Ok(reply) if reply.source == other => {
                self.change_supported = true;
                return Observation::Known(NatFiltering::EndpointIndependent);
            }
            // A reply from the original address means the server ignored the
            // request; this is a capability result, not a filtering result.
            Ok(_) => return Observation::Unsupported(ServerCapability::ChangeRequest),
            Err(_) => {}
        }
        if !self.budget.take() {
            return Observation::Inconclusive(InconclusiveReason::InsufficientObservations);
        }
        // Change only the port. A response from the alternate port proves
        // address-dependent filtering (the IP was allowed).
        let alternate_port = SocketAddr::new(primary.server.ip(), other.port());
        match self
            .probe(
                primary.server,
                ChangeRequest::PORT,
                &[primary.server, alternate_port],
            )
            .await
        {
            Ok(reply) if reply.source == alternate_port => {
                self.change_supported = true;
                return Observation::Known(NatFiltering::AddressDependent);
            }
            Ok(_) => return Observation::Unsupported(ServerCapability::ChangeRequest),
            Err(_) => {}
        }
        if !self.budget.take() {
            return Observation::Inconclusive(InconclusiveReason::InsufficientObservations);
        }
        // Change only the IP. This cannot complete a standard filtering class
        // by itself, but a response proves the server honors change requests
        // and lets us reject a false "address-and-port-dependent" claim.
        let alternate_ip = SocketAddr::new(other.ip(), primary.server.port());
        match self
            .probe(
                primary.server,
                ChangeRequest::IP,
                &[primary.server, alternate_ip],
            )
            .await
        {
            Ok(reply) if reply.source == alternate_ip => {
                self.change_supported = true;
                Observation::Inconclusive(InconclusiveReason::ConflictingObservations)
            }
            Ok(_) => Observation::Unsupported(ServerCapability::ChangeRequest),
            // Every change test timed out. Address-and-port-dependent
            // filtering and a server that silently drops CHANGE-REQUEST look
            // identical, so no filtering behavior is claimed.
            Err(_) => Observation::Inconclusive(InconclusiveReason::ChangeRequestUnverified),
        }
    }

    async fn discover_lifetime(&mut self, probe: LifetimeProbe) -> Observation<BindingLifetime> {
        let Some(primary) = self.primary else {
            return Observation::Inconclusive(InconclusiveReason::InsufficientObservations);
        };
        let started = TokioInstant::now();
        let baseline = primary.mapped;
        let max_probes =
            u8::try_from(probe.max_duration.as_millis() / probe.interval.as_millis().max(1))
                .unwrap_or(u8::MAX)
                .saturating_add(1)
                .min(MAX_LIFETIME_PROBES);
        let mut probes = 0;
        let mut stable_for = Duration::ZERO;
        while probes < max_probes {
            if started.elapsed() >= probe.max_duration {
                break;
            }
            tokio::time::sleep(probe.interval).await;
            match self
                .probe(primary.server, ChangeRequest::NONE, &[primary.server])
                .await
            {
                Ok(reply) => {
                    probes += 1;
                    let elapsed = started.elapsed();
                    if reply.response.mapped != baseline {
                        return Observation::Known(BindingLifetime {
                            probes,
                            stable_for,
                            changed_after: Some(elapsed),
                        });
                    }
                    stable_for = elapsed;
                }
                Err(failure) => return Observation::Failed(failure),
            }
        }
        if probes == 0 {
            return Observation::Inconclusive(InconclusiveReason::InsufficientObservations);
        }
        Observation::Known(BindingLifetime {
            probes,
            stable_for,
            changed_after: None,
        })
    }
}

/// Send one request and wait for one validated response.
async fn probe_once(
    socket: &UdpSocket,
    target: SocketAddr,
    change: ChangeRequest,
    expected: &[SocketAddr],
    wait: Duration,
) -> Result<ProbeReply, NatProbeFailure> {
    let local = socket
        .local_addr()
        .map_err(|error| NatProbeFailure::Io(error.kind()))?;
    if local.is_ipv4() != target.is_ipv4() {
        return Err(NatProbeFailure::AddressFamilyMismatch);
    }
    let (request, txid) = build_binding_request_with_change(change);
    let started = TokioInstant::now();
    socket
        .send_to(&request, target)
        .await
        .map_err(|error| NatProbeFailure::Io(error.kind()))?;
    let deadline = started + wait;
    let mut buffer = [0u8; RECV_BUFFER];
    let mut last = NatProbeFailure::Timeout;
    loop {
        let remaining = deadline.saturating_duration_since(TokioInstant::now());
        if remaining.is_zero() {
            return Err(last);
        }
        match timeout(remaining, socket.recv_from(&mut buffer)).await {
            Err(_) => return Err(last),
            Ok(Err(error)) if crate::is_oversized_datagram_error(&error) => continue,
            Ok(Err(error)) => return Err(NatProbeFailure::Io(error.kind())),
            Ok(Ok((len, from))) => {
                if !expected.contains(&from) {
                    last = NatProbeFailure::WrongSource;
                    continue;
                }
                match parse_binding_response_full(&buffer[..len], &txid) {
                    Ok(response) => {
                        return Ok(ProbeReply {
                            response,
                            source: from,
                        })
                    }
                    Err(_) => last = NatProbeFailure::MalformedResponse,
                }
            }
        }
    }
}

/// Classify mapping behavior from `(server, observed mapping)` pairs.
///
/// The classifier only claims a behavior when the observations distinguish it.
/// A NAT pool, a changing mapping or a missing test class yields
/// [`InconclusiveReason`] instead.
pub fn classify_nat_mapping(observations: &[(SocketAddr, SocketAddr)]) -> Observation<NatMapping> {
    let mut unique: Vec<(SocketAddr, SocketAddr)> = Vec::new();
    for &(server, mapped) in observations {
        if !unique.iter().any(|(seen, _)| *seen == server) {
            unique.push((server, mapped));
        }
    }
    if unique.len() < 2 {
        return Observation::Inconclusive(InconclusiveReason::InsufficientObservations);
    }

    let mut same_ip_results: Vec<bool> = Vec::new();
    let mut different_ip_results: Vec<bool> = Vec::new();
    for (index, (server_a, mapped_a)) in unique.iter().enumerate() {
        for (server_b, mapped_b) in unique.iter().skip(index + 1) {
            if server_a.ip() == server_b.ip() {
                same_ip_results.push(mapped_a == mapped_b);
            } else {
                different_ip_results.push(mapped_a == mapped_b);
            }
        }
    }

    let same_ip_all_equal = !same_ip_results.is_empty() && same_ip_results.iter().all(|v| *v);
    let same_ip_any_equal = same_ip_results.iter().any(|v| *v);
    let same_ip_any_changed = same_ip_results.iter().any(|v| !*v);
    let different_ip_all_equal =
        !different_ip_results.is_empty() && different_ip_results.iter().all(|v| *v);
    let different_ip_any_equal = different_ip_results.iter().any(|v| *v);
    let different_ip_any_changed = different_ip_results.iter().any(|v| !*v);

    if same_ip_any_equal && same_ip_any_changed {
        return Observation::Inconclusive(InconclusiveReason::ConflictingObservations);
    }
    if same_ip_any_changed {
        // Same destination IP, different port, different mapping: the mapping
        // depends on the destination port. Different-IP evidence that some
        // mappings agree contradicts that.
        if different_ip_any_equal {
            return Observation::Inconclusive(InconclusiveReason::ConflictingObservations);
        }
        return Observation::Known(NatMapping::AddressAndPortDependent);
    }
    if same_ip_all_equal {
        if different_ip_all_equal {
            return Observation::Known(NatMapping::EndpointIndependent);
        }
        if different_ip_results.iter().any(|v| *v) {
            return Observation::Inconclusive(InconclusiveReason::ConflictingObservations);
        }
        if different_ip_any_changed {
            return Observation::Known(NatMapping::AddressDependent);
        }
        // Only same-IP evidence: endpoint independence is not testable.
        return Observation::Inconclusive(InconclusiveReason::InsufficientObservations);
    }
    if different_ip_all_equal {
        return Observation::Known(NatMapping::EndpointIndependent);
    }
    // Different IPs disagree but no same-IP pair exists to distinguish
    // address-dependent from address-and-port-dependent mapping.
    Observation::Inconclusive(InconclusiveReason::InsufficientObservations)
}

fn classify_confidence(
    mapping: &Observation<NatMapping>,
    filtering: &Observation<NatFiltering>,
) -> Confidence {
    match (mapping.known(), filtering.known()) {
        (Some(_), Some(_)) => Confidence::High,
        (Some(_), None) => Confidence::Medium,
        _ => Confidence::Low,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn base_config() -> NatDiscoveryConfig {
        NatDiscoveryConfig::new(vec![sa("192.0.2.1:3478")])
    }

    fn profile_fixture() -> NatProfile {
        NatProfile {
            mapping: Observation::Known(NatMapping::EndpointIndependent),
            filtering: Observation::Known(NatFiltering::AddressDependent),
            lifetime: Observation::Unknown(UnknownReason::NotRequested),
            message_integrity: MessageIntegrity::NotPresent,
            confidence: Confidence::High,
            observed_at_unix_ms: 1_700_000_000_000,
            servers_configured: 2,
            servers_answered: 2,
            change_request_supported: true,
            other_address_available: true,
        }
    }

    #[test]
    fn configuration_bounds_are_enforced() {
        assert!(base_config().validate().is_ok());

        let mut config = base_config();
        config.servers.clear();
        assert!(config.validate().is_err());

        let mut config = base_config();
        config.servers = vec![sa("192.0.2.1:3478"); MAX_STUN_SERVERS + 1];
        assert!(config.validate().is_err());

        for bad in ["0.0.0.0:3478", "192.0.2.1:0", "224.0.0.1:3478"] {
            let mut config = base_config();
            config.servers = vec![sa(bad)];
            assert!(config.validate().is_err(), "{bad}");
        }

        let mut config = base_config();
        config.request_timeout = Duration::ZERO;
        assert!(config.validate().is_err());

        let mut config = base_config();
        config.max_attempts_per_test = 0;
        assert!(config.validate().is_err());

        let mut config = base_config();
        config.min_request_interval = MAX_MIN_REQUEST_INTERVAL + Duration::from_millis(1);
        assert!(config.validate().is_err());

        let mut config = base_config();
        config.cache_ttl = Duration::ZERO;
        assert!(config.validate().is_err());

        let mut config = base_config();
        config.lifetime = Some(LifetimeProbe {
            interval: Duration::from_millis(1),
            max_duration: Duration::from_millis(10),
        });
        assert!(config.validate().is_err());

        let mut config = base_config();
        config.lifetime = Some(LifetimeProbe {
            interval: Duration::from_millis(10),
            max_duration: MAX_LIFETIME_PROBE + Duration::from_secs(1),
        });
        assert!(config.validate().is_err());
    }

    #[test]
    fn mapping_classification_is_conservative() {
        use NatMapping::*;
        let s1 = sa("192.0.2.1:3478");
        let s2 = sa("198.51.100.2:3478");
        let s3 = sa("192.0.2.1:3479");
        let m1 = sa("203.0.113.10:40000");
        let m2 = sa("203.0.113.10:40001");
        let m3 = sa("203.0.113.11:40002");

        assert_eq!(
            classify_nat_mapping(&[]),
            Observation::Inconclusive(InconclusiveReason::InsufficientObservations)
        );
        assert_eq!(
            classify_nat_mapping(&[(s1, m1)]),
            Observation::Inconclusive(InconclusiveReason::InsufficientObservations)
        );
        // Same IP, different port, same mapping: still not enough.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s3, m1)]),
            Observation::Inconclusive(InconclusiveReason::InsufficientObservations)
        );
        // Different IPs, same mapping: endpoint-independent.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s2, m1)]),
            Observation::Known(EndpointIndependent)
        );
        // Different IPs, different mapping, no same-IP pair: undecidable.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s2, m2)]),
            Observation::Inconclusive(InconclusiveReason::InsufficientObservations)
        );
        // Same-IP pair keeps the mapping, different IP changes it: address
        // dependent.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s2, m2), (s3, m1)]),
            Observation::Known(AddressDependent)
        );
        // Same-IP pair changes the mapping: address-and-port dependent.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s2, m2), (s3, m3)]),
            Observation::Known(AddressAndPortDependent)
        );
        // Same-IP pair changes but a different-IP pair agrees: contradictory.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s2, m1), (s3, m2)]),
            Observation::Inconclusive(InconclusiveReason::ConflictingObservations)
        );
        // A NAT pool with contradictory same-IP results is not classified.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s3, m2), (s2, m1)]),
            Observation::Inconclusive(InconclusiveReason::ConflictingObservations)
        );
        // Repeated servers count once.
        assert_eq!(
            classify_nat_mapping(&[(s1, m1), (s1, m2), (s2, m1)]),
            Observation::Known(EndpointIndependent)
        );
    }

    #[test]
    fn confidence_requires_measured_behaviors() {
        assert_eq!(
            classify_confidence(
                &Observation::Known(NatMapping::EndpointIndependent),
                &Observation::Known(NatFiltering::AddressDependent)
            ),
            Confidence::High
        );
        assert_eq!(
            classify_confidence(
                &Observation::Known(NatMapping::EndpointIndependent),
                &Observation::Unsupported(ServerCapability::ChangeRequest)
            ),
            Confidence::Medium
        );
        assert_eq!(
            classify_confidence(
                &Observation::Inconclusive(InconclusiveReason::InsufficientObservations),
                &Observation::Unknown(UnknownReason::NotRequested)
            ),
            Confidence::Low
        );
    }

    #[test]
    fn cache_expires_and_evicts() {
        let mut cache = NatProfileCache::new(2, Duration::from_millis(50));
        let now = Instant::now();
        let key_a = vec![sa("192.0.2.1:3478")];
        let key_b = vec![sa("198.51.100.2:3478")];
        let key_c = vec![sa("203.0.113.3:3478")];
        cache.insert(key_a.clone(), profile_fixture(), now);
        assert!(cache.get(&key_a, now).is_some());
        // Expired entries are evicted on read.
        assert!(cache.get(&key_a, now + Duration::from_millis(51)).is_none());
        let now = now + Duration::from_millis(60);
        cache.insert(key_a.clone(), profile_fixture(), now);
        cache.insert(key_b, profile_fixture(), now + Duration::from_millis(1));
        cache.insert(key_c, profile_fixture(), now + Duration::from_millis(2));
        assert_eq!(cache.len(), 2);
        assert!(cache.get(&key_a, now + Duration::from_millis(3)).is_none());
    }

    #[test]
    fn profile_display_and_labels_are_stable() {
        let profile = profile_fixture();
        let text = profile.to_string();
        assert!(text.contains("mapping=known(EndpointIndependent)"));
        assert!(text.contains("filtering=known(AddressDependent)"));
        assert!(text.contains("confidence=high"));
        assert!(text.contains("servers=2/2"));
        // Profiles contain no addresses at all.
        assert!(!text.contains("192.0.2."));
        assert!(!text.contains("127.0.0.1"));
        assert_eq!(
            Observation::Known(NatMapping::AddressDependent).state_label(),
            "known"
        );
        assert_eq!(
            Observation::<NatMapping>::Unsupported(ServerCapability::OtherAddress).state_label(),
            "unsupported"
        );
    }

    #[test]
    fn alternate_address_must_be_distinct_and_unicast() {
        let primary = sa("192.0.2.1:3478");
        assert!(!usable_alternate(primary, primary));
        assert!(!usable_alternate(primary, sa("192.0.2.2:0")));
        assert!(!usable_alternate(primary, sa("0.0.0.0:3479")));
        assert!(!usable_alternate(primary, sa("224.0.0.1:3479")));
        assert!(usable_alternate(primary, sa("192.0.2.2:3479")));
        assert!(usable_alternate(primary, sa("192.0.2.1:3479")));
    }
}

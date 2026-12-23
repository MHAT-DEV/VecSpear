//! Peer discovery: bounded metadata records and a bounded, evented directory.
//!
//! Discovery is a hint engine, never an authentication mechanism. A
//! [`DiscoveryRecord`] says where a device *might* be reachable. It carries no
//! application data and proves nothing: [`DiscoveryRecord::verified`] always
//! returns `false`. The only proof that a peer is who it claims is the signed
//! pairing ticket (and the authenticated punch handshake) verified elsewhere.
//!
//! Every field is bounded:
//! - at most [`MAX_RECORD_ADDRESSES`] candidate addresses per record,
//! - at most [`MAX_SERVICE_NAME_LEN`] bytes per service name,
//! - a TTL in `1..=`[`MAX_RECORD_TTL`],
//! - at most [`MAX_DIRECTORY_ENTRIES`] entries per directory, and
//! - a broadcast buffer of [`EVENT_BUFFER`] events per subscriber.
//!
//! A record is rejected when its [`DeviceId`] is not the hash of its
//! [`DevicePublicKey`], so a source cannot label one key with another device's
//! identifier.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use vecspear_identity::{DeviceId, DevicePublicKey};

use crate::candidate::{Candidate, CandidatePolicy};

/// Maximum candidate addresses carried by one discovery record.
pub const MAX_RECORD_ADDRESSES: usize = 8;
/// Maximum service name length in bytes.
pub const MAX_SERVICE_NAME_LEN: usize = 63;
/// Maximum TTL accepted by a discovery record.
pub const MAX_RECORD_TTL: Duration = Duration::from_secs(3600);
/// Hard cap on directory entries.
pub const MAX_DIRECTORY_ENTRIES: usize = 128;
/// Broadcast buffer per subscriber.
pub const EVENT_BUFFER: usize = 64;

fn read_lock<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write_lock<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Where a discovery record came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiscoveryOrigin {
    /// Explicitly registered by the user or caller.
    Manual,
    /// Learned from multicast DNS.
    Mdns,
    /// Learned from any other source.
    Other,
}

impl DiscoveryOrigin {
    /// Relative priority for duplicate suppression: manual beats any
    /// discovered source, and mDNS beats an unidentified source.
    pub fn priority(self) -> u8 {
        match self {
            Self::Manual => 2,
            Self::Mdns => 1,
            Self::Other => 0,
        }
    }

    /// Whether this origin is the explicit manual one.
    pub fn is_manual(self) -> bool {
        matches!(self, Self::Manual)
    }
}

/// One piece of discovery metadata for a device.
///
/// This is a hint, not a credential. See the module documentation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryRecord {
    device_id: DeviceId,
    public_key: DevicePublicKey,
    addresses: Vec<SocketAddr>,
    service_name: Option<String>,
    origin: DiscoveryOrigin,
    ttl: Duration,
}

/// Wire shape of a [`DiscoveryRecord`]. Unknown fields are rejected, so no
/// extra data (including application data) can ride along with a record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoveryRecordRepr {
    device_id: DeviceId,
    public_key: DevicePublicKey,
    addresses: Vec<SocketAddr>,
    service_name: Option<String>,
    origin: DiscoveryOrigin,
    ttl: Duration,
}

impl DiscoveryRecord {
    /// Build a record from a public key; the device id is derived from it.
    pub fn new(
        public_key: DevicePublicKey,
        addresses: Vec<SocketAddr>,
        service_name: Option<String>,
        origin: DiscoveryOrigin,
        ttl: Duration,
    ) -> Result<Self, DiscoveryError> {
        Self::from_parts(
            public_key.device_id(),
            public_key,
            addresses,
            service_name,
            origin,
            ttl,
        )
    }

    /// Build a record from all fields, validating every bound.
    ///
    /// The device id must equal the hash of the public key.
    pub fn from_parts(
        device_id: DeviceId,
        public_key: DevicePublicKey,
        addresses: Vec<SocketAddr>,
        service_name: Option<String>,
        origin: DiscoveryOrigin,
        ttl: Duration,
    ) -> Result<Self, DiscoveryError> {
        if device_id != public_key.device_id() {
            return Err(DiscoveryError::DeviceIdMismatch);
        }
        if ttl.is_zero() || ttl > MAX_RECORD_TTL {
            return Err(DiscoveryError::InvalidTtl);
        }
        if let Some(name) = service_name.as_deref() {
            let valid = !name.is_empty()
                && name.len() <= MAX_SERVICE_NAME_LEN
                && name.is_ascii()
                && !name.bytes().any(|b| b.is_ascii_control());
            if !valid {
                return Err(DiscoveryError::InvalidServiceName);
            }
        }
        let addresses = dedupe_addresses(addresses);
        if addresses.is_empty() {
            return Err(DiscoveryError::NoAddresses);
        }
        if addresses.len() > MAX_RECORD_ADDRESSES {
            return Err(DiscoveryError::TooManyAddresses {
                count: addresses.len(),
                max: MAX_RECORD_ADDRESSES,
            });
        }
        for addr in &addresses {
            validate_discovery_address(*addr, origin)?;
        }
        Ok(Self {
            device_id,
            public_key,
            addresses,
            service_name,
            origin,
            ttl,
        })
    }

    /// Identifier of the device this record points at.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Public key the record is bound to.
    pub fn public_key(&self) -> DevicePublicKey {
        self.public_key
    }

    /// Candidate addresses, deduplicated, at most [`MAX_RECORD_ADDRESSES`].
    pub fn addresses(&self) -> &[SocketAddr] {
        &self.addresses
    }

    /// Optional service name, at most [`MAX_SERVICE_NAME_LEN`] bytes.
    pub fn service_name(&self) -> Option<&str> {
        self.service_name.as_deref()
    }

    /// Where the record came from.
    pub fn origin(&self) -> DiscoveryOrigin {
        self.origin
    }

    /// How long a discovered entry stays valid after insertion.
    ///
    /// Manual entries do not expire, so their TTL is metadata only.
    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Always `false`: discovery never authenticates a peer.
    ///
    /// A consumer must verify the peer's signed ticket before trusting the
    /// identity behind this record.
    pub fn verified(&self) -> bool {
        false
    }
}

impl Serialize for DiscoveryRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        DiscoveryRecordRepr {
            device_id: self.device_id,
            public_key: self.public_key,
            addresses: self.addresses.clone(),
            service_name: self.service_name.clone(),
            origin: self.origin,
            ttl: self.ttl,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DiscoveryRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let repr = DiscoveryRecordRepr::deserialize(deserializer)?;
        Self::from_parts(
            repr.device_id,
            repr.public_key,
            repr.addresses,
            repr.service_name,
            repr.origin,
            repr.ttl,
        )
        .map_err(serde::de::Error::custom)
    }
}

fn dedupe_addresses(addresses: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut seen = HashSet::new();
    addresses
        .into_iter()
        .filter(|addr| seen.insert(*addr))
        .collect()
}

/// Validate one discovered address as a dial candidate.
///
/// Loopback is accepted only for manual records, where the user explicitly
/// asked for a same-host target. Discovered records must be usable unicast
/// destinations, so an untrusted source cannot point the client at a local
/// service.
fn validate_discovery_address(
    addr: SocketAddr,
    origin: DiscoveryOrigin,
) -> Result<(), DiscoveryError> {
    let policy = if origin.is_manual() {
        CandidatePolicy::loopback_for_tests()
    } else {
        CandidatePolicy::default()
    };
    Candidate::host(addr)
        .validate(&policy)
        .map_err(DiscoveryError::Address)
}

/// Discovery record validation failures.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    /// The device id does not match the hash of the public key.
    #[error("device id does not match the hash of the record public key")]
    DeviceIdMismatch,
    /// The record carries no candidate address.
    #[error("record has no candidate addresses")]
    NoAddresses,
    /// The record carries more than [`MAX_RECORD_ADDRESSES`] addresses.
    #[error("record has {count} addresses, maximum is {max}")]
    TooManyAddresses {
        /// Number of unique addresses supplied.
        count: usize,
        /// Maximum accepted.
        max: usize,
    },
    /// A candidate address is not a usable unicast destination.
    #[error("invalid discovery address: {0}")]
    Address(#[from] crate::candidate::CandidateError),
    /// The service name is empty, too long or not printable ASCII.
    #[error("service name must be 1..=63 bytes of printable ASCII")]
    InvalidServiceName,
    /// The TTL is zero or exceeds [`MAX_RECORD_TTL`].
    #[error("record TTL is zero or exceeds the maximum")]
    InvalidTtl,
    /// The directory holds the maximum number of entries.
    #[error("peer directory is full ({capacity} entries)")]
    DirectoryFull {
        /// Configured capacity.
        capacity: usize,
    },
    /// Manual registration needs a manual-origin record.
    #[error("manual registration requires a manual-origin record")]
    NotManualOrigin,
    /// A discovered upsert needs a non-manual record.
    #[error("discovered upsert requires a non-manual-origin record")]
    ManualOriginNotDiscovered,
    /// The in-memory source queue is full.
    #[error("discovery source queue is full")]
    SourceFull,
}

/// What an upsert did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpsertOutcome {
    /// A new device entered the directory.
    Added,
    /// An existing discovered entry was refreshed or replaced.
    Updated,
    /// A manual entry exists, so the discovered record was ignored.
    IgnoredManual,
}

/// Directory change notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerEvent {
    /// A device entered the directory.
    Added(DiscoveryRecord),
    /// An existing entry changed.
    Updated(DiscoveryRecord),
    /// An entry was removed explicitly.
    Removed(DeviceId),
    /// An entry expired and was purged.
    Expired(DeviceId),
}

struct Entry {
    record: DiscoveryRecord,
    /// `None` for manual entries, which never expire.
    expires_at: Option<Instant>,
}

struct Inner {
    capacity: usize,
    entries: RwLock<BTreeMap<DeviceId, Entry>>,
    events: broadcast::Sender<PeerEvent>,
}

impl Inner {
    fn emit(&self, event: PeerEvent) {
        // No subscribers is a normal state; the bounded buffer is dropped
        // when the last receiver goes away.
        let _ = self.events.send(event);
    }

    fn ensure_capacity(
        &self,
        entries: &BTreeMap<DeviceId, Entry>,
        device_id: &DeviceId,
    ) -> Result<(), DiscoveryError> {
        if !entries.contains_key(device_id) && entries.len() >= self.capacity {
            return Err(DiscoveryError::DirectoryFull {
                capacity: self.capacity,
            });
        }
        Ok(())
    }
}

/// Bounded, thread-safe directory of discovered peers.
///
/// Entries are keyed by [`DeviceId`], so one device has at most one entry:
/// duplicate announcements are suppressed into updates. Manual entries are
/// sticky: a discovered record can never replace them.
#[derive(Clone)]
pub struct PeerDirectory {
    inner: Arc<Inner>,
}

impl Default for PeerDirectory {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerDirectory {
    /// Directory with [`MAX_DIRECTORY_ENTRIES`] capacity.
    pub fn new() -> Self {
        Self::with_capacity(MAX_DIRECTORY_ENTRIES)
    }

    /// Directory with an explicit capacity, clamped to `1..=MAX_DIRECTORY_ENTRIES`.
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.clamp(1, MAX_DIRECTORY_ENTRIES);
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        Self {
            inner: Arc::new(Inner {
                capacity,
                entries: RwLock::new(BTreeMap::new()),
                events,
            }),
        }
    }

    /// Maximum number of entries.
    pub fn capacity(&self) -> usize {
        self.inner.capacity
    }

    /// Current number of entries, including expired ones not yet purged.
    pub fn len(&self) -> usize {
        read_lock(&self.inner.entries).len()
    }

    /// Whether the directory is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Subscribe to directory events.
    ///
    /// The receiver holds a bounded buffer of [`EVENT_BUFFER`] events. A slow
    /// subscriber observes [`tokio::sync::broadcast::error::RecvError::Lagged`]
    /// and must resynchronize with [`Self::list`].
    pub fn subscribe(&self) -> broadcast::Receiver<PeerEvent> {
        self.inner.events.subscribe()
    }

    /// Register an explicitly configured peer.
    ///
    /// The record must have [`DiscoveryOrigin::Manual`]. Manual entries never
    /// expire and win over discovered records for the same device.
    pub fn register_manual(&self, record: DiscoveryRecord) -> Result<(), DiscoveryError> {
        if !record.origin().is_manual() {
            return Err(DiscoveryError::NotManualOrigin);
        }
        let mut entries = write_lock(&self.inner.entries);
        self.inner.ensure_capacity(&entries, &record.device_id())?;
        let device_id = record.device_id();
        let event = match entries.insert(
            device_id,
            Entry {
                record: record.clone(),
                expires_at: None,
            },
        ) {
            Some(_) => PeerEvent::Updated(record),
            None => PeerEvent::Added(record),
        };
        self.inner.emit(event);
        Ok(())
    }

    /// Insert or refresh a discovered peer.
    ///
    /// The record must not have [`DiscoveryOrigin::Manual`]; manual entries are
    /// registered with [`Self::register_manual`]. If a manual entry already
    /// exists for the device, the discovered record is ignored and
    /// [`UpsertOutcome::IgnoredManual`] is returned.
    pub fn upsert_discovered(
        &self,
        record: DiscoveryRecord,
        now: Instant,
    ) -> Result<UpsertOutcome, DiscoveryError> {
        if record.origin().is_manual() {
            return Err(DiscoveryError::ManualOriginNotDiscovered);
        }
        let expires_at = now
            .checked_add(record.ttl())
            .ok_or(DiscoveryError::InvalidTtl)?;
        let mut entries = write_lock(&self.inner.entries);
        if let Some(existing) = entries.get(&record.device_id()) {
            if existing.record.origin().is_manual() {
                return Ok(UpsertOutcome::IgnoredManual);
            }
        } else {
            self.inner.ensure_capacity(&entries, &record.device_id())?;
        }
        let device_id = record.device_id();
        let replaced = entries.insert(
            device_id,
            Entry {
                record: record.clone(),
                expires_at: Some(expires_at),
            },
        );
        let outcome = if replaced.is_some() {
            self.inner.emit(PeerEvent::Updated(record));
            UpsertOutcome::Updated
        } else {
            self.inner.emit(PeerEvent::Added(record));
            UpsertOutcome::Added
        };
        Ok(outcome)
    }

    /// Remove one entry, returning the record that was stored.
    pub fn remove(&self, device_id: &DeviceId) -> Option<DiscoveryRecord> {
        let mut entries = write_lock(&self.inner.entries);
        let entry = entries.remove(device_id)?;
        self.inner.emit(PeerEvent::Removed(*device_id));
        Some(entry.record)
    }

    /// Look up one device.
    pub fn get(&self, device_id: &DeviceId) -> Option<DiscoveryRecord> {
        read_lock(&self.inner.entries)
            .get(device_id)
            .map(|entry| entry.record.clone())
    }

    /// All records, ordered by device id.
    pub fn list(&self) -> Vec<DiscoveryRecord> {
        read_lock(&self.inner.entries)
            .values()
            .map(|entry| entry.record.clone())
            .collect()
    }

    /// Drop discovered entries whose expiry is at or before `now`, emitting
    /// [`PeerEvent::Expired`] for each. Manual entries are never purged.
    ///
    /// Returns the number of purged entries.
    pub fn purge_expired(&self, now: Instant) -> usize {
        let mut entries = write_lock(&self.inner.entries);
        let expired: Vec<DeviceId> = entries
            .iter()
            .filter(|(_, entry)| entry.expires_at.is_some_and(|at| at <= now))
            .map(|(id, _)| *id)
            .collect();
        for device_id in &expired {
            entries.remove(device_id);
        }
        for device_id in &expired {
            self.inner.emit(PeerEvent::Expired(*device_id));
        }
        expired.len()
    }
}

/// A feature-gated source of discovery records.
///
/// Sources produce metadata only. They never carry application data and their
/// output is never trusted as authentication.
pub trait DiscoverySource: Send {
    /// Stable name of the source.
    fn name(&self) -> &'static str;
    /// Take every record currently available.
    fn drain(&mut self) -> Vec<DiscoveryRecord>;
}

/// In-memory source for tests and manual wiring.
#[derive(Debug)]
pub struct MemoryDiscoverySource {
    queue: VecDeque<DiscoveryRecord>,
    capacity: usize,
}

impl Default for MemoryDiscoverySource {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryDiscoverySource {
    /// Source with [`MAX_DIRECTORY_ENTRIES`] queue capacity.
    pub fn new() -> Self {
        Self::with_capacity(MAX_DIRECTORY_ENTRIES)
    }

    /// Source with an explicit queue capacity, clamped to
    /// `1..=MAX_DIRECTORY_ENTRIES`.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            queue: VecDeque::new(),
            capacity: capacity.clamp(1, MAX_DIRECTORY_ENTRIES),
        }
    }

    /// Queue one record. Fails with [`DiscoveryError::SourceFull`] when full.
    pub fn push(&mut self, record: DiscoveryRecord) -> Result<(), DiscoveryError> {
        if self.queue.len() >= self.capacity {
            return Err(DiscoveryError::SourceFull);
        }
        self.queue.push_back(record);
        Ok(())
    }

    /// Number of queued records.
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Whether the queue is empty.
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }
}

impl DiscoverySource for MemoryDiscoverySource {
    fn name(&self) -> &'static str {
        "memory"
    }

    fn drain(&mut self) -> Vec<DiscoveryRecord> {
        self.queue.drain(..).collect()
    }
}

/// Dependency-free multicast DNS querier.
///
/// Queries are sent from an ephemeral port with the unicast-response bit set,
/// so responders answer this socket directly and no second socket has to bind
/// the shared mDNS port. Responses are parsed into [`DiscoveryRecord`]s; only
/// the `pk=` TXT entry is used and every other TXT key is ignored, so no
/// application data is ever accepted or forwarded.
///
/// The source is behind the `mdns` feature. It never authenticates a peer:
/// records are unverified hints like every other discovery record.
#[cfg(feature = "mdns")]
pub mod mdns {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::{Duration, Instant};

    use tokio::net::UdpSocket;
    use tokio::sync::mpsc;
    use tokio::time::{sleep, timeout};
    use vecspear_identity::DevicePublicKey;

    use super::{
        DiscoveryOrigin, DiscoveryRecord, DiscoverySource, MAX_DIRECTORY_ENTRIES,
        MAX_RECORD_ADDRESSES, MAX_RECORD_TTL,
    };

    /// Service type queried by this source.
    pub const SERVICE: &str = "_vecspear._udp.local";
    /// Standard mDNS port.
    pub const PORT: u16 = 5353;
    /// IPv4 mDNS group.
    pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);

    const MAX_PACKET: usize = 1500;
    const MAX_RECORDS: usize = 256;
    const MAX_NAME_LEN: usize = 255;
    const MAX_LABELS: usize = 16;
    const MAX_POINTER_JUMPS: usize = 32;
    const MAX_TXT_ENTRIES: usize = 32;
    const QUERY_INTERVAL: Duration = Duration::from_secs(60);
    const RESPONSE_WINDOW: Duration = Duration::from_secs(2);

    const TYPE_A: u16 = 1;
    const TYPE_PTR: u16 = 12;
    const TYPE_TXT: u16 = 16;
    const TYPE_AAAA: u16 = 28;
    const TYPE_SRV: u16 = 33;

    /// mDNS source failures.
    #[derive(Debug, thiserror::Error)]
    pub enum MdnsError {
        /// Socket setup or I/O failed.
        #[error("mDNS socket error: {0}")]
        Io(#[from] std::io::Error),
        /// The packet is not a well-formed DNS message.
        #[error("malformed mDNS packet")]
        Malformed,
        /// A name exceeds the DNS bounds.
        #[error("mDNS name exceeds bounds")]
        NameTooLong,
    }

    struct Reader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> Reader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, pos: 0 }
        }

        fn take(&mut self, len: usize) -> Result<&'a [u8], MdnsError> {
            let end = self.pos.checked_add(len).ok_or(MdnsError::Malformed)?;
            let slice = self.data.get(self.pos..end).ok_or(MdnsError::Malformed)?;
            self.pos = end;
            Ok(slice)
        }

        fn u8(&mut self) -> Result<u8, MdnsError> {
            Ok(self.take(1)?[0])
        }

        fn u16(&mut self) -> Result<u16, MdnsError> {
            let bytes = self.take(2)?;
            Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
        }

        fn u32(&mut self) -> Result<u32, MdnsError> {
            let bytes = self.take(4)?;
            Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        }

        /// Read a possibly compressed DNS name as lowercase labels.
        fn name(&mut self) -> Result<Vec<String>, MdnsError> {
            let mut labels = Vec::new();
            let mut pos = self.pos;
            let mut end = None;
            let mut jumps = 0;
            let mut name_len = 0;
            loop {
                let len_byte = *self.data.get(pos).ok_or(MdnsError::Malformed)?;
                match len_byte & 0xC0 {
                    0 => {
                        let len = usize::from(len_byte);
                        if len == 0 {
                            if end.is_none() {
                                end = Some(pos + 1);
                            }
                            break;
                        }
                        if len > 63 {
                            return Err(MdnsError::Malformed);
                        }
                        let start = pos + 1;
                        let stop = start + len;
                        let raw = self.data.get(start..stop).ok_or(MdnsError::Malformed)?;
                        name_len += len + 1;
                        if name_len > MAX_NAME_LEN || labels.len() >= MAX_LABELS {
                            return Err(MdnsError::NameTooLong);
                        }
                        let label = std::str::from_utf8(raw).map_err(|_| MdnsError::Malformed)?;
                        labels.push(label.to_ascii_lowercase());
                        pos = stop;
                    }
                    0xC0 => {
                        jumps += 1;
                        if jumps > MAX_POINTER_JUMPS {
                            return Err(MdnsError::Malformed);
                        }
                        let low = *self.data.get(pos + 1).ok_or(MdnsError::Malformed)?;
                        let target = ((usize::from(len_byte & 0x3F)) << 8) | usize::from(low);
                        // Pointers must point backwards, which guarantees the
                        // jump chain terminates.
                        if target >= pos {
                            return Err(MdnsError::Malformed);
                        }
                        if end.is_none() {
                            end = Some(pos + 2);
                        }
                        pos = target;
                    }
                    _ => return Err(MdnsError::Malformed),
                }
            }
            self.pos = end.ok_or(MdnsError::Malformed)?;
            Ok(labels)
        }
    }

    #[derive(Debug)]
    enum RData {
        Ptr(Vec<String>),
        Srv { target: Vec<String>, port: u16 },
        Txt(Vec<Vec<u8>>),
        A(Ipv4Addr),
        Aaaa(Ipv6Addr),
        Other,
    }

    #[derive(Debug)]
    struct ResourceRecord {
        name: Vec<String>,
        rtype: u16,
        ttl: u32,
        data: RData,
    }

    fn parse_records(
        reader: &mut Reader<'_>,
        count: usize,
        out: &mut Vec<ResourceRecord>,
    ) -> Result<(), MdnsError> {
        for _ in 0..count {
            let name = reader.name()?;
            let rtype = reader.u16()?;
            let _class = reader.u16()?;
            let ttl = reader.u32()?;
            let rdlength = usize::from(reader.u16()?);
            let start = reader.pos;
            let end = start.checked_add(rdlength).ok_or(MdnsError::Malformed)?;
            if end > reader.data.len() {
                return Err(MdnsError::Malformed);
            }
            let data = match rtype {
                TYPE_A if rdlength == 4 => {
                    let bytes = &reader.data[start..end];
                    RData::A(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]))
                }
                TYPE_AAAA if rdlength == 16 => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&reader.data[start..end]);
                    RData::Aaaa(Ipv6Addr::from(octets))
                }
                TYPE_PTR => {
                    let mut sub = Reader {
                        data: reader.data,
                        pos: start,
                    };
                    let target = sub.name()?;
                    if sub.pos > end {
                        return Err(MdnsError::Malformed);
                    }
                    RData::Ptr(target)
                }
                TYPE_SRV => {
                    let mut sub = Reader {
                        data: reader.data,
                        pos: start,
                    };
                    let _priority = sub.u16()?;
                    let _weight = sub.u16()?;
                    let port = sub.u16()?;
                    let target = sub.name()?;
                    if sub.pos > end {
                        return Err(MdnsError::Malformed);
                    }
                    RData::Srv { target, port }
                }
                TYPE_TXT => {
                    let mut sub = Reader {
                        data: reader.data,
                        pos: start,
                    };
                    let mut entries = Vec::new();
                    while sub.pos < end {
                        let len = usize::from(sub.u8()?);
                        if sub.pos + len > end || entries.len() >= MAX_TXT_ENTRIES {
                            return Err(MdnsError::Malformed);
                        }
                        entries.push(sub.take(len)?.to_vec());
                    }
                    RData::Txt(entries)
                }
                _ => RData::Other,
            };
            reader.pos = end;
            out.push(ResourceRecord {
                name,
                rtype,
                ttl,
                data,
            });
        }
        Ok(())
    }

    fn parse_message(packet: &[u8]) -> Result<Vec<ResourceRecord>, MdnsError> {
        let mut reader = Reader::new(packet);
        let _id = reader.u16()?;
        let _flags = reader.u16()?;
        let questions = usize::from(reader.u16()?);
        let answers = usize::from(reader.u16()?);
        let authorities = usize::from(reader.u16()?);
        let additionals = usize::from(reader.u16()?);
        if questions + answers + authorities + additionals > MAX_RECORDS {
            return Err(MdnsError::Malformed);
        }
        for _ in 0..questions {
            let _name = reader.name()?;
            let _qtype = reader.u16()?;
            let _qclass = reader.u16()?;
        }
        let mut records = Vec::new();
        for count in [answers, authorities, additionals] {
            parse_records(&mut reader, count, &mut records)?;
        }
        Ok(records)
    }

    /// Parse one mDNS response packet into discovery records.
    ///
    /// Malformed packets are an error. Well-formed packets with incomplete
    /// instance data (missing SRV, TXT, public key or address) produce no
    /// record for that instance.
    pub fn parse_mdns_response(packet: &[u8]) -> Result<Vec<DiscoveryRecord>, MdnsError> {
        let records = parse_message(packet)?;
        let service: Vec<String> = SERVICE.split('.').map(str::to_string).collect();
        let mut instances: Vec<Vec<String>> = Vec::new();
        for rr in &records {
            if rr.rtype == TYPE_PTR && rr.name.as_slice() == service.as_slice() {
                if let RData::Ptr(instance) = &rr.data {
                    if !instances.contains(instance) {
                        instances.push(instance.clone());
                    }
                }
            }
        }
        let mut out = Vec::new();
        for instance in instances {
            if let Some(record) = record_for_instance(&records, &instance) {
                out.push(record);
            }
        }
        Ok(out)
    }

    fn record_for_instance(
        records: &[ResourceRecord],
        instance: &[String],
    ) -> Option<DiscoveryRecord> {
        let srv = records
            .iter()
            .find(|rr| rr.name.as_slice() == instance && matches!(rr.data, RData::Srv { .. }))?;
        let txt = records
            .iter()
            .find(|rr| rr.name.as_slice() == instance && matches!(rr.data, RData::Txt(_)))?;
        let RData::Srv { target, port } = &srv.data else {
            return None;
        };
        let RData::Txt(entries) = &txt.data else {
            return None;
        };
        let public_key = txt_public_key(entries)?;
        let mut ttl = srv.ttl.min(txt.ttl);
        let mut addresses = Vec::new();
        for rr in records {
            if rr.name.as_slice() != target.as_slice() {
                continue;
            }
            let ip = match rr.data {
                RData::A(ip) => IpAddr::V4(ip),
                RData::Aaaa(ip) => IpAddr::V6(ip),
                _ => continue,
            };
            ttl = ttl.min(rr.ttl);
            addresses.push(SocketAddr::new(ip, *port));
        }
        if addresses.is_empty() || ttl == 0 {
            return None;
        }
        addresses.sort();
        addresses.dedup();
        addresses.truncate(MAX_RECORD_ADDRESSES);
        let ttl = Duration::from_secs(u64::from(ttl)).min(MAX_RECORD_TTL);
        DiscoveryRecord::new(
            public_key,
            addresses,
            Some(SERVICE.to_string()),
            DiscoveryOrigin::Mdns,
            ttl,
        )
        .ok()
    }

    fn txt_public_key(entries: &[Vec<u8>]) -> Option<DevicePublicKey> {
        entries.iter().find_map(|entry| {
            let hex = entry.strip_prefix(b"pk=")?;
            let bytes = decode_hex_32(hex)?;
            DevicePublicKey::from_bytes(&bytes).ok()
        })
    }

    fn decode_hex_32(input: &[u8]) -> Option<[u8; 32]> {
        if input.len() != 64 {
            return None;
        }
        fn nibble(byte: u8) -> Option<u8> {
            match byte {
                b'0'..=b'9' => Some(byte - b'0'),
                b'a'..=b'f' => Some(byte - b'a' + 10),
                b'A'..=b'F' => Some(byte - b'A' + 10),
                _ => None,
            }
        }
        let mut out = [0u8; 32];
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = nibble(input[2 * i])?;
            let lo = nibble(input[2 * i + 1])?;
            *slot = (hi << 4) | lo;
        }
        Some(out)
    }

    fn build_query() -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(&[0u8; 4]); // id 0, flags 0
        out.extend_from_slice(&1u16.to_be_bytes()); // one question
        out.extend_from_slice(&[0u8; 6]); // no answer/authority/additional
        for label in SERVICE.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&TYPE_PTR.to_be_bytes());
        // IN class with the unicast-response bit: a querier on an ephemeral
        // port must ask responders to answer directly.
        out.extend_from_slice(&0x8001u16.to_be_bytes());
        out
    }

    /// Bounded mDNS discovery source.
    pub struct MdnsDiscoverySource {
        receiver: mpsc::Receiver<DiscoveryRecord>,
        task: tokio::task::JoinHandle<()>,
    }

    impl MdnsDiscoverySource {
        /// Bind an ephemeral UDP socket and start querying.
        pub async fn bind() -> Result<Self, MdnsError> {
            let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
            // Same-host responders stay visible during local testing.
            socket.set_multicast_loop_v4(true)?;
            let (sender, receiver) = mpsc::channel(MAX_DIRECTORY_ENTRIES);
            let task = tokio::spawn(run(socket, sender));
            Ok(Self { receiver, task })
        }
    }

    impl Drop for MdnsDiscoverySource {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl DiscoverySource for MdnsDiscoverySource {
        fn name(&self) -> &'static str {
            "mdns"
        }

        fn drain(&mut self) -> Vec<DiscoveryRecord> {
            let mut out = Vec::new();
            while let Ok(record) = self.receiver.try_recv() {
                out.push(record);
            }
            out
        }
    }

    async fn run(socket: UdpSocket, sender: mpsc::Sender<DiscoveryRecord>) {
        let query = build_query();
        let mut buffer = [0u8; MAX_PACKET];
        loop {
            if socket.send_to(&query, (GROUP_V4, PORT)).await.is_err() {
                return;
            }
            let deadline = Instant::now() + RESPONSE_WINDOW;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match timeout(remaining, socket.recv_from(&mut buffer)).await {
                    Ok(Ok((len, _from))) => {
                        if let Ok(records) = parse_mdns_response(&buffer[..len]) {
                            for record in records {
                                if sender.send(record).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                    Ok(Err(_)) => return,
                    Err(_) => break,
                }
            }
            sleep(QUERY_INTERVAL.saturating_sub(RESPONSE_WINDOW)).await;
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn query_asks_for_ptr_with_unicast_response() {
            let query = build_query();
            assert_eq!(&query[0..4], &[0, 0, 0, 0]);
            assert_eq!(u16::from_be_bytes([query[4], query[5]]), 1);
            let tail = &query[query.len() - 4..];
            assert_eq!(u16::from_be_bytes([tail[0], tail[1]]), TYPE_PTR);
            assert_eq!(u16::from_be_bytes([tail[2], tail[3]]), 0x8001);
            assert_eq!(query[query.len() - 5], 0, "name must be terminated");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vecspear_identity::DeviceKey;

    fn record() -> DiscoveryRecord {
        let key = DeviceKey::from_seed(&[7; 32]);
        DiscoveryRecord::new(
            key.public_key(),
            vec!["192.168.1.20:4321".parse().unwrap()],
            Some("_vecspear._udp.local".to_string()),
            DiscoveryOrigin::Mdns,
            Duration::from_secs(60),
        )
        .unwrap()
    }

    #[test]
    fn wire_form_round_trips() {
        let original = record();
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&original, &mut bytes).unwrap();
        let decoded: DiscoveryRecord = ciborium::de::from_reader(bytes.as_slice()).unwrap();
        assert_eq!(decoded, original);
    }

    #[test]
    fn wire_form_rejects_extra_fields() {
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&record(), &mut bytes).unwrap();
        // The record is a definite-length CBOR map of six entries: 0xa6.
        assert_eq!(bytes[0], 0xa6);
        bytes[0] = 0xa7;
        // Append "payload": h'010203'.
        bytes.extend_from_slice(&[
            0x67, b'p', b'a', b'y', b'l', b'o', b'a', b'd', 0x43, 1, 2, 3,
        ]);
        let result: Result<DiscoveryRecord, _> = ciborium::de::from_reader(bytes.as_slice());
        assert!(result.is_err(), "extra fields must not ride along");
    }

    #[test]
    fn wire_form_revalidates_bounds() {
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&record(), &mut bytes).unwrap();
        // Corrupt the TTL entry is fragile; instead decode, tamper, re-encode.
        let mut value: ciborium::Value = ciborium::de::from_reader(bytes.as_slice()).unwrap();
        if let ciborium::Value::Map(entries) = &mut value {
            for (key, value) in entries {
                if *key == ciborium::Value::Text("ttl".to_string()) {
                    *value = ciborium::Value::Integer(0.into());
                }
            }
        }
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&value, &mut bytes).unwrap();
        let result: Result<DiscoveryRecord, _> = ciborium::de::from_reader(bytes.as_slice());
        assert!(result.is_err(), "zero TTL must be rejected on the wire");
    }
}

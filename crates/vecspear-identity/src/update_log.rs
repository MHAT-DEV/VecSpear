//! Durable, bounded log of verified identity updates and revocation knowledge.
//!
//! An [`IdentityUpdate`] is a signed statement that one device identity is
//! replaced by another at a strictly higher generation. This module records
//! updates that were already verified with the existing
//! [`IdentityUpdate::verify`](crate::lifecycle::IdentityUpdate::verify)
//! primitive, keeps one chain per trust anchor, suppresses duplicates, rejects
//! rollbacks, and merges chains between replicas.
//!
//! # What is stored, and what is not
//!
//! The durable log stores the signed fields of every update, including its
//! Ed25519 signature. Loading, merging and chain validation reconstruct each
//! update with [`IdentityUpdate::from_parts`] and re-verify the signature
//! against the chain head, so a tampered log file fails closed. Expiry is not
//! re-checked on load (an accepted record can age out); insertion applies the
//! existing `IdentityUpdate::verify` freshness rules.
//!
//! Revocation markers are still local trusted-set entries, not signed records.
//!
//! # Revocation
//!
//! The identity lifecycle has no remotely verifiable signed revocation
//! record. Revocation knowledge here is a local trusted-set marker supplied by
//! the caller. It is never presented as proof that a device is *not* revoked:
//! [`RevocationKnowledge`] has no such variant. `Unknown` means "no
//! information", not "valid".

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::lifecycle::{IdentityUpdate, LifecycleError};
use crate::{DeviceId, DevicePublicKey, SignatureBytes};

/// Largest number of device chains one log keeps.
pub const MAX_UPDATE_CHAINS: usize = 32;

/// Largest number of recorded update steps across all chains.
pub const MAX_LOGGED_UPDATES: usize = 128;

/// Largest number of local revocation markers.
pub const MAX_REVOCATION_MARKERS: usize = 128;

/// Largest log file accepted on disk, in bytes.
pub const MAX_UPDATE_LOG_BYTES: usize = 64 * 1024;

const LOG_MAGIC: &[u8; 4] = b"VSUL";
const LOG_VERSION: u8 = 1;
const TEMP_PREFIX: &str = ".tmp-";

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// What this log knows about a device's revocation.
///
/// There is deliberately no `NotRevoked` variant: absence of a marker is
/// [`Self::Unknown`] or [`Self::Stale`], never a positive statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevocationKnowledge {
    /// A local marker applies to the current head of the device's chain.
    Known,
    /// No revocation information is available for this device.
    Unknown,
    /// The device was superseded, or the marker predates the current head.
    Stale,
}

/// Outcome of [`IdentityUpdateLog::sync_from`].
///
/// A merge is all-or-nothing for persistence, but it can be partial in
/// content: some chains merge while others conflict. Conflicts are listed so
/// the caller can inspect them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Update steps appended.
    pub applied_steps: usize,
    /// Steps already present in the target.
    pub duplicate_steps: usize,
    /// Chains that were refused (divergence, linkage or revocation).
    pub rejected_chains: usize,
    /// Revocation markers newly merged.
    pub merged_revocations: usize,
    /// Origins of chains with a reported conflict, bounded by the chain cap.
    pub conflicts: Vec<DeviceId>,
}

/// Errors returned by [`IdentityUpdateLog`].
#[derive(Debug, thiserror::Error)]
pub enum UpdateLogError {
    /// The log file is malformed, truncated or inconsistent.
    #[error("identity update log at {path} is corrupt: {detail}")]
    Corrupt {
        /// Log file that failed validation.
        path: PathBuf,
        /// Why it was rejected.
        detail: &'static str,
    },
    /// A filesystem operation failed.
    #[error("identity update log I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying cause.
        #[source]
        source: std::io::Error,
    },
    /// The signing device is not part of any trusted chain.
    #[error("device {device} is not trusted in this log")]
    UntrustedDevice {
        /// Device that signed the update.
        device: DeviceId,
    },
    /// The caller supplied a key that is not the current chain head.
    #[error("update signer {actual} does not match the trusted key {expected}")]
    NotTrustedKey {
        /// Current head of the chain.
        expected: DeviceId,
        /// Key the caller supplied.
        actual: DeviceId,
    },
    /// The signing device was replaced by a newer identity.
    #[error("device {device} was superseded by a newer identity")]
    SupersededDevice {
        /// Superseded device.
        device: DeviceId,
    },
    /// The device is marked revoked in this log.
    #[error("device {device} is revoked in this log")]
    DeviceRevoked {
        /// Revoked device.
        device: DeviceId,
    },
    /// The update targets a generation that is not newer.
    #[error("update generation {update} is not newer than the current generation {current}")]
    StaleUpdate {
        /// Generation the update would install.
        update: u64,
        /// Generation already recorded.
        current: u64,
    },
    /// The exact update was already recorded.
    #[error("identity update was already recorded")]
    DuplicateUpdate,
    /// A log bound was reached.
    #[error("identity update log capacity exceeded (maximum {max})")]
    CapacityExceeded {
        /// Configured bound.
        max: usize,
    },
    /// The update would join two unrelated device chains.
    #[error("device chain conflict for {device}")]
    ChainConflict {
        /// Device where the chains collide.
        device: DeviceId,
    },
    /// The signed update did not verify.
    #[error("identity update is invalid: {source}")]
    InvalidUpdate {
        /// Cause from the lifecycle verifier.
        #[source]
        source: LifecycleError,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChainStep {
    old_device_id: DeviceId,
    new_public_key: DevicePublicKey,
    new_generation: u64,
    nonce: u64,
    expires_at: u64,
    signature: SignatureBytes,
}

impl ChainStep {
    fn from_update(update: &IdentityUpdate) -> Self {
        Self {
            old_device_id: update.old_device_id(),
            new_public_key: update.new_public_key(),
            new_generation: update.new_generation(),
            nonce: update.nonce(),
            expires_at: update.expires_at(),
            signature: update.signature(),
        }
    }

    fn new_device_id(&self) -> DeviceId {
        self.new_public_key.device_id()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Chain {
    seed: DevicePublicKey,
    steps: Vec<ChainStep>,
}

impl Chain {
    fn seed(public_key: DevicePublicKey) -> Self {
        Self {
            seed: public_key,
            steps: Vec::new(),
        }
    }

    fn origin(&self) -> DeviceId {
        self.seed.device_id()
    }

    fn current_public_key(&self) -> DevicePublicKey {
        self.steps
            .last()
            .map_or(self.seed, |step| step.new_public_key)
    }

    fn current_device(&self) -> DeviceId {
        self.current_public_key().device_id()
    }

    fn generation(&self) -> u64 {
        self.steps.last().map_or(0, |step| step.new_generation)
    }

    fn contains_device(&self, device: DeviceId) -> bool {
        self.seed.device_id() == device
            || self
                .steps
                .iter()
                .any(|step| step.old_device_id == device || step.new_device_id() == device)
    }

    fn devices(&self) -> Vec<DeviceId> {
        let mut devices = Vec::with_capacity(1 + self.steps.len());
        devices.push(self.seed.device_id());
        devices.extend(self.steps.iter().map(ChainStep::new_device_id));
        devices
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.steps.len() > MAX_LOGGED_UPDATES {
            return Err("chain holds too many updates");
        }
        let mut current = self.seed.device_id();
        let mut current_key = self.seed;
        let mut generation = 0u64;
        for step in &self.steps {
            if step.old_device_id != current {
                return Err("chain is not contiguous");
            }
            if step.new_generation <= generation {
                return Err("chain generation is not strictly increasing");
            }
            // Re-verify the stored signature against the running chain head.
            // This is what makes a reloaded or merged chain cryptographic
            // evidence instead of a structural claim.
            IdentityUpdate::from_parts(
                step.old_device_id,
                step.new_public_key,
                step.new_generation,
                step.nonce,
                step.expires_at,
                step.signature,
                &current_key,
            )
            .map_err(|_| "chain step signature is invalid")?;
            let next = step.new_device_id();
            if next == current {
                return Err("chain step does not change the device");
            }
            current = next;
            current_key = step.new_public_key;
            generation = step.new_generation;
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct LogState {
    chains: BTreeMap<DeviceId, Chain>,
    revoked: BTreeSet<DeviceId>,
}

impl LogState {
    fn total_steps(&self) -> usize {
        self.chains.values().map(|chain| chain.steps.len()).sum()
    }

    fn find_origin(&self, device: DeviceId) -> Option<DeviceId> {
        self.chains
            .values()
            .find(|chain| chain.contains_device(device))
            .map(Chain::origin)
    }

    fn chain_for(&self, device: DeviceId) -> Option<&Chain> {
        self.find_origin(device)
            .and_then(|origin| self.chains.get(&origin))
    }

    fn validate(&self) -> Result<(), &'static str> {
        if self.chains.len() > MAX_UPDATE_CHAINS {
            return Err("too many device chains");
        }
        if self.total_steps() > MAX_LOGGED_UPDATES {
            return Err("too many recorded updates");
        }
        if self.revoked.len() > MAX_REVOCATION_MARKERS {
            return Err("too many revocation markers");
        }
        let mut seen = BTreeSet::new();
        for chain in self.chains.values() {
            chain.validate()?;
            for device in chain.devices() {
                if !seen.insert(device) {
                    return Err("device appears in more than one chain");
                }
            }
        }
        Ok(())
    }
}

/// A bounded, durable log of verified identity updates.
///
/// Open a file-backed log with [`Self::open`], or use [`Self::in_memory`] for
/// an offline replica. Mutations persist atomically before they become
/// visible in memory: if the write fails, the in-memory state is unchanged.
#[derive(Debug)]
pub struct IdentityUpdateLog {
    path: Option<PathBuf>,
    state: LogState,
}

impl IdentityUpdateLog {
    /// Open a log file, creating the parent directory on first write.
    ///
    /// A missing file is an empty log. An existing but malformed file is
    /// [`UpdateLogError::Corrupt`]: the log fails closed instead of discarding
    /// records.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, UpdateLogError> {
        let path = path.into();
        let state = read_state(&path)?;
        Ok(Self {
            path: Some(path),
            state,
        })
    }

    /// Log that keeps no durable state. Useful for an offline replica.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            state: LogState::default(),
        }
    }

    /// Backing file, if this log is durable.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Number of device chains.
    pub fn chain_count(&self) -> usize {
        self.state.chains.len()
    }

    /// Number of recorded update steps.
    pub fn update_count(&self) -> usize {
        self.state.total_steps()
    }

    /// Number of local revocation markers.
    pub fn revocation_marker_count(&self) -> usize {
        self.state.revoked.len()
    }

    /// Register a trust anchor at generation 0.
    ///
    /// Idempotent for the same key. A key that already belongs to another
    /// chain is [`UpdateLogError::ChainConflict`].
    pub fn trust(&mut self, public_key: DevicePublicKey) -> Result<(), UpdateLogError> {
        let device = public_key.device_id();
        for chain in self.state.chains.values() {
            if chain.contains_device(device) {
                if chain.origin() == device && chain.seed == public_key {
                    return Ok(());
                }
                return Err(UpdateLogError::ChainConflict { device });
            }
        }
        if self.state.chains.len() >= MAX_UPDATE_CHAINS {
            return Err(UpdateLogError::CapacityExceeded {
                max: MAX_UPDATE_CHAINS,
            });
        }
        let mut working = self.state.clone();
        working.chains.insert(device, Chain::seed(public_key));
        self.persist(&working)?;
        self.state = working;
        Ok(())
    }

    /// Record one signed rotation after verifying it against the chain head.
    ///
    /// `trusted` must be the chain's current public key. The update is
    /// verified with [`IdentityUpdate::verify`], must target a strictly newer
    /// generation, and must not replay an already recorded
    /// `(old device, generation, nonce)` tuple.
    pub fn insert(
        &mut self,
        update: &IdentityUpdate,
        trusted: &DevicePublicKey,
    ) -> Result<(), UpdateLogError> {
        let origin = self.state.find_origin(update.old_device_id()).ok_or(
            UpdateLogError::UntrustedDevice {
                device: update.old_device_id(),
            },
        )?;
        let chain = self
            .state
            .chains
            .get(&origin)
            .ok_or(UpdateLogError::UntrustedDevice {
                device: update.old_device_id(),
            })?;

        if chain.steps.iter().any(|step| {
            step.old_device_id == update.old_device_id()
                && step.new_generation == update.new_generation()
                && step.nonce == update.nonce()
        }) {
            return Err(UpdateLogError::DuplicateUpdate);
        }
        if update.old_device_id() != chain.current_device() {
            return Err(UpdateLogError::SupersededDevice {
                device: update.old_device_id(),
            });
        }
        if trusted.device_id() != chain.current_device() {
            return Err(UpdateLogError::NotTrustedKey {
                expected: chain.current_device(),
                actual: trusted.device_id(),
            });
        }
        if self.state.revoked.contains(&chain.current_device()) {
            return Err(UpdateLogError::DeviceRevoked {
                device: chain.current_device(),
            });
        }
        if update.new_generation() <= chain.generation() {
            return Err(UpdateLogError::StaleUpdate {
                update: update.new_generation(),
                current: chain.generation(),
            });
        }
        if self.state.total_steps() >= MAX_LOGGED_UPDATES {
            return Err(UpdateLogError::CapacityExceeded {
                max: MAX_LOGGED_UPDATES,
            });
        }
        if let Some(existing) = self.state.find_origin(update.new_device_id()) {
            if existing != origin {
                return Err(UpdateLogError::ChainConflict {
                    device: update.new_device_id(),
                });
            }
        }

        update
            .verify(trusted)
            .map_err(|source| UpdateLogError::InvalidUpdate { source })?;

        let mut working = self.state.clone();
        let chain = working
            .chains
            .get_mut(&origin)
            .ok_or(UpdateLogError::UntrustedDevice {
                device: update.old_device_id(),
            })?;
        chain.steps.push(ChainStep::from_update(update));
        self.persist(&working)?;
        self.state = working;
        Ok(())
    }

    /// Record a local revocation marker for `device`.
    ///
    /// This is trusted-set input from the caller, not a remotely verifiable
    /// revocation record. Idempotent and bounded.
    pub fn mark_revoked(&mut self, device: DeviceId) -> Result<(), UpdateLogError> {
        if self.state.revoked.contains(&device) {
            return Ok(());
        }
        if self.state.revoked.len() >= MAX_REVOCATION_MARKERS {
            return Err(UpdateLogError::CapacityExceeded {
                max: MAX_REVOCATION_MARKERS,
            });
        }
        let mut working = self.state.clone();
        working.revoked.insert(device);
        self.persist(&working)?;
        self.state = working;
        Ok(())
    }

    /// What this log knows about `device`'s revocation.
    pub fn revocation_knowledge(&self, device: DeviceId) -> RevocationKnowledge {
        let chain = self.state.chain_for(device);
        let marked = self.state.revoked.contains(&device);
        match chain {
            Some(chain) if chain.current_device() == device => {
                if marked {
                    RevocationKnowledge::Known
                } else {
                    RevocationKnowledge::Unknown
                }
            }
            Some(_) => {
                // A superseded device, or a marker that predates the head.
                RevocationKnowledge::Stale
            }
            None => {
                if marked {
                    RevocationKnowledge::Known
                } else {
                    RevocationKnowledge::Unknown
                }
            }
        }
    }

    /// Current generation for `device` if it is a chain head.
    pub fn generation(&self, device: DeviceId) -> Option<u64> {
        let chain = self.state.chain_for(device)?;
        if chain.current_device() == device {
            Some(chain.generation())
        } else {
            None
        }
    }

    /// Current trusted public key for `device` if it is a chain head.
    pub fn current_public_key(&self, device: DeviceId) -> Option<DevicePublicKey> {
        let chain = self.state.chain_for(device)?;
        if chain.current_device() == device {
            Some(chain.current_public_key())
        } else {
            None
        }
    }

    /// Merge another replica's chains and revocation markers.
    ///
    /// Chains merge in generation order. A shared prefix must match exactly;
    /// a divergence is reported, not applied. Merging is idempotent: a second
    /// call applies nothing. The merge is persisted atomically, so either all
    /// merged content is durable or none of it is.
    pub fn sync_from(&mut self, other: &IdentityUpdateLog) -> Result<SyncReport, UpdateLogError> {
        let mut working = self.state.clone();
        let mut report = SyncReport::default();

        for device in &other.state.revoked {
            if working.revoked.contains(device) {
                continue;
            }
            if working.revoked.len() >= MAX_REVOCATION_MARKERS {
                return Err(UpdateLogError::CapacityExceeded {
                    max: MAX_REVOCATION_MARKERS,
                });
            }
            working.revoked.insert(*device);
            report.merged_revocations += 1;
        }

        for (origin, chain) in &other.state.chains {
            merge_chain(&mut working, *origin, chain, &mut report)?;
        }

        self.persist(&working)?;
        self.state = working;
        Ok(report)
    }

    fn persist(&self, state: &LogState) -> Result<(), UpdateLogError> {
        match &self.path {
            Some(path) => write_state_atomic(path, state),
            None => Ok(()),
        }
    }
}

fn record_conflict(report: &mut SyncReport, origin: DeviceId) {
    report.rejected_chains += 1;
    if !report.conflicts.contains(&origin) {
        report.conflicts.push(origin);
    }
}

fn merge_chain(
    working: &mut LogState,
    origin: DeviceId,
    other: &Chain,
    report: &mut SyncReport,
) -> Result<(), UpdateLogError> {
    if let Some(mine) = working.chains.get(&origin).cloned() {
        let common = mine.steps.len().min(other.steps.len());
        for position in 0..common {
            if mine.steps[position] != other.steps[position] {
                record_conflict(report, origin);
                return Ok(());
            }
        }
        if other.steps.len() <= mine.steps.len() {
            report.duplicate_steps += other.steps.len();
            return Ok(());
        }
        let extra = other.steps.len() - mine.steps.len();
        if working.total_steps().saturating_add(extra) > MAX_LOGGED_UPDATES {
            return Err(UpdateLogError::CapacityExceeded {
                max: MAX_LOGGED_UPDATES,
            });
        }
        let mut chain = mine;
        report.duplicate_steps += chain.steps.len();
        for step in &other.steps[chain.steps.len()..] {
            if step.old_device_id != chain.current_device()
                || step.new_generation <= chain.generation()
                || working.revoked.contains(&step.old_device_id)
            {
                record_conflict(report, origin);
                break;
            }
            if let Some(existing) = working.find_origin(step.new_device_id()) {
                if existing != origin {
                    record_conflict(report, origin);
                    break;
                }
            }
            IdentityUpdate::from_parts(
                step.old_device_id,
                step.new_public_key,
                step.new_generation,
                step.nonce,
                step.expires_at,
                step.signature,
                &chain.current_public_key(),
            )
            .map_err(|source| UpdateLogError::InvalidUpdate { source })?;
            chain.steps.push(step.clone());
            report.applied_steps += 1;
        }
        working.chains.insert(origin, chain);
        return Ok(());
    }

    if working.chains.len() >= MAX_UPDATE_CHAINS {
        return Err(UpdateLogError::CapacityExceeded {
            max: MAX_UPDATE_CHAINS,
        });
    }
    if working.total_steps().saturating_add(other.steps.len()) > MAX_LOGGED_UPDATES {
        return Err(UpdateLogError::CapacityExceeded {
            max: MAX_LOGGED_UPDATES,
        });
    }
    let mut current = other.seed.device_id();
    let mut current_key = other.seed;
    let mut generation = 0u64;
    for step in &other.steps {
        if step.old_device_id != current || step.new_generation <= generation {
            record_conflict(report, origin);
            return Ok(());
        }
        if let Some(existing) = working.find_origin(step.new_device_id()) {
            if existing != origin {
                record_conflict(report, origin);
                return Ok(());
            }
        }
        IdentityUpdate::from_parts(
            step.old_device_id,
            step.new_public_key,
            step.new_generation,
            step.nonce,
            step.expires_at,
            step.signature,
            &current_key,
        )
        .map_err(|source| UpdateLogError::InvalidUpdate { source })?;
        current = step.new_device_id();
        current_key = step.new_public_key;
        generation = step.new_generation;
    }
    report.applied_steps += other.steps.len();
    working.chains.insert(origin, other.clone());
    Ok(())
}

fn encode_state(state: &LogState) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(LOG_MAGIC);
    bytes.push(LOG_VERSION);
    bytes.extend_from_slice(&(state.chains.len() as u32).to_be_bytes());
    for chain in state.chains.values() {
        bytes.extend_from_slice(&chain.seed.to_bytes());
        bytes.extend_from_slice(&(chain.steps.len() as u32).to_be_bytes());
        for step in &chain.steps {
            bytes.extend_from_slice(step.old_device_id.as_bytes());
            bytes.extend_from_slice(&step.new_public_key.to_bytes());
            bytes.extend_from_slice(&step.new_generation.to_be_bytes());
            bytes.extend_from_slice(&step.nonce.to_be_bytes());
            bytes.extend_from_slice(&step.expires_at.to_be_bytes());
            bytes.extend_from_slice(step.signature.as_bytes());
        }
    }
    bytes.extend_from_slice(&(state.revoked.len() as u32).to_be_bytes());
    for device in &state.revoked {
        bytes.extend_from_slice(device.as_bytes());
    }
    bytes
}

fn decode_state(bytes: &[u8]) -> Result<LogState, &'static str> {
    let mut reader = Reader::new(bytes);
    if reader.take(4)? != LOG_MAGIC {
        return Err("log has a bad magic");
    }
    if reader.u8()? != LOG_VERSION {
        return Err("log has an unsupported version");
    }
    let chain_count = reader.u32()? as usize;
    if chain_count > MAX_UPDATE_CHAINS {
        return Err("log holds too many chains");
    }
    let mut chains = BTreeMap::new();
    let mut total_steps = 0usize;
    for _ in 0..chain_count {
        let seed = reader.public_key()?;
        let origin = seed.device_id();
        if chains.contains_key(&origin) {
            return Err("log holds a duplicate chain");
        }
        let step_count = reader.u32()? as usize;
        total_steps = total_steps
            .checked_add(step_count)
            .ok_or("log step count overflowed")?;
        if step_count > MAX_LOGGED_UPDATES || total_steps > MAX_LOGGED_UPDATES {
            return Err("log holds too many updates");
        }
        let mut steps = Vec::with_capacity(step_count);
        for _ in 0..step_count {
            steps.push(ChainStep {
                old_device_id: reader.device_id()?,
                new_public_key: reader.public_key()?,
                new_generation: reader.u64()?,
                nonce: reader.u64()?,
                expires_at: reader.u64()?,
                signature: reader.signature()?,
            });
        }
        let chain = Chain { seed, steps };
        chain.validate()?;
        chains.insert(origin, chain);
    }
    let revoked_count = reader.u32()? as usize;
    if revoked_count > MAX_REVOCATION_MARKERS {
        return Err("log holds too many revocation markers");
    }
    let mut revoked = BTreeSet::new();
    for _ in 0..revoked_count {
        revoked.insert(reader.device_id()?);
    }
    if !reader.is_empty() {
        return Err("log has trailing bytes");
    }
    let state = LogState { chains, revoked };
    state.validate()?;
    Ok(state)
}

struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], &'static str> {
        let end = self
            .position
            .checked_add(len)
            .ok_or("log length overflowed")?;
        let slice = self
            .bytes
            .get(self.position..end)
            .ok_or("log record is truncated")?;
        self.position = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let mut raw = [0u8; 4];
        raw.copy_from_slice(self.take(4)?);
        Ok(u32::from_be_bytes(raw))
    }

    fn u64(&mut self) -> Result<u64, &'static str> {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(raw))
    }

    fn array32(&mut self) -> Result<[u8; 32], &'static str> {
        let mut raw = [0u8; 32];
        raw.copy_from_slice(self.take(32)?);
        Ok(raw)
    }

    fn device_id(&mut self) -> Result<DeviceId, &'static str> {
        device_id_from_bytes(&self.array32()?)
    }

    fn public_key(&mut self) -> Result<DevicePublicKey, &'static str> {
        DevicePublicKey::from_bytes(&self.array32()?).map_err(|_| "log holds an invalid public key")
    }

    fn signature(&mut self) -> Result<SignatureBytes, &'static str> {
        let mut raw = [0u8; crate::SIGNATURE_LEN];
        raw.copy_from_slice(self.take(crate::SIGNATURE_LEN)?);
        Ok(SignatureBytes::from_bytes(&raw))
    }

    fn is_empty(&self) -> bool {
        self.position == self.bytes.len()
    }
}

fn device_id_from_bytes(bytes: &[u8; 32]) -> Result<DeviceId, &'static str> {
    let mut hex = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write;
        let _ = write!(hex, "{byte:02x}");
    }
    DeviceId::from_hex(&hex).map_err(|_| "log holds an invalid device id")
}

fn read_state(path: &Path) -> Result<LogState, UpdateLogError> {
    match fs::metadata(path) {
        Ok(metadata) => {
            if metadata.len() > MAX_UPDATE_LOG_BYTES as u64 {
                return Err(corrupt(path, "log file exceeds the maximum size"));
            }
        }
        Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
            return Ok(LogState::default());
        }
        Err(source) => return Err(io_error(path, source)),
    }
    let file = File::open(path).map_err(|source| io_error(path, source))?;
    let mut bytes = Vec::new();
    file.take(MAX_UPDATE_LOG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| io_error(path, source))?;
    if bytes.len() > MAX_UPDATE_LOG_BYTES {
        return Err(corrupt(path, "log file exceeds the maximum size"));
    }
    decode_state(&bytes).map_err(|detail| corrupt(path, detail))
}

fn write_state_atomic(path: &Path, state: &LogState) -> Result<(), UpdateLogError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| io_error(parent, source))?;
    let bytes = encode_state(state);
    let (temp, mut file) = create_temp(parent)?;
    if let Err(source) = file.write_all(&bytes) {
        drop(file);
        let _ = fs::remove_file(&temp);
        return Err(io_error(&temp, source));
    }
    let _ = file.sync_all();
    drop(file);
    if let Err(source) = fs::rename(&temp, path) {
        let _ = fs::remove_file(&temp);
        return Err(io_error(path, source));
    }
    sync_dir(parent);
    Ok(())
}

fn create_temp(dir: &Path) -> Result<(PathBuf, File), UpdateLogError> {
    for _ in 0..32 {
        let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("{TEMP_PREFIX}{}-{counter}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(source) if source.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(source) => return Err(io_error(&path, source)),
        }
    }
    Err(UpdateLogError::Io {
        path: dir.to_path_buf(),
        source: std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "could not allocate a temporary identity log file",
        ),
    })
}

#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

fn corrupt(path: &Path, detail: &'static str) -> UpdateLogError {
    UpdateLogError::Corrupt {
        path: path.to_path_buf(),
        detail,
    }
}

fn io_error(path: &Path, source: std::io::Error) -> UpdateLogError {
    UpdateLogError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKey;

    struct TempDir {
        path: PathBuf,
    }

    impl TempDir {
        fn new(tag: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "vecspear-update-log-{}-{counter}-{tag}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("temp dir");
            Self { path }
        }

        fn file(&self) -> PathBuf {
            self.path.join("identity.updates")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    fn update(old: &DeviceKey, new: &DeviceKey, generation: u64, nonce: u64) -> IdentityUpdate {
        IdentityUpdate::sign(old, new.public_key(), generation, nonce, u64::MAX).expect("update")
    }

    #[test]
    fn trust_then_insert_persists_across_reopen() {
        let temp = TempDir::new("persist");
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        {
            let mut log = IdentityUpdateLog::open(temp.file()).expect("open");
            log.trust(a.public_key()).expect("trust");
            log.insert(&update(&a, &b, 1, 7), &a.public_key())
                .expect("insert");
            assert_eq!(log.generation(b.device_id()), Some(1));
            assert_eq!(log.current_public_key(b.device_id()), Some(b.public_key()));
            assert_eq!(log.update_count(), 1);
            assert_eq!(log.chain_count(), 1);
            assert_eq!(
                log.revocation_knowledge(b.device_id()),
                RevocationKnowledge::Unknown
            );
        }
        {
            let log = IdentityUpdateLog::open(temp.file()).expect("reopen");
            assert_eq!(log.generation(b.device_id()), Some(1));
            assert_eq!(log.current_public_key(b.device_id()), Some(b.public_key()));
            assert_eq!(log.update_count(), 1);
            assert_eq!(
                log.revocation_knowledge(a.device_id()),
                RevocationKnowledge::Stale
            );
        }
    }

    #[test]
    fn rollback_update_is_rejected() {
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let c = DeviceKey::generate();
        let mut log = IdentityUpdateLog::in_memory();
        log.trust(a.public_key()).expect("trust");
        log.insert(&update(&a, &b, 5, 1), &a.public_key())
            .expect("insert");
        let result = log.insert(&update(&b, &c, 4, 2), &b.public_key());
        assert!(matches!(
            result,
            Err(UpdateLogError::StaleUpdate {
                update: 4,
                current: 5
            })
        ));
        assert_eq!(log.current_public_key(b.device_id()), Some(b.public_key()));
        assert_eq!(log.generation(c.device_id()), None);
    }

    #[test]
    fn duplicate_update_is_suppressed() {
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let c = DeviceKey::generate();
        let mut log = IdentityUpdateLog::in_memory();
        log.trust(a.public_key()).expect("trust");
        let first = update(&a, &b, 1, 7);
        log.insert(&first, &a.public_key()).expect("first");
        let replay = log.insert(&first, &a.public_key());
        assert!(matches!(replay, Err(UpdateLogError::DuplicateUpdate)));
        // Same tuple with a different target is also suppressed.
        let conflicting = update(&a, &c, 1, 7);
        let replay = log.insert(&conflicting, &a.public_key());
        assert!(matches!(replay, Err(UpdateLogError::DuplicateUpdate)));
    }

    #[test]
    fn chain_break_and_untrusted_are_rejected() {
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let c = DeviceKey::generate();
        let unknown = DeviceKey::generate();
        let mut log = IdentityUpdateLog::in_memory();
        log.trust(a.public_key()).expect("trust");
        log.insert(&update(&a, &b, 1, 1), &a.public_key())
            .expect("insert");

        let superseded = log.insert(&update(&a, &c, 2, 2), &a.public_key());
        assert!(matches!(
            superseded,
            Err(UpdateLogError::SupersededDevice { .. })
        ));

        let untrusted = log.insert(&update(&unknown, &c, 1, 3), &unknown.public_key());
        assert!(matches!(
            untrusted,
            Err(UpdateLogError::UntrustedDevice { .. })
        ));

        let wrong_trusted = log.insert(&update(&b, &c, 2, 4), &a.public_key());
        assert!(matches!(
            wrong_trusted,
            Err(UpdateLogError::NotTrustedKey { .. })
        ));
    }

    #[test]
    fn chain_conflict_when_device_belongs_to_another_chain() {
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let c = DeviceKey::generate();
        let mut log = IdentityUpdateLog::in_memory();
        log.trust(a.public_key()).expect("trust a");
        log.trust(c.public_key()).expect("trust c");
        log.insert(&update(&a, &b, 1, 1), &a.public_key())
            .expect("insert");
        let conflict = log.insert(&update(&b, &c, 2, 2), &b.public_key());
        assert!(matches!(
            conflict,
            Err(UpdateLogError::ChainConflict { .. })
        ));
        let duplicate_trust = log.trust(b.public_key());
        assert!(matches!(
            duplicate_trust,
            Err(UpdateLogError::ChainConflict { .. })
        ));
    }

    #[test]
    fn merge_across_offline_replicas() {
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let c = DeviceKey::generate();
        let d = DeviceKey::generate();

        let mut full = IdentityUpdateLog::in_memory();
        full.trust(a.public_key()).expect("trust");
        full.insert(&update(&a, &b, 1, 1), &a.public_key())
            .expect("first");
        full.insert(&update(&b, &c, 2, 2), &b.public_key())
            .expect("second");

        let mut partial = IdentityUpdateLog::in_memory();
        partial.trust(a.public_key()).expect("trust");
        partial
            .insert(&update(&a, &b, 1, 1), &a.public_key())
            .expect("first");

        let report = partial.sync_from(&full).expect("sync");
        assert_eq!(report.applied_steps, 1);
        assert_eq!(report.rejected_chains, 0);
        assert_eq!(partial.generation(c.device_id()), Some(2));

        let again = partial.sync_from(&full).expect("second sync");
        assert_eq!(again.applied_steps, 0);
        assert_eq!(again.duplicate_steps, 2);
        assert_eq!(partial.generation(c.device_id()), Some(2));

        let reverse = full.sync_from(&partial).expect("reverse sync");
        assert_eq!(reverse.applied_steps, 0);
        assert_eq!(reverse.duplicate_steps, 2);

        let mut divergent = IdentityUpdateLog::in_memory();
        divergent.trust(a.public_key()).expect("trust");
        divergent
            .insert(&update(&a, &d, 1, 9), &a.public_key())
            .expect("divergent");

        let report = full.sync_from(&divergent).expect("conflicting sync");
        assert_eq!(report.rejected_chains, 1);
        assert!(report.conflicts.contains(&a.device_id()));
        assert_eq!(full.generation(c.device_id()), Some(2));
        assert_eq!(full.generation(d.device_id()), None);

        let mut empty = IdentityUpdateLog::in_memory();
        let report = empty.sync_from(&full).expect("copy sync");
        assert_eq!(report.applied_steps, 2);
        assert_eq!(empty.generation(c.device_id()), Some(2));
    }

    #[test]
    fn revocation_knowledge_is_known_unknown_or_stale() {
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let c = DeviceKey::generate();
        let unknown = DeviceKey::generate();
        let mut log = IdentityUpdateLog::in_memory();
        log.trust(a.public_key()).expect("trust");
        log.insert(&update(&a, &b, 1, 1), &a.public_key())
            .expect("insert");

        assert_eq!(
            log.revocation_knowledge(unknown.device_id()),
            RevocationKnowledge::Unknown
        );
        assert_eq!(
            log.revocation_knowledge(a.device_id()),
            RevocationKnowledge::Stale
        );
        assert_eq!(
            log.revocation_knowledge(b.device_id()),
            RevocationKnowledge::Unknown
        );

        log.mark_revoked(b.device_id()).expect("mark b");
        assert_eq!(
            log.revocation_knowledge(b.device_id()),
            RevocationKnowledge::Known
        );
        log.mark_revoked(a.device_id()).expect("mark a");
        assert_eq!(
            log.revocation_knowledge(a.device_id()),
            RevocationKnowledge::Stale
        );
        log.mark_revoked(unknown.device_id()).expect("mark unknown");
        assert_eq!(
            log.revocation_knowledge(unknown.device_id()),
            RevocationKnowledge::Known
        );

        let result = log.insert(&update(&b, &c, 2, 2), &b.public_key());
        assert!(matches!(result, Err(UpdateLogError::DeviceRevoked { .. })));

        let mut other = IdentityUpdateLog::in_memory();
        other.mark_revoked(c.device_id()).expect("mark c elsewhere");
        let report = log.sync_from(&other).expect("sync markers");
        assert_eq!(report.merged_revocations, 1);
        assert_eq!(
            log.revocation_knowledge(c.device_id()),
            RevocationKnowledge::Known
        );
    }

    #[test]
    fn tampered_signature_fails_closed() {
        let temp = TempDir::new("tampered-signature");
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        {
            let mut log = IdentityUpdateLog::open(temp.file()).expect("open");
            log.trust(a.public_key()).expect("trust");
            log.insert(&update(&a, &b, 1, 1), &a.public_key())
                .expect("insert");
        }
        let mut bytes = fs::read(temp.file()).expect("read log");
        // The single step's 64-byte signature ends before the 4-byte
        // revocation marker count.
        let signature_end = bytes.len() - 4;
        let signature_start = signature_end - crate::SIGNATURE_LEN;
        bytes[signature_start] ^= 0x01;
        fs::write(temp.file(), &bytes).expect("write tampered");
        let result = IdentityUpdateLog::open(temp.file());
        assert!(matches!(result, Err(UpdateLogError::Corrupt { .. })));
    }

    #[test]
    fn tampered_chain_key_fails_closed() {
        let temp = TempDir::new("tampered-key");
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        {
            let mut log = IdentityUpdateLog::open(temp.file()).expect("open");
            log.trust(a.public_key()).expect("trust");
            log.insert(&update(&a, &b, 1, 1), &a.public_key())
                .expect("insert");
        }
        let mut bytes = fs::read(temp.file()).expect("read log");
        // magic(4) + version(1) + chains(4) + seed(32) + steps(4) + old(32)
        let new_key_offset = 4 + 1 + 4 + 32 + 4 + 32;
        bytes[new_key_offset] ^= 0x01;
        fs::write(temp.file(), &bytes).expect("write tampered");
        let result = IdentityUpdateLog::open(temp.file());
        assert!(matches!(result, Err(UpdateLogError::Corrupt { .. })));
    }

    #[test]
    fn corrupt_file_fails_closed() {
        let temp = TempDir::new("corrupt");
        fs::write(temp.file(), b"garbage").expect("write garbage");
        let result = IdentityUpdateLog::open(temp.file());
        assert!(matches!(result, Err(UpdateLogError::Corrupt { .. })));

        let temp = TempDir::new("truncated");
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        {
            let mut log = IdentityUpdateLog::open(temp.file()).expect("open");
            log.trust(a.public_key()).expect("trust");
            log.insert(&update(&a, &b, 1, 1), &a.public_key())
                .expect("insert");
        }
        let bytes = fs::read(temp.file()).expect("read log");
        fs::write(temp.file(), &bytes[..bytes.len() / 2]).expect("truncate");
        let result = IdentityUpdateLog::open(temp.file());
        assert!(matches!(result, Err(UpdateLogError::Corrupt { .. })));

        let mut trailing = bytes;
        trailing.push(0);
        fs::write(temp.file(), trailing).expect("append");
        let result = IdentityUpdateLog::open(temp.file());
        assert!(matches!(result, Err(UpdateLogError::Corrupt { .. })));
    }

    #[test]
    fn expired_update_is_rejected() {
        let a = DeviceKey::generate();
        let b = DeviceKey::generate();
        let mut log = IdentityUpdateLog::in_memory();
        log.trust(a.public_key()).expect("trust");
        let expired = IdentityUpdate::sign(&a, b.public_key(), 1, 1, 0).expect("sign");
        let result = log.insert(&expired, &a.public_key());
        assert!(matches!(result, Err(UpdateLogError::InvalidUpdate { .. })));
        assert_eq!(log.current_public_key(b.device_id()), None);
    }

    #[test]
    fn capacity_is_bounded() {
        let mut log = IdentityUpdateLog::in_memory();
        let mut current = DeviceKey::generate();
        log.trust(current.public_key()).expect("trust");
        for i in 1..=MAX_LOGGED_UPDATES as u64 {
            let next = DeviceKey::generate();
            log.insert(&update(&current, &next, i, i), &current.public_key())
                .expect("insert");
            current = next;
        }
        let extra = DeviceKey::generate();
        let result = log.insert(
            &update(&current, &extra, MAX_LOGGED_UPDATES as u64 + 1, 999),
            &current.public_key(),
        );
        assert!(matches!(
            result,
            Err(UpdateLogError::CapacityExceeded { .. })
        ));

        let mut chains = IdentityUpdateLog::in_memory();
        for _ in 0..MAX_UPDATE_CHAINS {
            chains
                .trust(DeviceKey::generate().public_key())
                .expect("trust chain");
        }
        let result = chains.trust(DeviceKey::generate().public_key());
        assert!(matches!(
            result,
            Err(UpdateLogError::CapacityExceeded { .. })
        ));
    }
}

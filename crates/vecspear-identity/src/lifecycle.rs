//! Explicit identity lifecycle: create, load, backup, restore, rotate, revoke.
//!
//! Implemented on top of [`crate::keystore::KeyStore`] so a platform vault can
//! replace file storage without changing lifecycle semantics. Peer
//! notification of a key change is not part of this module: revocation here is
//! local and must not be described as remote revocation.
//!
//! # Directory layout
//!
//! A [`IdentityLifecycle`] owns one directory. Public metadata is kept outside
//! the private key blob so it can be inspected without touching the seed:
//!
//! ```text
//! device.key           private Ed25519 key (written by a KeyStore)
//! device.meta          fixed public record: magic, version, state, generation, ids
//! identity.history     public watermark and superseded device ids (never backed up)
//! rotation.journal     rotation lock and recovery record (only during rotation)
//! rotation.backup.key  previous key, kept until a rotation commits or rolls back
//! ```
//!
//! # Startup order
//!
//! Call [`IdentityLifecycle::recover`] once at startup, before
//! [`IdentityLifecycle::load`]. A rotation interrupted by a crash leaves a
//! journal behind; every other operation refuses to run with [`LifecycleError::Busy`]
//! until recovery has resolved it. Recovery either finishes an already
//! committed rotation or rolls the old identity back; it never guesses.
//!
//! # Locking
//!
//! The rotation journal is created with `create_new`, which is atomic on the
//! filesystem. Two concurrent rotations therefore serialize: the winner holds
//! the journal, the loser gets [`LifecycleError::Busy`]. The lock covers
//! rotation only; concurrent `revoke`, `restore` or manual file edits during a
//! rotation are not serialized.
//!
//! # Identity history and session bindings
//!
//! `identity.history` is a public, versioned record with the highest committed
//! generation (the rollback watermark) and the device ids that were superseded
//! by rotation. It is deliberately not part of a backup: restoring an old
//! backup must be checked against the target's history, not the backup's. It
//! protects against accidental stale restores; a local attacker who can rewrite
//! files can rewrite the history too.
//!
//! History mutations are atomic replaces (temporary file plus rename). A
//! rotation writes the history while it holds the journal. A restore writes it
//! only when the target has no metadata; at that point a rotation cannot start
//! (rotation loads the identity first), so the two do not race. Two concurrent
//! restores race on the key slot: only the winner reaches the history write.
//! A missing history file means "no watermark yet"; it is initialized by the
//! first successful rotation or restore, which keeps directories written by
//! older versions readable.
//!
//! [`SessionBinding`] pairs a device id with a generation, so a session opened
//! before a rotation or revocation can be rejected as stale. The binding is
//! only a value plus a check: transport and runtime enforcement are not wired
//! in this crate, and nothing here invalidates a live connection.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::keystore::{FileKeyStore, KeyStore, KeyStoreError};
use crate::{DeviceId, DeviceKey, DevicePublicKey, SignatureBytes, PUBLIC_KEY_LEN};

/// Name of the private key file used by [`IdentityLifecycle::new`].
pub const KEY_FILE_NAME: &str = "device.key";
/// Name of the public metadata record.
pub const METADATA_FILE_NAME: &str = "device.meta";
/// Name of the rotation journal. Its existence means a rotation is in flight
/// or needs [`IdentityLifecycle::recover`].
pub const JOURNAL_FILE_NAME: &str = "rotation.journal";
/// Name of the key slot that preserves the old identity during a rotation.
pub const BACKUP_KEY_FILE_NAME: &str = "rotation.backup.key";
/// Name of the public identity history record.
///
/// It is never copied by [`IdentityLifecycle::backup_to`].
pub const HISTORY_FILE_NAME: &str = "identity.history";
/// Maximum number of superseded device ids kept in [`HISTORY_FILE_NAME`].
///
/// The generation watermark is authoritative; the list is bounded defence in
/// depth, newest first.
pub const MAX_SUPERSEDED_DEVICES: usize = 64;

const METADATA_TEMP_FILE_NAME: &str = "device.meta.tmp";
const JOURNAL_TEMP_FILE_NAME: &str = "rotation.journal.tmp";
const HISTORY_TEMP_FILE_NAME: &str = "identity.history.tmp";

const METADATA_MAGIC: [u8; 4] = *b"VSIM";
const METADATA_VERSION: u16 = 1;
const METADATA_HEADER_LEN: usize = 4 + 2 + 1 + 8;
const METADATA_LEN: usize = METADATA_HEADER_LEN + PUBLIC_KEY_LEN + PUBLIC_KEY_LEN;

const JOURNAL_MAGIC: [u8; 4] = *b"VSJ1";
const JOURNAL_VERSION: u16 = 1;
const JOURNAL_LEN: usize = 4 + 2 + 1 + PUBLIC_KEY_LEN + 8 + 8;

const HISTORY_MAGIC: [u8; 4] = *b"VSIH";
const HISTORY_VERSION: u16 = 1;
const HISTORY_HEADER_LEN: usize = 4 + 2 + 8 + 2;
const HISTORY_MAX_LEN: usize = HISTORY_HEADER_LEN + MAX_SUPERSEDED_DEVICES * PUBLIC_KEY_LEN;

const IDENTITY_UPDATE_DOMAIN: &[u8] = b"vecspear-identity-update-v1";
const IDENTITY_UPDATE_PAYLOAD_LEN: usize = PUBLIC_KEY_LEN * 2 + 8 * 3;

/// Lifecycle state stored next to the identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IdentityState {
    /// The identity may be loaded and used.
    Active,
    /// The identity was revoked locally and must not be loaded.
    Revoked,
}

impl IdentityState {
    fn to_byte(self) -> u8 {
        match self {
            Self::Active => 1,
            Self::Revoked => 2,
        }
    }

    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Active),
            2 => Some(Self::Revoked),
            _ => None,
        }
    }
}

/// Public metadata stored outside the private key blob.
///
/// The record is fixed size and versioned. It never contains the seed; the
/// device id is derived from the public key and re-derived on every read, so a
/// tampered id is rejected as corrupt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityMetadata {
    generation: u64,
    state: IdentityState,
    device_id: DeviceId,
    public_key: DevicePublicKey,
}

impl IdentityMetadata {
    /// Monotonic generation. `create` starts at 0 and each rotation adds one.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Current lifecycle state.
    pub fn state(&self) -> IdentityState {
        self.state
    }

    /// Device identifier derived from [`Self::public_key`].
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Public key of this identity.
    pub fn public_key(&self) -> DevicePublicKey {
        self.public_key
    }

    fn from_key(generation: u64, state: IdentityState, key: &DeviceKey) -> Self {
        let public_key = key.public_key();
        Self {
            generation,
            state,
            device_id: public_key.device_id(),
            public_key,
        }
    }

    fn with_state(self, state: IdentityState) -> Self {
        Self { state, ..self }
    }

    fn to_bytes(self) -> [u8; METADATA_LEN] {
        let mut out = [0u8; METADATA_LEN];
        out[..4].copy_from_slice(&METADATA_MAGIC);
        out[4..6].copy_from_slice(&METADATA_VERSION.to_be_bytes());
        out[6] = self.state.to_byte();
        out[7..15].copy_from_slice(&self.generation.to_be_bytes());
        out[15..15 + PUBLIC_KEY_LEN].copy_from_slice(self.device_id.as_bytes());
        out[15 + PUBLIC_KEY_LEN..].copy_from_slice(&self.public_key.to_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != METADATA_LEN {
            return Err("wrong length");
        }
        if bytes[..4] != METADATA_MAGIC {
            return Err("bad magic");
        }
        let version = u16::from_be_bytes(fixed_array(&bytes[4..6])?);
        if version != METADATA_VERSION {
            return Err("unsupported version");
        }
        let state = IdentityState::from_byte(bytes[6]).ok_or("unknown state")?;
        let generation = u64::from_be_bytes(fixed_array(&bytes[7..15])?);
        let stored_id = fixed_array::<PUBLIC_KEY_LEN>(&bytes[15..15 + PUBLIC_KEY_LEN])?;
        let key_bytes = fixed_array::<PUBLIC_KEY_LEN>(&bytes[15 + PUBLIC_KEY_LEN..])?;
        let public_key =
            DevicePublicKey::from_bytes(&key_bytes).map_err(|_| "invalid public key")?;
        let device_id = public_key.device_id();
        if stored_id != *device_id.as_bytes() {
            return Err("device id does not match public key");
        }
        Ok(Self {
            generation,
            state,
            device_id,
            public_key,
        })
    }
}

/// A loaded identity: the private key plus its verified metadata.
///
/// `Debug` is derived; [`DeviceKey`] redacts itself, so the seed never appears
/// in formatted output.
#[derive(Debug)]
pub struct Identity {
    key: DeviceKey,
    metadata: IdentityMetadata,
}

impl Identity {
    /// The private signing key.
    pub fn key(&self) -> &DeviceKey {
        &self.key
    }

    /// Device identifier of this identity.
    pub fn device_id(&self) -> DeviceId {
        self.metadata.device_id
    }

    /// Public key of this identity.
    pub fn public_key(&self) -> DevicePublicKey {
        self.metadata.public_key
    }

    /// Metadata generation of this identity.
    pub fn generation(&self) -> u64 {
        self.metadata.generation
    }

    /// Lifecycle state. A loaded identity is always [`IdentityState::Active`].
    pub fn state(&self) -> IdentityState {
        self.metadata.state
    }
}

/// Public-only view of an identity, produced by [`IdentityLifecycle::export_public`].
///
/// It holds the device id, public key, generation and state. It cannot carry
/// private key material by construction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicIdentity {
    device_id: DeviceId,
    public_key: DevicePublicKey,
    generation: u64,
    state: IdentityState,
}

impl PublicIdentity {
    /// Device identifier.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Public key.
    pub fn public_key(&self) -> DevicePublicKey {
        self.public_key
    }

    /// Metadata generation.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Metadata state.
    pub fn state(&self) -> IdentityState {
        self.state
    }
}

/// Identifies the identity a live session was opened against.
///
/// A binding is a plain value: it can be persisted with a session record and
/// checked later with [`IdentityLifecycle::validate_session_binding`]. It does
/// not invalidate anything by itself; transport and runtime enforcement would
/// have to call the check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SessionBinding {
    device_id: DeviceId,
    generation: u64,
}

impl SessionBinding {
    /// Build a binding from a device id and generation.
    ///
    /// Use this to reconstruct a binding that a runtime persisted with its
    /// session state.
    pub fn new(device_id: DeviceId, generation: u64) -> Self {
        Self {
            device_id,
            generation,
        }
    }

    /// Device id the session was bound to.
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    /// Generation the session was bound to.
    pub fn generation(&self) -> u64 {
        self.generation
    }
}

/// Signed request to replace one device identity with another.
///
/// The record is signed by the device that is being replaced (the old key), so
/// a receiver that already trusts `old_public_key` can authenticate the
/// replacement. It is a primitive: nothing here delivers, applies or
/// acknowledges an update, and it is not a remote revocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IdentityUpdate {
    old_device_id: DeviceId,
    new_public_key: DevicePublicKey,
    new_generation: u64,
    nonce: u64,
    expires_at: u64,
    signature: SignatureBytes,
}

impl IdentityUpdate {
    /// Sign a replacement of `old_key` by `new_public_key` at `new_generation`.
    ///
    /// `nonce` is opaque caller-chosen data (for example a random number) that
    /// is covered by the signature; `expires_at` is a Unix time in seconds.
    /// Expiry is enforced by [`Self::verify`], not here, so a caller can build
    /// and inspect an update before deciding when it may be used.
    pub fn sign(
        old_key: &DeviceKey,
        new_public_key: DevicePublicKey,
        new_generation: u64,
        nonce: u64,
        expires_at: u64,
    ) -> Result<Self, LifecycleError> {
        if new_generation == 0 {
            return Err(LifecycleError::InvalidIdentityUpdate {
                detail: "new generation must be at least 1",
            });
        }
        let old_device_id = old_key.device_id();
        if new_public_key.device_id() == old_device_id {
            return Err(LifecycleError::InvalidIdentityUpdate {
                detail: "replacement key must differ from the old key",
            });
        }
        let message = update_message(
            &old_device_id,
            &new_public_key,
            new_generation,
            nonce,
            expires_at,
        );
        let signature = old_key.sign(&message);
        Ok(Self {
            old_device_id,
            new_public_key,
            new_generation,
            nonce,
            expires_at,
            signature,
        })
    }

    /// Device id of the identity that signed the update.
    pub fn old_device_id(&self) -> DeviceId {
        self.old_device_id
    }

    /// Public key the update would install.
    pub fn new_public_key(&self) -> DevicePublicKey {
        self.new_public_key
    }

    /// Device id the update would install, derived from the public key.
    pub fn new_device_id(&self) -> DeviceId {
        self.new_public_key.device_id()
    }

    /// Generation the update would install.
    pub fn new_generation(&self) -> u64 {
        self.new_generation
    }

    /// Caller-chosen nonce covered by the signature.
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Signature over the canonical update message.
    ///
    /// Returned by value because [`SignatureBytes`] is a small `Copy` wrapper.
    /// It is only useful together with [`Self::from_parts`].
    pub fn signature(&self) -> SignatureBytes {
        self.signature
    }

    /// Rebuild an update from stored fields and verify its signature.
    ///
    /// This is the deserialization path for durable stores. It checks the
    /// structural invariants and the Ed25519 signature against
    /// `old_public_key`, but deliberately does not check expiry: a stored
    /// record can age out after it was accepted, and the caller must apply its
    /// own freshness policy. Use [`Self::verify`] for a fresh network update.
    pub fn from_parts(
        old_device_id: DeviceId,
        new_public_key: DevicePublicKey,
        new_generation: u64,
        nonce: u64,
        expires_at: u64,
        signature: SignatureBytes,
        old_public_key: &DevicePublicKey,
    ) -> Result<Self, LifecycleError> {
        if old_device_id != old_public_key.device_id() {
            return Err(LifecycleError::IdentityUpdateSigner {
                expected: old_public_key.device_id(),
                actual: old_device_id,
            });
        }
        if new_generation == 0 {
            return Err(LifecycleError::InvalidIdentityUpdate {
                detail: "new generation must be at least 1",
            });
        }
        if new_public_key.device_id() == old_device_id {
            return Err(LifecycleError::InvalidIdentityUpdate {
                detail: "replacement key must differ from the old key",
            });
        }
        let update = Self {
            old_device_id,
            new_public_key,
            new_generation,
            nonce,
            expires_at,
            signature,
        };
        old_public_key
            .verify(&update.message(), &signature)
            .map_err(|_| LifecycleError::InvalidIdentityUpdateSignature)?;
        Ok(update)
    }

    /// Expiry as Unix seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Check that the update was signed by `old_public_key` and is not expired.
    ///
    /// This authenticates the record only. It does not know the current
    /// identity, so replay and stale-generation checks live in
    /// [`IdentityLifecycle::verify_identity_update`].
    pub fn verify(&self, old_public_key: &DevicePublicKey) -> Result<(), LifecycleError> {
        if self.old_device_id != old_public_key.device_id() {
            return Err(LifecycleError::IdentityUpdateSigner {
                expected: old_public_key.device_id(),
                actual: self.old_device_id,
            });
        }
        if self.new_generation == 0 {
            return Err(LifecycleError::InvalidIdentityUpdate {
                detail: "new generation must be at least 1",
            });
        }
        if self.new_public_key.device_id() == self.old_device_id {
            return Err(LifecycleError::InvalidIdentityUpdate {
                detail: "replacement key must differ from the old key",
            });
        }
        old_public_key
            .verify(&self.message(), &self.signature)
            .map_err(|_| LifecycleError::InvalidIdentityUpdateSignature)?;
        if self.expires_at <= unix_now() {
            return Err(LifecycleError::ExpiredIdentityUpdate);
        }
        Ok(())
    }

    fn message(&self) -> Vec<u8> {
        update_message(
            &self.old_device_id,
            &self.new_public_key,
            self.new_generation,
            self.nonce,
            self.expires_at,
        )
    }
}

/// Build the signed message: domain separator plus the fixed fields.
fn update_message(
    old_device_id: &DeviceId,
    new_public_key: &DevicePublicKey,
    new_generation: u64,
    nonce: u64,
    expires_at: u64,
) -> Vec<u8> {
    let mut message =
        Vec::with_capacity(IDENTITY_UPDATE_DOMAIN.len() + IDENTITY_UPDATE_PAYLOAD_LEN);
    message.extend_from_slice(IDENTITY_UPDATE_DOMAIN);
    message.extend_from_slice(old_device_id.as_bytes());
    message.extend_from_slice(&new_public_key.to_bytes());
    message.extend_from_slice(&new_generation.to_be_bytes());
    message.extend_from_slice(&nonce.to_be_bytes());
    message.extend_from_slice(&expires_at.to_be_bytes());
    message
}

/// Current Unix time in seconds, saturating at the epoch.
fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Token returned by [`IdentityLifecycle::unlock`].
///
/// Software stores need no unlock step; the token exists so a future
/// vault-backed store can return the same shape after a real unlock.
#[derive(Debug, PartialEq, Eq)]
pub struct UnlockToken {
    _sealed: (),
}

/// What [`IdentityLifecycle::recover`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Recovery {
    /// No journal existed; nothing was touched.
    Nothing,
    /// An interrupted rotation was rolled back to the old identity.
    RolledBack,
    /// The new identity had already been committed; the journal was cleaned up.
    Finished,
}

/// Errors returned by lifecycle operations.
#[derive(Debug, thiserror::Error)]
pub enum LifecycleError {
    /// A different identity already occupies the store.
    #[error("a different identity already exists")]
    Conflict,
    /// Metadata and key describe different devices.
    #[error("metadata says device {metadata} but the stored key is {key}")]
    IdentityReplaced {
        /// Device id from metadata.
        metadata: DeviceId,
        /// Device id of the stored key.
        key: DeviceId,
    },
    /// The identity is revoked locally.
    #[error("identity has been revoked")]
    Revoked,
    /// Metadata bytes are malformed, truncated or inconsistent.
    #[error("identity metadata at {path} is corrupt: {detail}")]
    CorruptMetadata {
        /// Metadata path.
        path: PathBuf,
        /// Why the record was rejected.
        detail: &'static str,
    },
    /// Metadata exists but the private key does not.
    #[error("identity key is missing")]
    MissingKey,
    /// The private key exists but the metadata does not.
    #[error("identity metadata is missing")]
    MissingMetadata,
    /// The underlying key store failed.
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    /// A lifecycle file operation failed.
    #[error("lifecycle I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying cause.
        #[source]
        source: std::io::Error,
    },
    /// Another rotation holds the journal, or a journal must be recovered first.
    #[error("another rotation is in progress; run recover first")]
    Busy,
    /// A backup is older than the identity already in the target.
    #[error("backup generation {backup} is older than target generation {target}")]
    StaleBackup {
        /// Generation of the backup being restored.
        backup: u64,
        /// Generation already present in the target.
        target: u64,
    },
    /// The target of a backup or restore is not empty.
    #[error("target already holds identity material")]
    TargetNotEmpty,
    /// A copied pair did not read back as written.
    #[error("verification failed for {field}: expected {expected}, found {actual}")]
    BackupMismatch {
        /// Field that differed.
        field: &'static str,
        /// Value that was written.
        expected: String,
        /// Value that was read back.
        actual: String,
    },
    /// A journal is present but the state cannot be resolved safely.
    #[error("rotation journal needs manual inspection: {detail}")]
    IncompleteJournal {
        /// Why recovery stopped.
        detail: &'static str,
    },
    /// The journal record itself is malformed.
    #[error("rotation journal is corrupt: {detail}")]
    CorruptJournal {
        /// Why the record was rejected.
        detail: &'static str,
    },
    /// The identity is locked and this store has no unlock path.
    #[error("identity is locked; this store has no unlock path")]
    Locked,
    /// The generation counter would overflow.
    #[error("identity generation would overflow")]
    GenerationOverflow,
    /// The identity history record is malformed.
    #[error("identity history at {path} is corrupt: {detail}")]
    CorruptHistory {
        /// History path.
        path: PathBuf,
        /// Why the record was rejected.
        detail: &'static str,
    },
    /// A backup or update belongs to an identity that was already replaced.
    #[error("identity {device} was superseded by a newer identity")]
    SupersededIdentity {
        /// Device id that is no longer current.
        device: DeviceId,
    },
    /// A session binding was issued for a different or older identity.
    #[error(
        "session binding for generation {bound_generation} is stale; current generation is {current_generation}"
    )]
    StaleSession {
        /// Generation the session was bound to.
        bound_generation: u64,
        /// Generation of the current identity.
        current_generation: u64,
    },
    /// An identity update was signed by a key that is not the expected one.
    #[error("identity update was signed by {actual}, expected {expected}")]
    IdentityUpdateSigner {
        /// Device id of the key the caller checked against.
        expected: DeviceId,
        /// Device id recorded in the update.
        actual: DeviceId,
    },
    /// An identity update is past its expiry.
    #[error("identity update has expired")]
    ExpiredIdentityUpdate,
    /// An identity update targets a generation that is not newer.
    #[error("identity update targets generation {update}, current generation is {current}")]
    StaleIdentityUpdate {
        /// Generation the update would install.
        update: u64,
        /// Generation of the current identity.
        current: u64,
    },
    /// An identity update signature did not verify.
    #[error("identity update signature is invalid")]
    InvalidIdentityUpdateSignature,
    /// An identity update is internally inconsistent.
    #[error("identity update is invalid: {detail}")]
    InvalidIdentityUpdate {
        /// Why the update was rejected.
        detail: &'static str,
    },
}

/// One identity directory: a [`KeyStore`] for the private key plus the
/// metadata, journal and backup files beside it.
pub struct IdentityLifecycle {
    dir: PathBuf,
    store: Box<dyn KeyStore>,
}

impl fmt::Debug for IdentityLifecycle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityLifecycle")
            .field("dir", &self.dir)
            .finish_non_exhaustive()
    }
}

/// Outcome of a `create_new` metadata or journal write.
enum CreateOutcome {
    /// The record was written.
    Written,
    /// A record already existed and was left untouched.
    Exists,
}

impl IdentityLifecycle {
    /// Use `dir` with a [`FileKeyStore`] at `dir/device.key` for the private key.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        let dir = dir.into();
        let store = FileKeyStore::new(dir.join(KEY_FILE_NAME));
        Self {
            dir,
            store: Box::new(store),
        }
    }

    /// Use `dir` for metadata and rotation files, with a caller-provided key
    /// store for the private key.
    ///
    /// The store may be a platform vault or an in-memory store; lifecycle
    /// semantics do not change. Rotation recovery needs the backup slot, which
    /// always lives in `dir`.
    pub fn with_key_store(dir: impl Into<PathBuf>, store: Box<dyn KeyStore>) -> Self {
        Self {
            dir: dir.into(),
            store,
        }
    }

    /// Directory that holds the metadata, journal and backup files.
    pub fn directory(&self) -> &Path {
        &self.dir
    }

    fn metadata_path(&self) -> PathBuf {
        self.dir.join(METADATA_FILE_NAME)
    }

    fn journal_path(&self) -> PathBuf {
        self.dir.join(JOURNAL_FILE_NAME)
    }

    fn history_path(&self) -> PathBuf {
        self.dir.join(HISTORY_FILE_NAME)
    }

    fn backup_store(&self) -> FileKeyStore {
        FileKeyStore::new(self.dir.join(BACKUP_KEY_FILE_NAME))
    }

    fn io(&self, path: &Path, source: std::io::Error) -> LifecycleError {
        LifecycleError::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    fn ensure_dir(&self) -> Result<(), LifecycleError> {
        fs::create_dir_all(&self.dir).map_err(|source| self.io(&self.dir, source))
    }

    fn ensure_no_journal(&self) -> Result<(), LifecycleError> {
        if self.read_journal()?.is_some() {
            return Err(LifecycleError::Busy);
        }
        Ok(())
    }

    /// Read at most `limit` bytes, returning `None` when the file is absent.
    fn read_bounded(&self, path: &Path, limit: usize) -> Result<Option<Vec<u8>>, LifecycleError> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(self.io(path, err)),
        };
        let mut limited = file.take(limit as u64 + 1);
        let mut buf = Vec::new();
        limited
            .read_to_end(&mut buf)
            .map_err(|err| self.io(path, err))?;
        Ok(Some(buf))
    }

    fn read_metadata(&self) -> Result<Option<IdentityMetadata>, LifecycleError> {
        let path = self.metadata_path();
        match self.read_bounded(&path, METADATA_LEN)? {
            None => Ok(None),
            Some(bytes) => IdentityMetadata::decode(&bytes)
                .map(Some)
                .map_err(|detail| LifecycleError::CorruptMetadata { path, detail }),
        }
    }

    /// Write metadata only when no record exists.
    fn write_metadata_new(
        &self,
        metadata: IdentityMetadata,
    ) -> Result<CreateOutcome, LifecycleError> {
        self.ensure_dir()?;
        let path = self.metadata_path();
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => return Ok(CreateOutcome::Exists),
            Err(err) => return Err(self.io(&path, err)),
        };
        let bytes = metadata.to_bytes();
        if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(self.io(&path, err));
        }
        #[cfg(unix)]
        sync_dir(&self.dir)?;
        Ok(CreateOutcome::Written)
    }

    /// Atomically replace metadata through a temporary file and a rename.
    fn write_metadata_replace(&self, metadata: IdentityMetadata) -> Result<(), LifecycleError> {
        self.ensure_dir()?;
        let path = self.metadata_path();
        let temp = self.dir.join(METADATA_TEMP_FILE_NAME);
        let bytes = metadata.to_bytes();
        write_file_synced(&temp, &bytes).map_err(|err| self.io(&temp, err))?;
        if let Err(err) = fs::rename(&temp, &path) {
            let _ = fs::remove_file(&temp);
            return Err(self.io(&path, err));
        }
        #[cfg(unix)]
        sync_dir(&self.dir)?;
        Ok(())
    }

    fn read_journal(&self) -> Result<Option<RotationJournal>, LifecycleError> {
        let path = self.journal_path();
        match self.read_bounded(&path, JOURNAL_LEN)? {
            None => Ok(None),
            Some(bytes) => RotationJournal::decode(&bytes)
                .map(Some)
                .map_err(|detail| LifecycleError::CorruptJournal { detail }),
        }
    }

    fn read_history(&self) -> Result<Option<IdentityHistory>, LifecycleError> {
        let path = self.history_path();
        match self.read_bounded(&path, HISTORY_MAX_LEN)? {
            None => Ok(None),
            Some(bytes) => IdentityHistory::decode(&bytes)
                .map(Some)
                .map_err(|detail| LifecycleError::CorruptHistory { path, detail }),
        }
    }

    fn write_history(&self, history: &IdentityHistory) -> Result<(), LifecycleError> {
        self.ensure_dir()?;
        let path = self.history_path();
        let temp = self.dir.join(HISTORY_TEMP_FILE_NAME);
        let bytes = history.to_bytes();
        write_file_synced(&temp, &bytes).map_err(|err| self.io(&temp, err))?;
        if let Err(err) = fs::rename(&temp, &path) {
            let _ = fs::remove_file(&temp);
            return Err(self.io(&path, err));
        }
        #[cfg(unix)]
        sync_dir(&self.dir)?;
        Ok(())
    }

    /// Merge one committed rotation into the history.
    fn commit_history(
        &self,
        generation: u64,
        superseded: &[u8; PUBLIC_KEY_LEN],
    ) -> Result<(), LifecycleError> {
        let mut history = self.read_history()?.unwrap_or_default();
        history.record_commit(generation, superseded);
        self.write_history(&history)
    }

    /// Create the journal with `create_new`: this is the rotation lock.
    fn create_journal(&self, journal: RotationJournal) -> Result<(), LifecycleError> {
        self.ensure_dir()?;
        let path = self.journal_path();
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == ErrorKind::AlreadyExists => return Err(LifecycleError::Busy),
            Err(err) => return Err(self.io(&path, err)),
        };
        let bytes = journal.to_bytes();
        if let Err(err) = file.write_all(&bytes).and_then(|()| file.sync_all()) {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(self.io(&path, err));
        }
        #[cfg(unix)]
        sync_dir(&self.dir)?;
        Ok(())
    }

    fn update_journal_phase(&self, phase: JournalPhase) -> Result<(), LifecycleError> {
        let mut journal = self
            .read_journal()?
            .ok_or(LifecycleError::IncompleteJournal {
                detail: "journal disappeared during rotation",
            })?;
        journal.phase = phase;
        let path = self.journal_path();
        let temp = self.dir.join(JOURNAL_TEMP_FILE_NAME);
        let bytes = journal.to_bytes();
        write_file_synced(&temp, &bytes).map_err(|err| self.io(&temp, err))?;
        if let Err(err) = fs::rename(&temp, &path) {
            let _ = fs::remove_file(&temp);
            return Err(self.io(&path, err));
        }
        #[cfg(unix)]
        sync_dir(&self.dir)?;
        Ok(())
    }

    fn remove_journal(&self) -> Result<(), LifecycleError> {
        let path = self.journal_path();
        match fs::remove_file(&path) {
            Ok(()) => {
                #[cfg(unix)]
                sync_dir(&self.dir)?;
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(self.io(&path, err)),
        }
    }

    fn read_pair(&self) -> Result<StoredPair, LifecycleError> {
        Ok(StoredPair {
            metadata: self.read_metadata()?,
            key: self.store.load()?,
        })
    }

    /// Classify the stored pair: a verified active identity, an empty store, or
    /// a typed inconsistency.
    fn classify_pair(&self) -> Result<Option<Identity>, LifecycleError> {
        let pair = self.read_pair()?;
        // A revoked identity is never recreated, even when its key is gone.
        if pair
            .metadata
            .is_some_and(|metadata| metadata.state() == IdentityState::Revoked)
        {
            return Err(LifecycleError::Revoked);
        }
        match (pair.key, pair.metadata) {
            (Some(key), Some(metadata)) => check_existing(key, metadata).map(Some),
            (None, Some(_)) => Err(LifecycleError::MissingKey),
            (Some(_), None) => Err(LifecycleError::MissingMetadata),
            (None, None) => Ok(None),
        }
    }

    /// Load the active identity without the journal check.
    fn load_identity(&self) -> Result<Identity, LifecycleError> {
        let metadata = self
            .read_metadata()?
            .ok_or(LifecycleError::MissingMetadata)?;
        if metadata.state() == IdentityState::Revoked {
            return Err(LifecycleError::Revoked);
        }
        let key = self.store.load()?.ok_or(LifecycleError::MissingKey)?;
        if key.device_id() != metadata.device_id() || key.public_key() != metadata.public_key() {
            return Err(LifecycleError::IdentityReplaced {
                metadata: metadata.device_id(),
                key: key.device_id(),
            });
        }
        Ok(Identity { key, metadata })
    }

    /// Create an identity if the store is empty, or return the matching one.
    ///
    /// Idempotent when metadata and key already describe the same active
    /// identity. Returns [`LifecycleError::Conflict`] when a different identity
    /// exists, and [`LifecycleError::Revoked`] for a revoked one: revoked
    /// identities are never silently recreated. If metadata cannot be written,
    /// the key written by this call is rolled back.
    pub fn create(&self) -> Result<Identity, LifecycleError> {
        self.ensure_no_journal()?;
        if let Some(identity) = self.classify_pair()? {
            return Ok(identity);
        }

        let key = DeviceKey::generate();
        match self.store.save(&key) {
            Ok(()) => {}
            Err(KeyStoreError::AlreadyExists) => return self.create_after_race(),
            Err(err) => return Err(err.into()),
        }

        let metadata = IdentityMetadata::from_key(0, IdentityState::Active, &key);
        match self.write_metadata_new(metadata) {
            Ok(CreateOutcome::Written) => Ok(Identity { key, metadata }),
            Ok(CreateOutcome::Exists) => {
                // A concurrent writer created metadata while this call wrote the
                // key. Keep the identity only if it is the same one.
                match self.read_pair() {
                    Ok(StoredPair {
                        key: Some(stored),
                        metadata: Some(existing),
                    }) if stored.device_id() == key.device_id()
                        && existing.device_id() == key.device_id() =>
                    {
                        Ok(Identity {
                            key,
                            metadata: existing,
                        })
                    }
                    _ => {
                        let _ = self.store.clear();
                        Err(LifecycleError::Conflict)
                    }
                }
            }
            Err(err) => {
                // Roll the key back so a failed create leaves an empty store.
                let _ = self.store.clear();
                Err(err)
            }
        }
    }

    /// Retry classification after losing a key-save race.
    fn create_after_race(&self) -> Result<Identity, LifecycleError> {
        const ATTEMPTS: u32 = 50;
        const DELAY: Duration = Duration::from_millis(10);
        for attempt in 0..ATTEMPTS {
            match self.classify_pair() {
                Ok(Some(identity)) => return Ok(identity),
                Ok(None) => {}
                Err(LifecycleError::MissingMetadata) if attempt + 1 < ATTEMPTS => {
                    std::thread::sleep(DELAY);
                    continue;
                }
                Err(err) => return Err(err),
            }
            if attempt + 1 < ATTEMPTS {
                std::thread::sleep(DELAY);
            }
        }
        Err(LifecycleError::MissingMetadata)
    }

    /// Load the active identity.
    ///
    /// The key and metadata must agree, metadata must say `Active`, and no
    /// rotation journal may be pending. Errors are distinct:
    /// [`LifecycleError::MissingMetadata`], [`LifecycleError::MissingKey`],
    /// [`LifecycleError::CorruptMetadata`], [`LifecycleError::IdentityReplaced`]
    /// and [`LifecycleError::Revoked`].
    pub fn load(&self) -> Result<Identity, LifecycleError> {
        self.ensure_no_journal()?;
        self.load_identity()
    }

    /// Copy the active identity into an empty target lifecycle.
    ///
    /// The copied key and metadata are re-read from the target and verified
    /// against the source device id, generation and public key. A non-empty
    /// target is refused.
    pub fn backup_to(&self, target: &IdentityLifecycle) -> Result<(), LifecycleError> {
        let source = self.load()?;
        target.ensure_no_journal()?;
        let target_pair = target.read_pair()?;
        if target_pair.metadata.is_some() || target_pair.key.is_some() {
            return Err(LifecycleError::TargetNotEmpty);
        }

        match target.store.save(&source.key) {
            Ok(()) => {}
            Err(KeyStoreError::AlreadyExists) => return Err(LifecycleError::TargetNotEmpty),
            Err(err) => return Err(err.into()),
        }
        match target.write_metadata_new(source.metadata) {
            Ok(CreateOutcome::Written) => {}
            Ok(CreateOutcome::Exists) => {
                let _ = target.store.clear();
                return Err(LifecycleError::TargetNotEmpty);
            }
            Err(err) => {
                let _ = target.store.clear();
                return Err(err);
            }
        }

        if let Err(err) = verify_copy(target, &source) {
            let _ = target.store.clear();
            let _ = fs::remove_file(target.metadata_path());
            return Err(err);
        }
        Ok(())
    }

    /// Restore a backup into an empty target lifecycle.
    ///
    /// The target is never silently replaced. When target metadata exists the
    /// restore is refused: an older backup yields
    /// [`LifecycleError::StaleBackup`], anything else
    /// [`LifecycleError::Conflict`]. A target with a key but no metadata yields
    /// [`LifecycleError::TargetNotEmpty`]. With no metadata, the target's
    /// identity history is consulted: a superseded device id yields
    /// [`LifecycleError::SupersededIdentity`], a generation below the
    /// watermark yields [`LifecycleError::StaleBackup`].
    pub fn restore_from(&self, source: &IdentityLifecycle) -> Result<Identity, LifecycleError> {
        let backup = source.load()?;
        self.ensure_no_journal()?;

        if let Some(existing) = self.read_metadata()? {
            if backup.generation() < existing.generation() {
                return Err(LifecycleError::StaleBackup {
                    backup: backup.generation(),
                    target: existing.generation(),
                });
            }
            return Err(LifecycleError::Conflict);
        }
        if load_retrying_truncated(self.store.as_ref())?.is_some() {
            return Err(LifecycleError::TargetNotEmpty);
        }

        let history = self.read_history()?;
        if let Some(history) = &history {
            // A superseded identity is the more specific refusal; the
            // generation watermark catches everything older.
            if history.is_superseded(backup.device_id()) {
                return Err(LifecycleError::SupersededIdentity {
                    device: backup.device_id(),
                });
            }
            if backup.generation() < history.watermark() {
                return Err(LifecycleError::StaleBackup {
                    backup: backup.generation(),
                    target: history.watermark(),
                });
            }
        }

        match self.store.save(&backup.key) {
            Ok(()) => {}
            Err(KeyStoreError::AlreadyExists) => return Err(LifecycleError::TargetNotEmpty),
            Err(err) => return Err(err.into()),
        }

        // Record the restored generation before metadata becomes visible. A
        // rotation needs metadata, so it cannot start until the write below;
        // by then the watermark already covers this identity. A failure here
        // clears the key again and leaves the history advanced (fail closed).
        let mut merged = history.unwrap_or_default();
        merged.record_restore(backup.generation());
        if let Err(err) = self.write_history(&merged) {
            let _ = self.store.clear();
            return Err(err);
        }

        match self.write_metadata_new(backup.metadata) {
            Ok(CreateOutcome::Written) => {}
            Ok(CreateOutcome::Exists) => {
                let _ = self.store.clear();
                return Err(LifecycleError::Conflict);
            }
            Err(err) => {
                let _ = self.store.clear();
                return Err(err);
            }
        }

        match self.load_identity() {
            Ok(identity) => Ok(identity),
            Err(err) => {
                let _ = self.store.clear();
                let _ = fs::remove_file(self.metadata_path());
                Err(err)
            }
        }
    }

    /// Replace the identity with a freshly generated key and increment generation.
    ///
    /// Recoverable journal protocol: the old identity is preserved in the
    /// backup slot until the new key is written, verified and the metadata is
    /// committed. A failure rolls back when possible; if rollback also fails,
    /// the journal stays and [`IdentityLifecycle::recover`] decides on the next
    /// startup. Concurrent rotations serialize on the journal; the loser gets
    /// [`LifecycleError::Busy`].
    pub fn rotate(&self) -> Result<Identity, LifecycleError> {
        let current = self.load()?;
        let target_generation = current
            .generation()
            .checked_add(1)
            .ok_or(LifecycleError::GenerationOverflow)?;
        let journal = RotationJournal {
            phase: JournalPhase::Prepared,
            old_device_id: *current.device_id().as_bytes(),
            old_generation: current.generation(),
            target_generation,
        };
        self.create_journal(journal)?;

        // Re-read under the lock: another rotation may have completed between
        // the read above and the journal create.
        match self.load_identity() {
            Ok(again)
                if again.device_id() == current.device_id()
                    && again.generation() == current.generation() => {}
            Ok(_) => {
                let _ = self.remove_journal();
                return Err(LifecycleError::Busy);
            }
            Err(err) => {
                let _ = self.remove_journal();
                return Err(err);
            }
        }

        match self.rotate_locked(&current, journal) {
            Ok(identity) => Ok(identity),
            Err(err) => {
                // Deterministic best-effort rollback. If it fails the journal
                // and backup stay for recover() on the next startup.
                let _ = self.recover();
                Err(err)
            }
        }
    }

    fn rotate_locked(
        &self,
        current: &Identity,
        journal: RotationJournal,
    ) -> Result<Identity, LifecycleError> {
        if self.backup_store().load()?.is_some() {
            return Err(LifecycleError::IncompleteJournal {
                detail: "backup slot is not empty",
            });
        }
        match self.backup_store().save(&current.key) {
            Ok(()) => {}
            Err(KeyStoreError::AlreadyExists) => {
                return Err(LifecycleError::IncompleteJournal {
                    detail: "backup slot was filled concurrently",
                })
            }
            Err(err) => return Err(err.into()),
        }
        self.update_journal_phase(JournalPhase::BackedUp)?;

        self.store.clear()?;
        self.update_journal_phase(JournalPhase::Cleared)?;

        let new_key = DeviceKey::generate();
        self.store.save(&new_key)?;
        let stored = self.store.load()?.ok_or(LifecycleError::MissingKey)?;
        if stored.device_id() != new_key.device_id() {
            return Err(LifecycleError::IdentityReplaced {
                metadata: new_key.device_id(),
                key: stored.device_id(),
            });
        }
        self.update_journal_phase(JournalPhase::Installed)?;

        let new_metadata =
            IdentityMetadata::from_key(journal.target_generation, IdentityState::Active, &new_key);
        self.write_metadata_replace(new_metadata)?;

        let identity = self.load_identity()?;
        if identity.device_id() != new_key.device_id()
            || identity.generation() != journal.target_generation
        {
            return Err(LifecycleError::IncompleteJournal {
                detail: "rotation commit did not verify",
            });
        }

        // The metadata commit is already durable; record it in the public
        // history before releasing the journal. `recover` retries this when a
        // crash happens in between.
        self.commit_history(journal.target_generation, &journal.old_device_id)?;

        self.backup_store().clear()?;
        self.remove_journal()?;
        Ok(identity)
    }

    /// Resolve a rotation left behind by a crash.
    ///
    /// Deterministic decision:
    ///
    /// 1. If metadata is at the journal's target generation, active and agrees
    ///    with the live key, the rotation had committed: clean up and report
    ///    [`Recovery::Finished`].
    /// 2. Otherwise roll back to the old identity from the backup slot and
    ///    report [`Recovery::RolledBack`]. This includes a crash after the new
    ///    key was saved but before metadata was committed.
    /// 3. If the journal exists without a usable backup and the old identity is
    ///    not intact, fail closed with [`LifecycleError::IncompleteJournal`]:
    ///    nothing is deleted or overwritten.
    ///
    /// Returns [`Recovery::Nothing`] when no journal exists.
    pub fn recover(&self) -> Result<Recovery, LifecycleError> {
        let journal = match self.read_journal()? {
            Some(journal) => journal,
            None => return Ok(Recovery::Nothing),
        };
        let metadata = self.read_metadata()?;
        let live = self.store.load()?;
        let backup = self.backup_store().load()?;

        if rotation_committed(journal, metadata, live.as_ref()) {
            // A crash may have happened after the metadata commit but before
            // the history write; finish it now, idempotently.
            self.commit_history(journal.target_generation, &journal.old_device_id)?;
            self.backup_store().clear()?;
            self.remove_journal()?;
            return Ok(Recovery::Finished);
        }

        guard_rollback(journal, &metadata)?;

        let backup_key = match backup {
            Some(key) => key,
            None => {
                // No backup: only safe when the old identity is fully intact.
                match (&metadata, &live) {
                    (Some(meta), Some(key))
                        if meta.generation() == journal.old_generation
                            && meta.device_id().as_bytes() == &journal.old_device_id
                            && key.device_id().as_bytes() == &journal.old_device_id =>
                    {
                        self.remove_journal()?;
                        return Ok(Recovery::RolledBack);
                    }
                    _ => {
                        return Err(LifecycleError::IncompleteJournal {
                            detail: "journal has no backup and the old identity is not intact",
                        })
                    }
                }
            }
        };
        if backup_key.device_id().as_bytes() != &journal.old_device_id {
            return Err(LifecycleError::IncompleteJournal {
                detail: "backup key does not match the journal",
            });
        }

        self.restore_old(journal, &backup_key)?;
        Ok(Recovery::RolledBack)
    }

    fn restore_old(
        &self,
        journal: RotationJournal,
        backup_key: &DeviceKey,
    ) -> Result<(), LifecycleError> {
        // Remove any live key that is not the old one.
        match self.store.load()? {
            Some(key) if key.device_id().as_bytes() == &journal.old_device_id => {}
            Some(_) => self.store.clear()?,
            None => {}
        }
        if self.store.load()?.is_none() {
            self.store.save(backup_key)?;
        }

        let old_metadata =
            IdentityMetadata::from_key(journal.old_generation, IdentityState::Active, backup_key);
        match self.read_metadata()? {
            Some(existing) if existing == old_metadata => {}
            _ => self.write_metadata_replace(old_metadata)?,
        }

        let restored = self.load_identity()?;
        if restored.device_id() != backup_key.device_id()
            || restored.generation() != journal.old_generation
        {
            return Err(LifecycleError::IncompleteJournal {
                detail: "rollback verification failed",
            });
        }

        self.backup_store().clear()?;
        self.remove_journal()?;
        Ok(())
    }

    /// Revoke the identity locally: metadata first, then the key.
    ///
    /// After this returns (even when clearing the key fails) [`Self::load`]
    /// refuses the identity. This is a local action: no peer is notified and no
    /// remote copy is revoked. Idempotent when already revoked.
    pub fn revoke(&self) -> Result<(), LifecycleError> {
        self.ensure_no_journal()?;
        let metadata = self
            .read_metadata()?
            .ok_or(LifecycleError::MissingMetadata)?;
        if metadata.state() == IdentityState::Revoked {
            self.store.clear()?;
            return Ok(());
        }
        self.write_metadata_replace(metadata.with_state(IdentityState::Revoked))?;
        self.store.clear()?;
        Ok(())
    }

    /// Export the public half only.
    ///
    /// Reads metadata, never the key store, so no seed is loaded or returned.
    pub fn export_public(&self) -> Result<PublicIdentity, LifecycleError> {
        self.ensure_no_journal()?;
        let metadata = self
            .read_metadata()?
            .ok_or(LifecycleError::MissingMetadata)?;
        Ok(PublicIdentity {
            device_id: metadata.device_id(),
            public_key: metadata.public_key(),
            generation: metadata.generation(),
            state: metadata.state(),
        })
    }

    /// Binding of a session to the current identity.
    ///
    /// Returns [`LifecycleError::Revoked`] when the identity is revoked and
    /// [`LifecycleError::Busy`] while a rotation needs recovery. The binding is
    /// only data: nothing in this crate enforces it on a transport.
    pub fn session_binding(&self) -> Result<SessionBinding, LifecycleError> {
        let identity = self.load()?;
        Ok(SessionBinding {
            device_id: identity.device_id(),
            generation: identity.generation(),
        })
    }

    /// Check a binding against the current identity.
    ///
    /// A binding from before a rotation, from another device, or from before a
    /// revocation is [`LifecycleError::StaleSession`]. This validates the
    /// identity record; it does not terminate or re-authenticate a connection.
    pub fn validate_session_binding(&self, binding: &SessionBinding) -> Result<(), LifecycleError> {
        self.ensure_no_journal()?;
        let metadata = self
            .read_metadata()?
            .ok_or(LifecycleError::MissingMetadata)?;
        if metadata.state() != IdentityState::Active {
            return Err(LifecycleError::StaleSession {
                bound_generation: binding.generation,
                current_generation: metadata.generation(),
            });
        }
        let identity = self.load_identity()?;
        if identity.device_id() != binding.device_id || identity.generation() != binding.generation
        {
            return Err(LifecycleError::StaleSession {
                bound_generation: binding.generation,
                current_generation: identity.generation(),
            });
        }
        Ok(())
    }

    /// Authenticate an [`IdentityUpdate`] against the current identity.
    ///
    /// The update must be signed by the current device key, target a newer
    /// generation and not be expired. Replaying an update that was already
    /// applied fails the generation check
    /// ([`LifecycleError::StaleIdentityUpdate`]); the signed nonce is kept for
    /// a future delivery protocol, not stored here. Nothing is applied.
    pub fn verify_identity_update(&self, update: &IdentityUpdate) -> Result<(), LifecycleError> {
        self.ensure_no_journal()?;
        let metadata = self
            .read_metadata()?
            .ok_or(LifecycleError::MissingMetadata)?;
        if metadata.state() != IdentityState::Active {
            return Err(LifecycleError::Revoked);
        }
        if update.old_device_id() != metadata.device_id() {
            return Err(LifecycleError::SupersededIdentity {
                device: update.old_device_id(),
            });
        }
        if update.new_generation() <= metadata.generation() {
            return Err(LifecycleError::StaleIdentityUpdate {
                update: update.new_generation(),
                current: metadata.generation(),
            });
        }
        update.verify(&metadata.public_key())
    }

    /// Unlock the identity.
    ///
    /// Software stores have nothing to unlock, so this is a no-op that returns
    /// a token. A future vault-backed store would return
    /// [`LifecycleError::Locked`] when it cannot unlock; this store never does.
    pub fn unlock(&self) -> Result<UnlockToken, LifecycleError> {
        Ok(UnlockToken { _sealed: () })
    }
}

/// Key and metadata exactly as stored, without consistency checks.
struct StoredPair {
    key: Option<DeviceKey>,
    metadata: Option<IdentityMetadata>,
}

/// Public rollback watermark and superseded device ids.
///
/// Entries are raw device-id bytes, newest first. The watermark is
/// authoritative; the bounded list is defence in depth and drops its oldest
/// entry once [`MAX_SUPERSEDED_DEVICES`] is reached.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct IdentityHistory {
    watermark: u64,
    superseded: Vec<[u8; PUBLIC_KEY_LEN]>,
}

impl IdentityHistory {
    fn watermark(&self) -> u64 {
        self.watermark
    }

    fn is_superseded(&self, device_id: DeviceId) -> bool {
        self.superseded
            .iter()
            .any(|entry| entry == device_id.as_bytes())
    }

    fn record_commit(&mut self, generation: u64, superseded: &[u8; PUBLIC_KEY_LEN]) {
        self.watermark = self.watermark.max(generation);
        if let Some(position) = self.superseded.iter().position(|entry| entry == superseded) {
            self.superseded.remove(position);
        }
        self.superseded.insert(0, *superseded);
        self.superseded.truncate(MAX_SUPERSEDED_DEVICES);
    }

    fn record_restore(&mut self, generation: u64) {
        self.watermark = self.watermark.max(generation);
    }

    fn to_bytes(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(HISTORY_HEADER_LEN + self.superseded.len() * PUBLIC_KEY_LEN);
        out.extend_from_slice(&HISTORY_MAGIC);
        out.extend_from_slice(&HISTORY_VERSION.to_be_bytes());
        out.extend_from_slice(&self.watermark.to_be_bytes());
        out.extend_from_slice(&(self.superseded.len() as u16).to_be_bytes());
        for entry in &self.superseded {
            out.extend_from_slice(entry);
        }
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() < HISTORY_HEADER_LEN {
            return Err("wrong length");
        }
        if bytes[..4] != HISTORY_MAGIC {
            return Err("bad magic");
        }
        let version = u16::from_be_bytes(fixed_array(&bytes[4..6])?);
        if version != HISTORY_VERSION {
            return Err("unsupported version");
        }
        let watermark = u64::from_be_bytes(fixed_array(&bytes[6..14])?);
        let count = u16::from_be_bytes(fixed_array(&bytes[14..16])?) as usize;
        if count > MAX_SUPERSEDED_DEVICES {
            return Err("too many superseded ids");
        }
        if bytes.len() != HISTORY_HEADER_LEN + count * PUBLIC_KEY_LEN {
            return Err("wrong length");
        }
        let mut superseded = Vec::with_capacity(count);
        for entry in bytes[HISTORY_HEADER_LEN..].as_chunks::<PUBLIC_KEY_LEN>().0 {
            let id = *entry;
            if superseded.contains(&id) {
                return Err("duplicate superseded id");
            }
            superseded.push(id);
        }
        Ok(Self {
            watermark,
            superseded,
        })
    }
}

/// Verify a target lifecycle reads back exactly what the source describes.
fn verify_copy(target: &IdentityLifecycle, source: &Identity) -> Result<(), LifecycleError> {
    let metadata = target
        .read_metadata()?
        .ok_or(LifecycleError::MissingMetadata)?;
    let key = target.store.load()?.ok_or(LifecycleError::MissingKey)?;

    if metadata.device_id() != source.device_id() {
        return Err(LifecycleError::BackupMismatch {
            field: "device id",
            expected: source.device_id().to_hex(),
            actual: metadata.device_id().to_hex(),
        });
    }
    if metadata.generation() != source.generation() {
        return Err(LifecycleError::BackupMismatch {
            field: "generation",
            expected: source.generation().to_string(),
            actual: metadata.generation().to_string(),
        });
    }
    if metadata.public_key() != source.public_key() {
        return Err(LifecycleError::BackupMismatch {
            field: "public key",
            expected: source.public_key().device_id().to_hex(),
            actual: metadata.public_key().device_id().to_hex(),
        });
    }
    if key.device_id() != source.device_id() {
        return Err(LifecycleError::BackupMismatch {
            field: "key device id",
            expected: source.device_id().to_hex(),
            actual: key.device_id().to_hex(),
        });
    }
    Ok(())
}

/// Validate a stored pair for creation: active and internally consistent.
fn check_existing(key: DeviceKey, metadata: IdentityMetadata) -> Result<Identity, LifecycleError> {
    if metadata.state() == IdentityState::Revoked {
        return Err(LifecycleError::Revoked);
    }
    if key.device_id() != metadata.device_id() || key.public_key() != metadata.public_key() {
        return Err(LifecycleError::Conflict);
    }
    Ok(Identity { key, metadata })
}

fn rotation_committed(
    journal: RotationJournal,
    metadata: Option<IdentityMetadata>,
    live: Option<&DeviceKey>,
) -> bool {
    match (metadata, live) {
        (Some(meta), Some(key)) => {
            meta.generation() == journal.target_generation
                && meta.state() == IdentityState::Active
                && meta.device_id() == key.device_id()
                && meta.public_key() == key.public_key()
        }
        _ => false,
    }
}

/// Refuse to roll back over metadata that the journal does not describe.
fn guard_rollback(
    journal: RotationJournal,
    metadata: &Option<IdentityMetadata>,
) -> Result<(), LifecycleError> {
    let Some(meta) = metadata else {
        return Ok(());
    };
    if meta.state() == IdentityState::Revoked {
        return Err(LifecycleError::IncompleteJournal {
            detail: "identity is revoked; refusing to resurrect it",
        });
    }
    let is_old = meta.generation() == journal.old_generation
        && meta.device_id().as_bytes() == &journal.old_device_id;
    let is_target = meta.generation() == journal.target_generation;
    if is_old || is_target {
        Ok(())
    } else {
        Err(LifecycleError::IncompleteJournal {
            detail: "metadata generation is unrelated to the journal",
        })
    }
}

/// Phase of an in-flight rotation, stored in the journal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournalPhase {
    /// Journal exists; the backup may not be written yet.
    Prepared = 1,
    /// The old key is in the backup slot; the live key may still be old.
    BackedUp = 2,
    /// The live key was cleared; only the backup holds the old identity.
    Cleared = 3,
    /// A new key was written and verified; metadata may not be committed yet.
    Installed = 4,
}

impl JournalPhase {
    fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Prepared),
            2 => Some(Self::BackedUp),
            3 => Some(Self::Cleared),
            4 => Some(Self::Installed),
            _ => None,
        }
    }
}

/// Rotation lock and recovery record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RotationJournal {
    phase: JournalPhase,
    old_device_id: [u8; PUBLIC_KEY_LEN],
    old_generation: u64,
    target_generation: u64,
}

impl RotationJournal {
    fn to_bytes(self) -> [u8; JOURNAL_LEN] {
        let mut out = [0u8; JOURNAL_LEN];
        out[..4].copy_from_slice(&JOURNAL_MAGIC);
        out[4..6].copy_from_slice(&JOURNAL_VERSION.to_be_bytes());
        out[6] = self.phase as u8;
        out[7..7 + PUBLIC_KEY_LEN].copy_from_slice(&self.old_device_id);
        out[7 + PUBLIC_KEY_LEN..7 + PUBLIC_KEY_LEN + 8]
            .copy_from_slice(&self.old_generation.to_be_bytes());
        out[7 + PUBLIC_KEY_LEN + 8..].copy_from_slice(&self.target_generation.to_be_bytes());
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.len() != JOURNAL_LEN {
            return Err("wrong length");
        }
        if bytes[..4] != JOURNAL_MAGIC {
            return Err("bad magic");
        }
        let version = u16::from_be_bytes(fixed_array(&bytes[4..6])?);
        if version != JOURNAL_VERSION {
            return Err("unsupported version");
        }
        let phase = JournalPhase::from_byte(bytes[6]).ok_or("unknown phase")?;
        let old_device_id = fixed_array(&bytes[7..7 + PUBLIC_KEY_LEN])?;
        let old_generation = u64::from_be_bytes(fixed_array(
            &bytes[7 + PUBLIC_KEY_LEN..7 + PUBLIC_KEY_LEN + 8],
        )?);
        let target_generation = u64::from_be_bytes(fixed_array(&bytes[7 + PUBLIC_KEY_LEN + 8..])?);
        if old_generation.checked_add(1) != Some(target_generation) {
            return Err("inconsistent generations");
        }
        Ok(Self {
            phase,
            old_device_id,
            old_generation,
            target_generation,
        })
    }
}

fn fixed_array<const N: usize>(slice: &[u8]) -> Result<[u8; N], &'static str> {
    slice.try_into().map_err(|_| "wrong length")
}

fn write_file_synced(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Fsync a directory so created, renamed or removed entries are durable.
///
/// Unix only: std has no directory fsync on Windows, which is the supported
/// host of this round. On Windows the call is a documented no-op.
#[cfg(unix)]
fn sync_dir(dir: &Path) -> Result<(), LifecycleError> {
    let handle = File::open(dir).map_err(|source| LifecycleError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    handle.sync_all().map_err(|source| LifecycleError::Io {
        path: dir.to_path_buf(),
        source,
    })
}

/// Load the target identity, retrying briefly while a concurrent create-new
/// writer is still filling the record.
///
/// A reader can observe a partially written key file (`Truncated`) even though
/// the writer holds an exclusive create-new slot. Restore must treat that as
/// "the target is being claimed", not as corruption. A genuinely truncated file
/// from a crashed writer still fails after the bounded retry window.
fn load_retrying_truncated(store: &dyn KeyStore) -> Result<Option<DeviceKey>, KeyStoreError> {
    const ATTEMPTS: u32 = 20;
    const DELAY: Duration = Duration::from_millis(5);
    for attempt in 0..ATTEMPTS {
        match store.load() {
            Err(KeyStoreError::Truncated { .. }) if attempt + 1 < ATTEMPTS => {
                std::thread::sleep(DELAY);
            }
            other => return other,
        }
    }
    Err(KeyStoreError::IdentityVanished)
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    /// Returns one truncated read, then a valid identity.
    struct PartialThenComplete {
        calls: AtomicU32,
    }

    impl KeyStore for PartialThenComplete {
        fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError> {
            if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(KeyStoreError::Truncated {
                    expected: 38,
                    actual: 5,
                });
            }
            Ok(Some(DeviceKey::from_seed(&[9u8; 32])))
        }

        fn save(&self, _key: &DeviceKey) -> Result<(), KeyStoreError> {
            Err(KeyStoreError::AlreadyExists)
        }

        fn clear(&self) -> Result<(), KeyStoreError> {
            Ok(())
        }
    }

    #[test]
    fn target_load_retries_a_concurrent_partial_write() {
        let store = PartialThenComplete {
            calls: AtomicU32::new(0),
        };
        let loaded = load_retrying_truncated(&store).expect("retry must recover");
        assert_eq!(
            loaded.unwrap().device_id(),
            DeviceKey::from_seed(&[9u8; 32]).device_id()
        );
    }

    /// Always truncated: the bounded retry must give up with the real error.
    struct AlwaysTruncated;

    impl KeyStore for AlwaysTruncated {
        fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError> {
            Err(KeyStoreError::Truncated {
                expected: 38,
                actual: 5,
            })
        }

        fn save(&self, _key: &DeviceKey) -> Result<(), KeyStoreError> {
            Err(KeyStoreError::AlreadyExists)
        }

        fn clear(&self) -> Result<(), KeyStoreError> {
            Ok(())
        }
    }

    #[test]
    fn target_load_still_fails_closed_on_real_corruption() {
        assert!(matches!(
            load_retrying_truncated(&AlwaysTruncated),
            Err(KeyStoreError::Truncated { .. })
        ));
    }
}

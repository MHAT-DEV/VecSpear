//! Key storage abstraction for persistent device identity.
//!
//! [`KeyStore`] is the injectable boundary between identity logic and wherever
//! an Ed25519 seed lives at rest. [`MemoryKeyStore`] is for tests and
//! short-lived processes. [`FileKeyStore`] is a plaintext
//! development/desktop baseline and is **not** production-appropriate.
//! [`EncryptedFileKeyStore`] encrypts the seed with AES-256-GCM under a data
//! key supplied by a [`StorageKeyProvider`] (on Windows,
//! [`WindowsDpapiKeyProvider`] wraps that data key with DPAPI).
//!
//! File I/O in the file-backed stores is blocking on purpose. It is startup
//! and shutdown work, not an async hot path.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroize;

/// Re-exported so external [`StorageKeyProvider`] implementations can name the
/// returned key type without adding their own `zeroize` dependency.
pub use zeroize::Zeroizing;

#[cfg(windows)]
use crate::dpapi;
use crate::{DeviceId, DeviceKey};

/// File magic for a VecSpear key file: `VSPK`.
const FILE_MAGIC: [u8; 4] = *b"VSPK";
/// Current on-disk format version.
const FILE_VERSION: u16 = 1;
/// Encoded length of the version field.
const VERSION_LEN: usize = 2;
/// Length of an Ed25519 seed.
const SEED_LEN: usize = 32;
/// Magic plus version.
const HEADER_LEN: usize = FILE_MAGIC.len() + VERSION_LEN;
/// Exact length of a version 1 key file: magic, version, seed.
const FILE_LEN: usize = HEADER_LEN + SEED_LEN;
/// One extra byte is read so an oversized file is detected, not truncated.
const READ_LIMIT: usize = FILE_LEN + 1;

/// Encrypted format version written and read by [`EncryptedFileKeyStore`].
const ENCRYPTED_VERSION: u16 = 2;
/// The only supported encryption algorithm: AES-256-GCM.
const ALGORITHM_AES_256_GCM: u8 = 1;
/// No encrypted-format flags are defined; any other value is rejected.
const ENCRYPTED_FLAGS_NONE: u8 = 0;
/// AES-GCM nonce length.
const NONCE_LEN: usize = 12;
/// AES-GCM authentication tag length.
const TAG_LEN: usize = 16;
/// Offset of the nonce in the encrypted header.
const NONCE_OFFSET: usize = FILE_MAGIC.len() + VERSION_LEN + 2;
/// Offset of the Ed25519 public key in the encrypted header.
const PUBLIC_KEY_OFFSET: usize = NONCE_OFFSET + NONCE_LEN;
/// Authenticated header: magic, version, algorithm, flags, nonce, public key.
const ENCRYPTED_HEADER_LEN: usize = PUBLIC_KEY_OFFSET + crate::PUBLIC_KEY_LEN;
/// Ciphertext plus tag: the encrypted seed followed by the GCM tag.
const ENCRYPTED_BODY_LEN: usize = SEED_LEN + TAG_LEN;
/// Exact length of an encrypted version 2 key file.
const ENCRYPTED_FILE_LEN: usize = ENCRYPTED_HEADER_LEN + ENCRYPTED_BODY_LEN;
/// One extra byte is read so an oversized encrypted file is detected.
const ENCRYPTED_READ_LIMIT: usize = ENCRYPTED_FILE_LEN + 1;
/// How many recently issued nonces are remembered to reject reuse.
const RECENT_NONCE_LIMIT: usize = 128;

/// Nonces issued by this process, so a save never reuses one.
///
/// Saves are create-only, so a given path is written at most once. This guard
/// additionally covers two different paths in one process. It is bounded and
/// process-local: it is not multi-process evidence.
static RECENT_NONCES: Mutex<Vec<[u8; NONCE_LEN]>> = Mutex::new(Vec::new());

#[cfg(windows)]
/// Upper bound for a DPAPI-wrapped data key blob.
const WRAPPED_KEY_LIMIT: usize = 4096;
#[cfg(windows)]
/// Magic of the wrapped-key sidecar envelope: `VSKW`.
const KEYWRAP_MAGIC: [u8; 4] = *b"VSKW";
#[cfg(windows)]
/// Current wrapped-key sidecar envelope version.
const KEYWRAP_VERSION: u16 = 1;
#[cfg(windows)]
/// Envelope header: magic, version, payload length.
const KEYWRAP_HEADER_LEN: usize = KEYWRAP_MAGIC.len() + 2 + 4;
#[cfg(windows)]
/// One byte over the largest valid envelope, so an oversized sidecar is
/// detected instead of truncated.
const KEYWRAP_READ_LIMIT: usize = KEYWRAP_HEADER_LEN + WRAPPED_KEY_LIMIT + 1;

/// Errors returned by [`KeyStore`] adapters.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// Underlying file I/O failed.
    #[error("key store I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying cause.
        #[source]
        source: std::io::Error,
    },
    /// An identity already exists. Saves never overwrite.
    #[error("an identity already exists in the key store")]
    AlreadyExists,
    /// File magic did not match.
    #[error("key store file has an unrecognized format (bad magic)")]
    BadMagic,
    /// The file format version is not supported by this build.
    #[error(
        "unsupported key store format version {found}; this build supports version {supported}"
    )]
    UnsupportedVersion {
        /// Version found in the file.
        found: u16,
        /// Version this build writes and reads.
        supported: u16,
    },
    /// The file was shorter than the fixed format length.
    #[error("truncated key store file: expected exactly {expected} bytes, found {actual}")]
    Truncated {
        /// Required length.
        expected: usize,
        /// Observed length.
        actual: usize,
    },
    /// The file was longer than the fixed format length.
    #[error("oversized key store file: the limit is {limit} bytes")]
    Oversized {
        /// Maximum accepted length.
        limit: usize,
    },
    /// The key path is a symbolic link. Links are never followed.
    #[error("key store path is a symbolic link: {path}")]
    Symlink {
        /// Path that was a symbolic link.
        path: PathBuf,
    },
    /// The key path exists but is not a regular file (directory, device, ...).
    #[error("key store path is not a regular file: {path}")]
    UnsupportedFileType {
        /// Path with an unsupported file type.
        path: PathBuf,
    },
    /// On Unix the key file grants access to group or other.
    #[error(
        "key store file {path} has insecure permissions {mode:04o}; \
         remove group and other access (mode & 0o077 must be 0)"
    )]
    InsecurePermissions {
        /// Path of the key file.
        path: PathBuf,
        /// Permission bits (`mode & 0o777`).
        mode: u32,
    },
    /// A mutex was poisoned by a panicking thread.
    #[error("key store lock poisoned by a panicking thread")]
    LockPoisoned,
    /// A concurrent save won but its identity could not be reloaded.
    #[error("identity disappeared after losing a concurrent save race")]
    IdentityVanished,
    /// The encrypted file uses an unknown algorithm byte.
    #[error("encrypted key store file uses unsupported algorithm {found}")]
    UnsupportedAlgorithm {
        /// Algorithm byte found in the file.
        found: u8,
    },
    /// The encrypted file sets an unknown flag.
    #[error("encrypted key store file uses unsupported flags {found:#04x}")]
    UnsupportedFlags {
        /// Flags byte found in the file.
        found: u8,
    },
    /// The encrypted file carries an all-zero nonce.
    #[error("encrypted key store file has an invalid (all-zero) nonce")]
    InvalidNonce,
    /// AEAD authentication failed: wrong data key or modified content.
    #[error("encrypted key store authentication failed: wrong key or corrupted file")]
    AuthenticationFailed,
    /// The authenticated header public key does not match the decrypted seed.
    #[error("encrypted key store public key does not match the decrypted seed")]
    PublicKeyMismatch,
    /// No storage key provider is available on this platform.
    #[error("no storage key provider is available on this platform")]
    KeyProviderUnavailable,
    /// The platform storage key provider is locked and needs user interaction.
    #[error("the storage key provider is locked")]
    KeyProviderLocked,
    /// The operating system denied access to the storage key.
    #[error("access to the storage key was denied")]
    KeyProviderDenied,
    /// The stored storage key was invalidated and can no longer be unwrapped.
    #[error("the stored storage key was invalidated")]
    KeyProviderInvalidated,
    /// The wrapped storage key is malformed (wrong length or unreadable).
    #[error("the wrapped storage key is malformed")]
    InvalidWrappedKey,
    /// The operating system random number generator failed.
    #[error("system randomness is unavailable")]
    RandomnessUnavailable,
    /// Encryption of the record failed.
    #[error("key store encryption failed")]
    EncryptionFailed,
    /// The migration source does not exist.
    #[error("migration source does not exist")]
    MigrationSourceMissing,
    /// Migration source and target are the same path.
    #[error("migration source and target must be different paths")]
    MigrationSamePath,
    /// The migration target disappeared after it was written.
    #[error("migration target disappeared after it was written")]
    MigrationTargetMissing,
    /// The migration target holds a different identity than the source.
    #[error("migration target holds a different identity than the source")]
    MigrationIdentityMismatch,
}

impl KeyStoreError {
    /// Whether the stored bytes are corrupt or in an unsupported format.
    ///
    /// True for [`KeyStoreError::BadMagic`],
    /// [`KeyStoreError::UnsupportedVersion`], [`KeyStoreError::Truncated`],
    /// [`KeyStoreError::Oversized`], [`KeyStoreError::UnsupportedAlgorithm`],
    /// [`KeyStoreError::UnsupportedFlags`], [`KeyStoreError::InvalidNonce`],
    /// [`KeyStoreError::AuthenticationFailed`],
    /// [`KeyStoreError::PublicKeyMismatch`] and
    /// [`KeyStoreError::InvalidWrappedKey`]. False for I/O failures (which keep
    /// their [`std::io::ErrorKind`]), for [`KeyStoreError::Symlink`] and
    /// [`KeyStoreError::UnsupportedFileType`], for provider errors other than
    /// `InvalidWrappedKey`, and for every other variant. Callers use this to
    /// distinguish "the file content is bad" from "the file could not be
    /// accessed", without pretending the latter is corruption.
    pub fn is_corruption(&self) -> bool {
        matches!(
            self,
            Self::BadMagic
                | Self::UnsupportedVersion { .. }
                | Self::Truncated { .. }
                | Self::Oversized { .. }
                | Self::UnsupportedAlgorithm { .. }
                | Self::UnsupportedFlags { .. }
                | Self::InvalidNonce
                | Self::AuthenticationFailed
                | Self::PublicKeyMismatch
                | Self::InvalidWrappedKey
        )
    }
}

/// Errors returned by a [`StorageKeyProvider`].
///
/// A provider reports why the data key cannot be obtained. No variant carries
/// key material, plaintext or ciphertext: only a failure class, and a path plus
/// [`std::io::Error`] for [`KeyProviderError::Io`]. [`EncryptedFileKeyStore`]
/// maps every variant into a [`KeyStoreError`] through the `From`
/// implementation below.
#[derive(Debug, thiserror::Error)]
pub enum KeyProviderError {
    /// No provider is available on this platform, or the platform vault is
    /// unreachable right now.
    #[error("the storage key provider is unavailable")]
    Unavailable,
    /// The platform vault is locked and needs user interaction to unlock.
    #[error("the storage key provider is locked")]
    Locked,
    /// The operating system denied access to the stored key.
    #[error("access to the storage key was denied")]
    Denied,
    /// The stored key was invalidated (for example by a credential reset) and
    /// can no longer be unwrapped.
    #[error("the stored storage key was invalidated")]
    Invalidated,
    /// The stored key exists but is malformed or cannot be unwrapped.
    #[error("the wrapped storage key is malformed or cannot be unwrapped")]
    Corrupt,
    /// I/O on the provider's key material failed.
    #[error("storage key provider I/O error at {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying cause.
        #[source]
        source: std::io::Error,
    },
}

impl From<KeyProviderError> for KeyStoreError {
    fn from(err: KeyProviderError) -> Self {
        match err {
            KeyProviderError::Unavailable => Self::KeyProviderUnavailable,
            KeyProviderError::Locked => Self::KeyProviderLocked,
            KeyProviderError::Denied => Self::KeyProviderDenied,
            KeyProviderError::Invalidated => Self::KeyProviderInvalidated,
            KeyProviderError::Corrupt => Self::InvalidWrappedKey,
            KeyProviderError::Io { path, source } => Self::Io { path, source },
        }
    }
}

/// Durable storage for one device identity.
///
/// Implementations are shared across threads, so they must be `Send + Sync`.
/// The trait is object-safe: callers use `&dyn KeyStore`.
///
/// # Contract
///
/// - [`KeyStore::load`] returns `Ok(None)` only when nothing is stored. A
///   corrupt or unreadable store is an error, never `None`, so a caller cannot
///   silently regenerate over an identity it failed to read.
/// - [`KeyStore::save`] never overwrites. It returns
///   [`KeyStoreError::AlreadyExists`] if an identity is present.
/// - [`KeyStore::clear`] is the only deletion path and is idempotent.
///
/// # Blocking
///
/// Implementations may perform blocking I/O and may wait on OS user
/// interaction (a platform vault can prompt). Call them from startup or
/// shutdown threads. An async caller must move the call to a blocking pool
/// (for example `tokio::task::spawn_blocking`) instead of awaiting it inline.
pub trait KeyStore: Send + Sync {
    /// Load the stored identity, or `None` if the store is empty.
    fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError>;

    /// Store `key` only if the store is empty.
    fn save(&self, key: &DeviceKey) -> Result<(), KeyStoreError>;

    /// Delete the stored identity. Succeeds when nothing is stored.
    fn clear(&self) -> Result<(), KeyStoreError>;
}

/// In-memory [`KeyStore`] for tests and short-lived processes.
///
/// The seed is zeroized when cleared or dropped. `Debug` is redacted so the
/// seed can never reach a log through a derived formatter.
pub struct MemoryKeyStore {
    seed: Mutex<Option<[u8; SEED_LEN]>>,
}

impl MemoryKeyStore {
    /// Create an empty store.
    pub fn new() -> Self {
        Self {
            seed: Mutex::new(None),
        }
    }
}

impl Default for MemoryKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for MemoryKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryKeyStore").finish_non_exhaustive()
    }
}

impl KeyStore for MemoryKeyStore {
    fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError> {
        let guard = self.seed.lock().map_err(|_| KeyStoreError::LockPoisoned)?;
        match guard.as_ref() {
            Some(stored) => {
                let mut seed = *stored;
                let key = DeviceKey::from_seed(&seed);
                seed.zeroize();
                Ok(Some(key))
            }
            None => Ok(None),
        }
    }

    fn save(&self, key: &DeviceKey) -> Result<(), KeyStoreError> {
        let mut guard = self.seed.lock().map_err(|_| KeyStoreError::LockPoisoned)?;
        if guard.is_some() {
            return Err(KeyStoreError::AlreadyExists);
        }
        let mut seed = key.export_seed();
        *guard = Some(*seed);
        seed.zeroize();
        Ok(())
    }

    fn clear(&self) -> Result<(), KeyStoreError> {
        let mut guard = self.seed.lock().map_err(|_| KeyStoreError::LockPoisoned)?;
        if let Some(mut seed) = guard.take() {
            seed.zeroize();
        }
        Ok(())
    }
}

impl Drop for MemoryKeyStore {
    fn drop(&mut self) {
        let slot = match self.seed.get_mut() {
            Ok(slot) => slot,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(mut seed) = slot.take() {
            seed.zeroize();
        }
    }
}

/// File-backed [`KeyStore`] for desktop and development use.
///
/// # Format
///
/// One fixed-size record, no trailing bytes:
///
/// | Offset | Length | Field |
/// | --- | --- | --- |
/// | 0 | 4 | magic `VSPK` |
/// | 4 | 2 | version, big-endian `u16` (currently 1) |
/// | 6 | 32 | Ed25519 seed |
///
/// Reads are bounded to the exact record length plus one byte. Unknown magic,
/// an unknown version, truncation and trailing data all fail closed; a corrupt
/// file is never regenerated or rewritten.
///
/// Saves use create-new semantics, so an existing identity is never
/// overwritten. On Unix the file is created with mode `0600` and then forced to
/// exactly `0600` with `set_permissions`, so a restrictive or permissive umask
/// cannot change the result. On load, a Unix file with any group or other
/// permission bits (`mode & 0o077 != 0`) is rejected with
/// [`KeyStoreError::InsecurePermissions`]; load never silently chmods. On
/// Windows every file this store creates gets an owner-only, protected DACL
/// (inheritance removed) and that DACL is read back before any secret is
/// written. On load, a DACL that is not owner-only is repaired to owner-only
/// and re-verified before the file is read; a failed repair is a typed
/// [`KeyStoreError::Io`] with [`std::io::ErrorKind::PermissionDenied`]. Other
/// platforms inherit the directory ACL.
///
/// # Path policy
///
/// Before opening or removing, the path is inspected with
/// [`fs::symlink_metadata`], which does not follow a final symbolic link:
///
/// - missing: `load` returns `Ok(None)`, `clear` returns `Ok(())`, and `save`
///   proceeds to `create_new`;
/// - symbolic link: [`KeyStoreError::Symlink`];
/// - anything that is not a regular file (directory, device, ...):
///   [`KeyStoreError::UnsupportedFileType`].
///
/// This check has a time-of-check/time-of-use window: a path can be swapped
/// between the inspection and the open or remove. A fully race-free open needs
/// platform flags (`O_NOFOLLOW`/`openat2` on Linux, reparse-point flags on
/// Windows) and is a documented residual, not a claim of this implementation.
///
/// # Durability
///
/// After a successful save or clear, the parent directory is fsynced on Unix so
/// the directory entry survives a crash; a failure is reported as
/// [`KeyStoreError::Io`] with the directory path. On non-Unix platforms there is
/// no directory fsync and this stronger durability is not claimed. A failed
/// directory fsync can leave a fully written file behind: a retry returns
/// `AlreadyExists` and `load` still recovers the identity.
///
/// # Error mapping
///
/// - missing file: `load` is `Ok(None)`, `clear` is `Ok(())`;
/// - corrupt content: [`KeyStoreError::BadMagic`], [`KeyStoreError::Truncated`]
///   or [`KeyStoreError::Oversized`] (see [`KeyStoreError::is_corruption`]);
/// - unsupported format version: [`KeyStoreError::UnsupportedVersion`];
/// - inaccessible path: [`KeyStoreError::Io`] with the original
///   [`std::io::ErrorKind`] (there is deliberately no "inaccessible" variant
///   that would hide the cause);
/// - symbolic link or non-regular file: [`KeyStoreError::Symlink`] or
///   [`KeyStoreError::UnsupportedFileType`].
///
/// # Rotation and migration
///
/// There is deliberately no atomic rotate operation. Rotation is:
/// back up the current file, call [`KeyStore::clear`], then call
/// [`load_or_create_identity`] to create a new key. Without a backup the old
/// identity is unrecoverable: clear deletes the only copy, and there is no
/// secure erase, so the old bytes may survive on the medium.
///
/// A file with an unknown version is rejected untouched
/// ([`KeyStoreError::UnsupportedVersion`]); it is never rewritten or
/// regenerated. A future format version needs an explicit reader plus a
/// verified rewrite, not an in-place guess.
///
/// This is the **plaintext development/desktop baseline**. It is NOT
/// production-appropriate and it is NOT encrypted: the seed is stored in the
/// clear and protected only by filesystem permissions/ACL. Use
/// [`EncryptedFileKeyStore`] for encryption at rest. Migration from this
/// format is explicit and verified: [`migrate_plaintext_to_encrypted`] writes a
/// new encrypted file and leaves this file untouched.
///
/// Every method performs blocking file I/O. Call it during startup or
/// shutdown, not from an async task.
#[derive(Debug)]
pub struct FileKeyStore {
    path: PathBuf,
}

impl FileKeyStore {
    /// Use `path` as the identity file. Nothing is created until a save.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// The file path this store reads and writes.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// What a non-following metadata check found at a path.
enum PathKind {
    /// Nothing exists at the path.
    Missing,
    /// A regular file exists at the path.
    RegularFile,
}

/// Build a typed I/O error for `path`.
fn io_error(path: &Path, source: std::io::Error) -> KeyStoreError {
    KeyStoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Classify `path` without following a final symbolic link.
///
/// This is the round-6 path policy shared by the plaintext store, the
/// encrypted store and the wrapped-key sidecar. The check is not atomic with a
/// later open or remove, so a swap race remains possible.
fn inspect_key_path(path: &Path) -> Result<PathKind, KeyStoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                Err(KeyStoreError::Symlink {
                    path: path.to_path_buf(),
                })
            } else if file_type.is_file() {
                Ok(PathKind::RegularFile)
            } else {
                Err(KeyStoreError::UnsupportedFileType {
                    path: path.to_path_buf(),
                })
            }
        }
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(PathKind::Missing),
        Err(err) => Err(io_error(path, err)),
    }
}

/// Fsync the directory that holds `path` so its entry is durable.
///
/// Unix only. On other platforms there is no equivalent directory fsync.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) -> Result<(), KeyStoreError> {
    let dir = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let handle = File::open(dir).map_err(|source| io_error(dir, source))?;
    handle.sync_all().map_err(|source| io_error(dir, source))
}

/// Write `payload` to a brand-new file at `path`.
///
/// Create-new only: an existing path yields [`KeyStoreError::AlreadyExists`]
/// and is never overwritten. On Unix the file is forced to mode `0600`. The
/// parent directory is fsynced on Unix after the write. A failed write removes
/// the file this call created.
fn write_new_file(path: &Path, payload: &[u8]) -> Result<(), KeyStoreError> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            return Err(KeyStoreError::AlreadyExists)
        }
        Err(err) => return Err(io_error(path, err)),
    };

    // The mode passed to open is masked by the umask, so force exactly 0600
    // after creation. On Windows the file gets an owner-only, protected DACL
    // and that DACL is read back before any secret is written. Other platforms
    // inherit the directory ACL.
    #[cfg(unix)]
    let prepared = {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))
    };
    #[cfg(windows)]
    let prepared =
        dpapi::restrict_to_current_user(path).and_then(|()| dpapi::verify_owner_only(&file));
    #[cfg(not(any(unix, windows)))]
    let prepared: std::io::Result<()> = Ok(());

    let written = prepared
        .and_then(|()| file.write_all(payload))
        .and_then(|()| file.sync_all());
    drop(file);
    if let Err(err) = written {
        // This process created the file, so removing our own partial record is
        // safe. If removal fails the file stays corrupt and future loads fail
        // closed instead of regenerating.
        let _ = fs::remove_file(path);
        return Err(io_error(path, err));
    }
    // Make the new directory entry durable on Unix. If this fails the file is
    // already written: a retry reports AlreadyExists and load recovers it.
    #[cfg(unix)]
    sync_parent_dir(path)?;
    Ok(())
}

impl KeyStore for FileKeyStore {
    fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError> {
        match inspect_key_path(&self.path)? {
            PathKind::Missing => return Ok(None),
            PathKind::RegularFile => {}
        }
        let file = match File::open(&self.path) {
            Ok(file) => file,
            // The path can disappear between inspection and open.
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_error(&self.path, err)),
        };
        // fstat on the open handle, so the permission check has no path race.
        #[cfg(unix)]
        check_owner_only(&self.path, &file)?;
        // GetSecurityInfo on the same handle; a loosened DACL is repaired and
        // re-verified before the file is read.
        #[cfg(windows)]
        dpapi::ensure_owner_only(&file, &self.path)
            .map_err(|source| io_error(&self.path, source))?;
        let mut buf = [0u8; READ_LIMIT];
        let filled = match read_bounded(file, &mut buf) {
            Ok(filled) => filled,
            Err(err) => {
                // A failed read may still have copied part of the seed.
                buf.zeroize();
                return Err(io_error(&self.path, err));
            }
        };
        let parsed = parse_key_file(&buf, filled);
        buf.zeroize();
        parsed
    }

    fn save(&self, key: &DeviceKey) -> Result<(), KeyStoreError> {
        // Reject a symlink or non-regular path with a typed error. An existing
        // regular file is left to create_new, which reports AlreadyExists.
        inspect_key_path(&self.path)?;

        let mut payload = [0u8; FILE_LEN];
        payload[..FILE_MAGIC.len()].copy_from_slice(&FILE_MAGIC);
        payload[FILE_MAGIC.len()..HEADER_LEN].copy_from_slice(&FILE_VERSION.to_be_bytes());
        let mut seed = key.export_seed();
        payload[HEADER_LEN..].copy_from_slice(&seed[..]);
        seed.zeroize();

        let result = write_new_file(&self.path, &payload);
        payload.zeroize();
        result
    }

    fn clear(&self) -> Result<(), KeyStoreError> {
        match inspect_key_path(&self.path)? {
            PathKind::Missing => return Ok(()),
            PathKind::RegularFile => {}
        }
        match fs::remove_file(&self.path) {
            Ok(()) => {
                #[cfg(unix)]
                sync_parent_dir(&self.path)?;
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io_error(&self.path, err)),
        }
    }
}

/// Reject a Unix key file that group or other can access.
///
/// Reads the mode from the open handle, so it checks the file that will
/// actually be read, not a path that could be swapped.
#[cfg(unix)]
fn check_owner_only(path: &Path, file: &File) -> Result<(), KeyStoreError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = file
        .metadata()
        .map_err(|source| KeyStoreError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(KeyStoreError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

/// Read at most `buf.len()` bytes, stopping at end of file.
fn read_bounded(mut file: File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        let read = file.read(&mut buf[filled..])?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    Ok(filled)
}

/// Validate and decode one bounded key file read.
///
/// The caller owns `buf` and zeroizes it after this returns; this function
/// never copies the seed beyond a local buffer that it zeroizes itself.
fn parse_key_file(
    buf: &[u8; READ_LIMIT],
    filled: usize,
) -> Result<Option<DeviceKey>, KeyStoreError> {
    if filled < FILE_LEN {
        return Err(KeyStoreError::Truncated {
            expected: FILE_LEN,
            actual: filled,
        });
    }
    if filled > FILE_LEN {
        return Err(KeyStoreError::Oversized { limit: FILE_LEN });
    }
    if buf[..FILE_MAGIC.len()] != FILE_MAGIC {
        return Err(KeyStoreError::BadMagic);
    }
    let version = u16::from_be_bytes([buf[FILE_MAGIC.len()], buf[FILE_MAGIC.len() + 1]]);
    if version != FILE_VERSION {
        return Err(KeyStoreError::UnsupportedVersion {
            found: version,
            supported: FILE_VERSION,
        });
    }

    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(&buf[HEADER_LEN..FILE_LEN]);
    let key = DeviceKey::from_seed(&seed);
    seed.zeroize();
    Ok(Some(key))
}

/// Load the stored identity or create and save a new one.
///
/// A concurrent creator can win between the initial load and the save. When
/// that happens the loser reloads the winner instead of generating a second
/// identity. A read of a file another thread is still writing is retried for a
/// bounded time before it is treated as corruption. A corrupt store is
/// returned as an error and is never replaced.
pub fn load_or_create_identity(store: &dyn KeyStore) -> Result<DeviceKey, KeyStoreError> {
    if let Some(key) = load_retrying_truncated(store)? {
        return Ok(key);
    }
    let key = DeviceKey::generate();
    match store.save(&key) {
        Ok(()) => Ok(key),
        Err(KeyStoreError::AlreadyExists) => reload_winner(store),
        Err(err) => Err(err),
    }
}

/// Retry a partially written key file for a bounded time.
///
/// A reader can observe a truncated record while another thread holds the
/// create-new slot and is still writing. A genuinely truncated file from a
/// crashed writer still fails after the window.
fn load_retrying_truncated(store: &dyn KeyStore) -> Result<Option<DeviceKey>, KeyStoreError> {
    const ATTEMPTS: u32 = 50;
    const DELAY: Duration = Duration::from_millis(10);
    for attempt in 0..ATTEMPTS {
        match store.load() {
            Err(KeyStoreError::Truncated { .. }) if attempt + 1 < ATTEMPTS => {
                std::thread::sleep(DELAY);
            }
            other => return other,
        }
    }
    unreachable!("the last attempt returns")
}

/// Reload after losing a save race.
///
/// Another writer may have created the file but not finished writing it, so a
/// truncated read is retried briefly. Every other error fails immediately.
fn reload_winner(store: &dyn KeyStore) -> Result<DeviceKey, KeyStoreError> {
    const ATTEMPTS: u32 = 50;
    const DELAY: Duration = Duration::from_millis(10);
    for attempt in 0..ATTEMPTS {
        match store.load() {
            Ok(Some(key)) => return Ok(key),
            Ok(None) => {}
            Err(KeyStoreError::Truncated { .. }) if attempt + 1 < ATTEMPTS => {
                std::thread::sleep(DELAY);
                continue;
            }
            Err(err) => return Err(err),
        }
        if attempt + 1 < ATTEMPTS {
            std::thread::sleep(DELAY);
        }
    }
    Err(KeyStoreError::IdentityVanished)
}

// ---------------------------------------------------------------------------
// Encrypted storage (format version 2)
// ---------------------------------------------------------------------------

/// Source of the AES-256-GCM data key used by [`EncryptedFileKeyStore`].
///
/// This is the boundary between the encrypted identity file and wherever the
/// data key is kept. Implementations are shared across threads, so they must
/// be `Send + Sync`, and the trait is object-safe: the store holds an
/// `Arc<dyn StorageKeyProvider>`.
///
/// # Contract
///
/// - [`StorageKeyProvider::data_key`] returns a 32-byte data key that
///   zeroizes on drop. It is called on every load and save and may block
///   (a platform vault can prompt), so treat it like other blocking I/O.
/// - It must fail closed. A missing, unreadable or undecryptable key is an
///   error, never a freshly generated replacement key: regenerating would
///   silently orphan (or destroy the meaning of) an existing identity.
/// - Errors are [`KeyProviderError`] values: a failure class, never key
///   material. [`EncryptedFileKeyStore`] maps them into [`KeyStoreError`].
/// - [`StorageKeyProvider::description`] must be non-secret: it is the only
///   provider detail printed by [`EncryptedFileKeyStore`]'s `Debug`.
pub trait StorageKeyProvider: Send + Sync {
    /// Return the data key that protects the identity file.
    ///
    /// The error names why the key is unavailable and never contains key
    /// bytes. Implementations must not create a replacement key when one
    /// already exists.
    fn data_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError>;

    /// Non-secret description for diagnostics.
    fn description(&self) -> &str;
}

/// Encrypted file-backed [`KeyStore`] using AES-256-GCM.
///
/// # Format
///
/// One fixed-size record, no trailing bytes:
///
/// | Offset | Length | Field |
/// | --- | --- | --- |
/// | 0 | 4 | magic `VSPK` |
/// | 4 | 2 | version, big-endian `u16` (2) |
/// | 6 | 1 | algorithm (1 = AES-256-GCM) |
/// | 7 | 1 | flags (0) |
/// | 8 | 12 | random nonce |
/// | 20 | 32 | Ed25519 public key |
/// | 52 | 32 | encrypted seed (ciphertext) |
/// | 84 | 16 | AES-GCM authentication tag |
///
/// Total 100 bytes; reads are bounded to 101 so an oversized file is
/// detected, not truncated. The associated data is the whole header
/// (offsets 0..52). After decryption the public key is derived from the seed
/// and must equal the header value, so a valid tag over a mismatched header
/// is still rejected.
///
/// # Keys
///
/// The data key comes from a [`StorageKeyProvider`]. On Windows,
/// [`WindowsDpapiKeyProvider`] keeps a DPAPI-wrapped data key next to the
/// identity file. On other platforms there is no production provider:
/// [`EncryptedFileKeyStore::platform`] returns
/// [`KeyStoreError::KeyProviderUnavailable`]. There is no plaintext fallback.
///
/// # Paths, durability and deletion
///
/// The round-6 path policy applies to both the identity file and the wrapped
/// key sidecar: symbolic links and non-regular files are rejected, and writes
/// are create-new. Saves are create-only; this store never replaces a file.
/// On Unix the identity file is mode `0600`, checked on load. On Windows the
/// identity file and the sidecar get an owner-only, protected DACL (inherited
/// entries removed); a loosened DACL is repaired and re-verified before use.
/// The parent directory is fsynced on Unix after writes and deletes.
///
/// [`KeyStore::clear`] removes the identity file only. It does not secure
/// erase the bytes (the medium may retain them). **It deliberately keeps the
/// provider's wrapped-key sidecar**: the sidecar holds no plaintext seed, it is
/// what makes any backup of the identity file decryptable, and deleting it
/// first could destroy the only usable copy if removing the identity then
/// failed. A clear-then-create cycle therefore reuses the same data key and
/// produces a *new* identity. For a full reset, remove the sidecar separately
/// after the identity is gone (and only then).
///
/// # Errors
///
/// A corrupt or modified file is always an error, never `Ok(None)`:
/// [`KeyStoreError::BadMagic`], [`KeyStoreError::UnsupportedVersion`],
/// [`KeyStoreError::Truncated`], [`KeyStoreError::Oversized`],
/// [`KeyStoreError::UnsupportedAlgorithm`], [`KeyStoreError::UnsupportedFlags`],
/// [`KeyStoreError::InvalidNonce`], [`KeyStoreError::AuthenticationFailed`] or
/// [`KeyStoreError::PublicKeyMismatch`]. A version 1 plaintext file is
/// reported as unsupported (found 1, supported 2); it is never rewritten in
/// place. Use [`migrate_plaintext_to_encrypted`] for an explicit conversion.
///
/// Every method performs blocking file I/O. Call it during startup or
/// shutdown, not from an async task.
pub struct EncryptedFileKeyStore {
    path: PathBuf,
    provider: Arc<dyn StorageKeyProvider>,
}

impl fmt::Debug for EncryptedFileKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedFileKeyStore")
            .field("path", &self.path)
            .field("provider", &self.provider.description())
            .finish()
    }
}

impl EncryptedFileKeyStore {
    /// Use `path` for the encrypted identity file and `provider` for the data
    /// key. Nothing is created until a save.
    pub fn new(path: impl Into<PathBuf>, provider: Arc<dyn StorageKeyProvider>) -> Self {
        Self {
            path: path.into(),
            provider,
        }
    }

    /// Build a store with the platform's production key provider.
    ///
    /// On Windows this is [`WindowsDpapiKeyProvider`] tied to the same path
    /// (`<identity>.keywrap`). On every other platform there is no production
    /// provider, so this returns [`KeyStoreError::KeyProviderUnavailable`].
    /// Tests and embedders can still inject their own provider with
    /// [`EncryptedFileKeyStore::new`].
    #[cfg(windows)]
    pub fn platform(path: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        let path = path.into();
        let provider = WindowsDpapiKeyProvider::new(path.as_path());
        Ok(Self::new(path, Arc::new(provider)))
    }

    /// Build a store with the platform's production key provider.
    ///
    /// Non-Windows platforms have no production provider yet, so this always
    /// returns [`KeyStoreError::KeyProviderUnavailable`]. It never falls back
    /// to plaintext.
    #[cfg(not(windows))]
    pub fn platform(path: impl Into<PathBuf>) -> Result<Self, KeyStoreError> {
        let _ = path;
        Err(KeyStoreError::KeyProviderUnavailable)
    }

    /// The identity file path this store reads and writes.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl KeyStore for EncryptedFileKeyStore {
    fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError> {
        match inspect_key_path(&self.path)? {
            PathKind::Missing => return Ok(None),
            PathKind::RegularFile => {}
        }
        let file = match File::open(&self.path) {
            Ok(file) => file,
            // The path can disappear between inspection and open.
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(io_error(&self.path, err)),
        };
        // fstat on the open handle, so the permission check has no path race.
        #[cfg(unix)]
        check_owner_only(&self.path, &file)?;
        // GetSecurityInfo on the same handle; a loosened DACL is repaired and
        // re-verified before the identity is decrypted.
        #[cfg(windows)]
        dpapi::ensure_owner_only(&file, &self.path)
            .map_err(|source| io_error(&self.path, source))?;
        let mut buf = [0u8; ENCRYPTED_READ_LIMIT];
        let filled = match read_bounded(file, &mut buf) {
            Ok(filled) => filled,
            Err(err) => {
                // A failed read may still have copied part of the record.
                buf.zeroize();
                return Err(io_error(&self.path, err));
            }
        };
        let parsed = decrypt_record(&mut buf, filled, self.provider.as_ref());
        buf.zeroize();
        parsed
    }

    fn save(&self, key: &DeviceKey) -> Result<(), KeyStoreError> {
        match inspect_key_path(&self.path)? {
            // Create-only: an existing identity is never replaced or re-encrypted.
            PathKind::RegularFile => return Err(KeyStoreError::AlreadyExists),
            PathKind::Missing => {}
        }
        let data_key = self.provider.data_key()?;
        let record = encrypted_record(key, &data_key)?;
        write_new_file(&self.path, &record[..])
    }

    fn clear(&self) -> Result<(), KeyStoreError> {
        match inspect_key_path(&self.path)? {
            PathKind::Missing => return Ok(()),
            PathKind::RegularFile => {}
        }
        match fs::remove_file(&self.path) {
            Ok(()) => {
                #[cfg(unix)]
                sync_parent_dir(&self.path)?;
                Ok(())
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
            Err(err) => Err(io_error(&self.path, err)),
        }
    }
}

/// Build the AEAD cipher for a 32-byte data key.
fn data_key_cipher(data_key: &[u8; 32]) -> Result<LessSafeKey, KeyStoreError> {
    let unbound =
        UnboundKey::new(&AES_256_GCM, data_key).map_err(|_| KeyStoreError::EncryptionFailed)?;
    Ok(LessSafeKey::new(unbound))
}

/// Draw a random data key, rejecting the (astronomically unlikely) all-zero
/// value.
#[cfg(windows)]
fn random_data_key() -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
    let rng = SystemRandom::new();
    let mut key = Zeroizing::new([0u8; 32]);
    for _ in 0..8 {
        rng.fill(&mut key[..])
            .map_err(|_| KeyStoreError::RandomnessUnavailable)?;
        if key.iter().any(|byte| *byte != 0) {
            return Ok(key);
        }
    }
    Err(KeyStoreError::RandomnessUnavailable)
}

/// Draw a fresh nonce, rejecting all-zero and recently used values.
///
/// Saves are create-only, so one path is written at most once. The bounded
/// process-local registry additionally prevents reuse across paths in this
/// process. It is not multi-process evidence.
fn fresh_nonce() -> Result<[u8; NONCE_LEN], KeyStoreError> {
    let rng = SystemRandom::new();
    for _ in 0..8 {
        let mut nonce = [0u8; NONCE_LEN];
        rng.fill(&mut nonce)
            .map_err(|_| KeyStoreError::RandomnessUnavailable)?;
        if nonce.iter().all(|byte| *byte == 0) {
            continue;
        }
        let mut recent = RECENT_NONCES
            .lock()
            .map_err(|_| KeyStoreError::LockPoisoned)?;
        if recent.contains(&nonce) {
            continue;
        }
        if recent.len() >= RECENT_NONCE_LIMIT {
            recent.remove(0);
        }
        recent.push(nonce);
        return Ok(nonce);
    }
    Err(KeyStoreError::RandomnessUnavailable)
}

/// Encode and encrypt one identity record.
///
/// The returned record zeroizes on drop. The seed is encrypted in place and
/// every intermediate copy is zeroized.
fn encrypted_record(
    key: &DeviceKey,
    data_key: &[u8; 32],
) -> Result<Zeroizing<[u8; ENCRYPTED_FILE_LEN]>, KeyStoreError> {
    let nonce = fresh_nonce()?;
    let cipher = data_key_cipher(data_key)?;
    let public_key = key.public_key().to_bytes();

    let mut header = [0u8; ENCRYPTED_HEADER_LEN];
    header[..FILE_MAGIC.len()].copy_from_slice(&FILE_MAGIC);
    header[FILE_MAGIC.len()..FILE_MAGIC.len() + VERSION_LEN]
        .copy_from_slice(&ENCRYPTED_VERSION.to_be_bytes());
    header[FILE_MAGIC.len() + VERSION_LEN] = ALGORITHM_AES_256_GCM;
    header[FILE_MAGIC.len() + VERSION_LEN + 1] = ENCRYPTED_FLAGS_NONE;
    header[NONCE_OFFSET..PUBLIC_KEY_OFFSET].copy_from_slice(&nonce);
    header[PUBLIC_KEY_OFFSET..].copy_from_slice(&public_key);

    let mut ciphertext = Zeroizing::new([0u8; SEED_LEN]);
    let mut seed = key.export_seed();
    ciphertext.copy_from_slice(&seed[..]);
    seed.zeroize();

    let tag = cipher
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header[..]),
            &mut ciphertext[..],
        )
        .map_err(|_| KeyStoreError::EncryptionFailed)?;

    let mut record = Zeroizing::new([0u8; ENCRYPTED_FILE_LEN]);
    record[..ENCRYPTED_HEADER_LEN].copy_from_slice(&header);
    record[ENCRYPTED_HEADER_LEN..ENCRYPTED_HEADER_LEN + SEED_LEN].copy_from_slice(&ciphertext[..]);
    record[ENCRYPTED_HEADER_LEN + SEED_LEN..].copy_from_slice(tag.as_ref());
    Ok(record)
}

/// Validate, authenticate and decrypt one bounded encrypted record read.
///
/// Structural checks (magic, version, length, algorithm, flags, nonce) run
/// before the provider is consulted. The caller owns `buf` and zeroizes it
/// after this returns. Corrupt content is always an error, never `None`.
fn decrypt_record(
    buf: &mut [u8; ENCRYPTED_READ_LIMIT],
    filled: usize,
    provider: &dyn StorageKeyProvider,
) -> Result<Option<DeviceKey>, KeyStoreError> {
    const MIN_HEADER: usize = FILE_MAGIC.len() + VERSION_LEN;

    if filled < MIN_HEADER {
        return Err(KeyStoreError::Truncated {
            expected: ENCRYPTED_FILE_LEN,
            actual: filled,
        });
    }
    if buf[..FILE_MAGIC.len()] != FILE_MAGIC {
        return Err(KeyStoreError::BadMagic);
    }
    let version = u16::from_be_bytes([buf[FILE_MAGIC.len()], buf[FILE_MAGIC.len() + 1]]);
    if version != ENCRYPTED_VERSION {
        // A version 1 plaintext file lands here too: unsupported, not corrupt.
        return Err(KeyStoreError::UnsupportedVersion {
            found: version,
            supported: ENCRYPTED_VERSION,
        });
    }
    if filled < ENCRYPTED_FILE_LEN {
        return Err(KeyStoreError::Truncated {
            expected: ENCRYPTED_FILE_LEN,
            actual: filled,
        });
    }
    if filled > ENCRYPTED_FILE_LEN {
        return Err(KeyStoreError::Oversized {
            limit: ENCRYPTED_FILE_LEN,
        });
    }
    let algorithm = buf[FILE_MAGIC.len() + VERSION_LEN];
    if algorithm != ALGORITHM_AES_256_GCM {
        return Err(KeyStoreError::UnsupportedAlgorithm { found: algorithm });
    }
    let flags = buf[FILE_MAGIC.len() + VERSION_LEN + 1];
    if flags != ENCRYPTED_FLAGS_NONE {
        return Err(KeyStoreError::UnsupportedFlags { found: flags });
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&buf[NONCE_OFFSET..PUBLIC_KEY_OFFSET]);
    if nonce.iter().all(|byte| *byte == 0) {
        return Err(KeyStoreError::InvalidNonce);
    }

    let data_key = provider.data_key()?;
    let cipher = data_key_cipher(&data_key)?;
    let (header, body) = buf.split_at_mut(ENCRYPTED_HEADER_LEN);
    let plaintext = cipher
        .open_in_place(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&header[..]),
            &mut body[..ENCRYPTED_BODY_LEN],
        )
        .map_err(|_| KeyStoreError::AuthenticationFailed)?;

    let mut seed = [0u8; SEED_LEN];
    seed.copy_from_slice(plaintext);
    let key = DeviceKey::from_seed(&seed);
    seed.zeroize();

    let derived = key.public_key().to_bytes();
    if header[PUBLIC_KEY_OFFSET..ENCRYPTED_HEADER_LEN] != derived[..] {
        return Err(KeyStoreError::PublicKeyMismatch);
    }
    Ok(Some(key))
}

// ---------------------------------------------------------------------------
// Windows DPAPI key provider
// ---------------------------------------------------------------------------

#[cfg(windows)]
/// Path of the wrapped-key sidecar for an identity file: `<identity>.keywrap`.
fn sidecar_path(identity: &Path) -> PathBuf {
    let mut name = identity.as_os_str().to_os_string();
    name.push(".keywrap");
    PathBuf::from(name)
}

#[cfg(windows)]
/// Build a provider I/O error for `path`.
fn provider_io_error(path: &Path, source: std::io::Error) -> KeyProviderError {
    KeyProviderError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(windows)]
/// Classify a DPAPI failure without guessing at undocumented error codes.
///
/// DPAPI does not expose a stable distinction between a wrong user or
/// machine, a tampered blob and an invalidated master key through the
/// returned `io::Error`. Only a clear permission denial maps to
/// [`KeyProviderError::Denied`]; everything else fails closed as
/// [`KeyProviderError::Unavailable`].
fn classify_dpapi_error(source: std::io::Error) -> KeyProviderError {
    match source.kind() {
        ErrorKind::PermissionDenied => KeyProviderError::Denied,
        _ => KeyProviderError::Unavailable,
    }
}

#[cfg(windows)]
/// Map a path-policy error onto the provider error set.
///
/// The provider error set has no separate "unsafe path" variant: a symbolic
/// link or non-regular key file is unusable key material and is reported as
/// [`KeyProviderError::Corrupt`]. Real I/O errors keep their path and cause.
fn classify_path_error(err: KeyStoreError) -> KeyProviderError {
    match err {
        KeyStoreError::Io { path, source } => KeyProviderError::Io { path, source },
        _ => KeyProviderError::Corrupt,
    }
}

#[cfg(windows)]
/// Encode a DPAPI-wrapped data key into the versioned sidecar envelope.
fn encode_wrapped_key(wrapped: &[u8]) -> Vec<u8> {
    let mut envelope = Vec::with_capacity(KEYWRAP_HEADER_LEN + wrapped.len());
    envelope.extend_from_slice(&KEYWRAP_MAGIC);
    envelope.extend_from_slice(&KEYWRAP_VERSION.to_be_bytes());
    envelope.extend_from_slice(&(wrapped.len() as u32).to_be_bytes());
    envelope.extend_from_slice(wrapped);
    envelope
}

#[cfg(windows)]
/// Validate the sidecar envelope and return the DPAPI blob it carries.
///
/// The envelope is `VSKW`, version `u16`, payload length `u32`, then the DPAPI
/// blob; the declared length must equal the bytes actually present and stay
/// within [`WRAPPED_KEY_LIMIT`]. A sidecar written before the envelope existed
/// is a bare DPAPI blob: it is still accepted on read because DPAPI
/// authenticates it itself, and rejecting it would orphan an identity that is
/// otherwise recoverable. New writes always use the envelope.
fn decode_wrapped_key(raw: &[u8]) -> Result<&[u8], KeyProviderError> {
    if raw.len() < KEYWRAP_MAGIC.len() || raw[..KEYWRAP_MAGIC.len()] != KEYWRAP_MAGIC {
        return if raw.is_empty() || raw.len() > WRAPPED_KEY_LIMIT {
            Err(KeyProviderError::Corrupt)
        } else {
            Ok(raw)
        };
    }
    if raw.len() < KEYWRAP_HEADER_LEN {
        return Err(KeyProviderError::Corrupt);
    }
    let version = u16::from_be_bytes([raw[4], raw[5]]);
    if version != KEYWRAP_VERSION {
        return Err(KeyProviderError::Corrupt);
    }
    let len = u32::from_be_bytes([raw[6], raw[7], raw[8], raw[9]]) as usize;
    if len == 0 || len > WRAPPED_KEY_LIMIT {
        return Err(KeyProviderError::Corrupt);
    }
    let payload = &raw[KEYWRAP_HEADER_LEN..];
    if payload.len() != len {
        return Err(KeyProviderError::Corrupt);
    }
    Ok(payload)
}

/// Windows [`StorageKeyProvider`] that keeps a DPAPI-wrapped data key in a
/// sidecar file next to the identity.
///
/// The 32-byte data key is generated from the OS CSPRNG, protected with
/// `CryptProtectData` (current user, current machine, VecSpear entropy) and
/// written create-new to `<identity>.keywrap` inside a versioned envelope
/// (`VSKW`, version, payload length, DPAPI blob; see `decode_wrapped_key`).
/// Only the wrapped blob is stored; the plaintext key lives in zeroizing
/// buffers. The sidecar gets an owner-only, protected DACL like the identity
/// file, and a loosened DACL is repaired and re-verified before it is read. A
/// pre-envelope sidecar (a bare DPAPI blob) is still accepted on read.
///
/// # Fail-closed rules
///
/// - If the wrapped key exists, it is unwrapped. A DPAPI failure (for example
///   the blob was copied from another user or machine) is
///   [`KeyProviderError::Unavailable`] (or [`KeyProviderError::Denied`] on a
///   permission denial); an empty, oversized or wrong-length blob is
///   [`KeyProviderError::Corrupt`]. Neither creates a replacement. Mapped to
///   [`KeyStoreError`], these become `KeyProviderUnavailable` or
///   `InvalidWrappedKey`.
/// - If the wrapped key is missing but the identity file exists, the provider
///   returns [`KeyProviderError::Unavailable`] and creates nothing.
/// - If both are missing, a fresh data key is created.
/// - `Locked` and `Invalidated` exist for providers that can report them
///   (a locked platform vault, a reset credential); this DPAPI provider
///   currently never produces them.
///
/// Reads retry briefly after a lost create race, because another process may
/// still be writing the sidecar. This is best-effort: a genuinely corrupt
/// sidecar costs the same bounded delay before it fails closed.
#[cfg(windows)]
pub struct WindowsDpapiKeyProvider {
    identity_path: PathBuf,
    keywrap_path: PathBuf,
}

#[cfg(windows)]
impl fmt::Debug for WindowsDpapiKeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiKeyProvider")
            .field("identity_path", &self.identity_path)
            .field("keywrap_path", &self.keywrap_path)
            .finish()
    }
}

#[cfg(windows)]
impl WindowsDpapiKeyProvider {
    /// Use the sidecar next to `identity_path`. Nothing is created until a
    /// data key is requested.
    pub fn new(identity_path: impl Into<PathBuf>) -> Self {
        let identity_path = identity_path.into();
        let keywrap_path = sidecar_path(&identity_path);
        Self {
            identity_path,
            keywrap_path,
        }
    }

    /// Identity file this provider serves.
    pub fn identity_path(&self) -> &Path {
        &self.identity_path
    }

    /// Wrapped-key sidecar path (`<identity>.keywrap`).
    pub fn keywrap_path(&self) -> &Path {
        &self.keywrap_path
    }

    /// Read and unwrap the sidecar once.
    fn read_wrapped_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
        let file = File::open(&self.keywrap_path)
            .map_err(|source| provider_io_error(&self.keywrap_path, source))?;
        // A sidecar readable by anyone else is repaired to owner-only and
        // re-verified before its content is trusted.
        dpapi::ensure_owner_only(&file, &self.keywrap_path)
            .map_err(|source| provider_io_error(&self.keywrap_path, source))?;
        let mut buf = [0u8; KEYWRAP_READ_LIMIT];
        let filled = match read_bounded(file, &mut buf) {
            Ok(filled) => filled,
            Err(err) => {
                buf.zeroize();
                return Err(provider_io_error(&self.keywrap_path, err));
            }
        };
        let blob = match decode_wrapped_key(&buf[..filled]) {
            Ok(blob) => blob,
            Err(err) => {
                buf.zeroize();
                return Err(err);
            }
        };
        let opened = dpapi::unprotect(blob);
        buf.zeroize();
        let opened = opened.map_err(classify_dpapi_error)?;
        if opened.len() != 32 {
            return Err(KeyProviderError::Corrupt);
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(&opened);
        Ok(key)
    }

    /// Unwrap, retrying briefly while a concurrent creator finishes writing.
    fn unwrap_with_retry(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
        const ATTEMPTS: u32 = 20;
        for attempt in 0..ATTEMPTS {
            match self.read_wrapped_key() {
                Ok(key) => return Ok(key),
                Err(err)
                    if attempt + 1 < ATTEMPTS
                        && matches!(
                            err,
                            KeyProviderError::Unavailable | KeyProviderError::Corrupt
                        ) =>
                {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => return Err(err),
            }
        }
        Err(KeyProviderError::Unavailable)
    }
}

#[cfg(windows)]
impl StorageKeyProvider for WindowsDpapiKeyProvider {
    fn data_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
        match inspect_key_path(&self.keywrap_path).map_err(classify_path_error)? {
            PathKind::RegularFile => return self.unwrap_with_retry(),
            PathKind::Missing => {}
        }
        // Fail closed: an existing identity without its wrapped key must never
        // get a replacement key.
        if matches!(
            inspect_key_path(&self.identity_path).map_err(classify_path_error)?,
            PathKind::RegularFile
        ) {
            return Err(KeyProviderError::Unavailable);
        }

        let key = random_data_key().map_err(|_| KeyProviderError::Unavailable)?;
        let wrapped = dpapi::protect(&key[..])
            .map_err(|source| provider_io_error(&self.keywrap_path, source))?;
        let envelope = encode_wrapped_key(&wrapped);
        match write_new_file(&self.keywrap_path, &envelope) {
            Ok(()) => Ok(key),
            // Another creator won; use its key instead of generating another.
            Err(KeyStoreError::AlreadyExists) => self.unwrap_with_retry(),
            Err(KeyStoreError::Io { path, source }) => Err(KeyProviderError::Io { path, source }),
            Err(_) => Err(KeyProviderError::Corrupt),
        }
    }

    fn description(&self) -> &str {
        "Windows DPAPI (current user)"
    }
}

// ---------------------------------------------------------------------------
// Explicit migration
// ---------------------------------------------------------------------------

/// Migrate one plaintext version 1 identity to a new encrypted version 2 file.
///
/// This is deliberately explicit and non-destructive:
///
/// 1. The plaintext `source` is loaded and must exist (otherwise
///    [`KeyStoreError::MigrationSourceMissing`]).
/// 2. `target` must not exist. A regular file yields
///    [`KeyStoreError::AlreadyExists`]; a symlink or other file type yields
///    the round-6 path error. Nothing is overwritten.
/// 3. The identity is saved encrypted at `target` (create-new).
/// 4. `target` is re-read and decrypted, and its [`DeviceId`] must equal the
///    source's.
/// 5. On any failure after step 3, the target this call created is removed, so
///    no valid target is left behind. A removal failure is reported as
///    [`KeyStoreError::Io`].
///
/// The source file is never written, truncated or deleted: it stays
/// byte-identical. **The caller must remove it later**, after verifying the
/// new file, or keep it as a backup. `source` and `target` must differ
/// ([`KeyStoreError::MigrationSamePath`]).
///
/// Returns the migrated [`DeviceId`] on success.
pub fn migrate_plaintext_to_encrypted(
    source: &Path,
    target: &Path,
    provider: Arc<dyn StorageKeyProvider>,
) -> Result<DeviceId, KeyStoreError> {
    if source == target {
        return Err(KeyStoreError::MigrationSamePath);
    }

    let source_store = FileKeyStore::new(source);
    let source_key = match source_store.load()? {
        Some(key) => key,
        None => return Err(KeyStoreError::MigrationSourceMissing),
    };
    let source_id = source_key.device_id();

    match inspect_key_path(target)? {
        PathKind::RegularFile => return Err(KeyStoreError::AlreadyExists),
        PathKind::Missing => {}
    }

    let target_store = EncryptedFileKeyStore::new(target, provider);
    if let Err(err) = target_store.save(&source_key) {
        // AlreadyExists means another writer owns the target: never touch it.
        // Any other failure may have left a fully written file behind (a
        // directory-fsync failure on Unix), so remove what is there.
        if !matches!(err, KeyStoreError::AlreadyExists) {
            let _ = fs::remove_file(target);
        }
        return Err(err);
    }

    let verified = match target_store.load() {
        Ok(Some(key)) if key.device_id() == source_id => Ok(source_id),
        Ok(Some(_)) => Err(KeyStoreError::MigrationIdentityMismatch),
        Ok(None) => Err(KeyStoreError::MigrationTargetMissing),
        Err(err) => Err(err),
    };
    if verified.is_err() {
        match fs::remove_file(target) {
            Ok(()) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(io_error(target, err)),
        }
    }
    verified
}

#[cfg(test)]
mod encrypted_unit_tests {
    use super::*;

    struct FixedProvider([u8; 32]);

    impl StorageKeyProvider for FixedProvider {
        fn data_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
            Ok(Zeroizing::new(self.0))
        }

        fn description(&self) -> &str {
            "unit-test fixed key"
        }
    }

    fn header_with(public_key: [u8; crate::PUBLIC_KEY_LEN]) -> [u8; ENCRYPTED_HEADER_LEN] {
        let mut header = [0u8; ENCRYPTED_HEADER_LEN];
        header[..FILE_MAGIC.len()].copy_from_slice(&FILE_MAGIC);
        header[FILE_MAGIC.len()..FILE_MAGIC.len() + VERSION_LEN]
            .copy_from_slice(&ENCRYPTED_VERSION.to_be_bytes());
        header[FILE_MAGIC.len() + VERSION_LEN] = ALGORITHM_AES_256_GCM;
        header[FILE_MAGIC.len() + VERSION_LEN + 1] = ENCRYPTED_FLAGS_NONE;
        header[NONCE_OFFSET..PUBLIC_KEY_OFFSET].copy_from_slice(&[7u8; NONCE_LEN]);
        header[PUBLIC_KEY_OFFSET..].copy_from_slice(&public_key);
        header
    }

    /// Seal `seed` with a header that claims a different public key. Only a
    /// test can build this: the real writer always puts the matching key in
    /// the authenticated header.
    fn seal(
        header: &[u8; ENCRYPTED_HEADER_LEN],
        seed: &[u8; SEED_LEN],
        data_key: &[u8; 32],
    ) -> [u8; ENCRYPTED_FILE_LEN] {
        let cipher = data_key_cipher(data_key).expect("cipher");
        let nonce: [u8; NONCE_LEN] = header[NONCE_OFFSET..PUBLIC_KEY_OFFSET]
            .try_into()
            .expect("nonce");
        let mut body = [0u8; ENCRYPTED_BODY_LEN];
        body[..SEED_LEN].copy_from_slice(seed);
        let tag = cipher
            .seal_in_place_separate_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(&header[..]),
                &mut body[..SEED_LEN],
            )
            .expect("seal");
        body[SEED_LEN..].copy_from_slice(tag.as_ref());
        let mut record = [0u8; ENCRYPTED_FILE_LEN];
        record[..ENCRYPTED_HEADER_LEN].copy_from_slice(header);
        record[ENCRYPTED_HEADER_LEN..].copy_from_slice(&body);
        record
    }

    #[test]
    fn authenticated_header_with_mismatched_public_key_is_rejected() {
        let seed_key = DeviceKey::from_seed(&[0x11; 32]);
        let other = DeviceKey::generate();
        let data_key = [0x22u8; 32];
        let header = header_with(other.public_key().to_bytes());
        let seed = seed_key.export_seed();
        let record = seal(&header, &seed, &data_key);

        let mut buf = [0u8; ENCRYPTED_READ_LIMIT];
        buf[..ENCRYPTED_FILE_LEN].copy_from_slice(&record);
        let provider = FixedProvider(data_key);
        assert!(matches!(
            decrypt_record(&mut buf, ENCRYPTED_FILE_LEN, &provider),
            Err(KeyStoreError::PublicKeyMismatch)
        ));
    }

    #[test]
    fn nonces_are_nonzero_and_not_reused() {
        let first = fresh_nonce().expect("nonce");
        let second = fresh_nonce().expect("nonce");
        assert!(first.iter().any(|byte| *byte != 0));
        assert_ne!(first, second);
    }

    #[test]
    fn all_zero_nonce_is_rejected_before_aead() {
        let key = DeviceKey::generate();
        let data_key = [0x33u8; 32];
        let record = encrypted_record(&key, &data_key).expect("record");
        let mut buf = [0u8; ENCRYPTED_READ_LIMIT];
        buf[..ENCRYPTED_FILE_LEN].copy_from_slice(&record[..]);
        buf[NONCE_OFFSET..PUBLIC_KEY_OFFSET].fill(0);
        let provider = FixedProvider(data_key);
        assert!(matches!(
            decrypt_record(&mut buf, ENCRYPTED_FILE_LEN, &provider),
            Err(KeyStoreError::InvalidNonce)
        ));
    }

    #[test]
    fn provider_errors_map_to_typed_store_errors() {
        assert!(matches!(
            KeyStoreError::from(KeyProviderError::Unavailable),
            KeyStoreError::KeyProviderUnavailable
        ));
        assert!(matches!(
            KeyStoreError::from(KeyProviderError::Locked),
            KeyStoreError::KeyProviderLocked
        ));
        assert!(matches!(
            KeyStoreError::from(KeyProviderError::Denied),
            KeyStoreError::KeyProviderDenied
        ));
        assert!(matches!(
            KeyStoreError::from(KeyProviderError::Invalidated),
            KeyStoreError::KeyProviderInvalidated
        ));
        let corrupt = KeyStoreError::from(KeyProviderError::Corrupt);
        assert!(matches!(corrupt, KeyStoreError::InvalidWrappedKey));
        assert!(corrupt.is_corruption());

        let mapped = KeyStoreError::from(KeyProviderError::Io {
            path: PathBuf::from("sidecar"),
            source: std::io::Error::new(ErrorKind::PermissionDenied, "denied"),
        });
        match mapped {
            KeyStoreError::Io { path, source } => {
                assert_eq!(path, PathBuf::from("sidecar"));
                assert_eq!(source.kind(), ErrorKind::PermissionDenied);
            }
            other => panic!("expected Io, got {other:?}"),
        }
    }
}

#[cfg(all(test, windows))]
mod windows_acl_tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    /// Unique temporary directory removed on drop.
    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vecspear-keystore-acl-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }

        fn key_path(&self) -> PathBuf {
            self.0.join("device.key")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The real store path, not a scratch file: an identity created through
    /// `EncryptedFileKeyStore` must leave both files owner-only.
    #[test]
    fn created_identity_and_sidecar_are_owner_only() {
        let dir = TestDir::new();
        let path = dir.key_path();
        let provider = Arc::new(WindowsDpapiKeyProvider::new(&path));
        let store = EncryptedFileKeyStore::new(&path, provider.clone());
        load_or_create_identity(&store).expect("create identity");

        let identity = File::open(&path).expect("open identity");
        crate::dpapi::verify_owner_only(&identity).expect("identity DACL is owner-only");
        let sidecar = File::open(provider.keywrap_path()).expect("open sidecar");
        crate::dpapi::verify_owner_only(&sidecar).expect("sidecar DACL is owner-only");
    }
}

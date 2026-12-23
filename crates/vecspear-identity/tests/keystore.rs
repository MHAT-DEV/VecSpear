//! Key-store behavior: memory and file adapters, persistence across a
//! simulated restart, corruption failing closed, no overwrite, explicit clear,
//! concurrent creation, path hardening, backup/restore and Unix permissions.
//!
//! These are unit-level filesystem tests on the local machine. No real OS
//! vault, crash consistency or fuzzing is claimed.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use vecspear_identity::keystore::{
    migrate_plaintext_to_encrypted, EncryptedFileKeyStore, KeyProviderError, StorageKeyProvider,
    Zeroizing,
};
use vecspear_identity::{
    load_or_create_identity, DeviceKey, FileKeyStore, KeyStore, KeyStoreError, MemoryKeyStore,
};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Unique temporary directory removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let unique = format!(
            "vecspear-keystore-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        // A stale directory from a crashed run must not leak into this test.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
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

fn valid_file(dir: &TestDir) -> Vec<u8> {
    let store = FileKeyStore::new(dir.key_path());
    load_or_create_identity(&store).unwrap();
    std::fs::read(dir.key_path()).unwrap()
}

/// Create a file with owner-only permissions, matching what the store writes.
///
/// Tests that exercise content validation must not fail on the permission
/// check first. Windows has no Unix mode check.
fn write_private(path: &std::path::Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// Assert both the direct load and `load_or_create_identity` reject the file,
/// and that the failed attempt did not rewrite it.
fn assert_fails_closed(dir: &TestDir, expected: impl Fn(&KeyStoreError) -> bool) {
    let path = dir.key_path();
    let before = std::fs::read(&path).unwrap();
    let store = FileKeyStore::new(&path);

    let load_err = store.load().unwrap_err();
    assert!(expected(&load_err), "unexpected load error: {load_err:?}");

    let create_err = load_or_create_identity(&store).unwrap_err();
    assert!(
        expected(&create_err),
        "unexpected create error: {create_err:?}"
    );

    let after = std::fs::read(&path).unwrap();
    assert_eq!(before, after, "a failed load must not rewrite the file");
}

#[test]
fn memory_roundtrip_is_stable() {
    let store = MemoryKeyStore::new();
    assert!(store.load().unwrap().is_none());

    let key = DeviceKey::generate();
    let id = key.device_id();
    store.save(&key).unwrap();

    let loaded = store.load().unwrap().unwrap();
    assert_eq!(loaded.device_id(), id);
    let again = store.load().unwrap().unwrap();
    assert_eq!(again.device_id(), id);
}

#[test]
fn memory_save_never_overwrites() {
    let store = MemoryKeyStore::new();
    let first = DeviceKey::generate();
    store.save(&first).unwrap();

    let second = DeviceKey::generate();
    assert!(matches!(
        store.save(&second),
        Err(KeyStoreError::AlreadyExists)
    ));
    assert_eq!(
        store.load().unwrap().unwrap().device_id(),
        first.device_id()
    );
}

#[test]
fn memory_store_debug_never_prints_seed() {
    let store = MemoryKeyStore::new();
    store.save(&DeviceKey::from_seed(&[0xAB; 32])).unwrap();

    let text = format!("{store:?}");
    // A derived Debug would render the seed as decimal 171 or hex ab.
    assert!(!text.contains("171"), "seed byte leaked: {text}");
    assert!(!text.contains("ab"), "seed byte leaked: {text}");
}

#[test]
fn load_or_create_is_idempotent_in_memory() {
    let store = MemoryKeyStore::new();
    let first = load_or_create_identity(&store).unwrap();
    let second = load_or_create_identity(&store).unwrap();
    assert_eq!(first.device_id(), second.device_id());
}

#[test]
fn file_roundtrip_survives_restart() {
    let dir = TestDir::new();
    let path = dir.key_path();

    let first_id = {
        let store = FileKeyStore::new(&path);
        load_or_create_identity(&store).unwrap().device_id()
    }; // Store dropped: simulates process exit.

    let store = FileKeyStore::new(&path);
    let second_id = load_or_create_identity(&store).unwrap().device_id();
    assert_eq!(first_id, second_id);
}

#[test]
fn corrupt_magic_fails_closed() {
    let dir = TestDir::new();
    let mut bytes = valid_file(&dir);
    bytes[0] ^= 0xFF;
    std::fs::write(dir.key_path(), &bytes).unwrap();

    assert_fails_closed(&dir, |err| matches!(err, KeyStoreError::BadMagic));
}

#[test]
fn corrupt_version_fails_closed() {
    let dir = TestDir::new();
    let mut bytes = valid_file(&dir);
    bytes[4] = 0xFF;
    bytes[5] = 0xFF;
    std::fs::write(dir.key_path(), &bytes).unwrap();

    assert_fails_closed(&dir, |err| {
        matches!(err, KeyStoreError::UnsupportedVersion { found: 0xFFFF, .. })
    });
}

#[test]
fn truncated_file_fails_closed() {
    let dir = TestDir::new();
    let mut bytes = valid_file(&dir);
    bytes.pop();
    std::fs::write(dir.key_path(), &bytes).unwrap();

    assert_fails_closed(&dir, |err| matches!(err, KeyStoreError::Truncated { .. }));
}

#[test]
fn empty_file_fails_closed() {
    let dir = TestDir::new();
    write_private(&dir.key_path(), &[]);

    assert_fails_closed(&dir, |err| {
        matches!(err, KeyStoreError::Truncated { actual: 0, .. })
    });
}

#[test]
fn oversized_file_fails_closed() {
    let dir = TestDir::new();
    let mut bytes = valid_file(&dir);
    bytes.push(0);
    std::fs::write(dir.key_path(), &bytes).unwrap();

    assert_fails_closed(&dir, |err| matches!(err, KeyStoreError::Oversized { .. }));
}

#[test]
fn existing_file_is_not_overwritten() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let store = FileKeyStore::new(&path);

    let original = load_or_create_identity(&store).unwrap();
    let before = std::fs::read(&path).unwrap();

    let other = DeviceKey::generate();
    assert!(matches!(
        store.save(&other),
        Err(KeyStoreError::AlreadyExists)
    ));

    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        load_or_create_identity(&store).unwrap().device_id(),
        original.device_id()
    );
}

#[test]
fn clear_then_recreate() {
    let dir = TestDir::new();
    let store = FileKeyStore::new(dir.key_path());

    let first = load_or_create_identity(&store).unwrap().device_id();
    store.clear().unwrap();
    assert!(store.load().unwrap().is_none());
    // Clear is idempotent.
    store.clear().unwrap();

    let second = load_or_create_identity(&store).unwrap().device_id();
    assert_ne!(second, first);
}

#[test]
fn concurrent_load_or_create_converges() {
    const THREADS: usize = 8;

    let dir = TestDir::new();
    let store = Arc::new(FileKeyStore::new(dir.key_path()));
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                load_or_create_identity(store.as_ref()).unwrap().device_id()
            })
        })
        .collect();

    let ids: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(
        ids.iter().all(|id| *id == ids[0]),
        "concurrent creators produced different identities: {ids:?}"
    );
    assert_eq!(
        FileKeyStore::new(dir.key_path())
            .load()
            .unwrap()
            .unwrap()
            .device_id(),
        ids[0]
    );
}

#[cfg(unix)]
#[test]
fn file_is_owner_only_on_unix() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new();
    let store = FileKeyStore::new(dir.key_path());
    load_or_create_identity(&store).unwrap();

    let mode = std::fs::metadata(dir.key_path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600, "key file must be owner-only");
}

#[test]
fn partial_header_fails_closed() {
    let dir = TestDir::new();
    // Magic plus one version byte: shorter than the fixed record.
    write_private(&dir.key_path(), b"VSPK\x00");

    assert_fails_closed(&dir, |err| {
        matches!(err, KeyStoreError::Truncated { actual: 5, .. })
    });
}

#[test]
fn version_two_file_is_rejected_untouched() {
    let dir = TestDir::new();
    let mut bytes = valid_file(&dir);
    bytes[4..6].copy_from_slice(&2u16.to_be_bytes());
    std::fs::write(dir.key_path(), &bytes).unwrap();

    assert_fails_closed(&dir, |err| {
        matches!(
            err,
            KeyStoreError::UnsupportedVersion {
                found: 2,
                supported: 1
            }
        )
    });
}

#[test]
fn directory_key_path_is_rejected_without_side_effects() {
    let dir = TestDir::new();
    let path = dir.key_path();
    std::fs::create_dir(&path).unwrap();
    let store = FileKeyStore::new(&path);

    assert!(matches!(
        store.load(),
        Err(KeyStoreError::UnsupportedFileType { .. })
    ));
    assert!(matches!(
        store.save(&DeviceKey::generate()),
        Err(KeyStoreError::UnsupportedFileType { .. })
    ));
    assert!(matches!(
        store.clear(),
        Err(KeyStoreError::UnsupportedFileType { .. })
    ));

    assert!(path.is_dir(), "the directory must survive");
    assert_eq!(
        std::fs::read_dir(&path).unwrap().count(),
        0,
        "no key file may be created inside"
    );
}

/// Each thread creates its own [`FileKeyStore`] instance, so only the
/// filesystem `create_new` race serializes them. Thread races exercise the same
/// race as separate processes, but this is not multi-process evidence.
#[test]
fn concurrent_creation_with_separate_stores_converges() {
    const THREADS: usize = 8;

    let dir = TestDir::new();
    let path = dir.key_path();
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let path = path.clone();
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                // A separate store instance per thread, not one shared Arc.
                let store = FileKeyStore::new(path);
                load_or_create_identity(&store).unwrap().device_id()
            })
        })
        .collect();

    let ids: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(
        ids.iter().all(|id| *id == ids[0]),
        "separate stores produced different identities: {ids:?}"
    );
    assert_eq!(
        FileKeyStore::new(dir.key_path())
            .load()
            .unwrap()
            .unwrap()
            .device_id(),
        ids[0]
    );
}

#[test]
fn concurrent_load_or_create_memory_converges() {
    const THREADS: usize = 8;

    let store = Arc::new(MemoryKeyStore::new());
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let store = Arc::clone(&store);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                load_or_create_identity(store.as_ref()).unwrap().device_id()
            })
        })
        .collect();

    let ids: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(
        ids.iter().all(|id| *id == ids[0]),
        "memory store produced different identities: {ids:?}"
    );
}

#[test]
fn backup_restore_recovers_original_identity() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let store = FileKeyStore::new(&path);

    let original = load_or_create_identity(&store).unwrap().device_id();
    let backup = std::fs::read(&path).unwrap();

    store.clear().unwrap();
    let replacement = load_or_create_identity(&store).unwrap().device_id();
    assert_ne!(replacement, original);

    // Overwrite in place so the file keeps its owner-only mode on Unix.
    std::fs::write(&path, &backup).unwrap();
    assert_eq!(store.load().unwrap().unwrap().device_id(), original);
}

#[cfg(unix)]
#[test]
fn symlink_key_path_is_rejected_and_target_untouched() {
    let dir = TestDir::new();
    let target = dir.0.join("real.key");
    let target_store = FileKeyStore::new(&target);
    let original = load_or_create_identity(&target_store).unwrap().device_id();
    let before = std::fs::read(&target).unwrap();

    let link = dir.key_path();
    std::os::unix::fs::symlink(&target, &link).unwrap();

    let link_store = FileKeyStore::new(&link);
    assert!(matches!(
        link_store.load(),
        Err(KeyStoreError::Symlink { .. })
    ));
    assert!(matches!(
        link_store.save(&DeviceKey::generate()),
        Err(KeyStoreError::Symlink { .. })
    ));
    assert!(matches!(
        link_store.clear(),
        Err(KeyStoreError::Symlink { .. })
    ));

    assert_eq!(
        std::fs::read(&target).unwrap(),
        before,
        "the symlink target must be untouched"
    );
    assert_eq!(target_store.load().unwrap().unwrap().device_id(), original);
    assert!(link.symlink_metadata().unwrap().file_type().is_symlink());
}

#[cfg(unix)]
#[test]
fn group_readable_file_is_rejected_without_chmod() {
    use std::os::unix::fs::PermissionsExt;

    let dir = TestDir::new();
    let path = dir.key_path();
    let store = FileKeyStore::new(&path);
    load_or_create_identity(&store).unwrap();
    let before = std::fs::read(&path).unwrap();

    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

    match store.load() {
        Err(KeyStoreError::InsecurePermissions { mode, .. }) => {
            assert_eq!(mode & 0o777, 0o644);
        }
        other => panic!("expected InsecurePermissions, got {other:?}"),
    }
    assert!(matches!(
        load_or_create_identity(&store),
        Err(KeyStoreError::InsecurePermissions { .. })
    ));

    // Load must never silently chmod the file.
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644);
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

// ---------------------------------------------------------------------------
// Explicit plaintext -> encrypted migration
// ---------------------------------------------------------------------------

/// Fixed data key for deterministic migration tests.
const DATA_KEY: [u8; 32] = [0x5A; 32];

/// Test-only provider returning one fixed data key.
struct FixedProvider([u8; 32]);

impl StorageKeyProvider for FixedProvider {
    fn data_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
        Ok(Zeroizing::new(self.0))
    }

    fn description(&self) -> &str {
        "fixed test key"
    }
}

/// Provider that succeeds a fixed number of times, then reports unavailable.
///
/// Used to force a failure after the migration target was written.
struct FailsAfter {
    remaining: AtomicUsize,
}

impl StorageKeyProvider for FailsAfter {
    fn data_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
        if self.remaining.load(Ordering::SeqCst) == 0 {
            return Err(KeyProviderError::Unavailable);
        }
        self.remaining.fetch_sub(1, Ordering::SeqCst);
        Ok(Zeroizing::new(DATA_KEY))
    }

    fn description(&self) -> &str {
        "test key that fails after one use"
    }
}

#[test]
fn migration_writes_verified_target_and_keeps_source() {
    let dir = TestDir::new();
    let source = dir.key_path();
    let target = dir.0.join("device.enc");

    let original = load_or_create_identity(&FileKeyStore::new(&source)).unwrap();
    let source_before = std::fs::read(&source).unwrap();

    let migrated =
        migrate_plaintext_to_encrypted(&source, &target, Arc::new(FixedProvider(DATA_KEY)))
            .unwrap();
    assert_eq!(migrated, original.device_id());

    assert_eq!(
        std::fs::read(&source).unwrap(),
        source_before,
        "the plaintext source must stay byte-identical"
    );
    assert_eq!(
        FileKeyStore::new(&source)
            .load()
            .unwrap()
            .unwrap()
            .device_id(),
        original.device_id(),
        "the source must still be loadable"
    );

    let encrypted = EncryptedFileKeyStore::new(&target, Arc::new(FixedProvider(DATA_KEY)));
    assert_eq!(
        encrypted.load().unwrap().unwrap().device_id(),
        original.device_id(),
        "the target must decrypt to the same identity"
    );
    assert_eq!(std::fs::read(&target).unwrap().len(), 100);
}

#[test]
fn migration_refuses_existing_target() {
    let dir = TestDir::new();
    let source = dir.key_path();
    let target = dir.0.join("device.enc");
    let _ = load_or_create_identity(&FileKeyStore::new(&source)).unwrap();

    let sentinel = b"do not overwrite".to_vec();
    std::fs::write(&target, &sentinel).unwrap();
    let source_before = std::fs::read(&source).unwrap();

    assert!(matches!(
        migrate_plaintext_to_encrypted(&source, &target, Arc::new(FixedProvider(DATA_KEY))),
        Err(KeyStoreError::AlreadyExists)
    ));
    assert_eq!(std::fs::read(&target).unwrap(), sentinel);
    assert_eq!(std::fs::read(&source).unwrap(), source_before);
}

#[test]
fn migration_same_path_is_refused() {
    let dir = TestDir::new();
    let source = dir.key_path();
    let _ = load_or_create_identity(&FileKeyStore::new(&source)).unwrap();
    let before = std::fs::read(&source).unwrap();

    assert!(matches!(
        migrate_plaintext_to_encrypted(&source, &source, Arc::new(FixedProvider(DATA_KEY))),
        Err(KeyStoreError::MigrationSamePath)
    ));
    assert_eq!(std::fs::read(&source).unwrap(), before);
}

#[test]
fn migration_missing_source_leaves_no_target() {
    let dir = TestDir::new();
    let source = dir.key_path();
    let target = dir.0.join("device.enc");

    assert!(matches!(
        migrate_plaintext_to_encrypted(&source, &target, Arc::new(FixedProvider(DATA_KEY))),
        Err(KeyStoreError::MigrationSourceMissing)
    ));
    assert!(!target.exists());
}

#[test]
fn migration_corrupt_source_leaves_no_target() {
    let dir = TestDir::new();
    let source = dir.key_path();
    let target = dir.0.join("device.enc");
    let mut bytes = b"VSPK\x00\x01".to_vec();
    bytes.extend_from_slice(&[0x11; 32]);
    bytes[0] ^= 0xFF;
    write_private(&source, &bytes);

    assert!(matches!(
        migrate_plaintext_to_encrypted(&source, &target, Arc::new(FixedProvider(DATA_KEY))),
        Err(KeyStoreError::BadMagic)
    ));
    assert!(!target.exists(), "no valid target may be left behind");
    assert_eq!(std::fs::read(&source).unwrap(), bytes);
}

#[test]
fn migration_verification_failure_removes_the_target_it_created() {
    let dir = TestDir::new();
    let source = dir.key_path();
    let target = dir.0.join("device.enc");
    let _ = load_or_create_identity(&FileKeyStore::new(&source)).unwrap();
    let source_before = std::fs::read(&source).unwrap();

    // One key for the save, then failure for the verification load.
    let provider = Arc::new(FailsAfter {
        remaining: AtomicUsize::new(1),
    });
    assert!(matches!(
        migrate_plaintext_to_encrypted(&source, &target, provider),
        Err(KeyStoreError::KeyProviderUnavailable)
    ));
    assert!(
        !target.exists(),
        "a target written by this call must be removed on failure"
    );
    assert_eq!(std::fs::read(&source).unwrap(), source_before);
}

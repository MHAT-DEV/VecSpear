//! Lifecycle store regressions: metadata/key agreement, backup and restore,
//! local revocation, rotation serialization and crash recovery.
//!
//! Crash windows are simulated by blocking a key-store call at a chosen point,
//! copying the whole identity directory to a snapshot (the state a power loss
//! would leave), releasing the rotation and then running `recover()` against
//! the snapshot as a fresh process would.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use vecspear_identity::keystore::{FileKeyStore, KeyStore, KeyStoreError};
use vecspear_identity::lifecycle::{
    IdentityLifecycle, IdentityState, IdentityUpdate, LifecycleError, Recovery, SessionBinding,
    BACKUP_KEY_FILE_NAME, HISTORY_FILE_NAME, JOURNAL_FILE_NAME, KEY_FILE_NAME, METADATA_FILE_NAME,
};
use vecspear_identity::{DeviceId, DeviceKey};

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Unique temporary directory, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "vecspear-lifecycle-{}-{label}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn lifecycle(dir: &TempDir) -> IdentityLifecycle {
    IdentityLifecycle::new(dir.path())
}

fn key_path(dir: &TempDir) -> PathBuf {
    dir.path().join(KEY_FILE_NAME)
}

fn metadata_path(dir: &TempDir) -> PathBuf {
    dir.path().join(METADATA_FILE_NAME)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn copy_dir(source: &Path, target: &Path) {
    for entry in fs::read_dir(source).expect("read dir") {
        let entry = entry.expect("dir entry");
        let destination = target.join(entry.file_name());
        if entry.file_type().expect("file type").is_dir() {
            fs::create_dir_all(&destination).expect("create dir");
            copy_dir(&entry.path(), &destination);
        } else {
            fs::copy(entry.path(), &destination).expect("copy file");
        }
    }
}

fn history_path(dir: &TempDir) -> PathBuf {
    dir.path().join(HISTORY_FILE_NAME)
}

/// Copy `source`'s active identity into a fresh directory.
fn backup_into(source: &TempDir, label: &str) -> TempDir {
    let backup = TempDir::new(label);
    lifecycle(source)
        .backup_to(&lifecycle(&backup))
        .expect("backup");
    backup
}

/// Remove the private key and metadata but keep the public history.
fn wipe_identity_files(dir: &TempDir) {
    FileKeyStore::new(key_path(dir)).clear().unwrap();
    fs::remove_file(metadata_path(dir)).unwrap();
}

#[test]
fn create_then_load_roundtrip() {
    let dir = TempDir::new("roundtrip");
    let lc = lifecycle(&dir);

    let created = lc.create().unwrap();
    assert_eq!(created.generation(), 0);
    assert_eq!(created.state(), IdentityState::Active);

    let loaded = lc.load().unwrap();
    assert_eq!(loaded.device_id(), created.device_id());
    assert_eq!(loaded.public_key(), created.public_key());
    assert_eq!(loaded.generation(), 0);

    // Software stores have nothing to unlock; the no-op still returns a token.
    let _token = lc.unlock().unwrap();

    // Nothing to recover on a clean directory.
    assert_eq!(lc.recover().unwrap(), Recovery::Nothing);

    // Creating again is idempotent for the same identity.
    let again = lc.create().unwrap();
    assert_eq!(again.device_id(), created.device_id());
    assert_eq!(again.generation(), 0);
}

#[test]
fn create_conflict_when_a_different_identity_exists() {
    let dir = TempDir::new("create-conflict");
    let lc = lifecycle(&dir);
    let created = lc.create().unwrap();

    // Replace the key behind the metadata's back.
    let store = FileKeyStore::new(key_path(&dir));
    store.clear().unwrap();
    let replacement = DeviceKey::generate();
    store.save(&replacement).unwrap();
    assert_ne!(replacement.device_id(), created.device_id());

    assert!(matches!(lc.create(), Err(LifecycleError::Conflict)));
}

#[test]
fn identity_replacement_is_detected_on_load() {
    let dir = TempDir::new("replaced");
    let lc = lifecycle(&dir);
    let created = lc.create().unwrap();

    let replacement = DeviceKey::generate();
    let store = FileKeyStore::new(key_path(&dir));
    store.clear().unwrap();
    store.save(&replacement).unwrap();

    match lc.load() {
        Err(LifecycleError::IdentityReplaced { metadata, key }) => {
            assert_eq!(metadata, created.device_id());
            assert_eq!(key, replacement.device_id());
        }
        other => panic!("expected IdentityReplaced, got {other:?}"),
    }
}

#[test]
fn corrupt_and_truncated_metadata_are_typed() {
    let dir = TempDir::new("corrupt-meta");
    let lc = lifecycle(&dir);
    lc.create().unwrap();

    // Unknown state byte in an otherwise valid record.
    let mut bytes = fs::read(metadata_path(&dir)).unwrap();
    bytes[6] = 0;
    fs::write(metadata_path(&dir), &bytes).unwrap();
    assert!(matches!(
        lc.load(),
        Err(LifecycleError::CorruptMetadata { .. })
    ));

    // Garbage and truncation are the same typed error, never a silent rebuild.
    fs::write(metadata_path(&dir), b"not metadata").unwrap();
    assert!(matches!(
        lc.load(),
        Err(LifecycleError::CorruptMetadata { .. })
    ));
    fs::write(metadata_path(&dir), b"VSIM").unwrap();
    assert!(matches!(
        lc.load(),
        Err(LifecycleError::CorruptMetadata { .. })
    ));
}

#[test]
fn missing_key_and_missing_metadata_are_distinct() {
    let dir = TempDir::new("missing");
    let lc = lifecycle(&dir);
    assert!(matches!(lc.load(), Err(LifecycleError::MissingMetadata)));

    lc.create().unwrap();
    fs::remove_file(key_path(&dir)).unwrap();
    assert!(matches!(lc.load(), Err(LifecycleError::MissingKey)));

    fs::remove_file(metadata_path(&dir)).unwrap();
    assert!(matches!(lc.load(), Err(LifecycleError::MissingMetadata)));
}

#[test]
fn backup_then_restore_preserves_identity() {
    let source_dir = TempDir::new("backup-source");
    let backup_dir = TempDir::new("backup-copy");
    let target_dir = TempDir::new("restore-target");

    let source = lifecycle(&source_dir);
    let original = source.create().unwrap();
    let backup = lifecycle(&backup_dir);
    source.backup_to(&backup).unwrap();

    // A filled backup target is refused.
    assert!(matches!(
        source.backup_to(&backup),
        Err(LifecycleError::TargetNotEmpty)
    ));

    let target = lifecycle(&target_dir);
    let restored = target.restore_from(&backup).unwrap();
    assert_eq!(restored.device_id(), original.device_id());
    assert_eq!(restored.generation(), original.generation());
    assert_eq!(target.load().unwrap().device_id(), original.device_id());
}

#[test]
fn stale_backup_is_rejected() {
    let source_dir = TempDir::new("stale-source");
    let backup_dir = TempDir::new("stale-backup");
    let source = lifecycle(&source_dir);
    source.create().unwrap();
    let backup = lifecycle(&backup_dir);
    source.backup_to(&backup).unwrap();

    let rotated = source.rotate().unwrap();
    assert_eq!(rotated.generation(), 1);

    match source.restore_from(&backup) {
        Err(LifecycleError::StaleBackup {
            backup: 0,
            target: 1,
        }) => {}
        other => panic!("expected StaleBackup, got {other:?}"),
    }
}

#[test]
fn restore_refuses_a_non_empty_target() {
    let first_dir = TempDir::new("restore-first");
    let second_dir = TempDir::new("restore-second");
    let first = lifecycle(&first_dir);
    let second = lifecycle(&second_dir);
    first.create().unwrap();
    second.create().unwrap();

    // Same generation, different identity: Conflict, never silent replacement.
    assert!(matches!(
        first.restore_from(&second),
        Err(LifecycleError::Conflict)
    ));

    // A key without metadata is still a non-empty target.
    let key_only_dir = TempDir::new("restore-key-only");
    let key_only = lifecycle(&key_only_dir);
    FileKeyStore::new(key_only_dir.path().join(KEY_FILE_NAME))
        .save(&DeviceKey::generate())
        .unwrap();
    assert!(matches!(
        key_only.restore_from(&second),
        Err(LifecycleError::TargetNotEmpty)
    ));
}

#[test]
fn revoked_identity_is_refused() {
    let dir = TempDir::new("revoked");
    let lc = lifecycle(&dir);
    lc.create().unwrap();
    lc.revoke().unwrap();

    assert!(matches!(lc.load(), Err(LifecycleError::Revoked)));
    assert!(!key_path(&dir).exists());

    // Refusal comes from metadata, not from the key being gone.
    FileKeyStore::new(key_path(&dir))
        .save(&DeviceKey::generate())
        .unwrap();
    assert!(matches!(lc.load(), Err(LifecycleError::Revoked)));

    // Idempotent, and a create never resurrects it.
    lc.revoke().unwrap();
    assert!(matches!(lc.create(), Err(LifecycleError::Revoked)));
}

#[test]
fn rotation_changes_device_id_and_generation() {
    let dir = TempDir::new("rotate");
    let lc = lifecycle(&dir);
    let old = lc.create().unwrap();

    let new = lc.rotate().unwrap();
    assert_ne!(new.device_id(), old.device_id());
    assert_eq!(new.generation(), 1);

    let loaded = lc.load().unwrap();
    assert_eq!(loaded.device_id(), new.device_id());
    assert_eq!(loaded.generation(), 1);
    assert!(!dir.path().join(JOURNAL_FILE_NAME).exists());
    assert!(!dir.path().join(BACKUP_KEY_FILE_NAME).exists());

    let third = lc.rotate().unwrap();
    assert_eq!(third.generation(), 2);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    Load,
    Save,
    Clear,
}

impl Op {
    fn index(self) -> usize {
        self as usize
    }
}

/// Blocks one chosen key-store call until the test releases it.
struct GateState {
    op: Op,
    at: usize,
    counts: [usize; 3],
    reached: Option<Sender<()>>,
    release: Option<Receiver<()>>,
}

struct Gate(Mutex<GateState>);

impl Gate {
    fn new(op: Op, at: usize, reached: Sender<()>, release: Receiver<()>) -> Arc<Self> {
        Arc::new(Self(Mutex::new(GateState {
            op,
            at,
            counts: [0; 3],
            reached: Some(reached),
            release: Some(release),
        })))
    }

    fn maybe_block(&self, op: Op) {
        let release = {
            let mut state = self.0.lock().unwrap();
            let index = op.index();
            state.counts[index] += 1;
            if state.op == op && state.counts[index] == state.at {
                if let Some(reached) = state.reached.take() {
                    let _ = reached.send(());
                }
                state.release.take()
            } else {
                None
            }
        };
        if let Some(release) = release {
            release.recv().unwrap();
        }
    }
}

/// [`FileKeyStore`] with a gate in front of chosen calls.
struct BlockingStore {
    inner: FileKeyStore,
    gate: Arc<Gate>,
}

impl KeyStore for BlockingStore {
    fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError> {
        self.gate.maybe_block(Op::Load);
        self.inner.load()
    }

    fn save(&self, key: &DeviceKey) -> Result<(), KeyStoreError> {
        self.gate.maybe_block(Op::Save);
        self.inner.save(key)
    }

    fn clear(&self) -> Result<(), KeyStoreError> {
        self.gate.maybe_block(Op::Clear);
        self.inner.clear()
    }
}

#[derive(Clone, Copy)]
enum CrashPoint {
    BeforeClear,
    BeforeNewSave,
    AfterNewSave,
    AfterMetadataCommit,
}

impl CrashPoint {
    /// Call that is blocked. Loads in `rotate`: 1 = initial read, 2 = re-check
    /// under the journal lock, 3 = verification of the new key, 4 = final
    /// verification after the metadata commit.
    fn trigger(self) -> (Op, usize) {
        match self {
            Self::BeforeClear => (Op::Clear, 1),
            Self::BeforeNewSave => (Op::Save, 1),
            Self::AfterNewSave => (Op::Load, 3),
            Self::AfterMetadataCommit => (Op::Load, 4),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::BeforeClear => "before-clear",
            Self::BeforeNewSave => "before-new-save",
            Self::AfterNewSave => "after-new-save",
            Self::AfterMetadataCommit => "after-metadata-commit",
        }
    }
}

/// Run a rotation, snapshot the directory at `point`, then let it finish.
fn run_crash_window(point: CrashPoint) -> (TempDir, TempDir, DeviceId) {
    let dir = TempDir::new(&format!("crash-{}", point.label()));
    let snapshot = TempDir::new(&format!("crash-{}-snapshot", point.label()));

    let lc = lifecycle(&dir);
    let old = lc.create().unwrap();

    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (op, at) = point.trigger();
    let gate = Gate::new(op, at, reached_tx, release_rx);
    let store = BlockingStore {
        inner: FileKeyStore::new(key_path(&dir)),
        gate,
    };
    let rotating = IdentityLifecycle::with_key_store(dir.path(), Box::new(store));

    let handle = thread::spawn(move || rotating.rotate());
    reached_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("rotation did not reach the crash point");

    copy_dir(dir.path(), snapshot.path());

    release_tx.send(()).unwrap();
    let result = handle.join().unwrap();
    assert!(
        result.is_ok(),
        "rotation after the snapshot failed: {result:?}"
    );

    (dir, snapshot, old.device_id())
}

fn assert_recovered_to_old(snapshot: &TempDir, old_id: DeviceId, expected: Recovery) {
    let lc = lifecycle(snapshot);
    assert_eq!(lc.recover().unwrap(), expected);
    let identity = lc.load().unwrap();
    assert_eq!(identity.device_id(), old_id);
    assert_eq!(identity.generation(), 0);
    assert!(!snapshot.path().join(JOURNAL_FILE_NAME).exists());
    assert!(!snapshot.path().join(BACKUP_KEY_FILE_NAME).exists());
}

#[test]
fn crash_before_clear_recovers_old_identity() {
    let (_dir, snapshot, old_id) = run_crash_window(CrashPoint::BeforeClear);
    assert_recovered_to_old(&snapshot, old_id, Recovery::RolledBack);
}

#[test]
fn crash_after_clear_before_new_save_recovers_old_identity() {
    let (_dir, snapshot, old_id) = run_crash_window(CrashPoint::BeforeNewSave);
    assert_recovered_to_old(&snapshot, old_id, Recovery::RolledBack);
}

/// Crash after the new key was saved but before metadata was committed.
///
/// Recovery rolls back: metadata is the commit record, so an uncommitted new
/// key is discarded in favour of the old identity. The alternative (finishing
/// the rotation) is deliberately not chosen because the new metadata was never
/// durable.
#[test]
fn crash_after_new_save_before_metadata_commit_rolls_back() {
    let (_dir, snapshot, old_id) = run_crash_window(CrashPoint::AfterNewSave);
    assert_recovered_to_old(&snapshot, old_id, Recovery::RolledBack);
}

#[test]
fn crash_after_metadata_commit_finishes_rotation() {
    let (_dir, snapshot, old_id) = run_crash_window(CrashPoint::AfterMetadataCommit);
    let lc = lifecycle(&snapshot);
    // The metadata commit is the decision point: a rotation that got this far
    // is finished, not rolled back.
    assert_eq!(lc.recover().unwrap(), Recovery::Finished);
    let identity = lc.load().unwrap();
    assert_ne!(identity.device_id(), old_id);
    assert_eq!(identity.generation(), 1);
    assert!(!snapshot.path().join(JOURNAL_FILE_NAME).exists());
    assert!(!snapshot.path().join(BACKUP_KEY_FILE_NAME).exists());
}

#[test]
fn concurrent_rotation_serializes_and_loser_is_busy() {
    let dir = TempDir::new("concurrent-rotate");
    let lc = lifecycle(&dir);
    lc.create().unwrap();

    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let gate = Gate::new(Op::Clear, 1, reached_tx, release_rx);
    let store = BlockingStore {
        inner: FileKeyStore::new(key_path(&dir)),
        gate,
    };
    let rotating = IdentityLifecycle::with_key_store(dir.path(), Box::new(store));

    let winner = thread::spawn(move || rotating.rotate());
    reached_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("winner did not reach the clear step");

    // Second rotation while the journal is held: the journal is the lock.
    let loser = lifecycle(&dir);
    assert!(matches!(loser.rotate(), Err(LifecycleError::Busy)));

    release_tx.send(()).unwrap();
    let rotated = winner.join().unwrap().unwrap();
    assert_eq!(rotated.generation(), 1);
    assert_eq!(loser.load().unwrap().device_id(), rotated.device_id());
}

#[test]
fn journal_without_backup_fails_closed() {
    let (_dir, snapshot, _old_id) = run_crash_window(CrashPoint::BeforeClear);

    // Destroy both copies of the old key: recovery must not guess.
    fs::remove_file(snapshot.path().join(BACKUP_KEY_FILE_NAME)).unwrap();
    fs::remove_file(snapshot.path().join(KEY_FILE_NAME)).unwrap();

    let lc = lifecycle(&snapshot);
    assert!(matches!(
        lc.recover(),
        Err(LifecycleError::IncompleteJournal { .. })
    ));
    // Fail closed: the journal stays and nothing is silently recreated.
    assert!(snapshot.path().join(JOURNAL_FILE_NAME).exists());
    assert!(!snapshot.path().join(KEY_FILE_NAME).exists());
}

#[test]
fn public_export_contains_no_seed() {
    let dir = TempDir::new("public-export");
    let lc = lifecycle(&dir);
    let identity = lc.create().unwrap();
    let seed = identity.key().export_seed();

    let public = lc.export_public().unwrap();
    assert_eq!(public.device_id(), identity.device_id());
    assert_eq!(public.public_key(), identity.public_key());
    assert_eq!(public.generation(), 0);
    assert_eq!(public.state(), IdentityState::Active);

    // Neither the formatted export nor the metadata file contains seed bytes.
    assert!(!format!("{public:?}").contains(&hex(&seed[..])));
    let metadata_bytes = fs::read(metadata_path(&dir)).unwrap();
    assert!(!contains(&metadata_bytes, &seed[..]));

    // Export reads metadata only: it still works with no private key at all.
    FileKeyStore::new(key_path(&dir)).clear().unwrap();
    assert_eq!(lc.export_public().unwrap(), public);
}

#[test]
fn history_is_not_part_of_a_backup() {
    let source_dir = TempDir::new("history-source");
    let source = lifecycle(&source_dir);
    source.create().unwrap();
    source.rotate().unwrap();
    assert!(history_path(&source_dir).exists());

    let backup_dir = TempDir::new("history-backup");
    source.backup_to(&lifecycle(&backup_dir)).unwrap();
    assert!(!history_path(&backup_dir).exists());
}

#[test]
fn restore_below_history_watermark_is_rejected() {
    let source_dir = TempDir::new("watermark-source");
    let source = lifecycle(&source_dir);
    source.create().unwrap();
    source.rotate().unwrap();

    let other_dir = TempDir::new("watermark-other");
    lifecycle(&other_dir).create().unwrap();
    let backup = backup_into(&other_dir, "watermark-backup");

    // Identity files are lost, the public history survives.
    wipe_identity_files(&source_dir);
    match source.restore_from(&lifecycle(&backup)) {
        Err(LifecycleError::StaleBackup {
            backup: 0,
            target: 1,
        }) => {}
        other => panic!("expected StaleBackup, got {other:?}"),
    }
    assert!(!metadata_path(&source_dir).exists());
    assert!(!key_path(&source_dir).exists());
}

#[test]
fn restore_of_a_superseded_identity_is_rejected() {
    let source_dir = TempDir::new("superseded-source");
    let source = lifecycle(&source_dir);
    let old = source.create().unwrap();
    let backup = backup_into(&source_dir, "superseded-backup");
    source.rotate().unwrap();

    wipe_identity_files(&source_dir);
    match source.restore_from(&lifecycle(&backup)) {
        Err(LifecycleError::SupersededIdentity { device }) => {
            assert_eq!(device, old.device_id());
        }
        other => panic!("expected SupersededIdentity, got {other:?}"),
    }
}

#[test]
fn missing_history_keeps_restore_compatible_then_initializes() {
    let source_dir = TempDir::new("migration-source");
    let source = lifecycle(&source_dir);
    source.create().unwrap();
    let backup_zero = backup_into(&source_dir, "migration-backup-zero");
    source.rotate().unwrap();
    let backup_one = backup_into(&source_dir, "migration-backup-one");

    let target_dir = TempDir::new("migration-target");
    let target = lifecycle(&target_dir);
    assert!(!history_path(&target_dir).exists());

    // A directory written by an older version has no history: restoring is
    // still allowed and initializes the record.
    target.restore_from(&lifecycle(&backup_one)).unwrap();
    assert!(history_path(&target_dir).exists());

    wipe_identity_files(&target_dir);
    match target.restore_from(&lifecycle(&backup_zero)) {
        Err(LifecycleError::StaleBackup {
            backup: 0,
            target: 1,
        }) => {}
        other => panic!("expected StaleBackup, got {other:?}"),
    }
}

#[test]
fn corrupt_history_is_typed_and_fails_closed() {
    let dir = TempDir::new("history-corrupt");
    let lc = lifecycle(&dir);
    lc.create().unwrap();
    lc.rotate().unwrap();

    let other_dir = TempDir::new("history-corrupt-other");
    lifecycle(&other_dir).create().unwrap();
    let backup = backup_into(&other_dir, "history-corrupt-backup");

    wipe_identity_files(&dir);
    fs::write(history_path(&dir), b"VSIH\x00").unwrap();
    assert!(matches!(
        lc.restore_from(&lifecycle(&backup)),
        Err(LifecycleError::CorruptHistory { .. })
    ));
}

#[test]
fn session_binding_is_stale_after_rotation() {
    let dir = TempDir::new("session-rotate");
    let lc = lifecycle(&dir);
    lc.create().unwrap();
    let binding = lc.session_binding().unwrap();
    assert_eq!(binding.generation(), 0);
    lc.validate_session_binding(&binding).unwrap();

    let rotated = lc.rotate().unwrap();
    match lc.validate_session_binding(&binding) {
        Err(LifecycleError::StaleSession {
            bound_generation: 0,
            current_generation: 1,
        }) => {}
        other => panic!("expected StaleSession, got {other:?}"),
    }

    let fresh = lc.session_binding().unwrap();
    assert_eq!(fresh.device_id(), rotated.device_id());
    assert_eq!(fresh.generation(), 1);
    lc.validate_session_binding(&fresh).unwrap();
}

#[test]
fn session_binding_is_stale_after_revoke() {
    let dir = TempDir::new("session-revoke");
    let lc = lifecycle(&dir);
    lc.create().unwrap();
    let binding = lc.session_binding().unwrap();

    lc.revoke().unwrap();
    match lc.validate_session_binding(&binding) {
        Err(LifecycleError::StaleSession {
            bound_generation: 0,
            current_generation: 0,
        }) => {}
        other => panic!("expected StaleSession, got {other:?}"),
    }
    assert!(matches!(lc.session_binding(), Err(LifecycleError::Revoked)));
}

#[test]
fn session_binding_from_another_identity_is_stale() {
    let first_dir = TempDir::new("session-first");
    let second_dir = TempDir::new("session-second");
    let first = lifecycle(&first_dir);
    let second = lifecycle(&second_dir);
    first.create().unwrap();
    second.create().unwrap();

    let binding = first.session_binding().unwrap();
    assert!(matches!(
        second.validate_session_binding(&binding),
        Err(LifecycleError::StaleSession { .. })
    ));
}

#[test]
fn identity_update_verifies_against_current_identity() {
    let dir = TempDir::new("update-valid");
    let lc = lifecycle(&dir);
    let current = lc.create().unwrap();
    let replacement = DeviceKey::generate();
    let update =
        IdentityUpdate::sign(current.key(), replacement.public_key(), 1, 7, u64::MAX).unwrap();

    update.verify(&current.public_key()).unwrap();
    lc.verify_identity_update(&update).unwrap();

    assert_eq!(update.old_device_id(), current.device_id());
    assert_eq!(update.new_public_key(), replacement.public_key());
    assert_eq!(update.new_device_id(), replacement.device_id());
    assert_eq!(update.new_generation(), 1);
    assert_eq!(update.nonce(), 7);
    assert_eq!(update.expires_at(), u64::MAX);
}

#[test]
fn identity_update_rejects_wrong_signer() {
    let signer = DeviceKey::generate();
    let other = DeviceKey::generate();
    let update =
        IdentityUpdate::sign(&signer, DeviceKey::generate().public_key(), 1, 1, u64::MAX).unwrap();

    match update.verify(&other.public_key()) {
        Err(LifecycleError::IdentityUpdateSigner { expected, actual }) => {
            assert_eq!(expected, other.device_id());
            assert_eq!(actual, signer.device_id());
        }
        result => panic!("expected IdentityUpdateSigner, got {result:?}"),
    }
}

#[test]
fn identity_update_rejects_expired() {
    let key = DeviceKey::generate();
    let update = IdentityUpdate::sign(&key, DeviceKey::generate().public_key(), 1, 1, 1).unwrap();
    assert!(matches!(
        update.verify(&key.public_key()),
        Err(LifecycleError::ExpiredIdentityUpdate)
    ));
}

#[test]
fn identity_update_replay_after_rotation_is_rejected() {
    let dir = TempDir::new("update-replay");
    let lc = lifecycle(&dir);
    let current = lc.create().unwrap();
    let update = IdentityUpdate::sign(
        current.key(),
        DeviceKey::generate().public_key(),
        1,
        9,
        u64::MAX,
    )
    .unwrap();
    lc.verify_identity_update(&update).unwrap();

    lc.rotate().unwrap();

    // The signed update cannot be applied twice: its signer is no longer the
    // current identity.
    match lc.verify_identity_update(&update) {
        Err(LifecycleError::SupersededIdentity { device }) => {
            assert_eq!(device, current.device_id());
        }
        other => panic!("expected SupersededIdentity, got {other:?}"),
    }
}

#[test]
fn identity_update_with_older_generation_is_rejected() {
    let dir = TempDir::new("update-older");
    let lc = lifecycle(&dir);
    lc.create().unwrap();
    lc.rotate().unwrap();
    lc.rotate().unwrap();
    let current = lc.load().unwrap();

    // Signed by the current key, but for a generation already passed.
    let update = IdentityUpdate::sign(
        current.key(),
        DeviceKey::generate().public_key(),
        1,
        3,
        u64::MAX,
    )
    .unwrap();

    match lc.verify_identity_update(&update) {
        Err(LifecycleError::StaleIdentityUpdate {
            update: 1,
            current: 2,
        }) => {}
        other => panic!("expected StaleIdentityUpdate, got {other:?}"),
    }
}

#[test]
fn identity_update_sign_rejects_zero_generation_and_same_key() {
    let key = DeviceKey::generate();
    assert!(matches!(
        IdentityUpdate::sign(&key, DeviceKey::generate().public_key(), 0, 0, u64::MAX),
        Err(LifecycleError::InvalidIdentityUpdate { .. })
    ));
    assert!(matches!(
        IdentityUpdate::sign(&key, key.public_key(), 1, 0, u64::MAX),
        Err(LifecycleError::InvalidIdentityUpdate { .. })
    ));
}

#[test]
fn crash_after_metadata_commit_recovery_writes_history_and_stales_session() {
    let (_dir, snapshot, old_id) = run_crash_window(CrashPoint::AfterMetadataCommit);
    let lc = lifecycle(&snapshot);
    let old_binding = SessionBinding::new(old_id, 0);

    // The journal is unresolved: binding checks refuse to judge.
    assert!(matches!(
        lc.validate_session_binding(&old_binding),
        Err(LifecycleError::Busy)
    ));
    assert!(!history_path(&snapshot).exists());

    assert_eq!(lc.recover().unwrap(), Recovery::Finished);
    assert!(history_path(&snapshot).exists());

    match lc.validate_session_binding(&old_binding) {
        Err(LifecycleError::StaleSession {
            bound_generation: 0,
            current_generation: 1,
        }) => {}
        other => panic!("expected StaleSession, got {other:?}"),
    }
    assert_eq!(lc.session_binding().unwrap().generation(), 1);

    // The recovered watermark rejects a restore of an older identity.
    let other_dir = TempDir::new("recovered-watermark-other");
    lifecycle(&other_dir).create().unwrap();
    let backup = backup_into(&other_dir, "recovered-watermark-backup");
    wipe_identity_files(&snapshot);
    match lc.restore_from(&lifecycle(&backup)) {
        Err(LifecycleError::StaleBackup {
            backup: 0,
            target: 1,
        }) => {}
        other => panic!("expected StaleBackup, got {other:?}"),
    }
}

#[test]
fn crash_rollback_keeps_history_empty_and_session_valid() {
    let (_dir, snapshot, old_id) = run_crash_window(CrashPoint::BeforeNewSave);
    let lc = lifecycle(&snapshot);
    let old_binding = SessionBinding::new(old_id, 0);

    assert_eq!(lc.recover().unwrap(), Recovery::RolledBack);
    // A rolled-back rotation is not a commit: no history, old session valid.
    assert!(!history_path(&snapshot).exists());
    lc.validate_session_binding(&old_binding).unwrap();
    assert_eq!(lc.session_binding().unwrap().device_id(), old_id);
}

#[test]
fn concurrent_rotation_writes_history_once() {
    let dir = TempDir::new("concurrent-history");
    let lc = lifecycle(&dir);
    let old = lc.create().unwrap();
    let backup = backup_into(&dir, "concurrent-history-backup");

    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let gate = Gate::new(Op::Clear, 1, reached_tx, release_rx);
    let store = BlockingStore {
        inner: FileKeyStore::new(key_path(&dir)),
        gate,
    };
    let rotating = IdentityLifecycle::with_key_store(dir.path(), Box::new(store));

    let winner = thread::spawn(move || rotating.rotate());
    reached_rx
        .recv_timeout(Duration::from_secs(10))
        .expect("winner did not reach the clear step");

    let loser = lifecycle(&dir);
    assert!(matches!(loser.rotate(), Err(LifecycleError::Busy)));

    release_tx.send(()).unwrap();
    let rotated = winner.join().unwrap().unwrap();
    assert_eq!(rotated.generation(), 1);

    // The single committed rotation advanced the watermark exactly once; the
    // pre-rotation backup is refused as superseded.
    wipe_identity_files(&dir);
    match lc.restore_from(&lifecycle(&backup)) {
        Err(LifecycleError::SupersededIdentity { device }) => {
            assert_eq!(device, old.device_id());
        }
        other => panic!("expected SupersededIdentity, got {other:?}"),
    }
}

#[test]
fn concurrent_restores_serialize_on_the_key_slot() {
    let source_dir = TempDir::new("restore-race-source");
    let source = lifecycle(&source_dir);
    source.create().unwrap();
    source.rotate().unwrap();
    let backup = backup_into(&source_dir, "restore-race-backup");

    let target_dir = TempDir::new("restore-race-target");
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..2)
            .map(|_| {
                let target_path = target_dir.path().to_path_buf();
                let backup_path = backup.path().to_path_buf();
                scope.spawn(move || {
                    IdentityLifecycle::new(target_path)
                        .restore_from(&IdentityLifecycle::new(backup_path))
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect()
    });

    // The key slot is exclusive: exactly one restore installs the identity.
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(
                result,
                Err(LifecycleError::TargetNotEmpty | LifecycleError::Conflict)
            ))
            .count(),
        1
    );
    assert_eq!(
        lifecycle(&target_dir).load().unwrap().generation(),
        1,
        "the installed identity is the backed-up one"
    );

    // The winner wrote the watermark once: an older generation is refused.
    let other_dir = TempDir::new("restore-race-other");
    lifecycle(&other_dir).create().unwrap();
    let older = backup_into(&other_dir, "restore-race-older");
    wipe_identity_files(&target_dir);
    assert!(matches!(
        lifecycle(&target_dir).restore_from(&lifecycle(&older)),
        Err(LifecycleError::StaleBackup {
            backup: 0,
            target: 1
        })
    ));
}

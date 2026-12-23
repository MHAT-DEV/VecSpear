//! Black-box security properties of the identity key stores.
//!
//! Only the public `vecspear_identity` API is used, so these tests do not pin
//! file-format internals or platform permission behavior. They cover `Debug`
//! redaction, error-message redaction, `clear` semantics and `export_seed`
//! copy independence. They do not prove encryption at rest, secure deletion
//! or memory zeroization: none of those are observable from a black-box test.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use vecspear_identity::keystore::{
    EncryptedFileKeyStore, KeyProviderError, KeyStoreError, StorageKeyProvider, Zeroizing,
};
use vecspear_identity::{
    load_or_create_identity, DeviceKey, FileKeyStore, KeyStore, MemoryKeyStore,
};

/// Distinctive known seed: four repeated byte values.
///
/// Every hex digit is a letter, so the full hex form cannot be confused with
/// decimal numbers in an error message. The per-byte decimal values
/// (222, 173, 190, 239) are only rejected as whole tokens.
const KNOWN_SEED: [u8; 32] = [
    0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
    0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
];

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Unique temporary directory removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let unique = format!(
            "vecspear-keystore-security-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        // A stale directory from a crashed run must not leak into this test.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test directory");
        // Owner-only on Unix so a stricter adapter permission policy in the
        // parallel keystore change still accepts this directory.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
                .expect("restrict test directory");
        }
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

/// Remove `path` from `text` in both its plain and `Debug`-escaped form.
///
/// A `KeyStoreError` legitimately contains the file path, and a temporary
/// directory can contain arbitrary digits, so the path is stripped before
/// looking for seed bytes.
fn strip_path(text: &str, path: &Path) -> String {
    let raw = path.display().to_string();
    if raw.is_empty() {
        return text.to_string();
    }
    let escaped = raw.replace('\\', "\\\\");
    text.replace(&escaped, "<path>").replace(&raw, "<path>")
}

/// Assert `text` contains no representation of `seed`'s bytes: no full hex
/// form in either case, no decimal array form, and no per-byte decimal value
/// as a standalone number.
fn assert_no_seed(text: &str, seed: &[u8; 32], path: &Path) {
    let cleaned = strip_path(text, path);

    let mut hex = String::with_capacity(64);
    for &byte in seed {
        use std::fmt::Write as _;
        let _ = write!(hex, "{byte:02x}");
    }
    assert!(
        !cleaned.to_lowercase().contains(&hex),
        "hex seed leaked: {text}"
    );
    assert!(
        !cleaned.contains(&format!("{seed:?}")),
        "decimal seed array leaked: {text}"
    );

    let tokens: Vec<&str> = cleaned
        .split(|c: char| !c.is_ascii_digit())
        .filter(|token| !token.is_empty())
        .collect();
    for &byte in seed {
        let decimal = byte.to_string();
        assert!(
            !tokens.contains(&decimal.as_str()),
            "decimal seed byte {decimal} leaked: {text}"
        );
    }
}

#[test]
fn debug_redacts_known_seed() {
    let key = DeviceKey::from_seed(&KNOWN_SEED);
    let store = MemoryKeyStore::new();
    store.save(&key).expect("save into memory store");

    assert_no_seed(&format!("{key:?}"), &KNOWN_SEED, Path::new(""));
    assert_no_seed(&format!("{store:?}"), &KNOWN_SEED, Path::new(""));
}

#[test]
fn corrupt_file_errors_do_not_echo_seed() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let store = FileKeyStore::new(&path);
    store
        .save(&DeviceKey::from_seed(&KNOWN_SEED))
        .expect("write key file");

    // Corrupt the header, leaving the seed bytes in the file, so the error is
    // produced by a file that still contains the known seed.
    let mut bytes = std::fs::read(&path).expect("read key file");
    bytes[0] ^= 0xFF;
    std::fs::write(&path, &bytes).expect("corrupt key file");

    let err = store.load().expect_err("corrupt file must fail closed");
    assert_no_seed(&err.to_string(), &KNOWN_SEED, &path);
    assert_no_seed(&format!("{err:?}"), &KNOWN_SEED, &path);

    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&err);
    while let Some(cause) = source {
        assert_no_seed(&cause.to_string(), &KNOWN_SEED, &path);
        assert_no_seed(&format!("{cause:?}"), &KNOWN_SEED, &path);
        source = std::error::Error::source(cause);
    }
}

#[test]
fn file_store_debug_does_not_echo_seed() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let store = FileKeyStore::new(&path);
    store
        .save(&DeviceKey::from_seed(&KNOWN_SEED))
        .expect("write key file");

    assert_no_seed(&format!("{store:?}"), &KNOWN_SEED, &path);
}

#[test]
fn memory_clear_forgets_identity() {
    let store = MemoryKeyStore::new();
    let key = DeviceKey::from_seed(&KNOWN_SEED);
    store.save(&key).expect("save into memory store");
    assert_eq!(
        store
            .load()
            .expect("load before clear")
            .expect("identity present")
            .device_id(),
        key.device_id()
    );

    store.clear().expect("clear");
    assert!(store.load().expect("load after clear").is_none());
    // Clear is idempotent.
    store.clear().expect("second clear");
}

#[test]
fn export_seed_returns_an_independent_copy() {
    let key = DeviceKey::from_seed(&KNOWN_SEED);
    let id = key.device_id();

    let mut copy = key.export_seed();
    assert_eq!(*copy, KNOWN_SEED);
    copy.fill(0x00);

    assert_eq!(*key.export_seed(), KNOWN_SEED);
    assert_eq!(key.device_id(), id);
    let signature = key.sign(b"still the same key");
    key.public_key()
        .verify(b"still the same key", &signature)
        .expect("key still signs after its exported copy was overwritten");
}

// ---------------------------------------------------------------------------
// Encrypted store (format version 2)
// ---------------------------------------------------------------------------

/// Fixed data key for deterministic encrypted-store tests.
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

fn encrypted_store(dir: &TestDir) -> EncryptedFileKeyStore {
    EncryptedFileKeyStore::new(dir.key_path(), Arc::new(FixedProvider(DATA_KEY)))
}

/// Write a valid encrypted identity for [`KNOWN_SEED`] and return its bytes.
fn valid_encrypted_file(dir: &TestDir) -> Vec<u8> {
    let store = encrypted_store(dir);
    store
        .save(&DeviceKey::from_seed(&KNOWN_SEED))
        .expect("write encrypted identity");
    std::fs::read(dir.key_path()).expect("read encrypted file")
}

/// Assert both load paths reject the file and did not rewrite it.
fn assert_encrypted_fails_closed(dir: &TestDir, expected: impl Fn(&KeyStoreError) -> bool) {
    let path = dir.key_path();
    let before = std::fs::read(&path).expect("read before");
    let store = encrypted_store(dir);

    let load_err = store.load().expect_err("load must fail closed");
    assert!(expected(&load_err), "unexpected load error: {load_err:?}");

    let create_err = load_or_create_identity(&store).expect_err("create must fail closed");
    assert!(
        expected(&create_err),
        "unexpected create error: {create_err:?}"
    );

    let after = std::fs::read(&path).expect("read after");
    assert_eq!(before, after, "a failed load must not rewrite the file");
}

/// Apply `mutate` to a valid record and assert the result fails closed.
fn assert_mutation_fails_closed(
    dir: &TestDir,
    baseline: &[u8],
    mutate: impl Fn(&mut Vec<u8>),
    expected: impl Fn(&KeyStoreError) -> bool,
) {
    let mut bytes = baseline.to_vec();
    mutate(&mut bytes);
    std::fs::write(dir.key_path(), &bytes).expect("write mutated record");
    assert_encrypted_fails_closed(dir, expected);
}

#[test]
fn encrypted_store_debug_does_not_echo_seed() {
    let dir = TestDir::new();
    let store = encrypted_store(&dir);
    store
        .save(&DeviceKey::from_seed(&KNOWN_SEED))
        .expect("save encrypted identity");

    assert_no_seed(&format!("{store:?}"), &KNOWN_SEED, &dir.key_path());
}

#[test]
fn encrypted_corrupt_file_errors_do_not_echo_seed() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let mut bytes = valid_encrypted_file(&dir);
    // Tamper with the ciphertext so the seed is still present as AEAD input.
    bytes[60] ^= 0xFF;
    std::fs::write(&path, &bytes).expect("corrupt encrypted file");

    let err = encrypted_store(&dir)
        .load()
        .expect_err("corrupt file must fail closed");
    assert_no_seed(&err.to_string(), &KNOWN_SEED, &path);
    assert_no_seed(&format!("{err:?}"), &KNOWN_SEED, &path);

    let mut source: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&err);
    while let Some(cause) = source {
        assert_no_seed(&cause.to_string(), &KNOWN_SEED, &path);
        assert_no_seed(&format!("{cause:?}"), &KNOWN_SEED, &path);
        source = std::error::Error::source(cause);
    }
}

#[test]
fn wrong_data_key_fails_closed_and_preserves_file() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let _ = valid_encrypted_file(&dir);
    let before = std::fs::read(&path).unwrap();

    let wrong = EncryptedFileKeyStore::new(&path, Arc::new(FixedProvider([0xA5; 32])));
    assert!(matches!(
        wrong.load(),
        Err(KeyStoreError::AuthenticationFailed)
    ));
    assert!(matches!(
        load_or_create_identity(&wrong),
        Err(KeyStoreError::AuthenticationFailed)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn changed_nonce_fails_closed_and_preserves_file() {
    let dir = TestDir::new();
    let baseline = valid_encrypted_file(&dir);
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[8] ^= 0xFF,
        |err| matches!(err, KeyStoreError::AuthenticationFailed),
    );
}

#[test]
fn changed_ciphertext_fails_closed_and_preserves_file() {
    let dir = TestDir::new();
    let baseline = valid_encrypted_file(&dir);
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[60] ^= 0xFF,
        |err| matches!(err, KeyStoreError::AuthenticationFailed),
    );
}

#[test]
fn changed_header_public_key_fails_authentication_and_preserves_file() {
    let dir = TestDir::new();
    let baseline = valid_encrypted_file(&dir);
    // The public key is part of the AAD, so a changed key fails the tag check.
    // The post-decrypt public-key mismatch needs a valid tag and is covered by
    // the unit test in `keystore.rs`.
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[20] ^= 0xFF,
        |err| matches!(err, KeyStoreError::AuthenticationFailed),
    );
}

#[test]
fn encrypted_version_three_is_unsupported_and_untouched() {
    let dir = TestDir::new();
    let baseline = valid_encrypted_file(&dir);
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[4..6].copy_from_slice(&3u16.to_be_bytes()),
        |err| {
            matches!(
                err,
                KeyStoreError::UnsupportedVersion {
                    found: 3,
                    supported: 2
                }
            )
        },
    );
}

#[test]
fn plaintext_version_one_at_encrypted_path_is_unsupported() {
    let dir = TestDir::new();
    // A short version 1 record: the version check comes before the length
    // check, so this is reported as unsupported, not truncated.
    let mut bytes = b"VSPK\x00\x01".to_vec();
    bytes.extend_from_slice(&KNOWN_SEED);
    std::fs::write(dir.key_path(), &bytes).unwrap();
    // The encrypted store rejects group/other-readable files before it looks
    // at the version. Keep the platform's default mode from masking the
    // version check on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.key_path(), std::fs::Permissions::from_mode(0o600))
            .expect("restrict test file");
    }

    assert_encrypted_fails_closed(&dir, |err| {
        matches!(
            err,
            KeyStoreError::UnsupportedVersion {
                found: 1,
                supported: 2
            }
        )
    });
}

#[test]
fn truncated_encrypted_file_fails_closed() {
    let dir = TestDir::new();
    let baseline = valid_encrypted_file(&dir);
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| {
            bytes.pop();
        },
        |err| matches!(err, KeyStoreError::Truncated { actual: 99, .. }),
    );
}

#[test]
fn oversized_encrypted_file_fails_closed() {
    let dir = TestDir::new();
    let baseline = valid_encrypted_file(&dir);
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes.push(0),
        |err| matches!(err, KeyStoreError::Oversized { limit: 100 }),
    );
}

#[test]
fn malformed_encrypted_headers_fail_closed() {
    let dir = TestDir::new();
    let baseline = valid_encrypted_file(&dir);

    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[0] ^= 0xFF,
        |err| matches!(err, KeyStoreError::BadMagic),
    );
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[6] = 9,
        |err| matches!(err, KeyStoreError::UnsupportedAlgorithm { found: 9 }),
    );
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[7] = 1,
        |err| matches!(err, KeyStoreError::UnsupportedFlags { found: 1 }),
    );
    assert_mutation_fails_closed(
        &dir,
        &baseline,
        |bytes| bytes[8..20].fill(0),
        |err| matches!(err, KeyStoreError::InvalidNonce),
    );
}

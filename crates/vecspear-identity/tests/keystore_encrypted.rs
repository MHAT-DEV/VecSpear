//! Encrypted key-store behavior: AEAD roundtrip, fixed 100-byte record,
//! create-only saves, typed provider-unavailable failures, platform DPAPI
//! provider persistence and concurrent creation.
//!
//! These are unit-level filesystem tests on the local machine. They are not
//! multi-process evidence and do not prove memory zeroization.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};

use vecspear_identity::keystore::{
    load_or_create_identity, EncryptedFileKeyStore, KeyProviderError, KeyStore, KeyStoreError,
    StorageKeyProvider, Zeroizing,
};
use vecspear_identity::DeviceKey;

/// Distinctive known seed: four repeated byte values.
const KNOWN_SEED: [u8; 32] = [
    0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
    0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF,
];

/// Fixed data key for deterministic AEAD tests.
const DATA_KEY: [u8; 32] = [0x5A; 32];

static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

/// Unique temporary directory removed on drop.
struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        let unique = format!(
            "vecspear-keystore-encrypted-{}-{}",
            std::process::id(),
            NEXT_DIR.fetch_add(1, Ordering::Relaxed)
        );
        let path = std::env::temp_dir().join(unique);
        // A stale directory from a crashed run must not leak into this test.
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create test directory");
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

fn fixed() -> Arc<dyn StorageKeyProvider> {
    Arc::new(FixedProvider(DATA_KEY))
}

/// Test-only provider that always fails, like a platform without a provider.
struct UnavailableProvider;

impl StorageKeyProvider for UnavailableProvider {
    fn data_key(&self) -> Result<Zeroizing<[u8; 32]>, KeyProviderError> {
        Err(KeyProviderError::Unavailable)
    }

    fn description(&self) -> &str {
        "unavailable test key"
    }
}

#[test]
fn encrypted_roundtrip_is_stable_and_bounded() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let key = DeviceKey::from_seed(&KNOWN_SEED);

    let store = EncryptedFileKeyStore::new(&path, fixed());
    store.save(&key).expect("save encrypted identity");

    let bytes = std::fs::read(&path).expect("read encrypted file");
    assert_eq!(bytes.len(), 100, "encrypted record is exactly 100 bytes");
    assert_eq!(&bytes[..4], b"VSPK");
    assert_eq!(&bytes[4..6], &2u16.to_be_bytes());
    assert_eq!(bytes[6], 1, "algorithm byte is AES-256-GCM");
    assert_eq!(bytes[7], 0, "no flags are defined");
    assert_eq!(
        &bytes[20..52],
        &key.public_key().to_bytes(),
        "the public key is stored in the authenticated header"
    );
    assert!(
        !bytes.windows(32).any(|window| window == &KNOWN_SEED[..]),
        "the seed must never appear in plaintext"
    );

    assert_eq!(
        store.load().unwrap().unwrap().device_id(),
        key.device_id(),
        "the loaded identity is stable"
    );

    // A separate instance simulates a restart.
    let restarted = EncryptedFileKeyStore::new(&path, fixed());
    assert_eq!(
        restarted.load().unwrap().unwrap().device_id(),
        key.device_id()
    );
}

#[test]
fn encrypted_save_never_overwrites() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let store = EncryptedFileKeyStore::new(&path, fixed());

    let first = DeviceKey::from_seed(&KNOWN_SEED);
    store.save(&first).expect("first save");
    let before = std::fs::read(&path).unwrap();

    let second = DeviceKey::generate();
    assert!(matches!(
        store.save(&second),
        Err(KeyStoreError::AlreadyExists)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(
        store.load().unwrap().unwrap().device_id(),
        first.device_id()
    );
}

#[test]
fn nonces_differ_between_saves() {
    let dir = TestDir::new();
    let key = DeviceKey::from_seed(&KNOWN_SEED);

    let first_path = dir.0.join("first.key");
    let second_path = dir.0.join("second.key");
    EncryptedFileKeyStore::new(&first_path, fixed())
        .save(&key)
        .unwrap();
    EncryptedFileKeyStore::new(&second_path, fixed())
        .save(&key)
        .unwrap();

    let first = std::fs::read(&first_path).unwrap();
    let second = std::fs::read(&second_path).unwrap();
    assert_ne!(
        &first[8..20],
        &second[8..20],
        "each save must use a fresh nonce"
    );
}

#[test]
fn unavailable_provider_fails_typed_and_creates_no_file() {
    let dir = TestDir::new();
    let path = dir.key_path();
    let store = EncryptedFileKeyStore::new(&path, Arc::new(UnavailableProvider));

    assert!(matches!(
        store.save(&DeviceKey::generate()),
        Err(KeyStoreError::KeyProviderUnavailable)
    ));
    assert!(!path.exists(), "no identity file may be created");

    // A provider that disappears later must not turn an existing file into
    // `Ok(None)` or a replacement identity.
    let working = EncryptedFileKeyStore::new(&path, fixed());
    let key = DeviceKey::from_seed(&KNOWN_SEED);
    working.save(&key).unwrap();
    let before = std::fs::read(&path).unwrap();

    let broken = EncryptedFileKeyStore::new(&path, Arc::new(UnavailableProvider));
    assert!(matches!(
        broken.load(),
        Err(KeyStoreError::KeyProviderUnavailable)
    ));
    assert!(matches!(
        load_or_create_identity(&broken),
        Err(KeyStoreError::KeyProviderUnavailable)
    ));
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
fn concurrent_encrypted_creation_converges() {
    const THREADS: usize = 8;

    let dir = TestDir::new();
    let path = dir.key_path();
    let provider = fixed();
    let barrier = Arc::new(Barrier::new(THREADS));

    let handles: Vec<_> = (0..THREADS)
        .map(|_| {
            let path = path.clone();
            let provider = Arc::clone(&provider);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                // A separate store instance per thread.
                let store = EncryptedFileKeyStore::new(path, provider);
                load_or_create_identity(&store).unwrap().device_id()
            })
        })
        .collect();

    let ids: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    assert!(
        ids.iter().all(|id| *id == ids[0]),
        "concurrent creators produced different identities: {ids:?}"
    );
    assert_eq!(
        EncryptedFileKeyStore::new(dir.key_path(), fixed())
            .load()
            .unwrap()
            .unwrap()
            .device_id(),
        ids[0]
    );
}

#[cfg(not(windows))]
#[test]
fn platform_provider_is_unavailable_off_windows() {
    let dir = TestDir::new();
    let path = dir.key_path();
    assert!(matches!(
        EncryptedFileKeyStore::platform(&path),
        Err(KeyStoreError::KeyProviderUnavailable)
    ));
    assert!(!path.exists());
}

#[cfg(windows)]
mod windows_dpapi {
    use super::*;
    use vecspear_identity::keystore::WindowsDpapiKeyProvider;

    #[test]
    fn wrapped_sidecar_persists_and_unwraps_across_instances() {
        let dir = TestDir::new();
        let path = dir.key_path();

        let first = WindowsDpapiKeyProvider::new(&path);
        let key_a = first.data_key().expect("create wrapped key");
        let sidecar = first.keywrap_path().to_path_buf();
        assert!(sidecar.exists(), "the sidecar must be created");

        let raw = std::fs::read(&sidecar).expect("read sidecar");
        assert_eq!(&raw[..4], b"VSKW", "the sidecar has the versioned magic");
        assert_eq!(&raw[4..6], &1u16.to_be_bytes(), "envelope version 1");
        let declared = u32::from_be_bytes(raw[6..10].try_into().expect("length field")) as usize;
        assert_eq!(
            declared + 10,
            raw.len(),
            "the declared payload length is the exact blob length"
        );
        assert!(
            !raw.windows(32).any(|window| window == &key_a[..]),
            "the data key must be DPAPI-wrapped, not stored in plaintext"
        );

        let second = WindowsDpapiKeyProvider::new(&path);
        let key_b = second.data_key().expect("unwrap existing key");
        assert_eq!(&key_a[..], &key_b[..], "the same data key is recovered");
    }

    #[test]
    fn concurrent_dpapi_creation_converges() {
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
                    let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
                    load_or_create_identity(&store)
                        .expect("create identity")
                        .device_id()
                })
            })
            .collect();

        let ids: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(
            ids.iter().all(|id| *id == ids[0]),
            "concurrent DPAPI creators produced different identities: {ids:?}"
        );
        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        assert_eq!(store.load().unwrap().unwrap().device_id(), ids[0]);
        let sidecar = WindowsDpapiKeyProvider::new(&path)
            .keywrap_path()
            .to_path_buf();
        let raw = std::fs::read(&sidecar).expect("read sidecar after the race");
        assert_eq!(
            &raw[..4],
            b"VSKW",
            "the winning sidecar is one valid envelope"
        );
    }

    #[test]
    fn encrypted_store_survives_restart_with_dpapi() {
        let dir = TestDir::new();
        let path = dir.key_path();

        let first_id = {
            let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
            load_or_create_identity(&store).unwrap().device_id()
        };

        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        assert_eq!(store.load().unwrap().unwrap().device_id(), first_id);
    }

    #[test]
    fn missing_wrapped_key_fails_closed_without_replacement() {
        let dir = TestDir::new();
        let path = dir.key_path();

        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        load_or_create_identity(&store).expect("create identity");
        let identity_before = std::fs::read(&path).expect("read identity");

        let sidecar = WindowsDpapiKeyProvider::new(&path)
            .keywrap_path()
            .to_path_buf();
        std::fs::remove_file(&sidecar).expect("remove sidecar");

        let provider = WindowsDpapiKeyProvider::new(&path);
        assert!(matches!(
            provider.data_key(),
            Err(KeyProviderError::Unavailable)
        ));
        assert!(!sidecar.exists(), "the provider must create nothing");

        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        assert!(matches!(
            store.load(),
            Err(KeyStoreError::KeyProviderUnavailable)
        ));
        assert!(matches!(
            load_or_create_identity(&store),
            Err(KeyStoreError::KeyProviderUnavailable)
        ));
        assert!(
            !sidecar.exists(),
            "a replacement key must never be created for an existing identity"
        );
        assert_eq!(
            std::fs::read(&path).expect("read identity after"),
            identity_before,
            "the identity file must not be rewritten"
        );
    }

    #[test]
    fn corrupted_wrapped_key_fails_closed_and_is_not_rewritten() {
        let dir = TestDir::new();
        let path = dir.key_path();

        let provider = WindowsDpapiKeyProvider::new(&path);
        let _ = provider.data_key().expect("create wrapped key");
        let sidecar = provider.keywrap_path().to_path_buf();

        let mut raw = std::fs::read(&sidecar).expect("read sidecar");
        raw[0] ^= 0xFF;
        std::fs::write(&sidecar, &raw).expect("corrupt sidecar");

        let provider = WindowsDpapiKeyProvider::new(&path);
        assert!(matches!(
            provider.data_key(),
            Err(KeyProviderError::Unavailable)
        ));
        assert_eq!(
            std::fs::read(&sidecar).unwrap(),
            raw,
            "the corrupted sidecar must not be replaced"
        );
    }

    #[test]
    fn truncated_and_wrong_user_shaped_sidecars_fail_closed() {
        let dir = TestDir::new();
        let path = dir.key_path();

        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        load_or_create_identity(&store).expect("create identity");
        let identity_before = std::fs::read(&path).expect("read identity");
        let sidecar = WindowsDpapiKeyProvider::new(&path)
            .keywrap_path()
            .to_path_buf();

        // Empty: detected before DPAPI and reported as malformed.
        // Short and blob-shaped garbage: DPAPI rejects them, but the OS does
        // not distinguish a truncated blob from another user's blob.
        let cases: [(&str, Vec<u8>); 3] = [
            ("empty", Vec::new()),
            ("truncated", vec![0x01, 0x02, 0x03, 0x04, 0x05]),
            ("wrong-user-shaped", vec![0xAB; 200]),
        ];
        for (label, bytes) in cases {
            std::fs::write(&sidecar, &bytes).expect("write sidecar");
            let provider = WindowsDpapiKeyProvider::new(&path);
            assert!(
                provider.data_key().is_err(),
                "{label} sidecar must fail closed"
            );
            assert_eq!(
                std::fs::read(&sidecar).expect("read sidecar"),
                bytes,
                "{label} sidecar must not be replaced"
            );
            let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
            assert!(store.load().is_err(), "{label} sidecar must fail load");
            assert!(
                load_or_create_identity(&store).is_err(),
                "{label} sidecar must fail create"
            );
            assert_eq!(
                std::fs::read(&path).expect("read identity"),
                identity_before,
                "{label} sidecar must not rewrite the identity"
            );
        }
    }

    #[test]
    fn provider_failure_without_identity_creates_no_identity() {
        let dir = TestDir::new();
        let path = dir.key_path();
        let sidecar = WindowsDpapiKeyProvider::new(&path)
            .keywrap_path()
            .to_path_buf();
        std::fs::write(&sidecar, [0xAB; 200]).expect("write unusable sidecar");

        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        // No identity exists, so load never consults the provider.
        assert!(store.load().expect("load without identity").is_none());
        assert!(
            store.save(&DeviceKey::generate()).is_err(),
            "an unusable provider must fail the save"
        );
        assert!(
            !path.exists(),
            "no identity may be created when the provider fails"
        );
        assert_eq!(
            std::fs::read(&sidecar).expect("read sidecar"),
            [0xAB; 200],
            "the unusable sidecar must not be replaced"
        );
    }

    #[test]
    fn restart_reuses_the_same_wrapped_key() {
        let dir = TestDir::new();
        let path = dir.key_path();

        let first_id = {
            let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
            load_or_create_identity(&store)
                .expect("create identity")
                .device_id()
        };
        let sidecar = WindowsDpapiKeyProvider::new(&path)
            .keywrap_path()
            .to_path_buf();
        let wrapped_before = std::fs::read(&sidecar).expect("read sidecar");

        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        assert_eq!(
            store.load().expect("load").expect("identity").device_id(),
            first_id
        );
        assert_eq!(
            std::fs::read(&sidecar).expect("read sidecar after restart"),
            wrapped_before,
            "a restart must unwrap the existing key, not write a new one"
        );
    }

    #[test]
    fn clear_leaves_the_sidecar_and_later_behavior_is_documented() {
        let dir = TestDir::new();
        let path = dir.key_path();
        let sidecar = WindowsDpapiKeyProvider::new(&path)
            .keywrap_path()
            .to_path_buf();

        let store = EncryptedFileKeyStore::platform(&path).expect("platform store");
        let first = load_or_create_identity(&store).expect("create identity");
        let wrapped = std::fs::read(&sidecar).expect("read sidecar");
        let provider = WindowsDpapiKeyProvider::new(&path);
        let key_before = provider.data_key().expect("unwrap created key");

        store.clear().expect("clear identity");
        assert!(!path.exists(), "clear removes the identity file");
        assert!(sidecar.exists(), "clear leaves the wrapped-key sidecar");
        assert_eq!(std::fs::read(&sidecar).unwrap(), wrapped);
        // Keeping the sidecar means a backup of the identity stays
        // decryptable and a partial clear can never destroy both halves.
        assert_eq!(
            &key_before[..],
            &provider.data_key().expect("sidecar unwraps after clear")[..],
            "clear must not invalidate the wrapped data key"
        );
        // Actual behavior: without an identity, load is Ok(None) and does not
        // consult the provider. A later create reuses the sidecar and makes a
        // new identity; it is not the old one.
        assert!(store.load().expect("load after clear").is_none());
        let second = load_or_create_identity(&store).expect("create after clear");
        assert_ne!(second.device_id(), first.device_id());
        assert_eq!(std::fs::read(&sidecar).unwrap(), wrapped);
        assert_eq!(
            &key_before[..],
            &provider.data_key().expect("sidecar reused")[..],
            "the recreated identity reuses the same data key"
        );

        // With a corrupt sidecar and no identity: load stays Ok(None), and a
        // create fails closed without writing an identity.
        store.clear().expect("clear again");
        std::fs::write(&sidecar, [0xAB; 200]).expect("corrupt sidecar");
        assert!(store.load().expect("load with corrupt sidecar").is_none());
        assert!(load_or_create_identity(&store).is_err());
        assert!(!path.exists(), "a failed create must leave no identity");
    }

    #[test]
    fn legacy_bare_dpapi_sidecar_still_unwraps() {
        let dir = TestDir::new();
        let path = dir.key_path();
        let provider = WindowsDpapiKeyProvider::new(&path);
        let key_a = provider.data_key().expect("create wrapped key");
        let sidecar = provider.keywrap_path().to_path_buf();

        // A pre-envelope sidecar is a bare DPAPI blob: strip the envelope.
        let raw = std::fs::read(&sidecar).expect("read sidecar");
        assert_eq!(&raw[..4], b"VSKW");
        std::fs::write(&sidecar, &raw[10..]).expect("write legacy sidecar");

        let key_b = WindowsDpapiKeyProvider::new(&path)
            .data_key()
            .expect("legacy sidecar unwraps");
        assert_eq!(&key_a[..], &key_b[..], "the legacy blob carries the key");
        assert_eq!(
            std::fs::read(&sidecar).unwrap(),
            raw[10..].to_vec(),
            "reading a legacy sidecar must not rewrite it"
        );
    }

    #[test]
    fn malformed_sidecar_envelopes_fail_closed_without_rewriting() {
        let dir = TestDir::new();
        let path = dir.key_path();
        let provider = WindowsDpapiKeyProvider::new(&path);
        let _ = provider.data_key().expect("create wrapped key");
        let sidecar = provider.keywrap_path().to_path_buf();
        let valid = std::fs::read(&sidecar).expect("read sidecar");

        type Mutation = fn(&mut Vec<u8>);
        let cases: [(&str, Mutation); 5] = [
            ("unknown version", |b| {
                b[4..6].copy_from_slice(&2u16.to_be_bytes())
            }),
            ("zero length", |b| b[6..10].fill(0)),
            ("oversized length", |b| {
                b[6..10].copy_from_slice(&4097u32.to_be_bytes())
            }),
            ("truncated payload", |b| {
                b.pop();
            }),
            ("trailing byte", |b| b.push(0)),
        ];
        for (label, mutate) in cases {
            let mut bytes = valid.clone();
            mutate(&mut bytes);
            std::fs::write(&sidecar, &bytes).expect("write malformed sidecar");
            assert!(
                matches!(
                    WindowsDpapiKeyProvider::new(&path).data_key(),
                    Err(KeyProviderError::Corrupt)
                ),
                "{label} envelope must be Corrupt"
            );
            assert_eq!(
                std::fs::read(&sidecar).unwrap(),
                bytes,
                "{label} sidecar must not be replaced"
            );
        }
    }
}

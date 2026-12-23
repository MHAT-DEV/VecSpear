# Cross-platform encrypted key storage: round 8

Status: typed provider errors implemented and tested on Windows 11. Cross-platform
provider designs are specification-only: no code exists for them.

Date: 2026-12-23.

Scope: `crates/vecspear-identity` (`keystore.rs` and its integration tests) plus
this document. `lib.rs`, `dpapi.rs`, `Cargo.toml`, the runtime and the other
crates were not changed. No new crate or feature was added. No network, git or
relay operation was used.

Platform of record: Windows 11, PowerShell, Rust 1.99.1.

## 1. Summary

The encrypted identity path already existed: a 100-byte AES-256-GCM record
(format version 2) plus a `StorageKeyProvider` boundary and a Windows DPAPI
provider that keeps the data key DPAPI-wrapped in `<identity>.keywrap`.

This round changes the provider boundary, not the storage format:

- A dedicated `KeyProviderError` now distinguishes `Unavailable`, `Locked`,
  `Denied`, `Invalidated`, `Corrupt` and `Io { path, source }`. No variant
  carries key material, plaintext or ciphertext.
- `StorageKeyProvider::data_key` returns `KeyProviderError`. A `From`
  implementation maps every variant into `KeyStoreError`.
- `WindowsDpapiKeyProvider` classifies DPAPI failures without guessing at
  undocumented error codes, and keeps its create-only, fail-closed rules.
- Four Windows tests and one cross-platform unit test were added; two existing
  Windows tests were strengthened.
- Windows ACL finding: VecSpear neither tightens nor verifies the DACL of the
  identity file or the keywrap sidecar. This needs a new platform dependency or
  `windows-sys` feature, so it stays a documented residual.
- Linux Secret Service, macOS Keychain and Android Keystore are specified in
  section 7. Nothing was compiled, run or tested for those platforms.

The version 2 record layout and the DPAPI sidecar format are unchanged. An
identity file and sidecar written by the previous code still load.

## 2. Typed provider errors

`KeyProviderError` is the error type of the `StorageKeyProvider` boundary.
`KeyStoreError` remains the error type of the `KeyStore` boundary.

| `KeyProviderError` | Mapped `KeyStoreError` | Meaning |
| --- | --- | --- |
| `Unavailable` | `KeyProviderUnavailable` | No provider on this platform, vault unreachable, or DPAPI rejected the blob (wrong user/machine, tampered, invalidated, locked). |
| `Locked` | `KeyProviderLocked` | The platform vault is locked and needs user interaction. |
| `Denied` | `KeyProviderDenied` | The operating system denied access. |
| `Invalidated` | `KeyProviderInvalidated` | The stored key was invalidated (for example by a credential reset). |
| `Corrupt` | `InvalidWrappedKey` | The stored key is empty, oversized, the wrong length, or the path is not a usable key file. |
| `Io { path, source }` | `Io { path, source }` | A real filesystem/D-Bus/IPC I/O failure; path and cause are preserved. |

`KeyProviderError` implements `Debug`, `Display` and `std::error::Error` through
`thiserror`. It contains no secret data. The `Io` variant carries a path and an
`std::io::Error`, both of which are also what `KeyStoreError::Io` already
exposed.

`KeyStoreError::is_corruption` stays true for `InvalidWrappedKey` and false for
the three new provider variants and for `Io`.

### Compatibility notes

- The on-disk identity format (version 2, 100 bytes) is unchanged.
- The `.keywrap` sidecar format is unchanged: it is still a DPAPI blob wrapping
  the 32-byte data key.
- `StorageKeyProvider::data_key` changed its return type. This is a
  source-level API change for external implementers; all in-repository
  implementers were updated. It is not a data-format change.
- Some sidecar error cases are now reported differently. An oversized sidecar
  was `Oversized` and is now `InvalidWrappedKey`; a symlink or non-regular
  sidecar was `Symlink`/`UnsupportedFileType` and is now `InvalidWrappedKey`.
  Both remain fail-closed, and both remain errors, never `Ok(None)` or a
  regenerated key. A DPAPI rejection stays `KeyProviderUnavailable`; an empty
  sidecar stays `InvalidWrappedKey`.

## 3. Windows guarantees verified in the actual code

### Identity file

- Format: magic `VSPK`, version 2, AES-256-GCM algorithm byte, flags 0, random
  12-byte nonce, Ed25519 public key, encrypted seed and tag: exactly 100 bytes.
- The whole header (offsets 0..52) is AEAD associated data. After decryption,
  the public key derived from the seed must equal the header value.
- Reads are bounded to 101 bytes. Truncated, oversized, bad magic, unsupported
  version/algorithm/flags, all-zero nonce, authentication failure and public
  key mismatch are typed errors, never `Ok(None)`.
- Writes use `OpenOptions::create_new`. An existing identity is never
  overwritten or re-encrypted.
- The path is inspected with `symlink_metadata`: a symbolic link or
  non-regular file is rejected. This has a documented time-of-check/time-of-use
  window.
- On Windows, `write_new_file` performs no permission operation: the file
  inherits the parent directory ACL. No DACL is set or verified.

### Wrapped-key sidecar

- Path: the identity path with `.keywrap` appended.
- Protection: `CryptProtectData` with the current user, current machine,
  `CRYPTPROTECT_UI_FORBIDDEN` and fixed VecSpear entropy. Only the DPAPI blob is
  written; the plaintext data key stays in zeroizing buffers.
- Create-only, bounded read (4096 bytes plus one). Empty, oversized and
  wrong-length blobs are rejected.
- If the sidecar exists, it is unwrapped. A failure never creates a
  replacement.
- If the sidecar is missing but the identity exists, the provider fails closed
  with `Unavailable` and creates nothing.
- If both are missing, a fresh data key is generated, wrapped and written. A
  lost create race unwraps the winner's key instead.
- Reads retry briefly after a create race. A genuinely bad sidecar pays the
  same bounded delay (about 100 ms) before failing.
- No DACL is set or verified on the sidecar either.

### What is not claimed

- No ACL enforcement or verification.
- No multi-process proof: the concurrency tests use threads, which exercise the
  same `create_new` race but are not separate-process evidence.
- No memory-zeroization proof.
- No crash-consistency or directory-fsync guarantee on Windows (directory fsync
  exists only on Unix).
- No test with a real second Windows user. "Wrong-user-shaped" means a blob
  DPAPI cannot unwrap for this user; it is not a true cross-user test.

## 4. Tests added or strengthened

In `crates/vecspear-identity/src/keystore.rs` (unit tests) and
`crates/vecspear-identity/tests/keystore_encrypted.rs` (Windows module unless
noted):

| Test | Proves |
| --- | --- |
| `provider_errors_map_to_typed_store_errors` (new, unit test, all platforms) | Each `KeyProviderError` maps to its documented `KeyStoreError`; `Corrupt` is `InvalidWrappedKey` and counts as corruption; `Io` keeps its path and `ErrorKind`. |
| `missing_wrapped_key_fails_closed_without_replacement` (strengthened) | Removing the sidecar while the identity exists makes the provider return `Unavailable` and the store return `KeyProviderUnavailable`; no sidecar is recreated and the identity bytes are unchanged. |
| `corrupted_wrapped_key_fails_closed_and_is_not_rewritten` (strengthened) | A bit-flipped DPAPI blob fails at provider level with `Unavailable`; the sidecar is not replaced. |
| `truncated_and_wrong_user_shaped_sidecars_fail_closed` (new) | Empty, 5-byte and 200-byte blob-shaped sidecars all fail closed at provider, load and create level; none is replaced; the identity is not rewritten. |
| `provider_failure_without_identity_creates_no_identity` (new) | With no identity and an unusable sidecar, `load` is `Ok(None)` (the provider is not consulted) and `save` fails without creating an identity or replacing the sidecar. |
| `restart_reuses_the_same_wrapped_key` (new) | A fresh store instance loads the same identity and leaves the sidecar bytes byte-identical: restart unwraps, it does not rewrap. |
| `clear_leaves_the_sidecar_and_later_behavior_is_documented` (new) | `clear` removes the identity only. With the sidecar intact, `load` is `Ok(None)` and a later create makes a **new** identity while reusing the sidecar. With a corrupt sidecar and no identity, `load` is still `Ok(None)` and create fails closed with no identity written. |
| `unavailable_provider_fails_typed_and_creates_no_file` (existing, generic provider) | An unavailable provider with no identity creates no file; with an existing identity it fails typed and preserves the file. |
| `concurrent_encrypted_creation_converges`, `concurrent_dpapi_creation_converges` (existing) | Thread-level create races converge on one identity. |

## 5. Windows ACL residual

Determined from the code and the standard library, not from a test:

- `write_new_file` sets a mode only under `#[cfg(unix)]`. On non-Unix it uses
  `let prepared: std::io::Result<()> = Ok(())`, and the comment states that the
  file inherits the directory ACL.
- There is no DACL, security descriptor or `SetFileSecurity` call anywhere in
  `vecspear-identity`.
- `std::os::windows::fs::OpenOptionsExt` can pass creation flags, attributes
  and security QoS flags, but it cannot set or read a DACL.
- `Cargo.toml` gives `windows-sys` only `Win32_Foundation` and
  `Win32_Security_Cryptography`. Setting or verifying a DACL would need a
  different feature set (Security Authorization / file system APIs) or another
  crate. Both are out of scope for this round.

Residual: the identity file and the sidecar inherit whatever ACL the parent
directory has. In a permissive directory, another local user could read,
delete, replace or replay both files. DPAPI user binding still stops another
user from unwrapping the sidecar, and AES-GCM plus the authenticated public key
still detects identity-file tampering, but availability and rollback are not
protected by the file ACL. Recommended deployment is a user-private directory
such as the user's `%LOCALAPPDATA%`, and operational verification with
`icacls`; VecSpear itself does not claim either.

## 6. Non-Windows encrypted path

`EncryptedFileKeyStore::platform` is split by `cfg`:

- Windows: returns a store backed by `WindowsDpapiKeyProvider`.
- Non-Windows: returns `Err(KeyStoreError::KeyProviderUnavailable)`.

There is no plaintext fallback on any path. Tests and embedders can still
inject a `StorageKeyProvider` with `EncryptedFileKeyStore::new`.

The non-Windows test `platform_provider_is_unavailable_off_windows` is
`#[cfg(not(windows))]`, so it was **not compiled or executed on this host**. The
claim above rests on reading the `#[cfg(not(windows))]` implementation.

## 7. Cross-platform provider specifications

These are designs only. **Nothing in this section was compiled, run or tested.
No dependency was added.**

Common contract for every proposed provider:

- Return `Zeroizing<[u8; 32]>` and a typed `KeyProviderError`.
- Fail closed: a missing, locked, denied, invalidated or corrupt key is an
  error, never a freshly generated replacement when an identity exists.
- Keep the identity file format v2 unchanged. The provider only supplies the
  data key.
- Never put key bytes in an error or in `description`.
- Blocking calls belong on a startup/shutdown or blocking-pool thread.

### 7.1 Linux Secret Service (libsecret / D-Bus)

| Aspect | Specification |
| --- | --- |
| API boundary | D-Bus service `org.freedesktop.secrets`, normally via libsecret or a Rust crate such as `secret-service`/`keyring`. One item per identity with attributes `application=vecspear`, `identity=<device id hex>` and a schema name. |
| Error mapping | No session bus or no service: `Unavailable`. Collection locked or prompt dismissed: `Locked`. Access denied by policy: `Denied`. Item not found while the identity exists, or item deleted: `Invalidated`/`Unavailable` (fail closed either way). Wrong secret length or malformed item: `Corrupt`. D-Bus/socket failure: `Io`. |
| Blocking | D-Bus round trips block, and unlocking can show a GUI prompt. libsecret is synchronous; an async D-Bus client still needs a blocking wrapper at this boundary. |
| Key-wrapping model | Store the 32-byte data key as a Secret Service item (or wrap it with a key held there). The identity file remains AES-256-GCM v2. |
| Exportability | The secret is returned to the process in memory; it is not hardware-bound. Any same-user process with an unlocked collection may read it. Zeroize after use. |
| Testing strategy | Unit tests use a fake `StorageKeyProvider`. Integration tests need a session bus and an unlocked keyring (`dbus-run-session`, GNOME Keyring or KWallet), gated by an environment variable. No such test exists yet. |
| Rollback | Delete the item to roll back; the identity file is untouched. If the item is lost or the keyring is reset, an existing identity fails closed. A filesystem backup of the identity does not include the keyring item, so document both halves. |
| Why not implemented here | No Linux host, no D-Bus session or desktop keyring, and no new crate is allowed in this round. |

### 7.2 macOS Keychain

| Aspect | Specification |
| --- | --- |
| API boundary | Security.framework `SecItemAdd`, `SecItemCopyMatching`, `SecItemUpdate`, `SecItemDelete` with `kSecClassGenericPassword`, a `service` and `account` attribute, and optionally `SecAccessControl`. Rust would need `security-framework` or direct FFI. |
| Error mapping | `errSecItemNotFound` while the identity exists: `Unavailable`/`Invalidated`. `errSecInteractionNotAllowed`: `Locked`. `errSecAuthFailed` or user cancel: `Denied`. `errSecDecode` or wrong length: `Corrupt`. Other `OSStatus` or keychain I/O: `Io`/`Unavailable`. |
| Blocking | Keychain reads can block on user interaction (unlock or biometric prompt). Call from a blocking thread. Use the data-protection keychain where available. |
| Key-wrapping model | Store the 32-byte data key in a generic-password item, optionally protected by `SecAccessControl` (user presence, biometry, `ThisDeviceOnly`). The identity file stays v2. |
| Exportability | The owning application can read the item into memory. `ThisDeviceOnly` prevents migration to another machine. Same-user malware can still read it while unlocked. |
| Testing strategy | Unit tests with a fake provider. Integration tests require a macOS host plus code signing/entitlements for keychain access groups, gated in CI. |
| Rollback | Delete the item; the identity file is untouched. If the keychain is reset or the item is missing, an existing identity fails closed. Time Machine can restore one half without the other; the fail-closed rule covers that. |
| Why not implemented here | No macOS host or toolchain, and no new crate is allowed. Nothing was compiled for macOS. |

### 7.3 Android Keystore

| Aspect | Specification |
| --- | --- |
| API boundary | JNI to `java.security.KeyStore` provider `AndroidKeyStore`, with `KeyGenParameterSpec` (`setUserAuthenticationRequired`, `setUnlockedDeviceRequired`, `setIsStrongBoxBacked` where available) and AES/GCM. Rust would need `jni`/`android-activity` plus Gradle/Kotlin glue. |
| Error mapping | `KeyPermanentlyInvalidatedException`: `Invalidated`. `UserNotAuthenticatedException`: `Locked`. `SecurityException`: `Denied`. `KeyStoreException`/`ProviderException`: `Unavailable`. `AEADBadTagException`/`IllegalBlockSizeException`: `Corrupt`. `IOException`: `Io`. |
| Blocking | Keystore calls are Binder IPC and can block, especially with user-authentication-bound keys. Never call on the UI thread; use a blocking pool. |
| Key-wrapping model | A non-exportable hardware-backed AES key in Android Keystore wraps the 32-byte data key; only the wrapped blob is stored in app-private storage. The identity file stays v2. |
| Exportability | The Keystore key is non-exportable. The wrapped data key is ciphertext. The plaintext data key exists only in process memory after unwrap. StrongBox/TEE backing depends on the device. |
| Testing strategy | Unit tests with a fake provider. Instrumented tests on an emulator or managed device; no such target exists in this workspace. |
| Rollback | Deleting the Keystore entry forces a fail-closed state for an existing identity. Lock-screen or credential changes can invalidate the key. Android backup may restore the identity file without the Keystore key; the provider must then fail closed, never regenerate. |
| Why not implemented here | No Android target, NDK, Gradle project or device in this workspace, and no new crate is allowed. Nothing was compiled for Android. |

## 8. Implemented, specified, blocked

| Item | Status |
| --- | --- |
| `KeyProviderError` with six failure classes and `From<KeyProviderError> for KeyStoreError` | **Implemented**, tested on this Windows host through unit and integration tests |
| `StorageKeyProvider` and all in-repo test providers use `KeyProviderError` | **Implemented** |
| `WindowsDpapiKeyProvider` fail-closed behavior (missing/corrupt/truncated sidecar, restart reuse, clear semantics) | **Implemented**, tested on this Windows host |
| Windows DACL tightening or verification | **Blocked**: needs a new `windows-sys` feature or dependency, which this round forbids |
| Linux Secret Service provider | **Specified only**; not implemented, not compiled |
| macOS Keychain provider | **Specified only**; not implemented, not compiled |
| Android Keystore provider | **Specified only**; not implemented, not compiled |
| Non-Windows production encrypted path | **Unchanged**: typed `KeyProviderUnavailable`, no plaintext fallback; the `cfg(not(windows))` test was not executed here |
| Identity file format v2 and `.keywrap` blob format | **Unchanged** |

## 9. Threat model

This extends the round-7 table with the typed provider boundary and the ACL
residual. "Not protected" means out of scope.

| Adversary / scenario | Outcome |
| --- | --- |
| Offline copy of the identity file only | Cannot decrypt: no data key in the file. |
| Offline copy of identity + sidecar, different user or machine | DPAPI rejects the blob; provider reports `Unavailable` (or `Denied`); `KeyStoreError` is `KeyProviderUnavailable`/`KeyProviderDenied`; no replacement key. |
| Copied or truncated sidecar | Fails closed; the sidecar is never replaced. |
| Same Windows user malware | Can call DPAPI and impersonate the device. **Not protected.** |
| Administrator / SYSTEM | Can act as the user or dump process memory. **Not protected.** |
| File tamperer | AEAD plus the authenticated public key detect identity-file changes; the sidecar is not replaced. Denial of service is possible. |
| Other user on a permissive parent directory | Cannot unwrap the DPAPI sidecar, but may read, delete, replace or replay files because VecSpear does not set or verify a DACL. **Availability and rollback not protected.** |
| Rollback attacker | No generation counter or revocation list: an old identity plus its old sidecar replays the old identity. **Not detected.** |
| Process memory dump | Seed and data key exist in process memory while in use. **Not protected.** |
| Provider error text in logs | Carries only a failure class, a path and an OS error; no key bytes. |
| Linux/macOS/Android vault compromise | Not implemented yet; the specifications above describe intended behavior only. |

## 10. Migration and rollback

- **Data migration:** none needed. Version 2 identity files and existing
  `.keywrap` blobs are read by the new code. The file format did not change.
- **Source migration:** an external `StorageKeyProvider` implementer changes
  `data_key` to return `Result<Zeroizing<[u8; 32]>, KeyProviderError>`. The
  mapping table in section 2 is the translation from old `KeyStoreError`
  values.
- **Mixed versions:** old and new binaries can read the same files, because
  the formats are unchanged. They must not run concurrently against the same
  identity: saves are create-only but there is no multi-writer lock.
- **Rollback path:** revert the crate change. The identity file and sidecar are
  untouched by the error-type change. Error-variant differences are the only
  observable change.
- **Retries:** create-only writes are idempotent in the sense that a retry sees
  `AlreadyExists` and unwraps the winner. A partial sidecar can cost a bounded
  retry delay before failing closed.

## 11. Exact commands and results

Host: Windows 11, PowerShell, Rust 1.99.1 (`rustc 1.99.1 (58cf8f9c3 2026-10-13)`,
`cargo 1.99.1 (5f94df478 2026-08-27)`). No network; `--offline` was used.

```
cargo test -p vecspear-identity --locked --offline
```

Result: exit code 0, all passed, 0 failed.

| Test binary | Passed |
| --- | --- |
| lib unit tests (includes the new mapping test) | 20 |
| `tests/keystore.rs` | 25 |
| `tests/keystore_encrypted.rs` (4 new Windows tests) | 14 |
| `tests/keystore_security.rs` | 16 |
| `tests/lifecycle.rs` | 14 |
| `tests/lifecycle_store.rs` | 17 |
| doc tests | 0 |

Focused run:

```
cargo test -p vecspear-identity --locked --offline --test keystore_encrypted
```

Result: 14 passed, 0 failed. The new tests that ran on this host:
`truncated_and_wrong_user_shaped_sidecars_fail_closed`,
`provider_failure_without_identity_creates_no_identity`,
`restart_reuses_the_same_wrapped_key`,
`clear_leaves_the_sidecar_and_later_behavior_is_documented`.

```
cargo clippy -p vecspear-identity --all-targets --locked --offline -- -D warnings
```

Result: exit code 0, no warnings, `Finished dev profile`.

No Linux, macOS or Android command was run. No platform test was executed for
those targets, and none is reported as passed.

## 12. Remaining risks and limitations

- Windows DACL is inherited, not enforced or verified by VecSpear.
- Concurrency evidence is thread-level, not multi-process.
- The wrong-user case is simulated with an unwrappable blob, not a second user.
- DPAPI error codes are not classified beyond `PermissionDenied`; `Locked`
  and `Invalidated` are never produced by the Windows provider today.
- Sidecar path anomalies (symlink, directory) now map to `InvalidWrappedKey`
  instead of their previous path-specific errors.
- Rollback of identity plus sidecar is undetected.
- `clear` leaves the sidecar, and a later create reuses it for a new identity.
  This is documented and tested, not changed.
- No secure erase exists.
- Cross-platform providers are specifications only; nothing was compiled or
  tested for Linux, macOS or Android.

# Identity storage: round 7 (encrypted file format v2)

Status: implementation + tests. Date: 2026-12-23.
Scope: `crates/vecspear-identity` (`keystore.rs` and its integration tests).
Platform of record for this round: Windows 11, PowerShell, Rust 1.99.1.

## 1. Summary

Round 6 hardened the plaintext `FileKeyStore` (path policy, Unix permissions,
bounded reads, typed corruption errors, parent fsync). It did not encrypt the
seed. This round adds an encrypted file format (version 2), a pluggable data-key
provider, a Windows DPAPI provider, and an explicit verified migration from the
plaintext format.

- `FileKeyStore` is kept as the explicit development/desktop **plaintext**
  baseline. It is not deleted and its version 1 format is unchanged.
- `EncryptedFileKeyStore` stores one 100-byte AES-256-GCM record.
- `StorageKeyProvider` supplies the 32-byte data key. On Windows
  `WindowsDpapiKeyProvider` keeps it DPAPI-wrapped in `<identity>.keywrap`.
- On non-Windows there is no production provider:
  `EncryptedFileKeyStore::platform` returns
  `KeyStoreError::KeyProviderUnavailable`. There is no plaintext fallback.
- `migrate_plaintext_to_encrypted` converts v1 to v2 at a **new** path,
  verifies the result, and leaves the source untouched.

`lib.rs` was not changed. The new public items are reachable through the
existing `pub mod keystore`, for example
`vecspear_identity::keystore::EncryptedFileKeyStore`.
`vecspear_identity::keystore::Zeroizing` is re-exported so external
`StorageKeyProvider` implementations can name the returned key type without
adding their own `zeroize` dependency.

## 2. Encrypted format v2

One bounded fixed record, no trailing bytes. Read limit is 101 bytes so an
oversized file is detected rather than truncated.

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | magic `VSPK` |
| 4 | 2 | version, big-endian `u16` = 2 |
| 6 | 1 | algorithm: 1 = AES-256-GCM |
| 7 | 1 | flags: 0 (no flags defined) |
| 8 | 12 | random nonce from `ring::rand::SystemRandom` |
| 20 | 32 | Ed25519 public key |
| 52 | 32 | encrypted Ed25519 seed |
| 84 | 16 | AES-GCM authentication tag |
| **100** | | **total** |

- AAD is the whole header, offsets 0..52 (magic, version, algorithm, flags,
  nonce, public key).
- After decryption, the public key is derived from the seed and must equal the
  header value. A valid tag over a mismatched header is still rejected
  (`PublicKeyMismatch`).
- Nonces are generated per save, reject all-zero, and are checked against a
  bounded process-local recent-nonce registry. Saves are create-only, so one
  path is written at most once; the registry additionally covers different
  paths in one process. It is not multi-process evidence.
- Typed failures: `BadMagic`, `UnsupportedVersion` (version 3, and a v1
  plaintext file at an encrypted path), `Truncated`, `Oversized`,
  `UnsupportedAlgorithm`, `UnsupportedFlags`, `InvalidNonce`,
  `AuthenticationFailed`, `PublicKeyMismatch`. Corrupt content is never
  reported as `Ok(None)` and is never rewritten.

The v1 reader is unchanged: it still reports a v2 file as
`UnsupportedVersion { found: 2, supported: 1 }` and leaves it untouched.

## 3. Key hierarchy

```
Windows user logon / DPAPI master key (user + machine bound)
        |
        v
DPAPI blob in <identity>.keywrap          (never the data key in plaintext)
        |
        v
32-byte data key  (AES-256-GCM)
        |
        v
encrypted Ed25519 seed in <identity>      (100-byte v2 record)
        |
        v
Ed25519 key pair -> DeviceId = SHA-256("vecspear-device-id-v1" || public key)
```

The public key in the header is not secret and is authenticated as AAD. The
`DeviceId` remains a hash of the public key, so it is stable across stores and
restarts.

## 4. Windows DPAPI provider

`WindowsDpapiKeyProvider` (Windows only):

- Sidecar path: `<identity>.keywrap` (append to the identity path).
- Creation: OS CSPRNG data key -> `dpapi::protect` -> create-new sidecar.
  Unix-style mode `0600` is applied by the shared write helper where
  applicable; on Windows the directory ACL is inherited (same as round 6).
- The plaintext data key and every intermediate copy are zeroizing buffers.
- Wrapped key present: unwrap. A DPAPI failure (wrong user or machine, copied
  blob) is `KeyProviderUnavailable`; a malformed blob is `InvalidWrappedKey`.
  Neither creates a replacement.
- Wrapped key missing **and identity present**: fail closed with
  `KeyProviderUnavailable`. A replacement key is never generated.
- Both missing: generate a fresh data key.
- Create race: if the sidecar appeared first, the loser unwraps the winner's
  key instead of generating another. The read retries briefly while a
  concurrent writer finishes; a genuinely corrupt sidecar costs the same
  bounded delay before failing.

## 5. Threat model

| Adversary / scenario | Outcome |
| --- | --- |
| Offline copy of the identity file only | Cannot decrypt: no data key in the file. |
| Offline copy of identity + sidecar, different user or machine | DPAPI fails; store reports `KeyProviderUnavailable`; no regeneration. |
| Same Windows user malware | Can call DPAPI and impersonate the device. **Not protected.** |
| Administrator / SYSTEM | Can act as the user or dump process memory. **Not protected.** |
| File tamperer | AEAD + header public-key check detect it; file is never rewritten. Denial of service is possible. |
| Rollback attacker | No generation counter or revocation list: an old identity file plus its old sidecar replays the old identity. **Not detected.** |
| Process memory dump | Seed and data key exist in process memory while in use. **Not protected.** |
| Non-Windows attacker | No production provider exists; encrypted store is unavailable by default. |

## 6. Migration procedure (v1 plaintext -> v2 encrypted)

The function is explicit; nothing migrates silently.

```rust
let id = migrate_plaintext_to_encrypted(&source, &target, provider)?;
```

1. **Quiesce.** Stop every process using the identity. The store has no
   multi-writer lock.
2. **Back up.** Copy the plaintext source file and record its `DeviceId`.
3. **Choose a new target path.** It must differ from the source. An existing
   target is refused with `AlreadyExists`.
4. **Migrate.** The function loads the v1 source, saves a v2 target
   (create-new), re-reads and decrypts the target, and requires the same
   `DeviceId`.
5. **Failure.** The target created by this call is removed, so no valid target
   remains. The source is never modified. If target removal itself fails, an
   `Io` error is returned and the caller must inspect the path.
6. **Verify before cutover.** Load the target with the intended provider and
   compare the `DeviceId`. Keep the source until this passes.
7. **Rollback.** Keep using the source. Delete the target and its
   `<target>.keywrap` sidecar if you want no encrypted copy. The plaintext
   source was never touched.
8. **Cutover.** Point the application at the target and restart.
9. **Contract (separately authorized).** Delete the plaintext source later.
   There is no secure erase: the bytes may survive on the medium.

The source stays byte-identical throughout; a test asserts this.

## 7. Filesystem and deletion semantics

- The round-6 path policy is shared: `symlink_metadata`, reject symbolic links
  and non-regular files, create-new writes, bounded reads, Unix `0600` check on
  load, parent-directory fsync on Unix after writes and deletes.
- Saves are create-only. There is **no atomic replace** claim: the encrypted
  store never replaces an existing file, and migration writes a different path.
- The time-of-check/time-of-use residual from round 6 remains: a path can be
  swapped between inspection and open/remove.
- `EncryptedFileKeyStore::clear` removes the identity file only. It does not
  secure-erase (SSD wear leveling, journaling, snapshots and backups may retain
  bytes) and it does not remove the provider sidecar. The sidecar contains no
  plaintext seed; remove it separately for a full reset.

## 8. Platform status

| Platform | Production provider | Status |
| --- | --- | --- |
| Windows | `WindowsDpapiKeyProvider` | Implemented, tested on this host |
| Non-Windows | None | `EncryptedFileKeyStore::platform` returns `KeyProviderUnavailable`; injected test providers still work |

The plaintext `FileKeyStore` remains available on every platform as the
development/desktop baseline. Its documentation states that it is not
production-appropriate and not encrypted.

## 9. Exact commands and results

Run on Windows 11 with Rust 1.99.1. No network access; `--offline` was added to
the requested commands and `--locked` was accepted without changing
`Cargo.lock`.

```
cargo test -p vecspear-identity --locked --offline
```

Result: all passed, 0 failed.

| Test binary | Passed |
| --- | --- |
| lib unit tests (includes 3 new encrypted unit tests) | 19 |
| `tests/keystore.rs` (includes 6 migration tests) | 25 |
| `tests/keystore_encrypted.rs` (new; 5 Windows DPAPI tests) | 10 |
| `tests/keystore_security.rs` (10 new encrypted-store tests) | 16 |
| `tests/lifecycle.rs` | 14 |
| doc tests | 0 |

Every existing test still passes.

```
cargo clippy -p vecspear-identity --all-targets --locked --offline -- -D warnings
```

Result: clean, no warnings.

## 10. Limitations (not claimed)

- **DPAPI is user and machine bound.** A different Windows account or machine
  cannot unwrap the sidecar. That fails closed, but it also means no recovery
  without a backup.
- **No password KDF.** Protection follows the Windows logon; a stolen unlocked
  session or the user's credentials defeat it.
- **No secure erase.** `clear` is logical deletion only.
- **No multi-process evidence.** Concurrency tests use threads with separate
  store instances. They exercise the same create-new race, but they are not
  evidence across processes.
- **Unix tests were not run here.** This host is Windows. The non-Windows
  `platform` unavailable test, the Unix permission/symlink tests and the
  Unix directory fsync paths are compiled conditionally and did not execute.
- **Cross-user DPAPI was not tested.** It needs a second Windows account. The
  corruption and missing-sidecar cases are tested instead.
- **Ring key-schedule zeroization is not guaranteed.** Plaintext and data-key
  buffers owned by this crate are zeroized; internal AEAD state in `ring` is
  outside that guarantee.
- **Rollback is undetected.** There is no generation counter or revocation.
- **The fixed-key provider exists only in tests.** It is not a production
  provider.

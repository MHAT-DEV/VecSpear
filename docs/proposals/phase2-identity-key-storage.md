# Phase 2 proposal: identity persistence and key storage

Status: implemented and hardened (development/desktop baseline; rounds 6-7).
Date: 2026-12-23.
Related: ADR 0004 (identity binding), ADR 0015 (key storage decision),
`docs/security-model.md`.

## 1. Scope

Phase 2 requires a persistent device identity and a key storage abstraction.
This proposal covers only that slice:

- `KeyStore` trait and typed errors in `vecspear-identity`.
- `MemoryKeyStore` and `FileKeyStore` adapters.
- `load_or_create_identity` with race handling.
- Tests for persistence, corruption, overwrite refusal, deletion and
  concurrency.

Non-goals: peer authentication changes, replay protection, group messaging,
OpenMLS, FFI/SDK, SQLite, MLS state, platform vaults.

## 2. Identity model (unchanged)

The identity is the existing `DeviceKey`: an Ed25519 signing key whose seed is
32 bytes. `DeviceId` remains
`SHA-256("vecspear-device-id-v1" || public_key)`. Persistence stores the seed;
nothing about the public key or identifier derivation changes. There is no new
certificate, PKI, user account or rotation model.

## 3. API

```rust
pub trait KeyStore: Send + Sync {
    fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError>;
    fn save(&self, key: &DeviceKey) -> Result<(), KeyStoreError>;
    fn clear(&self) -> Result<(), KeyStoreError>;
}

pub fn load_or_create_identity(store: &dyn KeyStore) -> Result<DeviceKey, KeyStoreError>;
```

Contract:

- `load` returns `Ok(None)` only when nothing is stored. Unreadable or corrupt
  data is an error.
- `save` never overwrites; an existing identity yields
  `KeyStoreError::AlreadyExists`.
- `clear` deletes and is idempotent.
- The trait is object-safe and thread-safe, so a platform vault can be
  injected without generics spreading through the runtime.

## 4. File schema (version 1)

One fixed record, exactly 38 bytes, no trailing data:

| Offset | Length | Field | Encoding |
| --- | --- | --- | --- |
| 0 | 4 | magic | ASCII `VSPK` |
| 4 | 2 | version | unsigned 16-bit, big-endian, currently `1` |
| 6 | 32 | Ed25519 seed | raw bytes |

The seed is the only secret in the file. The public key and `DeviceId` are not
stored; they are derived from the seed.

## 5. Behavior

### Load

1. Open the file. `NotFound` means `Ok(None)`.
2. Read at most 39 bytes (exact record length plus one) so a huge file cannot
   exhaust memory.
3. Validate in order: exact length, magic, version.
4. Copy the seed into a stack buffer, build `DeviceKey::from_seed`, then
   zeroize the seed and read buffers (also on a read failure).

Round 6 additions: the path is classified with `symlink_metadata` before open.
A final symlink is `KeyStoreError::Symlink` and a non-regular file is
`UnsupportedFileType`; a missing file stays `Ok(None)`. On Unix the mode is read
from the open handle and any group/other access bits are rejected with
`InsecurePermissions` (it is never silently repaired).

### Save

1. Export the seed into a stack buffer.
2. Open with `create_new` (and mode `0600` on Unix via `OpenOptionsExt`).
   `AlreadyExists` maps to the typed error; nothing is overwritten.
3. Write the record and `sync_all`.
4. Zeroize the payload and seed buffers.
5. If the write fails, remove the partial file this call created. If removal
   also fails, the next load fails closed on a corrupt file rather than
   regenerating.
6. On Unix, force exactly `0600` after creation (umask cannot weaken it) and
   fsync the parent directory after the record is durable. Non-Unix platforms
   have no directory fsync and inherit the directory ACL.

### Load-or-create

1. `load`. A present identity is returned; an error propagates.
2. Generate a key from the OS CSPRNG and `save`.
3. On `AlreadyExists`, reload the winner. A concurrent writer may not have
   finished writing, so a truncated read is retried briefly (50 attempts,
   10 ms apart). Any other error fails immediately.
4. If no winner appears, return `IdentityVanished`.
5. A corrupt store never reaches generation: step 1 fails first.

### Clear / rotation / deletion

`clear` removes the file (or empties the memory store) and zeroizes buffers.
Rotation is explicit and destructive:

```text
backup old identity out of band (optional)
clear()
load_or_create_identity()  // new key, new DeviceId
```

There is no automatic rotation on corruption, and no backup is kept by the
library. Deleting the file without a backup permanently loses the identity; the
next load-or-create makes a new device. Old signatures remain valid under the
old public key, so peers must treat the new `DeviceId` as a new device.

## 6. Corruption and migration

| Condition | Result |
| --- | --- |
| Missing file | `Ok(None)`; load-or-create generates |
| Bad magic | `KeyStoreError::BadMagic` |
| Unknown version | `KeyStoreError::UnsupportedVersion { found, supported }` |
| Shorter than 38 bytes | `KeyStoreError::Truncated { expected, actual }` |
| Longer than 38 bytes | `KeyStoreError::Oversized { limit }` |
| Unreadable / permission denied | `KeyStoreError::Io` |

Corruption fails closed: the file is left byte-for-byte unchanged and no new
identity is generated. A caller that wants to recover must explicitly move or
delete the file after deciding the old identity is lost.

Migration: version 1 is the only format. A future format must add an explicit
reader for older versions and a verified rewrite; there is no downgrade path
and no silent conversion. Rejecting unknown versions is deliberate so an older
build cannot misread a newer file.

## 7. Threat boundaries

In scope:

- Accidental overwrite of an existing identity (create-new).
- Truncated, extended or mislabeled files (magic/version/exact length).
- Unbounded reads from a huge or special file (39-byte cap).
- Concurrent creators producing two identities (reload the winner).
- Seed copies lingering in buffers (zeroize on all paths; redacted `Debug`;
  `export_seed` returns `Zeroizing<[u8; 32]>`).
- On Unix, other users reading the key file (`0600` forced at creation and
  verified on load).
- A final symlink or non-regular path tricking the store into reading or
  deleting something else (rejected with a typed error, subject to a
  documented TOCTOU window).
- Losing a newly written key or resurrecting a cleared one after a crash on
  Unix (parent-directory fsync).

Out of scope / not protected:

- A local attacker running as the same user, malware, or memory inspection.
- Disk forensics, backups, swap and hibernation: the seed is plaintext at rest.
- Windows: no explicit ACL is set, tightened or verified; the file inherits its
  directory's ACL.
- A path swapped between the metadata check and the open/remove (TOCTOU).
- Physical attacks, compromised OS or compromised dependencies.
- Crash consistency beyond `sync_all` of one small record plus a Unix parent
  directory fsync; no journal.
- Rollback to an older valid identity file (no monotonic counter).
- Multi-process coordination beyond create-new on a local filesystem.
- Network filesystems with weak create-new/atomicity semantics.
- Secure erasure: deleting the file does not erase SSD pages, journal copies,
  snapshots or backups.

The file adapter is a development/desktop baseline, not a hardened OS vault.

## 8. Deferred

- Platform vault adapters: Windows DPAPI/Credential Manager, macOS Keychain,
  Android Keystore, Linux Secret Service. Specified in
  `docs/proposals/platform-keystore-adapters.md`; not implemented. The trait
  is the injection point for exportable-seed vaults.
- A `DeviceSigner` abstraction for hardware-backed non-exportable keys
  (requires a separate ADR).
- Vault-specific error variants (`AccessDenied`, `Locked`, `Unavailable`,
  `Invalidated`, opaque `Corrupt`) before the first adapter.
- Secure erase of the key file and of backups.
- SQLite-backed identity storage (Phase 4), if it ever makes sense.
- MLS group state and its crash-consistent persistence (Phase 3/4).
- Key rotation with overlap, revocation and peer notification.
- FFI handle exposure (Phase 5).
- Coverage-guided fuzzing of the file parser and real-device validation.

## 9. Verification evidence

Commands run on Windows (2026-12-23, round 6 integration):

```text
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings   # clean
cargo test --workspace --locked                         # 411 passed, 0 failed, 1 ignored
cargo test --workspace --locked --offline               # 411 passed, 0 failed, 1 ignored
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline
cargo audit --no-fetch                                 # 0 vulnerabilities
cargo test -p vecspear-identity --locked                # 46 passed
cargo test -p vecspear-runtime --locked                 # 36 passed
```

`cargo test -p vecspear-identity` (46): 8 lib, 19 keystore, 5 keystore-security
and 14 lifecycle tests; 0 doc-tests. The keystore suite covers memory
roundtrip/stable id, no-overwrite, redacted `Debug`, idempotent load-or-create,
file restart roundtrip, corrupt magic/version/partial header,
truncated/empty/oversized files, directory paths, no overwrite, clear then
recreate, separate-store and memory races, backup/restore, and (Unix only)
`0600`, `0644` rejection and symlink rejection.

`cargo test -p vecspear-runtime --test identity_persistence`: 2 tests pass
(two nodes from one shared memory store and a file store across a simulated
restart report the same `DeviceId`).

The Unix-only tests are compiled under `cfg(unix)` and did not run on this
Windows host. No multi-process race, real-device, fuzzing or CI evidence is
claimed.

## 10. Round 7 amendment

Status: the identity/key slice is further hardened; the identity model is
unchanged.

- Encrypted storage (ADR 0016): `EncryptedFileKeyStore` writes a 100-byte
  version 2 AES-256-GCM record with the header as AAD and the public key
  authenticated. On Windows `WindowsDpapiKeyProvider` keeps the data key
  DPAPI-wrapped in a sidecar (current user/machine); a missing sidecar fails
  closed. Non-Windows has no production provider and returns a typed error, not
  plaintext. `FileKeyStore` is the explicit development adapter.
- Explicit migration: `migrate_plaintext_to_encrypted` writes a new target,
  verifies it, and leaves the source byte-identical. The caller removes the old
  file.
- Signing (ADR 0017): `DeviceSigner` separates signing from storage;
  authentication in `vecspear-transport` signs through `&dyn DeviceSigner`.
- Lifecycle (ADR 0018): public metadata separate from the key, generation-based
  stale-backup rejection, journaled rotation with recovery, local revocation and
  seed-free public export.
- Punch (ADR 0019): authenticated V3 is opt-in alongside unchanged V2.

Remaining limits: DPAPI is Windows-only and user/machine-bound; no password KDF;
no secure erase; rollback of an old identity+sidecar pair is undetected; remote
revocation and peer notification are not implemented; Unix-only paths and
multi-process races are unverified here.

Final local gate: `cargo test --workspace --locked` (and `--offline`) 494 passed,
0 failed, 1 ignored; fmt, clippy, rustdoc with `-D warnings`, and `cargo audit
--no-fetch` (0 vulnerabilities) pass.

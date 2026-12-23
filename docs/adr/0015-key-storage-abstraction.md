# ADR 0015: Injectable key storage for persistent device identity

- Status: accepted
- Date: 2026-12-23
- Deciders: VecSpear maintainers
- Amended by: ADR 0016 (encrypted storage), ADR 0017 (DeviceSigner), ADR 0018
  (identity lifecycle). The `KeyStore` trait and the plaintext v1 development
  format remain valid.

## Context

`planned.md` Phase 2 requires persistent device identity and a key storage
abstraction. Section 6 requires platform secure storage through an injectable
key-storage interface where available, and says private keys must stay out of
FFI. Today `DeviceKey` only lives in process memory: every process generates a
new identity (security-model gap 3).

The identity model itself is settled (ADR 0004): one long-term Ed25519 key,
`DeviceId = SHA-256("vecspear-device-id-v1" || public_key)`. Persistence must
not change it. This workspace also has no network access and must not add
dependencies, so an OS-vault integration cannot be built or tested here.

## Decision

1. `vecspear-identity::keystore` defines an object-safe, `Send + Sync`
   `KeyStore` trait with three operations: `load` (identity or empty),
   `save` (create-only) and `clear` (explicit deletion). Callers depend on
   `&dyn KeyStore`, so a platform vault can be injected later without touching
   identity or runtime code.
2. `KeyStoreError` is a typed error. Corruption has its own variants; it is
   never reported as "empty".
3. `MemoryKeyStore` is the in-memory adapter for tests and short-lived
   processes. It zeroizes the stored seed on clear and drop, and reports a
   poisoned mutex instead of panicking.
4. `FileKeyStore` is the development/desktop baseline. It writes one fixed
   38-byte record: magic `VSPK`, big-endian `u16` version 1, 32-byte seed. Reads
   are bounded to the exact record length plus one byte. Magic, version,
   truncation and trailing bytes are validated. Saves use create-new, so an
   existing identity is never overwritten. On Unix the file is created with
   mode `0600`; elsewhere it inherits the directory ACL. File I/O is blocking
   and documented as startup/shutdown-only.
5. `load_or_create_identity` loads first, generates only when the store is
   empty, and saves. If a concurrent creator wins (`AlreadyExists`), it reloads
   the winner rather than creating a second identity. A corrupt store is
   returned as an error and never regenerated.
6. There is no PKI change and no new identity model. The stored value is the
   existing Ed25519 seed; `DeviceId` is still derived from the public key.
   Rotation and deletion are explicit: `clear` followed by
   `load_or_create_identity`.

## Alternatives considered

- **OS vault now (DPAPI, Keychain, libsecret, Credential Manager)**: the right
  long-term home, but it needs platform-specific code and dependencies that
  cannot be built or tested offline here. Deferred behind the trait.
- **Store the seed in SQLite**: SQLite is Phase 4 persistence for messages and
  group state; putting the device key there couples identity lifetime to the
  message database. Deferred.
- **Encrypt the file with a user passphrase**: would require a new KDF and
  password UX, and would be custom key management around the one asset we must
  not improvise. Not done.
- **No abstraction, file path hard-coded in runtime**: Runtime would own key
  format and lifetime, and a platform vault could not replace it. Rejected.
- **Regenerate on corruption**: destroys the device identity silently and can
  make a peer appear as a new device. Rejected; corruption fails closed.

## Consequences

- Restarting a process preserves the device identity when the same store is
  used, so reconnection keeps the same `DeviceId`.
- The file adapter is a baseline, not a hardened OS vault. The seed is stored
  in plaintext protected only by filesystem permissions. A local attacker
  running as the same user, malware, backups and disk forensics can read it.
  Windows ACL inheritance is not tightened by VecSpear.
- The format has a version field but no migration path yet: an unknown version
  is rejected, not converted. A future version must add an explicit reader and
  a verified rewrite.
- Blocking I/O is confined to startup/shutdown calls; async callers must wrap
  it (`spawn_blocking`) if they ever call it from a hot path.
- Deleting the key file is irreversible without a backup and creates a new
  identity on the next load-or-create.
- Rollback is deleting the key store module and its wiring; there is no
  on-disk migration to undo because nothing else reads the file.

## Round 6 amendment (identity and key-management hardening)

Status: accepted, 2026-12-23. Details:
`docs/proposals/identity-lifecycle-round6.md`,
`docs/proposals/identity-key-security-round6.md` and
`docs/proposals/platform-keystore-adapters.md`.

1. **Path policy.** `FileKeyStore` classifies the path with
   `symlink_metadata` before open/remove. Missing is empty, a final symlink is
   `KeyStoreError::Symlink`, and any non-regular file is
   `KeyStoreError::UnsupportedFileType`. The metadata check has a documented
   TOCTOU window; a race-free open needs platform flags and is not claimed.
2. **Unix permissions.** Creation forces exactly `0600` after `create_new`
   (umask cannot weaken it). Load verifies `mode & 0o077 == 0` on the open
   handle and rejects anything else with `InsecurePermissions`; it never
   silently chmods. Non-Unix still inherits the directory ACL.
3. **Durability.** On Unix the parent directory is fsynced after save and
   clear. On other platforms this stronger guarantee is not claimed.
4. **Error taxonomy.** `is_corruption()` covers bad magic, unsupported
   version, truncation and trailing data. Missing is `Ok(None)`; inaccessible
   stays `Io` with its original `io::ErrorKind`.
5. **Seed copies.** `DeviceKey::export_seed` returns `Zeroizing<[u8; 32]>`, and
   the file adapter zeroizes its read buffer even on read failure.
6. **Rotation and migration.** There is deliberately no atomic rotate API.
   Rotation is backup, then `clear`, then `load_or_create_identity`; without a
   backup the identity is unrecoverable, and deletion is not a secure erase.
   Unknown versions are rejected untouched; a future version needs an explicit
   reader and a verified rewrite.
7. **Platform vaults.** The trait is sufficient for vaults that can export the
   seed. Hardware-backed non-exportable keys (Secure Enclave, TPM, Android
   Keystore signing keys) need a future signer abstraction and a separate ADR;
   vault-specific error variants are needed before the first adapter. No
   platform dependency or adapter is added in this round.

## Verification

- `crates/vecspear-identity/tests/keystore.rs` (19): memory roundtrip and stable
  id, idempotent load-or-create, file roundtrip across a simulated restart,
  corrupt magic/version/partial header, truncated/empty/oversized files fail
  closed without rewriting, a directory path, existing file not overwritten,
  clear then recreate, separate-store and memory creation races, backup and
  restore, and Unix-only `0600`, `0644` rejection and symlink rejection.
- `crates/vecspear-identity/tests/keystore_security.rs` (5): `Debug` and
  error-message redaction of a known seed, memory clear, independent
  `export_seed` copies.
- `crates/vecspear-runtime/tests/identity_persistence.rs` (2): two nodes bound
  from identities loaded out of one shared `MemoryKeyStore` report the same
  `DeviceId`; a `FileKeyStore` identity survives a simulated process restart.
- `cargo clippy -p vecspear-identity --all-targets -- -D warnings` and
  `cargo test -p vecspear-identity` pass on Windows (46 identity tests total).
  The Unix-only tests do not run on Windows. No multi-process race,
  real-device, fuzzing or CI evidence is claimed.

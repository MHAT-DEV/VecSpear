# Identity lifecycle, round 6: path hardening, permissions and durability

Status: implemented.
Date: 2026-12-23.
Related: ADR 0015 (key storage), `docs/proposals/phase2-identity-key-storage.md`,
`docs/security-model.md`.

## 1. Scope

This round hardens `FileKeyStore` without changing the on-disk format:

- typed rejection of symbolic links and non-regular files;
- an explicit Unix permission policy on create and load;
- parent-directory fsync on Unix after save and clear;
- a corruption predicate on the error type;
- documented rotation and migration semantics;
- tests for partial headers, future versions, directory paths, concurrent
  creation with separate store instances, in-memory concurrency,
  backup/restore and the Unix-only cases.

Non-goals: a new file format, an encryption layer, a platform vault, a
non-atomic rotate API, multi-process test harness, secure erase, Windows ACL
tightening.

## 2. Format (unchanged, version 1)

One fixed 38-byte record, no trailing bytes:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | magic `VSPK` |
| 4 | 2 | version, big-endian `u16` (`1`) |
| 6 | 32 | Ed25519 seed |

Reads stay bounded to 39 bytes. Unknown magic, unknown version, truncation and
trailing data all fail closed; a corrupt file is never regenerated or
rewritten.

## 3. Guarantees

### 3.1 Path policy

Before every open or remove, the path is inspected with
`fs::symlink_metadata`, which does not follow a final symbolic link:

| Metadata result | `load` | `clear` | `save` |
| --- | --- | --- | --- |
| `NotFound` | `Ok(None)` | `Ok(())` | proceeds to `create_new` |
| symbolic link | `Symlink` | `Symlink` | `Symlink` |
| regular file | read it | remove it | `create_new` -> `AlreadyExists` |
| directory/device/... | `UnsupportedFileType` | `UnsupportedFileType` | `UnsupportedFileType` |

A broken symlink is still a symlink: `symlink_metadata` reports the link, not
the missing target.

The check is not atomic with the later open or remove. A path swapped in that
window can still be followed. A fully race-free open needs platform flags
(`O_NOFOLLOW`/`openat2` on Linux, reparse-point flags on Windows); that is a
documented residual, not a claim of this round.

### 3.2 Unix permissions

- After `create_new`, the file is forced to exactly `0600` with
  `set_permissions`. The mode passed to `open` is masked by the umask, so it
  alone cannot guarantee `0600`.
- On load, the mode is read with `fstat` on the open handle. A file with
  `mode & 0o077 != 0` is rejected with `InsecurePermissions { path, mode }`.
  Load never silently chmods.
- On non-Unix platforms the file inherits the directory ACL. That ACL is not
  tightened, and there is no equivalent permission check.

### 3.3 Durability

- Unix: after a successful save (file data fsynced) and after a successful
  clear, the parent directory is opened and fsynced, so the directory entry is
  durable. A failure maps to `Io` with the directory path.
- Non-Unix: no directory fsync; the stronger durability is not claimed.
- The existing partial-write cleanup stays: if write or sync fails, the file
  this process created is removed. If removal fails, the file stays corrupt
  and future loads fail closed.
- If the directory fsync fails after a complete write, the identity file
  exists. A retry reports `AlreadyExists` and `load` recovers the identity.

### 3.4 Concurrency

`load_or_create_identity` keeps its load/create/reload algorithm. A loser of
the `create_new` race reloads the winner, retrying briefly on `Truncated`
while the winner is still writing.

## 4. Error taxonomy

| Situation | Variant |
| --- | --- |
| missing file | `load`: `Ok(None)`; `clear`: `Ok(())` |
| bad magic | `BadMagic` |
| unsupported version | `UnsupportedVersion { found, supported }` |
| short file | `Truncated { expected, actual }` |
| long file | `Oversized { limit }` |
| inaccessible path | `Io { path, source }` with the real `io::ErrorKind` |
| symlink at path | `Symlink { path }` |
| directory/device/... | `UnsupportedFileType { path }` |
| Unix group/other access | `InsecurePermissions { path, mode }` |
| existing identity | `AlreadyExists` |
| poisoned lock | `LockPoisoned` |
| lost race, identity gone | `IdentityVanished` |

`KeyStoreError::is_corruption()` is true for `BadMagic`, `UnsupportedVersion`,
`Truncated` and `Oversized`, and false for everything else. There is
deliberately no "inaccessible" variant: it would lie about the underlying
`io::Error`, whose kind callers may need.

## 5. Rotation and migration

There is no atomic rotate API, by design. A rotate that cleared then saved
would have a crash window with no identity, and a rename-based swap would need
a new format contract.

Rotation procedure:

1. Back up the current key file (and keep the backup protected).
2. `KeyStore::clear`.
3. `load_or_create_identity` creates the new key.

Without a backup the old identity is unrecoverable: clear deletes the only
copy. There is no secure erase; old bytes may survive on the medium.

Migration:

- A file with an unknown version is rejected untouched with
  `UnsupportedVersion`. It is never rewritten or regenerated.
- A future format version needs an explicit reader plus a verified rewrite
  (read old, validate, write new with `create_new`, verify, then remove old).
  In-place guessing is not allowed.
- Mixed-version operation is safe in the weak sense that an old build fails
  closed on a new file instead of corrupting it. It does not share the
  identity.

## 6. Tests

In `crates/vecspear-identity/tests/keystore.rs` (all existing tests kept):

- `partial_header_fails_closed`: magic plus one version byte -> `Truncated`,
  file not rewritten.
- `version_two_file_is_rejected_untouched`: version `2` ->
  `UnsupportedVersion { found: 2, supported: 1 }`, file not rewritten.
- `directory_key_path_is_rejected_without_side_effects`: load/save/clear ->
  `UnsupportedFileType`; directory survives and stays empty.
- `concurrent_creation_with_separate_stores_converges`: 8 threads, each with
  its own `FileKeyStore`, converge on one identity. Threads exercise the same
  filesystem `create_new` race as processes; this is not multi-process
  evidence.
- `concurrent_load_or_create_memory_converges`: 8 threads over one
  `MemoryKeyStore` converge.
- `backup_restore_recovers_original_identity`: copy bytes aside, clear,
  create a different identity, restore the bytes in place, load the original.
- `symlink_key_path_is_rejected_and_target_untouched` (Unix only):
  load/save/clear -> `Symlink`; the target bytes and identity are unchanged
  and the link is not removed.
- `group_readable_file_is_rejected_without_chmod` (Unix only): `chmod 0644`
  -> `InsecurePermissions`, mode stays `0644`, bytes unchanged.
- `file_is_owner_only_on_unix` (Unix only, existing): a new file is exactly
  `0600`.

In `crates/vecspear-runtime/tests/identity_persistence.rs`:

- `reconnection_preserves_device_identity` (existing, unchanged).
- `file_key_store_survives_simulated_restart`: a `Node` bound from a
  `FileKeyStore` identity is dropped with the store; a second store and node
  report the same device id.

## 7. Limitations

- Thread-based races are not multi-process evidence. No multi-process test
  harness exists.
- The metadata check has a TOCTOU window; no platform no-follow flags are used
  yet.
- Windows ACLs are inherited, not tightened or checked.
- No secure erase: clear unlinks the file; the bytes may persist.
- No crash-consistency testing (power loss, torn writes) beyond fsync calls.
- The seed is stored unencrypted; this is a development/desktop baseline, not
  an OS key vault.
- Unix-only tests and paths are compiled and run only on Unix hosts.

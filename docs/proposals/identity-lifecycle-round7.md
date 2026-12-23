# Identity lifecycle, round 7: directory lifecycle, rotation journal and recovery

Status: implemented.
Date: 2026-12-23.
Related: ADR 0015 (key storage), `docs/proposals/identity-lifecycle-round6.md`,
`docs/proposals/identity-key-security-round6.md`,
`docs/proposals/phase2-identity-key-storage.md`.

## 1. Scope

`vecspear_identity::lifecycle` now implements an explicit identity lifecycle
over the existing `KeyStore` trait (`load`, `save`, `clear`) and the existing
`DeviceKey`/`DeviceId`/`DevicePublicKey` types:

- `IdentityLifecycle`: one directory with public metadata, a rotation journal,
  a backup slot and a `KeyStore` for the private key.
- Typed operations: `create`, `load`, `backup_to`, `restore_from`, `rotate`,
  `recover`, `revoke`, `export_public`, `unlock`.
- Typed state (`IdentityState`) and errors (`LifecycleError`), with no panic on
  malformed or inconsistent on-disk input.

Non-goals: a platform vault, remote revocation or peer notification, secure
erase, multi-process evidence, encryption of the metadata (it is public).

## 2. Directory layout

`IdentityLifecycle::new(dir)` uses `FileKeyStore` at `dir/device.key`.
`IdentityLifecycle::with_key_store(dir, store)` keeps the same directory files
but lets a caller supply the key store (memory store, future vault).

| File | Content | Lifetime |
| --- | --- | --- |
| `device.key` | private Ed25519 seed in the `KeyStore` format (`VSPK`, v1) | always |
| `device.meta` | fixed public metadata record, 79 bytes | always |
| `rotation.journal` | rotation lock and recovery record, 55 bytes | only during rotation |
| `rotation.backup.key` | previous key in the `KeyStore` format | until rotation commits or rolls back |
| `device.meta.tmp` | temporary file for an atomic metadata replace | transient |
| `rotation.journal.tmp` | temporary file for a phase update | transient |

Metadata is stored outside the key blob, so `export_public` can read it without
opening the private key file at all.

### 2.1 Metadata record (version 1)

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | magic `VSIM` |
| 4 | 2 | version, big-endian `u16` (`1`) |
| 6 | 1 | state: `1` Active, `2` Revoked |
| 7 | 8 | generation, big-endian `u64` |
| 15 | 32 | device id |
| 47 | 32 | Ed25519 public key |

Reads are bounded to 80 bytes. A wrong length, bad magic, unsupported version,
unknown state byte, invalid public key, or a device id that does not equal
`DeviceId::from_public_key(public key)` is `CorruptMetadata`. The id is
re-derived on every read, so a tampered id field can never be trusted.

### 2.2 Journal record (version 1)

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | magic `VSJ1` |
| 4 | 2 | version, big-endian `u16` (`1`) |
| 6 | 1 | phase: `1` Prepared, `2` BackedUp, `3` Cleared, `4` Installed |
| 7 | 32 | old device id |
| 39 | 8 | old generation, big-endian `u64` |
| 47 | 8 | target generation, big-endian `u64` |

The record is rejected as `CorruptJournal` on wrong length, magic, version,
phase, or unless `target == old + 1`.

## 3. State machine

Metadata state is `Active` or `Revoked`; the pair (key, metadata) is the real
state. `load` only returns an identity when metadata is Active and both halves
agree.

```text
no metadata, no key        --create-->  Active(gen 0)
Active(gen n)              --create-->  Active(gen n)        (idempotent, same identity)
Active(gen n)              --rotate-->  Active(gen n + 1)    (new DeviceId)
Active(gen n)              --revoke-->  Revoked(gen n)       (key cleared)
Revoked(gen n)             --create-->  Revoked error        (never resurrected)
Revoked(gen n)             --revoke-->  Revoked(gen n)       (idempotent)
metadata and key disagree  --load---->  IdentityReplaced
metadata, no key           --load---->  MissingKey
key, no metadata           --load---->  MissingMetadata
journal present            --any----->  Busy until recover()
```

## 4. Operations

| Operation | Contract |
| --- | --- |
| `create` | Empty: generate key, save it, write metadata generation 0. Same active identity: idempotent. Different identity: `Conflict`. Revoked: `Revoked`. Metadata write failure rolls the key back. |
| `load` | Active identity only when key and metadata agree. Refuses while a journal exists (`Busy`). |
| `backup_to(target)` | Copies key then metadata into an empty target pair, re-reads it and verifies device id, generation and public key. Non-empty target: `TargetNotEmpty`. Verification failure cleans the target and returns `BackupMismatch`. |
| `restore_from(source)` | Target must be empty. Target metadata exists: `StaleBackup` when the backup generation is older, otherwise `Conflict`. Target key only: `TargetNotEmpty`. Never silently replaces. |
| `rotate` | Journal protocol below. Concurrent rotations: one wins, the loser gets `Busy`. Generation overflow: `GenerationOverflow`. |
| `recover` | Resolves a journal left by a crash: `Nothing`, `RolledBack` or `Finished`. |
| `revoke` | Writes Revoked metadata first, then clears the key. Local only. |
| `export_public` | Returns `PublicIdentity` (device id, public key, generation, state) from metadata; never reads the key store. |
| `unlock` | Software store: no-op returning `UnlockToken`. `LifecycleError::Locked` is defined for future vault-backed stores and is never returned here. |

The rotation journal is created with `create_new`, which is atomic on the
filesystem. That is the lock: the winner owns rotation, the loser sees
`AlreadyExists` and gets `Busy`. It covers rotation only; concurrent `revoke`,
`restore` or manual edits during a rotation are not serialized (revoke and the
other operations check for a journal, which is a check-then-act window).

## 5. Rotation journal and recovery

Rotation order (metadata is the commit record):

1. Acquire journal (`create_new`, phase Prepared) with the old id and old/target
   generation; re-read the identity under the lock.
2. Save the old key to `rotation.backup.key`; phase BackedUp.
3. Clear the live key; phase Cleared.
4. Generate and save the new key; verify it; phase Installed.
5. Atomically replace metadata with generation + 1; verify the pair.
6. Clear the backup slot; remove the journal.

On failure the rotation calls `recover()`: it rolls back unless metadata was
already committed. If rollback itself fails, journal and backup stay and
`recover()` decides on the next startup.

Recovery rule, deterministic:

1. No journal -> `Nothing`, nothing touched.
2. Metadata Active at target generation and agreeing with the live key ->
   rotation had committed -> clear backup, remove journal, `Finished`.
3. Otherwise roll back to the old identity from the backup -> `RolledBack`.
4. Journal without a usable backup and the old identity not intact ->
   `IncompleteJournal`, nothing deleted or overwritten.

| Crash window | Journal phase | On-disk state | Recovery decision |
| --- | --- | --- | --- |
| after journal, before backup | Prepared | old key, old metadata, no backup | rollback: remove journal (old pair intact) |
| after backup, before clear | BackedUp | old key, old metadata, backup | rollback |
| after clear, before new save | Cleared | no key, old metadata, backup | rollback: restore backup |
| after new save, before metadata commit | Cleared | new key, old metadata, backup | rollback (documented choice: uncommitted key is discarded) |
| after metadata commit, before cleanup | Installed | new key, new metadata, backup | finish: clear backup, remove journal |
| journal, no backup, old pair not intact | any | inconsistent | `IncompleteJournal`, fail closed |
| journal, metadata Revoked | any | revoked | `IncompleteJournal`, never resurrect |

## 6. Generation and staleness rules

- `create` starts at generation 0; `rotate` increments by exactly one and
  rejects `u64::MAX` with `GenerationOverflow`.
- `backup_to` copies the generation unchanged; `restore_from` returns it.
- Restoring a backup whose generation is older than the target metadata is
  `StaleBackup { backup, target }`. Anything else non-empty is `Conflict`.
- A generation is only meaningful together with the device id: metadata is
  accepted only if the id matches the public key and the key matches metadata.

## 7. Local revocation boundary

`revoke` is local: it marks this device's metadata Revoked and clears the local
key. It does not notify peers, does not revoke any remote or peer copy, and does
not implement a CRL, gossip or account revocation. Peers learn about a new key
only through the trust/admission layer that consumes identities, not through
this module. The metadata-first order means `load` refuses the identity even if
clearing the key fails.

## 8. Tests

`crates/vecspear-identity/tests/lifecycle_store.rs`, 17 tests, all passing:

- `create_then_load_roundtrip` (also `recover` -> `Nothing`, `unlock` token)
- `create_conflict_when_a_different_identity_exists`
- `identity_replacement_is_detected_on_load`
- `corrupt_and_truncated_metadata_are_typed`
- `missing_key_and_missing_metadata_are_distinct`
- `backup_then_restore_preserves_identity`
- `stale_backup_is_rejected`
- `restore_refuses_a_non_empty_target`
- `revoked_identity_is_refused`
- `rotation_changes_device_id_and_generation`
- `crash_before_clear_recovers_old_identity`
- `crash_after_clear_before_new_save_recovers_old_identity`
- `crash_after_new_save_before_metadata_commit_rolls_back`
- `crash_after_metadata_commit_finishes_rotation`
- `concurrent_rotation_serializes_and_loser_is_busy`
- `journal_without_backup_fails_closed`
- `public_export_contains_no_seed`

Crash windows are simulated by blocking one key-store call, copying the whole
identity directory to a snapshot (the state a power loss leaves), releasing the
rotation and running `recover()` on the snapshot as a fresh process would.
Concurrent rotation is made deterministic the same way: the winner is blocked
inside `clear`, the second rotation runs while the journal is held, and the
winner is then released.

## 9. Verification

Host: Windows 11, `rustc 1.99.1 (58cf8f9c3 2026-10-13)`,
`cargo 1.99.1 (5f94df478 2026-08-27)`.

```text
$ cargo test -p vecspear-identity --locked
unittests src\lib.rs:              19 passed; 0 failed
tests\keystore.rs:                25 passed; 0 failed
tests\keystore_encrypted.rs:       10 passed; 0 failed
tests\keystore_security.rs:        16 passed; 0 failed
tests\lifecycle.rs:               14 passed; 0 failed
tests\lifecycle_store.rs:         17 passed; 0 failed
doc-tests:                         0 passed; 0 failed
```

```text
$ cargo clippy -p vecspear-identity --all-targets --locked -- -D warnings
Finished `dev` profile [unoptimized + debuginfo] target(s)
```

The crate-level test counts include files owned by other parallel work
(`keystore_encrypted.rs`, the extra lib unit tests); only `lifecycle_store.rs`
belongs to this round.

## 10. Limitations

- No remote revocation and no peer notification. Revocation is local; nothing
  tells a peer that a key changed or was revoked.
- No secure erase. `clear` unlinks the key file; old bytes may survive on the
  medium. The backup slot is deleted the same way.
- Windows-only host. The tests ran on Windows 11. Unix-only durability code
  (directory fsync) is compiled out there; there is no directory fsync on
  Windows, so metadata/journal rename durability is weaker than on Unix.
- No multi-process evidence. Concurrency is thread-based over separate
  `FileKeyStore`/lifecycle instances; `create_new` is the same atomic
  filesystem operation processes use, but this is not a multi-process test.
- The rotation lock does not serialize non-rotation operations. `revoke`,
  `restore`, `backup` and manual file edits check for a journal but are not
  atomic with it. Recovery also assumes it runs alone at startup.
- Metadata is public and unauthenticated beyond its internal consistency: an
  attacker who can write the directory can replace key and metadata together.
  The lifecycle detects accidental replacement and half-written state, not a
  fully privileged local attacker.
- `export_public` is public data only; it is not a trust statement and does not
  prove the key ever belonged to anyone.

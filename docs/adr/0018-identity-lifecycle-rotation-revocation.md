# ADR 0018: Explicit identity lifecycle with journaled rotation and local revocation

- Status: accepted
- Date: 2026-12-23
- Deciders: VecSpear maintainers

## Context

After ADR 0015/0016 an identity can be created, loaded and cleared, but there is
no explicit lifecycle: no backup/restore verification, no generation counter, no
recoverable rotation, and no way to mark an identity revoked. A stale backup
could silently replace a newer identity, and a crash mid-rotation could lose
the only copy.

## Decision

1. `vecspear-identity::lifecycle` owns a directory-based lifecycle over
   `KeyStore`: a private key blob, a separate fixed 79-byte public metadata
   record (`VSIM`, version 1: state, generation, device id, public key) and a
   rotation journal.
2. `create` is idempotent for the same identity and `Conflict` for a different
   one. `load` distinguishes `MissingMetadata`, `MissingKey`,
   `CorruptMetadata`, `IdentityReplaced` and `Revoked`; it never regenerates.
3. `backup` copies key and metadata to an empty target and re-verifies device
   id, generation and public key. `restore` refuses a non-empty target, a stale
   generation (`StaleBackup`) or a different identity (`Conflict`). A stale
   backup can never silently replace a newer identity.
4. `rotate` writes a journal before clearing the old key, keeps the old identity
   in a backup slot until the new key and metadata are verified, and rolls back
   on failure. `recover()` deterministically finishes a committed rotation or
   rolls back an uncommitted one. The journal is created with create-new and
   acts as the rotation lock; a concurrent rotation gets `Busy`.
5. `revoke` writes `Revoked` metadata first and then clears the private key.
   A revoked identity is refused by `load`. This is local only: no peer
   notification, remote revocation or session invalidation is implemented.
6. `export_public` returns metadata/public key only and never opens the key
   store. `unlock` is a no-op token for software stores; `Locked` exists for
   future vault-backed stores and is never faked.

## Alternatives considered

- **Atomic `replace` on `KeyStore`**: stores are create-only and a vault may not
  support atomic replacement; a journal above the store is portable.
- **Overwrite on restore**: rejected; stale backups would win silently.
- **Remote revocation protocol now**: needs a trust directory, peer
  notification and session invalidation; not designed or implemented.
- **Keep rotation as manual backup/clear/create**: rejected; a crash loses the
  identity and there is no recovery state.

## Consequences

- Rotation is recoverable but not instantaneous: a crash after the new key is
  saved but before metadata commit rolls back to the old identity.
- Generation is local staleness evidence, not a globally monotonic counter.
- Revocation is a local statement. A peer holding the old key is not notified
  and can still attempt connections; QUIC authentication still checks the
  expected device id.
- No secure erase: clearing a key does not erase the medium.
- The rotation journal serializes rotations, not unrelated reads/writes.
- Unlock is a placeholder; hardware-backed unlock belongs to `DeviceSigner`.

## Verification

- `crates/vecspear-identity/tests/lifecycle_store.rs`: 17 tests covering create,
  conflict, replacement detection, corrupt metadata, missing key/metadata,
  backup/restore, stale backup, non-empty restore, revocation, rotation success,
  three crash windows with recovery, concurrent rotation, leftover journal and
  seed-free public export.
- `cargo test -p vecspear-identity --locked` and clippy pass on Windows.
- Details and limitations: `docs/proposals/identity-lifecycle-round7.md`.

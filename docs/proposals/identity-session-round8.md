# Identity lifecycle, round 8: rollback watermark, session binding and identity updates

Status: implemented.
Date: 2026-12-23.
Related: `docs/proposals/identity-lifecycle-round7.md`,
`docs/proposals/identity-storage-round7.md`,
`docs/proposals/identity-key-security-round6.md`.

## 1. Scope

Round 7 gave `vecspear_identity::lifecycle` a journaled rotation protocol, a
backup slot, local revocation and crash recovery. Round 8 adds three coherent
pieces on top of it, all inside `crates/vecspear-identity/src/lifecycle.rs`:

- `identity.history`: a durable public record with the highest committed
  generation and the device ids that were superseded.
- `SessionBinding`, `IdentityLifecycle::session_binding` and
  `IdentityLifecycle::validate_session_binding`.
- `IdentityUpdate`, a signed replacement record with
  `verify(&old_public_key)`, plus `IdentityLifecycle::verify_identity_update`.

Non-goals: a peer delivery protocol, remote revocation, notifying peers,
enforcing bindings in a transport, applying updates, a platform vault, secure
erase, or protecting the history against a local attacker who can rewrite
files.

## 2. Directory layout

The round 7 layout is unchanged; two files are added.

| File | Content | Lifetime |
| --- | --- | --- |
| `device.key` | private Ed25519 seed in the `KeyStore` format | always |
| `device.meta` | fixed public metadata record, 79 bytes | always |
| `identity.history` | public watermark and superseded device ids | after the first rotation or restore |
| `rotation.journal` | rotation lock and recovery record, 55 bytes | only during rotation |
| `rotation.backup.key` | previous key in the `KeyStore` format | until rotation commits or rolls back |
| `device.meta.tmp` | temporary file for an atomic metadata replace | transient |
| `rotation.journal.tmp` | temporary file for a phase update | transient |
| `identity.history.tmp` | temporary file for an atomic history replace | transient |

`backup_to` copies only the key and metadata. A backup never carries the
history, so restoring it is judged by the *target's* history, not by the
backup's.

## 3. Identity history record (version 1)

Fixed header plus a bounded list, big-endian:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | magic `VSIH` |
| 4 | 2 | version `u16` (`1`) |
| 6 | 8 | watermark generation `u64` |
| 14 | 2 | count `u16` |
| 16 | 32 * count | superseded device ids, newest first |

`MAX_SUPERSEDED_DEVICES` is 64, so the record is at most 2064 bytes and reads
are bounded to 2065 bytes. A record is rejected as `CorruptHistory` on wrong
length, bad magic, unsupported version, count above 64, or a duplicate entry.
The watermark is authoritative; the list is bounded defence in depth and drops
its oldest entry when full. Any dropped identity has an older generation than
the watermark, so the generation check still refuses it.

The file is public and unauthenticated on purpose. It protects against an
accidental stale restore, not against an attacker who can edit the directory.

## 4. Watermark rules

- A rotation that commits sets `watermark = max(watermark, target_generation)`
  and inserts the old device id at the front of the superseded list. The write
  happens after the metadata commit is verified and before the journal is
  released.
- `recover()` repeats the same merge when it finds a committed rotation
  (`Recovery::Finished`). The merge is idempotent, so a crash between the
  metadata commit and the history write is repaired on the next startup.
- A rollback never writes history: a rotation that did not commit leaves no
  trace.
- A successful restore sets `watermark = max(watermark, restored_generation)`
  and adds no superseded id. The restored identity is the new current one.
- `revoke` and `create` do not change history.

Restore checks, in order:

1. Target metadata exists: unchanged round 7 behaviour. A lower backup
   generation is `StaleBackup`, anything else `Conflict`. The target is not
   empty, so restore refuses anyway.
2. Target key exists without metadata: `TargetNotEmpty`.
3. Target history exists: a superseded device id is `SupersededIdentity`; a
   generation below the watermark is `StaleBackup`. The superseded check runs
   first because it is the more specific refusal.

A missing history file means "no watermark yet". This keeps directories
written by older versions compatible: a restore into them is allowed and
initializes the record. The first successful rotation or restore writes the
record. Deleting the file removes the protection, which is consistent with the
accidental-restore threat model.

On restore the history is written after the key is installed and before the
metadata becomes visible. A rotation needs metadata, so it cannot start until
the metadata write; by then the watermark already covers the identity. If a
crash happens between the history and metadata writes, the watermark may be
ahead of the installed identity and later restores fail closed. Two concurrent
restores race on the key slot: only the winner reaches the history write.
Rotation holds the journal for its history write. No other writer exists, so
the record is never concurrently rewritten. All writes use a temporary file
plus rename, so a reader sees the old or the new record, never a torn one.

## 5. State machine

```text
empty, no history          --restore(gen g)--------> Active(g), watermark = g
empty, watermark w         --restore(gen g < w)-----> StaleBackup
empty, superseded [d]      --restore(id d)----------> SupersededIdentity
Active(n)                  --rotate----------------> Active(n+1), watermark >= n+1, d(n) superseded
Active(n)                  --revoke----------------> Revoked(n), key cleared
Revoked(n)                 --restore into it-------> Conflict (metadata exists)
journal present            --binding operations----> Busy until recover()
binding(id, n) vs Active(id, n)   --validate-------> Ok
binding(id, n) vs Active(id, m!=n)--validate-------> StaleSession
binding(id, n) vs Active(other, m)--validate-------> StaleSession
binding(id, n) vs Revoked(id, n)  --validate-------> StaleSession
binding on no metadata           --validate-------> MissingMetadata
```

## 6. Session binding

`SessionBinding { device_id, generation }` is a plain value with a public
constructor and accessors. `session_binding()` loads the active identity and
returns its pair. `validate_session_binding()` refuses while a journal is
pending, returns `StaleSession` when metadata is revoked or the id/generation
does not match, and otherwise verifies that the stored key still agrees with
the metadata.

Enforcement status: **not wired**. Nothing in this crate terminates a
connection, re-authenticates a peer, or consults a binding automatically.
Transport and runtime code would have to persist the binding with the session
and call `validate_session_binding` on use. The lifecycle only provides the
value and the check.

## 7. Identity update primitive

`IdentityUpdate` is a signed record carrying:

- old device id (the signer),
- new public key (the new device id is derived from it),
- new generation,
- caller-chosen nonce,
- expiry as Unix seconds,
- Ed25519 signature by the old key.

The signed message is:

```text
"vecspear-identity-update-v1"
|| old_device_id (32)
|| new_public_key (32)
|| new_generation (u64, big-endian)
|| nonce (u64, big-endian)
|| expires_at (u64, big-endian)
```

`IdentityUpdate::sign` refuses generation 0 and a replacement key equal to the
old key. `verify(&old_public_key)` checks the signer device id, the structural
invariants, the signature and the expiry (wall clock). It does not know the
current identity.

`IdentityLifecycle::verify_identity_update` adds the state checks: no pending
journal, active metadata, the update signer must be the current device
(`SupersededIdentity` otherwise), the new generation must be strictly greater
than the current one (`StaleIdentityUpdate`), then `verify` runs against the
current public key.

Non-claims:

- No delivery protocol, no message format for peers, no application of the
  update, no acknowledgement, no peer notification.
- It is not a remote revocation. A local revoke still only changes local files.
- The nonce is signed but not persisted. Replay is rejected by generation
  monotonicity: an update that was already acted upon targets a generation that
  is no longer newer, and after a rotation its signer is superseded. The nonce
  is a hook for a future protocol with a replay cache.
- Expiry depends on the system clock and is only checked in `verify`.

## 8. Recovery

The journal remains the single rotation lock. Binding operations refuse with
`Busy` while it exists. The round 7 crash windows still recover the same way:

- rollback windows (`BeforeClear`, `BeforeNewSave`, `AfterNewSave`): the old
  identity is restored, history stays absent, and an old binding still
  validates;
- `AfterMetadataCommit`: the rotation is finished, `recover()` writes the
  history, an old binding becomes `StaleSession`, and the watermark refuses an
  older restore.

## 9. Tests and commands

```text
cargo test -p vecspear-identity --locked --offline
cargo clippy -p vecspear-identity --all-targets --locked --offline -- -D warnings
```

Result on Windows 11, Rust 1.99.1: 124 tests passed, 0 failed (20 library, 25
`keystore`, 14 `lifecycle`, 16 `keystore_encrypted`, 14 `keystore_security`, 35
`lifecycle_store`), clippy clean with `-D warnings`.

New `lifecycle_store` tests:

- `history_is_not_part_of_a_backup`
- `restore_below_history_watermark_is_rejected`
- `restore_of_a_superseded_identity_is_rejected`
- `missing_history_keeps_restore_compatible_then_initializes`
- `corrupt_history_is_typed_and_fails_closed`
- `session_binding_is_stale_after_rotation`
- `session_binding_is_stale_after_revoke`
- `session_binding_from_another_identity_is_stale`
- `identity_update_verifies_against_current_identity`
- `identity_update_rejects_wrong_signer`
- `identity_update_rejects_expired`
- `identity_update_replay_after_rotation_is_rejected`
- `identity_update_with_older_generation_is_rejected`
- `identity_update_sign_rejects_zero_generation_and_same_key`
- `crash_after_metadata_commit_recovery_writes_history_and_stales_session`
- `crash_rollback_keeps_history_empty_and_session_valid`
- `concurrent_rotation_writes_history_once`
- `concurrent_restores_serialize_on_the_key_slot`

The 17 round 7 tests in `lifecycle_store.rs` are unchanged and still pass.

## 10. Limitations

- The history is public and unauthenticated. A local attacker, or anything
  running as the user, can lower or delete it. It only protects against
  accidents: restoring an old backup, a stale disk image, a copied directory.
- A missing history file is treated as empty for compatibility, so deleting it
  disables the watermark until the next rotation or restore.
- The watermark does not distinguish lineages. A different identity at the
  same or higher generation can still be restored into an empty target.
- A crash between the restore history write and the metadata write leaves the
  watermark ahead; later restores fail closed until a rotation raises the
  identity past it.
- The superseded list is bounded to 64 newest entries. Older entries rely on
  the generation watermark.
- Local revocation is not a history tombstone. A pre-revocation backup can
  still be restored into a different empty directory; in the original
  directory the Revoked metadata refuses it.
- Check-then-act windows remain between `ensure_no_journal` and manual edits of
  the directory, as in round 7. Restore and rotation do not race with each
  other because rotation requires metadata and restore only writes history
  when metadata is absent.
- Session bindings are not enforced anywhere, and identity updates are not
  delivered or applied. Both are primitives for later runtime work.

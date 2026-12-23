# Identity key security: round 6 audit

Status: audit + black-box tests. Date: 2026-12-23.
Scope: `vecspear-identity` (`DeviceKey`, `MemoryKeyStore`, `FileKeyStore`,
`KeyStoreError`), and the runtime/transport code that consumes the identity.

Snapshot caveat: `crates/vecspear-identity/src/keystore.rs` is being changed in
parallel in round 6. Line numbers below refer to the tree as read at the start
of the round and can shift after integration. The tests added here deliberately
avoid pinning file-format internals, symlink behavior and permission behavior.

## 1. Summary

The Ed25519 seed is handled with good hygiene in the places that are easy to
get wrong: `DeviceKey` has no `Clone`, `Display` or serde surface, its `Debug`
is redacted, the memory store zeroizes on clear and drop, file reads are
bounded, and the key-file error type carries no secret. The remaining risk is
not a formatting bug. It is the storage model: `FileKeyStore` keeps the seed in
plaintext and relies entirely on filesystem permissions. There is also no
parent-directory durability, no permission or ownership validation on load, and
no secure-deletion guarantee.

## 2. Encryption-at-rest boundary

This is the important boundary, stated explicitly:

- `FileKeyStore` is **not encrypted storage**. It writes a 6-byte header
  (`VSPK` + version) followed by the raw 32-byte Ed25519 seed
  (`crates/vecspear-identity/src/keystore.rs:23-36`,
  `crates/vecspear-identity/src/keystore.rs:248-259`).
- Confidentiality depends only on filesystem permissions/ACL: mode `0600` at
  creation on Unix (`keystore.rs:274-278`), inherited directory ACL on Windows
  and other platforms (`keystore.rs:204-206`). There is no key derivation, no
  passphrase wrapping, no DPAPI/Keychain/libsecret call, and no MAC.
- Any user or process that can read the file can impersonate the device. Any
  user or process that can write the file can substitute an identity.
- OS vaults (DPAPI, Keychain, libsecret, Credential Manager) are future
  `KeyStore` adapters, not part of this round (ADR 0015,
  `docs/adr/0015-key-storage-abstraction.md:48-60`).
- `MemoryKeyStore` is process-local and is not a persistence mechanism; its
  protection is process memory isolation only
  (`keystore.rs:112-118`).

Compensating controls, in order of value: full-disk encryption (BitLocker,
LUKS, FileVault), a user-private directory, tight ACLs, and a future OS vault.
None of these are enforced by the library today.

## 3. Findings by severity

Severity reflects residual risk in this workspace, not exploitability over the
network. No remote attack path was found.

### High

**H-1. Plaintext seed at rest (accepted baseline, not encrypted).**
`FileKeyStore::save` copies the exported seed into the payload and writes it
unchanged (`keystore.rs:248-259`). The only confidentiality control is the Unix
creation mode (`keystore.rs:274-278`); Windows gets whatever ACL the directory
has (`keystore.rs:204-206`). Backups, snapshots, swap, hibernation files and
disk images contain the same plaintext. This is a documented decision
(ADR 0015:64-80, `docs/security-model.md:190-195`,
`docs/proposals/phase2-identity-key-storage.md:144-156`), so it is accepted,
but it is still the highest residual risk in the identity subsystem.

### Medium

**M-1. No parent-directory durability for create or delete.**
`write_new` calls `file.sync_all()` (`keystore.rs:287`) but never fsyncs the
parent directory. After `save` returns `Ok`, a crash can still lose the
directory entry. The next `load_or_create_identity` then sees `Ok(None)` and
silently generates a new identity (`keystore.rs:353-363`). `clear`
(`keystore.rs:261-267`) has the same gap in reverse: a deleted file can
reappear after a crash. The best-effort cleanup of a partial file
(`keystore.rs:289-295`) is also unsynced.

**M-2. Load follows links and accepts any file type; no owner/mode check;
path is fully caller-controlled.**
`File::open(&self.path)` (`keystore.rs:236`) follows symlinks and Windows
reparse points, and does not reject FIFOs, devices or files owned by another
user. There is no check that the file is a regular file, owned by the current
user, or mode `0600`. A symlink at the key path can feed an attacker-chosen
seed into the runtime, and a FIFO can block startup. `clear` deletes whatever
the path names without inspecting it (`keystore.rs:261-267`), so a
caller-supplied untrusted path means arbitrary file deletion. `save` is
better: `create_new` refuses an existing entry, including a symlink
(`keystore.rs:272-285`). `FileKeyStore::new` accepts any path without
normalization (`keystore.rs:217-219`); callers must pass a trusted path.

**M-3. Windows ACL is inherited, never tightened or verified.**
The `0600` mode is `#[cfg(unix)]` only (`keystore.rs:274-278`). On Windows the
key file inherits the directory DACL. If the file lands in a shared, synced or
otherwise permissive directory, other users or processes can read the seed. An
existing file with loose permissions is also accepted silently on load. ADR
0015 already records this limitation
(`docs/adr/0015-key-storage-abstraction.md:68-71`).

**M-4. Deletion and rotation are logical, not cryptographic, and not atomic.**
`clear` is `remove_file` only (`keystore.rs:261-267`). It does not overwrite
the seed. SSD wear leveling, journaling filesystems, snapshots, Windows Volume
Shadow Copies/USN journal and backups can retain it. Rotation is `clear` then
create (`keystore.rs:353-363`): a crash in between loses the identity, and a
concurrent process can create a new identity in the gap. Restoring an old file
resurrects the old identity: there is no generation counter or tombstone.

### Low

**L-1. Entropy source is ThreadRng, which is a CSPRNG but not fork-safe.**
`DeviceKey::generate` uses `rand::rng()` (`crates/vecspear-identity/src/lib.rs:159-167`).
In rand 0.9.5 that is `ThreadRng`: ChaCha12, OS-seeded, periodically reseeded
(`rand 0.9.5 src/rngs/thread.rs:48-96`). It is cryptographically secure, but
rand documents that it is not reseeded automatically after `fork`
(`thread.rs:73-85`), so a child process can repeat the parent's stream. Its
state is not zeroized on exit (`thread.rs:63-65`), and initialization panics if
OS entropy is unavailable (`thread.rs:121-125`). Windows has no `fork`, so the
fork risk is Unix-only.

**L-2. Seed copies outside the zeroization guarantee.**
`from_seed` copies the caller's seed into the key and leaves the caller's
buffer untouched (`lib.rs:169-174`). `export_seed` returns a bare `[u8; 32]`
copy (`lib.rs:191-197`); `SigningKey::to_bytes` in ed25519-dalek 3.0.0 returns
`SecretKey = [u8; 32]` by value, so every export is another copy. Callers must
zeroize manually, and some test callers do not. On a read error,
`FileKeyStore::load` returns through `?` before `buf.zeroize()`
(`keystore.rs:241-245`), so a partially filled stack buffer can retain seed
bytes. The key itself is covered: ed25519-dalek zeroizes `SigningKey` on drop
when the `zeroize` feature is enabled (ed25519-dalek 3.0.0
`src/signing.rs:718-726`), and the workspace enables it (`Cargo.toml:31`).
`MemoryKeyStore` copies are zeroized (`keystore.rs:146-149`,
`keystore.rs:160-163`, `keystore.rs:166-185`).

**L-3. Zeroization silently depends on a dependency feature.**
`DeviceKey`'s "inner key zeroizes itself on drop" claim (`lib.rs:151-157`) is
true only because ed25519-dalek's `zeroize` feature is on (`Cargo.toml:31`).
If a future manifest change drops that feature, the `Drop` impl disappears
without a compile error and seeds stop being zeroized. No black-box test can
observe this.

**L-4. No integrity or authenticity on the key file.**
Magic, version and exact length are checked (`keystore.rs:317-346`), but there
is no MAC. A valid-looking file with a substituted seed is accepted. An
attacker with write access could read the real seed anyway, so this is not a
separate compromise, but it means corruption and tampering are not
distinguished and a rollback to an older seed is undetectable.

**L-5. Existing file permissions are not repaired or reported.**
A key file created elsewhere, restored from backup with mode `0644`, or owned
by another user loads without a warning. This combines with M-2 and M-3.

### Informational / positive controls

- `DeviceKey` `Debug` is redacted (`lib.rs:200-204`); it has no `Display`,
  `Clone` or serde impl (rule list at `docs/security-model.md:236-243`).
- `MemoryKeyStore` `Debug` is redacted (`keystore.rs:135-139`);
  `FileKeyStore` derives `Debug` over its path only (`keystore.rs:210-213`).
- `KeyStoreError` carries a path, an I/O cause, lengths and versions, never
  seed bytes (`keystore.rs:39-86`).
- Serde exists only on public material: `DeviceId`
  (`lib.rs:97-132`), `DevicePublicKey` (`lib.rs:249-290`) and
  `SignatureBytes` (`lib.rs:314-341`). `DeviceKey` has none.
- Save buffers are zeroized (`keystore.rs:248-259`), the load buffer on the
  success path (`keystore.rs:241-245`), and the parse seed
  (`keystore.rs:341-345`).
- `MemoryKeyStore` handles a poisoned mutex without panicking, and its `Drop`
  recovers the poisoned guard and zeroizes (`keystore.rs:141-185`).
- Reads are bounded to 39 bytes, so a huge or special file cannot exhaust
  memory (`keystore.rs:300-311`).
- Runtime/transport debug surfaces print device ids only:
  `Node` (`crates/vecspear-runtime/src/lib.rs:200-208`),
  `QuicTransport` (`crates/vecspear-transport/src/transport.rs:296-303`),
  `PeerConnection` (`crates/vecspear-transport/src/session.rs:274-282`).
  `NodeConfig` derives `Debug` but `DeviceKey` redacts
  (`crates/vecspear-runtime/src/lib.rs:32-61`).

## 4. Where the runtime consumes the identity

- `NodeConfig::identity: DeviceKey`
  (`crates/vecspear-runtime/src/lib.rs:41`); `Node::bind` signs the pairing
  ticket with it (`lib.rs:284-297`).
- `Node::connect` and `Node::accept` move the identity into `QuicTransport`
  (`lib.rs:413-418`, `lib.rs:474-479`), which stores it
  (`crates/vecspear-transport/src/transport.rs:284-294`) and uses it for the
  VecSpear identity handshake (`crates/vecspear-transport/src/session.rs:150-175`).
- The TLS certificate/key is a separate ephemeral identity
  (`crates/vecspear-transport/src/tls.rs:23-42`, `tls.rs:68-80`); its `Debug`
  is redacted (`tls.rs:29-33`).
- No production binary wires `FileKeyStore` yet. The example generates a fresh
  ephemeral key per run (`examples/two-peers/src/main.rs:779`), and the runtime
  persistence test uses `MemoryKeyStore`
  (`crates/vecspear-runtime/tests/identity_persistence.rs:15`,
  `:26-33`). The plaintext-file risk is therefore latent until a desktop
  binary starts using it, but the adapter is already the documented baseline.

## 5. Backup, restore and deletion semantics

- **Backup**: there is no built-in backup. Any copy of the key file, a disk
  image, a snapshot or a cloud-synced directory is a full identity copy. File
  copies do not necessarily preserve `0600`; a restored file can be world
  readable.
- **Restore**: `load` accepts any valid record. There is no generation counter,
  revocation list or binding to the current device state. Restoring a backup
  after rotation brings the old `DeviceId` back, and peers that saw the old key
  before will accept it again. Restoring requires deleting or moving the
  current file first because `save` never overwrites.
- **Deletion**: `clear` removes the directory entry and is idempotent
  (`keystore.rs:261-267`, `keystore.rs:100-109`). It is not secure erase. On
  SSDs, journaling filesystems, snapshots or backups the bytes can survive.
  There is no fsync of the parent directory, so even the logical deletion is not
  crash-durable. A key already loaded in another process stays usable until
  that process exits. The next `load_or_create_identity` creates a new
  identity, and old signatures remain valid under the old public key.
- **Rotation**: explicit and destructive: back up out of band if desired,
  `clear()`, then `load_or_create_identity()`. Peers must treat the new
  `DeviceId` as a new device. There is no revocation API.
- **Atomic replacement**: saves are create-new only, with no rename and no
  temporary file (`keystore.rs:270-298`). That is good for the no-overwrite
  invariant, but it means rotation cannot be atomic: there is a window with no
  identity file, and a partial write is only cleaned up best-effort
  (`keystore.rs:289-295`). If cleanup fails, the corrupt file stays and every
  future load fails closed until an operator removes it.

## 6. Symlink, path traversal and TOCTOU residual

- `load` follows a symlink or reparse point at the final path component
  (`keystore.rs:236`). `save` does not follow one for creation because
  `create_new` fails if any entry exists (`keystore.rs:272-285`). `clear`
  removes the link itself, not its target (`keystore.rs:261-267`).
- A check-then-open fix (`symlink_metadata` before `File::open`) still has a
  TOCTOU race: an attacker who can write the parent directory can swap the
  entry between check and open. The race-free design is to open with
  `O_NOFOLLOW` on Unix (or `FILE_FLAG_OPEN_REPARSE_POINT` plus a reparse-tag
  check on Windows), then validate the opened handle (`fstat`: regular file,
  owner, mode; on Windows the security descriptor), and never re-open by path.
- Parent-directory trust is the real boundary. If the directory is
  user-private, the race is not reachable by other users. If it is shared or
  world-writable, no final-component check is sufficient.
- Path traversal: the library does not constrain `path`
  (`keystore.rs:217-219`). A CLI that passes user input directly would let the
  user point `clear` at an arbitrary file. Callers must resolve a fixed
  application-owned path.

## 7. Recommendations

Ordered by value per unit of change:

1. **Document the boundary where users see it.** State in README/security
   docs that the file stores the seed in plaintext, that backups are
   credentials, and that deletion is not secure erase. Most of this exists in
   ADR 0015 and the security model; make it visible next to the desktop key
   path when one is introduced.
2. **Harden the Unix open path.** If not already done in round 6: open with
   `O_NOFOLLOW`, `fstat` the handle, require a regular file owned by the
   effective user, and require `mode & 0o077 == 0`. Check the parent directory
   is owned by the user and not group/other writable. Reject, do not silently
   `chmod`, unless an explicit repair option exists.
3. **Handle Windows explicitly.** Either verify the DACL on the opened handle
   (owner + only intended principals) or clearly document that security depends
   on placing the file in `%LOCALAPPDATA%` with the default user ACL. A DPAPI
   adapter is the real fix when dependencies are available.
4. **Fsync the parent directory** after create and remove on Unix. On Windows,
   use a native directory flush or document the residual crash window. This
   prevents silent identity replacement after a crash.
5. **Reduce secret copies.** Return `Zeroizing<[u8; 32]>` from `export_seed`
   (or replace it with a callback/scoped API), wrap the load buffer in
   `Zeroizing`, and zeroize it on the error path too. Keep `DeviceKey`
   non-`Clone`.
6. **Use direct OS entropy for identity generation.** `OsRng` avoids the
   ThreadRng fork caveat; in rand 0.9 it is fallible
   (`rand_core 0.9.5 src/os.rs:47-83`), so either return a typed error or
   document the panic. At minimum, reseed after `fork` on Unix.
7. **Keep the vault adapter on the roadmap.** The `KeyStore` trait is the right
   seam; DPAPI/Keychain/libsecret is the only way to move from "permissions"
   to "encrypted at rest". Do not add a custom passphrase KDF in the meantime.
8. **Treat backup/restore as a documented operational risk.** Advise rotating
   (clear + recreate) if a backup may have leaked, and explain that restoring a
   backup resurrects the old identity because there is no revocation list.
9. **Do not over-test the moving parts.** Symlink and permission behavior is
   being changed in round 6; pin it only after integration, on both platforms.

## 8. Tests added

`crates/vecspear-identity/tests/keystore_security.rs` (black-box, public API
only, tolerant of file-format changes):

- `debug_redacts_known_seed`: `DeviceKey` and a populated `MemoryKeyStore`
  never print the known seed as hex, decimal array, or decimal byte token.
- `corrupt_file_errors_do_not_echo_seed`: a valid key file with a known seed is
  corrupted in the header; `Display`, `Debug` and the full error source chain
  never contain the seed representation.
- `file_store_debug_does_not_echo_seed`: `FileKeyStore` `Debug` is clean even
  with a key on disk.
- `memory_clear_forgets_identity`: `clear` makes a later `load` return `None`
  and is idempotent.
- `export_seed_returns_an_independent_copy`: overwriting the returned array
  changes nothing in the key; it still produces the same `DeviceId` and valid
  signatures.

Execution status: the file was compiled standalone with `rustc --test` against
an existing cached rlib, and was **not executed**. Round 6 has a parallel
editor in `keystore.rs`, so the Lead should run `cargo test -p vecspear-identity`
after integration. No test result is claimed here.

## 9. Remaining unverified

- Actual test execution after integration (only a standalone compile was done).
- Memory zeroization: not observable by black-box tests; the `SigningKey`
  drop claim was verified by reading ed25519-dalek 3.0.0 source, not at runtime.
- Symlink, reparse-point and permission behavior: intentionally not pinned
  while round 6 changes it.
- Windows ACL effectiveness on real machines; no ACL inspection or hardening
  was implemented.
- Crash consistency of create/delete; no power-loss or filesystem-fault test.
- Secure deletion on SSD, journaling filesystems, snapshots or backups; this is
  a guarantee the implementation cannot make and does not claim.
- Entropy quality of the OS CSPRNG; assumed from platform and rand
  documentation, not statistically tested.
- Production wiring of `FileKeyStore`: no runtime binary uses it yet.

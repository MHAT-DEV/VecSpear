# Storage hardening, round 10: Windows DACLs and sidecar integrity

Status: implemented in `crates/vecspear-identity` (Windows paths only).

## Scope

This round hardens the Windows key stores, not the file format of the
encrypted identity record (that stays the 100-byte v2 AES-256-GCM record from
round 9):

- the identity file gets an owner-only, protected Windows DACL;
- the DPAPI wrapped-key sidecar gets the same DACL;
- a DACL that is no longer owner-only is repaired and re-verified before use;
- the sidecar is wrapped in a versioned envelope with a magic and an explicit
  length bound;
- `clear` semantics for the sidecar are documented and tested.

No crate was added. `dpapi.rs` stays the only module with `unsafe` code.

## DACL design

Windows files inherit their DACL from the parent directory. A key file under
`%TEMP%`, or under any directory that grants `Users` or `Everyone` access, was
readable by other local users. That inheritance is now removed for key files.

### Setting (on creation)

`write_new_file` creates the file with `create_new`, then, before writing any
secret, calls `dpapi::restrict_to_current_user(path)`:

1. `OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY)` +
   `GetTokenInformation(TokenUser)` obtains the current user SID.
2. One `EXPLICIT_ACCESS_W` entry: `GRANT_ACCESS`, `GENERIC_ALL`,
   `NO_INHERITANCE`, trustee `TRUSTEE_IS_SID` / `TRUSTEE_IS_USER` with that SID.
3. `SetEntriesInAclW` builds a fresh single-ACE ACL.
4. `SetNamedSecurityInfoW(path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION |
   PROTECTED_DACL_SECURITY_INFORMATION, ...)` installs it. The protected flag
   is what removes inheritance; the DACL has exactly one ACE.

The DACL is then read back with `verify_owner_only` on the open handle
(`GetSecurityInfo`) before the payload is written. A file whose DACL cannot be
set or verified is removed and the write fails with a typed
`KeyStoreError::Io`. No secret is ever written to a file whose DACL was not
proven owner-only.

### Verifying (on read)

Every load of the identity file (`FileKeyStore::load`,
`EncryptedFileKeyStore::load`) and every unwrap of the sidecar
(`WindowsDpapiKeyProvider::read_wrapped_key`) calls
`dpapi::ensure_owner_only(&file, &path)` on the already-open handle:

- `GetSecurityInfo(handle, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, ...)`
  reads the DACL of the exact file object that will be read, not a path that
  could be swapped;
- `GetSecurityDescriptorControl` requires `SE_DACL_PRESENT` and
  `SE_DACL_PROTECTED`;
- a null DACL is rejected (it grants everyone full access);
- `GetAclInformation(AclSizeInformation)` requires exactly one ACE;
- `GetAce(0)` requires an `ACCESS_ALLOWED_ACE_TYPE` entry, not inherit-only and
  not inherited;
- the ACE SID must equal the current user SID (byte-for-byte, via
  `GetLengthSid`).

### Repair policy

Policy: **repair, then verify** (not reject). If the read-back check fails,
`ensure_owner_only` replaces the DACL with a protected owner-only one and
verifies again. It returns `Ok` only after the second check passes.

Why repair instead of reject:

- an existing identity created before this round has an inherited DACL;
  rejecting it would make the identity unreadable with no in-product way to
  recover it;
- copying a key file with Explorer gives the copy a fresh inherited DACL;
- repair can only tighten, never loosen.

The downside is that tampering with the DACL is not reported once repair
succeeds. It is still not silent in the failure case: a failed repair is a
typed error, never ignored.

### Trustee selection

The trustee is the SID of the user the current process runs as (from its
access token), not a localized account name such as `Users` or
`Administrators`. Using a SID avoids localization and account-rename issues.
The ACE grants that SID `GENERIC_ALL`, so the owner keeps full use of the file;
other principals get nothing. The owner of a file created by this process is
normally that same SID. The check verifies the ACE trustee, not the owner
field: an owner can regain `WRITE_DAC` anyway, so a different owner with no
DACL access is not a weaker guarantee than the DACL itself.

## Error mapping

All DACL failures are `std::io::Error` values, never a silent success:

- policy violation (not protected, null DACL, ACE count, wrong trustee):
  `ErrorKind::PermissionDenied` with a message describing the violation;
- Win32 API failure: `io::Error::from_raw_os_error(code)` keeps the code.

In the stores these become:

- identity file: `KeyStoreError::Io { path, source }`;
- sidecar: `KeyProviderError::Io { path, source }` and then
  `KeyStoreError::Io { path, source }`.

`KeyStoreError::is_corruption` is false for them: a permission problem is not
corrupt data. A DPAPI unwrap failure keeps its existing classification
(`Denied` for `PermissionDenied`, otherwise `Unavailable`).

## Sidecar lifecycle

`clear` **keeps** the sidecar. This is deliberate:

- The sidecar contains a DPAPI-wrapped data key, no plaintext seed. Alone it
  cannot reconstruct an identity.
- It is what makes a backup of the identity file decryptable. Deleting it on
  `clear` would destroy the ability to recover the identity from a backup.
- The identity is removed first and the sidecar is never touched, so no
  partial failure can destroy both halves. A failure to remove the identity
  leaves it in place; a failure to remove the sidecar cannot happen because it
  is not removed.
- `clear` followed by `load_or_create_identity` reuses the same data key and
  creates a **new** identity. That is tested.

A full reset is: `clear`, then remove `<identity>.keywrap` manually, while no
identity file exists. The docs on `EncryptedFileKeyStore` say this.

## Sidecar envelope

Format (all integer fields are big-endian):

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | magic `VSKW` |
| 4 | 2 | version, big-endian `u16` (1) |
| 6 | 4 | payload length, big-endian `u32` |
| 10 | n | DPAPI-wrapped data key blob |

- `n` must equal the declared length, be non-zero and be at most
  `WRAPPED_KEY_LIMIT` (4096 bytes). The read is bounded to
  `10 + 4096 + 1` bytes so an oversized sidecar is detected, not truncated.
- The data key is still only stored DPAPI-protected; the envelope adds
  framing, not a second encryption layer.
- A pre-envelope sidecar is a bare DPAPI blob. It is still accepted on read
  (DPAPI authenticates it itself; rejecting it would orphan an existing
  identity) but never written. New writes always use the envelope.
- A malformed envelope is `KeyProviderError::Corrupt`; a bad DPAPI blob is
  classified by DPAPI's error. Neither ever rewrites the sidecar.

## Tests added

Windows API level (`dpapi.rs` unit tests):

- `restricted_file_reads_back_as_owner_only_and_protected`: after
  `restrict_to_current_user`, an independent `GetNamedSecurityInfoW` read-back
  shows `SE_DACL_PROTECTED`, exactly one ACE, and that ACE's SID equals the
  current user SID.
- `loosened_dacl_is_repaired_and_verified`: the DACL is removed (null DACL,
  unprotected); `verify_owner_only` rejects it; `ensure_owner_only` repairs it;
  read-back shows protected, one ACE, current user SID.

Store level (`keystore.rs` unit test):

- `created_identity_and_sidecar_are_owner_only`: an identity created through
  `EncryptedFileKeyStore` + `WindowsDpapiKeyProvider` leaves both the identity
  file and the sidecar with a verified owner-only DACL.

Integration (`tests/keystore_encrypted.rs`):

- sidecar starts with `VSKW`, version 1, and its declared length matches;
- concurrent DPAPI creation leaves one valid envelope;
- `clear` keeps the sidecar, the same data key stays usable, and a later
  create makes a new identity with that key;
- a legacy bare DPAPI sidecar still unwraps and is not rewritten;
- malformed envelopes (unknown version, zero length, oversized length,
  truncated payload, trailing byte) fail as `Corrupt` and are not rewritten.

Existing tests for missing/corrupt sidecar fail-closed behavior, concurrent
creation, and clear semantics were extended rather than duplicated.

## Exact verification

```
cargo test -p vecspear-identity --locked --offline
  unittests src\lib.rs                 23 passed; 0 failed
  tests\keystore.rs                   25 passed; 0 failed
  tests\keystore_encrypted.rs          16 passed; 0 failed
  tests\keystore_security.rs           16 passed; 0 failed
  tests\lifecycle.rs                  14 passed; 0 failed
  tests\lifecycle_store.rs            35 passed; 0 failed
  (129 passed, 0 failed)

cargo clippy -p vecspear-identity --all-targets --locked --offline -- -D warnings
  Finished, no warnings

cargo fmt --all -- --check
  exit 1, but only for files outside this task that another agent is editing:
  crates/vecspear-runtime/src/lib.rs,
  crates/vecspear-runtime/tests/identity_session.rs,
  crates/vecspear-transport/src/session.rs
  (dpapi.rs, keystore.rs and keystore_encrypted.rs are rustfmt-clean)
```

## Residual limits

- **Same-user malware can still read the key.** DPAPI is scoped to the
  logged-in user; the DACL only stops *other* users. Malware running as the
  same user, or an administrator/SYSTEM account that can take ownership,
  bypasses the DACL. This is defense in depth, not a boundary against the
  user's own session.
- **No cross-user test.** The test session has one user. The DACL is verified
  structurally (protected, one ACE, SID equality) instead of by trying to read
  as another user.
- **TOCTOU.** The DACL is verified on an open handle, but repair is path-based
  (`SetNamedSecurityInfoW`). A path swapped between the two could make repair
  target another file; the second handle-based verify then fails closed. This
  matches the round-6 documented path-policy residual.
- **Filesystems without ACL support** (FAT/exFAT, some network shares) now
  fail with a typed I/O error instead of storing the key with inherited
  permissions. That is intentional fail-closed behavior, but it is a
  compatibility limit.
- **Legacy sidecar acceptance.** A bare DPAPI blob is still readable. It is
  authenticated by DPAPI, but it does not get the envelope's framing checks.
- **Linux/macOS/Android adapters are still specified only.**
  `EncryptedFileKeyStore::platform` returns `KeyProviderUnavailable` off
  Windows; there is no plaintext fallback.
- **No secure erase.** `clear` removes the directory entry; the medium may
  retain the bytes.

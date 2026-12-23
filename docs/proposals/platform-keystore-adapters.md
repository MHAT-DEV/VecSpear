# Platform key-store adapters: architecture review and specification

- Status: specified only. No platform adapter is implemented.
- Date: 2026-12-23.
- Related: ADR 0015 (key storage), `docs/proposals/phase2-identity-key-storage.md`,
  `crates/vecspear-identity/src/keystore.rs`, `docs/security-model.md`,
  `docs/architecture.md`, `docs/guides/developer.md`.

## 1. Scope and non-claims

This document reviews the current `KeyStore` boundary and specifies what a
platform-vault adapter must do before one is written. It is a design document:
the only change in this round is this file.

Non-claims, stated once and repeated where it matters:

- **No platform dependency is added in this round.** No Windows, Apple,
  Android or Linux vault crate, FFI binding or build script is introduced.
- **Nothing here is implemented or tested on those platforms.** This host is
  Windows 11, but no Windows vault API was called. There is no macOS, Android
  or Linux vault evidence.
- The version 1 file format and the `DeviceKey` identity model do not change.
- No cargo build, test or clippy run is claimed for this document.

The repository currently has exactly two `KeyStore` implementations:
`MemoryKeyStore` and `FileKeyStore` in `crates/vecspear-identity/src/keystore.rs`.

## 2. Review of the `KeyStore` boundary

### 2.1 Shape and object safety: what holds

```rust
pub trait KeyStore: Send + Sync {
    fn load(&self) -> Result<Option<DeviceKey>, KeyStoreError>;
    fn save(&self, key: &DeviceKey) -> Result<(), KeyStoreError>;
    fn clear(&self) -> Result<(), KeyStoreError>;
}
```

- Object-safe: three methods, all `&self`, no generic parameters, no `Self`
  return type. `&dyn KeyStore` works, and `load_or_create_identity` already uses
  it.
- `Send + Sync` as a supertrait is the right thread-safety contract for a
  shared startup resource.
- Three operations are the right minimum: read, create-only write, delete.
  There is no list, rename or overwrite, so an adapter has little room to
  invent semantics.
- The contract is documented on the trait: `load` returns `Ok(None)` only when
  nothing is stored; `save` never overwrites; `clear` is idempotent. That
  contract is what makes `load_or_create_identity` fail closed.
- No async methods. This is deliberate and correct for the near term: a
  platform vault call is blocking, may prompt the user, and is not a hot path.
  Keeping the trait sync preserves object safety and lets every adapter be
  called from a startup thread.

What does not hold yet:

- The trait has no `Clone`, `Debug` or `Default` bound. That is fine.
- Adding a required method later would break every implementor. New
  capabilities should be a separate extension trait with default methods, not
  new required methods on `KeyStore`.

### 2.2 Platform independence

The trait itself is platform-independent. Two details leak the file adapter's
shape:

1. `KeyStoreError::Io { path: PathBuf, source: std::io::Error }` is
   file-specific. A Keychain, Secret Service or Android Keystore adapter has no
   meaningful path. It would either fabricate one or add a parallel variant.
2. `FileKeyStore::path()` and the `Debug` derive expose a filesystem path.
   Paths are not secrets, but they are not universal either.

Recommendation: before the first vault adapter, add backend-shaped variants
(the exact names are an API decision; see 2.3) and treat `Io` as the file
adapter's variant. This is a pre-1.0 API change and is acceptable if documented.

### 2.3 Typed and actionable errors

The current error enum is a good start:

| Variant | Actionable meaning |
| --- | --- |
| `Io { path, source }` | OS-level failure for the file adapter |
| `AlreadyExists` | create-only conflict; caller reloads the winner |
| `BadMagic`, `UnsupportedVersion`, `Truncated`, `Oversized` | corrupt or incompatible payload; fail closed |
| `LockPoisoned` | process bug; in-memory adapter only |
| `IdentityVanished` | reload after a lost race found nothing |

Gaps for vault adapters:

| Missing distinction | Why it matters |
| --- | --- |
| access denied vs. item missing | "give up" vs. "create a new identity" are opposite actions |
| vault locked / user authentication required | caller may retry after unlock; must not regenerate |
| backend unavailable (no D-Bus, no profile, service down) | caller may fall back explicitly; must not look like corruption |
| key invalidated by platform policy | must never regenerate silently; needs its own variant |
| decrypt/authentication failure | corruption, not "empty" |

A concrete minimum set to specify before implementation:
`AccessDenied`, `Locked`, `Unavailable { backend }`, `Invalidated`, and a
`Corrupt { backend, reason }` for opaque decrypt failures. Each should carry a
non-secret backend name and an OS error code or status. No variant may carry
seed bytes, derived key bytes or a secret-bearing platform blob.

The error enum must remain `Debug`-printable without secrets. Today no variant
holds secret material; adapters must keep it that way.

### 2.4 Secret copies and zeroization

Current flow:

- `load` returns an owned `DeviceKey`. Constructing it copies the seed into a
  `SigningKey`; the caller owns the only in-process handle. `DeviceKey` is not
  `Clone`, and each load creates a fresh instance. There is no cache, which is
  the right exposure trade-off; `reload_winner` can construct and drop up to 50
  keys in the truncated-file case, and each drop zeroizes.
- `save(&DeviceKey)` forces the adapter to copy the seed out, because the
  adapter cannot reach the inner `SigningKey`. `export_seed` returns a plain
  `[u8; 32]`; zeroization is by caller discipline only.
- `FileKeyStore::save` copies the seed into a payload buffer and zeroizes both.
  `parse_key_file` copies from the read buffer into a local seed and zeroizes
  both (the caller zeroizes the read buffer). `MemoryKeyStore` zeroizes its
  local copy and the stored seed on clear/drop.

Assessment: no unnecessary long-lived clone exists, but zeroization is
conventional, not type-enforced. A missed `zeroize` on one error path would be
silent.

Recommendation: make cleanup structural. Options, in order of preference:

1. Change `export_seed` to return `zeroize::Zeroizing<[u8; 32]>` (pre-1.0 API
   change). Callers can no longer forget.
2. Or add a crate-private `Seed` wrapper implementing `Zeroize + Drop` and use
   it in adapters.
3. Keep the current signature but require every adapter to use a guard and a
   test that scans `Debug`/error output for a sentinel seed pattern.

`DeviceKey::from_seed` also copies the caller's seed into the signing key; the
caller remains responsible for its buffer. Document that at each call site.

### 2.5 Blocking and async boundary

- The trait is synchronous. `keystore.rs` module docs and `FileKeyStore` docs
  say file I/O is blocking and startup/shutdown only. ADR 0015 says async
  callers must wrap it in `spawn_blocking`.
- The trait-level docs do not state this. Recommendation: put the blocking
  contract on the trait itself, including "implementations may block on user
  interaction; callers must not invoke this on an async executor thread".
- Guidance for async callers: `tokio::task::spawn_blocking` with an
  `Arc<dyn KeyStore>` (the `&dyn` borrow cannot cross the task boundary
  without a `'static` owner).
- Platform reality: DPAPI and Keychain calls can be slow and Keychain can show
  UI; Secret Service is D-Bus and can time out; Android Keystore can be slow on
  StrongBox. Adapters must state a timeout policy, or explicitly document that
  the platform API has none. A hung vault must not hang node startup forever
  without a documented bound.
- No async trait is recommended. `async fn` in a trait is not dyn-compatible
  without extra machinery, and there is no hot-path need.

### 2.6 Can an OS vault be added without changing identity semantics?

Two cases:

- **Exportable-seed vaults (yes).** Windows DPAPI/Credential Manager, Apple
  Keychain generic passwords, Android Keystore-wrapped AES keys and Linux
  Secret Service can all return the 32-byte seed to the process. They implement
  `load`/`save`/`clear` and `DeviceKey` stays the identity type. `DeviceId`
  derivation, signatures and tickets are untouched.
- **Hardware-backed, non-exportable keys (no).** Android Keystore signing
  keys, Secure Enclave keys and TPM-backed CNG keys never release the private
  key. `load -> DeviceKey` cannot be implemented, and `save(&DeviceKey)` cannot
  import a key that the hardware must generate internally. Section 3 covers
  this.

So the current trait is sufficient for software vaults and insufficient for
hardware vaults. That split is the central architectural finding.

## 3. Architectural constraint: `load -> DeviceKey` requires exportable seed

### 3.1 The constraint

`KeyStore::load` returns `Option<DeviceKey>`, and `DeviceKey` is an Ed25519
`SigningKey` in process memory. The only constructors are `generate` and
`from_seed`, and the only material exit is `export_seed`. Every adapter is
therefore a seed container. `save` takes a `&DeviceKey`, so even creation is
import-shaped: the process must hold the seed first.

### 3.2 Why hardware vaults cannot implement it

| Backend | Key generation | Private key export | Fits `KeyStore`? |
| --- | --- | --- | --- |
| DPAPI / Credential Manager | caller | yes, to the user context | yes |
| Keychain generic password | caller | yes, after access control | yes, if the prompt can be satisfied |
| Keychain `SecKey` / Secure Enclave | platform | no | no |
| Android Keystore AES wrapping key | platform | no, but it decrypts app ciphertext | yes (seed-wrapping) |
| Android Keystore signing key | platform | no | no |
| Linux Secret Service | caller | yes | yes |
| TPM-backed CNG key | platform | no | no |

A second constraint: algorithm support. The identity is Ed25519. The Secure
Enclave signs P-256, and many TPMs and Windows CNG providers do not expose
Ed25519 signing. If a hardware backend can only hold P-256, supporting it means
changing the device identity algorithm or adding a second identity type. That
is an identity-model decision, not an adapter detail. Ed25519 availability on
Android Keystore is version- and provider-dependent and must be verified on the
target matrix; it is not assumed here.

### 3.2.1 The `save` asymmetry

A hardware adapter also breaks `save`'s shape: it would have to generate the
key internally and return a handle, but `save` returns `()`. `load_or_create_identity`
expects to generate a `DeviceKey`, save it and return it. A non-exportable
store needs `create() -> handle` instead. That is a trait-level change, not a
detail an adapter can hide.

### 3.3 Options

**Option A: signer abstraction (recommended long-term).**

```rust
pub trait DeviceSigner: Send + Sync {
    fn public_key(&self) -> DevicePublicKey;
    fn device_id(&self) -> DeviceId { self.public_key().device_id() }
    fn sign(&self, message: &[u8]) -> Result<SignatureBytes, SignerError>;
}
```

`DeviceKey` implements it. A future `IdentityStore` loads/creates
`Arc<dyn DeviceSigner>` instead of `DeviceKey`. Seed-based `KeyStore` becomes
one implementation for exportable backends. Hardware adapters implement the
signer directly and never expose a seed.

Cost: `NodeConfig.identity` is a `DeviceKey` today, and transport authentication
takes the device key. Changing those APIs to a signer handle touches
`vecspear-runtime`, `vecspear-transport` and their tests. That is an
ADR-sized change, not a patch.

**Option B: enum of stored identities.**

`load -> Option<StoredIdentity>` where
`StoredIdentity { Exportable(DeviceKey), Hardware(Arc<dyn DeviceSigner>) }`.
This is Option A with an explicit migration type. Useful during transition,
but every consumer must handle both arms, so it tends to spread a match through
the runtime. Prefer a single signer handle once the trait exists.

**Option C: two parallel traits.**

Keep `KeyStore` unchanged and add `SignerStore` separately. This avoids
breaking existing implementors but creates two sources of truth for "the device
identity". The runtime must choose one at startup, and a policy bug could
produce two identities. Acceptable only as an intermediate step with one
bootstrap function that owns the choice.

**Option D: make `DeviceKey` a façade over a signing backend.**

`DeviceKey` becomes an enum `{ InMemory(SigningKey), External(Arc<dyn DeviceSigner>) }`.
The type name survives, most call sites keep compiling, and `export_seed`
would return `Result` (or `Option`) because an external key cannot export.
This minimizes churn but weakens the current invariant "the seed leaves only
through `export_seed`", because `export_seed` would sometimes fail. It also makes
`DeviceKey::generate`/`from_seed` less meaningful.

### 3.4 Recommendation

Write **ADR 0016: device signer abstraction and hardware-backed key stores**
before implementing any non-exportable adapter. The ADR should:

1. Adopt `DeviceSigner` as the long-term identity contract.
2. Decide the migration path (A directly, or A with B/D as an intermediate).
3. State that seed export is a capability of exportable backends only, and that
   non-exportable identities have no backup: uninstall, factory reset or key
   invalidation means a new `DeviceId` and re-pairing.
4. State the algorithm policy: stay Ed25519-only, or add an algorithm field. Do
   not silently switch to P-256.
5. Keep `KeyStore` for exportable backends until the signer contract lands.

No part of this is implemented in this round.

## 4. Adapter specifications

Preamble for every subsection: **no platform dependency is added, and no
adapter below is implemented or tested.** Each specification describes the
intended design so an implementer can build it and a reviewer can check it.

Common design for all adapters:

- Store the same 38-byte version 1 record as the payload:
  `VSPK` magic, big-endian `u16` version, 32-byte Ed25519 seed. The existing
  parser then validates every backend, and a vault item can be exported to a
  file and back without translation. A backend that stores its own envelope
  (Keychain attributes, Secret Service attributes) stores this record as the
  secret value.
- Split the adapter into a thin platform shim implementing a small private
  `VaultBackend` (read, create, delete) and `KeyStore` policy that maps results
  to `KeyStoreError` and reuses the common parser.
- Blocking only. No async in the adapter. Document any platform timeout.
- Redacted `Debug`. Never derive `Debug` over a struct that holds a secret or a
  platform secret handle.

### 4.1 Windows Credential Manager / DPAPI

**Storage location.** Two viable designs:

- *DPAPI-protected file (recommended first).* `%LOCALAPPDATA%\VecSpear\device.key.dpapi`
  containing `CryptProtectData` output over the 38-byte record. This preserves
  the current create-new file semantics, atomic rename opportunities and the
  existing corruption tests.
- *Credential Manager.* A generic credential with target
  `VecSpear/device-identity/v1` in the user's credential set. Credential Manager
  is a convenience API over per-user protected storage, not a separate hardware
  vault.

**Protection model.** DPAPI user scope encrypts with a master key tied to the
Windows logon (local or domain). Same-user processes can decrypt; it protects
against offline disk theft and other users, not malware running as the user.
Machine scope (`CRYPTPROTECT_LOCAL_MACHINE`) would let any user on the machine
decrypt and should not be used. Without a TPM-backed protection provider this
is software protection, not hardware. An administrator password reset without
the old password can destroy the master key and therefore the identity; that
risk must be documented.

**API surface.** `CryptProtectData` / `CryptUnprotectData` with
`CRYPTPROTECT_UI_FORBIDDEN` (never prompt), optional app entropy; or
`CredReadW` / `CredWriteW` / `CredDeleteW` with `CRED_TYPE_GENERIC` and
`CRED_PERSIST_LOCAL_MACHINE` (avoid `CRED_PERSIST_ENTERPRISE` roaming unless
product decides a roaming identity is wanted). Create-only is native for
`create_new`; Credential Manager's `CredWriteW` overwrites, so it needs a
read-check plus a named mutex or the file-based design above.

**Error mapping.**

| Condition | Signal | Mapping |
| --- | --- | --- |
| Nothing stored | `ERROR_FILE_NOT_FOUND` / `ERROR_NOT_FOUND` | `Ok(None)` |
| Existing item | `ERROR_ALREADY_EXISTS` / credential present | `AlreadyExists` |
| Access denied | `ERROR_ACCESS_DENIED` | `AccessDenied` (new) |
| Cannot decrypt | `ERROR_INVALID_DATA`, DPAPI failure | `Corrupt { .. }` (new) |
| No logon session / profile | `ERROR_NO_SUCH_LOGON_SESSION` | `Unavailable` (new) |
| Wrong magic/version/length | local parser | existing format variants |

**Threading/blocking.** Win32 calls are synchronous and blocking. No UI is
allowed (`CRYPTPROTECT_UI_FORBIDDEN`). Call at startup/shutdown; from async code
use `spawn_blocking`.

**Migration/rollback.** Import: load the v1 file, verify `DeviceId`, save to the
new backend create-only, load again and compare `DeviceId`, only then delete the
file. Rollback: export the vault record back to a file create-only, verify,
then delete the vault item. Migration is an explicit tool, never automatic.
The two stores must never be used as one identity at the same time.

**Testability without the platform.** Unit-test the `KeyStore` policy against a
fake `VaultBackend` on every OS, including the corruption and denial cases.
Windows-only integration tests behind `#[cfg(windows)]` plus an opt-in
environment variable, with a unique target name per test and cleanup on drop.
CI without a vault runs only the fake tests.

**Open questions.** Per-user vs. machine; roaming credentials; DPAPI backup key
loss; whether Credential Manager adds enough over a DPAPI file to justify its
weaker create-only story; Windows Hello/user-presence policy; credential blob
size limits for future formats.

### 4.2 Apple Keychain

**Storage location.** A generic-password item with service
`com.vecspear.identity` and account `device-identity-v1`; on macOS in the login
keychain, on iOS in the app's keychain. The secret data is the 38-byte v1
record. A non-exportable design would use a `SecKey` instead (see 3.2) and is
out of scope for this adapter.

**Protection model.** Keychain encryption with per-item access control. Use
`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` for background startup, or
`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` for stricter policy that fails
when the device is locked. `ThisDeviceOnly` prevents backup/restore to another
device; `kSecAttrSynchronizable = false` prevents iCloud Keychain sync (a
synced device identity would make two devices appear as one). Access groups are
bound to the code-signing team; a mismatched signature yields an error or a
user prompt.

**API surface.** `SecItemAdd` (create-only; duplicate returns
`errSecDuplicateItem`), `SecItemCopyMatching` (`errSecItemNotFound` means
empty), `SecItemDelete` (idempotent on missing). Set
`kSecUseDataProtectionKeychain` where applicable. No keychain prompt is allowed
on startup if the process is unattended; if a prompt can appear, document it.

**Error mapping.**

| Condition | Signal | Mapping |
| --- | --- | --- |
| Nothing stored | `errSecItemNotFound` | `Ok(None)` |
| Existing item | `errSecDuplicateItem` | `AlreadyExists` |
| Access denied / canceled | `errSecAuthFailed`, `errSecUserCanceled`, `errSecMissingEntitlement` | `AccessDenied` (new) |
| Keychain locked / UI required | `errSecInteractionNotAllowed` | `Locked` (new) |
| Decode failure | `errSecDecode` | `Corrupt { .. }` (new) |
| I/O error | `errSecIO` | `Unavailable` (new) or file-style `Io` only if a path exists |

Every error should carry the raw `OSStatus` as a field; it is not secret and it
is the only actionable diagnostic.

**Threading/blocking.** `SecItem` calls are synchronous and can block on
keychain unlock or ACL UI. Do not call from the main/UI thread if a prompt is
possible. Startup/shutdown only; `spawn_blocking` in async contexts.

**Migration/rollback.** Same verify-before-delete sequence as 4.1. Keychain
items are not deleted by app uninstall on iOS (historically) and persist on
macOS, so a reinstall can recover the identity; that is a feature and a risk
that must be documented. Rollback exports to the file store first.

**Testability without the platform.** Fake `VaultBackend` for policy tests.
On macOS, integration tests can create a temporary keychain
(`security create-keychain`) and delete it afterward. iOS simulator keychain
works without Secure Enclave. CI without an Apple runner runs only the fake.

**Open questions.** Access group and signing identity; simulator vs. device;
data-protection class; uninstall semantics; whether a user-presence prompt is
acceptable at startup; iCloud sync policy; keychain item size.

### 4.3 Android Keystore

Two shapes:

- *Seed-wrapping (fits `KeyStore` now).* Generate a non-exportable AES-GCM key
  in Android Keystore under alias `vecspear-device-identity-v1`; encrypt the
  38-byte record; store ciphertext + IV + version in app-private storage.
- *Signing key (needs the signer abstraction).* Generate an Ed25519 (or other)
  key pair in Keystore and sign directly. Ed25519 support depends on Android
  version and provider and must be verified on the target matrix; P-256 is more
  widely available but changes the identity algorithm.

**Storage location.** Android Keystore alias plus a private file or
SharedPreferences entry for the wrapped record. Keystore keys are not backed
up; the ciphertext is useless without them and must be excluded from backup
(`android:allowBackup` / data-extraction rules), or a restore produces a
permanently unreadable identity.

**Protection model.** TEE-backed keys on most devices, StrongBox on some.
`setUserAuthenticationRequired(false)` for unattended startup; if user
authentication is required, the trait has no prompt callback, so the adapter
must return `Locked` rather than start UI. `setInvalidatedByBiometricEnrollment(true)`
means a biometric change destroys the key; that must surface as `Invalidated`
and never as "empty".

**API surface.** `KeyStore.getInstance("AndroidKeyStore")`,
`KeyGenerator` with `KeyGenParameterSpec` (AES/GCM/NoPadding),
`Cipher` for encrypt/decrypt; or `KeyPairGenerator` plus `Signature` for the
signer shape. `containsAlias` is not an atomic create primitive: two processes
can both generate an alias. Mitigate with a process mutex plus create-new for
the ciphertext file; an orphan alias must be deleted by `clear`.

**Error mapping.**

| Condition | Signal | Mapping |
| --- | --- | --- |
| No alias, no ciphertext | absence | `Ok(None)` |
| Alias but no ciphertext, or ciphertext but no alias | inconsistent | `Corrupt { .. }` (fail closed) |
| Key invalidated | `KeyPermanentlyInvalidatedException` | `Invalidated` (new) |
| User auth required | `UserNotAuthenticatedException` | `Locked` (new) |
| Decrypt failed | `AEADBadTagException`, `UnrecoverableKeyException` | `Corrupt { .. }` |
| Keystore/provider failure | `KeyStoreException`, `ProviderException` | `Unavailable` (new) |
| I/O failure | `IOException` | `Io` only if a path is involved; otherwise `Unavailable` |

**Threading/blocking.** Keystore operations are blocking and can be slow,
especially StrongBox. Never call on the Android main thread. Startup/shutdown
only.

**Migration/rollback.** File to wrapped: read the seed, generate the AES key,
encrypt, write ciphertext create-only, decrypt and verify `DeviceId`, then
delete the file. Rollback: decrypt and verify, write the v1 file create-only,
verify, delete ciphertext and alias. For a non-exportable signing key there is
no rollback: key loss means a new identity.

**Testability without the platform.** Fake `VaultBackend` for policy tests.
Instrumented tests on an emulator (software-backed Keystore) and on a real
device for TEE/StrongBox. A desktop CI without an Android runtime can only
compile-check; no Android vault test runs here.

**Open questions.** minSdk; Ed25519 availability; StrongBox requirement;
biometric policy; multi-process; backup exclusion; behavior on OS upgrade or
device restore; whether to require user authentication at all.

### 4.4 Linux Secret Service

**Storage location.** The user's default Secret Service collection (GNOME
Keyring, KWallet or another `org.freedesktop.secrets` provider). Item schema
`com.vecspear.identity`, attribute `version=1`, label
`VecSpear device identity`. Sandboxed apps should use the
`org.freedesktop.portal.Secret` portal instead of direct D-Bus.

**Protection model.** The collection is unlocked with the user's login secret.
Protection is per-user, not per-app: any process in the user's session that can
talk to the Secret Service can read the item (some providers add app prompts).
There is no hardware binding unless the keyring itself is TPM-backed. A headless
server may have no Secret Service at all, which is `Unavailable`, not "empty".

**API surface.** D-Bus Secret Service: `CreateItem` with `replace=false`
(create-only), `SearchItems`, `GetSecret`, `Delete`. A `Prompt` object means
the collection is locked; the adapter must return `Locked` instead of blocking
on UI. This requires a D-Bus crate (`zbus` or similar), which is a new
dependency and therefore **not added in this round**.

**Error mapping.**

| Condition | Signal | Mapping |
| --- | --- | --- |
| No matching item | empty `SearchItems` | `Ok(None)` |
| Collection locked | `IsLocked`, `Locked` prompt | `Locked` (new) |
| Access denied | `AccessDenied` | `AccessDenied` (new) |
| No service/bus | `ServiceUnknown`, `NameHasNoOwner`, connection error | `Unavailable` (new) |
| Call timeout | D-Bus timeout | `Unavailable` (new) |
| Wrong record shape | local parser | existing format variants |

**Threading/blocking.** D-Bus calls block; use a connection with an explicit
timeout. Startup/shutdown only; `spawn_blocking` in async contexts.

**Migration/rollback.** Same verify-before-delete sequence. Rollback exports
to the file store first. Never silently fall back from Secret Service to a
plaintext file inside the adapter; a fallback is a caller policy decision and
must be reported, not hidden.

**Testability without the platform.** Fake `VaultBackend` for policy tests.
Linux CI can use `dbus-run-session` plus a keyring daemon when installed; that
is a future CI step, not part of this round. No Linux vault test runs here.

**Open questions.** Which collection; KWallet vs. GNOME Keyring; headless
behavior; portal vs. direct D-Bus; lock state at boot (systemd ordering);
backup/restore; whether a missing keyring should fall back to the file store or
fail.

## 5. Adapter acceptance criteria

An adapter is accepted only when all of these hold. "Fake" means the
`VaultBackend` test double; "platform" means a real vault on its OS.

| # | Criterion | How it is verified |
| --- | --- | --- |
| A1 | Empty is distinguishable from missing: `load` returns `Ok(None)` only when the backend proves absence | Fake: absent item. Platform: delete then load. |
| A2 | Fail closed on corrupt: wrong magic/version/length, decrypt failure, inconsistent alias/ciphertext | Fake and platform: inject each corruption; assert typed error, store unchanged, no save call. |
| A3 | Fail closed on denied/locked/unavailable: typed error, never `None`, never regeneration | Fake: each error. Platform: deny access / lock vault where testable. |
| A4 | Never silently regenerate: no clear+create on a load error, no "repair" | Fake: wrap backend, count create/delete calls; must be zero after a load error. |
| A5 | Idempotent clear: missing item is `Ok`; a second clear is `Ok` | Fake and platform. |
| A6 | No secret in `Debug`, errors or logs: redacted `Debug`; error fields contain status codes, not key bytes | Unit test with a sentinel seed; format `{:?}` of store and errors and search for sentinel bytes/hex. |
| A7 | Create-only: concurrent saves produce one winner and `AlreadyExists` for losers; no overwrite | Fake: barrier + threads (mirror the eight-thread file test). Platform: where the backend has create-only. |
| A8 | Round-trip: the same 32-byte seed yields the same `DeviceId`; payload is the v1 record (or the signer equivalent) | Fake and platform: save, load, compare `DeviceId` and record bytes. |
| A9 | Durability: after `save` returns `Ok`, `load` returns the key; cross-process behavior is documented | Fake; platform where a second process can be spawned. |
| A10 | Blocking discipline: documented blocking, no async executor thread, timeout or documented unbounded wait | Code review plus a runtime test that the call is not made on a Tokio worker. |
| A11 | Migration safety: verify `DeviceId` before deleting the old store; rollback path exists and is tested | Fake end-to-end migration/rollback test. |
| A12 | Zeroization: every seed buffer is zeroized on success and error paths; no copy outlives the call except the returned `DeviceKey` | Code review plus the sentinel test in A6. |

Test matrix:

| Adapter | With the platform | In CI without a vault |
| --- | --- | --- |
| Windows | `#[cfg(windows)]` + opt-in env var, unique credential/target, cleanup | Fake backend tests on all OSes |
| Apple | temporary keychain on macOS; simulator on iOS | Fake backend tests |
| Android | instrumented emulator and real device | Fake backend tests; compile check only |
| Linux | `dbus-run-session` + keyring when available | Fake backend tests |

Evidence rule: an adapter is "implemented" only with platform test output.
Until then it is "specified". No platform evidence exists in this round.

## 6. Current readers, writers, data shape and compatibility window

### 6.1 Readers and writers

| Role | Code | Notes |
| --- | --- | --- |
| Persistent writer | `FileKeyStore::save` | via `load_or_create_identity`; create-new |
| Persistent reader | `FileKeyStore::load` | via `load_or_create_identity` and `reload_winner` |
| In-memory writer/reader | `MemoryKeyStore::{save, load, clear}` | tests and short-lived processes |
| Deletion | `FileKeyStore::clear`, `MemoryKeyStore::clear` | only deletion path |
| Consumer | `DeviceKey` moved into `NodeConfig.identity` | runtime signs tickets and auth; no other persisted-identity reader |

The keystore boundary is library-level: no production call site wires
`FileKeyStore` into the runtime yet. The developer guide shows the intended
wiring, and the runtime tests use `MemoryKeyStore`. This matters for the
compatibility window: adapters change only where a `DeviceKey` comes from, not
how the runtime uses it.

### 6.2 Data shape (version 1)

Exactly 38 bytes, no trailing data:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 4 | magic `VSPK` |
| 4 | 2 | version, big-endian `u16`, currently 1 |
| 6 | 32 | Ed25519 seed |

The public key and `DeviceId` are derived, not stored. Adapters should store
this record verbatim as their secret payload so one parser validates every
backend and export/import is lossless.

### 6.3 Compatibility window

- Version 1 stays valid. No adapter may rewrite it on load.
- An old build reading a newer version fails closed with
  `UnsupportedVersion` and leaves the data unchanged. That is the mixed-version
  safety rule: reject, never convert.
- A newer build must keep reading v1 until an explicit migration tool exists.
  Migration is expand, verify, then contract: read v1, write the new shape
  create-only, verify `DeviceId`, then remove v1 only after explicit
  authorization.
- A future version 2 needs an explicit reader plus a verified rewrite. Silent
  conversion on load is forbidden.
- Rollback to an older build is only safe while the older build can still read
  the current shape. Once v2 is written, rollback requires exporting back to
  v1 first.

### 6.4 Rollback

- Adapter rollback: delete the adapter wiring and use `FileKeyStore` on the
  existing file. If the identity was migrated into a vault and the file was
  deleted, export the vault record back to a v1 file first, verify, then
  remove the vault item.
- Non-exportable signer rollback is impossible. That is a reason to decide the
  backup/recovery story in ADR 0016 before shipping one.
- `clear` followed by `load_or_create_identity` is an explicit rotation, not a
  rollback: it produces a new `DeviceId`.

## 7. Implemented vs. specified vs. deferred

| Item | State |
| --- | --- |
| `KeyStore` trait, object-safe, sync, `Send + Sync` | implemented |
| Typed `KeyStoreError` with corruption variants | implemented |
| `MemoryKeyStore` (zeroizing, redacted `Debug`) | implemented |
| `FileKeyStore` version 1 (create-only, bounded reads) | implemented |
| `load_or_create_identity` race handling | implemented |
| This review and adapter specifications | specified (this document) |
| Backend error variants (`AccessDenied`, `Locked`, `Unavailable`, `Invalidated`, `Corrupt`) | specified, not implemented |
| `Zeroizing` seed return or seed wrapper | specified, not implemented |
| Windows DPAPI/Credential Manager adapter | specified, deferred |
| Apple Keychain adapter | specified, deferred |
| Android Keystore seed-wrapping adapter | specified, deferred |
| Linux Secret Service adapter | specified, deferred |
| Device signer abstraction (ADR 0016) | deferred, recommended next |
| Non-exportable hardware keys (Android signing key, Secure Enclave, TPM) | deferred, blocked on the signer abstraction |
| Migration/rollback tool | deferred |
| Platform CI matrix and real-vault tests | deferred |

## 8. Main recommendations

1. Keep `KeyStore` as the exportable-seed contract. Do not advertise hardware
   vault support until the signer abstraction exists.
2. Write ADR 0016 for `DeviceSigner` before any non-exportable adapter.
3. Store the version 1 record verbatim in every vault so one parser validates
   all backends and round-trips are lossless.
4. Add backend-shaped error variants before the first adapter; `Io { path }`
   does not fit non-file stores.
5. Make seed cleanup structural (`Zeroizing` or a seed wrapper) instead of
   relying on caller discipline.
6. Split each adapter into a platform shim and testable `KeyStore` policy; test
   the policy with a fake on every OS.
7. On Windows, start with a DPAPI-protected file (create-only is native), not
   Credential Manager (overwrite-by-default).
8. Add no platform dependency and claim no platform validation until an
   adapter has real-platform test output.

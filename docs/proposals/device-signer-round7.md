# Device signer, round 7

Status: implemented in `vecspear-identity::signer` and wired into the direct
transport. Platform adapters are proposed only; none is implemented or tested.

## Architecture: KeyStore vs DeviceSigner

The identity crate has two separate concerns:

- `KeyStore` persists identity. Its current shape is
  `load() -> Option<DeviceKey>` / `save(&DeviceKey)`: it moves exportable seeds
  through a storage backend (`MemoryKeyStore`, `FileKeyStore`, and platform
  protection such as DPAPI on Windows).
- `DeviceSigner` performs operations. It exposes a public key and produces
  signatures; it says nothing about where the private key lives.

This separation matters because a hardware-backed signer cannot export a seed.
A secure element or TPM will sign with a key it never releases, so forcing it
into `load() -> DeviceKey` would either fail or force the key out of the
hardware. Instead:

```
KeyStore  --(seed / DeviceKey)-->  software DeviceSigner
platform vault --(opaque handle)--> hardware DeviceSigner
```

Both paths satisfy the same `DeviceSigner` trait, so the transport does not
care which one it holds.

## Trait API

`vecspear_identity::signer`:

```rust
pub trait DeviceSigner: Send + Sync {
    fn public_key(&self) -> DevicePublicKey;
    fn sign(&self, message: &[u8]) -> Result<SignatureBytes, SignerError>;
    fn capabilities(&self) -> SignerCapabilities {
        SignerCapabilities::SOFTWARE
    }
}
```

- `public_key` is the only identity a signer reveals. `DeviceId` is derived
  from it (domain-separated SHA-256), never from private material.
- `sign` is the only operation that touches the private key. There is no
  export method on the trait.
- `capabilities` is advisory metadata for callers that want to prompt before
  use; it never changes cryptographic behavior.

`DeviceKey` implements `DeviceSigner` directly (software capabilities), so
existing software-key callers keep working. `SoftwareSigner` is a named
software-backed wrapper (`new(DeviceKey)`, `from_seed(&[u8; 32])`) with a
redacted `Debug`.

## Capabilities

```rust
pub struct SignerCapabilities {
    pub hardware_backed: bool,
    pub exportable: bool,
    pub requires_unlock: bool,
}
```

- `hardware_backed`: the private key is held by dedicated hardware or an OS
  vault, not process memory.
- `exportable`: the private key can leave the backend as a seed. Software
  signers report `true`; hardware signers must report `false`.
- `requires_unlock`: a user-presence, PIN or OS prompt may be needed before a
  signature.

`SignerCapabilities::SOFTWARE` is `{ false, true, false }`. A mock hardware
signer used in tests reports `{ true, false, true }`.

## Typed errors

`SignerError` carries a non-secret `&'static str` backend label at most:

- `Unavailable { backend }`: backend or key not present in this process.
- `Locked { backend }`: key exists but needs an unlock.
- `Invalidated { backend }`: platform reset, policy or removed hardware.
- `Unsupported { backend }`: backend cannot perform this operation.
- `Denied { backend }`: user or platform denied the operation.
- `InvalidSignature`: the backend produced a signature that failed a
  self-check.

No variant carries key bytes, vault blobs or platform error payloads. Callers
must not fall back to another key after a failure.

## Software vs mock hardware

- `DeviceKey` / `SoftwareSigner`: real Ed25519 key in process memory. The seed
  is exportable through the existing `DeviceKey` API.
- Mock hardware signer (test-only): wraps a software key so tests get real
  signatures, but advertises `{ hardware_backed: true, exportable: false,
  requires_unlock: true }` and can be configured to return each typed error.
  It exposes no private bytes: no accessor, redacted `Debug`.

The mock proves the trait boundary; it does not prove any platform vault
behavior.

## Transport integration points

- `session::authenticate` takes `&dyn DeviceSigner` instead of `&DeviceKey`.
  It uses `signer.public_key()` for the `Hello` and `Auth` frames and
  `signer.sign(&transcript)` for the transcript signature. The signature is
  computed before the `Auth` frame is written, so a locked or denying backend
  aborts the handshake.
- A signing failure becomes `SessionError::Signer(SignerError)` (transparent
  display, no secret).
- `QuicTransport::establish` closes the QUIC connection on any authentication
  error, including a signer failure, and maps `SessionError::Signer` to
  `TransportError::Signer`. That is a local, fatal error: `accept` returns it
  instead of retrying the way it does for remote-induced `Session` errors.
- `QuicTransport` stores `Arc<dyn DeviceSigner>`.
  - `new(bind, DeviceKey, config)` keeps its signature and behavior by
    wrapping the key in `Arc<dyn DeviceSigner>`.
  - `new_with_signer(bind, Arc<dyn DeviceSigner>, config)` is the entry point
    for hardware-backed signers.
  - `device_id()` is `signer.public_key().device_id()`.
  - `Debug` prints only the local address and derived device id; the signer is
    never printed.
- `Node`/runtime are unchanged; wiring a platform signer into the runtime is a
  later step.

## Platform adapter boundaries (PROPOSED ONLY)

No adapter below is implemented or tested. Each would implement
`DeviceSigner`, hold an opaque platform handle, and report
`hardware_backed: true, exportable: false`:

- Windows: DPAPI for software keys protected at rest; Credential Manager or a
  CNG key for non-exportable signing. DPAPI alone protects storage, not the
  signing operation, so it is a `KeyStore` concern unless the key is kept in a
  CNG provider.
- macOS: Keychain item for persistence; Secure Enclave key for signing. The
  adapter would hold a `SecKeyRef` and implement `sign` via
  `SecKeyCreateSignature`.
- Android: Android Keystore (`KeyGenParameterSpec`, `KeyProperties.PURPOSE_SIGN`)
  with the key non-exportable; `requires_unlock` maps to user-authentication
  requirements.
- Linux: Secret Service (`org.freedesktop.secrets`) for storage; TPM 2.0
  (`tss-esapi` or the kernel resource manager) for non-exportable signing.
- TPM (cross-platform): a sealed key handle with public area and signature via
  the TPM command interface.

Adapter rules: private material stays in the platform object; errors are
mapped to the nearest `SignerError` variant with a static backend label;
`Debug` is redacted; no adapter may add a seed export path.

## Commands and results

Run in `G:\AI\VecSpear` on Windows 11, Rust 1.99.1:

```
cargo test -p vecspear-identity --locked
```

Result: all suites passed (16 + 5 signer + 19 + 0 + 14 tests, 0 failed).

```
cargo test -p vecspear-transport --locked --test signer_auth
```

Result: 5 passed, 0 failed (mock hardware handshake, three typed failures with
no session, accept-side fatal signer failure, redacted output).

```
cargo test -p vecspear-transport --locked
```

Result: 60 passed, 0 failed (all unit, integration and doc tests), including the
unchanged existing transport tests.

```
cargo clippy -p vecspear-identity -p vecspear-transport --all-targets --locked -- -D warnings
```

Result: blocked by warnings in files outside this task's ownership while
parallel work is in flight: unused imports in `vecspear-identity/src/keystore.rs`
and dead code in `vecspear-identity/src/dpapi.rs`. With only those two
pre-existing categories allowed,
`cargo clippy -p vecspear-identity -p vecspear-transport --all-targets --locked
-- -D warnings -A dead_code -A unused_imports` finishes clean: no warnings in
`signer.rs`, `session.rs`, `transport.rs` or `tests/signer_auth.rs`.

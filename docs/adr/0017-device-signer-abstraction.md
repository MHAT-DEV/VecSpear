# ADR 0017: DeviceSigner abstraction for software and hardware-backed identities

- Status: accepted
- Date: 2026-12-23
- Deciders: VecSpear maintainers

## Context

`DeviceKey` is an in-process Ed25519 `SigningKey`. Authentication and punch
both need "sign with the device identity", but a hardware-backed identity
(Secure Enclave, TPM, Android Keystore signing key) cannot implement
`KeyStore::load() -> DeviceKey`: the private key never leaves the hardware.
Round 6's platform-vault review identified this as the central architectural
constraint.

Storage and signing are different responsibilities. A store persists an
identity; a signer performs authentication operations.

## Decision

1. `vecspear-identity::signer` defines an object-safe
   `DeviceSigner: Send + Sync` with `public_key() -> DevicePublicKey`,
   `sign(&[u8]) -> Result<SignatureBytes, SignerError>` and
   `capabilities() -> SignerCapabilities`.
2. `SignerCapabilities` is non-secret metadata: `hardware_backed`,
   `exportable`, `requires_unlock`. `SignerCapabilities::SOFTWARE` is the
   default.
3. `SignerError` is typed: `Unavailable`, `Locked`, `Invalidated`,
   `Unsupported`, `Denied`, `InvalidSignature`, each carrying only a
   `&'static str` backend label. No variant carries key material or vault blobs.
4. `DeviceKey` itself implements `DeviceSigner` (software, exportable, no
   unlock). `SoftwareSigner` is an explicit wrapper for callers that want a
   signer type rather than the key type.
5. Transport authentication takes `&dyn DeviceSigner`. `QuicTransport::new`
   keeps its existing `DeviceKey` signature and wraps it;
   `QuicTransport::new_with_signer(Arc<dyn DeviceSigner>)` supports hardware
   signers. A signing failure is a typed `TransportError`/`SessionError`, closes
   the QUIC connection and never falls back to another key.
6. `KeyStore` is unchanged. A hardware signer does not implement it, and a
   software signer can still be backed by any store.

## Alternatives considered

- **Force hardware keys into `KeyStore`**: impossible without exporting the
  private key.
- **Add a `sign` method to `KeyStore`**: conflates persistence with signing and
  forces every store to be a signer.
- **Async signer trait**: hardware prompts are blocking UI; object safety and
  the existing synchronous auth path are simpler. Callers use a blocking pool.
- **Generic `<S: DeviceSigner>` through transport/runtime**: spreads type
  parameters through the public API; `Arc<dyn DeviceSigner>` is the deliberate
  boundary.

## Consequences

- Authentication no longer depends on how the key is stored or whether it can
  be exported.
- Platform adapters (DPAPI/Credential Manager, Keychain/Secure Enclave, Android
  Keystore, Secret Service, TPM) are specified only. No platform signer is
  implemented or tested, and Ed25519 support differs per backend.
- `DeviceSigner::sign` is synchronous; a signer that prompts must document its
  blocking behavior.
- `QuicTransport::new` remains source-compatible; `new_with_signer` is additive.

## Verification

- `crates/vecspear-identity/src/signer.rs` unit tests: mock hardware
  capabilities, real signatures, every typed error, seed-free `Debug`.
- `crates/vecspear-transport/tests/signer_auth.rs`: mock hardware handshake and
  typed failure paths with no session produced.
- All pre-existing transport tests pass unchanged through `QuicTransport::new`.
- Full gate results in `docs/proposals/device-signer-round7.md`.

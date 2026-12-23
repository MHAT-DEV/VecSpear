# Platform support

What VecSpear actually supports today, per platform. The project rule is
simple: **a platform is only "tested" when the code was built and run there.**
Nothing in this document is inferred from portability.

Platform of record: Windows 11, PowerShell, Rust 1.99.1. That is the only
platform this workspace has been exercised on.

## Status vocabulary

| Status | Meaning |
| --- | --- |
| **Tested** | Built and run on that platform in this workspace. |
| **Implemented, not tested** | Code exists and is intended to work, but was never built or run there. |
| **Compiled only** | Built but not run. No capability currently has this status: no non-Windows target has been built in this workspace. |
| **Specified only** | A design document exists; no code and no dependency. |
| **Blocked** | Cannot proceed under the current constraints (offline registry, no new crates). |
| **Not supported** | No target, toolchain or plan. |

## Matrix

| Capability | Windows 11 x64 (host) | Linux | macOS | Android | Evidence |
| --- | --- | --- | --- | --- | --- |
| Workspace build (`cargo build/check`) | **Tested** | **Not tested** | **Not tested** | **Not supported** (no target/toolchain) | `ci.yml` covers ubuntu/windows/macos but its remote runs are not verifiable from this offline workspace. |
| Unit and integration tests | **Tested** | **Not tested** | **Not tested** | **Not tested** | `cargo test --workspace` on the host. CI for other OSes is unrun. |
| Direct QUIC loopback session | **Tested** | **Not tested** | **Not tested** | **Not tested** | Runtime loopback tests and the `loopback_direct` example. |
| Runnable runtime examples (loopback) | **Tested** | **Not tested** | **Not tested** | **Not supported** | Every example under `crates/vecspear-runtime/examples/` is compiled and executed on the host; see `docs/getting-started.md`. |
| UDP hole punching, V2 (default) | **Tested** same-host only | **Not tested** | **Not tested** | **Not tested** | Punch and runtime tests on loopback. |
| UDP hole punching, V3 (authenticated, opt-in) | **Tested** same-host only | **Not tested** | **Not tested** | **Not tested** | `punch_wire` example and lifecycle tests. |
| STUN binding client | **Tested** (RFC 5769 vectors, mock server) | **Not tested** | **Not tested** | **Not tested** | Connectivity tests on the host. |
| Real NAT / CGNAT / firewall traversal | **Not tested** | **Not tested** | **Not tested** | **Not tested** | Needs two devices and real network conditions; no such evidence exists. |
| Encrypted identity storage (production) | **Tested** (DPAPI-wrapped data key) | **Specified only** | **Specified only** | **Specified only** | `docs/proposals/cross-platform-keystore-round8.md`; `EncryptedFileKeyStore::platform` returns `KeyProviderUnavailable` off Windows. |
| Plaintext development keystore (`FileKeyStore`) | **Implemented, tested on Windows only** | **Not tested** | **Not tested** | **Not tested** | Explicit development adapter. `cfg(unix)` permission code was never compiled here. |
| Hardware-backed device signer | **Not implemented** | **Not implemented** | **Not implemented** | **Not implemented** | `DeviceSigner` trait and software signer exist; mock hardware signer tests only. No TPM, Secure Enclave or Android Keystore signing adapter. |
| OpenMLS group encryption | **Blocked** | **Blocked** | **Blocked** | **Blocked** | OpenMLS is not in the offline registry. The `vecspear-group` foundation has no group encryption. |
| C ABI foundation (`vecspear-ffi`) | **Tested** (Rust-side calls) | **Not tested** | **Not tested** | **Not tested** | No language binding exists; no storage adapter is exposed. |
| Path migration and resume | **Tested** (loopback only) | **Not tested** | **Not tested** | **Not tested** | Initiator-only QUIC rebind with ping/pong validation; no Wi-Fi/mobile evidence. |
| Identity update log | **Tested** | **Not tested** | **Not tested** | **Not tested** | Durable chains re-verified on load; no remote revocation transport. |
| Mailbox storage (file provider) | **Tested** | **Not tested** | **Not tested** | **Not tested** | One-writer-per-mailbox assumption; no platform vault involved. |
| NAT behavior discovery (RFC 5780 subset) | **Tested** (mock STUN, loopback) | **Not tested** | **Not tested** | **Not tested** | Mapping from multiple observations; filtering depends on server `CHANGE-REQUEST`/`OTHER-ADDRESS` support; no real NAT. |
| Connectivity observability | **Tested** | **Not tested** | **Not tested** | **Not tested** | Pure in-memory recorder; no platform dependency and no external reporting. |
| Multi-peer manager (shared identity) | **Tested** (loopback, 4 sessions) | **Not tested** | **Not tested** | **Not tested** | Runtime `manager` tests; each attempt owns a socket. No real multi-device evidence. |
| IPv6-first family planning | **Tested** (loopback) | **Not tested** | **Not tested** | **Not tested** | Strategy unit tests and manager IPv6/fallback tests; no dual-stack interface evidence. |
| Candidate-pair racing (PeerManager) | **Tested** (loopback) | **Not tested** | **Not tested** | **Not tested** | Dial-only, opt-in, at most 4 lanes; release bench p50 8.1 ms vs 318.3 ms sequential on a dead-IPv6/live-IPv4 loopback. No real NAT. |
| Shared QUIC endpoint (multi-connection) | **Tested** (transport layer) | **Not tested** | **Not tested** | **Not tested** | Four authenticated connections per endpoint in `shared_endpoint.rs`; punching is not included. |
| Linux network simulation matrix | **Not supported** (Linux-only scripts) | **Specified only** (scripts unexecuted) | **Not supported** | **Not supported** | `scripts/net-sim/`; the portable manifest test runs on the host. |

## Notes

### Windows

- Encrypted identity storage: `WindowsDpapiKeyProvider` wraps the AES-256-GCM
  data key with DPAPI. Corruption fails closed; the sidecar is never silently
  replaced.
- Known residual: VecSpear does not set or verify a DACL on the identity files.
  Tightening it needs a `windows-sys` feature that the current dependency set
  does not enable.
- Same-user malware and administrators can act as the user through DPAPI.
  That is out of scope, not "protected".

### Linux, macOS and Android vaults

- Linux Secret Service, macOS Keychain and Android Keystore are **specified
  only**: no platform dependency is installed and no code was compiled for
  them.
- On non-Windows hosts the production encrypted path returns
  `KeyProviderUnavailable`. It never falls back to plaintext. The
  `cfg(not(windows))` test that covers this was not executed here because the
  host is Windows.
- Embedders can still inject their own `StorageKeyProvider` with
  `EncryptedFileKeyStore::new`; that is a library seam, not a platform vault.

### Hardware signers

- The `DeviceSigner` abstraction is implemented so a hardware backend can sign
  without exporting private keys. The only real backend is software-backed
  (`DeviceKey` / `SoftwareSigner`).
- Hardware-capability paths are covered by mock signer tests, not real
  hardware.

### Group messaging and OpenMLS

- The `vecspear-group` foundation implements group identity, epochs and
  bounded state handling.
- OpenMLS is **not integrated** and there is **no group encryption** yet.
  Group messaging must not be described as available or secure.
- Integration is blocked until the crate is available in the build
  environment.

## Related documents

- `docs/proposals/cross-platform-keystore-round8.md`
- `docs/adr/0016-encrypted-identity-storage.md`
- `docs/adr/0017-device-signer-abstraction.md`
- `docs/adr/0020-group-messaging-foundation.md`
- `docs/testing.md` (recorded results and limitations)

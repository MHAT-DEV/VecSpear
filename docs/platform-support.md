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
| Workspace build (`cargo build/check`) | **Tested** | **Tested** (WSL2 netns) | **Not tested** | **Not supported** (no target/toolchain) | `ci.yml` covers ubuntu/windows/macos but its remote runs are not verifiable from this offline workspace. |
| Unit and integration tests | **Tested** | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | `cargo test --workspace` on the host. CI for other OSes is unrun. |
| Direct QUIC loopback session | **Tested** | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Runtime loopback tests and the `loopback_direct` example. |
| Runnable runtime examples (loopback) | **Tested** | **Tested** (WSL2 netns) | **Not tested** | **Not supported** | Every example under `crates/vecspear-runtime/examples/` is compiled and executed on the host; see `docs/getting-started.md`. |
| UDP hole punching, V2 (default) | **Tested** same-host only | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Punch and runtime tests on loopback. |
| UDP hole punching, V3 (authenticated, opt-in) | **Tested** same-host only | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | `punch_wire` example and lifecycle tests. |
| STUN binding client | **Tested** (RFC 5769 vectors, mock server) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Connectivity tests on the host. |
| Real NAT / CGNAT / firewall traversal | **Not tested** | **Not tested** | **Not tested** | **Not tested** | Needs two devices and real network conditions; no such evidence exists. |
| Encrypted identity storage (production) | **Tested** (DPAPI-wrapped data key) | **Specified only** | **Specified only** | **Specified only** | `docs/proposals/cross-platform-keystore-round8.md`; `EncryptedFileKeyStore::platform` returns `KeyProviderUnavailable` off Windows. |
| Plaintext development keystore (`FileKeyStore`) | **Implemented, tested on Windows only** | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Explicit development adapter. `cfg(unix)` permission code was never compiled here. |
| Hardware-backed device signer | **Not implemented** | **Not implemented** | **Not implemented** | **Not implemented** | `DeviceSigner` trait and software signer exist; mock hardware signer tests only. No TPM, Secure Enclave or Android Keystore signing adapter. |
| OpenMLS group encryption | **Blocked** | **Blocked** | **Blocked** | **Blocked** | OpenMLS is not in the offline registry. The `vecspear-group` foundation has no group encryption. |
| C ABI foundation (`vecspear-ffi`) | **Tested** (Rust-side calls) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | No language binding exists; no storage adapter is exposed. |
| Path migration and resume | **Tested** (loopback only) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Initiator-only QUIC rebind with ping/pong validation, plus manager recovery on failure; no Wi-Fi/mobile evidence. |
| Identity update log | **Tested** | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Durable chains re-verified on load; no remote revocation transport. |
| Mailbox storage (file provider) | **Tested** | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | One-writer-per-mailbox assumption; no platform vault involved. |
| NAT behavior discovery (RFC 5780 subset) | **Tested** (mock STUN, loopback) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Mapping from multiple observations; filtering depends on server `CHANGE-REQUEST`/`OTHER-ADDRESS` support; no real NAT. |
| Connectivity observability | **Tested** | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Pure in-memory recorder; no platform dependency and no external reporting. |
| Multi-peer manager (shared identity) | **Tested** (loopback, 4 sessions) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Runtime `manager` tests; each attempt owns a socket. No real multi-device evidence. |
| IPv6-first family planning | **Tested** (loopback) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Strategy unit tests and manager IPv6/fallback tests; no dual-stack interface evidence. |
| Candidate-pair racing (PeerManager) | **Tested** (loopback) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Opt-in, at most 4 lanes; release bench p50 8.1 ms vs 318.3 ms sequential on a dead-IPv6/live-IPv4 loopback. No real NAT. |
| Bidirectional racing (lane-tagged arbitration) | **Tested** (loopback) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Both sides exchange lane-tagged tickets; the dial side selects and the accept side follows. One adopted session per generation. |
| Adaptive pair scheduling | **Tested** (unit/manager) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Bounded expiring evidence reorders validated targets. |
| Per-ACK attempt scheduling (Punch V2) | **Tested** (loopback model) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | 30-trial loopback: 11 vs 15 probes, median 93 ms vs 156 ms; no NAT or field claim. V3 stays static. |
| Session recovery (PeerManager) | **Tested** (loopback) | **Tested** (WSL2 netns, VMware Ubuntu) | **Not tested** | **Not tested** | Typed bounded recovery, cancellation, revocation and four-peer stress. |
| Fresh-ticket recovery (PeerManager) | **Tested** (loopback) | **Tested** (WSL2 netns, VMware Ubuntu) | **Not tested** | **Not tested** | Generation-bound ticket book; address-change reconnect proven on loopback and in the two-peers lab. |
| Recovery-aware reliable messaging | **Tested** (loopback) | **Tested** (WSL2 netns, VMware Ubuntu) | **Not tested** | **Not tested** | Bounded outbox/dedup across sessions; at-least-once with a bounded duplicate window, not exactly once. |
| Network event adapters | **Tested** (IP Helper) | **Tested** (netlink, WSL2 and VMware) | **Not implemented** | **Not implemented** | Windows interface/address notifications and Linux netlink with dedup, bounded queues and resync. macOS/Android return `Unsupported`. |
| Ticket exchange channel | **Tested** (loopback) | **Tested** (WSL2 netns, VMware Ubuntu) | **Not tested** | **Not tested** | Application-owned bounded `mpsc` handoff into the generation-bound ticket book; example runs in-process. |
| Durable outbox persistence | **Deferred** | **Deferred** | **Deferred** | **Deferred** | `DurableResumeStore` interface documented; no implementation. Pending delivery is in memory only. |
| Multi-peer scale (2/4/8/16/32) | **Tested** (loopback) | **Tested** (16/32 run in namespace) | **Not tested** | **Not tested** | 8-peer test always runs; 16- and maximum-peer records are `#[ignore]`d and run explicitly. |
| Punch V3 adaptive scheduling | **Not implemented** (V3 static) | **Not implemented** (V3 static) | **Not implemented** | **Not implemented** | V3 keeps its authenticated format and static order; Round 18 measured only a static V3 baseline. |
| VMware Ubuntu native validation | n/a | **Tested** (Ubuntu 26.04 VM) | n/a | n/a | Round 19: workspace suite 861 passed / 0 failed / 3 ignored; kernel 7.0.0-48, rustc 1.93.1. See `docs/linux-lab.md`. |
| Shared QUIC endpoint (multi-connection) | **Tested** (transport layer) | **Tested** (WSL2 netns) | **Not tested** | **Not tested** | Four authenticated connections per endpoint in `shared_endpoint.rs`; punching is not included. |
| Linux network simulation matrix | **Not supported** (Linux-only scripts) | **Tested** (WSL2 subset) | **Not supported** | **Not supported** | `scripts/net-sim/`; executed in WSL2 Ubuntu 26.04 network namespaces. See `docs/linux-lab.md`. |

Linux evidence comes from WSL2 on this Windows host, inside a fresh network
namespace. It is not a physical Linux machine, and the network scenarios are
namespace simulations, not carrier networks. macOS and Android remain
untested/unsupported as listed. Encrypted production storage on Linux remains
`Specified only`.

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

### Round 18 platform notes

- Linux evidence now comes from two independent kernels: WSL2 on the Windows
  host and a native VMware Ubuntu 26.04 VM (kernel 7.0.0-48-generic, rustc
  1.93.1). Both ran the full workspace suite and the recovery namespace
  scenarios. Their timings are not directly comparable.
- Windows host <-> Ubuntu VM direct sessions were tested with independently
  running processes and exchanged tickets over VMware NAT (`192.168.187.1` to
  `192.168.187.131`): both peers authenticated and exchanged messages.
- `NetworkEvent` is a platform-neutral interface. Round 19 adds Windows and
  Linux OS adapters; macOS and Android have no adapter and return
  `Unsupported`. Applications can still supply events through
  `ManualNetworkSource`.
- Punch V3 keeps static target order. Only V2 uses the per-ACK attempt
  scheduler.

### Round 20 platform notes

- WSL2 <-> VMware Ubuntu interoperability was tested: WSL is `10.1.15.105/24`
  and reaches the VM through the Windows host's routing. Independent processes
  exchanged tickets, authenticated, and exchanged acknowledged messages 1/1 on
  each side. This is a private virtual network, not carrier NAT.
- Windows adapter coverage now includes injected-notification tests for seeding,
  interface/address updates, deduplication, overflow, concurrent storms,
  callback lifetime and repeated Drop. A real Windows interface change is still
  not induced, because that would modify host networking.
- macOS and Android adapter requirements are documented in ADR 0041; neither
  is implemented or claimed.

## Related documents

- `docs/proposals/cross-platform-keystore-round8.md`
- `docs/adr/0016-encrypted-identity-storage.md`
- `docs/adr/0017-device-signer-abstraction.md`
- `docs/adr/0020-group-messaging-foundation.md`
- `docs/testing.md` (recorded results and limitations)

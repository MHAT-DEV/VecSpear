# Developer guide

Status: Phase 1 prototype. This guide is for contributors working in the
VecSpear Rust workspace. The authoritative roadmap is `planned.md`; the
architecture, protocol, connectivity and security documents under `docs/` are
authoritative for their subjects.

## 1. Prerequisites

- A Rust toolchain: `rust-toolchain.toml` pins the stable channel with
  `rustfmt` and `clippy`.
- Windows, Linux or macOS. The direct path is tested on loopback on this host;
  cross-OS behavior is documented in `docs/proposals/platform-reliability.md`.
- No external service is needed to build or run the tests. The two-peer demo
  needs two terminals.

The workspace is not yet a git repository on this machine; `docs/release/`
records the planned baseline. Do not assume `git` commands work.

## 2. First commands

```powershell
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
pwsh -NoProfile -File scripts/check-licenses.ps1
```

Focused runs while developing one area:

```powershell
cargo test -p vecspear-protocol
cargo test -p vecspear-transport
cargo test -p vecspear-runtime
cargo test -p vecspear-runtime --test lifecycle -- --nocapture
cargo test -p vecspear-runtime --test manager -- --nocapture
cargo test --doc -p vecspear-runtime -p vecspear-transport
```

Benchmarks (release profile, this host only):

```powershell
cargo bench -p vecspear-protocol --bench codec
cargo bench -p vecspear-runtime --bench loopback
```

Run the two-process demo:

```powershell
$dir = Join-Path $env:TEMP "vs-demo"; New-Item -ItemType Directory -Force $dir | Out-Null
# terminal 1
cargo run -p vecspear-example-two-peers -- --role listen --dir $dir
# terminal 2
cargo run -p vecspear-example-two-peers -- --role dial --dir $dir
```

## 3. Workspace map

| Crate | Responsibility |
| --- | --- |
| `vecspear-core` | Shared limits (`Limits`) and protocol constants. |
| `vecspear-identity` | Ed25519 device key, device id, signatures, `DeviceSigner`, key stores and identity lifecycle. |
| `vecspear-protocol` | Versioned frame codec and identity transcript. |
| `vecspear-connectivity` | Candidates, signed tickets, STUN, UDP hole punching (V2/V3), replay policy. |
| `vecspear-transport` | Direct QUIC endpoint, admission bounds, authenticated peer sessions. |
| `vecspear-group` | Group/member identity binding, epoch state, replay rejection, topology planning; OpenMLS not integrated. |
| `vecspear-runtime` | `Node`, `PeerSession` and `PeerManager`: bind, punch, connect/accept, messaging, bounded multi-peer management with typed recovery, path events, path migration and resume helpers. |
| `vecspear-mailbox` | Optional opaque-ciphertext mailbox storage; never a live relay. |
| `vecspear-ffi` | C ABI foundation for future language SDKs. |
| `examples/two-peers` | Two-process demo, JSONL probe output and aggregator. |

A crate is created only when it has a real interface and tests. `vecspear-group`
is a tested foundation without group encryption; mailbox and FFI are foundations
without a relay or a language SDK.

## 4. Invariants you must preserve

From `docs/architecture.md`:

1. **Direct-first data plane.** Payloads travel over authenticated
   peer-to-peer connections. No relay, proxy or third-party P2P overlay. The
   optional mailbox stores opaque ciphertext only and never forwards to a
   session. A failed direct path returns a typed error.
2. **Honest failure.** Never silently switch to another path.
3. **Coordination is not relaying.** Tickets, STUN mappings and discovery
   metadata may use other services; message content and history may not.
4. **Rust owns behavior.** Wire protocol, identity, connectivity and crypto stay
   in Rust; bindings only marshal.
5. **Bounded parsing.** Check every length against a limit before allocating.
6. **Telemetry is local-only.** Connectivity events carry labels and counters,
   never raw IP addresses, payload bytes or key material. The recorder has no
   sender; any future external reporting needs explicit opt-in and a separate
   privacy design.

The dependency-level tripwire is
`crates/vecspear-transport/tests/direct_only.rs`. It is a name-based guard, not
a proof; code review and the identity tests cover hand-written forwarding.

## 5. How a direct session is built

```text
Node::bind            UDP socket, host/STUN candidates, signed ticket
Node::connect/accept  verify ticket, optional replay begin, punch, hand the
                      same socket to QUIC, authenticate, PeerSession
PeerSession           framed bidirectional messaging over one QUIC stream
PeerManager           bounded registry of peers, one node per concurrent
                      attempt, one session actor per connected peer
```

Every stage also feeds the optional bounded `ConnectivityMetrics` recorder;
`Node::connectivity_snapshot` and `PeerSession::connectivity_snapshot` return
it. NAT behavior discovery is a separate opt-in probe (`Node::discover_nat_profile`
or `NatDiscoverer`) that never touches the punch socket. `PeerManager` shares
one `NodeIdentity` across its attempts and applies the bounded adaptive strategy
(ADR 0027, ADR 0028).

The detailed data flow is in `docs/architecture.md` section 3. The wire
formats are in `docs/protocol.md`.

A device identity can be loaded or created before building a node:

```rust
use vecspear_identity::{load_or_create_identity, FileKeyStore};
use vecspear_runtime::NodeConfig;

let store = FileKeyStore::new("device.key");
let identity = load_or_create_identity(&store)?;
let config = NodeConfig::new("0.0.0.0:0".parse()?, identity);
```

`FileKeyStore` is the explicit plaintext development/desktop baseline, not an
OS vault. For production identity storage on Windows use
`EncryptedFileKeyStore` with `WindowsDpapiKeyProvider`: the version 2 record is
AES-256-GCM and the data key is DPAPI-wrapped (ADR 0016). On platforms without a
key provider the encrypted store returns a typed error; there is no plaintext
fallback. On Unix the file adapter forces `0600` at creation and rejects looser
permissions on load; a final symlink or non-regular path is rejected with a
typed error. On Windows the plaintext adapter inherits the directory ACL.
A corrupt store fails closed; it is never silently regenerated or overwritten
(ADR 0015). Use `KeyStoreError::is_corruption()` to distinguish bad content
from an I/O failure, and never treat an error as "empty".

Rotation, backup, restore and local revocation are explicit lifecycle
operations in `vecspear_identity::lifecycle` (ADR 0018): rotation is journaled
and recoverable, a stale backup cannot silently replace a newer identity, and
revocation is local (there is no peer notification). Authentication signs
through `vecspear_identity::signer::DeviceSigner` (ADR 0017), so a future
hardware-backed signer never has to export its private key.

When changing behavior, trace the invariant to the layer that owns it:

| Change | Owned by |
| --- | --- |
| Frame kind, CBOR shape, limits | `vecspear-protocol` + `docs/protocol.md` |
| Global limits | `vecspear-core` |
| Candidate validation, ticket policy | `vecspear-connectivity` |
| Identity persistence, key-store schema | `vecspear-identity/keystore.rs` (ADR 0015, ADR 0016) |
| Signing abstraction | `vecspear-identity/signer.rs` (ADR 0017) |
| Rotation, backup, revocation | `vecspear-identity/lifecycle.rs` (ADR 0018) |
| Punch timing, probe/ack rules | `vecspear-connectivity/punch.rs` (ADR 0007, ADR 0014, ADR 0019) |
| QUIC configuration, admission | `vecspear-transport/transport.rs` |
| Session handshake, framing, close | `vecspear-transport/session.rs` |
| Node lifecycle and public API | `vecspear-runtime` |
| Probe JSONL, aggregator | `examples/two-peers` |

## 6. Working rules

- Read `planned.md` before an implementation session.
- Do not add dependencies without checking maintenance, license, security and
  platform support. Record the decision in an ADR or `planned.md`.
- No relay forwarding, server-side message storage or hidden relay fallback.
- No UI or unrelated application features in this repository.
- Record architectural changes in `docs/adr/` and update the affected docs.
- Update `planned.md` with completed work, evidence, blockers and next steps.
  In multi-agent rounds the Lead integrates that log.
- Keep pre-1.0 API breaks explicit: document them in the final report and in a
  proposal. Additive changes are preferred.
- Ask before irreversible repository, signing, publishing or deployment
  changes.

## 7. Errors, diagnostics and observability

**Errors are typed.** Each crate has a `thiserror` enum:
`CodecError`, `CandidateError`, `TicketError`, `ReplayError`, `PunchError`,
`TransportError`, `SessionError`, `NodeError`. Prefer a new typed variant with
fields over a formatted string. Put context in fields, not in the message only.
Do not put payloads, private keys or raw secrets in error text.

**Diagnostics are non-fatal observations.** `Node::diagnostics()` returns the
human-readable list; `Node::diagnostics_structured()` returns the same records
as `NodeDiagnostic` values (`Display` renders the legacy strings).
`Node::stun_observations()` and `Node::candidates()` expose the STUN results
and the final candidate set. `Node::mapping_behavior()` is a mapping-allocation
description, never a reachability prediction.

**Session metrics are structured.** `PeerSession::metrics()` returns
`SessionMetrics`: ticket verification, the `PunchResult` (probes,
acknowledgements, completion datagrams, send errors, elapsed), QUIC
establishment, authentication and total time. `PeerSession::stats()` returns
`SessionStats`, a VecSpear-owned snapshot of QUIC path estimates and counters;
it stays readable after the connection closes. `session_id()` is a symmetric,
non-secret hash-derived identifier that is safe to log; it is not a key.

Never log payload bytes, message contents, private keys, seeds or raw exporter
material.

**The peer manager is bounded and per-peer.** `PeerManager` owns one
`NodeIdentity` and a bounded registry. Each peer has one connection task and,
once connected, one session actor. With `race_families` enabled, a dial attempt
may run up to four family lanes in a `JoinSet`; the first authenticated session
is adopted, the rest are aborted, and a generation counter rejects stale lanes.
Coordinated bidirectional racing exchanges lane-tagged `RaceTicket`s over
bounded channels: the dial side selects a session and the accept side follows.
`PairScheduler` can reorder validated targets from expiring evidence.
Snapshots (`PeerManager::snapshot`, `PeerManager::peer_snapshot`) carry labels,
counters, failure classes and bounded event rings, never addresses, payloads or
keys. A NAT profile only changes family order and punch timing; it never
authorizes a peer. See ADR 0027, ADR 0028, ADR 0029, ADR 0030, ADR 0031 and
ADR 0032.

**Licensing is checked, not assumed.** Project code is MIT OR Apache-2.0.
`LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE` and every member manifest are checked by
`scripts/check-licenses.ps1` and `crates/vecspear-core/tests/licensing.rs`.
Third-party dependencies keep their own licenses.

## 8. Testing

- Unit tests live beside the code (`#[cfg(test)] mod tests`).
- Integration tests live in `<crate>/tests/` and use only the public API.
- Networking tests are loopback-only and bounded by timeouts. IPv6 tests skip
  cleanly when the host cannot bind `::1`; report the skip instead of claiming
  a pass.
- Malformed-input tests are deterministic (no fuzzing dependency is available
  offline). Cover truncation at every length, unknown kinds, trailing bytes and
  oversized declarations.
- Lifecycle tests should prove both the happy path and cleanup: typed failure,
  replay slot release, socket release, and no hang.
- Punch is protocol v2 (ADR 0014). A test that impersonates a punch peer must
  decode the real probe with `PunchPacket` and echo its invocation id and
  sequence; a fixed 25-byte `VSPUNCH1` packet is rejected and never completes a
  punch.
- Doc examples are compiled and run by `cargo test --doc`; keep them
  self-contained and offline.
- Runnable examples live in `<crate>/examples/`. The runtime examples are part
  of the developer-facing contract: each one must pass
  `cargo check -p vecspear-runtime --examples --locked --offline` and actually
  run, bounded and on loopback, before it is documented. Do not add an example
  that needs a network service, a second machine or manual interaction.
- The two-process demo is the only cross-process test. It asserts matching
  session ids and JSONL with no payload text.
- A flaky test is a bug. Prefer waiting for an observable state over a fixed
  sleep, and keep a generous outer timeout so a hang fails instead of blocking.

## 9. Debugging a failed direct connection

1. Run the demo with JSONL and read the `diagnostic` and `nat` events.
2. Classify the failure from the `kind` field emitted by the probe:
   `no_candidates`, `ticket_expired`, `ticket_invalid`, `replay_rejected`,
   `punch_timeout`, `punch_error`, `quic_connect_timeout`, `auth_timeout`,
   `peer_identity_mismatch`, `auth_error`, `quic_connection_error`,
   `session_error`, `self_connection`, `config`, `other`.
3. `no_candidates`: a wildcard bind needs `--advertise` or STUN.
4. `punch_timeout`: check addresses, firewall and whether both sides run.
   On a NAT, confirm that the ticket contains a usable server-reflexive
   candidate. The `TimedOut` counters show how far the punch got: probes
   sent/received, acknowledgements, and `done_*` for the completion handshake.
5. `quic_connect_timeout` / `auth_timeout`: the UDP path worked but QUIC or the
   identity exchange did not finish. Check for a middlebox that drops large
   packets or a peer that closed.
6. `peer_identity_mismatch`: the ticket names a different device than the one
   that answered. Do not weaken the check.
7. Aggregate probe files to see rates with sample sizes:

```powershell
cargo run -p vecspear-example-two-peers --bin aggregate -- <file.jsonl...> [--json]
```

The aggregator warns when a sample is too small. Do not report a rate without
the sample size.

## 10. Documentation map

| File | Subject |
| --- | --- |
| `planned.md` | Roadmap, phases, progress log, blockers |
| `docs/architecture.md` | Layers, data flow, trust boundaries, risks |
| `docs/feature-maturity.md` | Capability status: implemented, tested, partial, blocked |
| `docs/protocol.md` | Wire formats, handshake, ticket, punch, error codes |
| `docs/connectivity.md` | NAT traversal procedure and evidence |
| `docs/security-model.md` | Threat model and authentication assumptions |
| `docs/testing.md` | Test inventory and acceptance mapping |
| `docs/linux-lab.md` | WSL2/Linux environment, commands, scenario results and limits |
| `CONTRIBUTING.md` | Contribution and dual-license policy |
| `docs/adr/` | Architecture decisions |
| `docs/proposals/` | Per-milestone proposals and evidence |
| `docs/release/` | License inventory, readiness checklist, baseline |

## 11. Style

- `cargo fmt` and `cargo clippy -- -D warnings` are gates.
- Every library crate has `#![forbid(unsafe_code)]`.
- Document public items, especially units, limits and error conditions.
- Comments explain *why*, not what the code already says.
- Keep one term per thing: "initiator/responder" for QUIC roles,
  "accepted/connected" for test sides, "candidate" for an address a peer may
  dial.

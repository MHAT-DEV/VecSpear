# VecSpear

**Direct-first, Rust-native peer-to-peer networking and secure communication.**

VecSpear is an early-stage P2P framework built around a simple rule: peers talk
to each other directly, or they fail with a typed error. Application payloads
never pass through relays, proxies or forwarding services. Coordination
services such as STUN may help peers discover addresses, but they never carry
application data.

Rust is the source of truth for protocol, identity, transport and group state.
Language SDKs are planned on top of a future stable C ABI, not implemented today.

> **Project status:** pre-release and under active development. Not production
> ready. No independent security audit has been performed.

## Goals and design principles

- **Direct by construction.** No relay path exists, so there is no silent relay
  fallback to disable. A failed direct attempt returns a typed error.
- **QUIC-first.** Sessions use QUIC over a UDP socket that is punched first and
  then handed to QUIC unchanged.
- **Fail closed.** Corrupt identities, unsupported formats, missing key
  material and unverifiable peers are errors, never reasons to regenerate or
  downgrade.
- **Bounded everything.** Queues, buffers, handshake attempts, probes,
  established sessions and verification work have explicit limits.
- **Explicit trust boundaries.** Tickets are out-of-band bearer documents;
  QUIC authentication binds the device identity to the session.
- **No custom cryptography.** The project uses `ring`, `rustls`, `quinn` and
  `ed25519-dalek`. Group encryption is reserved for OpenMLS.

## Architecture

```text
vecspear-core          shared limits and protocol constants
vecspear-identity      Ed25519 device identity, DeviceSigner, key stores, lifecycle
vecspear-protocol      versioned frame codec, identity transcript, ack control messages
vecspear-connectivity  candidates, signed tickets, discovery records, STUN subset, hole punching V2/V3
vecspear-transport     direct QUIC endpoint, admission bounds, authenticated sessions, messaging layer
vecspear-group         group credential/epoch foundation (OpenMLS not integrated)
vecspear-runtime       Node and PeerSession: bind, punch, connect/accept, messaging, retry helpers
vecspear-mailbox       optional opaque-ciphertext mailbox storage (not a live relay)
vecspear-ffi           C ABI foundation for future language SDKs (no binding implemented)
examples/two-peers     two-process demo, JSONL probe output and aggregator
```

Data flow of one direct session:

```text
identity (software signer or future hardware signer)
  -> UDP socket bind
  -> host/STUN candidates and signed pairing ticket
  -> ticket verification and optional replay check
  -> hole punch on the same socket (V2 default, authenticated V3 opt-in)
  -> the same socket handed to quinn
  -> QUIC + VecSpear Ed25519 identity exchange
  -> PeerSession with bounded framed messaging
```

## Why direct-only

Relay servers make connectivity easy, but they see traffic patterns and become
a central dependency. VecSpear deliberately supports only direct paths:
STUN and discovery are coordination-only, and there is no TURN, proxy or
message-forwarding component. When NAT traversal fails, the result is a typed
`PunchError` with counters, not a hidden fallback.

This trade-off means some networks (symmetric NAT, restrictive CGNAT, strict
firewalls) will not connect. That is a documented product limitation, not a bug
to be papered over with a relay.

An optional, explicitly configured mailbox (`vecspear-mailbox`) can store
opaque ciphertext for later retrieval. It is not a relay and not a data path:
it never forwards to a session, a stored message is not a delivery
acknowledgement, and retrieval still happens over a direct connection. It is
off by default, self-hostable, and the caller owns end-to-end encryption and
integrity.

## Features and maturity

| Capability | Status | Notes |
| --- | --- | --- |
| Ed25519 device identity | IMPLEMENTED, TESTED | Domain-separated `DeviceId` |
| Signed, expiring pairing tickets | IMPLEMENTED, TESTED | Out-of-band bearer documents |
| STUN binding client | IMPLEMENTED, TESTED | RFC 5389 subset; mapping diagnostics are not reachability claims |
| NAT behavior discovery | IMPLEMENTED, TESTED (mock/loopback) | Typed profile with honest unsupported/inconclusive states; filtering needs server `CHANGE-REQUEST`/`OTHER-ADDRESS`; no real NAT evidence |
| Connectivity observability | IMPLEMENTED, TESTED | Bounded local-only metrics and snapshots; no addresses, payload or hidden export |
| UDP hole punching V2 | IMPLEMENTED, TESTED | Invocation-bound `DONE`/`DONE_ACK` |
| Authenticated punch V3 | IMPLEMENTED, TESTED | Opt-in; per-packet Ed25519; no downgrade |
| Direct QUIC transport | IMPLEMENTED, TESTED | `quinn`, shared pre-bound socket |
| Session identity authentication | IMPLEMENTED, TESTED | Ed25519 transcript binding |
| Bounded admission/resources | IMPLEMENTED, TESTED | Established-session cap, typed limits |
| Encrypted identity storage | PARTIAL | AES-256-GCM + Windows DPAPI key provider; other platforms have no provider |
| `DeviceSigner` | PARTIAL | Software and mock hardware tested; no platform signer adapter |
| Identity rotation/revocation | PARTIAL | Local lifecycle, journaled rotation; no remote notification |
| Durable identity-update log | EXPERIMENTAL | Verified signed chains, rollback rejection, offline merge; revocation knowledge is local, no gossip transport |
| Optional mailbox storage | EXPERIMENTAL | Opaque ciphertext, bounded quota/TTL, authenticated owner access, self-hosted file provider; not a relay |
| Live revocation enforcement | IMPLEMENTED, TESTED | In-process registry closes matching sessions; no remote notification |
| Reconnect with capped backoff | IMPLEMENTED, TESTED | `ReconnectPolicy`, `retry_with_backoff`, `connect_with_retry`; retryable errors only, no relay fallback |
| Candidate-pair ordering | IMPLEMENTED, TESTED | Bounded ICE-inspired check list; heuristic only; relay disabled |
| Network path state + validated migration | EXPERIMENTAL | Initiator-only QUIC rebind validated by a peer frame; manager recovery on failure; loopback tests; no Wi-Fi/mobile evidence |
| Multi-peer connection manager | IMPLEMENTED, TESTED (loopback) | `PeerManager`: bounded peers, attempts and commands on one shared `NodeIdentity`; per-peer failure isolation and snapshots |
| IPv6-first family planning | IMPLEMENTED, TESTED (loopback) | Bounded IPv6 attempt then IPv4 fallback; no claim that IPv6 is always reachable |
| Candidate-pair racing | IMPLEMENTED, TESTED (loopback) | Opt-in dial-only family lanes, bounded and generation-safe; release loopback p50 8.1 ms vs 318.3 ms sequential with a dead IPv6 path |
| Bidirectional racing | IMPLEMENTED, TESTED (loopback) | Lane-tagged ticket exchange; dial side selects, accept side follows; one adopted session per generation |
| Adaptive pair scheduling | IMPLEMENTED, TESTED (loopback model) | Bounded expiring evidence reorders validated targets; per-ACK adaptation cut probes 15 -> 11 and median punch time 156 ms -> 93 ms in 30 loopback trials. Punch V2 only; no NAT claim |
| Session recovery | IMPLEMENTED, TESTED (loopback) | Typed bounded recovery after transient loss, generation-safe, cancellable, revocation-aware; successful accept-side reconnect still needs a current peer ticket |
| Adaptive punch cadence | PARTIAL | Fresh NAT profile and bounded metrics change interval, probe cap and family order; no field benefit measured |
| Shared device identity | IMPLEMENTED, TESTED | `NodeIdentity` shares one signer without cloning or exporting the key |
| Stable-id resume + bounded dedup | EXPERIMENTAL | `Outbox`, `InboundDedup`; at-least-once, never exactly-once |
| Group topology planning | EXPERIMENTAL | Bounded fan-out/pool/tree/hierarchy plans; forwarding unauthenticated and not wired |
| C ABI foundation | EXPERIMENTAL | `vecspear-ffi`; no Kotlin/C#/Swift SDK and no platform storage adapter |
| Peer discovery directory | PARTIAL | Bounded records and directory in `vecspear-connectivity`; the runtime does not dial from it yet |
| Delivery acknowledgement | PARTIAL | Transport messaging layer tracks per-message acknowledgement; not exposed by the runtime |
| Multi-peer on one node | NOT IMPLEMENTED | One `Node` establishes one session; run one pair of nodes per session |
| Group messaging foundation | PARTIAL | Identity-bound credentials and epoch state only; no encryption |
| OpenMLS group encryption | BLOCKED | Not available in the offline environment |
| Platform vaults (Linux/macOS/Android) | BLOCKED | Specified only, not implemented or tested |
| FFI and language SDKs | NOT STARTED | Phase 5 |
| Relay or forwarding | NOT IMPLEMENTED | Deliberately out of scope |

See `docs/feature-maturity.md` for the detailed capability matrix,
`docs/platform-support.md` for the platform matrix and
`docs/security-model.md` for the threat model.

## Installation and usage

VecSpear is not published to crates.io yet. Build from source:

```console
git clone https://github.com/MHAT-DEV/VecSpear.git
cd VecSpear
cargo build --workspace
cargo test --workspace
```

A minimal direct-session example:

```rust
use std::net::{Ipv4Addr, SocketAddr};
use vecspear_connectivity::CandidatePolicy;
use vecspear_identity::DeviceKey;
use vecspear_runtime::{Node, NodeConfig};

let identity = DeviceKey::from_seed(&[7u8; 32]);
let mut config = NodeConfig::new(
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
    identity,
);
config.candidate_policy = CandidatePolicy::loopback_for_tests();

let node = Node::bind(config).await?;
let ticket = node.ticket().clone();
// Exchange `ticket` out of band, then node.connect(&peer_ticket)
// or node.accept(&peer_ticket).
```

Loopback examples run on one host. LAN/NAT behavior depends on the network and
has not been validated on real devices in this repository.

## Runnable examples

```console
cargo run -p vecspear-runtime --example loopback_direct
cargo run -p vecspear-runtime --example manual_pairing
cargo run -p vecspear-runtime --example multi_session_process
cargo run -p vecspear-runtime --example session_status
cargo run -p vecspear-runtime --example delivery_ack_manual
cargo run -p vecspear-runtime --example reconnect_retry
cargo run -p vecspear-runtime --example discovery_directory
cargo run -p vecspear-runtime --example ticket_errors
cargo run -p vecspear-runtime --example punch_wire
cargo run -p vecspear-runtime --example path_migration
cargo run -p vecspear-runtime --example peer_manager
cargo run -p vecspear-runtime --example bidirectional_race
cargo run -p vecspear-runtime --release --example adaptive_punch_benchmark
cargo run -p vecspear-connectivity --example adaptive_scheduling
cargo run -p vecspear-connectivity --release --example per_ack_punch
cargo run -p vecspear-connectivity --example nat_profile
cargo run -p vecspear-connectivity --example connectivity_snapshot
cargo run -p vecspear-group --example topology_plan
cargo run -p vecspear-example-two-peers -- --help
```

The runtime examples cover direct pairing, bidirectional messaging, several
sessions in one process, session status, bounded retry and the discovery
directory. They are loopback-only and use public APIs. The `two-peers` example
is a two-process direct demo with JSONL probe output and an `aggregate` tool.
See `docs/getting-started.md`.

## Platform support

| Platform | Status |
| --- | --- |
| Windows 11 x86_64 (MSVC) | Tested on the development host |
| Linux x86_64 | Tested in WSL2 Ubuntu 26.04 (network namespace): full workspace suite and simulation scenarios. Encrypted storage still has no production key provider. |
| macOS (Apple Silicon/Intel) | Not tested; Keychain adapter specified only |
| Android | Not supported; Keystore boundary specified only |
| WASM | Not supported |

"Not tested" means exactly that: no build, runtime or platform test is claimed.
The Linux run is WSL2 on this Windows host, not a physical Linux machine, and
the network scenarios are namespace simulations. See `docs/platform-support.md`
and `docs/linux-lab.md`.

## Security model and limitations

- Identity is an Ed25519 device key; `DeviceId` is a domain-separated hash of
  the public key.
- Tickets are signed but are bearer documents: anyone holding one can attempt
  to pair until it expires. An optional in-memory replay cache reduces reuse.
- QUIC authentication binds the peer identity to the session; punch cookies
  are filters, not secrets.
- Punch V2 can be redirected by an attacker who learns the cookie and live
  invocation (availability only; QUIC still rejects the impostor). Punch V3
  authenticates each datagram but must be enabled on both peers.
- Encrypted identity storage is implemented for Windows DPAPI only. It is not
  an OS vault on other platforms.
- Known gaps include no remote revocation, no live-session termination guarantee
  on all operations, no PKI, no post-quantum protection, no group encryption
  until OpenMLS, and no real-device NAT/CGNAT evidence.
- Path migration is initiator-only and validated by a peer frame. A rebind
  cannot be rolled back portably, so a failed migration closes the session and
  requires a fresh direct connection. Recoveries are bounded and generation-
  checked, but a reconnect after the peer rebinds needs a current peer ticket.
  No Wi-Fi/mobile continuity is claimed.
- Group-topology forwarding is unauthenticated without MLS and disabled by
  default; it is a harness, not a secure delivery path.

Details: `docs/security-model.md`, `docs/architecture.md`, ADRs under
`docs/adr/`.

## Roadmap

- **Phase A (Round 13)** adaptive connectivity foundation: NAT behavior
  discovery, bounded observability and a Linux simulation plan are implemented.
- **Phase B** direct connectivity intelligence: the bounded multi-peer
  manager, IPv6-first family plan, adaptive cadence, family racing,
  coordinated bidirectional racing and per-ACK attempt scheduling are
  implemented and loopback/Linux-tested (R2-R4).
- **Phase C** network mobility: partial (manual validated migration, resume and
  typed bounded manager recovery; no OS interface watcher).
- **Phase D** router assistance (PCP/NAT-PMP/UPnP): planned, disabled by
  default.
- **Phase E** multi-interface and multipath: planned.
- **Phase F** independent validation: Linux namespace execution is now recorded
  through WSL2; field devices, carrier networks and an external audit remain
  blocked.
- Long-term product phases are retained in `planned.md` section 12A:
  Phase 1 direct connectivity is hardened but field validation is BLOCKED;
  Phase 2 identity passes locally; Phase 3 group encryption is BLOCKED on
  OpenMLS; Phases 4-6 are not started.

`planned.md` is the authoritative roadmap and progress log.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the license policy and development
rules. Before submitting:

```console
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
pwsh -NoProfile -File scripts/check-licenses.ps1
```

Keep the direct-only invariant: a change must not add a relay, proxy or
forwarding path. Add tests for behavior changes and update `planned.md` and the
relevant ADR when a decision changes.

## License

VecSpear is dual-licensed under **MIT OR Apache-2.0**. You may choose either
license. The full texts are in [`LICENSE-MIT`](LICENSE-MIT) and
[`LICENSE-APACHE`](LICENSE-APACHE); attribution details are in
[`NOTICE`](NOTICE).

Third-party dependencies keep their own licenses. They are not covered by the
project's dual license; see
[`docs/release/dependency-licenses.md`](docs/release/dependency-licenses.md).

## Repository

<https://github.com/MHAT-DEV/VecSpear>

# VecSpear --- Development Plan

**Project type:** Cross-platform, direct-first P2P group communication
core\
**Primary implementation:** Rust\
**Initial release target:** Direct-only MVP\
**Status:** Round 20 complete: 30-round recovery qualification in WSL2 and
VMware Ubuntu, expanded Windows adapter test seams, direct WSL2 <-> VMware
interoperability, and platform-readiness documentation. Real NAT/CGNAT,
carrier, Wi-Fi/mobile and multi-device field evidence remain blocked. See
section 12 for the authoritative Adaptive Direct Connectivity roadmap and
section 16 for the progress log.

## 1. Vision

VecSpear is a reusable, cross-platform networking and group
communication engine. It enables devices to discover one another,
establish authenticated direct connections, and exchange end-to-end
encrypted group messages without routing chat payloads through relay
servers.

The Rust implementation is the single source of truth. Other languages
consume the same core through stable, versioned bindings rather than
reimplementing networking or cryptographic behavior.

### Non-negotiable principles

1.  **Direct-first data plane:** application payloads and chat messages
    travel over authenticated peer-to-peer connections and must never pass
    through a relay in Direct-only mode. The one optional store-and-forward
    facility is an explicitly configured mailbox: it stores opaque ciphertext
    produced elsewhere, never plaintext, never forwards it into a session and
    is not a delivery acknowledgement.
2.  **Honest connectivity:** if a direct path cannot be established,
    report a typed failure/offline state. Never silently fall back to a
    relay.
3.  **Coordination is not relaying:** optional discovery or rendezvous
    services may exchange signed connection metadata, but must not
    forward chat payloads.
4.  **One protocol, one implementation:** Rust owns protocol,
    networking, identity, group state, and cryptographic integration.
5.  **Cross-language consistency:** Kotlin, C#, Swift, C/C++, and future
    bindings must use the same wire protocol and core behavior.
6.  **Use audited components:** do not invent cryptographic primitives
    or claim unverified NAT traversal capabilities.
7.  **Modular evolution:** transport, discovery, storage, and crypto
    implementations must be replaceable behind explicit interfaces.

## 2. Goals and Non-Goals

### Goals

-   Rust async runtime and public API.
-   Stable device identity and authenticated peer sessions.
-   Direct IPv4/IPv6 connectivity where network policy permits.
-   LAN discovery and optional distributed peer discovery.
-   STUN-assisted address discovery and direct UDP hole-punching
    experiments.
-   Direct QUIC transport as the preferred data transport.
-   TCP direct-connectivity experiments as a constrained fallback.
-   Group creation, invitations, membership changes, and encrypted
    messaging.
-   Bounded peer mesh and duplicate-safe message propagation.
-   Local persistent storage and peer-to-peer history synchronization.
-   Stable C ABI plus idiomatic language bindings.
-   Automated proof that Direct-only mode never uses a relay data path.

### Non-goals for the first release

-   Chat UI, user account platform, hosted dashboard, or centralized
    group directory.
-   Voice/video calling.
-   Cloud message backup or server-side message storage.
-   Relay fallback or store-and-forward server.
-   Browser/WebAssembly networking.
-   Large-scale file transfer.
-   Guaranteed connectivity through every NAT, CGNAT, firewall, or
    carrier network.

## 3. Architecture

### 3.1 Logical layers

1.  **Public API:** language-neutral operations and typed
    results/events.
2.  **Runtime:** Tokio tasks, cancellation, lifecycle, resource limits,
    event dispatch.
3.  **Identity:** device keys, peer identifiers, trust and key storage
    interfaces.
4.  **Discovery:** QR/out-of-band pairing, mDNS, optional DHT and
    bootstrap configuration.
5.  **Connectivity:** candidate gathering, STUN, NAT observations,
    hole-punch scheduling, connection racing.
6.  **Transport:** direct QUIC first; TCP experiments behind a separate
    interface.
7.  **Security:** authenticated sessions and OpenMLS group encryption.
8.  **Group engine:** group lifecycle, membership policy, message
    propagation and deduplication.
9.  **Sync:** append-only local message log, cursors and Merkle-based
    reconciliation.
10. **Storage:** storage traits and SQLite implementation.
11. **FFI:** stable C ABI and generated/adapted SDKs.

### 3.2 Data-plane rule

The Direct-only data plane consists only of authenticated peer-to-peer
connections. STUN, DHT, mDNS, and bootstrap mechanisms may assist
discovery or connection coordination, but they must never carry chat
messages, encrypted application payloads, message history, or file
contents.

A DHT is not automatically serverless: bootstrap peers may be required
to join the overlay. Document this dependency. Do not describe the
system as fully serverless unless cold-start discovery works without any
preconfigured infrastructure.

### 3.3 Connectivity strategy

Use a capability-driven strategy, not a rigid assumption that every
technique works everywhere:

1.  Existing authenticated connection reuse.
2.  Local address candidates and mDNS for LAN peers.
3.  Global IPv6 direct candidates, subject to firewall policy.
4.  IPv4 public mapping discovery using STUN.
5.  Coordinated UDP hole punching with bounded retries and timing.
6.  Optional PCP, NAT-PMP, or UPnP port mapping, disabled by default and
    requiring explicit policy/consent.
7.  Direct QUIC handshake and peer authentication.
8.  Optional TCP direct-connectivity experiment only where its
    implementation and security properties are proven.
9.  If all direct candidates fail, return a typed
    `DirectConnectionUnavailable` result and expose diagnostic reason
    codes.

Do not implement custom QUIC NAT traversal by guessing. Evaluate current
iroh/noq and other maintained QUIC options. Verify whether the selected
version can operate with relay paths fully disabled. If it cannot, use
it only where its components can be safely isolated, or implement a
narrow direct-QUIC prototype using a maintained QUIC library. Record the
trade-offs in an Architecture Decision Record (ADR).

STUN reveals observed mappings; it does not guarantee hole punching.
Symmetric NAT, CGNAT, endpoint-dependent filtering, and restrictive
firewalls may prevent direct connectivity.

## 4. Technology Evaluation Requirements

Before selecting dependencies, the agent must inspect current official
documentation, release activity, API support, licensing, security
advisories, and platform support.

Evaluate at minimum:

-   Tokio.
-   iroh and noq, including direct-only behavior and relay dependencies.
-   rust-libp2p components, including discovery and DCUtR behavior.
-   A maintained Rust QUIC implementation suitable for direct
    connections.
-   STUN protocol/client implementations.
-   Kademlia DHT and mDNS options.
-   OpenMLS and its supported ciphersuites/storage requirements.
-   SQLite access layer.
-   Protobuf versus CBOR for wire encoding.
-   UniFFI, cbindgen, C ABI, and .NET P/Invoke.

Do not add multiple competing network stacks to production by default.
Select one primary path for the MVP and keep alternatives as documented
experiments.

Create `docs/adr/` and record consequential decisions, including
rejected options and reasons.

## 5. Workspace and Repository Structure

Start with a small workspace and add crates as implementation boundaries
become real. The target structure is:

``` text
VecSpear/
├── Cargo.toml
├── rust-toolchain.toml
├── README.md
├── LICENSE
├── planned.md
├── crates/
│   ├── vecspear-core/
│   ├── vecspear-runtime/
│   ├── vecspear-identity/
│   ├── vecspear-protocol/
│   ├── vecspear-discovery/
│   ├── vecspear-connectivity/
│   ├── vecspear-transport/
│   ├── vecspear-group/
│   ├── vecspear-mailbox/
│   ├── vecspear-crypto/
│   ├── vecspear-storage/
│   ├── vecspear-storage-sqlite/
│   └── vecspear-ffi/
├── bindings/
│   ├── kotlin/
│   ├── csharp/
│   ├── swift/
│   ├── c/
│   └── python/
├── examples/
│   ├── two-peers/
│   └── group-chat/
├── scripts/
│   └── net-sim/
├── tests/
│   ├── connectivity/
│   ├── protocol/
│   ├── group/
│   ├── security/
│   └── interoperability/
└── docs/
    ├── architecture.md
    ├── protocol.md
    ├── security-model.md
    ├── connectivity.md
    ├── ffi-api.md
    ├── testing.md
    └── adr/
```

Do not create empty crates solely to match this tree. Create them when
their interface and tests are defined.

## 6. Identity and Security Model

-   Distinguish user identity from device identity. The core owns device
    identity; applications may map devices to user accounts.
-   Use established cryptographic libraries and reviewed algorithms.
-   Use Ed25519 for device identity only if the selected
    identity/authentication design and libraries support it correctly.
-   Authenticate the remote device before accepting application data.
-   Bind the authenticated peer identity to the transport session.
-   Use OpenMLS (RFC 9420) for group key management and encrypted group
    messages after validating current implementation maturity and
    interoperability.
-   Do not invent group encryption, key derivation, signatures, or
    random-number generation.
-   Define device addition, removal, key rotation, stale-device
    revocation, and group epoch handling.
-   Protect against replay, message duplication, malformed frames,
    resource exhaustion, and unauthorized group access.
-   Keep private keys out of FFI. Use platform secure storage through an
    injectable key-storage interface where available.
-   Treat SQLite as unencrypted unless an explicitly selected encryption
    layer is configured.
-   Define crash-consistent persistence for MLS state and message
    commits. Never persist one side of a cryptographic state transition
    without the corresponding recovery strategy.

## 7. Protocol Design

Create a versioned binary protocol specification before implementing
message exchange.

The protocol must define:

-   Protocol version and feature negotiation.
-   Frame type and maximum frame size.
-   Peer and device identifiers.
-   Group identifier.
-   Message identifier and deduplication rules.
-   Authenticated session establishment.
-   Group epoch and membership state references.
-   Encrypted payload encoding.
-   Error codes and disconnect reasons.
-   Backpressure and flow-control behavior.
-   Compatibility and upgrade policy.

Avoid duplicating cryptographic fields that OpenMLS already defines. The
outer transport envelope should carry only the routing, framing, and
correlation metadata required by the implementation.

Prefer deterministic, bounded parsing. Reject unsupported versions and
oversized or malformed frames safely.

## 8. Group and Messaging Model

-   Start with two-peer direct messaging as a connectivity test, then
    implement groups.
-   Support create, invite, join, leave, add member, and remove member
    operations.
-   Define authorization and admin governance explicitly.
-   Do not make the original group creator a permanent online authority.
-   Use bounded mesh rather than full mesh for larger groups.
-   Make mesh degree configurable and benchmark it; do not hard-code a
    universal optimal value.
-   Use gossip with message IDs, deduplication, TTL/hop limits, per-peer
    quotas, and backpressure.
-   Do not claim a message is delivered to every member when it has only
    been accepted locally or propagated to some peers.
-   Expose distinct statuses such as `AcceptedLocally`,
    `PersistedLocally`, `ForwardedToPeers`, and `PeerAcknowledged` where
    appropriate.

Offline members can recover history only if at least one reachable peer
retains the relevant messages. No serverless design can recover data
that no online peer possesses.

## 9. Storage and Synchronization

-   Define a storage trait before binding the group engine to SQLite.
-   Store device identity references, group state, membership state,
    encrypted message records, sync cursors, and protocol metadata.
-   Use an append-only message log where practical.
-   Implement deterministic message IDs and deduplication.
-   Use Merkle-based reconciliation only after defining canonical record
    ordering and hashing.
-   Verify group membership and cryptographic epoch state before
    accepting synchronized records.
-   Define retention, deletion, compaction, and storage limits.
-   Test process termination and crash recovery during message and MLS
    state commits.

## 10. Cross-Language SDK Strategy

Rust remains the only implementation of protocol and network behavior.

### Stable ABI

Define a C ABI with:

-   Opaque handles.
-   Explicit create/destroy functions.
-   Versioned configuration structs or versioned builder functions.
-   Stable integer error codes.
-   Explicit buffer ownership and free functions.
-   Event subscription handles and unsubscribe functions.
-   Cancellation and shutdown semantics.
-   No Rust references, trait objects, or allocator-owned types crossing
    the boundary.

### Bindings

-   Rust: native crate API.
-   Kotlin: UniFFI where compatible; Android lifecycle and
    coroutine-friendly wrappers.
-   C#: C ABI with .NET P/Invoke and idiomatic `Task`/cancellation
    wrappers.
-   Swift: UniFFI where compatible.
-   C/C++: generated headers and documented ownership.
-   Python: later phase, using a maintained binding approach.

All SDKs must pass the same language-neutral conformance test vectors
and event/API behavior tests.

## 11. Public API Design Targets

Design an idiomatic API around these operations:

-   `create_node(config)`
-   `identity()`
-   `create_group(options)`
-   `create_invite(group_id, options)`
-   `join_group(invite)`
-   `leave_group(group_id)`
-   `connect_peer(peer_id)`
-   `send_message(group_id, payload)`
-   `messages(group_id, query)`
-   `sync_group(group_id)`
-   `connected_peers()`
-   `peer_status(peer_id)`
-   `subscribe_events()`
-   `shutdown()`

These are design targets, not permission to expose unstable internals.
Use typed errors, bounded payloads, explicit cancellation, and clear
ownership. Keep transport-specific configuration out of high-level group
APIs unless genuinely necessary.

## 12. Adaptive Direct Connectivity Roadmap (authoritative)

This section is the current roadmap. It is organized around the VecSpear
Adaptive Direct Connectivity research: evidence first, then intelligence,
mobility, router assistance, multi-interface and independent validation.
Direct-first, relay-free application data remains non-negotiable in every
phase.

### 12.0 Status vocabulary

| Status | Meaning |
| --- | --- |
| **IMPLEMENTED** | Merged with tests and documentation; the stated limits are known. |
| **PARTIAL** | A real piece exists, but the phase acceptance criteria are not met. |
| **EXPERIMENTAL** | Implemented behind an explicit opt-in and not proven in the field. |
| **PLANNED** | Designed here, not implemented. |
| **BLOCKED** | Cannot proceed in the current environment (offline registry, no second device, no Linux host, no external infrastructure). |

No planned item is implemented. A local loopback result never becomes a
real-world NAT or platform claim.

### 12.1 Round-to-phase mapping and dependencies

| ID | Capability | Phase | Round | Status |
| --- | --- | --- | --- | --- |
| R1 | Adaptive NAT behavior discovery | A | 13 | **IMPLEMENTED** (library; no real NAT evidence) |
| R8 | Connectivity observability and measurement | A + all | 13 | **IMPLEMENTED** (bounded, local-only) |
| - | Reproducible network simulation foundation | A / F | 13 | **PARTIAL** (Linux scripts written, not executed here) |
| - | Baseline connectivity metrics | A / F | 13 | **PARTIAL** (loopback baseline only) |
| R2 | Multi-candidate direct connectivity engine | B | 14-16 | **IMPLEMENTED** (coordinated bidirectional lanes, lane-tagged arbitration; one socket per lane) |
| R3 | IPv4/IPv6 dual-stack and IPv6-first selection | B | 14 | **IMPLEMENTED** (bounded IPv6-first attempt with IPv4 fallback in the manager) |
| R4 | Adaptive UDP hole punching | B | 14-16 | **PARTIAL** (family ordering, cadence, lane racing and bounded pair scheduling; per-ack tuning and real-network evidence remain) |
| R5 | QUIC path migration and recovery | C | 16 | **PARTIAL** (manual initiator migration + resume) |
| R6 | PCP, NAT-PMP and UPnP IGD | D | later | **PLANNED** (evaluated in ADR 0011; Round 17 re-scoped to recovery and per-ACK adaptation) |
| R7 | Multi-interface connectivity | E | 18 | **PLANNED** (multipath also not implemented) |
| - | Independent validation | F | ongoing | **PARTIAL / BLOCKED** (WSL2 Linux namespace lab executed; no carrier or field devices) |

Dependencies:

- B depends on A: candidate ordering and punch policy consume the profile and
  metrics types, not raw addresses.
- C depends on B and on the Round 12 path manager: a selected path is the thing
  that migrates.
- D is independent of B/C but stays disabled by default and needs explicit
  consent; it never becomes a relay.
- E depends on C for interface-change events and on B for per-interface
  candidate selection.
- F depends on every phase and cannot be satisfied on one Windows host.

### 12.2 Phase A --- Foundation (Round 13)

Goal: make connectivity observable and measurable before changing behavior.

- **R1 Adaptive NAT behavior discovery**: typed `NatProfile` with mapping,
  filtering, optional binding lifetime, confidence, timestamp and capability
  flags. Mapping comes from multiple STUN observations. Filtering requires
  `OTHER-ADDRESS` and `CHANGE-REQUEST`; unsupported servers and silent change
  tests are reported honestly. Bounded retries, timeouts, rate limits, cache
  TTL and cancellation safety.
- **R8 Connectivity observability**: bounded event ring, aggregate counters,
  windowed P50/P95/P99, unconditional and conditional success statistics,
  failure classes, address-family labels and CBOR snapshots. Local-only by
  default; no sender and no raw public IP.
- **Simulation foundation**: scenario manifest, Linux namespace runner and a
  portable manifest test. No carrier-equivalence claim.
- **Baseline metrics**: the existing loopback and same-host LAN recordings are
  the baseline; real NAT baselines are blocked.

Measurable acceptance criteria:

1. Configuration rejects empty or more than 8 servers, a zero or over-10 s
   timeout, zero or more than 3 attempts, an interval over 1 s and a zero or
   over-1-hour cache TTL.
2. One run issues at most 16 logical tests times 3 attempts, one small request
   per attempt, spaced by the configured interval.
3. A server that ignores `CHANGE-REQUEST` yields `Unsupported(change-request)`;
   all-silent change tests yield `Inconclusive(change-request-unverified)`.
   Neither yields a filtering claim.
4. A profile contains no IP address fields, and a second run within the TTL
   sends no requests.
5. A recorder retains at most its configured event capacity, computes
   percentiles over its retained latency window, round-trips through CBOR and
   performs no I/O. No event carries an address or payload.
6. Punch V2/V3 wire behavior and their tests are unchanged.
7. Both new connectivity examples run on the host.

### 12.3 Phase B --- Direct Connectivity Intelligence

- **R2 Multi-candidate engine**: bounded racing and selection across candidate
  pairs, multiple sessions per identity, explicit per-attempt budgets and
  typed aggregate results. The Round 12 check list is the ordering input.
- **R3 IPv4/IPv6 dual-stack and IPv6-first selection**: gather both families
  where the host has them, prefer IPv6 when usable, fall back to IPv4 within the
  same bounded attempt, never to a relay. Record the selected family.
- **R4 Adaptive UDP hole punching**: keep the V2/V3 wire formats and completion
  handshake; adapt probe cadence and target ordering from NAT profile, pair
  state and observed acks. A profile may reorder or retime, never bypass
  completion evidence.

Acceptance: at least four concurrent sessions on one device identity in a
bounded test; IPv6-first selection with a recorded IPv4 fallback; no change to
V2/V3 interoperability tests; metrics show attempts, selected family and
conditional success; no relay dependency appears.

Round 14 progress: the four-session, shared-identity test passes on loopback;
the IPv6-first plan has a bounded IPv6 timeout and an IPv4 fallback (tested with
a forced IPv6 bind failure and an IPv6 punch timeout); a fresh NAT profile
changes the applied interval and probe cap, and recorded IPv6 failures can flip
the family preference. Remaining for R2/R4: racing several candidate pairs
inside one attempt, per-pair ordering driven by observed acks, and any
real-network evidence.

Round 15 progress: dial attempts can race up to four family lanes, each on its
own bounded socket and ticket, with per-lane subsets of the same validated pair
list. The first authenticated session wins and aborts the rest. A generation
counter prevents stale lanes from adopting a session after removal or restart.
Release benchmark on a dead-IPv6/ live-IPv4 loopback: sequential p50 318.3 ms,
racing p50 8.1 ms. Accept-mode racing, per-ack pair tuning and real NAT evidence
remain open. Shared-socket punching is deferred with a documented limitation
(ADR 0029).

Round 16 progress: coordinated bidirectional racing is implemented. Both sides
exchange lane-tagged tickets over bounded channels, pair by lane index, and the
dial side selects the winning session; the accept side follows the selection and
closes the rest. A bounded per-target scheduler now reorders validated targets
from recorded outcomes with TTL and cooldown. The Linux lab executed the
workspace tests and the scenario matrix through WSL2. Real carrier NAT, field
devices and a full simulation matrix in a dedicated Linux host remain open.

Round 17 progress: the scheduler gained a bounded per-attempt view driven by
real ACK, valid-probe and unanswered-round evidence. `punch_with_scheduler`
(V2) reorders targets and shifts at most four extra probes per round to targets
that showed evidence; silent targets drop to a two-probe tail after three
rounds. In a loopback delayed-ACK benchmark over 30 trials per strategy, average
probes fell from 15.0 (static and Round 16 ordering) to 11.0, and median punch
time from about 156 ms to about 93 ms. The full connect benchmark showed no
difference when the live path answered immediately. Punch V3 remains static and
real-network evidence is still absent.

### 12.4 Phase C --- Network Mobility

- **R5 QUIC path migration and recovery**: validated rebind, peer confirmation,
  bounded frame deferral, stable-id resume and a typed reconnect path. Extend
  the Round 12 initiator-only mechanism where the transport permits.
- **Network-change detection**: an optional OS adapter supplies interface
  events; the runtime does not silently poll or claim detection.
- **Session continuity and message resumption**: ambiguous delivery stays
  ambiguous until a real acknowledgement; no exactly-once claim.

Acceptance: a simulated address change produces a validated path or a typed
`ReconnectRequired`; no frame is lost between validation and delivery beyond
the documented bounded deferral; a resumed session deduplicates stable ids; a
two-device Wi-Fi/mobile transition is measured (BLOCKED here).

Round 17 progress: `PeerManager` now distinguishes transient from terminal
session ends, enters a typed `Recovering` state with at most five bounded
attempts and exponential backoff, and never lets a stale generation adopt a
session. Path events can trigger validated initiator-side migration first; the
accept side or a failed migration starts recovery. Cancellation, removal,
shutdown, revocation and identity supersession stay terminal. A multi-peer
stress test runs four concurrent recoveries with two attempt permits. A
successful accept-side reconnect still needs a current peer ticket, and no OS
interface watcher exists, so real Wi-Fi/mobile transition evidence remains
blocked.

Round 18 progress: a fresh peer ticket can be submitted for the current recovery
generation and is verified, identity-bound, nonce-deduplicated and capped before
use. Recovery without one fails explicitly after a bounded number of stale-ticket
attempts. Later attempts resolve simultaneous recovery by device-id order while
the generation guard remains the adoption authority. The per-peer outbox and
inbound dedup survive session replacement: ambiguous sends stay ambiguous until
an acknowledgement control message, and resends keep the caller's id. A
platform-neutral network event type maps interface, address, availability and
degradation observations onto path events; no OS watcher is included. Punch V3
keeps its authenticated format and static order after a static baseline only.
The two-peers harness now executes recovery rounds with fresh ticket exchange,
and the scenarios ran in WSL2 and in the VMware Ubuntu VM. Real Wi-Fi/mobile
transition evidence remains blocked.

Round 19 progress: `NetworkEventSource` now has real OS adapters. Windows uses IP
Helper interface/address notifications; Linux uses netlink route notifications
with deduplication, bounded queues and explicit resynchronization after
overflow. Both are non-blocking and typed; unsupported platforms say so.
Applications can deliver fresh tickets through a bounded channel attached to a
peer, with the ticket book still validating identity, generation, expiry and
nonce. Eight-peer recovery runs by default; 16- and 32-peer records run
explicitly. Durable outbox persistence is deferred behind a documented
sealed-store interface because VecSpear has no application-message key
authority. Real Wi-Fi/mobile transition evidence remains blocked.

Round 20 progress: reliability was qualified instead of widened. Five recovery
scenarios ran 30 rounds each in WSL2 and VMware Ubuntu; WSL2 succeeded 150/150
and VMware 147/150, with every failed round followed by a successful one.
Fresh-ticket reconnect, cancellation and forced bounded recovery each passed 30
repetitions per environment, as did the 8-peer recovery stress. Windows adapter
coverage now includes injected interface/address notifications, deduplication,
overflow, concurrent storms and callback-lifetime tests; a real Windows
interface change is still not induced. WSL2 and VMware Ubuntu interoperated
directly (1/1 per side). Punch V3 stays static (ADR 0040), and macOS/Android
adapter requirements are documented without a support claim (ADR 0041).

### 12.5 Phase D --- Router Assistance

- **R6 PCP, NAT-PMP and UPnP IGD**: explicit per-mapping consent, bounded lease
  requests (at most one hour), renewal, cleanup on drop and typed refusal.
  Disabled by default; no automatic mapping; no relay.

Acceptance: a local mock gateway tests request encoding, refusals, lease
renewal and cleanup; no mapping is attempted unless the caller opts in; an
operator-visible record names the requested lifetime and protocol; failure
changes nothing else in the connection path.

### 12.6 Phase E --- Multi-Interface Connectivity

- **R7 Multi-interface candidate selection**: enumerate at most 8 interfaces,
  gather per-interface IPv4/IPv6 host candidates, keep the ticket bounded, and
  make the selection policy observable. Wi-Fi, cellular and Ethernet are
  labels, not claims.
- **Multipath transport**: remains **EXPERIMENTAL at most**. Quinn is
  single-path today; no multipath delivery claim is made.

Acceptance: interface enumeration is explicit and bounded; candidates stay
within `MAX_CANDIDATES`; no interface address appears in telemetry; a forced
interface loss selects another path or fails typed; a two-interface field test
is recorded (BLOCKED here).

### 12.7 Phase F --- Independent Validation

- Linux simulation matrix executed and recorded.
- Opt-in real-world field testing with explicit consent and no hidden
  reporting.
- Cross-platform build and test evidence.
- Reproducible benchmarks and security testing (fuzzing, audit, external
  review).

Acceptance: every scenario in `scripts/net-sim/scenarios.tsv` has a recorded
Linux result; a field report separates network classes and roles; supported
platforms have real evidence; benchmarks are reproducible; no claim outruns the
evidence.

Round 16 progress: the WSL2 Linux lab executed the workspace suite and the
scenario matrix (see `docs/linux-lab.md`). Scenarios for public IPv4/IPv6, LAN,
restricted NAT, symmetric-NAT-like mapping, nested NAT, UDP filtering/blocking,
loss, reordering, latency, address change and temporary filtering were run.
Carrier networks and real devices are still absent, so Phase F stays partial.

### 12.8 Completed capabilities from Rounds 1-12

These are done foundations, not part of the new phase numbering:

- Rust workspace, direct QUIC transport on a pre-bound UDP socket, framed
  bidirectional messaging and bounded admission.
- Ed25519 device identity, signed expiring pairing tickets, session transcript
  binding, replay policy, revocation registry and identity lifecycle.
- UDP hole punching V2 (default) and authenticated V3 (opt-in), with the
  invocation-bound completion handshake. No relay fallback.
- STUN binding client, candidate model and policy, signed ticket exchange and
  bounded discovery records/directory.
- Group membership foundation (identity-bound credentials, epochs, replay
  rejection); no group encryption.
- Path manager and validated migration, stable-id resume and bounded dedup.
- Candidate-pair check list, group topology planning, opaque-ciphertext mailbox,
  durable identity-update log and C ABI foundation.

### 12.9 Current implementation status (updated Round 20)

| Area | Status | Honest limit |
| --- | --- | --- |
| Direct QUIC session | IMPLEMENTED, TESTED | Loopback and same-host LAN address only |
| Punch V2 / V3 | IMPLEMENTED, TESTED | Same-host/WSL2/VMware namespace only; no real NAT traversal evidence |
| Per-ACK punch scheduling | IMPLEMENTED (V2), STATIC (V3) | V2 loopback improvement; V3 static per ADR 0040 |
| Session recovery | IMPLEMENTED (loopback, WSL2, VMware) | 30-round qualification; no transparent migration or exactly-once claim |
| Fresh-ticket recovery protocol | IMPLEMENTED, TESTED | Application supplies the ticket out of band; no signaling service |
| Recovery-aware messaging | IMPLEMENTED, TESTED | At-least-once with a bounded duplicate window, not exactly once |
| Network event interface | IMPLEMENTED (caller-supplied) | No OS interface watcher ships; automatic monitoring not claimed |
| NAT behavior discovery | IMPLEMENTED, TESTED (mock/loopback) | No real NAT; filtering depends on server support; `MESSAGE-INTEGRITY` unverified |
| Connectivity observability | IMPLEMENTED, TESTED | Local-only; percentiles are windowed; no external reporting |
| Network simulation | PARTIAL | 30-round recovery matrix in WSL2 and VMware; carrier NAT still simulated only |
| OS network event adapters | IMPLEMENTED (Windows, Linux) | IP Helper and netlink; macOS/Android unsupported; Windows live change not induced |
| Fresh-ticket exchange channel | IMPLEMENTED | Application-owned bounded channel; no signaling service |
| Durable outbox | DEFERRED | Interface documented; pending delivery is memory-only |
| Multi-peer scale | TESTED (2/4/8/16/32) | Loopback only, explicit attempt permits |
| Platform adapter readiness | DOCUMENTED ONLY (macOS, Android) | Native APIs and lifecycle recorded; no implementation or support claim |
| Path migration / resume | PARTIAL | Initiator-only; manager recovery added; no OS watcher; no Wi-Fi/mobile evidence |
| Multi-candidate engine | IMPLEMENTED (bounded racing) | One adopted session per node |
| IPv6-first selection | IMPLEMENTED | Family planning and bounded fallback; no dual-stack field evidence |
| Router assistance | PLANNED | Deferred past Round 18; disabled by default when implemented |
| Multi-interface / multipath | PLANNED | No interface enumeration, no multipath |
| Group encryption (MLS) | BLOCKED | OpenMLS unavailable offline |
| Language SDKs | PLANNED | C ABI foundation only |

### 12.10 Known limitations and blocked dependencies

- No second physical device or mobile carrier network is available. Linux is
  available through WSL2 and the VMware Ubuntu VM (two independent kernels on
  one host), but that is not carrier NAT, Wi-Fi/mobile handover or a
  multi-device field test. Real NAT/CGNAT and mobility evidence remain blocked.
- OpenMLS is absent from the offline registry; group encryption stays blocked.
- STUN behavior discovery cannot verify `MESSAGE-INTEGRITY` without credentials
  and an HMAC-SHA1 primitive; no such primitive is added.
- A NAT profile cannot predict a future path: filtering may change, the peer's
  NAT is unknown, and firewalls can still drop traffic.
- Punch byte counters are a lower bound and exclude QUIC.
- One node still establishes one session.
- No OS interface watcher, non-Windows vault, hardware signer or language SDK.
- Recovery is bounded and generation-safe, but a peer that rebinds needs a refreshed ticket or discovery; the manager does not invent one.
- Remote revocation notification is not live.

### 12.11 Security and privacy requirements for every phase

1. Direct-first: application payloads travel only over authenticated
   peer-to-peer sessions. No relay, proxy or third-party overlay. The mailbox is
   optional storage for opaque ciphertext and never a data path.
2. Coordination services (STUN, discovery, tickets) exchange metadata only and
   never receive or forward payloads.
3. No homemade cryptography. Use the existing Ed25519 and TLS primitives; do not
   invent STUN integrity, group encryption or revocation formats.
4. Validate all untrusted network input: lengths, transaction ids, sources,
   families, versions and flags, with bounded buffers before allocation.
5. Enforce anti-amplification: requests are small and bounded, replies are never
   sent to unvalidated sources, and no discovery service is operated by this
   workspace.
6. Bound retries, queues, tests, events, samples, mappings and leases.
7. No silent downgrade: a mixed punch version, a missing MLS layer or a failed
   path returns a typed result.
8. Telemetry is local-only and opt-in for export. It carries no raw public IP,
   no payload, no key material and no hidden sender. Any future external
   reporting needs a separately designed privacy boundary and explicit consent.
9. NAT profiles are evidence, never authorization. They do not admit peers,
   bypass QUIC authentication or promise traversal.

### 12.12 Round 17 plan --- Connection recovery and adaptive connectivity

Round 17 continues from 61d8586 and re-scopes the round from the old R6
(router assistance) placeholder to recovery and per-ACK adaptation. R6 stays
planned for a later round; it is not silently dropped.

Dependencies: Round 12 `PathManager`/resume, Round 14 multi-peer manager,
Round 15 generation-safe lanes, Round 16 coordinated racing and bounded pair
scheduling, and the WSL2 Linux namespace lab qualified in Round 16.

Workstreams and acceptance criteria:

- **A (P0) --- failure detection and recovery.** Typed path/session states for
  address change, path failure, prolonged loss and temporary UDP filtering;
  bounded timers separate transient from terminal causes. Recovery first tries
  validated direct path migration where this QUIC side supports it, then a safe
  fresh direct reconnect. It integrates with `PeerManager` generations,
  cancellation, revocation and session replacement. A stale recovery can never
  replace a newer session. Peer identity and caller-supplied stable message ids
  survive a retry. An interrupted session is never reported as recovered
  without an authenticated replacement session. Acceptance: loopback tests for
  one-sided/both-sided address change, temporary filtering, loss, cancellation,
  repeated requests, revocation during recovery and stale-generation
  completion; OS interface watching is explicitly not claimed.
- **B (P1) --- per-ACK adaptive punch scheduling.** Extend `PairScheduler` with
  a bounded per-attempt view that consumes real ACK, probe-seen, timeout and
  success evidence. Adaptation happens inside one punch attempt, not only
  between attempts. Entries, update frequency, probe budgets and memory are
  bounded; stale evidence has TTL, confidence, cooldown and neutral recovery.
  It reorders only already validated targets and never authenticates a peer.
  Punch V2/V3 wire formats and completion checks are unchanged. Acceptance:
  deterministic unit tests plus a repeated-trial benchmark against static
  ordering and Round 16 ordering, reporting success rate, time to
  authenticated connection, probes, bytes, timeouts and CPU. No improvement is
  claimed unless the samples support it.
- **C (P2) --- multi-peer recovery and stress.** Extend the WSL2 namespace
  scenarios with repeated renumbering, longer temporary filtering, mixed
  conditions and concurrent peer recovery. Record topology, peer counts,
  repetitions, success/failure counts, P50/P95/P99 only when the sample size
  justifies them, and overhead. Keep namespace, VM, LAN and NAT evidence
  separate. Unsupported scenarios are reported as such.
- **D (P3, research only) --- shared endpoint architecture.** Document Quinn's
  endpoint-wide versus per-connection migration constraints, socket ownership,
  isolation, failure handling and cancellation. Update ADR 0029 if the evidence
  changes. Do not implement shared-socket punching and do not claim multiplexed
  punching from several QUIC connections on one endpoint.
- **E --- documentation and examples.** Update this plan, architecture,
  connectivity, security/failure model, platform maturity, Linux lab, testing
  docs and runnable examples for recovery and per-ACK scheduling.

Non-negotiable: direct P2P application payloads only; QUIC-first with no
iroh/noq substitution; no relay, TURN, proxy or silent fallback; STUN/DHT/
discovery/coordination never forward payloads; Punch V2/V3 compatibility; no
silent downgrade or identity regeneration; shared `DeviceIdentity` and
generation checks preserved; replay protection and revocation preserved; typed
errors, bounded memory/concurrency and cancellation safety; no homemade
cryptography; no unsupported NAT/CGNAT/migration/cross-platform claims.

Implementation order: plan (this section), recovery state machine and manager
integration, per-ACK scheduler and punch integration, focused tests, benchmark,
Linux scenarios, shared-endpoint research, documentation, full gates, commit.

### 12.13 Round 18 plan --- End-to-end recovery completion

Round 18 continues from 0585367. It closes the Round 17 gap between a typed
recovery state machine and a recovery that actually reconnects two peers with
fresh tickets and preserves message semantics.

Dependencies: Round 12 path manager/resume, Round 14 multi-peer manager,
Round 15 generation-safe lanes, Round 16 coordinated racing, Round 17 typed
recovery and per-ACK V2 scheduling, the WSL2 lab, and the existing VMware
Ubuntu 26.04 test VM.

Workstreams and acceptance criteria:

- **A (P0) --- fresh-ticket recovery protocol.** A peer can supply a freshly
  issued, signed ticket for the peer it is recovering. The manager verifies the
  signature, device identity, lifetime and single-use nonce before the ticket
  can influence an attempt. Acceptance is bound to the recovering peer's
  current generation: a ticket submitted for an older generation, a duplicate
  nonce, a ticket from another identity, an expired ticket or a ticket beyond
  the bounded outstanding set is rejected with a typed error and never retried
  silently. Recovery without a usable fresh ticket fails explicitly after a
  bounded number of attempts instead of reusing a stale address forever.
  Simultaneous recovery resolves to one dialer and one acceptor by device-id
  ordering after the first failed attempt, and the existing generation guard
  remains the final authority on session adoption. Revocation, identity
  supersession and cancellation stay terminal. The trust model is documented:
  tickets are authenticated metadata delivered by an application-supplied
  out-of-band channel; the runtime operates no relay or signaling service.
- **B (P0) --- end-to-end two-peer recovery.** The two-peers harness gains a
  recovery loop. It renumbers one or both sides, refreshes tickets through the
  shared directory, drops and restores simulated UDP filtering where the
  platform permits, and reconnects. Every successful recovery must show a
  fresh authenticated session, an agreed generation, that the old session
  cannot overwrite the new one, accurate delivery states and no duplicate
  application delivery for a stable message id. Scenarios are executed, not
  only listed.
- **C (P0) --- application messaging continuity.** `Outbox` and
  `InboundDedup` from `vecspear-transport::resume` are integrated with the
  manager across recovery. A resend keeps the caller's id; a lost session
  turns sent entries ambiguous, never "definitely undelivered"; an entry is
  removed only after an authenticated acknowledgement control message. The
  receiver deduplicates repeated ids across sessions, re-acknowledges
  duplicates and bounds retained ids and payload bytes. The documented
  guarantee is at-least-once with a bounded duplicate window, not exactly once.
- **D (P1) --- network events.** A platform-neutral `NetworkEvent` interface
  covers interface, address, availability and path-degradation changes and maps
  them onto the existing `PathEvent`. Caller-supplied events stay supported.
  OS watchers sit behind adapters; only adapters that compile and run in this
  environment are implemented, and unmonitored platforms are stated as such.
- **E (P1) --- Punch V3 adaptive scheduling.** Evaluate per-ACK scheduling for
  V3 without changing its packet format or signature verification. ACK
  evidence must be authenticated at V3's protocol level before it can move
  scheduler state, and forged or replayed packets must not poison it. Repeated
  benchmarks compare static and adaptive V3. If safe integration is not
  demonstrated, V3 stays static and the limitation is documented.
- **F --- stress and documentation.** Extend Linux namespace runs with
  concurrent peer recovery, repeated renumbering/filtering, concurrent ticket
  refresh, cancellation/stale-generation races and resource pressure. Report
  sample sizes, success rates, timing distributions, packet counts and
  limitations, keeping simulation evidence separate from real NAT evidence.
  Update architecture, security model, connectivity, messaging guarantees,
  platform support, examples, ADRs and this plan.
- **G --- VMware Ubuntu native validation.** Use the existing
  `G:\vm\ubuntu-test` VM over SSH. Qualify kernel, Rust toolchain, network
  tools, namespaces, nftables and netem; install only what the disposable VM
  needs. Run the workspace gates and the namespace lab natively in Ubuntu, and
  compare WSL2 with VMware without treating their timings as equivalent. The
  VM is not recreated. Cross-environment interoperability is tested only where
  VMware NAT permits it, and NAT/routing limits are diagnosed before any
  VecSpear failure is claimed.

Non-negotiable: direct P2P application payloads only; QUIC-first; no relay,
TURN, proxy forwarding or silent fallback; no homemade cryptography; no silent
downgrade or identity regeneration; Punch V2/V3 compatibility; revocation,
replay protection and identity-generation checks preserved; typed errors,
bounded resources and cancellation safety; no false exactly-once or
transparent-migration claims.

Implementation order: this plan, fresh-ticket book and manager binding,
outbox/dedup integration, focused loopback tests, two-peers recovery loop,
network-event interface, V3 evaluation, stress/Linux runs, Ubuntu VM
validation, documentation, full gates, commit.

### 12.14 Round 19 plan --- Autonomous network awareness and recovery

Round 19 continues from e6e75f5. Round 18 proved recovery with application-
supplied tickets; Round 19 adds OS event sources and completes the two-process
recovery lifecycle.

Dependencies: Round 17 typed recovery, Round 18 fresh-ticket book and
recovery-aware messaging, WSL2, and the VMware Ubuntu 26.04 VM.

Workstreams and acceptance criteria:

- **A (P0) --- OS network event integration.** Platform adapters behind
  `NetworkEventSource`: Windows IP Helper notifications for interface and
  unicast-address changes; Linux netlink route notifications for link and
  address changes. Both deduplicate, bound their queues, expose typed errors,
  are cancellation-safe (drop unregisters), and never busy-poll. Linux handles
  netlink overflow by an explicit resynchronization dump. `ManualNetworkSource`
  stays available. Unsupported platforms return `Unsupported`, never a silent
  no-op. Public telemetry and snapshots carry counts, not private addresses.
  Acceptance: unit tests for parsing/dedup/overflow plus live adapter tests in
  the current Windows and Linux environments; mapping onto `PathEvent` stays
  covered.
- **B (P0) --- complete two-peer recovery lifecycle.** Extend the real
  two-process lab to cover authenticated session, reliable messages, failure,
  explicit application-owned fresh-ticket delivery, replacement
  authentication, stable-id resume, duplicate suppression and
  acknowledgement, for one-sided/both-sided renumbering, temporary filtering,
  simultaneous and repeated recovery, cancellation, removal, re-registration,
  revocation, identity-generation change and expired/replayed/foreign/stale
  tickets. The test channel is a filesystem directory, is documented as test
  signaling only, and never carries VecSpear application payloads. Acceptance:
  executed scenarios with recorded outcomes, not manifest-only rows.
- **C (P1) --- messaging durability.** Investigate opt-in persistence for
  `Outbox` and `InboundDedup`. If implemented: atomic writes, corruption
  detection, bounded entries/bytes/retention, preserved ids and ack state,
  defined crash consistency, and restart tests that prove no accidental
  duplicate delivery. If not safely portable: document the storage interface
  and defer production implementation. Exactly-once is never claimed.
- **D (P1) --- ticket exchange integration.** A transport-independent
  `RecoveryTicketExchange` interface lets an application supply its own
  authenticated signaling path, with asynchronous delivery, timeout,
  cancellation and bounded buffering. Every ticket stays bound to peer
  identity and recovery generation; stale, duplicate, foreign and expired
  tickets are rejected. Signaling stays separate from payload transport. No
  mandatory signaling service, relay, TURN or proxy is added. A runnable
  in-process example is included.
- **E (P1) --- multi-peer stress and reliability.** Exercise 2, 4, 8, 16 and
  the configured maximum peers, simultaneous recoveries, event storms, lost
  notifications, ticket-book exhaustion, outbox/dedup exhaustion,
  cancellation during authentication, repeated address changes and restart
  with pending delivery. Report sample sizes, success rate, time to
  authenticated replacement, message loss/duplicates, ticket latency,
  memory/CPU and rejected operations. No unsupported statistical claims.
- **F --- security and documentation.** Review ticket lifecycle and replay,
  event spoofing/malformed input, resource exhaustion, identity supersession,
  revocation, persistence crash consistency and signaling trust boundaries.
  Update ADRs and docs. Punch V3 stays static unless independent evidence
  justifies a change.

Non-negotiable: direct P2P application payloads only; QUIC-first; no relay,
TURN or proxy forwarding; no silent downgrade; Punch V2/V3 compatibility;
identity-generation checks, replay protection and revocation preserved; typed
errors and bounded resources; cancellation-safe lifecycle; no homemade
cryptography; no unsupported platform or network claims.

Implementation order: this plan, OS adapters, two-peer lifecycle harness,
ticket exchange API, durability investigation, stress matrix, security/docs,
verification, commit.

### 12.15 Round 20 plan --- Reliability qualification and platform hardening

Round 20 continues from af7f629. It qualifies Round 19's reliability claims
with repeated trials and hardens platform boundaries instead of adding a new
protocol.

Dependencies: Round 17 typed recovery, Round 18 fresh-ticket recovery and
messaging continuity, Round 19 OS adapters and scale records, WSL2 and the
VMware Ubuntu 26.04 VM.

Workstreams and acceptance criteria:

- **A (P0) --- recovery reliability qualification.** Extend the Linux labs to
  at least 30 independent trials per critical scenario where practical:
  one-sided renumber, both-sided renumber, temporary filter, repeated filter,
  lossy/delayed path, concurrent multi-peer recovery, fresh-ticket plus
  simultaneous recovery, and cancellation/stale-generation races. Report per
  environment: attempts, successes, failures with reasons, recovery latency
  distribution, timeouts/retries, probes, bytes, duplicate suppression and
  acknowledgement results. Do not hide failed trials. Small samples get no P95
  or P99 claim.
- **B (P1) --- Windows adapter qualification.** Exercise initial seeding,
  interface and address notifications, deduplication, callback lifetime and
  Drop, resync after missed events, concurrent storms, overflow and shutdown
  races through safe seams or injected notifications. Never disable host
  interfaces, change routes or edit the firewall to induce an event. Keep
  injected evidence separate from real interface-change evidence.
- **C (P1) --- cross-environment interoperability.** Inspect WSL2 and VMware
  routes/NAT first. If routing permits, test ticket exchange, authenticated
  connect, recovery and messaging between independent processes. Otherwise
  record the exact limitation. Never blame VecSpear for infrastructure
  routing, and never modify host networking without authorization.
- **D (P2) --- Punch V3 adaptive scheduling.** Establish which ACK/probe
  evidence is authenticated, ensure only verified evidence can move scheduler
  state, preserve V3 format, signature semantics, verification and probe
  budgets, and compare static vs adaptive under delayed/lossy/reordered
  scenarios. Keep V3 static if the evidence is insufficient.
- **E (P2) --- platform readiness.** Document macOS and Android native APIs,
  lifecycle constraints and the platform-neutral contract. Add compile checks
  only where targets and dependencies already exist. Interface definitions or
  cross-compilation are not support claims.
- **F --- persistence and messaging guarantees.** Keep payload persistence
  application-owned. Ensure `DurableResumeStore` documentation covers
  application encryption, atomic storage and corruption, retention/deletion,
  restart behavior, at-least-once delivery and the bounded duplicate window.
  No VecSpear-generated key, no exactly-once claim.

Non-negotiable: direct P2P application payloads only; QUIC-first; no relay,
TURN or proxy forwarding; no silent downgrade; Punch V2/V3 compatibility;
identity-generation, replay and revocation checks preserved; typed errors,
bounded resources and cancellation safety; no homemade cryptography; no
unsupported NAT or platform claims.

Implementation order: this plan, git synchronization, Windows adapter seams
and tests, recovery trial matrix, cross-environment routing probe, V3 evidence,
platform readiness docs, persistence docs, verification, commit.

### 12.16 Round 22 plan --- Path resilience, diagnostics and scalability

Status: COMPLETE on 2026-12-24, continuing Round 21 at commit `1de4361`.
Historical sections above are retained unchanged.

Results recorded for this round:

- Path resilience: a per-peer path epoch and watch cancel in-flight
  prepare/bind, punch, QUIC connect/handshake, authentication and adoption,
  close all lanes and sockets, enforce `max_path_restarts`, and re-check
  generation and the explicit attempt epoch under the slot lock before adoption.
  Deterministic tests cover invalidation during punch, before adoption, stale
  generation/epoch rejection, restart budgets, cancellation and fresh-ticket
  recovery. A normal reconnect after a stale `Reconnecting` state now resumes
  rather than exiting its attempt loop.
- Diagnostics: bounded per-attempt ring plus saturating `AttemptSummary`,
  explicit path epoch, lane and bounded phase/timeout/adoption/cancel fields,
  success metrics from `SessionMetrics`; snapshots and diagnostics carry no
  addresses, payloads or secrets. `NodeConfig::attempt_phases` emits ordered
  live `AttemptPhase` events and the two-peers example writes them to
  `--phase-log`.
- Scale measurement on this Windows host (loopback, 4 worker threads, one-time
  smoke labelled `smoke`): 2, 4, 8, 16 and 32 peers connected 100% with
  one lane and one attempt per connection; 32 peers used about 7.43 MB peak
  heap, 7.24 MB steady heap, 192 alive tasks, 64 UDP sockets, 342-byte encoded
  tickets, 8448 total queue capacity, 0 queue rejections, and about 320 ms for
  one peer's fresh-ticket recovery while the other 31 sessions stayed up.
  Three repeated trials per size also passed; later 32-peer trials settled near
  1.6-1.8 MB heap. These are host-local measurements, not capacity claims.
  IPv6 loopback smoke passed.
- Network simulation in WSL2 Ubuntu 26.04 (kernel 6.18.26.1) on 2026-12-24:
  all 13 two-peers recovery and phase-triggered rows passed; all 7 phase
  triggers reported `observed=1`; `phase_renumber_punch` and
  `recovery_renumber_client_slow` recorded a `quic` phase timeout before a later
  attempt succeeded. `recovery_multi_peer` and `recovery_under_pressure` were
  recorded `SKIP` (runtime manager stress harness, not the single-pair driver).
  VMware was not executed and is not claimed.
- Gates on Windows: `cargo fmt --check`, strict Clippy all targets, workspace
  tests (including doc tests), Rustdoc with `-D warnings`, licenses and
  `cargo audit` passed. The seven-job CI workflow structure is preserved and
  the documentation job now sets `RUSTDOCFLAGS=-D warnings`. Linux WSL2 build
  and the matrix run succeeded; remote GitHub Actions results are not claimed.


Goal: make an in-flight attempt react correctly when the network changes,
record bounded per-attempt evidence for every terminal path, and measure what
the manager actually uses at 2, 4, 8, 16 and 32 peers. Reliability and correct
lifecycle behavior outrank feature count.

Dependencies:
- Round 21 recovery tickets, generation checks, bounded race lanes, OS network
  event adapters and the Linux net-sim lab are the base. No new external crate
  is planned; memory and CPU are read from the OS or a test allocator.
- Direct P2P payload transport only; QUIC-first; no relay, TURN or proxy.
  Punch V2/V3 wire compatibility, DeviceIdentity, revocation, replay
  protection and generation checks stay unchanged.

#### A (P0) --- In-flight path recovery

The manager learns about path changes through a bounded per-peer epoch that
is bumped by network events (address change, interface loss/restoration,
degraded path). An attempt captures the epoch when it starts and is cancelled
when the epoch moves:
- candidate preparation and bind;
- UDP punch and punch acknowledgement;
- QUIC connect/handshake;
- VecSpear authentication;
- session adoption.

Rules:
- Cancelling an attempt aborts every lane and closes its socket; a cancelled
  attempt can never adopt a session. Adoption re-checks generation *and*
  epoch under the slot lock.
- A path change does not bump the recovery generation. It discards a fresh
  ticket that was issued for the old path (a new authenticated ticket is
  required for the next attempt) and is retried with bounded, jittered
  backoff.
- Path restarts have their own small budget (`max_path_restarts`) so network
  flaps cannot loop forever, and they never bypass `max_attempts`.
- Punch timeout and QUIC handshake timeout stay distinct in the recorded
  evidence, even though both map to the existing `Timeout` failure class.
- Retry jitter is derived from peer id, generation, attempt and epoch, so
  retries are bounded and peers do not retry in lockstep.
- Existing V2/V3 punch behavior is untouched: this is lifecycle handling
  around an attempt, not a wire change.

Acceptance: deterministic tests for invalidation during punch, during QUIC
handshake and before adoption; a stale epoch/generation cannot replace a
newer session; repeated path changes stop at the budget; punch and handshake
timeouts are distinguishable in diagnostics; V2/V3 tests still pass.

#### B (P0) --- Per-attempt diagnostics

Add a bounded local attempt log plus aggregate counters per peer and for the
manager snapshot. Each terminal record carries only non-secret fields:
- peer id and attempt number, recovery generation, lane index and lane count;
- candidate family (IPv4/IPv6) and terminal phase
  (ticket, candidate, punch, punch-ack, QUIC connect, QUIC handshake,
  authentication, adoption, resource, other);
- punch timeout class and counters (probes/acks) when a punch timed out;
- QUIC/authentication timeout kinds;
- adoption accepted/rejected reason;
- cancellation/recovery reason;
- outcome and duration; for success, punch/QUIC/auth durations and punch
  packet counters from `SessionMetrics`.

Never recorded: raw IP addresses, payload bytes, private keys, credentials or
error strings from a peer. The history is a fixed-capacity ring
(default 32 per peer, 0 disables history, hard cap 256); counters are fixed
size. Recording happens under the existing slot lock without I/O, awaits or
allocation beyond the ring push, so connection timing is not materially
changed.

Acceptance: every terminal and cancellation variant is covered by a
deterministic test; a snapshot contains no address or secret; the ring and
counters stay bounded under repeated failures.

#### C (P1) --- Scalability and resource instrumentation

Extend the manager stress coverage to 2, 4, 8, 16 and 32 peers and report:
peak and steady-state heap, wall time/CPU, alive tasks, active sockets, active
lanes, attempts per connection, ticket overhead, recovery latency, success
and timeout rates, queue capacity used and rejected operations. One-time
smoke runs are labelled separately from repeated trials. Local simulation is
not evidence of production capacity.

Acceptance: one repeatable test entry point prints a table per peer count;
bounds (peers, lanes, queues, sockets) are asserted; the default test suite
stays fast and deterministic, with larger runs opt-in or ignored by default.

#### D (P1) --- Network recovery matrix

Extend the net-sim manifest and driver with phase-triggered actions:
renumber during punch, renumber during QUIC handshake, UDP blackhole during
punch, filtering after punch acknowledgement, loss/jitter during handshake,
interface loss and restoration, repeated changes, simultaneous multi-peer
recovery and recovery under resource pressure. The two-peers harness writes a
live phase marker (derived from connectivity metrics) so the script acts in
the intended phase; each run records the exact phase that failed and whether
recovery succeeded.

Acceptance: every scenario has a manifest row, a bounded duration and a
recorded PASS/FAIL/SKIP with the observed phase. WSL2 runs use the netns
wrapper; VMware is only claimed when it actually ran there.

#### E (P1) --- CI reliability

Keep the repaired seven-job CI structure (fmt, build on Linux+Windows, clippy
on Linux+Windows, test on Linux+Windows, docs, audit, licenses). Linux and
Windows stay required. Strict Clippy (`-D warnings`) and Rustdoc
(`-D warnings`) stay. No macOS job is added. New deterministic tests join the
existing test job; environment-dependent stress and net-sim scenarios stay
out of CI or behind an explicit ignore. No `continue-on-error`.

Acceptance: all seven jobs pass on both platforms; no new job and no masked
failure.

Non-negotiable invariants: direct P2P payload transport only; QUIC-first; no
relay/TURN/proxy; no silent downgrade; Punch V2/V3 compatibility; preserved
DeviceIdentity, revocation, replay and generation checks; typed errors,
bounded resources and cancellation safety; no homemade cryptography; no
unsupported platform or network claims.

Deferred: adaptive Punch V3, shared-socket punching, multipath, router
assistance and relay infrastructure. Only investigated if current evidence
shows a concrete need.

Implementation order: this plan section, attempt epoch and cancellation,
diagnostics, focused tests, scalability instrumentation, net-sim matrix,
Windows/WSL2 verification, planned.md status, commit.

## 12A. Legacy product phase plan (superseded; retained for history)

### Phase 0 --- Repository and Architecture Foundation

Deliver: - Rust workspace skeleton. - `README.md` and this
`planned.md`. - `docs/architecture.md`. - `docs/protocol.md`. -
`docs/security-model.md`. - `docs/connectivity.md`. - Dependency
evaluation and ADRs. - Threat model and Phase 1 test plan.

Acceptance: - No speculative dependency is adopted without evidence. -
Direct-only requirements and relay prohibition are explicit. - Open
technical risks are documented.

### Phase 1 --- Two-Peer Direct Connectivity PoC

Implement: - Minimal Tokio runtime. - Device identity suitable for
authenticated test peers. - Candidate representation and address
validation. - STUN-based observed address discovery. - LAN direct
connection. - IPv6 direct connection where available. - UDP hole-punch
coordination prototype. - Direct QUIC session. - Bidirectional bounded
binary frame exchange. - Connection timeout, retry, cancellation, and
diagnostics.

Acceptance: - Two independent processes exchange data in both directions
over a verified direct path. - Tests identify the actual selected
local/remote socket addresses. - No relay transport is linked or
invoked. - A failed direct attempt returns a clear error rather than
silently changing paths. - LAN tests pass; IPv6 and NAT results are
reported honestly. - Logs do not expose private keys or message
plaintext.

Do not start group messaging until this phase is demonstrably working.

### Phase 2 --- Identity and Authenticated Sessions

Deliver: - Persistent device identity. - Peer authentication bound to
the connection. - Key storage abstraction. - Replay protection and
protocol validation. - Security tests.

Acceptance: - Unknown or impersonated peers are rejected. - Reconnection
preserves device identity. - Malformed and replayed frames are rejected.

### Phase 3 --- Group Messaging and E2EE

Deliver: - OpenMLS integration. - Group creation and invitation. -
Membership changes and authorization. - Encrypted group messages. -
Bounded mesh and gossip. - Message deduplication and acknowledgements.

Acceptance: - At least five test peers can exchange authenticated
encrypted messages over direct peer links. - Removed members cannot
decrypt messages from later group epochs. - Duplicate propagation does
not create duplicate visible messages. - Direct-only policy remains
enforced.

### Phase 4 --- Persistence and Synchronization

Deliver: - SQLite backend. - Append-only encrypted message log. - Sync
cursors and bounded history queries. - Merkle reconciliation. - Crash
recovery and retention policy.

Acceptance: - Restarted peers recover local state. - Reconnected peers
synchronize missing records from available peers. - Conflicting or
invalid group state is rejected. - Missing history is reported rather
than fabricated.

### Phase 5 --- FFI and SDKs

Deliver: - Stable C ABI. - C header and ABI documentation. - Kotlin SDK
and example. - C# SDK and example. - Swift binding feasibility report. -
Cross-language conformance tests.

Acceptance: - Rust, Kotlin, and C# applications can join the same test
group and exchange messages. - Memory ownership and shutdown tests
pass. - No private keys or Rust internal pointers are exposed.

### Phase 6 --- Hardening and Release Candidate

Deliver: - Fuzzing and property-based tests. - Dependency and license
audits. - Network impairment tests. - Performance benchmarks. -
Documentation and packaging. - Compatibility policy and release
checklist.

Acceptance: - CI passes on supported targets. - Security and known
limitations are documented. - No relay fallback exists in Direct-only
builds/configurations. - Performance claims are supported by
reproducible measurements.

## 13. Test Matrix

Test at minimum:

-   Same LAN, IPv4.
-   Same LAN, IPv6.
-   Different networks with public IPv6.
-   Home router IPv4 NAT.
-   Double NAT.
-   Mobile carrier CGNAT.
-   Symmetric NAT / endpoint-dependent mapping where reproducible.
-   UDP-restricted networks.
-   TCP-restricted networks.
-   Firewall-denied inbound traffic.
-   Wi-Fi to mobile-data network changes.
-   Sleep, wake, process restart, and abrupt disconnect.
-   Multiple peers and concurrent message propagation.

Record: - Direct connection success rate by network class. - Connection
establishment P50/P95. - RTT and packet loss. - Reconnection time. - CPU
and memory. - Bandwidth and retransmissions. - Number of candidate
attempts. - Failure reason distribution.

Never publish a single success percentage without sample size, network
categories, and test methodology.

## 14. Agent Operating Rules

1.  Read `planned.md` before every implementation session.
2.  Work phase by phase; do not skip acceptance criteria.
3.  Inspect the existing repository before changing files.
4.  Preserve user changes and avoid destructive operations.
5.  Do not add dependencies without checking maintenance, license,
    security, and platform support.
6.  Do not fabricate test results or claim untested functionality works.
7.  Run formatting, linting, unit tests, and relevant integration tests
    after each meaningful change.
8.  Keep `planned.md` updated with completed work, evidence, blockers,
    and next steps.
9.  Record architectural changes in ADRs and update related
    documentation.
10. Do not implement relay forwarding, server-side message storage, or
    hidden relay fallback.
11. Do not implement UI or unrelated application features in this
    repository.
12. Ask before making irreversible repository, signing, publishing, or
    deployment changes.

## 15. First Agent Session

The first session must:

1.  Inspect repository status, existing files, Rust toolchain, and
    target platforms.
2.  Create or reconcile the workspace without deleting existing work.
3.  Review current official documentation for candidate dependencies.
4.  Write the architecture, threat model, protocol outline, connectivity
    design, and ADRs.
5.  Identify whether strict direct-only QUIC is feasible with selected
    libraries.
6.  Define a minimal Phase 1 two-peer acceptance test.
7.  Implement only a minimal LAN direct-connectivity prototype if the
    architecture and dependency review are complete.
8.  Run tests and report exact commands and results.

### Required final report

-   Files created or modified.
-   Architecture and dependency decisions.
-   Current phase and completed acceptance criteria.
-   Commands executed and actual test results.
-   Known limitations and unresolved risks.
-   Next smallest actionable task.

**Do not claim VecSpear is production-ready until the relevant
acceptance criteria have been tested and evidenced.**

---

## 16. Implementation Progress

**Current status (Round 20):** Phase A is implemented. Phase B has coordinated
racing, generation-safe adoption, bounded pair scheduling and per-ACK V2
scheduling. Phase C has OS network event adapters for Windows and Linux,
bounded fresh-ticket exchange, recovery-aware reliable messaging and scale
records up to 32 loopback peers. Round 20 qualified recovery with 30-round
matrices in WSL2 and VMware Ubuntu and proved direct WSL2 <-> VM
interoperability. One shared `NodeIdentity` serves all peers. Punch V3 remains
static. Durable outbox persistence is deferred behind a documented sealed-store
interface. Real NAT/CGNAT, carrier, Wi-Fi/mobile and multi-device field evidence
remain blocked. OpenMLS group encryption remains blocked. The detailed
round-by-round log follows.

### Session 2026-12-22 - Phase 0 complete, Phase 1 PoC implemented

Environment: Windows 11 (10.0.26200), Rust 1.99.1 stable
(x86_64-pc-windows-msvc), single host. Repository started with only
`planned.md`.

Completed Phase 0 deliverables:
- Rust workspace (`Cargo.toml`, `rust-toolchain.toml`, `.gitignore`).
- `README.md`, `docs/architecture.md`, `docs/protocol.md`,
  `docs/security-model.md`, `docs/connectivity.md`, `docs/testing.md`.
- Dependency and architecture decisions recorded in `docs/adr/` (0001-0009 at
  that time; the directory now contains 0001-0013 and is authoritative).
- Threat model (security model) and Phase 1 test plan (testing.md).

Completed Phase 1 prototype:
- Tokio runtime, Ed25519 device identity, signed/expiring pairing tickets.
- Candidate model with address validation policy.
- STUN binding client (RFC 5389 subset) tested against RFC 5769 vectors and a
  mock server over IPv4/IPv6 loopback.
- Coordinated UDP hole punching on the QUIC socket, bounded by timeout,
  interval and probe count; ICMP resets ignored.
- Direct QUIC (quinn 0.11.12 + rustls 0.23 ring) with application-layer
  Ed25519 authentication bound to the QUIC session via the TLS 1.3 exporter
  (RFC 8446 section 7.5, updating RFC 5705).
- Bounded bidirectional frame exchange, ping/pong, message frames.
- Two-process example and end-to-end test; no relay code or dependency.

Test evidence:
- `cargo fmt --all -- --check`: pass.
- `cargo clippy --workspace --all-targets -- -D warnings`: pass.
- `cargo test --workspace`: 64 passed, 0 failed (as of that session; current
  count and inventory are in docs/testing.md).
- Two processes exchanged messages both ways over direct QUIC on IPv4
  loopback, IPv6 loopback and the host LAN interface address (192.168.187.1).
- Direct-only guard test confirms Cargo.lock has no iroh family, noq,
  TURN/coturn, WebRTC/str0m or libp2p relay/DCUtR packages (authoritative list
  in crates/vecspear-transport/tests/direct_only.rs).

Phase 1 acceptance status:
- Two independent processes exchange data both directions over a verified
  direct path: PASS on this host (loopback and LAN interface address).
- Tests identify selected local/remote socket addresses: PASS.
- No relay transport linked or invoked: PASS (name-based dependency guard +
  code review; the guard is not a behavioral proof).
- Failed direct attempt returns a clear error: PASS (`PunchError::TimedOut`,
  `NodeError::NoCandidates`).
- LAN tests pass: PARTIAL - same host via LAN interface address, not two
  physical devices.
- IPv6: PASS on `::1`; no LAN IPv6 test.
- NAT results: NOT TESTED (single host; no NAT/CGNAT/firewall scenarios).
- Logs do not expose private keys or message plaintext: PASS (test assertion;
  Debug redaction).

Open blockers / risks:
- No second physical device or variable NAT environment; NAT traversal claims
  are unverified.
- TLS accepts any certificate; peer identity relies on the VecSpear auth
  exchange (needs external review).
- No separate candidate-racing layer (punch already races candidates),
  mDNS/DHT discovery, persistence, group/MLS, storage, sync or FFI yet.
- License file not added; license choice needs owner approval.
- One session per node; socket is consumed.

Next actionable tasks:
1. Test on two physical devices on the same LAN, then behind a home NAT; record
   success rate, P50/P95 and failure reasons.
2. Add candidate racing with bounded attempts and first-winner cancellation.
   [Superseded: punch already races candidates; remaining work is parallel QUIC
   attempts and connection migration (docs/architecture.md section 7).]
3. Begin Phase 2: persistent device identity with injectable key storage,
   replay protection tests, malformed-frame security tests.

### Session 2026-12-22 (second session) - Phase 1 validation tooling and audit

Phase 1 remains INCOMPLETE. No real-device NAT validation has been performed,
so Phase 2 was not started, per instructions.

Audits performed (four parallel read-only subagents): socket reuse path,
identity/ticket binding, TLS exporter authentication, direct-only/no-forwarding.
No High or Medium findings. Docs were corrected where they overstated the
name-based dependency guard.

Code changes:
- Transport API now requires an expected `DeviceId` for both connect and
  accept; unpinned accepts are no longer possible.
- Added exporter-derived, symmetric `session_id` and transport phase timings.
- Ticket verification now authenticates the signed body before applying
  candidate policy.
- Fixed Windows ICMP-reset handling in punch: resets are ignored but paced by
  the probe interval instead of burning the probe budget in milliseconds.
- Nonces and message ids now use CBOR byte strings (serde_bytes).
- `two-peers` gained JSONL probe output (`--json`, `--json-out`), per-attempt
  metrics, nearest-rank P50/P95 summaries, multi-attempt runs in directory mode,
  and manual ticket exchange for two devices (`--peer-ticket`,
  `--peer-ticket-stdin`).
- Fixed a reporting bug where the JSON `local_addr` field contained the punch
  peer address instead of the session local address.
- Added tests: socket/port identity through punch and QUIC (IPv4/IPv6),
  exporter session-id symmetry and uniqueness, spoofed punch redirect rejected
  by identity, dead-candidate pacing, structural no-payload-path, member
  manifest relay guard.

Evidence (this host):
- `cargo fmt --check`, `cargo clippy -D warnings`: pass.
- `cargo test --workspace`: 71 passed, 0 failed (as of that session; current
  count in docs/testing.md).
- Loopback probe, 5 attempts: 5/5 success, P50 36 ms, P95 87 ms, session ids
  matched across processes. [docs/testing.md records the retained run as P50
  37 ms / P95 82 ms; the 36/87 figures are not reproducible from the retained
  samples.]
- LAN interface address (same host): 1/1 success, 90 ms.
- IPv6 loopback: 1/1 success, 91 ms.
- Stale-ticket failure: typed `punch_timeout`, 20 probes over 2.1 s, no fallback.
- NAT/CGNAT: NOT TESTED. No success rate is claimed.

Blockers:
- Requires two physical devices and at least two independent NAT networks;
  this environment has one host.
- No second IPv6 LAN network for a LAN IPv6 test.
- License choice still pending owner approval.

Next required manual test:
1. Run `docs/connectivity.md` section 9.1 on two physical devices on the same
   LAN, collect JSONL, aggregate, record success rate and P50/P95.
2. Then run section 9.2 across two independent home NATs and section 9.3 for
   CGNAT. Phase 1 acceptance stays open until those results are recorded.

### Session 2026-12-22 (third session) - connectivity hardening checklist

Phase 1 remains INCOMPLETE; real-device NAT evidence is still missing.

- [x] Fix duplicate-candidate bind failure (host and STUN may report the same
      address; dedupe by highest priority before signing the ticket).
- [x] Preserve ticket candidate priority in the punch target order.
- [x] Tolerate per-candidate send errors and transient ICMP receive errors.
- [x] Drain queued datagrams per punch round (bounded) so acks are not starved.
- [x] Add packet-loss and jitter punch test through a lossy UDP relay.
      [The relay delay is deterministic; "jitter" is older wording.]
- [x] Add NAT mapping-behavior classification (endpoint-independent,
      address-dependent, address-and-port-dependent, inconclusive) with
      explicit "not a reachability guarantee" documentation (ADR 0010).
- [x] Expose mapping behavior in the runtime and the JSONL probe.
- [x] Add malformed-input and ticket-limits regression tests.
- [x] Add stable benchmarks for frame codec and loopback establishment /
      message throughput with sample counts.
- [x] Document port-mapping (NAT-PMP/PCP/UPnP) and TCP-direct evaluation;
      implement nothing that cannot be validated against real equipment
      (ADR 0011).
- [x] Update connectivity, testing, architecture, security-model docs and
      record honest limitations.

Evidence for the checked items (same host as before):

- `cargo test --workspace`: all tests pass (see `docs/testing.md` for counts).
- Connectivity additions: duplicate/priority normalization, lossy relay
  (1-in-3 loss + deterministic 2 ms delay; older text says jitter), queued-datagram
  drain, unreachable candidate alongside a live one, mapping classification
  matrix and mock STUN discovery.
- Runtime: duplicate STUN mappings no longer make `Node::bind` fail; mapping
  behavior exposed and emitted as a `nat` JSON event.
- Re-audit fixes: oversized UDP datagrams no longer abort punching
  (Windows `WSAEMSGSIZE`), IPv4-mapped IPv6 is policed as IPv4, and `accept`
  skips wrong-identity connections instead of failing the legitimate peer.
  Details in `docs/security-model.md` section 4b.
- Benchmarks (release, this host):
  - codec, Message with 1024 B payload, 20000 samples:
    encode p50 0.5 us / p95 0.6 us, decode p50 0.4 us / p95 0.5 us.
  - loopback establishment, 50 samples: p50 10.3 ms, p95 11.3 ms,
    p99 17.4 ms.
  - loopback throughput, 2000 x 1024 B messages: 37.1 ms, 52.6 MiB/s,
    53891 msg/s.
- Still NOT done (needs real devices): LAN, independent NAT and CGNAT runs,
  and any claim about real-world traversal success.

Phase 1 acceptance status:

- [x] Reproducible procedures (`docs/connectivity.md` section 9).
- [x] Authentication assumptions verified by audit and tests
  (`docs/security-model.md` sections 4a/4b).
- [x] Reliable diagnostics: typed failures, JSONL probe, percentiles,
  mapping-behavior label.
- [x] Documented evidence for loopback, IPv6 loopback and same-host LAN.
- [ ] Real-device LAN, independent home NAT and CGNAT evidence with recorded
  sample sizes and failure kinds.
- [ ] License decision by the project owner.

### Session 2026-12-22 (fourth session) - parallel-agent milestone

Five agents worked in parallel on one workspace (not a git repository); the
Lead integrated their work. The integrated changes are listed below. No new
dependencies were added. Phase 1 remains INCOMPLETE: no real-device NAT/CGNAT
evidence exists. Phase 2 was not started.

Lead-run gates:
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS.
- `cargo test --workspace`: 154 passed, 0 failed (inventory in docs/testing.md).

Completed this milestone:
- [x] Ticket replay policy: `TicketReplayCache` in `ticket.rs` (bounded TTL
      cache, key = issuing `DeviceId` + ticket nonce, up to 4 in-flight
      attempts per ticket, commit on success, abort or guard-drop on failure,
      capacity 1024 fails closed, metrics). Wired through
      `NodeConfig::replay: Option<Arc<TicketReplayCache>>`; `Node::connect` /
      `accept` begin after ticket verification and commit only after an
      authenticated session. The example shares one cache across attempts and
      reports replay metrics in the summary. In-memory only; no persistence.
      ADR 0012.
- [x] `VerifiedTicket` fields private, with `device_id()`, `public_key()`,
      `nonce()`, `candidates()` and `expires_at()` accessors.
- [x] Punch hardening: per-target probe budget, transient send errors retried
      to the deadline, transient ICMP receive errors paced, deadline-bounded
      queue drain, non-blocking ack sends, target normalization.
- [x] STUN hardening: oversized datagrams ignored, malformed server responses
      no longer abort discovery, conservative mapping classification
      (contradictory observations yield `not-endpoint-independent`, never
      endpoint-independent or a specific dependent label). ADR 0010.
- [x] Transport bounds: `TransportConfig::max_pending_incoming` (16) and
      `max_accept_attempts` (64); bounded quinn incoming buffers; accept
      deadline includes authentication;
      `TransportError::ConnectionAttemptLimit`. The public struct addition is
      a pre-1.0 breaking change for exhaustive external literals.
- [x] Field tooling: `two-peers` flags `--network-class`, `--device`, `--os`,
      `--punch-secs`, `--connect-secs`, `--handshake-secs`; JSONL start
      metadata, own candidates, connection status, message/RTT counters,
      structured failure punch counters and summary replay metrics. New
      `aggregate` binary groups by `(network_class, role)`, applies
      P50/P95/P99 gates (5/20/100) and exits 1 on malformed lines. See
      `docs/proposals/field-tooling.md`.
- [x] Reliability: 20 new tests across `platform_udp` (7), `reliability` (7)
      and `platform_transport` (6); repeated runs 30/30, 10/10, 10/10 (recorded
      in `docs/proposals/platform-reliability.md`). Known residual: under
      bidirectional loss one side can complete punch and stop acking, stranding
      the peer until its deadline (typed `TimedOut`). Mitigations are proposed
      in `docs/proposals/platform-reliability.md` but NOT implemented.
- [x] Security: no High findings remained after fixes. Punch-ack redirect is an
      accepted DoS (identity rejects the impostor); replay is bearer-style
      across processes and restarts; the TLS verifier is permissive by design.
      See `docs/proposals/security-hardening.md` and
      `docs/security-model.md` section 4c.
- [x] Documentation: README, architecture, protocol, connectivity, security
      model and testing updated. ADRs 0004 (TLS 1.3 exporter citation), 0005
      (STUN size and behavior), 0007 (punch details and known limitation), 0008
      (authoritative guard list) and 0010 (conservative classification)
      amended; ADRs 0012 (ticket replay) and 0013 (connectivity evidence
      policy) added.

Phase 1 acceptance status (fourth session):
- [x] Reproducible procedures (`docs/connectivity.md` section 9,
  `docs/proposals/field-tooling.md` section 4).
- [x] Authentication assumptions verified by audits and tests
  (`docs/security-model.md` sections 4a/4b/4c).
- [x] Reliable diagnostics: typed failures, JSONL probe, aggregate report,
  percentile gates, mapping-behavior label.
- [x] Documented evidence for loopback (IPv4/IPv6), same-host LAN-interface and
  loopback loss/delay resilience.
- [x] Ticket replay policy (in-memory) and QUIC incoming/accept resource bounds.
- [x] Stable benchmarks for frame codec and loopback establishment/throughput
  with sample counts.
- [ ] Real-device LAN, independent home NAT and CGNAT evidence with recorded
  sample sizes and failure kinds.
- [ ] License decision by the project owner.

Blockers unchanged: one host, no second IPv6 LAN, no independent NAT/CGNAT,
license pending. Next required manual test: `docs/connectivity.md` section 9.1 on
two physical devices, then 9.2 and 9.3; aggregate with the `aggregate` binary.

### Session 2026-12-22 (fifth session) - six-agent parallel milestone

Six agents worked concurrently on one shared workspace (not a git repository),
so strict per-file ownership replaced worktrees. The Lead reviewed and
integrated all results. No new dependencies were added, no relay path exists,
and Phase 2 was not started.

Lead-run gates after integration:
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS.
- `cargo test --workspace`: 254 passed, 0 failed, 1 ignored (punch ack-drain
  benchmark; inventory in `docs/testing.md`).

Completed this milestone:
- [x] Replay/identity lifecycle audit (`docs/proposals/replay-lifecycle.md`):
      no High/Medium findings. 30 new tests (16 replay, 14 identity). Low
      findings: per-process in-memory replay, clock rollback after an expiry
      purge, public `purge_expired` trusting its caller's clock, issuer nonce
      reuse aliasing tickets (issuer self-DoS), capacity held up to the 24 h
      maximum TTL. Durable replay is deferred; no storage was added.
- [x] Connection admission (`docs/proposals/connection-admission.md`):
      `TransportConfig::admission` with `AdmissionLimits` (10 s window,
      32 attempts per source IP, 256 per node, 256 tracked peers). Over-budget
      incoming handshakes are refused before QUIC accept; IPv4-mapped IPv6 is
      normalized; expired entries are purged, then the oldest is evicted.
      9 admission tests. Still no cap on established sessions. Pre-1.0
      `TransportConfig` field addition.
- [x] Punch reliability (`docs/proposals/punch-reliability.md`): after the
      first ack, send a two-ack burst and drain for at most three probe
      intervals (ending after one quiet interval), answering retransmitted
      probes. Bounded, no queue, no wire change. One-sided ack loss went from
      0/20 to 20/20 completions in the release microbenchmark; the cost is
      about one probe interval per successful punch (clean case 0.5 -> 31 ms at
      a 20 ms interval). Cross-family targets are fitted to the socket family
      or dropped; no family-reachable target now yields `NoCandidates`.
      6 deterministic loss/delay tests.
- [x] Parser quality: 40 deterministic malformed-input tests (protocol 12,
      connectivity 22, transport 6). Fuzz targets for frame decode/split, STUN
      response and ticket decode/verify are documented in
      `docs/proposals/fuzzing.md` but were NOT committed or executed:
      cargo-fuzz, nightly and libFuzzer are unavailable offline.
- [x] Field validation round 2
      (`docs/proposals/field-validation-round2.md`): LAN IPv4 and global/ULA
      IPv6 procedures, home-NAT and CGNAT metadata, failure-kind table, Wilson
      interval and sample rules, and
      `examples/two-peers/field-report-template.md`. The aggregator now emits
      `conclusion_allowed` (hard rule: at least 5 successes) plus warnings for
      not-run, zero successes, small samples, fewer than 10 attempts, and
      gated P95/P99. `--json-out` is verified to equal stdout. 8 new tests.
- [x] Release readiness (`docs/proposals/release-readiness.md`,
      `docs/release/`): 3-OS CI workflow (fmt, clippy, tests, `--locked`,
      read-only permissions, no publish/deploy), dependency license inventory
      (165 packages; no registry crate lacks a license; no copyleft-only
      dependency), owner license decision document (no license chosen), safe
      `git init` plan (not executed), and reproducibility findings (floating
      stable toolchain, complete lockfile, thin LTO, placeholder repository
      URL).

Benchmarks (release, this host):
- codec, 20000 samples: encode p50 0.4 us / p95 0.5 us, decode p50 0.4 us /
  p95 0.5 us. Previous encode p50 was 0.5 us; no regression.
- loopback establishment, 50 samples: p50 125.0 ms, p95 127.0 ms,
  p99 127.5 ms. Previous p50 was 10.3 ms. The regression is the punch ack
  drain (one 100 ms probe interval per success), an explicit reliability
  tradeoff, not noise.
- loopback throughput, 2000 x 1024 B: 38.2 ms, 51.2 MiB/s, 52397 msg/s.
  Previous 53.2 MiB/s; about 4%, attributed to run-to-run noise.
- final probe run, 5 attempts: 5/5 success, P50 146 ms, P95 198 ms,
  replay commits 5, aborts 0, replays 0. The workspace two-process test asserts
  that session ids match across the two processes.

Phase 1 acceptance status (fifth session):
- [x] Reproducible procedures, including round-2 LAN/NAT/CGNAT procedures.
- [x] Authentication assumptions verified by audits and tests
      (`docs/security-model.md` sections 4a-4d).
- [x] Reliable diagnostics: typed failures, JSONL probe, aggregate warnings and
      percentile gates, mapping-behavior label.
- [x] Documented evidence for loopback (IPv4/IPv6), same-host LAN-interface and
      loopback loss/delay resilience.
- [x] Ticket replay policy (in-memory), replay lifecycle audit, and QUIC
      incoming/accept/admission resource bounds.
- [x] Stable benchmarks with sample counts, including the ack-drain tradeoff.
- [x] CI workflow prepared for Windows, Linux and macOS (not yet run: no git
      repository and no remote).
- [ ] Fuzz smoke run: NOT executed. cargo-fuzz, nightly and libFuzzer are
      unavailable in this offline environment; deterministic malformed-input
      tests pass instead.
- [ ] Real-device LAN, independent home NAT and CGNAT evidence with recorded
      sample sizes and failure kinds.
- [ ] License decision by the project owner.

Blockers unchanged: one host, no second IPv6 LAN, no independent NAT/CGNAT,
license pending. Next required manual test: the two-device LAN procedure in
`docs/connectivity.md` section 9.1 or
`docs/proposals/field-validation-round2.md`, then home NAT and CGNAT; aggregate
the JSONL with the `aggregate` binary and record the network class, sample size
and failure kinds.

### Session 2026-12-22 (sixth session) - field validation and performance

Four agents worked concurrently on the shared workspace; the Lead integrated
and verified. No new dependency, no relay, no Phase 2 work.

Lead-run gates after integration:
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS.
- `cargo test --workspace`: 272 passed, 0 failed, 1 ignored (the punch
  benchmark; inventory in `docs/testing.md`).

Completed this milestone:
- [x] Punch latency (`docs/proposals/punch-latency.md`): the regression came
      from the drain always waiting out a full quiet interval. Early exit now
      proves peer completion from the ack count (`acks_from_winner >=
      probes_sent + ACK_BURST`) and answers with one ack burst so the peer can
      exit too. Clean punch returned to 0.75-0.78 ms P50 at 20 ms and 100 ms
      intervals; one-sided ack loss stays 20/20. Drain fallback unchanged.
      Residual: the late winner under loss still pays a quiet interval; the
      proof assumes UDP does not duplicate an ack.
- [x] Fuzzing reassessment: still blocked offline (no nightly, cargo-fuzz,
      LLVM/libFuzzer or fuzzing crates). No fuzz crate committed; bootstrap
      procedure documented. Deterministic malformed-input tests grew from 40 to
      46 (protocol 14, connectivity 25, transport 7).
- [x] Physical validation round 3
      (`docs/proposals/field-validation-round3.md`): STUN name failure is now a
      diagnostic; punch, connection and message success are classified
      separately (`punch_status` / `messages_status`); pre-session failures are
      recorded as failed attempts; stdin honors `--wait-secs`; `--messages 0`
      is rejected. Aggregator adds message/punch counters, Wilson 95% bounds,
      file/device/OS labels and warnings. Example suite: 27 tests. No
      two-device run was executed.
- [x] Release/CI readiness (`docs/release/readiness-checklist.md`): CI
      checkout no longer persists credentials, backtraces and toolchain versions
      are recorded, and locked metadata/check/clippy/test evidence was recorded
      on Windows. License inventory unchanged (165 packages, no copyleft-only
      dependency); no license chosen. Git init remains a documented human step.

Benchmarks (release, this host):
- loopback establishment, 50 samples: p50 10.2 ms, p95 10.7 ms, p99 15.3 ms.
  Previous drain-only build was 125.0/127.0/127.5 ms; the pre-drain baseline was
  10.3 ms. Regression removed.
- loopback throughput, 2000 x 1024 B: 36.4 ms, 53.7 MiB/s, 55015 msg/s
  (baseline 53.2 MiB/s; within noise).
- codec, 20000 samples: encode p50 0.4 us, decode p50 0.4 us. Unchanged.
- final probe run, 5 attempts: 5/5 success, P50 38 ms, P95 80 ms, every attempt
  `punch_status=succeeded` and `messages_status=complete`, replay commits 5,
  aborts 0, replays 0, session ids matched.

Phase 1 acceptance status (sixth session):
- [x] Reproducible procedures, including round-2/round-3 LAN/NAT/CGNAT
      procedures and the two-device checklist.
- [x] Authentication assumptions verified by audits and tests
      (`docs/security-model.md` sections 4a-4d).
- [x] Reliable diagnostics: typed failures, JSONL probe, punch/connection/
      message classification, Wilson interval, aggregate warnings and
      percentile gates.
- [x] Documented evidence for loopback (IPv4/IPv6), same-host LAN-interface and
      loopback loss/delay resilience; clean-path latency regression removed.
- [x] Ticket replay policy (in-memory), replay lifecycle audit, and QUIC
      incoming/accept/admission resource bounds.
- [x] Stable benchmarks with sample counts and an explained regression history.
- [x] CI workflow prepared for Windows, Linux and macOS (not yet run: no git
      repository and no remote).
- [ ] Fuzz smoke run: NOT executed. Exact blockers remain the offline absence of
      nightly, cargo-fuzz and libFuzzer; deterministic malformed tests pass.
- [ ] Real-device LAN, independent home NAT and CGNAT evidence with recorded
      sample sizes and failure kinds.
- [ ] License decision by the project owner.

Blockers unchanged: one host, no second IPv6 LAN, no independent NAT/CGNAT,
license pending. Next required action is the two-device LAN run, then home NAT
and CGNAT with the round-3 checklist and report template.

### Session 2026-12-22 (seventh session) - Phase 1 hardening round 3

Five agents worked concurrently on the shared workspace; the Lead integrated
and independently verified. No relay path, no Phase 2, no new dependency.

Lead-run gates after integration:
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS.
- `cargo test --workspace`: 324 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked`: 324 passed, 0 failed, 1 ignored.
- `cargo doc --workspace --no-deps --locked` with `RUSTDOCFLAGS=-D warnings`: PASS.

Completed this milestone:
- [x] Punch adversarial validation (`docs/proposals/punch-adversarial.md`):
      13 deterministic tests covering duplicated ACKs to the threshold,
      reordered ACKs/probes, stale queued ACKs, wrong-source ACKs, asymmetric
      completion, burst loss, one-sided ACK loss, delayed packets, permanent
      one-way loss, deadline flood, cancellation and socket closure. Pre-probe
      queued datagrams are now scoped: at most one queued ACK is credited and it
      cannot feed the burst count.
- [ ] Punch early exit is *safe* under duplicate/stale ACKs: NOT established.
      Duplicated or delayed stale ACKs are byte-identical to a genuine burst
      without an invocation id. A false exit only stops helping the peer; it
      cannot make QUIC accept an unauthenticated peer. A wire `done` flag or ACK
      echo would be needed to make it sound; that is an explicit protocol-change
      decision left open. Clean P50 0.72/0.75 ms at 20/100 ms, one-sided
      recovery 20/20 preserved.
- [x] Security hardening round 2
      (`docs/proposals/security-hardening-round2.md`): monotonic replay
      watermark closes clock-rollback and future-purge windows
      (`ReplayError::ClockRollback`, metric); no Critical/High findings.
      Accepted residuals: 24 h capacity backpressure, issuer nonce reuse
      self-DoS, per-process replay, no established-session cap, serial accept
      abortable by a malformed stranger, per-transport admission with
      spoofable sources, permissive TLS verifier (VecSpear auth is the sole
      gate), punch ACK redirection DoS.
- [x] Fuzz/parser resilience (`docs/proposals/fuzzing-round2.md`): fuzzing
      still NOT executed (no nightly, cargo-fuzz, LLVM/libFuzzer or offline
      crates). Deterministic malformed-input tests now 66 (protocol 19,
      connectivity 36, transport 11).
- [x] CI and field readiness (`docs/proposals/release-readiness-round2.md`):
      locked docs job with `-D warnings`, `--no-fail-fast`, duplicate JSONL
      input rejection, message-status authority over counts, latency-based
      gate warnings, corrected replay/self-connection/config classification,
      refreshed LAN/home-NAT/CGNAT procedures and an explicit not-measured
      list. CI still has never run (no git repository or remote).
- [x] Core development/DX (`docs/proposals/core-development-round2.md`,
      `docs/guides/developer.md`): `NodeDiagnostic` as structured source of
      truth, STUN observations, candidates, `SessionStats`, `is_closed` /
      `wait_closed`, cancellation-safe lifecycle tests and a byte-boundary fix
      for close reasons. Additive public API only; no wire change.
- [x] Lead integration: `SessionStats` re-exported from `vecspear-transport`.

Benchmarks (release, this host):
- loopback establishment, 50 samples: p50 10.3 ms, p95 10.9 ms, p99 14.2 ms.
  The drain-only regression (125 ms) is gone; this matches the 10.3 ms
  pre-drain baseline.
- loopback throughput, 2000 x 1024 B: two runs at 50.3 and 49.3 MiB/s, below
  the previous 53.7 MiB/s. No data-path code changed this round (session stats
  are read on demand); treated as host variance, not a verified regression.
- codec, 20000 samples: encode/decode p50 0.4 us.
- punch completion, 20 samples/cell: clean early exit 0.72 ms (20 ms interval)
  and 0.75 ms (100 ms); one-sided ACK loss 20/20 at both intervals.
- final probe, 5 attempts: 5/5 success, P50 38 ms, P95 85 ms, all
  `punch_status=succeeded` / `messages_status=complete`, replay commits 5,
  aborts 0, replays 0.

Phase 1 acceptance status (seventh session):
- [x] Direct-only transport guarantees and socket-ownership invariant re-verified
      by the workspace suite.
- [x] Security fixes have regression tests; no Critical/High findings.
- [x] Parser resilience improved; fuzzing status documented accurately.
- [x] CI and field procedures reproducible on paper; CI not executed.
- [x] Core diagnostics, lifecycle and developer tooling materially improved.
- [ ] Punch early exit safe under duplicated/stale ACK scenarios. Currently a
      documented heuristic with bounded availability impact; needs a protocol
      decision.
- [ ] Fuzz smoke run (toolchain unavailable offline).
- [ ] Real-device LAN, independent home NAT and CGNAT evidence.
- [ ] License decision by the project owner.

Phase 2 remains blocked: real-device evidence, fuzzing requirements and the
license decision are all still open.



### Session 2026-12-22 (eighth session) - Punch Protocol V2 and Phase 1 closure prep

Five agents worked concurrently on the shared workspace; the Lead integrated
and independently verified. No relay path, no Phase 2, no new dependency.

Lead-run gates after integration:
- `cargo fmt --all -- --check`: PASS.
- `cargo clippy --workspace --all-targets -- -D warnings`: PASS.
- `cargo test --workspace`: 369 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked`: 369 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline --quiet`: same result.
- `cargo doc --workspace --no-deps --locked --offline` with
  `RUSTDOCFLAGS=-D warnings`: PASS.

Completed this milestone:
- [x] Punch protocol v2 (ADR 0014, `docs/proposals/punch-protocol-v2.md`):
      the 25-byte flag-only packet is replaced by a fixed 45-byte packet
      (`"VSPUNCH2" || cookie || kind || sender_inv || peer_inv || seq`). Each
      invocation draws a fresh non-zero CSPRNG id; probes carry it with a
      sequence; acks echo both. Completion is an explicit `DONE`/`DONE_ACK`
      handshake bound to the invocation, accepted only from a source that sent
      a valid probe and only for an answered sequence. Duplicated acks are
      idempotent; stale packets from earlier invocations are rejected. `DONE`
      is retransmitted each interval inside the three-interval drain.
- [x] No legacy downgrade: v1 datagrams are rejected outright, never parsed as
      a weaker completion mode. Mixed v1/v2 pairs time out with counters.
      Migration documented in `docs/punch-v2-migration.md`.
- [x] Punch adversarial and reliability suites migrated to v2 (13 adversarial,
      8 reliability, 9 paths, 8 security, 15 replay/spoof, 8 packet-malformed).
      The old duplicated-ack false exit is now asserted unreachable.
- [x] Security hardening round 3
      (`docs/proposals/security-hardening-round3.md`): no Critical/High.
      Medium accepted residuals: ack redirect consuming the attempt, and a
      malformed stranger aborting one serial `accept`. V2 reflected-ack,
      DONE source/sequence and winner-bound DONE_ACK checks verified.
- [x] Core evolution round 3 (`docs/proposals/core-evolution-round3.md`):
      punch-then-QUIC-failure releases socket and replay slot; bounded close
      frame write; documented timeout ownership and cancel-safety; structured
      STUN failure; bidirectional ordering; compiled rustdoc examples.
- [x] Verification round 3 (`docs/proposals/verification-round3.md`): fuzzing
      still NOT executed (nightly and LLVM runtime now exist, but cargo-fuzz
      and offline libfuzzer-sys/arbitrary do not). Deterministic malformed
      parsers now 81 (protocol 25, STUN/ticket 36, punch v2 8, QUIC 12).
      `cargo audit --no-fetch`: 0 vulnerabilities. CI unchanged and never run.
- [x] DX tooling round 3 (`docs/proposals/dx-tooling-round3.md`): additive JSONL
      phases (discovery/stun/punch/quic/auth/messages), attempt_id, punch v2
      counters and completion evidence, failure explanations with retry
      verdicts, aggregate attempt classes and a partial-success guard
      (conclusion needs 5 complete successes).

Benchmarks (release, this host):
- loopback establishment, 50 samples: p50 10.2 ms, p95 10.6 ms, p99 14.5 ms.
- loopback throughput, 2000 x 1024 B: 52.9 MiB/s (spread 49.3-52.9 this round;
  host variance, no data-path change).
- codec, 20000 samples: encode/decode p50 0.4 us.
- punch completion, 20 samples/cell: clean 0.72 ms at 20 ms and 0.72 ms at
  100 ms; one-sided ack loss 20/20; first DONE burst lost 20/20. The v1 clean
  baseline was 0.72-0.75 ms, so the handshake is at the same level; repeated
  runs varied 0.72-1.31 ms P50 (host noise).

Phase 1 acceptance status (eighth session):
- [x] Punch completion is based on explicit, invocation-bound evidence.
      Duplicate/stale ACKs cannot satisfy it.
- [x] Direct-only transport and the shared-socket invariant re-verified.
- [x] Security and parser regression suites pass; no Critical/High findings.
- [x] Core diagnostics and developer tooling materially improved.
- [ ] Fuzz smoke run: still not executed (cargo-fuzz and offline fuzzing
      crates missing; network install not authorized).
- [ ] Real-device LAN, independent home NAT and CGNAT evidence.
- [ ] License decision by the project owner.

Phase 2 remains blocked: real-device evidence, fuzzing requirements and the
license decision are all still open.

### Session 2026-12-22 (ninth session) - Phase 1 closure and interoperability readiness

Four specialized workstreams ran concurrently; the Lead integrated and ran the
final gates. No relay path, no Phase 2, no dependency, no Git or license
action, no protocol change.

Lead-run gates on the integrated tree:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 370 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 370 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; 1667 advisories, 165 crates, no vulnerability.

Completed this milestone:
- [x] Punch V2 final security review (Lead): **64-bit invocation IDs kept**.
      The only collision that matters is between the two sides of one
      cookie-bound ticket pair: ~5.4e-20 per attempt, ~1.7e-9 even at 1000
      attempts/second on one pair for a year. A 128-bit ID would grow the
      packet 45 -> 53 bytes and require a full codec/test/doc migration for no
      material risk reduction. Analysis in `docs/proposals/punch-protocol-v2.md`
      section 11 and ADR 0014.
- [x] Runtime/transport audit (`docs/proposals/runtime-transport-audit-round4.md`):
      no Critical/High/Medium; 3 Low and 4 Info, all accepted residuals. Socket
      ownership bind -> STUN -> punch -> QUIC verified; replay guard aborts on
      drop; new test pins cancellation after the QUIC handoff (replay aborts
      synchronously, socket release bounded by quinn's idle timeout).
- [x] Test/fuzzing/CI readiness (`docs/proposals/verification-round4.md`):
      120 adversarial/malformed tests across the required suites. Fuzzing still
      blocked (cargo-fuzz, fuzz targets and offline libfuzzer-sys/arbitrary
      missing; clang not on PATH). CI statically reviewed; SHA pinning, toolchain
      pinning, MSRV and audit jobs remain.
- [x] Interoperability validation preparation
      (`docs/proposals/field-validation-round4.md`): LAN IPv4, LAN IPv6
      global/ULA, home NAT and CGNAT procedures rebuilt around a common capture
      block, both roles plus reversal, per-phase outcomes, typed failures,
      attempt IDs, sample gates and Wilson intervals; report template expanded.
      No device evidence exists.

Phase 1 acceptance status (ninth session):
- [x] Punch V2 completion, security and parser evidence.
- [x] Runtime/transport socket, cleanup and direct-only audit.
- [x] Local gates and dependency audit.
- [ ] Fuzz smoke run (tooling/network authorization missing).
- [ ] Real-device LAN, independent home NAT and CGNAT evidence.
- [ ] License decision by the project owner.

Phase 1 status: **BLOCKED** on the three external items above. Phase 2 is not
started.

### Session 2026-12-23 (tenth session) - Residual hardening and Phase 2 start

Four workstreams ran under strict file ownership; the Lead integrated and ran
the final gates. No relay path, no new dependency, no Git or license action.

Lead-run gates on the integrated tree:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 399 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 399 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; 1667 advisories, 165 crates, no vulnerability.

Completed this milestone:
- [x] Punch availability (`docs/proposals/punch-availability-round5.md`): the
      probe-source record now stores the highest answered sequence per source,
      so `DONE` cannot borrow a sequence answered to a different source. Five
      adversarial and two security tests added. ACK/DONE redirection by a
      cookie-aware attacker remains a Medium availability residual; only
      authenticating punch datagrams would fix it, which is a future
      wire-format decision. Reflection is still 1x for probes, 2x for
      completion bursts.
- [x] Runtime/transport (`docs/proposals/runtime-auth-round5.md`): serial
      accept DoS fixed (remote-induced `Session` failures are closed and
      skipped inside the existing deadline/attempt budget);
      `TransportConfig::max_established_sessions` (default 64) caps
      authenticated sessions with a permit held by `PeerConnection`, returning
      typed `TransportError::ConnectionLimit`. Regression tests added.
- [x] Phase 2 identity and key storage
      (`docs/proposals/phase2-identity-key-storage.md`, ADR 0015): object-safe
      `KeyStore`, `MemoryKeyStore`, versioned `FileKeyStore` (fail-closed
      corruption, create-new saves, Unix 0600), and race-safe
      `load_or_create_identity`. A runtime test proves the same `DeviceId`
      across reconnection from one store. Platform vault adapters remain
      deferred.
- [x] Verification (`docs/proposals/verification-round5.md`): handshake
      malformed tests updated to the new bounded accept contract; fuzzing
      remains blocked (cargo-fuzz, fuzz targets and offline
      libfuzzer-sys/arbitrary missing; clang not on PATH). CI statically
      reviewed; SHA pinning and an audit job remain.

Benchmarks (release, this host, final tree):
- loopback establishment, 50 samples: p50 10.3 ms, p95 10.6 ms, p99 14.5 ms.
- loopback throughput, 2000 x 1024 B: 49.5 MiB/s (49.3-52.9 across runs;
  host variance, no payload-path change).
- codec, 20000 samples: encode/decode p50 0.4 us.
- punch completion, 20 samples/cell: clean 0.76 ms at 20 ms and 0.75 ms at
  100 ms; one-sided ack loss 20/20; first DONE burst lost 20/20.

Phase 1 status: **BLOCKED** on real-device LAN/home-NAT/CGNAT evidence, a fuzz
smoke run and the license decision. Phase 2 (Identity and Authenticated
Sessions) acceptance passes locally: persistent identity through the key store,
peer authentication bound to the connection, replay/protocol validation and
security tests. Group messaging/MLS is Phase 3 and has not started.

### Session 2026-12-23 (eleventh session) - Identity and key-management hardening (round 6)

Four streams under strict file ownership; the Lead integrated and ran the final
gates. No relay path, no dependency, no wire-format change, no Git or license
action, no group/MLS work.

Lead-run gates on the integrated tree:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 411 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 411 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; 1667 advisories, 165 crates, no vulnerability.

Completed this milestone:
- [x] Identity lifecycle (`docs/proposals/identity-lifecycle-round6.md`):
      `FileKeyStore` rejects a final symlink (`Symlink`) and non-regular paths
      (`UnsupportedFileType`) via `symlink_metadata` (documented TOCTOU
      residual); on Unix it forces exactly 0600 after create, rejects
      group/other bits on load without repairing them, and fsyncs the parent
      directory after save/clear. Added `KeyStoreError::is_corruption`, and
      documented rotation as backup -> clear -> load-or-create with no atomic
      rotate and no secure erase. Six file-store tests and one runtime file
      restart test added.
- [x] Cryptographic key protection (`docs/proposals/identity-key-security-round6.md`):
      audited entropy, zeroization, Debug/Display/serde/error exposure, file
      permissions, temp files, symlinks, backup/restore and deletion.
      `export_seed` now returns `Zeroizing<[u8; 32]>`; the file adapter
      zeroizes its read buffer on read failure. Five black-box security tests
      added. The seed remains plaintext at rest: filesystem permissions only,
      explicitly not encrypted storage.
- [x] KeyStore architecture and vault readiness
      (`docs/proposals/platform-keystore-adapters.md`): the trait is right for
      exportable-seed vaults; hardware-backed non-exportable keys (Secure
      Enclave, TPM, Android Keystore signing keys) need a future
      `DeviceSigner` abstraction and ADR. Adapter specs written for Windows
      DPAPI/Credential Manager, Apple Keychain, Android Keystore and Linux
      Secret Service. No platform dependency added and nothing tested there.
- [x] Punch security (`docs/proposals/punch-v3-authenticated.md`): V2 proves
      invocation, not sender. A cookie-bound MAC is impossible because all V2
      values are public; the only pre-QUIC shared-secret-free option is a
      per-packet Ed25519 signature. Proposed 109-byte V3 (V2 body plus 64-byte
      signature over a domain-separated transcript), V2 remains default,
      config opt-in on both peers, no silent downgrade, ADR required before
      code. Not implemented; V2 is unchanged.

Phase 1 status: **BLOCKED** on real-device LAN/home-NAT/CGNAT evidence, a fuzz
smoke run and the license decision. Phase 2 (Identity and Authenticated
Sessions) acceptance passes locally and its identity/key storage slice is
hardened. Group messaging/MLS is Phase 3 and has not started.

### Session 2026-12-23 (twelfth session) - Production security hardening (round 7)

Four streams under strict file ownership; the Lead defined the shared interfaces
(`DeviceSigner` trait, DPAPI primitive), wired the runtime, wrote the ADRs and
ran the final gates. No relay path, no downloaded dependency, no deployment.

Lead-run gates on the integrated tree:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 494 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 494 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; 1667 advisories, 165 crates, no vulnerability.

Completed this milestone:
- [x] Encrypted identity storage (ADR 0016,
      `docs/proposals/identity-storage-round7.md`): version 2 AES-256-GCM record
      with authenticated header/public key, bounded reads, random nonce, typed
      corruption/version/algorithm errors, `EncryptedFileKeyStore`,
      `StorageKeyProvider`, and a Windows DPAPI-wrapped data key in a sidecar.
      Missing sidecar with an existing identity fails closed. Explicit verified
      migration keeps the plaintext source untouched. `FileKeyStore` remains
      the documented development-only plaintext adapter.
- [x] DeviceSigner and authentication (ADR 0017,
      `docs/proposals/device-signer-round7.md`): object-safe signer trait,
      software signer, mock hardware signer tests, and transport authentication
      through `&dyn DeviceSigner`. `QuicTransport::new` is unchanged;
      `new_with_signer` supports hardware-backed signers. Signing failures are
      typed and close the connection with no fallback.
- [x] Identity lifecycle (ADR 0018,
      `docs/proposals/identity-lifecycle-round7.md`): public 79-byte metadata
      record separate from the key, generation-based stale-backup rejection,
      journaled rotation with deterministic recovery, local revocation, locked
      state for future vaults, and seed-free public export.
- [x] Authenticated Punch V3 (ADR 0019,
      `docs/proposals/punch-v3-authenticated.md` section 11): fixed 109-byte
      Ed25519-authenticated datagrams, domain-separated transcript, state checks
      before verification, a 32-verify per-interval budget, new counters, and
      `PunchWire` selection in `NodeConfig` (V2 default, V3 opt-in, no
      downgrade; mixed pairs time out). V2 is byte-for-byte unchanged.
- [x] Benchmarks (release, this host): V2 punch p50 0.56-0.61 ms per side, V3
      p50 1.28-1.49 ms, all 20/20; Ed25519 sign 24.141 us, verify 51.527 us;
      packet 45 -> 109 bytes. Amplification ratios unchanged (1.0 probe->ack,
      2.0 done->done-ack, <=6.0 first ack->done burst).

Remaining BLOCKED / unverified:
- Non-Windows encrypted key providers (Keychain, Android Keystore, Secret
  Service) and platform signers are specified only; no dependency is installed.
- Remote revocation, peer notification and session invalidation are not
  implemented; revocation is local.
- Real-device LAN/NAT/CGNAT evidence, fuzz smoke, CI execution and the license
  decision remain outstanding.

Phase 1 status: **BLOCKED** on real-device LAN/home-NAT/CGNAT evidence, a fuzz
smoke run and the license decision. Phase 2 (Identity and Authenticated
Sessions) acceptance passes locally and its storage/signing/lifecycle slice is
hardened. Phase 3 (Group Messaging/MLS) has not started; the signer and
lifecycle boundaries are the intended extension points.

### Session 2026-12-23 (thirteenth session) - Cross-platform security and Phase 3 foundation (round 8)

Four streams under strict file ownership; the Lead integrated and ran the final
gates. No relay path, no downloaded crate, no deployment.

Lead-run gates on the integrated tree:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 550 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 550 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; 1667 advisories, 166 crates, no vulnerability.

Completed this milestone:
- [x] Key-provider taxonomy (`docs/proposals/cross-platform-keystore-round8.md`):
      `KeyProviderError` distinguishes unavailable, locked, denied, invalidated,
      corrupt and I/O without secrets. Windows DPAPI sidecar tests cover
      truncation, provider failure, restart reuse and clear semantics. Linux
      Secret Service, macOS Keychain and Android Keystore are specifications
      only; nothing was compiled or tested for them.
- [x] Lifecycle/session foundations (`docs/proposals/identity-session-round8.md`):
      `identity.history` watermark and superseded-id list outside backups,
      stale/superseded restore rejection, `SessionBinding` validation after
      rotation/revocation, and a signed `IdentityUpdate` primitive with expiry
      and generation checks. Transport/runtime enforcement and peer delivery
      are not implemented.
- [x] Punch V3 hardening (`docs/proposals/punch-v3-hardening-round8.md`): the
      32-verify interval budget is split into 16 probe and 16 control
      allowances, so a probe flood cannot starve state-valid ACK/DONE; control
      reserve exhaustion is counted. V2 is unchanged.
- [x] Phase 3 foundation (ADR 0020,
      `docs/proposals/phase3-group-foundation.md`): new `vecspear-group` crate
      with identity-bound credentials, epoch-CAS membership transitions,
      bounded messages, replay/stale-epoch rejection and a direct-only
      transport contract. OpenMLS is NOT integrated and there is no group
      encryption; the three-member harness exercises state transitions only.

Remaining BLOCKED / unverified:
- OpenMLS integration: the crate is not available in the offline registry and
  no network install is authorized. No MLS commit/welcome, no group key
  schedule, no cryptographic removed-member exclusion.
- Linux/macOS/Android secure storage: no platform API available or testable
  here; Windows DACL remains inherited and unverified.
- Peer notification/remote revocation and runtime session invalidation.
- Real-device LAN/NAT/CGNAT evidence, fuzz smoke, CI execution and the license
  decision.

Phase 1 status: **BLOCKED** on real-device LAN/home-NAT/CGNAT evidence, a fuzz
smoke run and the license decision. Phase 2 (Identity and Authenticated
Sessions) acceptance passes locally. Phase 3 has a tested Rust-owned foundation
but its group-messaging acceptance criteria are **BLOCKED** on OpenMLS; no
encrypted group messaging is claimed.

### Session 2026-12-23 (fourteenth session) - Product development round (round 9)

Four streams under strict file ownership; the Lead integrated and ran the final
gates. No relay path, no downloaded crate, no deployment.

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 577 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 577 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.

Implemented:
- [x] Runtime identity integration (ADR 0021,
      `runtime/tests/identity_session.rs` 8): revoked peers rejected on
      connect/accept before punch, revoked local identity rejected at bind,
      optional `SessionBinding` generation check, authenticated
      `peer_device_id`/`local_device_id`/`identity_generation` accessors.
      Existing sessions are not terminated by later revocation; no remote
      notification.
- [x] Transport lifecycle diagnostics (`transport/tests/connection_status.rs`
      4): typed `ConnectionStatus` and bounded `CloseReason` from real quinn
      variants, including a tested idle timeout.
- [x] Group session boundary (`vecspear-group`: lib 14, `group_session.rs` 8):
      bounded `GroupEnvelope`, direct-only member fanout, epoch/membership/
      replay checks before the cipher, and an `UnavailableCipher` that never
      returns plaintext. **No group encryption; OpenMLS still not integrated.**
- [x] Developer experience: three runtime examples (direct loopback, ticket
      errors, V2/V3 punch selection) compiled and executed; getting-started and
      platform-support docs; README quickstart tightened.

Remaining BLOCKED:
- OpenMLS integration (not in the offline registry; no network authorization).
- Linux/macOS/Android secure storage and hardware-backed signers.
- Peer notification/remote revocation and automatic invalidation of live
  sessions.
- Real-device LAN/NAT/CGNAT evidence, fuzz smoke, CI execution and the license
  decision.

Phase 1: BLOCKED on external evidence and the license decision. Phase 2:
acceptance passes locally, with runtime revocation integration added. Phase 3:
foundation and session boundary only; group-messaging acceptance remains
BLOCKED on OpenMLS.

### Session 2026-12-23 (fifteenth session) - Security remediation and public release (round 10)

Four streams under strict file ownership; the Lead integrated, fixed the
lifecycle restore race, ran the final gates and published the repository.

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 617 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 617 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.

Completed:
- [x] Live revocation (`docs/proposals/session-revocation-round10.md`): an
      in-process `RevocationRegistry` terminates matching live QUIC sessions
      through a transport `ConnectionCloser`, enforces revocation before and
      after authentication, and bounds remembered ids. Bounded reconnection
      with capped backoff was added. No remote notification or cross-process
      revocation.
- [x] Storage hardening (`docs/proposals/storage-hardening-round10.md`):
      protected owner-only Windows DACLs are applied before secrets are written
      and verified by read-back; loose DACLs are repaired on read. The keywrap
      sidecar uses a versioned `VSKW` envelope with legacy reads.
- [x] Punch bounds (`docs/proposals/punch-round10.md`): per-source control
      verification cap, bounded source tracking, verified-duplicate suppression
      and typed timeout classes. V2 unchanged.
- [x] Group consistency: epoch/creator-validated proposals, atomic commit
      application, duplicate/stale rejection and failure atomicity. OpenMLS
      remains BLOCKED; no group encryption exists.
- [x] Lifecycle restore race: a partial read while another writer claims the
      target is retried instead of surfacing `Truncated`; genuine corruption
      still fails closed.

Public release: repository initialized on branch `main` and published to
https://github.com/MHAT-DEV/VecSpear (public). No license is selected; licensing
remains pending owner approval.

Remaining BLOCKED: OpenMLS group encryption, non-Windows secure storage and
hardware signers, remote revocation/peer notification, real-device
LAN/NAT/CGNAT evidence, fuzz smoke and the license decision.

### Session 2026-12-23 (sixteenth session) - Discovery, reliable messaging and resilience (round 11)

Four streams under strict file ownership; the Lead integrated and ran the final
gates.

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 666 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 666 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.

Completed:
- [x] Peer discovery and directory (`docs/proposals/discovery-round11.md`):
      bounded, validated discovery records that are explicitly not
      authentication; a 128-entry manual-sticky peer directory with duplicate
      suppression, TTL expiry and bounded event subscriptions; a
      dependency-free mDNS querier/parser behind an `mdns` feature. The `mdns`
      crate remains unusable offline and no live multicast test is claimed.
- [x] Reliable direct messaging (`docs/proposals/messaging-round11.md`):
      explicit SentLocal / AcknowledgedRemote / NotDelivered semantics,
      application acknowledgements inside existing Message frames (no wire
      version bump), bounded writer/reader queues, send deadlines,
      cancellation-safe operations and typed close reasons. Runtime
      integration of `MessagingSession` remains a documented gap.
- [x] Network resilience (`docs/proposals/resilience-round11.md`): registry
      capacity exhaustion fails closed, a shared generation source supersedes
      live sessions, jittered bounded backoff, and reachability
      classification. In-process only; no remote revocation.
- [x] Developer experience: nine runnable runtime examples, feature-maturity
      matrix, troubleshooting guide, updated architecture/getting-started/
      platform docs and README.

GitHub topics were retried and are now set on MHAT-DEV/VecSpear.

Phase 2: acceptance passes locally. Phase 3: group foundation only; OpenMLS
remains BLOCKED. Phase 1 external field validation, fuzzing and the license
decision remain outstanding.

### Session 2026-12-23 (seventeenth session) - Path, topology, mailbox and ABI foundations (round 12)

Five streams under strict file ownership; the Lead integrated and ran the final
gates.

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 760 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 760 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.

Completed:
- [x] Candidate pairs (Agent A, ADR 0023): relay candidate kind modelled but
      disabled by default and unusable; bounded ICE-inspired check list with
      deterministic integer priority, IPv4/IPv6 family fitting, explicit pair
      states, in-progress and attempt bounds, and diagnostic failure
      classification. The runtime now orders punch targets through it; punch
      V2/V3 wire formats are unchanged.
- [x] Network path state and migration (Agent B, ADR 0022): bounded
      `PathManager` state machine, initiator-only QUIC endpoint rebind,
      ping/pong validation before claiming a path, bounded deferral of frames
      read during validation, typed failure with `ReconnectRequired` and a
      dedicated close code. Accept side refuses migration. Stable-id
      `Outbox`/`InboundDedup` resume keeps ambiguous delivery ambiguous until a
      real acknowledgement arrives. Loopback evidence only.
- [x] Group topology planning (Agent C, ADR 0024): bounded plans for direct
      fan-out, managed pool, tree and hierarchy; routes and metrics; explicit
      availability handling; harness-only forwarding disabled by default with
      hop and queue bounds. No group encryption, no MLS, no production
      forwarding.
- [x] Mailbox and identity update log (Agent D, ADR 0025): `vecspear-mailbox`
      stores opaque ciphertext with owner-authenticated requests, quotas,
      expiry, bounded pages and in-memory/self-hosted file providers. Durable
      identity-update chains reject rollbacks and re-verify every stored
      signature on load and merge; revocation knowledge is local
      `Known`/`Unknown`/`Stale`, never a claim that a device is not revoked.
- [x] C ABI foundation (Agent E, `docs/sdk-abi.md`): versioned ABI, typed
      status, thread-local error text, opaque public device-id handle, C
      header, panic containment and Rust-side tests. No language binding.

Explicitly not done:
- Real-device LAN/NAT/CGNAT evidence and Wi-Fi/mobile-data continuity. No
  second physical device or variable network exists in this environment.
- OS interface-change watcher; path events are accepted from the caller.
- OpenMLS group encryption, MLS commits/welcomes and epoch secrets.
- Kotlin/JNI, C#/P/Invoke or Swift bindings; macOS Keychain, Linux Secret
  Service or Android Keystore adapters.
- Remote revocation notification, gossip or CRL transport.
- Automatic mailbox delivery into a session.

Phase 1 field validation, fuzzing and the license decision remain outstanding.

### Session 2026-12-23 (eighteenth session) - Phase A: NAT discovery, observability and simulation plan (round 13)

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 795 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 795 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.

Completed:
- [x] Authoritative roadmap (section 12): Phases A-F, R1-R8 mapping, round
      mapping, dependencies, measurable acceptance criteria, status vocabulary,
      completed Round 1-12 capabilities, limitations and security requirements.
      The old Phase 0-6 plan is retained as section 12A history.
- [x] R1 Adaptive NAT behavior discovery (ADR 0026): typed `NatProfile` with
      mapping, filtering, optional bounded lifetime, confidence, timestamp and
      capability flags; `Known`/`Unknown`/`Inconclusive`/`Unsupported`/`Failed`
      observations; conservative classification; multiple servers; bounded
      tests, attempts, timeouts and rate; TTL cache; cancellation safety. STUN
      parsing now reads `OTHER-ADDRESS`, `RESPONSE-ORIGIN`, `LIFETIME` and
      `MESSAGE-INTEGRITY` presence, and can send `CHANGE-REQUEST`. Integrity is
      never verified.
- [x] R8 Connectivity observability: bounded event ring, aggregate counters,
      windowed P50/P95/P99, unconditional and conditional success, failure
      classes, address-family and transport labels, probe/recovery counters and
      CBOR snapshots. Local-only, no sender, no address or payload fields.
- [x] Simulation foundation: `scripts/net-sim/scenarios.tsv`, a Linux
      namespace runner and a portable manifest test. Not executed on Windows.
- [x] Runtime integration: `Node::bind_with_metrics`, connectivity snapshots,
      `Node::discover_nat_profile`, `NodeError::failure_class`, punch/connection
      recording and path-recovery recording. Punch V2/V3 wire behavior is
      unchanged.
- [x] Connectivity examples `nat_profile` and `connectivity_snapshot`, both run.

Explicitly not done:
- The Linux simulation matrix was not executed; no Linux host is available.
- Real NAT/CGNAT/firewall behavior, Wi-Fi/mobile continuity and two-device
  evidence remain blocked.
- No multi-candidate connection manager, IPv6-first selection or adaptive
  punch scheduling yet; the profile does not influence punch decisions.
- No router assistance, interface enumeration or multipath.
- No OpenMLS group encryption, language SDK or non-Windows vault.

Phase A of the Adaptive Direct Connectivity roadmap is complete with the
simulation and field parts blocked. Phase B is next.

### Session 2026-12-23 (nineteenth session) - Multi-peer manager, IPv6-first, adaptive cadence and dual license (round 14)

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 823 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 823 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.
- `pwsh -NoProfile -File scripts/check-licenses.ps1`: passed.
- Linux simulation matrix: BLOCKED / NOT EXECUTED (Windows host, no Linux environment).

Completed:
- [x] Shared identity (ADR 0027): `NodeIdentity` wraps `Arc<dyn DeviceSigner>`;
      `NodeConfig::new` keeps the `DeviceKey` shorthand and
      `NodeConfig::with_identity` shares one identity. `Ticket::issue_with_signer`.
      No key export or duplicate identity.
- [x] Multi-peer manager (R2, ADR 0027): bounded peer registry, per-peer
      connection task and session actor, explicit lifecycle states,
      registration, start, cancel, remove, reconnect, typed errors, bounded
      command channel, attempt and peer semaphores, ticket signaling channel,
      bounded shutdown and cleanup. Four concurrent loopback sessions under one
      manager identity are tested.
- [x] IPv6-first family planning (R3, ADR 0028): at most two families, IPv6
      first when available, shorter bounded IPv6 timeout, IPv4 fallback, no
      invented family and no relay. Tested for IPv6 success, IPv6 punch timeout
      then IPv4, IPv6 bind failure then IPv4 and bounded exhaustion.
- [x] Adaptive cadence and family ordering (R4, ADR 0028): pure bounded
      strategy over fresh/stale/inconclusive/unsupported/failed profiles and
      punch metrics. Fresh permissive evidence shortens the interval; fresh
      restrictive evidence lengthens it and lowers the probe cap; weak evidence
      keeps defaults; observed IPv6 failures can flip family preference after a
      minimum sample. Applied by the manager and tested.
- [x] Per-peer observability: bounded events and counters per peer, aggregate
      snapshot, family and strategy labels, conditional family statistics,
      failure classes, latency summaries and privacy checks. No address,
      payload, key or credential is recorded.
- [x] Dual licensing: MIT OR Apache-2.0, `LICENSE-MIT`, `LICENSE-APACHE`,
      `NOTICE`, workspace and member metadata, README, CONTRIBUTING, license
      decision record, CI check and Rust licensing tests. Single-author history
      verified. Third-party licenses remain separate.
- [x] ADR 0027 and ADR 0028; one `peer_manager` example.

Explicitly not done:
- The Linux simulation matrix was not executed; no Linux environment is available.
- Real NAT/CGNAT/firewall, Wi-Fi/mobile continuity and two-device evidence remain
  blocked.
- Per-pair candidate racing and per-pair ordering inside one attempt are still
  open (R2/R4).
- Router assistance, interface enumeration and multipath remain planned (R6/R7).
- No OpenMLS group encryption, language SDK or non-Windows vault.
- CLA/DCO and trademark policy remain undecided.

Round 14 makes the R2/R3/R4 mechanisms real on loopback; it does not prove better
NAT traversal. Round 15 should target per-pair racing/ordering with Punch
V2/V3 unchanged, then run the Linux matrix on a real Linux host.

### Session 2026-12-23 (twentieth session) - Candidate-pair racing, generation safety and shared-socket decision (round 15)

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 827 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 827 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.
- License check: passed (`MIT OR Apache-2.0` unchanged).
- Linux simulation matrix: BLOCKED / NOT EXECUTED (Windows host).

Completed:
- [x] Bounded family-lane racing (R2, ADR 0030): `PeerManagerConfig::race_families`
      and `max_race_lanes` (off by default, dial only). Lanes get one family each
      plus extra lanes for the preferred family. Each lane owns a bounded
      `Node`/socket/ticket and a subset of the same validated pair targets
      through `Node::connect_lane`. `JoinSet` aborts losers after the first
      authenticated session. Losing authenticated sessions are closed.
- [x] Generation safety: a per-peer generation is bumped on start and stop. A
      stale lane cannot mark an attempt started or adopt a session; a stale
      completed session is closed and recorded.
- [x] PeerManager integration and lifecycle: `PeerState::Racing`, race events
      (`RaceStarted`, `RaceLost`, `RaceFinished`, `StaleAttemptDiscarded`),
      per-lane attempt counters, adopted-session success counters, bounded
      events, and no mutex across await.
- [x] Shared-socket investigation (ADR 0029): the Quinn endpoint supports
      several connections on one socket, proven by a transport test with four
      authenticated connections per endpoint. Full shared-socket punching is
      deferred because punch needs exclusive socket ownership, `Node` hands the
      socket to QUIC immediately, and endpoint-wide path rebind would affect
      every connection. No multiplexing is claimed.
- [x] Performance evidence: new harness-free `race` benchmark. Release run on
      this host with a dead IPv6 candidate and a live IPv4 peer: sequential
      p50 318.3 ms / p95 323.1 ms; racing p50 8.1 ms / p95 18.2 ms (5 samples
      each). The integration test also measures the mechanism in debug mode.
- [x] ADR 0029 and ADR 0030; docs updated.

Explicitly not done:
- Accept-mode racing: the accept side needs multi-dial coordination.
- Per-ack pair tuning and a fully adaptive pair order: lanes are planned from
  family priority and target index, not from live ack evidence.
- Shared-socket punching: deferred, not implemented.
- Linux simulation matrix: not executed.
- Real NAT/CGNAT, firewall, Wi-Fi/mobile and multi-device field evidence:
  still blocked.
- Router assistance, interface enumeration and multipath (R6/R7) remain
  planned.
- OpenMLS group encryption, language SDKs and non-Windows vaults remain
  blocked or planned.

Round 15 improves connection-establishment latency on loopback when a family
lane is dead. It does not prove better NAT traversal. Round 16 should add
per-ack pair adaptation and accept-side coordination, then execute the Linux
matrix on a real Linux host.

### Session 2026-12-23 (twenty-first session) - Bidirectional racing, pair scheduling and Linux validation (round 16)

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked`: 836 passed, 0 failed, 1 ignored.
- `cargo test --workspace --locked --offline`: 836 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.
- License check: passed (`MIT OR Apache-2.0` unchanged).
- Linux lab: WSL2 Ubuntu 26.04, kernel 6.18.26.1; workspace suite executed in a
  network namespace, manager suite 20/20, scenario matrix recorded.

Completed:
- [x] WSL2 qualification (Agent E): netns, veth, bridge, IPv6, tc netem
      delay/loss/reorder and nftables masquerade all pass. Root-namespace
      loopback was broken in this WSL instance; tests run in a fresh namespace.
      `wsl-probe.sh` and `run-in-netns.sh` were added.
- [x] Coordinated bidirectional racing (Agent A, ADR 0031): lane-tagged
      `RaceTicket` exchange in both directions, one lane per index, dial-side
      selection message, accept-side following, authenticated losers closed,
      generation-safe adoption, bounded lanes and ticket channels.
- [x] Pair scheduling (Agent B, ADR 0032): bounded `PairScheduler` with TTL,
      failure cooldown, confidence-like scoring, stable ordering, capacity
      eviction and address-free snapshots. `NodeConfig::pair_scheduler` orders
      validated targets and records real outcomes. Manager snapshots expose
      aggregate scheduling evidence.
- [x] Race/replay consistency (Agent C): concurrent replay begins are bounded
      by `max_in_flight`; a ticket is consumed at lane authentication, not at
      adoption; only one session is adopted per generation; stale lanes cannot
      overwrite newer state; cancellation and removal are tested.
- [x] Shared UDP endpoint (Agent D): still deferred. The transport-level
      four-connection test remains the evidence; punch ownership, immediate
      QUIC handoff and endpoint-wide rebind are unresolved (ADR 0029).
- [x] Linux matrix (Agent E): public IPv4, public IPv6, LAN, restricted NAT,
      symmetric-NAT-like mapping, nested NAT, UDP filtering, loss, reordering
      and high latency connect. All-inbound UDP blocking fails as expected.
      Address renumbering and temporary filtering break a long exchange; no
      recovery path exists. See `docs/linux-lab.md`.
- [x] Documentation and examples (Agent F): `bidirectional_race` and
      `adaptive_scheduling` examples; ADR 0031/0032; architecture, connectivity,
      security, platform, maturity, testing, README and lab documentation.

Bugs found and fixed:
- The `udp_filter` nftables rule had invalid syntax; executed matrix caught it.
- The nested-NAT scenario was missing inter-router routes.
- IPv6 ULA addresses needed `nodad` before bind.
- One pre-existing Unix keystore test assumed a permissive file mode; it now
  sets `0600` on Unix while preserving its fail-closed assertion.
- An accept-race `tokio::select!` could have no enabled branch; it now returns a
  typed failure when no lane or reader remains.

Explicitly not done:
- Per-ack tuning inside a single punch and a measured network-time improvement
  from pair scheduling.
- Shared-socket punching.
- Real NAT/CGNAT, carrier, firewall, Wi-Fi/mobile and multi-device field tests.
- A full Linux matrix in a dedicated Linux host or VM; WSL2 is the environment
  used.
- Router assistance, interface enumeration and multipath.
- OpenMLS group encryption, language SDKs and non-Windows vaults.

Round 16 makes bidirectional racing real and records Linux namespace evidence.
It does not prove carrier behavior. Round 17 should add per-ack pair adaptation,
measure it against static ordering, and extend the Linux scenario matrix to
multi-peer races.

### Session 2026-12-23 (twenty-second session) - Connection recovery and adaptive connectivity (round 17)

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked --offline`: 848 passed, 0 failed, 1 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`: exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.
- License check: passed (`MIT OR Apache-2.0` unchanged).
- Linux lab: WSL2 Ubuntu 26.04, kernel 6.18.26.1; connectivity and runtime suites
  executed in a fresh network namespace, manager suite 26/26. Extended
  two-peers scenario rows were not executed (no reconnect loop in that example).

Workstream status:
- A --- failure detection and recovery: **PARTIAL**. Typed `Recovering` state,
  transient/terminal classification, bounded attempts and backoff, generation
  ownership, cancellation/revocation safety, validated initiator-side path
  migration through the manager, explicit path events, and a four-peer stress
  test are implemented. A successful accept-side reconnect after a peer rebind
  still needs a refreshed peer ticket and is not proven end to end.
- B --- per-ACK adaptive punch scheduling: **PARTIAL**. V2 is implemented with a
  bounded `AttemptScheduler`, real ACK/probe/timeout evidence and a measured
  loopback improvement. V3 keeps its wire format and static order.
- C --- multi-peer recovery and stress testing: **PARTIAL**. Four-peer recovery
  under two attempt permits, cancellation and typed exhaustion run in the WSL2
  namespace suite. The manifest gained repeated renumber, longer/repeated filter
  and multi-peer rows, but they were not run through two-peers.
- D --- shared endpoint research: **IMPLEMENTED (research only)**. Quinn's
  endpoint-wide rebind and server-side peer migration constraints are recorded
  in ADR 0029. No shared-socket punching was implemented and no multiplexing is
  claimed.
- E --- documentation and examples: **IMPLEMENTED**. ADR 0033/0034, these docs,
  the updated `peer_manager` example, `per_ack_punch` and
  `adaptive_punch_benchmark`.

Completed:
- [x] `PeerState::Recovering`, `RecoveryConfig`, bounded recovery counters and
      events, and recovery-aware attempt reuse (ADR 0033).
- [x] `PeerManager::note_path_event` and `PeerManager::recover`; validated
      migration on the initiator, bounded suspension grace, accept-side recovery.
- [x] Generation ownership: stale recovery cannot adopt a session or overwrite a
      newer state; cancellation stays sticky.
- [x] `PeerManager::send_with_id` for a caller-chosen stable message id across a
      retry. Ambiguous delivery is not reported as acknowledged.
- [x] `AttemptScheduler` and `punch_with_scheduler` (V2) with TTL/cooldown-seeded
      order, heard-target priority, extra-probe bound, silent-target tail,
      target/update bounds and ACK feedback into `PairScheduler` (ADR 0034).
- [x] Loopback benchmarks. Delayed-ACK punch, 30 trials per strategy: static
      p50 155.6 ms / 15.0 probes, Round 16 p50 156.2 ms / 15.0 probes, per-ACK
      p50 93.3 ms / 11.0 probes; all 30 succeeded. Full runtime connect, 20
      trials: static p50 9.58 ms, Round 16 7.43 ms, per-ACK 7.52 ms, 3 probes
      each; no per-ACK claim when the live path answers immediately. Scheduling
      overhead 112 ns/order and 629 ns/adaptive round for eight targets.
- [x] Linux: connectivity and runtime suites in a WSL2 namespace; extended
      scenario manifest and repeated renumber/filter actions in `run.sh`.

Explicitly not done:
- A successful accept-side reconnect with a refreshed peer ticket, and any
  real address-change recovery through the two-peers lab.
- OS interface watching; path events remain caller-supplied.
- Per-ACK adaptation for Punch V3.
- Real NAT/CGNAT, carrier, firewall, Wi-Fi/mobile and multi-device evidence.
- Shared-socket punching, router assistance, interface enumeration and
  multipath.
- OpenMLS group encryption, language SDKs and non-Windows vaults.

Round 17 turns the Round 16 lab failures into a bounded, typed recovery design
and measures per-ACK scheduling in a loopback model. It does not prove carrier
mobility. The next round should add a recovery-capable lab harness and ticket
refresh, then test repeated renumbering and filtering end to end.

### Session 2026-12-23 (twenty-third session) --- End-to-end recovery completion (round 18)

Lead-run gates (Windows host unless stated):
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked --offline`: 864 passed, 0 failed, 1 ignored
  across 73 suites.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`:
  exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.
- License check: passed (`MIT OR Apache-2.0` unchanged).
- WSL2 Ubuntu 26.04, kernel 6.18.26.1, rustc 1.100.1, inside a fresh network
  namespace: 851 passed, 0 failed, 1 ignored (`--test-threads=1`).
- VMware Ubuntu 26.04.1 VM, kernel 7.0.0-48-generic, rustc 1.93.1: 851 passed,
  0 failed, 1 ignored.
- two-peers recovery rounds on Windows loopback: both-sided renumber 3/3,
  one-sided renumber 3/3.
- Linux recovery matrix (5 scenarios x 3 rounds): VMware Ubuntu 14/15 attempts,
  WSL2 13/15; every scenario reached a successful recovery.
- Cross-environment: Windows host <-> Ubuntu VM direct session, independent
  processes with exchanged tickets, 1/1 on each side (VMware NAT segment).
- Punch benchmark, 20 trials: V3 static p50 7636 us, p95 7842 us, 60 probes,
  8100 bytes, 0 timeouts. V2 static p50 7554 us, V2 per-ACK p50 7560 us on an
  immediately answering path; no adaptive V3 comparison exists.

Workstream status:
- A --- fresh-ticket recovery protocol: **IMPLEMENTED**. `RecoveryTicketBook`
  verifies signature, identity, lifetime and generation, remembers nonces,
  caps outstanding grants and fails closed at capacity. `PeerManager::
  submit_recovery_ticket` binds a grant to the current recovery generation;
  `max_stale_ticket_attempts` ends recovery with `RecoveryTicketUnavailable`
  instead of retrying a stale address forever. Later attempts resolve
  simultaneous recovery by device-id order (ADR 0035).
- B --- end-to-end two-peer recovery: **PARTIAL**. The two-peers harness now
  has a recovery mode with one stable identity, per-attempt ticket exchange,
  stable message ids and cross-round duplicate accounting. One-sided and
  both-sided renumbering, temporary/repeated filtering and a lossy path were
  executed in WSL2 and VMware Ubuntu. A truly simultaneous PeerManager
  recovery across two processes, and revocation/removal during recovery, are
  covered by bounded unit/manager tests rather than the two-peers lab.
- C --- application messaging continuity: **IMPLEMENTED**. Per-peer `Outbox`
  and `InboundDedup` survive session replacement; `send_reliable` /
  `recv_reliable` preserve caller ids, mark lost writes ambiguous, clear only
  on acknowledgement control messages, re-acknowledge duplicates and bound
  entries, bytes, ids and acknowledged history (ADR 0036). Guarantee is
  at-least-once with a bounded duplicate window, not exactly once.
- D --- network event integration: **PARTIAL**. Platform-neutral
  `NetworkEvent` / `NetworkEventSource` cover interface, address, availability
  and degradation changes and map onto `PathEvent`; `ManualNetworkSource` is
  bounded and tested. No OS watcher adapter ships in this build, so automatic
  monitoring is not claimed.
- E --- Punch V3 adaptive scheduling: **DEFERRED (V3 static)**. V3 keeps its
  authenticated packet format, bounded signature verification and static
  target order. A static V3 baseline was measured. Adaptive V3 was not
  implemented because no repeated comparison demonstrated a benefit and the
  round prioritized recovery.
- F --- stress and documentation: **PARTIAL**. Bounded recovery-book,
  outbox/dedup and multi-peer recovery tests run; five recovery scenarios ran
  in both Linux environments. Carrier-grade and large-scale stress remains
  unsupported.
- G --- VMware Ubuntu native validation: **IMPLEMENTED**. The existing VM was
  used over SSH; no VM was recreated. Namespace, veth, bridge, IPv4/IPv6
  forwarding, nftables NAT/filter and netem were probed. The full workspace
  suite and recovery matrix ran natively.

Completed:
- [x] `RecoveryTicketBook`, `PeerManager::submit_recovery_ticket`,
      generation-bound grants and typed rejection.
- [x] Recovery role resolution and explicit fresh-ticket exhaustion.
      (ADR 0035)
- [x] Recovery-aware outbox/dedup in `PeerManager` with bounded acked history.
      (ADR 0036)
- [x] `NetworkEvent`, `NetworkEventSource`, `ManualNetworkSource` and
      `PathEvent::PathDegraded`.
- [x] two-peers recovery mode, `--advertise-route`, recovery scenario rows,
      `run-recovery.sh` and `run-recovery-matrix.sh`.
- [x] WSL2 and VMware Ubuntu full-suite and namespace recovery runs.
- [x] Windows host <-> Ubuntu VM interoperability check.
- [x] Static V3 punch benchmark baseline.

Explicitly not done:
- Adaptive Punch V3; no safe-integration benchmark was produced.
- OS interface/network watchers on any platform.
- Simultaneous PeerManager recovery in the two-peers lab, and the full
  revocation/cancellation/removal/re-registration matrix there.
- WSL2 <-> VMware VM interoperability (WSL uses VirtioProxy with no route to
  the VMware NAT segment).
- Real NAT/CGNAT, carrier, firewall, Wi-Fi/mobile and multi-device evidence.
- Shared-socket punching, router assistance, interface enumeration and
  multipath.
- OpenMLS group encryption, language SDKs and non-Windows production vaults.

Round 18 closes the accept-side reconnect gap with an application-supplied
fresh ticket and proves recovery rounds on Windows, WSL2 and a native Ubuntu
VM. It still does not prove carrier mobility or exactly-once messaging.

### Session 2026-12-23 (twenty-fourth session) --- Autonomous network awareness and recovery (round 19)

Git state before implementation: HEAD e6e75f5, main tracking origin/main with one
unpushed commit. `origin` was unreachable at the start of Round 18 and reachable
now, so e6e75f5 was pushed to main first (`0585367..e6e75f5`) without rewriting
history. Round 19 then continued from that commit.

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- `cargo test --workspace --locked --offline` (Windows host): 871 passed,
  0 failed, 3 ignored across 73 suites.
- WSL2 Ubuntu 26.04 netns (`--test-threads=1`): 861 passed, 0 failed, 3 ignored.
- VMware Ubuntu 26.04 VM (kernel 7.0.0-48-generic, rustc 1.93.1): 861 passed,
  0 failed, 3 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`:
  exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.
- License check: passed (`MIT OR Apache-2.0` unchanged).
- Explicit stress records: 16-peer and 32-peer recovery passed on the host, in
  WSL2 (2.75 s / 5.55 s) and in VMware Ubuntu (1.99 s / 3.84 s).
- Live Linux netlink check: 10 events (interface up/down, address add/remove)
  observed in both WSL2 and VMware Ubuntu.
- Two-peers recovery matrix (5 scenarios x 3 rounds): VMware Ubuntu 14/15
  attempts, WSL2 13/15; every scenario reached a successful round.

Workstream status:
- A --- OS network event integration: **IMPLEMENTED**. `NetworkEventSource`
  now returns typed address-free errors. Windows uses IP Helper interface and
  unicast-address notifications with bounded callback state and cancellation on
  drop; Linux uses netlink route notifications with deduplication, a bounded
  queue and explicit resynchronization after overflow. `PathEventPump` maps
  events onto `PathEvent`. macOS and Android report `Unsupported` (ADR 0038).
- B --- complete two-peer recovery: **PARTIAL**. The two-process lab covers
  repeated rounds with stable identity and ids, one-sided and both-sided
  renumbering, temporary and repeated filtering, a lossy path, acknowledgement,
  and duplicate accounting. Fresh-ticket channel recovery and removal/
  re-registration have manager integration tests; expired, foreign, duplicate
  and stale tickets are typed. Revocation and identity-generation changes are
  covered by existing manager/session tests, not by the two-process lab.
- C --- messaging durability: **DEFERRED**. No plaintext payload persistence
  was added. `DurableResumeStore` documents the required sealed, atomic,
  corruption-detecting application-owned storage and its crash semantics
  (ADR 0037).
- D --- ticket exchange integration: **IMPLEMENTED**. `PeerRegistration::
  with_recovery_tickets` attaches a bounded application-owned channel; the
  manager drains at most eight per attempt and the ticket book still validates
  identity, generation, expiry and nonce. The runnable
  `recovery_ticket_exchange` example demonstrates the exchange (ADR 0039).
- E --- multi-peer stress and reliability: **IMPLEMENTED (bounded)**. The
  8-peer recovery test runs by default; 16-peer and 32-peer records are
  explicit and passed on all three environments. Ticket-book, outbox and dedup
  bounds are tested. No process-restart durability and no carrier-scale claim.
- F --- security and documentation: **IMPLEMENTED**. ADR 0037-0039, architecture,
  connectivity, security model, platform support, testing, Linux lab and this
  plan were updated. Punch V3 remains static.

Completed:
- [x] Windows and Linux OS network adapters with dedup, bounds, typed errors
      and resync.
- [x] Live Linux adapter check and Windows registration/resync tests.
- [x] Bounded fresh-ticket channel plus a runnable in-process exchange example.
- [x] Sealed durable-store interface and explicit deferral of persistence.
- [x] 8-peer default stress plus passed 16-peer and 32-peer records.
- [x] WSL2 and VMware Ubuntu full suites and recovery matrices.

Explicitly not done:
- No live Windows interface-change induction (would modify host networking).
- No macOS or Android adapter.
- No durable outbox implementation and no restart test for pending delivery.
- No two-process manager lab covering revocation, identity supersession,
  cancellation during authentication, or every ticket rejection end to end.
- No Wi-Fi/mobile handover, carrier CGNAT or multi-device field evidence.
- Punch V3 remains static.

Round 19 adds real OS awareness and bounded scale evidence without weakening
the direct-only data plane or claiming exactly-once delivery.

### Session 2026-12-23 (twenty-fifth session) --- Reliability qualification and platform hardening (round 20)

Git state: local main was af7f629, origin/main was e6e75f5. `git fetch origin`
showed no remote changes, then af7f629 was pushed to main. The Round 19 commit
is now on origin. Round 20 continued from it.

Lead-run gates:
- `cargo fmt --all -- --check`: exit 0.
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: exit 0.
- Windows host: 876 passed, 0 failed, 3 ignored.
- WSL2 Ubuntu 26.04 netns: 861 passed, 0 failed, 3 ignored.
- VMware Ubuntu 26.04 VM: 861 passed, 0 failed, 3 ignored.
- `RUSTDOCFLAGS=-D warnings cargo doc --workspace --no-deps --locked --offline`:
  exit 0.
- `cargo audit --no-fetch`: exit 0; no vulnerability.
- License check: passed (`MIT OR Apache-2.0` unchanged).
- 30-round recovery matrix: WSL2 150/150 attempts, VMware 147/150 (one
  `quic_connect_timeout`, two `punch_timeout`, each followed by recovery).
- 30 repetitions each of fresh-ticket reconnect, cancellation, forced bounded
  recovery and 8-peer recovery: 30/30 in both Linux environments.
- Cross-environment WSL2 <-> VMware Ubuntu session: 1/1 per side,
  authenticated, two acknowledged messages.
- 16- and 32-peer records: passed in both Linux environments (single explicit
  runs, plus 32-peer on the host).

Workstream status:
- A --- recovery reliability qualification: **PARTIAL**. Five network
  scenarios ran 30 rounds per environment, plus 30 repetitions of the key
  manager tests and multi-peer recovery. A dedicated stale-generation adoption
  race and 30-round 16/32-peer samples remain unproven.
- B --- Windows adapter qualification: **IMPLEMENTED**. Injected-notification
  tests cover seeding, interface/address updates, dedup, overflow, concurrent
  storm, callback lifetime, repeated Drop and typed errors; live registration
  and resync run against the OS. A real interface change is not induced.
- C --- cross-environment interoperability: **IMPLEMENTED**. WSL2 reached the
  VMware VM through the host route; authenticated session and acknowledged
  messages succeeded both ways. No host networking was changed.
- D --- Punch V3 adaptive scheduling: **DEFERRED**. V3 stays static; ADR 0040
  records the authenticated-evidence analysis and the missing benchmark.
- E --- platform readiness: **IMPLEMENTED (documentation only)**. ADR 0041
  records macOS `NWPathMonitor`/`getifaddrs`/SystemConfiguration and Android
  `ConnectivityManager.NetworkCallback`/`ACCESS_NETWORK_STATE` requirements and
  lifecycle constraints. No target or SDK exists here, so no compile check and
  no support claim.
- F --- persistence and messaging guarantees: **IMPLEMENTED (review)**.
  `DurableResumeStore`/ADR 0037 keep storage application-owned and encrypted;
  the at-least-once and bounded-duplicate guarantee is unchanged.

Completed:
- [x] Round 19 push before new work.
- [x] 30-round recovery matrix in both Linux environments with counters.
- [x] 30 repetitions of fresh-ticket, cancellation, forced recovery and
      8-peer recovery.
- [x] Windows adapter injected-notification test seams.
- [x] WSL2 <-> VMware Ubuntu authenticated interoperability.
- [x] ADR 0040 (V3 static) and ADR 0041 (macOS/Android readiness).

Explicitly not done:
- No real Windows interface-change induction (would modify host networking).
- No dedicated stale-generation adoption race at 30 repetitions.
- No 30-round samples for 16/32 peers.
- No cross-environment recovery rounds, only one session.
- No macOS or Android adapter or compile check.
- No durable outbox implementation.
- No Wi-Fi/mobile, carrier CGNAT or multi-device field evidence.
- Punch V3 remains static.

Round 20 hardens and measures the existing direct-only system; it adds no
relay, downgrade or exactly-once claim.

### Session 2026-12-23 (CI reliability audit)

Base: `351ad78` (`main`). Every GitHub Actions run on `main` had failed. The
run `51363353395` jobs were: `gates (windows-latest)` success; `gates
(ubuntu-latest)` Clippy failure; `gates (macos-latest)` Test failure; `docs`
failure.

Root causes:
1. **Source lint on Linux (Ubuntu Clippy).**
   `PlatformNetworkWatcher` tripped `clippy::large_enum_variant` because the
   Linux netlink watcher is much larger than the other variants. Two Linux
   netlink test helpers also cast `u16` constants to `u16`
   (`clippy::unnecessary_cast`). Windows did not compile those paths, so only
   the Ubuntu job failed.
2. **Documentation on Linux (docs).** Linux rustdoc resolved
   `[`WindowsDpapiKeyProvider`]` while building `vecspear-identity`, but that
   item is `cfg(windows)`. `RUSTDOCFLAGS=-D warnings` turned the broken
   intra-doc links into errors. Windows docs are not affected.
3. **macOS test race (macos-latest).**
   `nat_profile_changes_applied_punch_cadence` awaited a remote task that
   returned a `PeerSession`, then dropped the session before
   `wait_connected`. The snapshot showed `Closed` after a successful session,
   so the test raced `SessionClosed`. The project records macOS as untested
   and unsupported in `docs/platform-support.md`.
4. **Workflow configuration.** One `gates` matrix mixed format, licenses,
   Clippy and tests, so the first failure hid the rest. It ran macOS although
   no macOS adapter exists or is claimed. The Linux test step used default
   parallelism even though Linux verification is documented as serial. There
   was no separate build, audit or license job, and the PowerShell license
   script ran on every matrix OS.

Fixes:
- Boxed the Linux watcher variant; removed the redundant casts.
- Replaced the Windows-only doc links with plain code spans.
- Kept both remote sessions alive in the NAT-cadence test.
- Rewrote `.github/workflows/ci.yml` into independent `fmt`, `build`,
  `clippy`, `test`, `docs`, `audit` and `licenses` jobs. Windows and Ubuntu
  remain, macOS is removed as unsupported, Linux tests run with
  `--test-threads=1`, and every Cargo command uses `--locked`.

Local verification (clean worktree at `351ad78` plus these fixes):
- Windows host: 73 suites, 876 passed, 0 failed, 3 ignored; Clippy, fmt,
  rustdoc, audit (`--no-fetch`) and license checks pass.
- WSL2 Ubuntu 26.04: 74 suite records (including doc tests), 861 passed,
  0 failed, 3 ignored; Clippy, fmt and rustdoc pass.
- VMware Ubuntu and macOS: not re-run. macOS is not claimed; the VMware VM is
  used for the separate Round 21 recovery work.
- GitHub Actions run `51382140161` on `207ee25`: all 10 jobs succeeded
  (fmt, build x2, Clippy x2, test x2, docs, audit, licenses).

### Session 2026-12-23 (twenty-sixth session) --- Cross-environment recovery and failure analysis (round 21)

Dependency: Round 20 commit
`351ad78870952d8892bb657f05f0f3f7d918db4e` on local `main`.

Objectives:
- Synchronize local and remote history without rewriting it.
- Find the cause of the Round 20 VMware failures (one `quic_connect_timeout`,
  two `punch_timeout`) from evidence, not by raising timeouts.
- Extend WSL2 <-> VMware recovery coverage in both directions if the VM is
  reachable.
- Stress stale-generation arbitration and 8/16/32-peer recovery repeatedly.
- Harden the Windows adapter tests without changing real host networking.
- Decide Punch V3 from measured evidence; keep it static unless the evidence
  justifies a bounded change.

Acceptance criteria:
- No force-push, reset or lost commit. A failed fetch leaves local history
  intact and is reported.
- Each VMware failure class is classified as cause found, or as blocked by a
  named infrastructure limit with the missing evidence listed.
- Every confirmed cause gets a regression test.
- Race and peer-count claims carry repetition counts, not one successful run.
- All protocol, replay, revocation, generation and direct-only invariants hold.
- Format, Clippy, locked offline tests, rustdoc, audit and license checks pass.

Implementation plan:
1. Record git state, push or preserve the Round 20 commit.
2. Re-read Round 20 counters and the recovery, punch and QUIC paths.
3. Reproduce the failure classes with the existing topology and JSONL
   instrumentation; correlate ticket, lane, punch, ACK, QUIC and retry events.
4. Add deterministic regression tests for confirmed causes.
5. Run cross-environment recovery, stale-generation and multi-peer stress.
6. Run the full verification gates and record exact counts per environment.

Round 21 results:

Git synchronization:
- Round 20 was ahead of `origin/main`; it was pushed as
  `af7f629..351ad78` without rewriting history.
- The CI repair commit `207ee25` was later pushed. GitHub Actions run
  `51382140161`: all 10 jobs succeeded (fmt, build x2, Clippy x2, test x2,
  docs, audit, licenses).
- No force-push, reset or discarded commit.

VMware failure root cause:
- The Round 20 session record was recovered from the local OpenCode database.
  It held the matrix summaries but no per-attempt JSONL
  (`/tmp/vs-json-vm` was already gone).
- `quic_connect_timeout`: an address renumber landed after punch succeeded
  but before the QUIC handshake finished, so the 5 s connect deadline expired.
  Reproduced in WSL2 with `recovery_renumber_client_slow` (300 ms delay):
  19/20, failed attempt 5609 ms, `punch: succeeded`, next attempt recovered.
  The Round 20 VMware record shows the same phase after a connected attempt.
- `punch_timeout`: the path was blackholed or the punched address became
  invalid while an attempt was in flight, so the 3 s punch deadline expired.
  Reproduced in WSL2 by holding an inbound UDP filter past one deadline:
  17/20, 3 `punch_timeout`, `acks 0`, later attempts recovered after removal.
  The Round 20 VMware record for `recovery_renumber_both` shows
  `probes sent 0, acks 0, send errors 31`, consistent with the pre-renumber
  address. A 3 s filter attempt also recorded punch `2950 ms` of a `3000 ms`
  deadline, showing the margin race directly.
- Classification: in-flight path impairment, not ticket arbitration or stale
  session adoption. No timeout or retry count was raised.

WSL2 recovery samples (two-peers, fresh tickets each round):
- `recovery_renumber_client`: 100/100, p50 87 ms, p95 103 ms.
- `recovery_renumber_both`: 60/60, p50 87 ms, p95 100 ms.
- `recovery_temporary_filter`: 30/30, p50 86 ms, p95 135 ms (one attempt
  3032 ms).
- `recovery_renumber_client_slow`: 19/20, p50 989 ms, p95 2276 ms.
- Held UDP blackhole: 17/20, dial p50/p95 324/1226 ms, listen 382/1286 ms.

Cross-environment recovery (WSL2 <-> VMware Ubuntu, independent processes,
file-based ticket exchange; no application payload through the orchestrator):
- WSL2 dial -> VM listen: 30 attempts, 22 successes, 21 reconnects,
  p50/p95 70/129 ms (dial) and 577/675 ms (listen).
- VM dial -> WSL2 listen: 30 attempts, 30 successes, 29 reconnects,
  p50/p95 60/74 ms (dial) and 578/630 ms (listen).
- VM dial -> WSL2 listen with one-sided VM UDP filtering: 30 attempts,
  28 successes, 28 reconnects, p50/p95 67/94 ms and 591/708 ms.
- Both directions passed a 3-attempt smoke run. The WSL-dial 30-attempt run
  had 7 `punch_timeout` plus 1 `ticket_exchange`; the latter is the
  orchestrator's file copy and the former coincide with WSL inbound mapping
  resets after rebinding. Later rounds recovered and both processes exited 0.
- Stable ids held: `unique_inbound_ids=2`, 42-58 duplicates suppressed per
  side. This is at-least-once with a bounded window, not exactly once.

Stale-generation and arbitration:
- New deterministic test `simultaneous_recovery_is_resolved_by_device_id_order`
  covers role arbitration (first attempt keeps the registered role; later
  attempts make the lower id dial and the higher id accept).
- New stress test `stale_session_cannot_replace_newer_recovery_generation`
  runs 30 rounds: each completed session belongs to an older generation and
  must be closed, increment `stale_recoveries`, and never become `Connected`.
- Thirty repetitions each in WSL2, all 30/30: fresh-ticket recovery,
  cancellation, forced recovery, bidirectional racing adoption, revocation
  close, removal plus re-registration, and multi-peer recovery under load.
- The ticket-book unit tests already cover older-generation replacement,
  duplicate nonces, capacity, expiry and generation-matched discard.

Multi-peer:
- WSL2 30 repetitions each, all 30/30: 8 peers, 16 peers (ignored by default)
  and 32 peers (maximum, ignored by default).
- Windows and VMware ran the full suites once; 16/32 were not repeated there.
- The tests assert bounded state and completion. Memory and CPU were not
  separately instrumented, and no carrier-scale capacity is claimed.

Windows adapter:
- Added `interface_and_address_events_reconcile_in_order`: interface up,
  address add, address remove, interface down produce ordered events and a
  reconciled table.
- The 10 netwatch tests pass, including dedup, overflow, concurrent storm,
  callback lifetime, repeated open/drop and live registration/resync.
- A real Windows interface change was still not induced.

Punch V3:
- **DEFERRED**. ADR 0040 stands. No adaptive V3 scheduler or repeated
  delayed/lossy/reordered V3 benchmark exists, so there is no measured
  improvement to justify the extra authenticated path. V3 stays static; its
  packet format, signature domain and wire behavior are unchanged.

Verification (exact local counts):

| Environment | Suites | Passed | Failed | Ignored |
| --- | --- | --- | --- | --- |
| Windows 11 host | 73 | 879 | 0 | 3 |
| WSL2 Ubuntu 26.04 (serial, netns) | 74 | 863 | 0 | 3 |
| VMware Ubuntu 26.04 (serial) | 73 | 863 | 0 | 3 |

- `cargo fmt --all -- --check`: pass.
- Clippy all targets with `-D warnings`: pass on Windows and WSL2.
- Rustdoc with `-D warnings`: pass on Windows and WSL2.
- `cargo audit --no-fetch`: pass. License check: pass
  (`MIT OR Apache-2.0`).
- macOS was not run and is not claimed.

Workstream status:
- Git synchronization: **IMPLEMENTED**.
- VMware failure root cause: **PARTIAL** (both mechanisms reproduced; the
  individual Round 20 30-round failures cannot be phase-matched without
  per-attempt logs).
- Cross-environment recovery: **PARTIAL** (30 attempts each direction; the
  one-sided filter was applied in one direction; WSL mapping resets remain).
- Stale-generation and arbitration stress: **PARTIAL** (new 30-round adoption
  test plus repeated core races; not every listed race at 30 repetitions).
- Multi-peer 8/16/32 stress: **IMPLEMENTED** for WSL2 30x; single runs only on
  Windows and VMware.
- Windows adapter hardening: **IMPLEMENTED** (injected notifications; no real
  interface-change induction).
- Punch V3 adaptation: **DEFERRED** (static, ADR 0040).

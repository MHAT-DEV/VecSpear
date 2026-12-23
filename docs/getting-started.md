# Getting started

VecSpear is a direct-only peer-to-peer communication core in Rust. Two peers
exchange signed pairing tickets out of band, hole-punch a UDP path, and speak
authenticated QUIC on it. There is no relay: when the direct path fails, the
call returns a typed error.

This guide gets an external Rust developer from a clean checkout to a running
direct session.

## Prerequisites

- Rust stable. The workspace declares `rust-version = "1.88"`; the recorded
  host runs Rust 1.99.1.
- `rustfmt` and `clippy` components for the full gate set (see
  `rust-toolchain.toml`).
- Windows 11, Linux or macOS as a build host in principle. Only Windows 11 has
  actually been exercised; see [Platform support](platform-support.md).
- No external service is needed for the examples. STUN is optional and only
  used when you configure a STUN server for a real-network run.

The workspace is dependency-locked (`Cargo.lock`). In an offline environment
add `--locked --offline` to every Cargo command.

## Workspace commands

```powershell
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo check -p vecspear-runtime --examples
```

Run a single package's tests when iterating:

```powershell
cargo test -p vecspear-runtime
cargo test -p vecspear-connectivity
```

## Your first direct session

The runnable examples live in `crates/vecspear-runtime/examples/`. They use
only public APIs and the crate's ordinary dependencies. Every example is
loopback-only; pairing is bounded by the punch and transport timeouts, and
`manual_pairing` adds an outer end-to-end timeout.

| Example | What it shows |
| --- | --- |
| `loopback_direct` | Two nodes, one session, one message each way. |
| `manual_pairing` | Ticket text encode/decode, verification, an outer timeout and simultaneous bidirectional exchange. |
| `multi_session_process` | Two independent sessions in one process; one pair of nodes per session. |
| `session_status` | Message id, connection status, close reason, `wait_closed` and path counters. |
| `delivery_ack_manual` | An application-level acknowledgement built from the reserved control message. |
| `reconnect_retry` | A punch timeout is retried with capped backoff, then a new session after close. |
| `discovery_directory` | Discovery records and directory, and why a ticket is still required to dial. |
| `ticket_errors` | Typed ticket and policy failures. |
| `punch_wire` | Punch V2 vs V3 and the mixed pair with no fallback. |
| `path_migration` | Initiator socket rebind, validated path, stable-id send and acknowledgement. |
| `peer_manager` | Four concurrent peer sessions on one shared device identity, per-peer state, an aggregate snapshot, then a typed recovery request and cancellation. |
| `bidirectional_race` | Lane-tagged ticket exchange, dial-side selection, accept-side adoption and one message. |

```powershell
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
```

Connectivity-only examples (no runtime node):

```powershell
cargo run -p vecspear-connectivity --example nat_profile
cargo run -p vecspear-connectivity --example connectivity_snapshot
cargo run -p vecspear-connectivity --example adaptive_scheduling
cargo run -p vecspear-connectivity --release --example per_ack_punch
```

`per_ack_punch` compares static, Round 16 and per-ACK probe scheduling against a
delayed-ACK responder on loopback. It is a scheduling model, not a NAT result.

`nat_profile` runs discovery against local STUN responders, prints typed
mapping/filtering states and a cached second run, classifies a dead server, and
shows a local-only snapshot. `connectivity_snapshot` shows bounded retention,
windowed percentiles, unconditional vs conditional success and CBOR export.

Using NAT discovery from Rust:

```rust
use std::time::Duration;
use vecspear_connectivity::nat::{NatDiscoveryConfig, NatDiscoverer};

let mut config = NatDiscoveryConfig::new(vec![stun_server]);
config.request_timeout = Duration::from_secs(2);
config.filtering = true; // needs CHANGE-REQUEST + OTHER-ADDRESS support
let discoverer = NatDiscoverer::new(config)?;
let profile = discoverer.discover(&socket).await?;
// `profile` is evidence, not a connectivity guarantee.
```

More detail is in `docs/connectivity.md`; the API is also re-exported by
`vecspear-runtime`.

`loopback_direct` establishes one authenticated session between two nodes in
one process and sends one message each way. The shape is:

```rust
let alice = Node::bind(config).await?;
let bob = Node::bind(config).await?;
let alice_ticket = alice.ticket().clone();
let bob_ticket = bob.ticket().clone();

// accept() waits while connect() dials, so run both concurrently.
let (accepted, connected) =
    tokio::join!(alice.accept(&bob_ticket), bob.connect(&alice_ticket));
let mut alice = accepted?;
let mut bob = connected?;

alice.send_message(b"hello").await?;
```

Notes:

- `Node::bind` validates the candidate policy, gathers host and optional STUN
  candidates, and signs this node's ticket.
- Loopback candidates are rejected by default. The examples opt in with
  `CandidatePolicy { allow_loopback: true, ..CandidatePolicy::default() }`;
  keep that
  for same-host demos only.
- `accept` and `connect` consume the `Node`, punch, and hand the same UDP
  socket to QUIC. Wrap the pair in a timeout if you need a hard end-to-end
  bound.
- In a real application the ticket text travels out of band: call
  `Ticket::encode`, transfer the `vecspear1:...` string (paste, QR, file), and
  call `Ticket::decode` on the peer.

## Ticket exchange and typed errors

`ticket_errors` shows the exchange and the failures you are expected to match
on instead of parsing strings:

- `NodeError::SelfConnection` - the peer ticket names this device.
- `TicketError::MissingPrefix` / `Malformed` - the ticket text did not decode.
- `NodeError::Ticket(TicketError::Expired { .. })` - the ticket is past its
  expiry; the peer must issue a fresh one.
- `TicketError::Candidate(CandidateError::Loopback(..))` - the candidate
  policy rejected an address (loopback is the common case).

A ticket is signed and bound to the issuing device. Verification checks the
signature, lifetime, clock skew and candidate policy; `Node::connect` and
`Node::accept` do that before any network work.

## Punch wire V2 vs V3

`PunchWire::V2` is the default. `PunchWire::V3` authenticates every punch
datagram with the device key and must be enabled on **both** peers. A mixed
pair times out with `PunchError::TimedOut` on the V2 side and
`PunchError::V3TimedOut` on the V3 side; there is no downgrade or fallback.
`punch_wire` demonstrates both modes and the mixed failure.

## Two-process demo

For a real two-process run on one host:

```powershell
$dir = Join-Path $env:TEMP "vs-demo"; New-Item -ItemType Directory -Force $dir | Out-Null
# terminal 1
cargo run -p vecspear-example-two-peers -- --role listen --dir $dir
# terminal 2
cargo run -p vecspear-example-two-peers -- --role dial --dir $dir
```

Add `--bind 0.0.0.0:0 --advertise <LAN-IP>` for a LAN address, or
`--stun <ip:port>` for observed-address discovery. The demo emits JSONL
records; `aggregate` groups them by network class and role.

Recovery rounds reuse one identity and stable message ids while every round
re-exchanges tickets:

```powershell
cargo run -p vecspear-example-two-peers -- --role listen --dir $dir --attempts 3 --recovery --attempt-delay-ms 300
cargo run -p vecspear-example-two-peers -- --role dial --dir $dir --attempts 3 --recovery --attempt-delay-ms 300
```

Each round rebinds, so both sides renumber by default. Pin one side with
`--bind 127.0.0.1:<port>` for a one-sided change. The summary reports
reconnects, duplicate ids suppressed and unique inbound ids. This is
at-least-once with a bounded duplicate window, not exactly-once delivery.

Two more runnable probes:

```powershell
# Observe OS interface/address notifications for a bounded time.
cargo run -p vecspear-transport --example netwatch_live
# Fresh-ticket channel, replacement session and stable-id resend.
cargo run -p vecspear-runtime --example recovery_ticket_exchange
```

## Group foundation (no encryption yet)

`vecspear-group` provides the Rust-side group boundary: identity-bound member
credentials, an epoch-CAS membership state machine, replay rejection, a bounded
message envelope and a direct-only transport contract. One authoritative replica
serializes proposals and commits. A proposal carries the epoch and creator it was
built for, and a commit either applies completely or changes nothing; a retried
or stale commit is rejected.

No group encryption exists yet. OpenMLS is the intended cryptographic engine and
is not integrated, so group messages have no confidentiality or integrity
protection and a removed member is not cryptographically excluded. The only
production cipher is `UnavailableCipher`, which fails every operation and never
falls back to plaintext. Do not use this crate for confidential group messaging
until OpenMLS integration lands.

```powershell
cargo run -p vecspear-group --example three_member_flow
cargo run -p vecspear-group --example unavailable_cipher
cargo run -p vecspear-group --example topology_plan
```

`three_member_flow` walks a three-member invite/join/commit flow and direct
delivery over in-memory links. `unavailable_cipher` shows the fail-closed cipher
boundary.

## Runtime limits you will meet

- **One session per node.** `connect`/`accept` consume the `Node` and its
  socket. `PeerManager` bounds several peers on one identity by owning one node
  per concurrent attempt; it is not a single-socket multiplexer
  (`multi_session_process`, `peer_manager`).
- **No peer discovery in the runtime.** The connectivity crate has discovery
  records and a directory, but `Node::connect` takes a `Ticket`. Exchange it
  out of band (`discovery_directory`).
- **No application delivery acknowledgement.** `send_message` returns a local
  message id, not an ack. `status`, `close_reason` and `wait_closed` report
  connection state; QUIC's ordered stream is the delivery mechanism.
- **Reconnection is explicit.** `ReconnectPolicy` plus `retry_with_backoff` or
  `connect_with_retry` bound attempts and backoff. Only punch failures and
  transient transport errors are retried.
- **Racing is opt-in and dial-only.** `PeerManagerConfig::race_families` races up
  to `max_race_lanes` family lanes on separate sockets and adopts the first
  authenticated session. Each lane publishes its own ticket, so the peer side
  must accept the matching tickets. The default is sequential.
- **One socket per concurrent attempt.** Quinn can carry several connections on
  one endpoint (transport test), but punching still owns a socket per attempt.
  See ADR 0029.

## Where to read next

- `docs/architecture.md` - crate boundaries and data flow.
- `docs/feature-maturity.md` - what is implemented, tested, partial or missing.
- `docs/protocol.md` - frame format, handshake transcript, wire versions.
- `docs/security-model.md` - assets, adversaries, mitigations and known gaps.
- `docs/connectivity.md` - candidates, tickets, STUN and hole punching.
- `docs/guides/developer.md` - invariants, debugging and workspace rules.
- `docs/guides/troubleshooting.md` - failure kinds and punch counters.
- `docs/adr/` - the decisions behind the design.
- `docs/platform-support.md` - what is implemented, tested or blocked where.
- `docs/linux-lab.md` - WSL2/Linux environment, commands and scenario results.
- `CONTRIBUTING.md` and `docs/release/license-decision.md` - contribution and
  dual-license policy.

## Common typed errors

`NodeError` is the runtime error surface:

| Variant | Meaning | What to do |
| --- | --- | --- |
| `BadConfig` | Invalid node, punch or transport configuration. | Fix the configuration; the message names the field family. |
| `Io` | UDP bind or socket I/O failed. | Check the bind address and port permissions. |
| `NoCandidates` | No candidate survived policy. | Use a routable bind address, `advertise_ip`, or STUN; loopback needs opt-in. |
| `Ticket` | Ticket parsing, signature, expiry or policy failed. | Match the wrapped `TicketError`; get a fresh ticket when expired. |
| `Replay` | The replay cache rejected the ticket. | A used ticket is single-use; ask the peer for a new one. |
| `Punch` | No path completed. | Inspect the wrapped `PunchError` counters; retry may help transient loss. |
| `Transport` | QUIC or authentication failed. | Inspect the wrapped `TransportError`; timeouts and `PeerMismatch` are distinct. |
| `Session` | Framing failed after the session was established. | Usually close and retry; treat as a protocol mismatch if it repeats. |
| `SelfConnection` | The peer ticket is for this device. | Use a ticket from a different device or process. |
| `SocketConsumed` | The node's socket was already handed to a session. | One `Node` establishes one session; bind a new node. |
| `PeerClosed` / `PeerProtocolError` | The peer sent a close or error frame. | Respect the code and reason; do not retry blindly. |
| `UnexpectedFrame` | A valid frame arrived where it was not expected. | Treat as a protocol error between mismatched versions. |

Useful nested variants:

- `TicketError::Expired`, `IssuedInFuture`, `MissingPrefix`, `Malformed`,
  `Candidate`.
- `ReplayError` for replay-cache capacity and policy rejections.
- `PunchError::TimedOut` (V2) and `PunchError::V3TimedOut` (V3), both with
  probe, acknowledgement and completion counters.
- `TransportError::ConnectTimeout`, `HandshakeTimeout`, and
  `PeerMismatch { expected, actual }`.

Errors and diagnostics never contain payload bytes or private key material.

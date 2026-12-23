# Core development round 2: diagnostics, lifecycle and observability

- Status: implemented in the Agent 5 slice (Phase 1, direct-only)
- Date: 2026-12-22
- Owner of the touched files: `vecspear-runtime/src/lib.rs`,
  `vecspear-runtime/tests/reliability.rs` (unchanged),
  `vecspear-runtime/tests/lifecycle.rs` (new), `vecspear-transport/src/session.rs`,
  `vecspear-protocol/src/lib.rs` (documentation only), `docs/guides/developer.md`,
  this document

## 1. Scope and constraints

Five agents worked concurrently on one workspace. This slice covers
diagnostics, lifecycle, observability, developer experience and focused
performance for the direct-connect path. It does not add a relay, Phase 2
work, FFI/SDKs, storage/sync, discovery or any dependency. The wire format is
unchanged.

The design rule for every addition was: expose an existing fact as a typed
value, never log payload or secret material, and keep the old stringly API
working.

## 2. What changed

### 2.1 Structured connectivity diagnostics (`vecspear-runtime`)

`Node::bind` previously collected only `Vec<String>`. It now builds
`NodeDiagnostic` values as the source of truth and renders the legacy strings
from them:

- `UnspecifiedBind { addr }`
- `StunFailed { server, error }`
- `NatMapping { behavior }`
- `CandidateRejected { addr, error: CandidateError }`
- `CandidateLimit { limit, dropped }`

`Node::diagnostics()` still returns `&[String]` with exactly the previous
message shape (covered by a unit test). `Node::diagnostics_structured()`
returns the typed records. `NodeDiagnostic` implements `Display`.

### 2.2 STUN and candidate selection observability

- `Node::stun_observations()` returns `StunObservation { server, mapped }` for
  every answering STUN server. It is empty when none answered.
- `Node::candidates()` returns the validated, deduplicated, priority-sorted
  candidates that the ticket advertises.

`mapping_behavior()` keeps its meaning: a mapping-allocation description, not
a reachability prediction.

### 2.3 Session observability (`vecspear-transport` + `vecspear-runtime`)

- `SessionStats` is a VecSpear-owned snapshot of QUIC path estimates and
  counters: `rtt`, `min_rtt`, `cwnd`, `congestion_events`, `lost_packets`,
  `sent_packets`, `current_mtu`, and UDP datagram/byte counters in both
  directions. It exposes no addresses, payload bytes or key material.
- `PeerConnection::stats()` and `PeerSession::stats()` return it.
- `PeerConnection::is_closed()` / `wait_closed()` and the same methods on
  `PeerSession` expose connection teardown without leaking quinn types.

Together with the existing `SessionMetrics` (ticket verify, `PunchResult`,
QUIC, auth, total) and `session_id()`, each phase of a session now has a
structured value: STUN, candidate selection, punching, QUIC establishment,
authentication and messaging counters.

### 2.4 Lifecycle guarantees and tests

New `crates/vecspear-runtime/tests/lifecycle.rs`, six loopback tests:

1. `full_direct_lifecycle_from_bind_to_bidirectional_close` - bind, punch,
   QUIC, auth, both message directions, stats counters, graceful close
   observed as a typed `PeerClosed`.
2. `cancelled_connect_releases_socket_and_replay_slot` - aborting the
   `connect` future releases the UDP port and aborts the replay attempt; the
   ticket can be admitted again.
3. `failed_connect_releases_socket_and_replay_slot` - a timed-out punch is
   typed, records one abort and zero commits, and leaves the ticket retryable.
4. `recv_frame_survives_repeated_cancellation` - many timed-out `recv_frame`
   calls do not lose or corrupt the message (quinn reads are cancel-safe and
   the frame buffer is retained).
5. `accept_deadline_is_typed_and_releases_socket` - a peer that answers the
   punch but never speaks QUIC yields a typed timeout within the bound, and
   the port is released.
6. `dropping_sessions_releases_sockets` - dropping both sessions without a
   close releases both UDP addresses.

`connect`/`accept` rustdoc now states the lifecycle contract: the node and
socket are consumed, the attempt is aborted on failure or cancellation, and
dropping the future is cancellation-safe.

### 2.5 Close reason fix (`vecspear-transport/src/session.rs`)

`PeerConnection::close` truncated the reason to 200 **characters**. A
non-ASCII reason could exceed the protocol's 256-**byte** limit, so the close
frame failed to encode and was silently not delivered. It is now truncated to
`MAX_CLOSE_REASON` bytes on a character boundary. A unit test covers ASCII and
multibyte input.

### 2.6 Protocol documentation (`vecspear-protocol`)

No code or wire change. The module now documents:

- the stability of `FrameKind` discriminants in v1;
- that `encode` appends and leaves the buffer unchanged on error, with a
  compiled example;
- that `decode` consumes only on success, needs more bytes for `Ok(None)`,
  and makes the buffer unspecified on error (no resynchronization);
- that every `CodecError` is fatal for the connection;
- that `Frame` variants are bounded by `Limits`.

### 2.7 Developer onboarding (`docs/guides/developer.md`)

New guide: prerequisites, first commands, workspace map, invariants, direct
session flow, where each kind of change belongs, working rules, error and
observability conventions, test strategy, failure classification for debugging,
documentation map and style.

## 3. Public API changes

| Crate | Change | Kind |
| --- | --- | --- |
| runtime | `NodeDiagnostic` enum + `Display` | additive |
| runtime | `StunObservation` struct | additive |
| runtime | `Node::diagnostics_structured()` | additive |
| runtime | `Node::stun_observations()` | additive |
| runtime | `Node::candidates()` | additive |
| runtime | `PeerSession::stats()` | additive |
| runtime | `PeerSession::is_closed()` | additive |
| runtime | `PeerSession::wait_closed()` | additive |
| runtime | `SessionStats` re-export | additive |
| transport | `SessionStats` struct | additive |
| transport | `PeerConnection::stats()` | additive |
| transport | `PeerConnection::is_closed()` | additive |
| transport | `PeerConnection::wait_closed()` | additive |
| transport | `PeerConnection::close` reason truncation | behavior fix (no signature change) |

No existing signature changed. `NodeDiagnostic` is deliberately not
`#[non_exhaustive]`, so a future variant is an explicit API break; the
workspace's enums follow the same convention. `NodeConfig` and
`TransportConfig` are unchanged.

Known wart: `vecspear-transport/src/lib.rs` re-exports the session types it
considers public, and `SessionStats` is not in that list because the file was
outside this slice. It is reachable as
`vecspear_transport::session::SessionStats`, and `vecspear-runtime` re-exports
it as `vecspear_runtime::SessionStats`; see the interface request below.

## 4. Evidence

Commands run on this host (Windows, stable Rust 1.99.1):

```text
cargo test -p vecspear-runtime -p vecspear-transport -p vecspear-protocol
cargo test -p vecspear-runtime --test lifecycle
cargo bench -p vecspear-runtime --bench loopback
```

Results:

- Focused crate suite: all runtime, transport and protocol test binaries and
  doc tests passed (the protocol doc example is one new passing doc test).
- `lifecycle`: 6 passed, 0 failed, in 0.50 s.
- No test was ignored or skipped in this slice; IPv6 is covered by the
  existing `reliability` suite, which skips only when the host cannot bind
  `::1`.

These are loopback results. They prove API and lifecycle behavior, not NAT,
firewall or cross-device connectivity.

## 5. Allocation and latency findings

One candidate optimization was measured, not assumed: handing the encoded
frame to quinn as a single `Bytes` chunk (`write_chunk`) instead of copying it
with `write_all`.

Loopback throughput, 2000 x 1024 B messages, repeated runs on the same build:

- `write_all` (baseline): 50.1, 52.1, 54.3, 55.7 MiB/s (median 53.2)
- `write_chunk`: 50.6, 50.8, 51.3, 52.8, 53.8 MiB/s (median 51.3)

The distributions overlap and the host was shared with other agents, so the
copy removal shows no measurable win. It was reverted; the send path is
unchanged. Establishment P50 stayed around 10 ms in both builds, as expected
(the optimization only affects message sending).

Other observations, not changed:

- `send_message` copies the payload (`to_vec`), then the codec copies it into
  a CBOR body, then the header is prepended. Removing those copies needs a
  protocol-level borrowed encoder, which is a larger, riskier change than this
  round allows.
- `FrameReader` copies stream chunks into a `BytesMut` for frame reassembly.
  quinn offers no `read_buf`-style API, so this would need a chained-buffer
  decoder. Not attempted.

## 6. Interface requests

1. **Transport owner (`vecspear-transport/src/lib.rs`):** add
   `SessionStats` to the `pub use session::{...}` re-export so it is available
   at the crate root like `PeerConnection`, `SessionError` and
   `TransportTimings`. The type already exists and is tested; only the
   re-export is missing.
2. **Two-peer CLI owner (`examples/two-peers`):** the CLI can now emit
   structured diagnostic records instead of only strings by consuming
   `Node::diagnostics_structured()` and `Node::stun_observations()`, and can
   emit `node.candidates()` directly instead of re-verifying its own ticket.
   The existing string event should stay for schema compatibility; suggested
   additional fields are `kind` (a stable label per variant) and the typed
   fields (`server`, `mapped`, `behavior`, `addr`, `limit`, `dropped`).
3. **CLI owner, optional:** `SessionStats` is available from
   `PeerSession::stats()` for the post-session JSONL summary (RTT, MTU,
   congestion events, lost/sent packets, UDP bytes). No payload or address is
   exposed by it.

No CLI or transport file was edited in this slice.

## 7. Limitations and next steps

- All lifecycle evidence is loopback. Real-device LAN, home NAT and CGNAT
  runs remain open (see `planned.md`).
- `wait_closed` intentionally returns `()`; the typed close cause is still
  obtained from the next read/write `SessionError`. A richer close-reason type
  would duplicate quinn's error taxonomy and was not added.
- `NodeError::NoCandidates` still carries the rendered messages only, so the
  structured events are lost when binding fails. Changing that payload is a
  breaking change; callers who need typed detail should keep a successful
  `Node` and read `diagnostics_structured()`.
- `SessionStats` is a snapshot. Continuous sampling and export belong to the
  CLI or a future observability layer, not the core API.
- The replay-cache release tests prove in-process behavior only; the cache is
  still not shared across processes or restarts (ADR 0012).

# Core evolution round 3: lifecycle, close behavior and observability

- Status: implemented in the Agent 3 slice (Phase 1, direct-only)
- Date: 2026-12-22
- Owner of the touched files: `crates/vecspear-runtime/src/lib.rs`,
  `crates/vecspear-runtime/tests/lifecycle.rs`,
  `crates/vecspear-transport/src/session.rs`,
  `crates/vecspear-transport/src/transport.rs`,
  `docs/guides/developer.md`, this document
- Wire format: unchanged. Punch semantics follow ADR 0014.

## 1. Scope and constraints

This round evolves the core runtime and transport: the peer connection
lifecycle, cancellation and cleanup, typed failures and deadlines, session
close, STUN/candidate observability, bidirectional messaging and the
integration tests that cover the complete direct path.

Constraints: direct-only transport, the shared pre-bound UDP socket and the
existing identity authentication are preserved. No dependency was added. No
relay or fallback path exists. `vecspear-connectivity` sources and tests were
read, not edited.

## 2. What changed

### 2.1 Punch v2 in runtime test peers

Punch protocol v2 (ADR 0014) rejects the old fixed 25-byte `VSPUNCH1`
datagram. Two runtime tests still fabricated it:

- `spoofed_punch_redirect_is_rejected_by_identity` (unit test)
- `accept_deadline_is_typed_and_releases_socket` (lifecycle test)

Both now decode a real probe with the public
`vecspear_connectivity::punch::PunchPacket` API and answer with
`KIND_ACK`, echoing the observed `sender_inv` and `seq` and supplying a
non-zero acker invocation. The lifecycle test uses a shared `answer_probe`
helper. The tests keep their original intent: the redirect is still rejected
by identity authentication, and the accept deadline is still typed and
releases the socket. This is a test-only change; production punch code was not
touched.

### 2.2 Partial connection failure and replay accounting

`connect_punch_success_then_quic_failure_releases_socket_and_replay_slot`
covers the gap between a successful punch and a failed QUIC establishment: a
fake peer completes the punch but never speaks QUIC. The test asserts a typed
`TransportError` (`ConnectTimeout`, `HandshakeTimeout` or a connection error),
zero replay commits, exactly one abort, no in-flight attempt, and that the UDP
address can be bound again after the failure.

`accept_deadline_is_typed_and_releases_socket` now also enables the replay
cache and asserts the same accounting on the accept side. Together they prove
that an attempt which got past punching but failed later still aborts rather
than commits.

### 2.3 Close and wait lifecycle

- `PeerConnection::close` now bounds the best-effort close-frame write with a
  documented 500 ms limit and always runs the QUIC teardown afterwards. An
  unresponsive or backpressured peer can no longer make close hang.
- `wait_closed_survives_repeated_cancellation` proves the documented
  cancel-safety: five cancelled waits do not lose the close notification.
- `wait_closed_observes_peer_close_and_stats_stay_readable` proves that a peer
  close resolves `wait_closed`, flips `is_closed`, leaves `stats()` readable
  for post-mortem accounting, and releases both UDP addresses after close.

### 2.4 Bidirectional messaging

- `bidirectional_messages_preserve_ids_and_order` sends eight messages in each
  direction before reading, then checks payload, message id and order on both
  sides and asserts all 16 ids are unique.
- `exchange_answers_ping_while_waiting_for_a_message` proves `exchange`
  answers a `Ping` with a matching `Pong` before returning the awaited
  `Message`.

### 2.5 Deadlines and validation

- Timeout ownership is now documented explicitly: on the connect side
  `connect_timeout` bounds QUIC and `handshake_timeout` bounds authentication;
  on the accept side `connect_timeout` bounds the whole call and caps the
  authentication timeout. The runtime has no single overall deadline, so its
  rustdoc recommends an outer timeout for a hard end-to-end bound.
- `NodeConfig::validate` rejects a zero `stun_timeout` when STUN servers are
  configured, matching the existing punch and transport validation instead of
  silently failing STUN later. Covered by
  `zero_stun_timeout_with_servers_is_rejected`.
- `TransportError::BadConfig`, `ConnectTimeout` and `HandshakeTimeout` now name
  the requirements or the responsible `TransportConfig` field in their
  `Display` text. No variant or field changed.
- `unreachable_stun_server_is_reported_structurally` checks that a failed STUN
  server appears as `NodeDiagnostic::StunFailed` with the same rendered text as
  `Node::diagnostics()`, that `stun_observations()` stays empty, and that
  `mapping_behavior()` is `Inconclusive`.

### 2.6 API consistency and documentation

The previous milestone's additive APIs were reviewed:

- `SessionStats` is now named through the `vecspear_transport` crate root in
  the runtime re-export, matching the transport root re-export.
- `stats()`, `is_closed()`, `wait_closed()`, `send_frame()`, `recv_frame()`
  and `close()` now document, in both crates, what is a snapshot, what is
  cancel-safe (`recv_frame`, `wait_closed`) and what is not (`send_frame`), and
  when a call waits indefinitely.
- `TransportConfig` documents each deadline's role and has a compiled doc
  example. `NodeConfig::new` has a compiled doc example.
- `TransportError` documents that session-phase failures are reported through
  `Session(..)`; the flat variants that mirror `SessionError` are retained for
  compatibility and are not produced by the current implementation.
- `QuicTransport::connect`/`accept` document what dropping the future does and
  that `close()` reclaims in-flight attempts.

## 3. Public API changes

| Crate | Change | Kind |
| --- | --- | --- |
| transport | `PeerConnection::close` bounds the close-frame write | behavior (no signature change) |
| runtime | `NodeConfig::validate` rejects zero STUN timeout with servers | behavior (typed `BadConfig`) |
| runtime | re-export of `SessionStats` uses the transport root | no API change |
| both | rustdoc for lifecycle, cancellation and deadlines | documentation |

No public item was added, removed, renamed or given a new signature. The two
behavior changes are strictness improvements on invalid or pathological input.

## 4. Evidence

Commands run on this host (Windows, stable Rust):

```text
cargo fmt -p vecspear-runtime -p vecspear-transport -- --check
cargo clippy -p vecspear-runtime -p vecspear-transport --all-targets -- -D warnings
cargo test -p vecspear-runtime -p vecspear-transport
cargo test --doc -p vecspear-runtime -p vecspear-transport
```

Results:

- Format check for the two owned packages: clean. Workspace-wide
  `cargo fmt --all -- --check` reports diffs only in files owned by other
  agents (`crates/vecspear-connectivity/tests/punch_security_v2.rs` and
  `examples/two-peers/**`); they were not reformatted here.
- Clippy with `-D warnings`: clean for both packages, all targets.
- `cargo test`: 81 tests passed, 0 failed. Runtime: 14 unit, 11 lifecycle,
  7 reliability. Transport: 12 unit, 1 accept race, 9 admission, 4 auth
  security, 3 direct-only, 2 failure paths, 12 malformed handshake, 6 platform
  transport.
- Doc tests: 2 passed (one per crate).

All networking evidence is loopback. It proves API, lifecycle and cleanup
behavior on this host, not NAT, firewall, cross-device or CI behavior.

## 5. Limitations and next steps

- The bounded close path is not exercised under real stream backpressure; the
  timeout branch is small and reviewed, not stress-tested.
- `wait_closed` still returns no close cause. The typed cause remains available
  from the next read or write `SessionError`.
- `NodeError::NoCandidates` still carries rendered diagnostics only, so
  structured events are lost when binding fails. Changing that payload is a
  breaking change.
- `SessionStats` remains a snapshot; continuous sampling belongs to an
  observability layer, not the core API.
- Real-device LAN, home NAT and CGNAT runs remain open.

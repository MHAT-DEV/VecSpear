# Runtime and transport auth hardening (round 5)

- Status: complete
- Date: 2026-12-23
- Author: Agent B, Phase 1 residual-hardening round
- Scope: `crates/vecspear-transport` and `crates/vecspear-runtime`
- Constraints: no git, no network, no new dependencies. Direct-only transport,
  QUIC-first quinn usage, the shared pre-bound UDP socket, authentication,
  replay protection and protocol validation are unchanged.
- Evidence boundary: every execution result below is loopback on this Windows
  host. This report claims no real-device, NAT, CGNAT, fuzzing or CI evidence.

## 1. Verdict

Two accepted residuals from the round 4 audit are fixed with regression tests:

- **A1 (Medium availability)**: a malformed stranger no longer aborts
  `QuicTransport::accept`. Remote-induced session failures close that
  connection and the accept continues inside the existing attempt and deadline
  budget.
- **A2 (resource exhaustion)**: `TransportConfig::max_established_sessions`
  caps authenticated sessions on one `QuicTransport`, enforced on both
  `connect` and `accept`, with a permit held by `PeerConnection`.

The six audit areas pass after the fixes, with the residuals listed in
section 5. One cross-agent test dependency remains: `tests/handshake_malformed.rs`
pins the pre-fix typed-error behavior and is owned by another agent in this
round, so it was not edited here (see section 6).

## 2. Reviewed material

Code:

- `crates/vecspear-transport/src/{transport,session,tls,lib}.rs`
- `crates/vecspear-transport/tests/{accept_race,accept_resilience,admission,auth_security,direct_only,established_cap,failure_paths,handshake_malformed,platform_transport}.rs`
- `crates/vecspear-runtime/src/lib.rs`
- `crates/vecspear-runtime/tests/{lifecycle,reliability}.rs`
- `crates/vecspear-connectivity/src/{punch,ticket}.rs` (read only; not edited)
- `crates/vecspear-protocol/src/lib.rs` frame decode path (read only)
- quinn 0.11.12 sources in the local cargo registry for `Connection` drop
  semantics (read only)

Documents:

- `docs/proposals/runtime-transport-audit-round4.md`
- `docs/proposals/connection-admission.md`
- `docs/security-model.md`
- ADR 0004 (identity channel binding), ADR 0006 (ephemeral TLS), ADR 0008
  (direct-only enforcement), ADR 0012 (ticket replay policy)

## 3. Fixes

### 3.1 A1: accept survives remote-induced session failures

Before, `QuicTransport::accept` matched only
`TransportError::Session(SessionError::PeerMismatch { .. })` and returned every
other error. Any peer that completed QUIC and then sent a malformed frame, an
out-of-order frame, a bad signature or a wrong identity aborted the call.

Now (`transport.rs`, `accept`):

- `Err(TransportError::Session(_))` closes the connection (the close already
  happens in `establish`) and continues.
- Every other error ends the call: `EndpointClosed`, `ConnectTimeout`,
  `HandshakeTimeout`, `ConnectionAttemptLimit`, `ConnectionLimit`,
  `BadConfig`/`Limits`/`Tls`, and QUIC connect/connection errors.
- The loop still checks `max_accept_attempts` and the single
  `connect_timeout` deadline measured from entry. Authentication is still
  capped by `min(remaining, handshake_timeout)`.
- `PeerMismatch` keeps its skip behavior (it is one of the `Session` variants).
- Deadline expiry still returns the typed `ConnectTimeout`; cancellation still
  drops the future, and an unaccepted `Incoming` is refused by quinn.

Regression tests:

- New `crates/vecspear-transport/tests/accept_resilience.rs`:
  `malformed_stranger_first_does_not_deny_legitimate_accept` completes QUIC
  from a raw client, sends a frame with an impossible declared length, waits
  for the server to close it, then dials the legitimate peer and asserts both
  sides authenticate.
- `tests/admission.rs`: `garbage_first_frame_is_skipped_and_deadline_is_typed`
  and `wrong_first_frame_is_skipped_and_deadline_is_typed` (renamed from the
  typed-error versions) assert the connection is skipped and the call is
  bounded by `ConnectTimeout`.
- `src/session.rs` unit tests `self_connection_rejected` and
  `wrong_expected_identity_rejected` now assert that accept skips the peer and
  remains deadline-bounded, while the dial side still fails.

Residual: a peer that completes QUIC and stalls during the VecSpear exchange
still ends that accept call with `HandshakeTimeout` once the per-attempt auth
timeout fires. That is bounded by the deadline and retryable, but not skipped.

### 3.2 A2: established-session cap

`TransportConfig` gains:

```rust
pub max_established_sessions: usize, // default 64, must be non-zero
```

Mechanics:

- Each `QuicTransport` owns an `Arc<tokio::sync::Semaphore>` sized by the
  configured cap. No queue is added: acquisition is `try_acquire_owned`.
- A permit is acquired only after `authenticate` succeeds, in `establish`, so
  unauthenticated peers cannot consume capacity.
- The owned permit is stored in `PeerConnection` and released when the session
  is dropped or closed.
- On exhaustion the connection is closed and the call returns
  `TransportError::ConnectionLimit { limit }`. This applies to both `connect`
  and `accept`; an accepted-over-cap connection is closed, not leaked. There is
  no wait queue: `accept` reports the cap instead of blocking for a permit.
- `TransportConfig::validate` rejects `0`.

Regression tests in `crates/vecspear-transport/tests/established_cap.rs`:

- `default_established_cap_is_defensible`: default is 64 and validates.
- `zero_established_cap_rejected`: `BadConfig`.
- `accept_side_cap_rejects_excess_and_drop_releases_capacity`: with a cap of
  1, the second authenticated accept returns `ConnectionLimit { limit: 1 }`,
  and after dropping the first session a third pairing succeeds.
- `connect_side_cap_rejects_excess_and_drop_releases_capacity`: same on the
  dial side, then capacity is released by dropping the session.

Residual: the cap is per `QuicTransport`, not process-global. The Phase 1
runtime builds one transport per pairing attempt, so concurrent `Node`s are
still bounded only by the caller; the cap protects long-lived endpoint users
and prevents unbounded established sessions on one transport.

## 4. Audit areas

### 4.1 TLS certificate acceptance and the VecSpear identity boundary

Verdict: PASS with by-design residual.

- The client verifier accepts any structurally valid certificate, ignores the
  server name and time, and delegates TLS 1.3 signature checking to rustls
  helpers (`tls.rs`). The server requests no client certificate. ALPN is
  `vecspear/1` on both sides, with no downgrade path.
- The identity gate is the VecSpear exchange: the expected `DeviceId` is
  mandatory, the Hello key is checked against it, self-connection is rejected,
  the Auth key must equal the Hello key, and the Ed25519 signature covers a
  domain-separated transcript containing the TLS exporter and role-ordered
  ids and nonces (ADR 0004).
- Boundary: TLS is not authentication. A bug in the VecSpear exchange would be
  a full MITM because there is no PKI backstop. The argument is reviewed, not
  formally verified. External review is still required.

### 4.2 Auth state transitions and failure handling

Verdict: PASS after A1.

- The exchange is a linear state machine: open/accept one bidirectional
  stream, send Hello, receive Hello, reject self/mismatched identity, fetch the
  exporter, send Auth, receive Auth, require key equality, verify signature.
  Only a fully verified exchange returns `AuthOutcome`.
- Every failure path in `establish` closes the QUIC connection before
  returning; a timeout also closes it. There is no half-open accepted state.
- After A1, a failed peer is skipped instead of ending the accept call. The
  failure is still never accepted, and the skipped connection is closed.
- `PeerMismatch` and `SelfConnection` are decided before exporter use and
  before this side sends Auth, so a stranger gets no signature work.

### 4.3 Replay cache capacity, TTL and optional mode

Verdict: PASS with accepted residuals (ADR 0012).

- `TicketReplayCache` is optional (`NodeConfig::replay`, default `None`) and
  bounded: 1024 tracked tickets by default, 4 in-flight attempts per ticket.
  At capacity it fails closed with `CapacityReached` instead of evicting a
  committed entry.
- Entries expire with the ticket (maximum TTL 24 h) and are purged on
  operation. A monotonic watermark rejects clock rollback.
- Runtime wiring begins an attempt after ticket verification, commits only
  after the authenticated QUIC session exists, and aborts by guard drop on any
  earlier error or cancellation.
- Residuals: per-process and in-memory only; a committed ticket can hold
  capacity up to its 24 h maximum expiry; an issuer that reuses a nonce aliases
  distinct tickets; a restart forgets everything, so tickets stay bearer-style
  across process boundaries.

### 4.4 Concurrent punch misuse and exclusive socket ownership

Verdict: PASS for runtime paths; contract residual.

- `punch` takes `&UdpSocket` and documents that one invocation must own the
  socket at a time; concurrent calls would steal datagrams and corrupt
  counters.
- The runtime cannot violate this: `Node` owns the socket, `connect`/`accept`
  consume the node, and the socket is handed to QUIC exactly once.
- Residual: a library caller can still call `punch` concurrently on one
  socket. Type-level enforcement (`&mut` or a token) is a breaking change in
  `vecspear-connectivity`, outside this round.

### 4.5 Cancellation, QUIC handoff, socket release and bounded shutdown

Verdict: PASS with the round 4 F1 residual.

- The replay attempt is RAII: abort on drop unless committed. Cancellation
  during punching drops the socket immediately.
- After `into_std()` the socket is owned by quinn's in-flight attempt.
  Cancelling the runtime future aborts the replay slot synchronously, but UDP
  address release waits for quinn (about 3 s measured in round 4; worst case
  the 30 s idle timeout). `QuicTransport::close` tears down in-flight attempts
  immediately.
- `PeerConnection::close` bounds the close-frame write at 500 ms and always
  closes QUIC. `wait_closed` and `wait_idle` are documented unbounded waits.
- The new session permit is released on drop/close; no shutdown queue exists.

### 4.6 Memory and task exhaustion

Verdict: PASS with residuals.

| Resource | Bound | Owner |
| --- | --- | --- |
| Buffered incoming QUIC handshakes | `max_pending_incoming` = 16 | quinn server config |
| Buffer per incoming handshake | 64 KiB, 1 MiB total (`INCOMING_BUFFER_SIZE`) | quinn server config |
| Incoming attempts per source/window | `AdmissionLimits` (32 per peer, 256 per node, 256 tracked) | `vecspear-transport` |
| Connections examined per accept call | `max_accept_attempts` = 64 | `vecspear-transport` |
| Authenticated sessions per transport | `max_established_sessions` = 64 (new) | `vecspear-transport` |
| Frame size on a session | `Limits` (64 KiB default, 1 MiB absolute) | `vecspear-core`/`vecspear-protocol` |
| Accept wall-clock | `connect_timeout` = 10 s | `vecspear-transport` |
| Idle connection | `idle_timeout` = 30 s | quinn |

No unbounded queue, channel or task spawn exists in the production code of
either crate. Residuals: the cap is per transport; there is no global
connection-rate limit; QUIC flow-control windows are not tuned; and a peer can
still spend CPU up to the handshake timeout.

## 5. Findings and residuals

| ID | Class | Finding | Status |
| --- | --- | --- | --- |
| A1 | Medium | A malformed stranger aborted one accept call | FIXED; regression tested |
| A2 | Medium | No cap on established sessions on one transport | FIXED; regression tested |
| R1 | Low | A stalled VecSpear exchange still ends accept with `HandshakeTimeout` | ACCEPTED RESIDUAL |
| R2 | Low | Session cap is per transport, not process-global | ACCEPTED RESIDUAL |
| R3 | Low | After QUIC handoff, cancelled connects defer socket release to quinn (round 4 F1) | ACCEPTED RESIDUAL |
| R4 | Low | `punch(&UdpSocket)` exclusivity is a documented contract | ACCEPTED RESIDUAL |
| R5 | Info | Permissive TLS verifier by design; auth is the only identity gate | ACCEPTED RESIDUAL |
| R6 | Info | Replay cache is per-process, in-memory and optional | ACCEPTED RESIDUAL |
| R7 | Info | Direct-only enforcement is a dependency-name tripwire plus review | ACCEPTED RESIDUAL |

## 6. Cross-agent test dependency

`crates/vecspear-transport/tests/handshake_malformed.rs` is owned by another
agent in this round and was not edited. Ten of its twelve tests assert that
`accept` returns the specific `Session` error of a malformed peer. That is
exactly the pre-fix behavior A1 removes: the peer is now skipped and the call
ends with `ConnectTimeout` at the deadline. `wrong_identity_keeps_accepting_until_deadline`
and `stalled_handshake_times_out` still pass. The file must be updated by its
owner to assert the new skip-and-deadline behavior; the full transport test
target is red on those ten assertions until then. My own targets pass.

## 7. Commands and results

Run in `G:\AI\VecSpear` on this Windows host:

```text
cargo fmt --all
cargo fmt --all -- --check
cargo clippy -p vecspear-runtime -p vecspear-transport --all-targets -- -D warnings
cargo test -p vecspear-runtime
cargo test -p vecspear-transport
cargo test --doc -p vecspear-runtime -p vecspear-transport
```

Results:

- `cargo fmt --all`: applied. `--check` afterwards: clean, exit 0.
- clippy with `-D warnings`: exit 0 for both packages, all targets.
- `cargo test -p vecspear-runtime`: all targets pass. 14 unit, 1
  `identity_persistence` (owned by another agent), 12 lifecycle, 7
  reliability, 1 doc test.
- `cargo test -p vecspear-transport`: 44 passed, 10 failed. All failures are
  in `tests/handshake_malformed.rs` (section 6). Unit 12, accept race 1,
  accept resilience 1, admission 9, auth security 4, direct-only 3,
  established cap 4, failure paths 2, platform transport 6, malformed
  handshake 2 of 12, doc test 1.
- `cargo test --doc -p vecspear-runtime -p vecspear-transport`: 1 per crate,
  both pass.

No NAT, firewall, real-device, CI or fuzzing evidence is claimed.

## 8. Public API changes

- `TransportConfig` gains `max_established_sessions: usize` (default 64).
  Exhaustive struct literals break; in-tree literals use
  `..TransportConfig::default()`.
- `TransportError` gains `ConnectionLimit { limit: usize }`.
- `PeerConnection` keeps its public surface; the permit is a private field.

## 9. Files changed

- `crates/vecspear-transport/src/transport.rs`
- `crates/vecspear-transport/src/session.rs`
- `crates/vecspear-transport/tests/admission.rs`
- `crates/vecspear-transport/tests/accept_resilience.rs` (new)
- `crates/vecspear-transport/tests/established_cap.rs` (new)
- `docs/proposals/runtime-auth-round5.md` (this report)

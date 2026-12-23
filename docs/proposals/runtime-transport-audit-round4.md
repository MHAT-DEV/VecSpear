# Runtime and transport audit (round 4)

- Status: complete
- Date: 2026-12-22
- Reviewer: Agent 2, runtime and transport slice of the Phase 1 final review
- Scope: `crates/vecspear-runtime`, `crates/vecspear-transport`, plus the
  `vecspear-connectivity` punch/ticket/replay code they call
- Constraints: no git, no network, no new dependencies, no Phase 2 work. All
  execution evidence is loopback on this Windows host.

## 1. Verdict

No Critical, High or Medium finding. Three Low findings and three Info items,
all ACCEPTED RESIDUAL. The six audit areas pass. No production source was
changed. One focused regression test was added for a coverage gap:
cancellation of a connect future after the socket has been handed to QUIC.

This audit does not claim real-device, NAT, CGNAT, CI or fuzzing evidence.

## 2. Reviewed material

Code:

- `crates/vecspear-runtime/src/lib.rs` (bind, ticket, connect, accept, session
  wrappers, replay lifecycle)
- `crates/vecspear-runtime/tests/lifecycle.rs` and `tests/reliability.rs`
- `crates/vecspear-transport/src/{lib,transport,session,tls}.rs`
- `crates/vecspear-transport/tests/{platform_transport,failure_paths,direct_only,auth_security,accept_race,admission,handshake_malformed}.rs`
- `crates/vecspear-connectivity/src/{punch,ticket,stun}.rs` as the socket,
  completion and replay owners (read only; not edited)
- `crates/vecspear-protocol/src/lib.rs` (Hello validation, transcript)
- quinn 0.11.12 sources in the local cargo registry for drop and timeout
  semantics (read only)

Documents:

- `docs/architecture.md`, `docs/security-model.md`
- ADR 0002 (quinn, direct only), ADR 0006 (ephemeral TLS, ring), ADR 0008
  (direct-only enforcement), ADR 0014 (punch v2)
- ADR 0007 (shared socket) and ADR 0012 (ticket replay) as supporting context
- `docs/proposals/core-evolution-round3.md`

## 3. Audit areas

### 3.1 Pre-bound UDP socket ownership

Verdict: PASS. One socket value flows from bind through STUN and punching into
QUIC. There is no rebind and no clone.

Evidence:

- `crates/vecspear-runtime/src/lib.rs:220` binds once; `:237` passes
  `&socket` to STUN; `:302` stores the same socket in `Node`.
- `Node::connect` (`:408`) takes the socket out, `:411` punches on `&socket`,
  `:413` converts it with `into_std()` and hands it to
  `QuicTransport::new` (`:414`). `Node::accept` does the same at `:469-480`.
- `crates/vecspear-transport/src/transport.rs:296-325`: `QuicTransport::new`
  consumes the `std::net::UdpSocket` and passes it by value to
  `quinn::Endpoint::new` at `:319-325`.
- A search of runtime, transport and connectivity sources found no
  `try_clone`, `from_std`, `rebind`, or second `UdpSocket::bind`. The only
  `into_std` is the single QUIC handoff. Connectivity takes `&UdpSocket`
  (`punch.rs:286-291`, `stun.rs:179-180`).
- Tests assert the same local address before and after the handoff and that
  the QUIC remote address equals the punch-selected peer:
  `crates/vecspear-runtime/src/lib.rs:740-747`,
  `crates/vecspear-transport/src/session.rs:521-523`,
  `crates/vecspear-transport/tests/platform_transport.rs:63-66`.

### 3.2 Cancellation safety and resource cleanup

Verdict: PASS with one Low residual (F1).

Evidence:

- Replay attempts are RAII guards: `TicketAttempt` aborts on drop unless
  committed (`crates/vecspear-connectivity/src/ticket.rs:710-742`). The runtime
  creates the attempt before the socket handoff and commits only after the QUIC
  session exists (`runtime/src/lib.rs:403-423` for connect, `:464-484` for
  accept). Every early `?`, including a punch success followed by a QUIC
  failure, drops the attempt and aborts it.
- Cancelling during punching drops the socket local immediately. Covered by
  `cancelled_connect_releases_socket_and_replay_slot`
  (`runtime/tests/lifecycle.rs`).
- Punch succeeded then QUIC failed: covered on both sides by
  `connect_punch_success_then_quic_failure_releases_socket_and_replay_slot`
  and `accept_deadline_is_typed_and_releases_socket`; both assert zero
  commits, one abort, zero in-flight, and address release.
- `wait_closed` is cancel-safe and tested:
  `wait_closed_survives_repeated_cancellation`,
  `wait_closed_observes_peer_close_and_stats_stay_readable`.
- New evidence: after the socket is handed to QUIC, the socket is owned by
  quinn's in-flight attempt. Cancelling the runtime future aborts the replay
  slot synchronously, but address release waits for quinn to end that attempt.
  Measured about 3.0 s on this host when no QUIC response arrives; the worst
  case is bounded by the configured QUIC idle timeout (30 s default) if a peer
  completes the handshake and then stays silent. The new test
  `cancelled_connect_during_quic_releases_replay_slot_and_socket` pins the
  replay accounting and rejects unbounded retention.

### 3.3 Timeout enforcement and bounded shutdown

Verdict: PASS with documented residuals (F1, F7).

| Phase | Bound | Owner |
| --- | --- | --- |
| Punch | `PunchConfig::timeout`, validated non-zero and `<= MAX_TIMEOUT` (`punch.rs:228-241`); deadline in `PunchRun::run` (`punch.rs:363-522`) | connectivity |
| STUN per server | `NodeConfig::stun_timeout`, validated when servers exist (`runtime/lib.rs:106-108`) | runtime |
| QUIC establishment, connect side | `TransportConfig::connect_timeout` (`transport.rs:357-374`) | transport |
| VecSpear auth, connect side | `TransportConfig::handshake_timeout` (`transport.rs:372`, `:449-477`) | transport |
| Whole accept call | `TransportConfig::connect_timeout`, measured from entry; auth is `min(remaining, handshake_timeout)` (`transport.rs:392-447`) | transport |
| Close frame write | 500 ms `CLOSE_FRAME_TIMEOUT`, then unconditional QUIC close (`session.rs:403-425`) | transport |

- The runtime has no single end-to-end deadline: the total is punch plus QUIC
  plus auth on connect, and punch plus the accept deadline on accept. This is
  documented in the `connect`/`accept` rustdoc (`runtime/lib.rs:386-390`) and
  is an accepted design choice.
- Waits that are deliberately unbounded and documented as such:
  `PeerSession::wait_closed` (`runtime/lib.rs:576-583`),
  `QuicTransport::wait_idle` (`transport.rs:495-501`), and `exchange`'s read
  loop (`runtime/lib.rs:608-614`).
- Tests: `closed_port_dial_is_typed_and_bounded`,
  `accept_without_incoming_peer_is_bounded`, `outer_deadline_bounds_connect`,
  `accept_of_unexpected_identity_respects_connect_deadline`,
  `accept_deadline_is_typed_and_releases_socket`,
  `failed_direct_attempt_returns_typed_timeout_without_fallback`,
  `outer_deadline_cancels_connect`.

### 3.4 Concurrent punch behavior

Verdict: PASS for runtime paths; contract residual F3.

- `punch` takes `&UdpSocket` (`punch.rs:286-291`). Its rustdoc now states the
  exclusivity requirement: the socket must be owned by one punch invocation
  at a time because concurrent calls would both answer probes and confuse
  counters (`punch.rs:266-278`).
- Runtime paths are exclusive by construction: `Node` owns the socket and
  `connect`/`accept` consume the node, so no two runtime punches can share it.
- The contract is documentation-only. Two concurrent `punch` calls on one
  socket still compile. Enforcing it would need `&mut UdpSocket` or a token,
  which is a breaking API change in `vecspear-connectivity` and is out of this
  audit's scope.

### 3.5 QUIC authentication boundaries and TLS verifier assumptions

Verdict: PASS with by-design residuals (F4, F5).

- TLS authenticates nothing about the peer. The client verifier accepts any
  certificate, ignores the server name and time, and only delegates TLS
  signature checking to rustls' standard helpers
  (`crates/vecspear-transport/src/tls.rs:82-133`). The server requests no
  client certificate (`tls.rs:69-80`). The permissive behavior is pinned by
  `certificate_verification_is_intentionally_permissive`
  (`tls.rs:151-165`) and by ADR 0006.
- ALPN is `vecspear/1` on both sides (`tls.rs:63`, `:77`), so a peer that
  speaks no matching ALPN cannot connect. There is no version negotiation or
  downgrade path.
- VecSpear auth is the sole identity gate
  (`crates/vecspear-transport/src/session.rs:149-254`):
  - the expected device id is required by the API and compared against the
    Hello key's derived id (`:190-198`);
  - self-connection is rejected (`:190-192`);
  - the Auth public key must equal the Hello public key (`:240-244`);
  - the Ed25519 signature covers a domain-separated transcript containing the
    protocol version, the QUIC TLS exporter, and role-ordered device ids and
    nonces (`vecspear-protocol/src/lib.rs:472-499`);
  - the Hello protocol string is validated by the codec before the session sees
    it (`vecspear-protocol/src/lib.rs:311-327`), covered by
    `handshake_malformed` (`wrong protocol version in Hello`).
- Tests: `connect_rejects_unexpected_server_identity`,
  `wrong_identity_first_does_not_fail_accept`,
  `spoofed_punch_redirect_is_rejected_by_identity`,
  `self_connection_rejected`, plus the malformed-handshake suite.
- Residual: an auth implementation bug is a full MITM because there is no PKI
  backstop. This is documented in `docs/security-model.md` section 5 and
  architecture risk 5. The argument is reviewed, not formally verified.

### 3.6 Direct-only guarantees across runtime paths

Verdict: PASS with the documented guard residual (F6).

- No relay, proxy or forwarder exists in runtime or transport. Runtime frames
  are only sent and received on the single authenticated QUIC stream; the
  runtime never re-sends a received frame elsewhere
  (`runtime/lib.rs:585-649`). Ping is answered locally with Pong.
- The transport crate builds exactly one `quinn::Endpoint` on one caller-owned
  UDP socket (`transport.rs:296-335`) and has no second transport or forwarding
  API.
- Failure paths are typed and never retried through another transport:
  `NodeError::Punch`, `NodeError::Transport`, `TransportError::Connect`,
  `ConnectTimeout`, `HandshakeTimeout`, `ConnectionAttemptLimit`,
  `EndpointClosed` (`runtime/lib.rs:651-706`, `transport.rs:512-584`).
- The dependency tripwire (`crates/vecspear-transport/tests/direct_only.rs`)
  checks `Cargo.lock` and every member manifest against the forbidden
  relay/P2P list (`:10-26`, tests at `:51-105`). It is a name-based guard, not a
  behavioral proof; code review above covers the behavioral side.

## 4. Findings

| ID | Class | Finding | Status |
| --- | --- | --- | --- |
| F1 | Low | After the socket handoff to QUIC, cancelling the runtime future releases the replay slot immediately but defers UDP socket release to quinn's in-flight attempt cleanup (about 3.0 s measured; bounded by idle timeout in the worst case) | ACCEPTED RESIDUAL |
| F2 | Low | `QuicTransport::accept` only skips `PeerMismatch`; any other pre-auth session error from an unrelated peer (malformed Hello/Auth, bad signature, auth timeout) ends the accept call | ACCEPTED RESIDUAL |
| F3 | Low | `punch(&UdpSocket)` exclusivity is a documented caller contract, not enforced by the type system | ACCEPTED RESIDUAL |
| F4 | Info | TLS accepts any server certificate and requests no client certificate; VecSpear auth is the only identity gate | ACCEPTED RESIDUAL |
| F5 | Info | A forged punch ack or `DONE` can redirect or prematurely complete the punch; QUIC auth rejects the impostor but the legitimate attempt is consumed | ACCEPTED RESIDUAL |
| F6 | Info | Direct-only enforcement is a dependency-name tripwire plus review, not a behavioral proof | ACCEPTED RESIDUAL |
| F7 | Info | The 500 ms close-frame bound is reviewed but not exercised under real stream backpressure | ACCEPTED RESIDUAL |

### F1: deferred socket release after QUIC handoff (Low)

- Evidence: `QuicTransport::new` hands the socket to quinn
  (`transport.rs:296-325`). `quinn::Connecting` holds a connection reference,
  and dropping it does not abort the attempt; quinn's connection driver keeps
  the socket until the handshake ends or the idle timeout fires. Measured
  release after cancellation: 3.02 s (probe run) with a 1200-byte QUIC Initial
  observed, so the punch had succeeded and QUIC had started. The replay abort
  happens synchronously.
- Impact: a cancelled connect can hold one UDP port for seconds, up to the
  idle timeout in the worst case. No unbounded leak; no slot leak.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: release is eventual and quinn-bounded, not immediate.
  Immediate release would need an endpoint-close guard in the runtime around
  the QUIC phase. That is a small future improvement, not a correctness fix.
- Regression test: `cancelled_connect_during_quic_releases_replay_slot_and_socket`
  in `crates/vecspear-runtime/tests/lifecycle.rs`.

### F2: accept aborted by a malformed pre-auth peer (Low)

- Evidence: `transport.rs:438-445` continues only on
  `SessionError::PeerMismatch`; every other `establish` error is returned.
  `handshake_malformed` asserts these typed accept errors (for example the
  wrong-protocol Hello).
- Impact: a peer that completes QUIC and sends a malformed handshake can make
  one accept call fail, denying the legitimate peer that call. Work is bounded
  by admission limits, `max_accept_attempts` and `connect_timeout`; the caller
  can retry with a fresh node/socket.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: availability only. No identity bypass: a malformed peer
  is never accepted. A fix would need a per-attempt auth bound so skipping does
  not let one peer consume the shared accept deadline.

### F3: punch exclusivity is documentation-only (Low)

- Evidence: `punch.rs:266-291`, especially `:269-270`. The runtime is exclusive
  because `Node` owns the socket, but library callers can share it.
- Impact: concurrent calls would steal each other's datagrams and corrupt
  counters/completion state. Misuse only; no runtime path does it.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: type-level enforcement (`&mut` or a token) is a breaking
  change in a crate this audit may not edit.

### F4: permissive TLS verifier (Info)

- Evidence and impact as in 3.5. By design (ADR 0006); an auth bug would be a
  full MITM.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: needs external review; no PKI backstop exists.

### F5: punch redirect or premature completion (Info)

- Evidence: `punch.rs:540-624` accepts acks from any source for a sent
  sequence and accepts `DONE` from any source that sent a valid probe. The
  invocation id (64 random bits) plus cookie must be known. ADR 0014 and
  `docs/security-model.md` section 5 record this.
- Impact: availability only; QUIC identity rejects the impostor.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: an on-path attacker can always drop traffic; this only
  shortens the attempt.

### F6: direct-only guard is name-based (Info)

- Evidence: `direct_only.rs:10-26` and `:51-105`; ADR 0008 consequences.
- Impact: a hand-written forwarder would not be caught by the guard.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: review plus the structural facts in 3.6 cover behavior.

### F7: close bound not stress-tested (Info)

- Evidence: `session.rs:403-425` bounds the frame write at 500 ms and always
  closes QUIC. No test forces real stream backpressure.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: the timeout branch is small and reviewed, not stressed.

## 5. Regression test added

`crates/vecspear-runtime/tests/lifecycle.rs`:

- `cancelled_connect_during_quic_releases_replay_slot_and_socket` completes a
  punch against a fake peer, waits until the fake peer observes a QUIC-sized
  datagram (proving the socket handoff), aborts the connect task, then asserts
  zero commits, one abort, zero in-flight attempts, and eventual UDP address
  release within a generous 15 s bound.
- Added helper `wait_for_udp_release_within`; the existing
  `wait_for_udp_release` now delegates to it with the original 5 s bound.

No production source change.

## 6. Commands and results

Run in `G:\AI\VecSpear` on Windows (this host):

```text
cargo fmt --all -- --check
cargo fmt --all
cargo clippy -p vecspear-runtime -p vecspear-transport --all-targets -- -D warnings
cargo test -p vecspear-runtime -p vecspear-transport
```

Results:

- `cargo fmt --all -- --check`: clean, exit 0. `cargo fmt --all`: no changes.
- clippy with `-D warnings`: exit 0 for both packages, all targets.
- tests: 84 passed, 0 failed. Runtime: 14 unit, 12 lifecycle (one new), 7
  reliability. Transport: 12 unit, 1 accept race, 9 admission, 4 auth security,
  3 direct-only, 2 failure paths, 12 malformed handshake, 6 platform
  transport. Doc tests: 2 (one per crate).

All networking evidence is loopback. No NAT, firewall, real-device, CI or
fuzzing evidence is claimed.

## 7. Files changed

- `crates/vecspear-runtime/tests/lifecycle.rs`: added the regression test and
  the `wait_for_udp_release_within` helper.
- `docs/proposals/runtime-transport-audit-round4.md`: this report.

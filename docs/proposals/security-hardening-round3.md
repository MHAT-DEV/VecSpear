# Security hardening round 3: Punch Protocol V2, replay and admission

- Status: audit complete. No Critical or High finding. No production source change
  in this round; eight regression tests were added.
- Date: 2026-12-22
- Scope owner: Agent 2, protocol security and replay hardening
- Related: ADR 0007, ADR 0012, ADR 0014, `docs/security-model.md`,
  `docs/protocol.md`, `docs/proposals/punch-protocol-v2.md`,
  `docs/proposals/security-hardening-round2.md`,
  `docs/proposals/replay-lifecycle.md`

This document records the round-3 audit of the V2 punch implementation, the
ticket replay policy, the admission gate and the TLS identity boundary. It is
read-only analysis unless a finding says otherwise. No relay, forwarding,
persistent replay storage, authentication assumption or dependency was added.

## 1. Method and limits

Files read in full or in the relevant parts:

| Area | Files |
| --- | --- |
| Punch v2 | `crates/vecspear-connectivity/src/punch.rs` |
| Tickets and replay | `crates/vecspear-connectivity/src/ticket.rs`, `crates/vecspear-connectivity/src/candidate.rs` |
| Transport and admission | `crates/vecspear-transport/src/transport.rs` |
| TLS and identity gate | `crates/vecspear-transport/src/tls.rs`, `crates/vecspear-transport/src/session.rs` |
| Runtime wiring | `crates/vecspear-runtime/src/lib.rs` (replay and punch call sites) |
| Decisions | ADR 0007, ADR 0012, ADR 0014, `docs/security-model.md` |
| Prior rounds | `docs/proposals/security-hardening-round2.md`, `docs/proposals/replay-lifecycle.md`, `docs/proposals/punch-protocol-v2.md` |

What was executed:

```text
cargo test -p vecspear-connectivity --lib
cargo test -p vecspear-connectivity --test punch_security_v2
```

What was **not** executed, and is therefore not claimed: coverage-guided
fuzzing (the offline toolchain has no cargo-fuzz/libFuzzer), CI, NAT/router
experiments, packet captures, and the full workspace test suite. The other
connectivity integration tests are owned by another agent and were not run.

## 2. Severity scale

| Severity | Meaning here |
| --- | --- |
| Critical | Identity bypass, plaintext/key disclosure, or a relay path. |
| High | Practical authentication bypass, memory corruption, or unbounded remote resource use. |
| Medium | Bounded remote denial of service, or a security control that fails without a clear workaround. |
| Low | Residual availability/metadata exposure under a strong attacker position, or a hardening gap. |
| Info | Verified behavior, design decision, or diagnostic limitation. |

No Critical or High finding was identified.

## 3. Summary

| ID | Boundary | Finding | Severity | Status |
| --- | --- | --- | --- | --- |
| F1 | Punch completion | V1 ack-count early exit accepted duplicated/stale acks as peer completion | Medium (V1) | **FIXED** by V2 (ADR 0014); verified |
| F2 | Punch replay | A stale ack from an earlier invocation is byte-valid but cannot win a later one | Low (V1) | **FIXED** by invocation ids; regression test |
| F3 | Punch reflection | A reflected copy of our own ack was indistinguishable from a peer ack | Low (V1) | **FIXED** by `sender_inv != own`; regression test |
| F4 | Punch spoofing | `DONE` without a probe source or an answered sequence could complete a side | Low (V1) | **FIXED** by source/sequence checks; regression tests |
| F5 | Punch spoofing | A mismatched `DONE_ACK` could end the drain | Low (V1) | **FIXED** by exact winner match; regression test |
| P1 | Punch redirect | Any source that knows the cookie can learn the invocation and win the ack, redirecting the QUIC dial | Medium (availability) | ACCEPTED RESIDUAL |
| P2 | Punch disclosure | A probe from any source is answered, disclosing the invocation id | Low | ACCEPTED RESIDUAL |
| P3 | Punch state | The bounded probe-source set evicts oldest-first, so a probe flood can evict the legitimate `DONE` source | Low | ACCEPTED RESIDUAL |
| P4 | Punch completion | A successful side can return without `DONE_ACK`; the peer can still time out under one-way loss | Low | ACCEPTED RESIDUAL |
| P5 | Punch reflection | One probe produces two acks (2x amplification) for a source that knows the cookie | Low | **FIXED** for probes by Lead (`send_once`, 1x); `DONE`/`DONE_ACK` bursts remain 2x |
| P6 | Punch API | Concurrent `punch` calls on one socket have no exclusion; probes are answered by both | Low | ACCEPTED RESIDUAL; exclusive-socket contract now documented in rustdoc |
| P7 | Punch config | Extreme `PunchConfig` durations can overflow in `Instant + Duration` or `Duration * 3` and panic | Low | **FIXED** by Lead: `MAX_TIMEOUT` (1 h) in `validate` plus a unit test |
| R1 | Replay | The cache is per process and in memory; a restart or another process can replay a ticket | Low | ACCEPTED RESIDUAL (ADR 0012) |
| R2 | Replay | Committed entries hold capacity until ticket expiry, up to 24 h | Low | ACCEPTED RESIDUAL |
| R3 | Nonce | Issuer nonce reuse aliases distinct tickets; an all-zero nonce is accepted | Low | ACCEPTED RESIDUAL |
| R4 | Replay | The replay cache is optional and off by default | Low | ACCEPTED RESIDUAL |
| R5 | Replay | Capacity can be pressured by tickets the application chooses to process | Low | ACCEPTED RESIDUAL |
| R6 | Clock | A forward clock step fails closed until the clock catches up | Low | ACCEPTED RESIDUAL |
| A1 | Admission | A malformed stranger can abort one `accept` call | Medium (availability) | ACCEPTED RESIDUAL |
| A2 | Admission | No cap on established sessions or global rate across transports/processes | Low | ACCEPTED RESIDUAL |
| A3 | Admission | Per transport, fixed window, spoofable source, oldest-entry eviction resets a per-peer budget | Low | ACCEPTED |
| A4 | Admission | The node window is charged before the peer window | Info | ACCEPTED (pinned by test) |
| A5 | Admission | `connect` can take `connect_timeout` plus `handshake_timeout` | Info | ACCEPTED |
| T1 | TLS | Any certificate is accepted; VecSpear authentication is the only identity gate | Info (design) | ACCEPTED RESIDUAL |
| T2 | TLS | One certificate per transport instance links its connections | Info | ACCEPTED |
| T3 | TLS | There is no PKI backstop if the VecSpear exchange has a logic bug | Info | ACCEPTED RESIDUAL |
| D1 | Documentation | `docs/connectivity.md` still describes the superseded V1 punch | Low | **FIXED** by Lead; section 4 now documents V2 |
| M1 | Parser | A probe with a non-zero `peer_inv` is accepted by the codec but ignored by the state machine | Info | ACCEPTED |
| M2 | Parser | No coverage-guided fuzzing has run | Info | LIMITATION |

## 4. Invocation identity and randomness

### Verified control

`fresh_invocation` (`punch.rs:190-198`) fills eight bytes from `rand::rng()`
(rand 0.9 `ThreadRng`, a ChaCha12 CSPRNG seeded from the OS), rejects an
all-zero value and redraws. It is called once per `punch` call (`punch.rs:292`).
The value is not derived from addresses or tickets. The codec rejects a zero
`sender_inv` (`punch.rs:166-170`), and the ack path rejects an ack whose
`sender_inv` equals our own (`punch.rs:550-555`).

- Evidence: code plus `punch.rs` unit test
  `fresh_invocations_are_nonzero_and_distinct`.
- Impact: a stale or reflected datagram cannot satisfy the invocation echo.
- Status: **FIXED / verified** (this is the V2 design).
- Residual boundary: 64 bits, so a collision is a birthday event around 2^32
  invocations in one socket lifetime. This is far beyond any real punch count.

### P2: the invocation id is disclosed to any source that can probe (Low)

- Evidence: the probe handler (`punch.rs:533-546`) answers every valid probe,
  from any source, with an ack carrying `sender_inv = self.inv`. The new test
  `unlisted_source_can_learn_the_invocation_and_win` sends a probe from a
  socket that is not a punch target, receives the ack, and reads the punch
  invocation from it.
- Impact: the invocation id is a filter against blind injection, not a secret
  against an active source. `docs/security-model.md` item 12 says the
  invocation "adds 64 unpredictable bits on top of the cookie"; that is true
  only until the attacker exchanges one datagram with the punch. After that the
  attacker has the invocation and can send a matching ack.
- Status: ACCEPTED RESIDUAL. This is inherent to a stateless UDP handshake
  without a MAC. Authenticating punch packets would require a key shared by
  the peers and would duplicate the QUIC handshake's job (ADR 0014 rejects it
  for now).
- Residual threat boundary: the attacker still needs the 128-bit cookie (both
  ticket texts) or an on-path position. Winning the punch only redirects the
  QUIC dial; the VecSpear exchange still checks the expected `DeviceId`, so the
  impostor is rejected. The cost is one consumed pairing attempt (P1).

### P6: concurrent punch calls on one socket (Low)

- Evidence: `punch` takes `&UdpSocket`, so two calls can share it. Each has its
  own invocation, but both answer every valid probe and both write acks. A
  probe can therefore be answered twice with different `sender_inv` values.
- Impact: confused counters and doubled ack traffic; the first ack still wins
  on the peer. The runtime currently runs one punch per socket before handing
  it to QUIC, so this is an API-misuse hazard, not an exploited path.
- Status: ACCEPTED RESIDUAL. Recommendation: document that a socket must be
  owned by one punch invocation at a time (the shared-socket invariant is
  about punch-to-QUIC handoff, not concurrent punches).
- Residual boundary: local caller error; no remote trigger.

## 5. Punch replay and cross-session isolation

### Verified control (F1, F2)

Every invocation draws a fresh id. Ack, `DONE` and `DONE_ACK` handlers all
require the echoed invocation to equal the current one
(`punch.rs:547-611`). Duplicate acks are idempotent: the winner is set once and
never replaced (`punch.rs:557-572`). There is no ack count that completes a
punch; early exit requires a matching `DONE_ACK` or an accepted `DONE`,
otherwise the bounded drain ends the call.

The new test `stale_ack_from_a_previous_invocation_cannot_win_the_next` captures
a real ack from a first punch, replays it into a second punch on the same
socket, and observes `acks_received == 0`. The V1 false-exit class is gone.

- Impact: a delayed or queued ack from an earlier session cannot satisfy a
  later session.
- Status: **FIXED** by V2.
- Residual boundary: a 64-bit invocation collision would be needed to make an
  old packet current (P2's negligible birthday risk), and the attacker must
  still match the cookie.

### P4: unilateral completion (Low)

- Evidence: `punch.rs:490-511` returns success as soon as `peer_addr` is set,
  even if the drain expires without `DONE_ACK`. ADR 0014 decision 5 says this
  is intentional: the ack already proved a bidirectional path for this side.
- Impact: under permanent one-way loss, one side returns success while the
  other times out. Availability only.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: QUIC authentication remains the gate; no wrong identity
  is accepted. `docs/security-model.md` item 15 records this.

### P5: reflection (Low)

- Evidence: `send_burst` sends `BURST = 2` copies of `DONE`/`DONE_ACK`
  (`punch.rs`). A probe is now answered exactly once by `send_once`, so a
  45-byte spoofed probe causes one 45-byte ack (1x). A completion datagram
  still causes two copies (2x), but only after the attacker supplies a valid
  invocation and an answered sequence.
- Impact: a ticket holder who knows the cookie can use the punch as a small
  UDP reflector. 1x/2x is far below the amplification that makes reflection
  attractive. No payload is forwarded.
- Status: probe reflection FIXED by the Lead after this audit; 2x completion
  residual ACCEPTED.
- Residual boundary: requires the cookie (both tickets) and does not establish
  any identity. Non-blocking sends drop copies under pressure.

## 6. Ticket replay cache, clock and nonce

The replay cache was re-audited against ADR 0012 and the round-2 fixes. No new
defect was found in the entry lifecycle, locking or watermark logic.

### Verified controls

- Key: issuing `DeviceId` plus 16-byte ticket nonce (`ticket.rs:382-410`).
- `begin` admits up to `max_in_flight` attempts, commits only after a
  successful session, and aborts on failure or guard drop
  (`ticket.rs:587-742`).
- Capacity fails closed; committed entries are not evicted for capacity
  (`ticket.rs:610-648`).
- Expiry boundary: `begin` rejects `now > expires_at`, matching
  `Ticket::verify` (`ticket.rs:595-598`, `ticket.rs:172-177`).
- In-flight entries survive expiry so their guard always finds them
  (`ticket.rs:510-522`).
- The watermark is monotonic: `purge_expired` clamps to it and `begin` rejects
  an earlier time with `ClockRollback` (`ticket.rs:497-522`, `599-607`,
  `676-678`).

### R1: per-process, in-memory replay (Low, accepted)

- Evidence: `TicketReplayCache` is a `HashMap` behind a mutex
  (`ticket.rs:494-551`). No persistence layer is wired.
- Impact: after restart or in another process, a consumed ticket is admitted
  again until expiry. The ticket stays bearer-style across those boundaries.
- Status: ACCEPTED RESIDUAL (ADR 0012 defers durable replay to Phase 4).
- Residual boundary: a replayer still needs the ticket and cannot authenticate
  as the peer without its device key. The impact is repeated punches and
  handshakes, not impersonation.

### R2: committed entries hold capacity (Low, accepted)

- Evidence: a committed entry is removed only when `expires_at < now`
  (`ticket.rs:510-522`). At capacity, `begin` returns `CapacityReached`
  (`ticket.rs:631-638`).
- Impact: at most `capacity` committed tickets can block new pairings until
  they expire (maximum ticket TTL 24 h). Fail-closed backpressure is deliberate.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: local deployment sizing; no replay window is opened.

### R3: issuer nonce reuse, including the all-zero nonce (Low, accepted)

- Evidence: `Ticket::issue` takes the nonce from the caller and documents that
  it must be unique and unpredictable, but cannot enforce it
  (`ticket.rs:99-104`). The new test
  `zero_ticket_nonce_is_accepted_and_aliases_distinct_tickets` issues two
  different tickets with `[0u8; 16]` and shows the second is rejected as
  `Replayed` after the first commits.
- Impact: only the nonce-reusing issuer is hurt: its fresh tickets are rejected
  until the first expires, or they share an in-flight budget. An issuer that
  uses zero for every ticket aliases all of them.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: cross-issuer collisions are impossible because
  `DeviceId` is part of the key. A body-hash key would separate reusing
  issuers, but it changes the public key semantics and ADR 0012's decision, so
  it is a proposal, not this round's change.
- Recommendation: generate the nonce inside the issuing API from the OS CSPRNG
  (or at least reject an all-zero nonce) when the ticket API is next revised.

### R4: replay cache is optional (Low, accepted)

- Evidence: `NodeConfig::replay` defaults to `None`
  (`crates/vecspear-runtime/src/lib.rs:54-76`), and `Node::connect`/`accept`
  begin an attempt only when it is set (`lib.rs:373-377`, `426-430`).
- Impact: a deployment that does not configure the cache has no ticket replay
  policy at all.
- Status: ACCEPTED RESIDUAL (ADR 0012 makes it opt-in).
- Residual boundary: same as R1; authentication is unaffected.

### R5: capacity pressure from application-supplied tickets (Low, accepted)

- Evidence: `begin` is called after `verify_ticket` on whatever `Ticket` the
  caller passes (`lib.rs:371-375`, `424-428`). If an application accepts ticket
  text from an untrusted source, that source can create many valid tickets with
  its own key and fill the cache.
- Impact: pairing fails closed with `CapacityReached` until entries expire.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: tickets are out-of-band pairing metadata by design
  (ADR 0009). An application that takes them from the network has already
  accepted a much larger unauthenticated work surface.

### R6: forward clock step fails closed (Low, accepted)

- Evidence: a caller that passes a far-future `now` to `purge_expired` (or a
  system clock jump) advances the watermark; later `begin` calls with an
  earlier time get `ClockRollback` (`ticket.rs:599-607`, `676-678`).
- Impact: pairing is denied until the clock catches up. This is the deliberate
  trade for not reopening an evicted replay window.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: the caller is trusted local code; the failure is denial,
  never replay.

## 7. Admission and established sessions

`AdmissionLimits` (`transport.rs:85-244`) bounds unauthenticated incoming QUIC
attempts: 10 s fixed window, 32 per source IP, 256 per node, 256 tracked peers
by default. IPv4-mapped IPv6 sources are normalized. Buffered incoming
handshakes are bounded by `max_pending_incoming` (16) with a 64 KiB buffer each
(`transport.rs:246-294`), and one `accept` call examines at most
`max_accept_attempts` (64) connections within `connect_timeout`
(`transport.rs:351-406`).

### A1: malformed stranger aborts one accept (Medium availability, accepted)

- Evidence: in `QuicTransport::accept`, only
  `SessionError::PeerMismatch` is skipped (`transport.rs:397-404`). Any other
  post-QUIC failure (bad first frame, wrong first frame, stream reset) returns
  from the whole call. The transport tests
  `garbage_first_frame_is_a_typed_error` and
  `wrong_first_frame_is_a_typed_error` pin this contract.
- Impact: an unauthenticated peer that completes QUIC and writes one malformed
  frame denies one pairing attempt. Admission bounds how often it can try, but
  one cheap connection is enough.
- Status: ACCEPTED RESIDUAL. The round-2 recommendation stands: keep accepting
  after peer-attributable session errors, remember the last error, and return
  it only if the deadline expires with no successful peer. That is an
  interface/test-contract change, not a local patch, so it was not made here.
- Residual boundary: availability of one `accept` call; no authentication
  bypass.

### A2: established sessions (Low, accepted)

- Evidence: `accept` returns one `PeerConnection` per success and there is no
  semaphore, permit or session cap in `transport.rs`, `session.rs` or the
  runtime. `AdmissionLimits` charges only pre-authentication attempts.
- Impact: a peer that proves the expected identity can hold many QUIC
  connections and streams. Each connection is bounded by QUIC flow control and
  the frame limits, but the number is unbounded.
- Status: ACCEPTED RESIDUAL. A runtime server loop needs its own semaphore or
  `max_sessions`. Recommendation: expose a permit held by `PeerConnection`.
- Residual boundary: only an authenticated expected peer (or the local caller)
  can establish these; it is resource abuse by a trusted peer, not anonymous
  exhaustion.

### A3: admission semantics (Low, accepted)

- Source IP is not validated before the QUIC handshake (no Retry), so budgets
  are fairness, not attribution.
- The window is fixed: a burst at a boundary can reach roughly twice a budget.
- At table capacity, expired entries are purged and then the oldest entry is
  evicted, so address churn can reset one peer's window. The node budget
  bounds the total.
- State is per `QuicTransport` and per process; it resets on restart.
- There is still no global rate limit across transports or processes.

### A4: node window charged first (Info, accepted)

A refused peer attempt still consumes node budget
(`transport.rs:178-195`). A test pins the order
(`peer_refusal_still_charges_the_node_budget`). With spoofable sources this
changes little, but it weakens per-peer fairness. Reordering is a deliberate
policy change.

### A5: connect deadline composition (Info, accepted)

`accept` bounds QUIC plus authentication with one `connect_timeout`
(`transport.rs:351-406`). `connect` applies `connect_timeout` to QUIC and then
gives authentication a fresh `handshake_timeout` (`transport.rs:327-344`), so
one connect can take their sum (20 s by default). Bounded but inconsistent.

## 8. TLS identity assumptions

### T1/T3: permissive verifier, VecSpear is the gate (Info, accepted)

- Evidence: `AcceptAnyServerCert::verify_server_cert` returns
  `ServerCertVerified::assertion()` for every certificate, and the server uses
  `with_no_client_auth` (`tls.rs:69-133`). A unit test pins the permissive
  behavior (`tls.rs:151-165`).
- The VecSpear exchange is the only identity gate:
  - `connect` and `accept` require an expected `DeviceId`
    (`transport.rs:327-344`, `351-406`).
  - The Hello key must derive that id (`session.rs:187-197`).
  - The Auth key must equal the Hello key (`session.rs:239-244`).
  - The Ed25519 signature covers the per-connection TLS exporter, both device
    ids and both nonces in role order (`session.rs:199-244`).
  - The exporter is fetched after the QUIC handshake and only through
    `export_keying_material` (`session.rs:199-206`).
  - `DevicePublicKey::verify` uses strict verification (per the identity
    crate and prior audits).
- Impact: a MITM that terminates QUIC on each leg gets different exporters, so
  a signature from one leg cannot validate on the other. No bypass was found.
- Status: ACCEPTED RESIDUAL (by design, ADR 0004/0006).
- Residual boundary: if the exchange has a logic bug, TLS provides no PKI
  backstop. This is the release-gate risk already listed in
  `docs/security-model.md` item 1.

### T2: certificate linkage (Info, accepted)

One ephemeral certificate is generated per `QuicTransport`
(`transport.rs:281`), so connections from one transport are linkable at the TLS
layer. The device key and device id already identify the process, so this adds
little metadata. No fix is warranted before Phase 2 identity persistence.

## 9. Punch ACK/DONE redirect and spoofing

### Verified controls (F3, F4, F5)

- Ack: requires `peer_inv == own`, `sender_inv != own`, and
  `1 <= seq <= probes_sent` (`punch.rs:547-555`). The new test
  `reflected_ack_with_our_own_invocation_is_rejected` confirms a reflected ack
  is ignored.
- First ack wins and is never replaced (`punch.rs:557-572`).
- `DONE`: requires `peer_inv == own`, `seq <= last_ack_seq_sent`, and the
  source in the bounded probe-source set (`punch.rs:574-595`). New tests
  `done_from_a_source_that_never_probed_is_rejected` and
  `done_with_a_sequence_this_side_never_answered_is_rejected` confirm both
  checks.
- `DONE_ACK`: requires an existing winner, matching source, peer invocation,
  sender invocation and sequence (`punch.rs:596-611`). The new test
  `done_ack_must_match_the_winner_exactly` sends a wrong-source and a
  wrong-sequence done-ack and observes `done_acks_received == 0`.

For an honest peer, accepting `DONE` is sound: `peer_inv` equals our fresh
invocation, which the sender learned either from our ack (our packet reached
it) or from our own probe (same conclusion), so the reverse path is proven;
`DONE` arriving proves the forward path.

### P1: ack redirect by a cookie holder (Medium availability, accepted)

- Evidence: the ack handler does not require the source to be a peer
  candidate. Any source that knows the cookie can send a probe, learn the
  invocation from the ack, and send a matching ack with a sent sequence. The
  new test `unlisted_source_can_learn_the_invocation_and_win` asserts that the
  punch returns the unlisted source as `peer_addr`. The runtime then dials that
  address (`crates/vecspear-runtime/src/lib.rs:389`).
- Impact: denial of service of one pairing attempt. The impostor is rejected by
  the VecSpear authentication that follows; no impersonation or payload
  exposure occurs. The legitimate attempt is consumed.
- Status: ACCEPTED RESIDUAL (ADR 0007; security-model item 12). A hard source
  allowlist is a product decision because a NAT can legitimately rewrite the
  source.
- Residual boundary: the attacker needs the cookie (both ticket texts) or an
  on-path position, and still cannot pass identity authentication. The impact
  is availability, not confidentiality or integrity.

### P3: probe-source eviction (Low, accepted)

- Evidence: `probe_sources` holds the eight most recent sources and evicts the
  oldest (`punch.rs:94`, `657-666`). The new test
  `probe_flood_evicts_the_legitimate_done_source` has a legitimate source probe
  first, then eight attacker sources each wait for their ack, then the
  legitimate `DONE` is rejected because its source was evicted.
- Impact: a cookie holder who can send probes can prevent a legitimate peer
  from completing this side through the `DONE` path, forcing a timeout. The
  ack path can still complete if it works.
- Status: ACCEPTED RESIDUAL.
- Residual boundary: bounded state is required; a larger set only raises the
  flood cost. Availability only.

## 10. Parser and malformed input

### Verified control

`PunchPacket::decode` (`punch.rs:152-186`) requires the exact 45-byte length,
the magic, the cookie, a known kind, a non-zero sender invocation, a non-zero
sequence, and a non-zero peer invocation for every non-probe kind. It performs
fixed-offset reads on a length-checked slice and never allocates. Oversized
datagrams are discarded by the length check, and on Windows `WSAEMSGSIZE` is
handled on both receive paths (`punch.rs:449-452`, `482-484`).

Ticket parsing (`ticket.rs:227-250`) enforces the 8192-character cap before
base64 and CBOR, uses `deny_unknown_fields`, and rejects trailing bytes.
`Ticket::verify` (`ticket.rs:151-209`) checks version, time consistency, TTL,
skew and expiry first (these can only reject), authenticates the body before
candidate policy work, enforces the candidate limit and validates every
candidate. `VerifiedTicket` can only be constructed inside `ticket.rs`.

### M1: probe with a non-zero `peer_inv` (Info, accepted)

`decode` rejects a zero `peer_inv` on non-probe kinds but does not require a
probe's `peer_inv` to be zero. The probe handler ignores that field
(`punch.rs:533-546`). This is harmless field permissiveness; the state machine
never trusts it.

### M2: no coverage-guided fuzzing (Info, limitation)

The deterministic malformed-input corpus and unit tests are the only evidence.
No fuzzer was run because the offline toolchain does not provide cargo-fuzz,
nightly or libFuzzer. This document makes no fuzzing claim.

## 11. Residual threat boundary

After this audit, the remaining exposure is:

1. **Availability of a pairing attempt.** A cookie holder (or on-path attacker)
   can redirect the punched endpoint, evict the probe source, or abort an
   `accept` with a malformed frame. The identity gate still rejects the
   impostor, and no relay path exists.
2. **Bearer-ticket replay across processes and restarts.** The optional,
   in-memory cache does not survive them. A replayer still cannot authenticate
   without the device key.
3. **Capacity pressure.** Committed entries or many application-supplied
   tickets can fill the replay cache; the result is fail-closed denial.
4. **Clock jumps.** A backward step or a far-future purge denies pairing until
   the clock catches up.
5. **No PKI backstop.** If the VecSpear authentication exchange has a logic
   bug, the permissive TLS verifier will not catch it. External review remains
   a release gate.
6. **Established-session count.** The transport does not cap it; the runtime or
   embedding application must.
7. **Metadata.** Certificates link connections from one transport; addresses
   and device ids are visible to peers and STUN servers as documented.

Nothing in this round changes the direct-only property: no code relays or
forwards application payload, and the punch remains coordination on the same
UDP socket that QUIC later uses.

## 12. Tests added

New file only:
`crates/vecspear-connectivity/tests/punch_security_v2.rs` (8 tests, loopback,
deterministic ordering; no sleeps decide a race).

| Test | Pins |
| --- | --- |
| `reflected_ack_with_our_own_invocation_is_rejected` | F3: own ack reflected back is not a peer ack |
| `done_from_a_source_that_never_probed_is_rejected` | F4: `DONE` source must have probed |
| `done_with_a_sequence_this_side_never_answered_is_rejected` | F4: `DONE` sequence must have been answered |
| `done_ack_must_match_the_winner_exactly` | F5: source and sequence are bound to the winner |
| `unlisted_source_can_learn_the_invocation_and_win` | P1/P2: invocation disclosure and ack redirect |
| `probe_flood_evicts_the_legitimate_done_source` | P3: bounded source set eviction |
| `stale_ack_from_a_previous_invocation_cannot_win_the_next` | F2: cross-invocation replay isolation |
| `zero_ticket_nonce_is_accepted_and_aliases_distinct_tickets` | R3: nonce reuse aliasing, including zero |

No test was added for P4-P7, A1-A5, T1-T3 or D1: they are either accepted
interface risks already pinned elsewhere or not testable without changing the
owned source.

## 13. Verification

Exact commands and results run in this session:

```text
cargo test -p vecspear-connectivity --lib
test result: ok. 60 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out
```

The Lead's P7 regression test raises the final lib count to 61.

```text
cargo test -p vecspear-connectivity --test punch_security_v2
running 8 tests
test result: ok. 8 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out
```

The ignored lib test is the punch benchmark. No fuzzing, CI, NAT or network
run is claimed.

## 14. Files changed

| File | Change |
| --- | --- |
| `docs/proposals/security-hardening-round3.md` | New: this audit record |
| `crates/vecspear-connectivity/tests/punch_security_v2.rs` | New: eight regression tests |

No production source file was modified. `punch.rs` is owned by the Lead; no
Critical or High defect was found that would justify an edit. `ticket.rs` and
`transport.rs` were left unchanged because no concrete High/Medium defect was
found that could be fixed locally without changing a documented interface.

## 15. Compatibility, rollout and rollback

- No wire-format change: the V2 packet layout, ticket format and replay key are
  untouched.
- No stored-data change: there is no persistent replay store.
- No dependency or feature change.
- Rollback is deleting the new test file and this document. Nothing in the
  product behavior depends on them.
- The tests use only the existing crate dev-dependency (`tokio`), loopback UDP
  and the public API.

## 16. Recommendations for owners

1. **Punch owner (`punch.rs`)**: DONE by Lead: exclusive-socket contract
   documented (P6), `MAX_TIMEOUT` bounds the time arithmetic (P7), and
   `done_sent` counts only successful sends.
2. **Runtime/transport owners**: add an established-session cap or permit
   (A2), and decide the malformed-stranger policy (A1).
3. **Ticket owner**: generate the nonce inside the issuing API, or reject an
   all-zero nonce, when the API is next revised (R3).
4. **Docs owner**: DONE by Lead: `docs/connectivity.md` section 4 documents V2
   (D1).
5. **Release gate**: keep the permissive TLS verifier and the VecSpear exchange
   under external review (T1/T3).

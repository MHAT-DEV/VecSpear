# Security hardening round 2: replay clock, admission, TLS gate, punch ack

Status: audit complete, one targeted fix implemented, the rest classified and
accepted or requested. Direct-only transport is unchanged: nothing here relays
or forwards application payload. This does not start Phase 2: no MLS, storage,
sync, FFI or SDK work, no new dependency, no custom cryptography, and no
authentication-model change.

This document is the round-2 record for the areas below. It complements
`docs/proposals/security-hardening.md` (round 1), ADR 0012 and
`docs/proposals/replay-lifecycle.md`; it does not replace them.

## 1. Scope and ownership

| Area | Files |
| --- | --- |
| Ticket replay | `crates/vecspear-connectivity/src/ticket.rs`, `tests/replay_lifecycle.rs`, `tests/replay_and_spoof.rs` |
| QUIC admission | `crates/vecspear-transport/src/transport.rs`, `tests/admission.rs` |
| TLS / identity gate | `crates/vecspear-transport/src/tls.rs`, `tests/auth_security.rs` |
| Punch ack | read-only analysis of `crates/vecspear-connectivity/src/punch.rs` (owned by another agent, not edited) |

`session.rs`, the runtime, the protocol crate, examples and manifests were read
only. The runtime was being edited concurrently, so this document names
functions instead of line numbers for files outside this agent's ownership.

Baseline before this round: `cargo fmt --all -- --check` and
`cargo clippy --workspace --all-targets -- -D warnings` pass;
`cargo test --workspace` is 272 passed, 0 failed, 1 ignored (the punch
benchmark), matching `planned.md`.

## 2. Findings

| ID | Area | Finding | Severity | Status |
| --- | --- | --- | --- | --- |
| R1 | Replay | A clock rollback after an expiry purge reopened a consumed ticket | Low | **FIXED** |
| R2 | Replay | Public `purge_expired(now)` trusted the caller and could evict committed entries | Low | **FIXED** (replay), accepted fail-closed cost |
| R3 | Replay | Committed entries hold capacity for up to the 24 h maximum TTL | Low | Accepted residual |
| R4 | Replay | An issuer that reuses a nonce aliases distinct tickets | Low | Accepted residual |
| R5 | Replay | The cache is per process and in memory; restart or another process can replay | Low | Accepted residual |
| R6 | Replay | `mem::forget` on a guard pins an entry forever | Info | Accepted (RAII inherent) |
| R7 | Replay | `commit` does not cancel sibling in-flight attempts | Info | Accepted by design |
| R8 | Replay | Mutex poisoning is recovered, hiding an earlier panic | Info | Accepted |
| A1 | Admission | No cap on established sessions | Low | Accepted residual; runtime interface request |
| A2 | Admission | A malformed stranger aborts one `accept` call | Medium (availability) | Accepted residual; interface request |
| A3 | Admission | Per transport, spoofable source, fixed window, table churn | Low | Accepted (documented) |
| A4 | Admission | The node window is charged before the peer window | Info | Accepted; pinned by a test |
| A5 | Admission | `connect` can take `connect_timeout` + `handshake_timeout` | Info | Accepted |
| T1 | TLS | Any certificate is accepted; VecSpear auth is the only identity gate | Info (design) | Accepted residual; no bypass found |
| T2 | TLS | One certificate per transport instance links its connections | Info | Accepted |
| P1 | Punch | An ack from any source wins and directs the QUIC dial | Medium (availability) | Accepted residual; interface proposal |
| P2 | Punch | The cookie is derived from public ticket fields | Info | Accepted (ADR 0007) |
| M1 | Parser | Ticket decode is size-bounded; trailing bytes rejected | - | Verified, no finding |
| M2 | Parser | Expiry/TTL are checked before the signature only to reject | - | Verified, no finding |
| M3 | Parser | `unix_now()` returns 0 before the epoch, which fails closed | Info | Accepted |

No Critical or High finding. No finding lets a peer skip authentication,
impersonate another device, or open a relay path.

## 3. Replay lifecycle

### R1/R2: clock rollback and public purge (FIXED)

Prior state (F2/F3 in `docs/proposals/replay-lifecycle.md`):
`TicketReplayCache::purge_expired(now)` trusted `now` and dropped committed
entries with `expires_at < now`. A later `begin` with an earlier `now` (after a
clock rollback) was admitted again, because the consumed entry no longer
existed and `Ticket::verify` is stateless. The public method also let any caller
pass a future time and evict a live committed entry on purpose.

Fix: `ReplayInner` now keeps a monotonic `watermark`, the highest time the
cache has observed.

- `ReplayInner::purge_expired` clamps `now` to the watermark and raises the
  watermark; it never purges at a lower time than one already observed.
- `TicketReplayCache::begin` rejects any `now` below the watermark with the new
  `ReplayError::ClockRollback { now, watermark }`, after the existing ticket
  expiry check. It never lowers the watermark.
- `TicketReplayCache::purge_expired` keeps its signature but is now
  rollback-safe: a future `now` advances the watermark instead of reopening a
  window.
- `ReplayMetrics` gained `clock_rollbacks` so the rejection is observable.

Consequences: after any forward clock step (NTP correction, manual change), the
cache fails closed until the clock catches up. That is deliberate: a visible,
typed error beats a silent replay window. The block lasts as long as the
rollback, bounded by the ticket TTL in practice because a ticket is useless
after `expires_at`. A caller that passes a far-future time to
`purge_expired` can therefore deny pairing until the clock catches up; that
caller is trusted local code and could already defeat the policy, so the
failure mode is now denial, not replay.

Not fixed: after a process restart the watermark is 0 again (R5).

### R3: committed entries hold capacity (accepted)

A committed entry occupies a slot until its ticket expires, at most 24 h.
At capacity `begin` returns `ReplayError::CapacityReached` instead of evicting
it. This is fail-closed backpressure, not a bug. Callers must treat it as
backpressure and not retry forever. A deployment that pairs constantly should
size `ReplayConfig::capacity` or shorten ticket TTLs; there is no persistence to
migrate.

### R4: issuer nonce reuse (accepted)

The key is `DeviceId + nonce`. An issuer that reuses a nonce makes distinct
tickets share one entry: a fresh ticket can be rejected as `Replayed` until the
first expires, or share its in-flight budget. Only the reusing issuer is hurt
(cross-issuer nonce collisions are independent because `DeviceId` differs).
`Ticket::issue` documents the uniqueness requirement but cannot enforce it
while the nonce is caller-supplied.

Recommendation (interface change, not implemented): key by a hash of the
signed body or signature instead of `DeviceId + nonce` if issuers are ever
untrusted. That changes the public `TicketReplayKey` semantics.

### R5: per process and in memory (accepted)

A restart or a second process loses consumed state, so a ticket stays
bearer-style until expiry. ADR 0012 defers durable replay to Phase 4; this
round adds no storage. The existing test that models a restart stays as the
pinned known limit.

### R6-R8 (informational)

- A guard that is `mem::forget`ed keeps `in_flight > 0`, so its entry is never
  purged. Inherent to RAII; a misusing caller can also simply lie about time.
- `commit` marks the entry committed but does not cancel siblings already
  admitted. This is deliberate for simultaneous pairing; they are bounded by
  `max_in_flight`.
- A poisoned mutex is recovered with `into_inner()`. Transitions are short
  field updates, so no half-updated invariant exists; the panic is still
  reported to its own caller.

## 4. QUIC admission

### A1: no cap on established sessions (accepted, runtime owns it)

`AdmissionLimits` bounds unauthenticated attempts. It does not bound
established `PeerConnection`s: each successful `accept` returns one and the
caller decides how many to hold. Only a peer that proves the expected device
identity can establish one, so this is not an unauthenticated exhaustion path,
but a runtime server loop needs its own semaphore or session limit.

Interface request (runtime/session owners): cap concurrent `PeerSession`s, or
expose a permit held by `PeerConnection`. Not edited here.

### A2: a malformed stranger aborts one `accept` call (accepted, Medium availability)

In `QuicTransport::accept`, only `SessionError::PeerMismatch` is skipped. Any
other post-QUIC failure (malformed first frame, unexpected frame, protocol
violation, stream reset) returns `Err` from the whole call. An unauthenticated
peer that completes QUIC and writes one garbage frame can therefore deny one
pairing attempt; repeated attempts can keep denying it. Admission bounds how
many such connections a source can make, and the caller can retry, but one
cheap malformed connection is more efficient for the attacker than consuming the
whole budget.

This is pinned by the typed-error tests in
`crates/vecspear-transport/tests/handshake_malformed.rs` (not owned here), so a
fix is an interface decision, not a local patch. Recommendation: keep accepting
after peer-attributable session errors, remember the last error, and return it
only if the deadline expires with no successful peer. That preserves the typed
error contract while removing the race. Alternatively the runtime can retry
`accept` on non-fatal transport errors.

### A3: admission semantics (accepted)

From `AdmissionState::admit` and `make_room`, all bounded and documented:

- Source IP is unvalidated before the QUIC handshake (no Retry), so it is
  fairness, not attribution. The node budget is the aggregate bound.
- A distributed flood can exhaust the node budget for one window: bounded work
  instead of unbounded work is the intended trade.
- The window is fixed, so a burst can reach twice a budget across a boundary.
- At table capacity, expired entries are purged, then the oldest is evicted.
  Address churn can reset a peer's per-IP budget; the node budget bounds it.
- State is per `QuicTransport` and per process; it resets on restart.

### A4: node window charged before peer window (accepted, pinned)

A refused peer attempt still consumes node budget, so one source can drain the
node window after spending its own per-peer budget. With spoofable source
addresses this changes little (an attacker can vary the source anyway), but it
weakens per-peer fairness. A test now pins the current order so a reorder is a
deliberate change. Recommendation if fairness matters: charge the peer window
first and the node window only for attempts that pass it.

### A5: connect deadline composition (accepted)

`accept` bounds QUIC plus authentication with one `connect_timeout`.
`connect` applies `connect_timeout` to QUIC and then gives authentication a
fresh `handshake_timeout`, so one connect can take up to their sum (20 s by
default). Bounded but inconsistent; document or share the deadline.

## 5. TLS verifier and the identity gate

`AcceptAnyServerCert::verify_server_cert` returns
`ServerCertVerified::assertion()` for every certificate, and the server uses
`with_no_client_auth`. That is intentional (ADR 0004/0006): certificates are
ephemeral and self-signed, so TLS cannot authenticate anyone.

The VecSpear exchange is the sole gate, and no bypass was found:

- `QuicTransport::connect` and `accept` are the only ways to get a
  `PeerConnection`, and `establish` builds one only after `authenticate`
  succeeds.
- `authenticate` requires the expected `DeviceId` (mandatory argument, derived
  from the verified ticket on both runtime paths), checks the Hello key against
  it, requires the Auth key to equal the Hello key, and verifies the Ed25519
  signature over a transcript containing the per-connection TLS 1.3 exporter,
  both device ids and both nonces in role order.
- `DevicePublicKey::verify` uses `verify_strict`, so small-order keys cannot
  forge a signature.
- A MITM that terminates QUIC on each side gets different exporters, so a
  signature from one leg cannot validate on the other.
- A raw QUIC peer that completes TLS but never runs the exchange gets no
  `PeerConnection` (pinned by `silent_quic_peer_is_cancelled_by_deadline` and
  the malformed-handshake tests).

Residual: if the exchange has a logic bug, there is no PKI backstop. The
permissive verifier is pinned by a unit test in `tls.rs` so tightening it is an
explicit decision. It needs external review before release. The certificate is
per `QuicTransport`, not per connection, which links connections as metadata
(the identity key already identifies the device).

## 6. Punch ack redirect

Read-only analysis; `punch.rs` is owned by another agent and was not edited.

Current code: `handle_datagram` returns the source of any datagram that parses
as a valid ack (magic, cookie, flag), regardless of whether that source is one
of the probed targets. `note_ack` accepts the first ack as the winner and never
replaces it. `punch_with_completion` returns that source in
`PunchResult::peer_addr`, and the runtime dials it
(`transport.connect(punch.peer_addr, ...)`). The cookie hashes public ticket
fields, so anyone holding both ticket texts - or observing one probe on the
path - can compute it.

Impact: denial of service of one pairing attempt. The attacker becomes the
dialed address; QUIC identity authentication then rejects the impostor, so
there is no impersonation or payload exposure. The legitimate attempt is
consumed. The first-ack-wins rule prevents a *later* ack from redirecting an
already successful punch, but an attacker who answers first still wins.

Interface proposal for the punch owner:

1. Return ack provenance, for example
   `Ack { source, expected: bool }` or a separate `acks_rejected` counter, and
   let the caller decide. A hard source allowlist is a product decision: a NAT
   can legitimately rewrite the source, which is why round 1 did not adopt it.
2. In the runtime (not owned here), check `punch.peer_addr` against the
   normalized candidate set before dialing, or retry the remaining candidates
   after an authentication failure, bounded by the connect deadline.
3. A per-run random token in probe/ack would be strongest but is a wire change.

The existing regression test
`ack_from_unlisted_source_redirects_punch_known_issue` in
`tests/replay_and_spoof.rs` pins the current behavior; flip it when a
mitigation lands.

## 7. Malformed input and parser boundaries

- `Ticket::decode` checks `MAX_TICKET_CHARS` before base64 and CBOR, rejects
  trailing bytes after the envelope, and `deny_unknown_fields` is set on the
  body and envelope. Input size bounds allocation.
- `Ticket::verify` checks version, lifetime consistency, TTL, skew and expiry
  before the signature, but those checks can only reject. The signature is
  verified before any candidate policy work, and the returned
  `VerifiedTicket` can only be built inside `ticket.rs`.
- Boundary tests now pin `now == expires_at` as valid (matching the replay
  cache) and the 300 s future-issue boundary.
- `unix_now()` returns 0 if the system time is before the epoch; tickets then
  look issued in the future and are rejected. Fail closed.

## 8. Tests added or changed

- `crates/vecspear-connectivity/tests/replay_lifecycle.rs`
  - replaced the known-limit test with `future_purge_then_clock_rollback_is_rejected`;
  - added `begin_rejects_a_clock_that_moves_backwards`;
  - added `purge_cannot_evict_a_committed_entry_before_its_ticket_expires`.
- `crates/vecspear-connectivity/tests/replay_and_spoof.rs`
  - added `expiry_boundary_is_inclusive_for_ticket_verification`;
  - added `future_issue_boundary_matches_clock_skew`.
- `crates/vecspear-transport/src/transport.rs` unit tests
  - added `peer_refusal_still_charges_the_node_budget`;
  - added `capacity_eviction_resets_the_oldest_peers_budget`.
- `crates/vecspear-transport/src/tls.rs` unit test
  - added `certificate_verification_is_intentionally_permissive` (pins the
    documented assumption, so tightening TLS is an explicit decision).

## 9. Compatibility, rollout and rollback

No stored data and no wire change. The replay cache is in memory and the key
format is unchanged.

- Public API additions (pre-1.0): `ReplayError::ClockRollback` and
  `ReplayMetrics::clock_rollbacks`. Exhaustive downstream matches or struct
  literals would need an update; in-tree callers only wrap the error and read
  metric fields, so they are unaffected.
- Behavior change: `begin` can now return `ClockRollback`, and
  `purge_expired` clamps its argument. Callers must treat both as fail-closed.
- Rollout: single process, no mixed-version state. Forward is the code above;
  rollback is reverting `ticket.rs` and the affected tests. After rollback the
  documented F2/F3 window returns.
- `docs/adr/0012-ticket-replay-policy.md` and
  `docs/proposals/replay-lifecycle.md` still describe F2/F3 as open; they are
  outside this agent's ownership and should be updated by their owner.

## 10. Verification

Focused (this round):

```text
cargo test -p vecspear-connectivity --test replay_lifecycle --test replay_and_spoof
  pass (replay_lifecycle 18, replay_and_spoof 15)
cargo test -p vecspear-transport --lib
  pass (11 tests, including the TLS assumption pin)
rustfmt --check on the changed files
  pass
cargo clippy -p vecspear-connectivity -p vecspear-transport --lib
  --test replay_lifecycle --test replay_and_spoof --test admission
  --test auth_security -- -D warnings
  pass
```

The required workspace command for the three packages:

```text
cargo test -p vecspear-connectivity -p vecspear-transport -p vecspear-runtime
  pass, exit 0: every target ok, 0 failed, 1 ignored (the punch benchmark)
cargo clippy -p vecspear-connectivity -p vecspear-transport --all-targets -- -D warnings
  pass
```

One intermediate run of the gate failed only in the concurrently written
`punch_adversarial` target (`wrong_source_acks_do_not_inflate_the_winner`),
while another agent was editing `punch.rs`; the rerun after it settled passed.

## 11. Interface requests

1. Punch owner: expose ack provenance or an `acks_rejected` counter; decide
   whether a source allowlist is acceptable given NAT rewriting.
2. Runtime owner: check the punch winner against candidates before dialing, and
   retry remaining candidates after a bounded authentication failure.
3. Runtime/session owner: cap concurrent established sessions; retry `accept`
   on non-fatal stranger errors, or make `accept` skip them and return the last
   error at the deadline.
4. Admission owner (optional): reconsider charging the node window before the
   peer window.
5. Docs owner: mark F2/F3 in ADR 0012 and `docs/proposals/replay-lifecycle.md`
   as addressed by the watermark fix.

## 12. Residual risks

- Replay remains bearer-style across processes and restarts (no persistence).
- A clock rollback now blocks new attempts until the clock catches up instead
  of reopening a window.
- A committed entry holds capacity up to 24 h; capacity exhaustion fails
  closed.
- An issuer that reuses nonces degrades its own tickets.
- Punch-ack redirect remains an availability attack; identity still rejects
  the impostor.
- Established sessions are unbounded by the transport; the runtime must bound
  them.
- TLS provides no backstop if the VecSpear exchange has a logic bug; external
  review is still required.

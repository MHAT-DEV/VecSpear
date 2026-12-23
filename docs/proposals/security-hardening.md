# Security hardening proposal (Phase 1)

Status: proposal and partial implementation. Direct-only transport is
unchanged: nothing here relays or forwards application payload.

> Snapshot note (Lead, after integration): the replay cache is now wired into
> the runtime through `NodeConfig::replay`, and `VerifiedTicket` fields are
> private with accessors. The punch-ack allowlist recommendation was **not**
> adopted: a NAT may legitimately answer from an address that differs from the
> advertised candidate, so identity authentication remains the gate. See ADR
> 0012 and `docs/security-model.md`.

Owner split of this work:

| Item | State |
| --- | --- |
| Replay policy type in `ticket.rs` | implemented, not wired into runtime |
| Punch-ack redirect test and mitigations | test added, mitigation proposed |
| Incoming/connection bounds in `transport.rs` | implemented |
| `VerifiedTicket` private fields | proposed only (touches files outside this change) |

## 1. Bearer-ticket replay

### Finding

A ticket is bearer metadata (ADR 0009). `Ticket::verify` is stateless, so the
same ticket text can start any number of connection attempts until it expires.
Nothing is gained by an attacker without the device key: the VecSpear identity
exchange still rejects them. The impact is availability and metadata:
repeated punches/dials, repeated handshake work, and a peer that cannot tell a
retry from a replay.

Severity: Low (availability; no authentication bypass).

### Policy implemented in `ticket.rs`

`TicketReplayCache` is bounded, TTL-scoped and thread-safe:

- Key: `TicketReplayKey` = issuing `DeviceId` + ticket `nonce` (both public
  ticket fields, stable across re-encoding).
- `begin(&VerifiedTicket, now)`: admits an attempt. Several attempts may be in
  flight for one ticket, up to `ReplayConfig::max_in_flight` (default 4). Two
  peers pairing at once therefore never reject each other.
- `commit()`: the pairing succeeded. The ticket stays consumed until it
  expires; later attempts get `ReplayError::Replayed`.
- `abort()`: the pairing failed. The attempt is released so a retry after a
  failed punch is possible. Dropping an unfinished guard aborts it, so
  cancellation cannot leak a slot.
- TTL: entries expire with the ticket (`expires_at`); expired entries are
  evicted on the next operation. Entries never outlive the credential.
- Capacity: at `capacity` (default 1024) the cache returns
  `CapacityReached` instead of evicting a committed entry, which would reopen
  a replay window. This is deliberate fail-closed backpressure.
- Metrics: `ReplayMetrics` exposes begins, concurrent begins, replayed,
  too-many-in-flight, capacity rejections, expired rejections, commits,
  aborts, expired evictions, tracked tickets and in-flight attempts.

### Proposed wiring (runtime, not part of this change)

```rust
// NodeConfig
pub replay: std::sync::Arc<TicketReplayCache>, // with_defaults()

// Node::connect / Node::accept, immediately after verify_ticket
let peer = self.verify_ticket(peer_ticket)?;
let attempt = self.config.replay.begin(&peer, unix_now())?;
let outcome = async {
    // punch, QUIC, VecSpear auth; return PeerSession
}.await;
match &outcome {
    Ok(_) => attempt.commit(), // only after authenticated QUIC
    Err(_) => attempt.abort(),
}
```

Add `NodeError::Replay(#[from] ReplayError)`. Commit only after
`PeerConnection` exists, never after the punch alone. Both sides keep
independent caches; `max_in_flight` covers a simultaneous connect and accept.

Tradeoff: keep-on-success makes a peer ticket single-use until expiry. If
reconnects with the same ticket are required, commit with a short grace window
instead of the ticket TTL (a policy decision, not implemented).

Rollout/rollback: purely additive, no stored data. Rollback is deleting the
type and the wiring.

## 2. Punch-ack redirect (denial of service)

### Finding

`punch::handle_datagram` accepts any valid `FLAG_ACK` and returns its source
address; it never checks that the source is one of the probed candidates. The
cookie only proves knowledge of both tickets' public fields
(`punch_cookie` hashes device ids and nonces), so anyone holding the two ticket
texts can compute it. An attacker who knows the punched UDP endpoint can
answer a probe and win the race. The runtime then dials the attacker
(`Node::connect`/`accept` use `punch.peer_addr`). QUIC identity authentication
rejects the impostor, so there is no impersonation or payload exposure, but the
legitimate attempt is consumed.

Severity: Low (availability only; authentication still gates the session).

Regression evidence: `ack_from_unlisted_source_redirects_punch_known_issue`
in `crates/vecspear-connectivity/tests/replay_and_spoof.rs` pins the current
behavior. Flip it to `PunchError::TimedOut` once the mitigation lands.

### Recommended mitigations, in order

1. **Source allowlist (primary, no wire change).** In the ack arm, accept only
   when `source` equals a normalized probed target (normalize IPv4-mapped IPv6
   first). The peer punches from the same socket it advertises, so a genuine
   ack comes from a candidate. Add an `acks_rejected` counter.
2. **Dial-side check in the runtime (defense in depth).** Before
   `QuicTransport::connect`, verify `punch.peer_addr` is in the candidate
   list; otherwise keep punching or return a typed error. This closes the
   redirect even if punch.rs still accepts a stray ack.
3. **Bounded retry after authentication failure.** If QUIC auth rejects the
   dialed address, retry the remaining candidates a bounded number of times
   instead of failing the whole pairing.
4. **Per-run random token in probe/ack (wire change).** Echo a token that is
   not derivable from tickets. Requires a versioned packet format and both
   peers updated; strongest fix against off-path spoofing.

Recommended now: 1 and 2. 3 is cheap once the runtime owns retries. 4 only if
off-path spoofing is in scope.

## 3. Bounded connection attempts and resources

### What quinn 0.11.12 actually exposes

`quinn::ServerConfig` is a re-export of `quinn-proto`'s config, so these
hooks are public:

- `max_incoming(usize)` (default 65536 pending handshakes),
- `incoming_buffer_size(u64)` (default 10 MiB per handshake),
- `incoming_buffer_size_total(u64)` (default 100 MiB).

`quinn::Incoming` also offers `retry()`, `refuse()`, `ignore()`,
`remote_address_validated()` and `may_retry()`.

### Implemented in `transport.rs`

- `TransportConfig::max_pending_incoming` (default 16) sets `max_incoming`.
- Incoming buffers are bounded to 64 KiB per handshake and
  `64 KiB * max_pending_incoming` total (1 MiB by default), instead of
  10 MiB / 100 MiB.
- `TransportConfig::max_accept_attempts` (default 64) bounds how many QUIC
  connections one `accept` call examines, so a wrong-identity flood cannot keep
  the loop spinning.
- The VecSpear authentication inside `accept` now gets
  `min(remaining, handshake_timeout)`, so the whole accept respects
  `connect_timeout` instead of overshooting by one handshake timeout.
- Both new bounds are validated (`0` is `TransportError::BadConfig`).

### Not done, with reasons

- **QUIC Retry / address validation.** `Incoming::retry()` exists and would
  make spoofed-source Initials pay for a round trip before consuming state.
  It costs one extra RTT for every connection and changes handshake behavior
  for all callers, so it needs an explicit product decision (and likely a
  `TransportConfig` switch). Proposed next bound.
- **Global connection rate limit.** quinn-proto exposes no token bucket; a
  semaphore in `QuicTransport` would only bound concurrent application
  `accept`/`connect` calls, which are trusted local code. The endpoint-level
  `max_incoming` bound is the meaningful network-facing limit.
- **Outgoing concurrency.** Callers can call `connect` concurrently; this is
  local application behavior, not remote input.

## 4. `VerifiedTicket` trust boundary

### Finding

`VerifiedTicket` has public fields, so any code can construct one without a
signature check and feed it to `punch_cookie` or future APIs. Today the worst
case is a mismatched punch cookie, not a bypass of peer authentication.

Severity: Info/Low (API misuse; revisit before the FFI surface is frozen).

### Proposed API (not implemented)

```rust
pub struct VerifiedTicket {
    device_id: DeviceId,
    public_key: DevicePublicKey,
    nonce: [u8; 16],
    candidates: Vec<Candidate>,
    expires_at: u64,
}

impl VerifiedTicket {
    pub fn device_id(&self) -> DeviceId;
    pub fn public_key(&self) -> DevicePublicKey;
    pub fn nonce(&self) -> [u8; 16];
    pub fn candidates(&self) -> &[Candidate];
    pub fn expires_at(&self) -> u64;
}
```

Constructed only inside `ticket.rs`. Derives stay `Debug, Clone, PartialEq,
Eq`.

### Migration list (expand, migrate, verify, contract)

1. Expand: add the accessors and keep the fields public.
2. Migrate call sites:
   - `crates/vecspear-connectivity/src/punch.rs:48-55`: `t.nonce`,
     `t.device_id` -> accessors (`punch_cookie`).
   - `crates/vecspear-runtime/src/lib.rs:218`: `verified.device_id`.
   - `crates/vecspear-runtime/src/lib.rs:232,263`: `peer.candidates`.
   - `crates/vecspear-runtime/src/lib.rs:241,272`: `peer.device_id`.
   - `crates/vecspear-runtime/src/lib.rs:707` (test): `verified.candidates`.
   - `examples/two-peers/src/main.rs:379-381`: `verified_peer.device_id`,
     `.candidates`.
   - `crates/vecspear-connectivity/src/ticket.rs` unit tests: `verified.*`.
3. Verify: `cargo test -p vecspear-connectivity -p vecspear-transport -p vecspear-runtime`.
4. Contract: make the fields private.

Rollback: steps 1-3 are source-compatible; revert step 4 alone restores the
old surface.

## 5. Verification for this change

- `cargo test -p vecspear-connectivity -p vecspear-transport -p vecspear-runtime`
- `cargo clippy -p vecspear-connectivity -p vecspear-transport --all-targets -- -D warnings`
- New tests: 13 in `replay_and_spoof.rs` (ticket validation, replay cache
  fresh/replay/abort/expiry/capacity/concurrency, ack redirect) and 4 in
  `auth_security.rs` (unexpected identity, accept deadline, accept budget,
  zero bounds).

## Interface changes requested

1. `VerifiedTicket` private fields + accessors; migrate the call sites above.
2. Runtime replay wiring (`NodeConfig::replay`, `NodeError::Replay`).
3. Punch ack source allowlist in `punch.rs` and a candidate check in the
   runtime before dialing.

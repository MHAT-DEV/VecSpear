# 12. Ticket replay policy: bounded, in-memory, commit after authentication

- Status: Accepted
- Date: 2026-12-22
- Deciders: VecSpear maintainers

## Context

A pairing ticket is bearer metadata (ADR 0009). `Ticket::verify` is stateless,
so the same ticket text can start any number of connection attempts until it
expires. Without the device key an attacker gains no authentication, but they
can cause repeated punches and handshakes and make a peer unable to tell a
retry from a replay. The impact is availability and metadata, not an
authentication bypass.

A replay policy must not break legitimate simultaneous pairing (both peers may
connect and accept at once) and must not turn a failed punch into a permanently
burned ticket.

## Decision

`vecspear-connectivity::ticket::TicketReplayCache` is a bounded, TTL-scoped,
thread-safe replay policy:

- Key: issuing `DeviceId` + ticket `nonce` (`TicketReplayKey`). Both are public
  ticket fields and stable across re-encoding.
- `begin(&VerifiedTicket, now)` admits an attempt. Up to `max_in_flight`
  attempts per ticket (default 4) may run at once.
- `commit()` after a successful authenticated session consumes the ticket until
  it expires; later attempts get `ReplayError::Replayed`.
- `abort()` after a failure releases the attempt. Dropping an unfinished guard
  aborts it, so cancellation cannot leak a slot.
- Entries expire with the ticket (`expires_at`) and are evicted on the next
  operation. An entry with an in-flight attempt is kept until that attempt
  commits or aborts.
- Capacity is 1024 entries by default. At capacity the cache returns
  `ReplayError::CapacityReached` instead of evicting a committed entry, which
  would reopen a replay window. This is deliberate fail-closed backpressure.
- `ReplayMetrics` counts begins, concurrent begins, replayed, too-many-in-flight,
  capacity rejections, expired rejections, commits, aborts, expired evictions
  and clock rollbacks, plus tracked-ticket and in-flight gauges.
- The cache keeps a monotonic clock watermark. `purge_expired` clamps to it, and
  `begin` with an earlier time returns `ReplayError::ClockRollback` instead of
  reopening a purged entry. A forward clock step therefore fails closed until
  the clock catches up.

The runtime exposes `NodeConfig::replay: Option<Arc<TicketReplayCache>>`
(default `None`). When set, `Node::connect` and `Node::accept` call `begin`
after ticket verification and `commit` only after the QUIC session is
authenticated. Any earlier error drops the guard and aborts. `NodeError::Replay`
carries the policy error. The `two-peers` example shares one cache across
attempts and reports `tracked_tickets`, `in_flight`, `replayed`, `commits` and
`aborts` in its summary.

## Alternatives considered

- **No replay policy**: simplest, but leaves repeated attempts unbounded and
  unattributable.
- **Persistent replay store**: would cover process restarts, but adds storage,
  crash consistency and privacy concerns before Phase 4. Deferred.
- **Per-IP or global rate limit**: different control; does not identify a
  replayed ticket. Could be added alongside.
- **Short grace window after commit**: would allow quick reconnects with the
  same ticket. It weakens the replay window and is a policy decision; not
  implemented.

## Consequences

- A successfully used ticket is single-use until expiry. A peer that needs to
  reconnect must obtain a new ticket.
- A failed attempt can retry immediately.
- The cache is in-memory and per process: it does not survive restart and is not
  shared between processes or devices. Replay remains bearer-style across those
  boundaries.
- Both peers keep independent caches; `max_in_flight` covers a simultaneous
  connect and accept.
- At capacity, new pairings fail closed with a typed error; callers should treat
  it as backpressure, not retry forever.
- Rollback is deletion of the cache and the runtime wiring; there is no stored
  state.

## Verification

- `crates/vecspear-connectivity/tests/replay_and_spoof.rs`: ticket validation,
  fresh/replayed/abort/expiry/capacity/concurrency cases.
- `vecspear-runtime` unit test `replayed_peer_ticket_is_rejected`: a second
  `Node::connect` with the same ticket returns `NodeError::Replay(Replayed)`.
- `two-peers` summary carries the replay metrics; `aggregate` ignores them.
- `cargo test --workspace` passes. The count at introduction was 154; the
  current inventory is in `docs/testing.md`.

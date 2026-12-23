# Replay and identity lifecycle hardening (Phase 1)

Status: analysis + tests implemented. Direct-only transport is unchanged:
nothing here relays or forwards application payload. This does not start
Phase 2: there is no MLS, storage, sync, FFI or SDK work, no new dependency and
no custom cryptography.

Scope of this change:

- Audit of `TicketReplayCache` (`crates/vecspear-connectivity/src/ticket.rs`).
- Replay semantics across concurrent attempts, processes and restarts.
- Issuer-identity, nonce-uniqueness and expiry requirements.
- Trust-boundary review of `VerifiedTicket` and the replay public API.
- New regression tests only:
  - `crates/vecspear-connectivity/tests/replay_lifecycle.rs`
  - `crates/vecspear-identity/tests/lifecycle.rs`

No persisted data shape changes. The replay cache is in-memory; its key format
(`DeviceId` + nonce) is unchanged. There is nothing to migrate, expand or
contract.

## 1. Current replay model

- A ticket is signed bearer metadata (ADR 0009): device public key, 16-byte
  nonce, `issued_at`, `expires_at`, candidates. `DeviceId` is
  `SHA-256("vecspear-device-id-v1" || public_key)`.
- `Ticket::verify` is stateless and returns `VerifiedTicket`, whose fields are
  private and can only be built inside `ticket.rs`.
- `TicketReplayCache` is an optional, bounded, TTL-scoped, in-memory policy.
  Key: issuing `DeviceId` + ticket nonce. Up to `max_in_flight` attempts per
  ticket (default 4). `commit` after a successful authenticated session,
  `abort` or guard drop after a failure (ADR 0012).
- The runtime wires it through `NodeConfig::replay: Option<Arc<TicketReplayCache>>`
  (default `None`). `Node::connect` and `Node::accept` call `begin` immediately
  after `verify_ticket` and `commit` only after `QuicTransport::{connect,accept}`
  returned an authenticated `PeerConnection`. Any earlier error drops the
  guard and aborts.
- Both peers keep independent caches. There is no shared or durable state.

## 2. `TicketReplayCache` audit

### 2.1 Locking and atomicity

One `Mutex<ReplayInner>` protects entries and metrics. Every state transition
(`begin`, `commit`, `abort`, purge, metrics snapshot) happens entirely under
that lock; no lock is held across `.await` and there is no second lock, so no
lock-order or deadlock cycle exists. `TicketAttempt` borrows the cache and does
not hold the mutex between calls.

Poisoning is recovered with `into_inner()`. Every mutation is a short sequence
of independent field updates, so a panic cannot leave a half-updated entry
that violates an invariant; at worst a counter is missed. A poisoned lock is
therefore safe to keep using, though the panic itself is still visible to the
caller.

`TicketReplayCache` is `Send + Sync` and `TicketAttempt` is `Send` (pinned by
`replay_types_are_send_and_sync`).

### 2.2 Entry lifecycle

States of one key:

| State | `in_flight` | `committed` | Meaning |
| --- | --- | --- | --- |
| absent | - | - | no attempt tracked |
| in flight | 1..=max | false | attempts running; retries allowed |
| committed, busy | 1..=max | true | one attempt succeeded; siblings still running |
| committed, idle | 0 | true | ticket consumed until expiry |

Transitions:

- `begin` on absent: insert `in_flight = 1`.
- `begin` on in-flight: `in_flight += 1` (bounded by `max_in_flight`) and
  `expires_at = max(entry, ticket)`.
- `begin` on committed: `Replayed`, regardless of remaining in-flight attempts.
- `commit`: `in_flight -= 1`, `committed = true`.
- `abort` / drop: `in_flight -= 1`; remove the entry when uncommitted and now
  idle. A committed entry stays until expiry.
- `purge_expired`: remove entries with `in_flight == 0` and
  `expires_at < now`.

Invariants verified by tests:

1. `0 <= in_flight <= max_in_flight` per entry.
2. A live guard always has an entry with `in_flight >= 1`; entries are never
   purged or removed while a guard exists.
3. Each guard finishes exactly once: `commit`/`abort` consume it, and `Drop`
   aborts only when unfinished.
4. `begins == commits + aborts + in_flight` at every metrics snapshot.
5. `tracked_tickets <= capacity`.
6. `committed` entries are only removed by expiry.

### 2.3 Capacity and TTL eviction

- Eviction happens only on `begin` (and an explicit `purge_expired`). Expired
  idle entries, committed or not, are removed first; capacity is checked after
  that. In-flight entries are kept even when expired so their guards still
  find them.
- At capacity the cache returns `CapacityReached`. It never evicts a live
  committed entry, because that would reopen a replay window. This is
  deliberate fail-closed backpressure.
- Memory is bounded by `capacity` entries. An entry can occupy a slot for the
  full ticket lifetime (up to 24 h), including after a successful pairing.
- Metrics-only calls (`metrics`, `config`) do not purge, so `tracked_tickets`
  can include expired idle entries until the next `begin`/purge.

### 2.4 Metrics

`ReplayMetrics` counts admitted begins, concurrent begins, replayed,
too-many-in-flight, capacity and expiry rejections, commits, aborts, expiry
evictions, and exposes tracked-ticket and in-flight gauges.

- Gauges are computed under the lock at snapshot time, so they are consistent
  with each other.
- `aborts` includes guard drops; `commits` includes every explicit commit, so
  the sum invariant holds.
- Counters use saturating arithmetic. Saturation is unreachable in practice
  (2^64 operations) but would freeze a counter rather than wrap.

### 2.5 Failure modes

| # | Finding | Severity | Status |
| --- | --- | --- | --- |
| F1 | Replay cache is per process and in memory: a restart or another process loses consumed state and can replay a ticket until expiry | Low (availability/metadata; authentication still gates) | Accepted in ADR 0012; see section 4 |
| F2 | A clock rollback after an expiry purge can reopen a window: the committed entry is gone, but `Ticket::verify` accepts an earlier `now` | Low | **Fixed** (round 2): monotonic watermark rejects earlier `begin` times with `ClockRollback` |
| F3 | `purge_expired(now)` is public: a caller can pass a future `now`, evict committed entries and reopen a replay window | Low (trusted local caller) | **Fixed** (round 2): purge clamps to the watermark; a far-future purge fails closed until catch-up |
| F4 | `std::mem::forget` on a guard pins an in-flight entry forever (until restart) | Info | Inherent to RAII; documented |
| F5 | An issuer that reuses a nonce aliases distinct tickets in the cache | Low (issuer self-DoS) | Pinned by test; see section 5 |
| F6 | Committed entries can fill capacity for up to 24 h; new pairings then fail closed | Low | Accepted backpressure |
| F7 | `commit` does not cancel sibling in-flight attempts; they can still complete after the ticket is consumed | Info | By design for simultaneous pairing |
| F8 | Mutex poisoning is recovered, which can hide a prior panic from later callers | Info | Deliberate; panic is reported to its caller |

No High or Medium finding. The cache is not an authentication mechanism: a
replay never impersonates a peer, because the QUIC + VecSpear identity exchange
still requires the device key.

## 3. Replay behavior across boundaries

| Scenario | Behavior | Residual risk |
| --- | --- | --- |
| Concurrent attempts, one process | Up to `max_in_flight` per ticket. The first commit makes later `begin` calls `Replayed`, but already-admitted attempts continue. | Bounded duplicate work; sibling attempts can still finish. |
| Two peers pairing at once | Each peer keeps its own cache; on one device, simultaneous connect and accept for the same ticket rely on `max_in_flight > 1`. | None beyond F7. |
| Multiple processes on one device | Each process has its own cache; each allows its own attempts. | F1. A shared `Arc` only works inside one process. |
| Restart | Cache is lost; a ticket remains usable until expiry. | F1. |
| Expiry during an attempt | The attempt keeps its slot; new attempts get `Expired`; the entry is purged after the guard finishes. | None. |
| Clock rollback | A monotonic watermark rejects `begin` with an earlier time, so a purged entry cannot be reopened. | F2, fixed in round 2. |
| Nonce reuse by issuer | Distinct tickets share one key. | F5. |
| Capacity pressure | Fail closed; no eviction of live entries. | F6. |

`begin` treats `now == expires_at` as valid, matching `Ticket::verify`, which
rejects only `now > expires_at`. Both sides use the same boundary.

## 4. Is durable replay protection necessary?

What durability would require:

- A persistent map from replay key to `{expires_at, committed, in_flight}` with
  atomic check-and-insert before an attempt starts.
- Crash consistency: an attempt recorded as started but never finished must
  not burn the ticket forever; a committed entry must survive a crash.
- Cross-process coordination (file lock, SQLite, or shared memory).
- TTL cleanup and bounded growth.
- Privacy: nonces and issuer ids are linkable metadata. Storing hashes or
  HMACs would be preferable to raw keys.
- An explicit failure policy when the store is unavailable (fail open loses
  the property; fail closed blocks all pairing).

Evaluation for the current pairing model:

- Tickets are one-shot, out-of-band, short-lived by default (600 s; max 24 h).
- Replay does not bypass authentication. It costs repeated punches and
  handshakes and lets a peer confuse a retry with a replay.
- The repo has no storage layer until Phase 4 (SQLite). Adding one now would
  violate the phase boundary and the no-new-dependency rule.
- Phase 1/2 acceptance asks for replay protection tests, not durable replay.

**Recommendation: do not add durable replay storage now.** Keep the bounded
in-memory cache, document that it is per process, and revisit durability in
Phase 4 when SQLite persistence exists. If a future pairing model makes
tickets long-lived or reusable, either shorten the TTL or add a persisted,
hashed replay key with crash-consistent commit. A process-shared cache is only
worth adding once multiple processes actually pair.

## 5. Issuer identity, nonce uniqueness and expiry requirements

### 5.1 Requirements

- **Issuer identity.** The issuer is the Ed25519 key that signs the body;
  there is no separate issuer field. A verifier MUST derive `DeviceId` from the
  verified public key and MUST NOT trust a `DeviceId` supplied separately from
  the signature. `Ticket::verify` does this.
- **Nonce.** 16 bytes, signed, and MUST be unpredictable and unique per issuer
  and ticket. It MUST NOT be reused for another ticket from the same issuer.
  SHOULD be generated inside the issuing API from the OS CSPRNG. Today
  `Ticket::issue` takes the nonce from the caller (the runtime fills it from
  `rand::rng()`), so the requirement is documented on the API but not enforced.
- **Expiry.** `issued_at <= now + 300 s`, `expires_at >= issued_at`,
  `expires_at - issued_at <= 24 h`, and strict `now <= expires_at` for
  validity. Replay entries share the ticket expiry and never outlive it.
- **Clock.** `now` MUST come from a trusted wall clock shared by ticket
  verification and the cache. The cache holds a monotonic watermark: a
  backward step returns `ClockRollback`, and a forward step fails closed until
  the clock catches up.

### 5.2 Is `DeviceId + nonce` sufficient as a cache key?

It is sufficient to identify a ticket **if and only if** the issuer never
reuses a nonce. `DeviceId` prevents collisions between issuers; the 128-bit
nonce prevents collisions within one issuer. Both fields are public and stable
across re-encoding, which is why ADR 0012 chose them.

It is not sufficient as a *ticket* identity against a buggy or malicious
issuer, because the key omits `issued_at`, `expires_at`, candidates and the
signature. Including a hash of the signed body (or the signature bytes) would
separate nonce-reusing tickets. That changes the public `TicketReplayKey`
semantics and is therefore requested, not implemented.

### 5.3 What happens on nonce reuse

| First ticket state | Second ticket with same issuer + nonce | Effect |
| --- | --- | --- |
| committed, unexpired | `begin` | `Replayed` until the first ticket expires: the fresh ticket is unusable (false positive). |
| in flight | `begin` | Shares the `max_in_flight` budget; entry expiry becomes the maximum of both. |
| expired and purged | `begin` | Admitted. The first ticket can no longer verify at that `now`, so this is not a replay window. |
| expired, but an attempt still in flight | `begin` | Entry is kept; the second ticket is treated as the same consumed/in-flight ticket. |

Cross-issuer nonce collisions are harmless: `DeviceId` separates them (pinned
by `nonce_reuse_across_issuers_is_independent`).

A malicious issuer can only alias its own tickets. It cannot make another
issuer's entries appear replayed, but it can contribute to global capacity
pressure in a shared cache. It can DoS its own future pairings, and peers that
accept its tickets, until expiry. Recommendation: require CSPRNG nonces in the
issuing API; consider body-hash keys if issuers are ever untrusted.

## 6. `VerifiedTicket` and public API trust boundary

- `VerifiedTicket` fields are private and it is constructed only in
  `Ticket::verify`. External crates cannot fabricate a verified ticket. The
  accessors do not expose mutable state.
- It is `Clone`. A caller can keep a copy past expiry, but `begin` rechecks
  `now > expires_at` using the caller's clock, so a stale copy does not bypass
  expiry unless the caller lies about `now`. `TicketReplayCache` trusts its
  caller; it is a policy helper, not a security boundary by itself.
- `TicketReplayKey` fields are private; it is built only from a
  `VerifiedTicket`. `Hash`/`Eq` are stable for the same key.
- `TicketAttempt` is a linear guard: no `Clone`, consumed by
  `commit`/`abort`, `Drop` aborts, now `#[must_use]`. It can still be
  `mem::forget`ed (F4).
- `TicketReplayCache::purge_expired` is public. It now clamps to the monotonic
  watermark, so a future `now` cannot be followed by an earlier `begin` (F3
  fixed in round 2).
- The crate root re-exports only `ReplayConfig, ReplayError, Ticket,
  TicketError, TicketReplayCache`. `VerifiedTicket`, `TicketAttempt`,
  `TicketReplayKey`, `ReplayMetrics` and the default constants require the
  `ticket` module path. This is ergonomics, not a hole, but inconsistent.
- Runtime wiring was reviewed read-only: `begin` after verification, `commit`
  after the authenticated connection, guard drop on every earlier error. The
  cache is optional and off by default, so replay protection exists only when
  a deployment configures it.

### 6.1 Identity API observations

- `DevicePublicKey::from_bytes` rejects non-curve encodings but accepts some
  small-order points (for example `y = 0`). `verify_strict` rejects them when a
  signature is checked. Authentication code must therefore always verify a
  signature and must never treat "the id matches" as authentication.
- `DeviceId::from_public_key` hashes arbitrary bytes without validating them.
  A `DeviceId` is an identifier, not proof that an Ed25519 key is valid.
- `DevicePublicKey` serializes as the hex `DeviceId` in human-readable formats,
  but deserializing that text is rejected by design. JSON-style roundtrips are
  therefore lossy; ticket encoding uses CBOR (raw key bytes), which roundtrips.
  Recommend always serializing the raw key or documenting binary-only encoding
  in Phase 2.
- `DeviceKey::export_seed` returns a raw array; the caller must zeroize it.
  A Phase 2 key-store interface should own that buffer instead.
- There is no persistence, rotation or revocation API yet. The identity
  lifecycle tests pin the properties a future store must preserve: stable id
  after reconstruction, replacement on rotation, and unique ids under
  concurrent generation.

## 7. Tests added

`crates/vecspear-connectivity/tests/replay_lifecycle.rs` (16 tests):

- guard drop releases the slot and counts as abort;
- expiry boundary matches ticket verification;
- in-flight attempt survives expiry and is purged only after it finishes;
- abort after commit does not reopen the ticket;
- capacity fails closed until entries expire;
- in-flight entries hold capacity until released;
- issuer nonce reuse aliases tickets until first expiry, then recovers;
- nonce reuse across issuers is independent;
- expired begin is rejected before tracking;
- committed entry survives unrelated cache activity;
- gauges track live guards and entries;
- concurrent begins never exceed the per-ticket limit (8 threads);
- 8-thread mixed begin/commit/abort/drop workload keeps metrics invariants;
- a new cache models a restart and admits a replay (known limit);
- a future purge followed by an earlier begin is rejected with `ClockRollback`;
- replay types are `Send`/`Sync`.

`crates/vecspear-identity/tests/lifecycle.rs` (14 tests):

- same seed is the same identity, different seed is not;
- reconstructed key preserves identity across sessions and signatures;
- rotation replaces the identity and invalidates old signatures;
- concurrent generation yields unique identities (8 threads x 32);
- public key roundtrips raw bytes and CBOR;
- `DeviceId` CBOR accepts raw bytes and hex text;
- invalid curve bytes are rejected;
- weak (small-order) key parses but fails `verify_strict`;
- `DeviceId` is a hash, not a validity proof;
- hex roundtrip is case-insensitive with typed errors;
- signature bytes roundtrip and stay bound to message and key;
- public key text form is the device id;
- a device id string cannot be deserialized back into a public key;
- debug output redacts key and signature material.

Verification run for this change:

```text
cargo test -p vecspear-connectivity -p vecspear-identity
  pass (replay_lifecycle: 16, identity lifecycle: 14; every other target in
  those packages also passed in this workspace at the time of the run)
cargo clippy -p vecspear-connectivity -p vecspear-identity --all-targets -- -D warnings
  pass
rustfmt --check on the changed Rust files
  pass
```

## 8. Recommendations and interface changes requested

Priority 1 (cheap, no interface break):

- Keep nonce generation in the runtime; document the uniqueness requirement on
  `Ticket::issue` (done) and in the Phase 2 issuing API.
- Treat `ReplayError::CapacityReached` as backpressure, never as a permanent
  retry loop.

Interface changes requested (not implemented; they touch shared or public API):

1. Re-export `VerifiedTicket`, `TicketAttempt`, `TicketReplayKey` and
   `ReplayMetrics` from `vecspear-connectivity` (`src/lib.rs` is not owned here).
2. `TicketReplayCache::purge_expired` stays public; the round-2 watermark
   removes F3. Visibility can be narrowed later if no external caller needs it.
3. Consider keying replay entries by a hash of the signed body instead of
   `DeviceId + nonce` if untrusted issuers become a model (F5).
4. Consider `NodeConfig::replay` defaulting to `Some` in the runtime, or make
   the absence explicit in deployment docs (runtime is not owned here).
5. Phase 4: if durable replay is added, persist a hashed key with TTL and
   crash-consistent commit, not the raw nonce.
6. `DevicePublicKey` human-readable serialization is not roundtrippable (it
   writes the device id but rejects that text on deserialize). Serialize raw key
   bytes or document binary-only encoding.

## 9. Rollout and rollback

This change adds tests and documentation plus doc comments and `#[must_use]`
on `TicketAttempt`. There is no stored data and no behavior change in the cache
or its key format. Rollback is deleting the two test files and this proposal,
and reverting the attribute/doc comments; no data or compatibility step is
involved.

## 10. Open risks

- Replay remains bearer-style across processes and restarts until a durable or
  shared store exists (ADR 0012, `docs/security-model.md` section 5 item 14).
- Clock rollback and a public `purge_expired` are bounded by the monotonic
  watermark (F2/F3 fixed in round 2). A forward clock step fails closed until
  the clock catches up.
- Nonce reuse by an issuer degrades its own tickets (F5).
- Replay protection is opt-in in the runtime.

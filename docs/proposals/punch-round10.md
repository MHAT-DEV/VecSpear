# Punch round 10: control-flood fairness and timeout classification

- Status: complete for the punch-owned scope. Two hardening changes and one
  diagnostics field implemented and tested; the residual bounded-CPU risk is
  documented, not fixed.
- Date: 2026-12-23
- Scope owner: Agent C, Punch and Connectivity Hardening
- Touched files: `crates/vecspear-connectivity/src/punch.rs`,
  `crates/vecspear-connectivity/tests/punch_security_v3.rs`, this document
- Related: `docs/proposals/punch-v3-hardening-round8.md`,
  `docs/proposals/punch-v3-authenticated.md`, `docs/proposals/punch-protocol-v2.md`,
  `docs/proposals/punch-adversarial.md`, `docs/proposals/punch-availability-round5.md`,
  ADR 0007, ADR 0014

Direct-only transport, the pre-bound shared UDP socket, the V2 45-byte format and
the V3 109-byte authenticated format are unchanged. No relay, no fallback, no new
crate, no transport change. V2 remains the default wire.

## 1. Method and limits

Read: `punch.rs` in full, `punch_security_v3.rs`, `punch_adversarial.rs`, and the
round-8 hardening proposal. All tests are loopback UDP in one process; they prove
local state-machine behavior only, not NAT behavior. No two-device run and no
packet capture were performed. No git operation was performed.

Executed (exact results in section 8):

```text
cargo test -p vecspear-connectivity --locked --offline
cargo clippy -p vecspear-connectivity --all-targets --locked --offline -- -D warnings
cargo fmt --all -- --check
cargo test --release -p vecspear-connectivity --lib --locked --offline -- --ignored --nocapture
```

## 2. The remaining issue

Round 8 split the 32 verifications per probe interval into 16 for probe-shaped
datagrams and 16 for control datagrams (`ACK`, `DONE`, `DONE_ACK`) that already
passed the kind-specific state checks. The control reserve stopped a probe flood
from starving completion.

Residual: an attacker who learns the live invocation id (from one probe or one
ack) can send `ACK` shapes that pass the state checks with garbage signatures.
`ACK` needs no prior probe from the sender, so one source address could spend
all 16 control verifications and keep the reserve empty. A legitimate `ACK` or
`DONE` arriving later in the window was then dropped unverified.

## 3. Policy

### 3.1 Per-source control share

`CONTROL_PER_SOURCE = CONTROL_VERIFY_RESERVE / 4 = 4`.

- The control reserve is now shared per source address inside each interval.
  One source can spend at most 4 of the 16 control verifications.
- The source map is bounded by `MAX_CONTROL_SOURCES = 32` entries and is
  cleared on every budget refill (once per `probe_interval`). A full map evicts
  the oldest entry. Memory is fixed; spoofed sources cannot grow it across the
  invocation.
- A NAT-mapped peer is a fresh source, so it always gets its first share. The
  ack source does not have to be an advertised candidate, which keeps
  address-and-port-dependent NAT behavior working.
- Honest worst case per source per interval is 3: one `ACK`, one `DONE` burst,
  one `DONE_ACK` burst (see 3.2). The cap of 4 covers it.
- A single-source flood can no longer exhaust the reserve; it takes at least
  `16 / 4 = 4` distinct sources.

The share is not authentication. A spoofing attacker can still use many source
addresses or collide with the peer's address; section 5 keeps that honest.

### 3.2 Verified-duplicate suppression

`PunchV3Run` remembers control datagrams whose signature verified in the current
interval, bounded by `MAX_CONTROL_SEEN = 16`.

- A byte-identical control datagram that already verified is applied again
  (idempotently) without a second verification. Replaying one captured `ACK`,
  `DONE` or `DONE_ACK` costs one verify per window instead of one per copy.
- Only datagrams that verified are remembered. A forged datagram can never
  enter the set, so this cannot be poisoned into accepting unauthenticated
  input.
- The check runs before the per-source share, so authentic duplicates stay free
  even after the source spent its share. Garbage duplicates are never hits, so
  they keep charging the share and remain visible in `control_budget_drops`.
- The set is cleared on refill, so the guarantee is per bounded window.

### 3.3 Considered and rejected

- **Require the source to have answered a probe before control verification.**
  Rejected: an `ACK` may come from a NAT-mapped source that is not the
  advertised candidate, and a legitimate probe can itself be dropped when the
  probe allowance is exhausted by a flood before it is remembered. Requiring a
  prior verified probe would turn a probe flood into an ack-starvation vector.
- **Prioritize sources that received our probes.** Rejected: prioritization
  needs reordering or a queue, and this round keeps the no-unbounded-queue,
  no-deadline-extension rule. Spoofing also makes "known source" unprovable,
  and the NAT-mapped peer may be in neither the target set nor the probe-source
  set. A two-tier reserve would just weaken the unknown-source share that the
  NAT case depends on.
- **Per-source cap on probes.** Rejected: one peer legitimately probes every
  local candidate from a single mapped source (up to `MAX_CANDIDATES`), so a
  probe cap would break normal answering. The probe allowance is already
  separate and fair.

### 3.4 Guarantees

- Total verifications per interval stay at 32; the lifetime bound
  `MAX_VERIFIES_PER_ROUND * (ceil(timeout / probe_interval) + 1)` is unchanged.
  The share and duplicate rules can only reduce work, never add.
- No queue, no reordering, no extra wait. Drops add no deadline extension.
- V2 is untouched: the V2 loop, wire format and `PunchError::TimedOut` are
  unchanged. The new rules exist only in the V3 budget.

### 3.5 Timeout classification

`PunchError::V3TimedOut` gained one bounded, non-secret field:

```rust
pub enum PunchTimeoutClass {
    NoResponse,        // nothing passed verification
    UnverifiedTraffic, // traffic arrived but none verified (wrong key, forgery, budget)
    ProbesSeenNoAck,   // peer probes verified, no ack: inbound works, ours does not
}
```

It is derived from counters already in the error (`probes_received`,
`signature_rejections`, `verify_budget_drops`) with that precedence. It adds no
state and is at most one variant.

Two states from the design space are deliberately absent, because they are
successes, not timeouts:

- **Ack seen but completion lost.** An accepted ack sets the winner and the
  punch returns a successful `PunchResult` after the bounded drain even when
  no `DONE_ACK` arrives. A timeout with `acks_received > 0` is unreachable.
- **One-sided completion.** A verified `DONE` or `DONE_ACK` ends the punch with
  a peer address, so it is also a success.

## 4. Attacker model

- **Cookie-aware, off-path.** Knows the shared cookie (a filter, not a secret),
  can send UDP to the punch socket, receive replies at its own address, and
  spoof source addresses. It cannot read or modify peer traffic.
- **On-path.** Can read, drop, delay, duplicate and reorder every datagram, and
  can learn invocation ids and sequences directly.

Signatures prove origin and integrity; they cannot prove delivery.

## 5. What remains

- **Invocation-aware control flood.** With 4 or more distinct (possibly
  spoofed) sources, an attacker can still spend the 16 control verifications
  per interval. CPU stays bounded: at most 32 verifies per interval total, about
  32 x 67.3 us = 2.15 ms per 20 ms window on this machine in release, for the
  bounded lifetime. The attacker can delay completion; it cannot extend the
  deadline or cause a false completion.
- **Source collision.** An attacker that spoofs the legitimate peer's source
  address can spend that source's share. This is never worse than before the
  cap (which had no per-source limit) and the total reserve bound still holds.
- **On-path attacker.** Can always drop acks or `DONE` and force the ordinary
  bounded timeout. Signatures cannot prevent that.
- **Duplicate suppression is exact-match.** A flood of distinct datagrams pays
  the share every time; the cache bounds replays, not fresh garbage.
- **Kernel queues.** Receive-buffer exhaustion is unchanged; datagrams lost in
  the kernel are not counted.
- **No runtime wiring.** The runtime still calls `punch(...)`; `punch_v3` has no
  config gate or caller. The new class is only visible through the punch API.

## 6. Tests

`crates/vecspear-connectivity/tests/punch_security_v3.rs`, 27 tests (4 added):

| Test | Proves |
| --- | --- |
| `single_source_control_flood_cannot_starve_a_valid_ack` | **New.** 128 garbage `ACK` shapes from one source before a genuine ack: the ack still wins, `acks_received == 1`, `control_budget_drops > 0`, verifies within the documented bound |
| `single_source_control_flood_cannot_starve_a_valid_done` | **New.** Same flood before a genuine `DONE`: completion succeeds |
| `duplicate_control_packets_cost_one_verify_per_window` | **New.** 20 identical signed acks: `acks_received == 20`, `verifies == 1`, no control drops |
| `timeout_classification_matches_counters` | **New.** Silent peer -> `NoResponse`; probes only -> `ProbesSeenNoAck`; garbage only -> `UnverifiedTraffic`; an accepted ack -> successful drain result, never a timeout |

All 23 pre-existing tests were kept unchanged, including
`control_reserve_exhaustion_is_counted` (still observes control drops from a
control-shaped flood) and the two probe-flood starvation tests.

In `punch.rs` unit tests, 4 were added and one was updated for the new
`VerifyBudget::take` API without weakening its assertions:

| Test | Proves |
| --- | --- |
| `control_share_is_per_source_and_cleared_by_interval` | One source stops at `CONTROL_PER_SOURCE`; another source still verifies; refill clears the share |
| `control_source_map_is_bounded_under_spoofed_sources` | 128 distinct sources leave exactly `MAX_CONTROL_SOURCES` entries, oldest evicted, each share bounded |
| `verified_control_duplicate_costs_one_verify_per_interval` | A remembered duplicate is free even after the share is spent; refill forgets it |
| `timeout_class_follows_the_counters` | The classification precedence |
| `verify_budget_refills_once_per_interval` | Updated calls; same probe/reserve independence and once-per-interval refill assertions |

`punch_adversarial.rs` was not modified.

## 7. Amplification and retransmission bounds

Unchanged from round 8: probe -> ack 1.0, done -> done-ack `BURST = 2`,
first ack -> done at most 6 copies inside the three-interval drain. Duplicate
suppression lowers the verification cost of retransmissions, not the datagram
ratios.

## 8. Measured numbers

Release mode, `cargo test --release -p vecspear-connectivity --lib --locked
--offline -- --ignored --nocapture`, Windows 11, loopback relay, 20 samples per
row. Each cell is p50 / p95 of that side's own future while both sides run
concurrently. All rows completed on both sides, 20/20. Packet size: V2 45 bytes,
V3 109 bytes (+64).

| Version | Interval | Scenario | Side A p50/p95 | Side B p50/p95 |
| --- | --- | --- | --- | --- |
| V2 | 20 ms | clean | 564 / 627.2 us | 583.2 / 637.8 us |
| V2 | 20 ms | one-sided ack loss | 581.6 / 610.4 us | 522.9 / 552.1 us |
| V2 | 20 ms | first done burst lost | 528.7 / 540.7 us | 580.2 / 590 us |
| V2 | 100 ms | clean | 549.7 / 582.9 us | 568.3 / 602.1 us |
| V2 | 100 ms | one-sided ack loss | 573.5 / 587.1 us | 517.5 / 531.1 us |
| V2 | 100 ms | first done burst lost | 527.2 / 546.1 us | 575.8 / 595 us |
| V3 | 20 ms | clean | 1.3814 / 1.4318 ms | 1.4604 / 1.5323 ms |
| V3 | 20 ms | one-sided ack loss | 1.548 / 1.5812 ms | 1.3877 / 1.4228 ms |
| V3 | 20 ms | first done burst lost | 1.3676 / 1.3926 ms | 1.512 / 1.5424 ms |
| V3 | 100 ms | clean | 1.3835 / 1.4089 ms | 1.4663 / 1.4903 ms |
| V3 | 100 ms | one-sided ack loss | 1.5765 / 1.6204 ms | 1.4122 / 1.4662 ms |
| V3 | 100 ms | first done burst lost | 1.3835 / 1.4147 ms | 1.5409 / 1.5888 ms |

Ed25519 per packet, 1000 samples each, same run: sign 25.251 us, verify 67.284 us.
These were taken on a machine with other agents building in parallel, so the
verify figure is higher than round 8's 52.706 us; it is reported as measured,
not normalized. The new budget bookkeeping is a small bounded map lookup per
control datagram; the benchmark does not isolate it.

## 9. Verification results

```text
cargo test -p vecspear-connectivity --locked --offline
  ok: 74 lib tests passed (1 ignored benchmark), then every integration binary
  passed: 2, 36, 7, 18, 8, 9, 8, 10, 27, 15, 18 and 0 doc tests. 0 failed.

cargo clippy -p vecspear-connectivity --all-targets --locked --offline -- -D warnings
  Finished, no warnings.

cargo fmt --all -- --check
  No diff in vecspear-connectivity: punch.rs and punch_security_v3.rs are
  formatted. The command exits 1 only for other agents' in-flight files
  (vecspear-identity/src/dpapi.rs at one check; vecspear-runtime and
  vecspear-transport at the final check).

cargo test --release -p vecspear-connectivity --lib --locked --offline -- --ignored --nocapture
  ok: 1 passed; numbers in section 8.
```

During work the identity crate was briefly uncompilable (`dpapi.rs`, another
agent's edit); the connectivity gates above were run after it compiled again.

## 10. V2 compatibility

The V2 wire format, parser, state machine and `punch(...)` API are unchanged.
`PunchError::TimedOut` keeps its exact shape; the new `class` field exists only
on `V3TimedOut`. V2 still reports zero for every V3-only counter. All
pre-existing connectivity tests pass unchanged, including the V2 security,
adversarial, reliability, malformed and path suites. V2 and V3 never parse each
other; a mixed pair times out with no fallback.

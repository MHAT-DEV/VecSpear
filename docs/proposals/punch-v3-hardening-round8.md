# Punch V3 hardening round 8: fair verification scheduling

- Status: complete for the punch-owned scope. One hardening change implemented and
  tested; the residual starvation and on-path risks are documented, not fixed.
- Date: 2026-12-23
- Scope owner: Agent C, Punch V3 security hardening
- Touched files: `crates/vecspear-connectivity/src/punch.rs`,
  `crates/vecspear-connectivity/tests/punch_security_v3.rs`, this document
- Related: `docs/proposals/punch-v3-authenticated.md` (round 7),
  `docs/proposals/punch-protocol-v2.md`, `docs/proposals/punch-adversarial.md`,
  `docs/proposals/punch-availability-round5.md`, ADR 0007, ADR 0014,
  `docs/security-model.md`

This round keeps the direct-only transport, the pre-bound shared UDP socket,
the V2 datagram format and the V3 109-byte authenticated datagram. No relay, no
fallback, no new dependency and no transport change were introduced. V2 remains
the default wire.

## 1. Method and limits

Read: `punch.rs` in full, `punch_security_v3.rs`, `punch_adversarial.rs`,
`punch-v3-authenticated.md` section 11, and the round-5 punch availability
proposal.

All tests are loopback UDP in one process; they prove local state-machine
behavior only, not NAT behavior. No two-device run, packet capture, coverage
fuzzing or CI run was performed. No git operation was performed.

Executed (exact results in section 9):

```text
cargo test -p vecspear-connectivity --locked --offline
cargo clippy -p vecspear-connectivity --all-targets --locked --offline -- -D warnings
cargo test --release -p vecspear-connectivity --lib --locked --offline -- --ignored --nocapture
```

## 2. The remaining issue

Round 7 gave every V3 datagram one shared verify budget of 32 per probe interval.
Any cookie-valid probe-shaped datagram passes the cheap checks and is classified
as answerable, so it consumes a verify slot before its signature is checked. A
cookie-aware attacker flooding probe-shaped garbage therefore kept the budget
empty, and a legitimate `ACK` or `DONE` arriving behind the flood was dropped
unverified. The budget bounded CPU, but it did not bound the attacker's ability
to delay completion.

## 3. Policy

### 3.1 Classes

A datagram is classified by the action the state machine would take after the
cheap checks (`PunchV3Run::classify`):

- **Probe class**: `KIND_PROBE` (`V3Action::AnswerProbe`). Always classifies.
- **Control class**: `KIND_ACK`, `KIND_DONE`, `KIND_DONE_ACK` that passed the
  kind-specific state checks (`WinAck`, `CountAck`, `CompleteDone`,
  `CompleteDoneAck`). Anything that fails those checks costs no verify at all,
  as before.

### 3.2 Allowances

`MAX_VERIFIES_PER_ROUND = 32` is unchanged. It is split into two independent
allowances that refill together:

| Allowance | Value | Meaning |
| --- | --- | --- |
| `PROBE_VERIFY_ALLOWANCE` | 16 | Only probe-class datagrams draw here. |
| `CONTROL_VERIFY_RESERVE` | 16 | Only control-class datagrams draw here. |

`PROBE_VERIFY_ALLOWANCE + CONTROL_VERIFY_RESERVE = MAX_VERIFIES_PER_ROUND`.
The split equals `MAX_CANDIDATES` (16) on each side: one received probe per
candidate and one ack per probe sent fit in one window, which is exactly the
capacity the shared budget was sized for in round 7.

Refill is lazy and time-anchored, exactly as before: the first datagram processed
at or after `next_refill` resets both allowances to their maxima and sets
`next_refill = now + probe_interval`. A long gap refills once, not once per
missed interval. There is no queue, no reordering and no priority preemption:
datagrams are handled in arrival order against the allowance of their class.

### 3.3 What the policy guarantees

- A probe flood can exhaust only the probe allowance. After at most one window
  it is capped at 16 verifies per interval, and the control reserve remains
  available for acks and completion.
- The control reserve is never lent to probes. Lending would let a flood drain
  it before the control datagram arrives.
- The total verify rate is unchanged: at most 32 per interval, so the documented
  lifetime bound `MAX_VERIFIES_PER_ROUND * (ceil(timeout / probe_interval) + 1)`
  still holds. (Round 7 wrote `32 * ceil(...) + 1`; the `+ 1` did not account for
  the initial allowance. The round-8 wording is the exact upper bound; the split
  changes neither.)
- Exhausting an allowance drops the datagram and counts it. It adds no wait and
  cannot extend the deadline.

### 3.4 Observability

`verify_budget_drops` remains the total number of datagrams dropped because
their class allowance was spent. One field was added:

- `control_budget_drops` (`PunchResult` and `PunchError::V3TimedOut`): the
  subset that were control-class. Non-zero means the reserve itself was
  exhausted, which needs a control-shaped flood that passes the state checks.
  It is always zero for V2.

A probe flood therefore shows as `verify_budget_drops > 0` with
`control_budget_drops == 0`: attack attempted, reserve held.

### 3.5 Tradeoffs

- Probe answering under a pure probe flood is capped at 16 per interval instead
  of 32. Normal operation needs at most one probe per candidate per interval
  (16), so it is unaffected; replayed or retransmitted probes beyond that are
  dropped.
- The control reserve is unused when no control traffic arrives. That idle
  capacity is the price of the guarantee; it is not borrowed back.
- A control-shaped flood that passes the state checks can still exhaust the
  reserve (section 5).

## 4. Attacker model

- **Cookie-aware, off-path.** Knows the shared cookie (the cookie is a filter,
  not a secret: it derives from two tickets) and can send UDP datagrams to the
  punch socket and receive replies at its own source address. It cannot read or
  modify traffic between the peers.
- **On-path.** Can read, drop, delay, duplicate and reorder every datagram. It
  can also learn the live invocation id and sequence numbers directly.

Signatures cover the 45-byte body (magic, cookie, kind, both invocation ids,
sequence) under `"VecSpear punch v3 packet" || 0x00`. They prove origin and
integrity; they cannot prove delivery.

## 5. Residual risks

- **Control-shaped starvation.** One answered probe teaches any cookie holder
  the punch invocation id (the ack carries it), and the punch's ack teaches its
  sequence. A cookie-aware attacker can therefore send `ACK`, `DONE` or
  `DONE_ACK` shapes that pass the state checks with garbage signatures and keep
  the 16-slot control reserve empty. The reserve raises the attacker's cost from
  "flood probes" to "flood control shapes with live state fields"; it does not
  eliminate the DoS. `control_budget_drops` makes it observable.
  `control_reserve_exhaustion_is_counted` demonstrates it.
- **Probe verify cost.** 16 verifies per interval cost about 16 x 52.7 us =
  0.84 ms of CPU per 20 ms window in release on this machine, bounded but real.
  Replaying one captured signed probe is answered at 1x per copy, as before.
- **Starvation tradeoff.** The split favors completion over probe answering.
  Under a probe flood, some genuine probes are dropped; a peer can still be
  completed through a single verified probe plus `DONE`.
- **On-path drop/delay.** An on-path attacker can always drop acks or `DONE`
  and force the ordinary bounded timeout. Signatures cannot prevent this.
  `on_path_ack_drop_is_a_bounded_timeout` proves the timeout is typed and
  bounded; `on_path_delay_still_completes_v3` proves delay alone does not break
  completion.
- **Kernel queues.** Receive-buffer exhaustion is unchanged; datagrams lost in
  the kernel are not counted by any punch counter.
- **No runtime wiring.** The runtime still calls `punch(...)`; `punch_v3` has no
  config gate or caller. The new counter is only visible through the punch API
  and `V3TimedOut`.

## 6. Tests

`crates/vecspear-connectivity/tests/punch_security_v3.rs`, 23 tests (8 added):

| # | Test | Proves |
| --- | --- | --- |
| 1 | `v3_packets_are_109_bytes_and_never_v2` | 109-byte wire; V3 never parses V2 and V2 never parses V3 |
| 2 | `malformed_lengths_are_rejected` | 45, 108 and 110-byte inputs are rejected |
| 3 | `modified_body_fields_are_rejected` | Any changed cookie, kind, invocation or sequence byte fails parse or verify |
| 4 | `signed_v3_exchange_completes_both_sides` | Honest V3/V3 completion |
| 5 | `duplicate_and_reordered_v3_packets_are_idempotent` | Duplicates and reordering change nothing |
| 6 | `one_sided_done_loss_completes_via_retransmission` | One-sided `DONE` loss recovers inside the drain |
| 7 | `forged_signature_cannot_win` | A perfect ack shape with a bad signature never wins or counts |
| 8 | `wrong_peer_identity_is_rejected` | A wrong peer key fails closed |
| 9 | `cross_invocation_replay_is_rejected` | A valid ack from a previous invocation is rejected before any verify |
| 10 | `done_from_a_source_that_never_probed_is_rejected` | `DONE` needs an answered source and sequence; zero verifies |
| 11 | `forged_probe_does_not_become_a_done_source` | A garbage-signed probe never enters the probe-source record |
| 12 | `reflected_v3_probe_is_not_answered` | Own-invocation reflection is ignored |
| 13 | `v3_without_a_peer_times_out` | Bounded typed timeout with zero completion counters |
| 14 | `dropping_the_punch_future_is_cancellation_safe` | Cancellation leaks no task and leaves the socket usable |
| 15 | `v2_still_works_and_a_v2_socket_cannot_satisfy_v3` | V2 unchanged; a V2 responder cannot satisfy V3 |
| 16 | `probe_flood_cannot_starve_a_valid_ack` | **New.** 128 forged probes queued before a genuine ack: ack wins, probe drops > 0, control drops 0, verifies within bound |
| 17 | `probe_flood_cannot_starve_a_valid_done` | **New.** Same flood before a genuine `DONE`: completion succeeds, reserve held |
| 18 | `control_reserve_exhaustion_is_counted` | **New.** Control-shaped garbage exhausts the reserve; `control_budget_drops > 0`, no state change |
| 19 | `amplification_ratios_are_bounded` | **New.** probe->ack is 1.0 and done->done-ack is 2.0, counted on the wire |
| 20 | `first_ack_starts_a_bounded_done_burst` | **New.** First ack->done is at most 6 copies and the drain is not skipped |
| 21 | `oversized_datagram_does_not_abort_v3` | **New.** A 4096-byte datagram on the receive path is discarded, not fatal |
| 22 | `on_path_delay_still_completes_v3` | **New.** Deterministic relay delaying every datagram: both sides complete |
| 23 | `on_path_ack_drop_is_a_bounded_timeout` | **New.** Relay dropping acks: typed bounded timeout, no false completion |

In `punch.rs` unit tests, `verify_budget_refills_once_per_interval` was updated
for the two-allowance API (same assertions per class, plus independence and the
once-per-interval refill), and `v3_garbage_signature_flood_stays_within_budget`
still asserts the total verify bound under a continuous probe flood.

No existing test assertion was weakened.

## 7. Amplification and retransmission bounds

Derived from code constants, asserted behaviorally by tests 19 and 20:

- probe -> ack: 1 ack per probe (1.0). `send_signed_once` for `AnswerProbe`.
- done -> done-ack: `BURST = 2` copies (2.0).
- first ack -> done: initial burst 2 plus retransmissions every interval while
  inside the three-interval drain (`ACK_DRAIN_INTERVALS = 3`), so at most
  `2 * 3 = 6` copies (6.0). Retransmission stops at the drain end; it never
  extends past the deadline.

These are structural ratios with equal packet sizes in both directions. They
are not new network measurements.

## 8. Measured numbers

Release mode, `cargo test --release -p vecspear-connectivity --lib --locked
--offline -- --ignored --nocapture`, Windows 11, loopback relay, 20 samples per
row. Each cell is p50 / p95 of that side's own future while both sides run
concurrently. All rows completed on both sides, 20/20.

| Version | Interval | Scenario | Side A p50/p95 | Side B p50/p95 |
| --- | --- | --- | --- | --- |
| V2 | 20 ms | clean | 577.4 / 660.4 us | 595.3 / 678.9 us |
| V2 | 20 ms | one-sided ack loss | 591.5 / 608.3 us | 533.5 / 544.9 us |
| V2 | 20 ms | first done burst lost | 535.6 / 564.0 us | 587.0 / 611.7 us |
| V2 | 100 ms | clean | 566.3 / 582.2 us | 584.9 / 600.4 us |
| V2 | 100 ms | one-sided ack loss | 586.3 / 606.0 us | 527.1 / 550.7 us |
| V2 | 100 ms | first done burst lost | 534.6 / 560.1 us | 589.5 / 608.8 us |
| V3 | 20 ms | clean | 1.3705 / 1.4263 ms | 1.4535 / 1.5083 ms |
| V3 | 20 ms | one-sided ack loss | 1.5295 / 1.5613 ms | 1.3740 / 1.4119 ms |
| V3 | 20 ms | first done burst lost | 1.3204 / 1.3877 ms | 1.4670 / 1.5315 ms |
| V3 | 100 ms | clean | 1.3523 / 1.3993 ms | 1.4303 / 1.4726 ms |
| V3 | 100 ms | one-sided ack loss | 1.5019 / 1.5431 ms | 1.3561 / 1.3909 ms |
| V3 | 100 ms | first done burst lost | 1.2856 / 1.3243 ms | 1.4236 / 1.4957 ms |

Ed25519 per packet, 1000 samples each, same run: sign 25.344 us, verify 52.706 us.
Packet size 45 (V2) vs 109 (V3), +64 bytes. V3 adds roughly 0.7-0.9 ms per side
on loopback, dominated by the extra sign/verify work, not by the fair-scheduling
change (which adds one match and one counter branch per datagram).

## 9. Verification results

```text
cargo test -p vecspear-connectivity --locked --offline
  ok: 70 lib tests passed (1 ignored benchmark), then every integration
  binary passed: 2, 36, 7, 18, 8, 9, 8, 10, 23, 15, 18 and 0 doc tests.
  0 failed.

cargo clippy -p vecspear-connectivity --all-targets --locked --offline -- -D warnings
  Finished, no warnings. (One intermediate run failed on an unrelated,
  concurrently edited file in vecspear-identity; it passed once that agent
  finished.)

cargo test --release -p vecspear-connectivity --lib --locked --offline -- --ignored --nocapture
  ok: 1 passed; numbers in section 8.
```

The V3 security suite was also repeated 10 times in a row: 23/23 passed every
run.

## 10. V2 compatibility

The V2 wire format, parser, state machine and `punch(...)` API are unchanged;
`PunchPacket`, `PACKET_LEN` and the V2 loop were not edited. `PunchResult` gained
`control_budget_drops`, set to 0 on the V2 path; V2 still reports zero for every
V3-only counter. All pre-existing connectivity tests pass unchanged, including
the V2 security, adversarial, reliability, malformed and path suites. V2 and V3
never parse each other (length and magic both differ); a mixed pair times out
with no fallback.

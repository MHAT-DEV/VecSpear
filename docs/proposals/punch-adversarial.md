# UDP punch early-exit heuristic: adversarial validation

- Status: historical. The ack-count heuristic analyzed here was removed by
  punch protocol v2 (`docs/proposals/punch-protocol-v2.md`, ADR 0014). The
  duplicated/stale-ack failure below is no longer reachable; the analysis is
  kept as the record of why the heuristic was replaced.
- Date: 2026-12-22
- Owner of the touched files: `crates/vecspear-connectivity/src/punch.rs`,
  `crates/vecspear-connectivity/tests/punch_adversarial.rs`, this document
- Related: ADR 0007, `docs/connectivity.md` section 4,
  `docs/proposals/punch-reliability.md`, `docs/proposals/punch-latency.md`

## 1. The proof

Every invocation of `punch` keeps four counters:

- `P = probes_sent`: probe datagrams successfully handed to the socket in
  this invocation.
- `acks_from_winner`: acks accepted from the first source that sent a valid
  ack (the winner). The winning ack sets it to 1; each later ack from the same
  source adds one.
- `probes_received`: valid probes received.
- `acks_received`: all valid acks, from any source.

The early exit fires in `note_ack` when `completion == EarlyExit` and:

```text
acks_from_winner >= probes_sent + ACK_BURST     (ACK_BURST = 2)
```

The soundness argument is: an honest peer sends one ack per probe copy it
receives, and `ACK_BURST` extra acks only after it has itself completed.
Without duplication, the number of acks from the peer is at most
`P + ACK_BURST`, and the bound `P` is only reached if every probe was
answered. Two acks beyond `P` therefore imply the peer's success burst, so
the peer has path proof and leaving cannot strand it.

The proof is one-sided but safe in that direction: the peer only sends its
burst after it has set its own winner.

## 2. Inflation vectors

`probes_sent` is a true bound on explainable acks only under an implicit
"no duplication, one invocation" assumption. Per vector:

| Vector | How `acks_from_winner` grows | Is `probes_sent` a true bound? | Consequence |
| --- | --- | --- | --- |
| Duplicated ack | The network delivers 2+ copies of one ack. With `P = 1`, three copies of one ack satisfy `1 + 2`. | No | Early exit before the peer's burst. The peer can strand until its deadline if our acks to it are also lost. |
| Duplicated probe | The peer receives 2+ copies of one probe and answers each, so acks can exceed `P` with no burst. | No | Same as duplicated ack. |
| Stale ack, queued | Acks left in the socket buffer by a previous punch invocation. `P` restarts at 0 for the new invocation, so a few stale acks satisfy the test. | No | A stale address can win and the proof can fire. |
| Stale ack, delayed in the network | An ack from an earlier invocation arrives after the new one started. Byte-identical to a fresh ack. | No | Same. Cannot be distinguished without an invocation id on the wire. |
| Wrong-source ack | Acks from any source other than the winner. | Yes for `acks_from_winner` (only the winner's source counts) | None to the proof. A spoofed source can still become the winner first; that is the accepted denial of service in ADR 0007. |
| Reordered acks | Acks arrive out of order. | Yes | Count is unchanged; only the drain deadline moves. |
| Reordered probes | Probes arrive out of order at the peer. | Yes | One ack per received probe is still bounded by `P`. |
| Delayed packets | Acks arrive later in the same invocation. | Yes | Only the quiet window moves; the deadline caps it. |
| Asymmetric completion | One side wins much earlier. | Yes | The winner's proof waits for the peer's burst or drains; both can complete. |
| Burst loss | The peer's `ACK_BURST` acks are dropped. | Yes (fewer acks) | No early exit; the bounded drain still completes the peer. |
| One-sided ack loss | Every ack in one direction is dropped for a while. | Yes (fewer acks) | No early exit on the stranded side; drain retransmissions recover it. |
| Permanent one-way loss | Every ack in one direction is always dropped. | Yes | Documented limitation: typed `TimedOut` on the stranded side. |
| Deadline / cancellation | Cancellation leaves queued datagrams for a later invocation. | No across invocations | Covered by the stale-ack row; the socket itself stays usable. |
| Socket closure | Peer port closes. | Yes (transient errors, no acks) | Typed `TimedOut`, bounded. |

### What a false positive actually costs

The winner is always the observed source of a valid ack. That ack proves the
peer received at least one of our probes and we received its ack, so the
address was reachable both ways at that moment. A false early exit does not
create a wrong identity: QUIC authenticates the peer afterwards. It skips the
drain, so a peer that has not completed may miss the acks that would let it
complete. Under permanent or unlucky one-way ack loss that is a typed timeout,
not an impersonation.

## 3. Harness and adversarial matrix

`tests/punch_adversarial.rs` adds a deterministic relay. A rule closure sees
the direction, the flag and a per-direction sequence number, and returns
`Forward`, `Drop`, `Duplicate(n)`, `Delay(d)`, `Hold` or `Release`. Tests
therefore drop, duplicate, delay or reorder exact datagrams. Ordering between
two sources uses a `oneshot` handshake, not a sleep.

| Scenario | Test | Result |
| --- | --- | --- |
| Duplicated acks reaching the threshold | `duplicated_acks_reach_the_early_exit_threshold` | **FAIL: proof can be faked** (characterized, bounded) |
| Reordered acks | `reordered_acks_still_complete_both_sides` | PASS |
| Reordered probes | `reordered_probes_still_complete_both_sides` | PASS |
| Stale queued acks | `stale_acks_cannot_fake_the_burst_proof` | PASS for the proof: one stale ack can win, but it pays the quiet drain |
| Stale delayed acks | Same mechanism as duplicated acks | **NOT COVERED: indistinguishable without an invocation id** |
| Wrong-source acks | `wrong_source_acks_do_not_inflate_the_winner` | PASS |
| Asymmetric completion | `asymmetric_completion_still_completes_both_sides` | PASS |
| Lost success burst | `lost_burst_still_completes_through_the_drain` | PASS |
| One-sided ack loss | `one_sided_ack_loss_recovers` | PASS |
| Delayed packets | `delayed_packets_still_complete_both_sides` | PASS |
| Permanent one-way loss | `permanent_one_way_ack_loss_is_a_typed_timeout` | PASS (documented limitation) |
| Deadline under a probe flood | `deadline_bounds_a_probe_flood` | PASS |
| Cancellation | `cancelled_punch_leaves_the_socket_usable` | PASS |
| Peer socket closure | `peer_socket_closure_is_a_typed_timeout` | PASS |

## 4. Decision

**The proof is kept.** One invocation-scoping rule was added:

- Datagrams queued before the first probe of an invocation are leftovers.
  Probes are still answered, but at most **one** queued ack is credited (as
  winner) and the rest are discarded. A queued ack therefore cannot advance
  the burst proof, because it is credited once with no probe of this
  invocation behind it.

This preserves the documented unprobed-source behavior for a single ack
(ADR 0007) while removing the deterministic stale-burst false positive. The
first punch leaves acks queued; the second credits one and then pays the
quiet drain.

A sound redesign of the proof itself was rejected because it is impossible
under the current wire format:

- Acks are 25 fixed bytes: magic, cookie, flag `1`. A duplicate of a genuine
  ack is byte-identical to a burst ack; there is no sequence, echo or
  invocation id to match them.
- Every count threshold that a genuine `ACK_BURST` can reach, duplicates can
  also reach. Raising `ACK_BURST` only raises the duplication factor needed.
- Requiring a probe from the peer as corroboration does not work: a peer that
  has completed stops probing while draining, so the signal is anti-correlated
  in the case that matters.
- A short confirmation window is just the quiet drain again.

The two sound alternatives are outside this task:

1. Remove the early exit. Clean punch returns to the quiet drain: about
   31 ms at a 20 ms interval and 110 ms at 100 ms. Rejected because the
   latency target is explicit.
2. Add a `done` flag or an ack echo. This changes `docs/protocol.md`, which is
   outside this agent's file ownership. Requested below.

## 5. Benchmarks

Release microbenchmark, 20 samples per cell, one loopback relay, 300 ms punch
timeout. Command:

```text
cargo test --release -p vecspear-connectivity --lib -- --ignored --nocapture
```

| Interval | Scenario | Mode | Both succeed | P50 | P95 |
| --- | --- | --- | --- | --- | --- |
| 20 ms | Clean | Immediate | 20/20 | 470.5 us | 527.4 us |
| 20 ms | Clean | Drain | 20/20 | 30.80 ms | 31.27 ms |
| 20 ms | Clean | Early exit | 20/20 | 719.1 us | 746.1 us |
| 20 ms | One-sided ack loss | Immediate | 0/20 | 313.95 ms | 315.14 ms |
| 20 ms | One-sided ack loss | Drain | 20/20 | 30.97 ms | 31.38 ms |
| 20 ms | One-sided ack loss | Early exit | 20/20 | 31.06 ms | 31.65 ms |
| 100 ms | Clean | Immediate | 20/20 | 533.5 us | 790.8 us |
| 100 ms | Clean | Drain | 20/20 | 109.91 ms | 110.45 ms |
| 100 ms | Clean | Early exit | 20/20 | 748.3 us | 793.0 us |
| 100 ms | One-sided ack loss | Immediate | 0/20 | 314.47 ms | 315.82 ms |
| 100 ms | One-sided ack loss | Drain | 20/20 | 109.44 ms | 110.94 ms |
| 100 ms | One-sided ack loss | Early exit | 20/20 | 109.58 ms | 110.57 ms |

## 6. Clean latency and one-sided recovery

Loopback establishment, 50 samples:

```text
cargo bench -p vecspear-runtime --bench loopback
establish: samples=50 p50=10.5ms p95=11.4ms p99=14.8ms max=14.8ms
```

- Clean punch P50: 0.72 ms at 20 ms, 0.75 ms at 100 ms (baseline 0.75 /
  0.78 ms). No regression.
- One-sided ack loss: 20/20 both sides succeeded at both intervals, matching
  the regression target.
- Establishment P50 10.5 ms matches the early-exit baseline (10.2-10.5 ms
  across runs); the 10.2 ms figure is within run-to-run noise.

## 7. Residual risks

- **Duplicated acks or probes can fake the proof.** Bounded: the winner is a
  path-proven source, the punch sends its burst before leaving, and QUIC
  authenticates. Under simultaneous one-way ack loss the peer can still time
  out. This cannot be removed without a wire signal.
- **Stale acks delayed in the network** are indistinguishable from duplicates.
  Only queued stale acks are scoped to the invocation.
- **One queued stale ack can still win** immediately. This is the pre-existing
  unprobed-source behavior accepted in ADR 0007; the runtime consumes a fresh
  socket per attempt, so it is only reachable by direct `punch` callers that
  reuse a socket.
- **A spoofed first ack** can still consume the attempt (accepted DoS).
- **A hostile peer** can send arbitrary acks; no count proof can stop that.
  Identity authentication is the gate.
- **Peer interval mismatch** and permanent one-way loss remain typed
  timeouts.
- All evidence is loopback. No NAT, CGNAT, firewall or interface-change claim
  is made.

## 8. Verification

```text
cargo test -p vecspear-connectivity -p vecspear-runtime
cargo clippy -p vecspear-connectivity -p vecspear-runtime --all-targets -- -D warnings
cargo test --release -p vecspear-connectivity --lib -- --ignored --nocapture
cargo bench -p vecspear-runtime --bench loopback
```

All pass. `cargo fmt --all -- --check` reports pre-existing diffs in
`crates/vecspear-runtime/src/lib.rs` and
`crates/vecspear-runtime/tests/lifecycle.rs`, which are outside this agent's
ownership; the files touched here are formatted.

## 9. Interface requests

- `docs/protocol.md` owner: consider a `done` flag value (ignored by old
  parsers) or an ack echo. It is the only way to make the proof sound and to
  let the late winner leave immediately.
- `docs/connectivity.md`, ADR 0007, `docs/testing.md` and
  `docs/security-model.md` owners: add the invocation-scoped ack credit and
  the adversarial matrix reference. The current text still says only that the
  proof assumes no duplication.
- No public signature, type, flag value or wire format changed.
  `PunchConfig` and `PunchResult` are unchanged.

## 10. Blockers

None for this change. Wire-level soundness is blocked by the fixed protocol
format, not by the punch state machine.

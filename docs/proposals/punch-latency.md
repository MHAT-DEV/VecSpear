# UDP punch latency: early exit on a proven peer burst

- Status: historical; the early-exit rule is superseded by
  `docs/proposals/punch-protocol-v2.md` and ADR 0014
- Date: 2026-12-22
- Owner of the touched files: `punch.rs`, `tests/punch_reliability.rs`, this
  document

## 1. Problem

The bounded post-success ack drain (`docs/proposals/punch-reliability.md`)
fixed one-sided ack loss, but it made every successful punch pay a quiet
interval before returning. The drain exists so a peer whose ack was lost can
complete on a retransmitted probe. The successful side waits one full probe
interval for silence because any shorter silence cannot be told apart from a
peer that is simply between two probes.

Measured regression on this host (Windows, release, before this change):

- loopback establishment, 50 samples: P50 125.8 ms, P95 128.3 ms. The
  pre-drain P50 was 10.3 ms.
- punch microbenchmark at a 20 ms interval, 20 samples per cell: clean path
  P50 31.1 ms / P95 31.7 ms; one-sided ack loss P50 31.2 ms / P95 31.6 ms with
  20/20 both-sides success. The old immediate completion was P50 0.79 ms on a
  clean path and 0/20 under one-sided ack loss.

Commands:

```text
cargo bench -p vecspear-runtime --bench loopback
cargo test --release -p vecspear-connectivity --lib bench_ack_drain_old_vs_new -- --ignored --nocapture
```

## 2. Where the time goes

After the first valid ack (`completed_at`), the drain computes:

```text
drain_end = completed_at + probe_interval * ACK_DRAIN_INTERVALS   // 3 intervals
quiet_end = last_datagram + probe_interval                        // 1 interval
wait_until = min(drain_end, quiet_end, deadline)
```

`last_datagram` is reset by every datagram, including the peer's own ack
burst, so the common clean-path exit is `quiet_end`: one whole interval after
the last packet. The drain cap and the deadline never bind first.

On a clean path both peers win in the first round, exchange their two-ack
bursts, and then have nothing left to send. The wait is pure silence.

Two more effects make the measured cost larger than the nominal interval:

- Windows timer granularity. A `tokio` timeout rounds up to the next
  platform timer tick, about 15.6 ms on this host (measured: a 1 ms sleep
  takes 15.5 ms, 20 ms takes 31.4 ms, 100 ms takes 110.3 ms). The 20 ms
  interval therefore measures 31 ms, and the 100 ms interval measures about
  110 ms.
- The loopback establishment benchmark then pays the QUIC handshake on top,
  which is where the remaining ~10 ms of the 125.8 ms come from.

The interval is not wasted work on a lossy path: it is exactly the window in
which a stranded peer retransmits a probe. Cutting it blindly trades
reliability for latency.

## 3. Alternatives evaluated

- **Shorter quiet window** (for example `probe_interval / 4`): rejected. A
  peer that has not completed probes once per interval, so a window shorter
  than the interval can end before its next probe. The one-sided-loss
  benchmark fails 0/20 with a window below the interval unless the burst
  happens to get through. The 15.6 ms timer granularity also floors any
  timeout-based tail at about 15 ms, so the loopback target could not be met
  even on a clean path.
- **Probe-triggered extension**: same race. Extension only helps after a
  probe arrives, which is exactly the datagram a too-short window may miss.
- **Completion handshake with a new flag value**: would be the most robust
  (a `done` packet is both a path proof and a completion notice), but
  `docs/protocol.md` fixes the flag values to 0 (probe) and 1 (ack). The
  mission forbids a wire change and this agent must not edit that document.
  Rejected for this change; see section 7.
- **Bigger ack burst with a short tail**: a larger burst improves the odds
  that the peer wins, but the sender still cannot tell whether it did, so the
  tail still needs a full interval to be safe. Increasing the burst alone
  does not remove the wait.
- **Chosen: end the drain on a provable peer burst.** The peer already
  retransmits its own success signal. Instead of guessing from silence,
  count acks and prove that the peer must have completed.

## 4. Decision

The peer sends exactly one ack per probe it receives, plus `ACK_BURST`
duplicate acks after it completes. The punch already counts successful probe
sends (`probes_sent`), so acks from the winner can only exceed that count by a
burst (or by duplicated datagrams):

```text
probes_sent + ACK_BURST <= acks_from_winner  =>  the peer completed
```

`note_ack` tracks `acks_from_winner` (set to 1 by the winning ack, then one
per ack from the same source) and applies that test only when the punch is
allowed to exit early. When it holds, the punch sends one more ack burst to
the winner so the peer's own drain can end the same way, then returns.

Properties:

- No new packet type or flag value. The wire format stays the fixed 25-byte
  magic + cookie + flag datagram, and both sides use only probe and ack.
- The proof is one-sided but sound: a peer only sends its burst after it has
  set its own winner, so when the proof holds the peer already has path
  proof. Exiting cannot strand it.
- `probes_sent` is a true upper bound on explainable acks. Every ack answers
  one probe, wherever it was sent (including a NAT-translated source), so the
  bound does not depend on the observed source matching an advertised
  candidate.
- The drain is unchanged as a fallback. If the peer never completes, if its
  burst is lost, or if the interval is long relative to the proof, the punch
  still drains for up to one quiet interval / three intervals / the deadline.
- The residual assumption is that UDP does not duplicate an ack twice.
  Duplicates are already possible in the existing model; the consequence of a
  false positive is bounded by the extra ack burst that is sent before
  leaving, and by QUIC authentication afterwards.

## 5. Benchmarks

Release microbenchmark, 20 samples per cell, one loopback relay. A 300 ms
punch timeout. "immediate" is the pre-drain behavior, "drain" is the previous
release, "early-exit" is this change. The relay drops every ack from one side
until it has delivered one ack to it, then two more (one-sided ack loss).

Command:

```text
cargo test --release -p vecspear-connectivity --lib bench_ack_drain_old_vs_new -- --ignored --nocapture
```

| Interval | Scenario | Mode | Both sides succeeded | P50 | P95 |
| --- | --- | --- | --- | --- | --- |
| 20 ms | Clean path | Immediate | 20/20 | 0.48 ms | 0.53 ms |
| 20 ms | Clean path | Drain | 20/20 | 31.18 ms | 31.42 ms |
| 20 ms | Clean path | Early-exit | 20/20 | 0.71 ms | 0.79 ms |
| 20 ms | One-sided loss | Immediate | 0/20 | 314.2 ms | 315.6 ms |
| 20 ms | One-sided loss | Drain | 20/20 | 31.15 ms | 31.61 ms |
| 20 ms | One-sided loss | Early-exit | 20/20 | 31.13 ms | 31.31 ms |
| 100 ms | Clean path | Immediate | 20/20 | 0.48 ms | 0.58 ms |
| 100 ms | Clean path | Drain | 20/20 | 109.8 ms | 110.9 ms |
| 100 ms | Clean path | Early-exit | 20/20 | 0.73 ms | 0.86 ms |
| 100 ms | One-sided loss | Immediate | 0/20 | 313.9 ms | 315.4 ms |
| 100 ms | One-sided loss | Drain | 20/20 | 109.1 ms | 110.6 ms |
| 100 ms | One-sided loss | Early-exit | 20/20 | 109.6 ms | 110.7 ms |

Loopback establishment after the change, 50 samples:

```text
establish: samples=50 p50=10.5ms p95=10.9ms p99=15.5ms max=15.5ms
```

The clean path is back at the immediate behavior (0.7 ms in the punch, 10.5 ms
including the QUIC handshake). One-sided ack loss stays 20/20: the late winner
still drains one quiet interval, which is the price of not being able to prove
the peer's burst with fewer acks than probes. That cell was never faster
before this change either.

## 6. Tests

Deterministic tests added:

- `note_ack_tracks_winner_and_peer_burst` and
  `peer_burst_proof_needs_a_full_burst_beyond_our_probes` (unit): boundary
  cases of the proof, no wall clock.
- `peer_success_burst_ends_the_drain` (integration): a 2 s probe interval and
  a 500 ms outer timeout. A peer answers one probe with the winning ack plus
  the success burst; the punch must return on the burst, not on the quiet
  interval.
- `a_partial_burst_does_not_end_the_drain` (integration): one extra ack is
  not a full burst, so the punch keeps waiting (observed with a 200 ms outer
  timeout against the same 2 s interval).

All existing punch, reliability, path, platform and runtime tests pass
unchanged.

## 7. Remaining limitations

- The late winner in a one-sided-loss run still pays one quiet interval,
  because it cannot prove the peer's burst from a small number of acks. A
  genuine completion flag would remove that too.
- A network that duplicates an ack twice could fake the proof. The punch
  sends an extra ack burst before leaving, and QUIC authentication still
  gates the session, so the failure mode is a delayed recovery, not a wrong
  peer.
- The drain is measured in *our* probe interval. A peer configured with a
  much longer interval can still probe too rarely to be covered.
- All evidence is loopback. No NAT, CGNAT, firewall or interface-change claim
  is made.

## 8. Compatibility and interface requests

- No public signature, type, flag value or wire format changed. `PunchConfig`
  keeps its three public fields.
- `docs/connectivity.md` section 4, ADR 0007's post-success paragraph and
  `docs/testing.md` still describe the drain as always paying one interval and
  quote the old benchmark numbers. They should be updated by their owners.
- A future `done` flag (ignored by old parsers) would let the late winner
  leave immediately too, but it needs `docs/protocol.md` to define it and is
  outside this task's no-wire-change scope.

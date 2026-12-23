# UDP punch reliability: bounded completion drain

- Status: implemented in `vecspear-connectivity` (Phase 1, direct-only)
- Date: 2026-12-22
- Owners of the touched files: `punch.rs`, `candidate.rs`,
  `tests/punch_reliability.rs`, this document
- Superseded in part by `docs/proposals/punch-latency.md` and then by
  `docs/proposals/punch-protocol-v2.md` / ADR 0014: the ack-count early exit is
  gone, replaced by an invocation-bound `DONE`/`DONE_ACK` handshake. The
  one-sided-loss results below remain the regression target; the drain-only
  clean-path numbers are historical.

## 1. Problem

Both peers probe every candidate each round and answer probes with acks. The
first valid ack completes that side. Completion is therefore one-sided: the
completed side stops reading and answering, while the peer may still be waiting
for its own ack.

`docs/proposals/platform-reliability.md` section 5 recorded the failure under
bidirectional loss:

```text
punch b: TimedOut { probes_sent: 162, probes_received: 3, acks_received: 0, send_errors: 0 }
```

The peer is not stranded because of NAT. It is stranded because the successful
side stopped acknowledging. Any fix must stay bounded, direct-only, and keep
the punched socket for the QUIC handoff.

## 2. Decision

Chosen: **bounded post-success ack drain plus a small duplicate ack burst.**

After the first valid ack:

1. Send `ACK_BURST = 2` extra acks to the winning source. That source just
   proved it can reach us, so this cannot be reflected to a spoofed address.
2. Keep the socket in the punch, answering probes (each answer retransmits the
   ack), but stop sending probes and never replace the winner.
3. Leave the drain at the first of:
   - one probe interval without receiving a datagram (the peer is quiet, so it
     most likely completed),
   - `ACK_DRAIN_INTERVALS = 3` probe intervals after success,
   - the original punch deadline.

The extra latency on a successful punch is therefore at most one probe
interval in the common case (the quiet check) and at most three under loss.
With the default 100 ms interval that is 100 ms typical and 300 ms worst case,
against a 5 s punch budget. The drain is skipped entirely on failure, so a
failed punch is never extended past its deadline.

Amplification is bounded: two extra 25-byte acks per successful punch, plus
one ack per probe received during the drain (the same 1:1 answer as before).
No queue and no retry list is added.

## 3. Alternatives evaluated

- **Coordinated probing**: the current loop is already symmetric and races all
  candidates every round; there is no coordinator to change. Any real
  two-phase completion needs a new flag or sequence number on the wire, which
  this change avoids.
- **Unbounded retransmission**: rejected. Probe retransmission is already the
  per-round repeat bounded by `max_probes_per_candidate`; the drain adds a
  time-bounded retransmission of acks only.
- **Ack-of-ack handshake**: would prove the peer received the ack, but needs a
  new wire flag and a wait for old peers to ignore it. Deferred; the QUIC
  handshake already proves the path later (proposal section 5, option 2), and
  that needs runtime/transport work outside this scope.
- **Document the limitation only**: kept as the fallback for the residual case
  (section 6), but it leaves a reproducible failure that a bounded drain fixes.

## 4. Candidate handling and diagnostics

No wire-format change.

- `normalize_targets` now fits each target to the local socket family:
  IPv4 is mapped up for an IPv6 socket, IPv4-mapped IPv6 is reduced for an IPv4
  socket, and a native IPv6 target on an IPv4 socket is dropped instead of
  failing a send every round. Fitting happens before deduplication, so the
  plain and mapped spellings of the same peer collapse to one target.
- The scope id of a native IPv6 target is preserved; a family conversion
  cannot carry one.
- `PunchError::NoCandidates` now says what was rejected. A list whose targets
  are all unusable for this socket now returns `NoCandidates` instead of a
  `TimedOut` full of send errors. This changes the typed failure kind, not the
  enum shape.

## 5. Tests

`crates/vecspear-connectivity/tests/punch_reliability.rs` (6 tests, repeated
5 times, all pass):

- asymmetric ack loss: every ack from one side is dropped until it succeeds,
  then two more; both sides complete through the drain;
- permanent one-way ack loss: one side completes, the peer gets a typed
  `TimedOut`, and the run stays inside the deadline (documented limitation);
- deterministic delay (every other datagram, 7 ms) plus probe loss (every
  fifth): both complete;
- duplicated acks: both complete and the first winner is unchanged;
- dead, duplicated and wrong-family candidates do not block a live one; an
  all-unusable list is `NoCandidates`;
- a late ack still completes within the deadline.

Existing punch tests in `punch.rs` and `tests/punch_paths.rs` pass unchanged.

## 6. Benchmark

Old (`Immediate`) and new (`Drain`) completion run through the same loopback
relay. The relay drops all acks from one side until it has delivered an ack to
it, then two more. 20 samples per cell, release mode:

```text
cargo test --release -p vecspear-connectivity --lib -- --ignored --nocapture
```

| Scenario | Mode | Both sides succeeded | P50 | P95 |
| --- | --- | --- | --- | --- |
| Clean path | Immediate (old) | 20/20 | 0.50 ms | 0.85 ms |
| Clean path | Drain (new) | 20/20 | 31.0 ms | 31.8 ms |
| One-sided ack loss | Immediate (old) | 0/20 | 313.7 ms (timeout) | 315.3 ms |
| One-sided ack loss | Drain (new) | 20/20 | 31.3 ms | 32.2 ms |

The benchmark uses a 20 ms probe interval, so the clean-path cost is the
one-interval quiet check. The old mode is a private completion variant; an
integration test only sees the public API, so the old-versus-new benchmark
lives in the `punch.rs` unit tests. The reliability scenarios themselves are
integration tests in `tests/punch_reliability.rs`.

## 7. Remaining limitations

- If one direction loses **every** ack for the whole punch, the stranded side
  cannot learn the path from punch packets alone. The drain is bounded and the
  result is a typed timeout. A later QUIC handshake could prove the path, but
  that is a runtime/transport change.
- The drain is measured in *our* probe interval. A peer configured with a much
  longer interval may probe too rarely to be covered; both runtime call sites
  use the same configuration.
- All evidence is loopback. No NAT, CGNAT, firewall or interface-change claim
  is made.
- The drain adds one probe interval to every successful punch. It is bounded
  and only on the success path.

## 8. Compatibility and interface requests

- No public signature, type or wire format changed. `PunchConfig` keeps its
  three public fields, so existing struct literals compile.
- Behavior changes to report: target family fitting can change the probed
  addresses, the returned `peer_addr` may be an IPv4-mapped IPv6 address on a
  dual-stack socket, and an all-wrong-family candidate list now yields
  `NoCandidates` instead of `TimedOut`.
- Requests for the owners of other files: update ADR 0007's "Known limitation"
  paragraph and `docs/connectivity.md` section 4 to describe the drain and the
  residual permanent one-way loss limitation.

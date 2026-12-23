# ADR 0040: Punch V3 keeps static target order

- Status: Accepted (Round 20)
- Date: 2026-12-23
- Related: ADR 0019 (Punch V3 authenticated), ADR 0034 (per-ACK attempt
  scheduling)

## Context

Per-ACK scheduling adapts Punch V2 inside one attempt. Punch V3 authenticates
every datagram with the device key and verifies it against the peer key from
the ticket. Round 19 measured only a static V3 baseline: p50 7636 us, 95th
percentile 7842 us, 60 probes, 8100 bytes, 0 timeouts over 20 loopback trials.

Round 20 asked whether authenticated ACK evidence can safely drive V3.

## Evidence

- In V3, probe, ACK, DONE and DONE_ACK datagrams reach state changes only after
  length, magic, cookie, kind, reflection and signature checks.
- Therefore an ACK- or probe-seen signal that is taken *after* verification is
  authenticated. A forged or replayed packet cannot reach it.
- V3 also has a bounded verification budget split between probe and control
  traffic, so adaptation must not add verifications or extend the deadline.
- No adaptive V3 implementation or repeated delayed/lossy/reordered comparison
  exists. The V2 improvement was measured in a specific delayed-ACK loopback
  model and does not transfer automatically.

## Decision

V3 keeps static target order. No scheduler is attached to the V3 run.

Reasons:

1. There is no measured evidence that adaptation improves V3 in the target
   scenarios, and the round prioritizes recovery qualification.
2. Adding an untested scheduling path would expand a security-sensitive
   authenticated loop without benchmark support.
3. Keeping V3 static preserves its packet format, signature semantics and
   verification budget exactly.

## Consequences

- V3 remains slower than an adaptive design could be on multi-target paths
  with dead candidates.
- A future round may add `punch_v3_with_scheduler` only with a repeated
  delayed/lossy/reordered benchmark, a proof that only post-verification
  evidence reaches the scheduler, and unchanged verification/probe bounds.
- The `PairScheduler` may still record V3 outcomes after the punch for later
  attempts, as it does today; that is outside the V3 packet loop.

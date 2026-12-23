# ADR 0034: Per-ACK evidence inside one punch attempt

Status: accepted (Round 17)
Date: 2026-12-23

## Context

ADR 0032 added a bounded `PairScheduler` that orders validated targets between
attempts. Inside one attempt the punch still probed every target once per round
with the same allowance, so live evidence could not change anything until the
attempt was over. A target that had already shown it could reach us got no
extra probe; a silent target kept its full budget.

The wire protocol and the completion handshake must not change. Scheduling is
evidence, never authentication.

## Decision

1. `PairScheduler::begin_attempt` returns a bounded `AttemptScheduler`. It
   tracks at most 16 unique targets, seeded by the long-lived scheduler score,
   with a fixed update budget of 512 evidence updates.
2. The attempt view keeps only per-target counters: probes sent, current
   allowance, consecutive unanswered rounds, whether a valid probe was seen,
   whether an ACK was accepted and round flags. It stores no payload, key or
   authentication result.
3. `punch_with_scheduler` (V2) uses the view to:
   - order targets by ACK, then probe-seen, then untouched, then still
     unanswered, then long-silent, with stable index tie-breaking;
   - send up to four extra probes per round to targets that showed inbound
     evidence and still have allowance;
   - after three unanswered rounds, reduce a silent target to a two-probe tail.
     It is never blacklisted inside the attempt, so a temporary outage can
     recover.
4. Every successful ACK is also recorded as a `PairOutcome::Success` in the
   long-lived scheduler. Timeout evidence stays local to the attempt and can
   only reduce its own allowance.
5. The static `max_probes_per_candidate` remains the hard per-target cap. The
   attempt view cannot add a target, change a packet, bypass ticket validation,
   or accept a completion without the existing invocation-bound handshake.
6. Punch V3 keeps its wire format and completion checks. Round 17 integrates
   the view into V2 only; V3 remains static and that gap is documented.
7. With no scheduler, `punch` is unchanged.

## Rejected alternatives

- **Reordering only.** ADR 0032's model test showed that order alone changes
  little when every target is probed each round.
- **Unbounded per-ACK state.** A target list and update budget are fixed.
- **Permanent demotion.** A temporary filter would hide a working path forever;
  the tail plus TTL/cooldown keeps recovery possible.
- **Treating an ACK as authentication.** The ACK only proves a punch path. QUIC
  and VecSpear identity authentication still decide whether a session exists.
- **Changing the punch format to carry scheduling hints.** It would break V2/V3
  compatibility for no traversal benefit.

## Consequences

- On loopback with a delayed-ACK responder, 30 trials per strategy: static 15.0
  probes on average, Round 16 ordering 15.0, per-ACK 11.0. Median punch time
  fell from about 156 ms to about 93 ms; all 30 trials succeeded in each
  strategy. This is loopback evidence, not NAT or field evidence.
- The full runtime benchmark (punch + QUIC + authentication) showed no probe
  difference when the live path answers immediately. Per-ACK adaptation is not
  claimed to improve a path that answers on the first probe.
- Scheduling overhead measured on this host: about 112 ns per Round 16 order
  call and about 629 ns per per-ACK attempted round for eight targets.
- A target that is temporarily filtered for more than three rounds can be
  reduced to its tail; the tail and later probe evidence allow recovery, but a
  very short attempt may still time out.

# ADR 0028: IPv6-first family planning and conservative adaptive punching

Status: accepted (Round 14)
Date: 2026-12-23

## Context

Round 13 produced typed NAT profiles and bounded connectivity metrics, but
nothing consumed them. Candidates can be IPv4 or IPv6, and the direct path must
stay relay-free. Adaptation must not turn an observation into a guarantee, and
it must not create unbounded retries or traffic.

## Decision

1. `vecspear-connectivity::strategy` is a pure decision function over bounded
   evidence: an optional NAT profile with its age, punch history by family and
   candidate-family availability.
2. Defaults are the previous behavior: 100 ms probe interval, 50 probes per
   candidate and IPv6 first when both families exist.
3. A profile is used only when fresh (`age <= max_profile_age`) and it has at
   least one measured behavior. Absent, stale, inconclusive, unsupported and
   failed profiles change nothing.
4. A fresh permissive profile (endpoint-independent mapping or filtering)
   shortens the interval to the configured floor. A fresh restrictive profile
   (address-and-port-dependent mapping or filtering) raises it to the ceiling
   and lowers the probe cap to the floor. Both remain inside explicit bounds.
5. Metrics can adjust within the same bounds: low punch success lengthens the
   interval and lowers probes; high success shortens the interval. IPv6 is
   demoted only after at least four IPv6 attempts with zero successes while
   IPv4 has successes.
6. `plan_families` returns at most two families. IPv6 is attempted first when
   available and preferred, with a bounded IPv6 attempt timeout before the
   IPv4 attempt. If only one family exists, no other family is invented.
7. `PeerManager` applies the decision to each attempt's `PunchConfig` and
   family order. The Punch V2/V3 wire format and completion evidence are
   unchanged.
8. A profile never authorizes a peer, bypasses ticket or QUIC authentication,
   or admits a candidate. It only adjusts ordering and cadence.

## Rejected alternatives

- **Treat a NAT mapping or filtering label as a reachability proof.** It is
  point-in-time evidence.
- **Claim address-and-port-dependent filtering after silent change tests.**
  Round 13 already reports those as inconclusive.
- **Wait indefinitely for IPv6.** The IPv6 attempt has a shorter bounded
  timeout.
- **Unbounded adaptive retries or probe counts.** Every value is clamped.
- **Port prediction or aggressive probing.** Not implemented.
- **Relay fallback when IPv6 fails.** The fallback is IPv4 direct or a typed
  failure.

## Consequences

- A profile changes cadence and family order; it does not change wire formats.
- Metrics can flip family preference, but only with a minimum sample and a
  recorded reason.
- Real-world benefit is unproven: loopback tests show the mechanism, not NAT
  traversal improvement.
- `PunchConfig` remains the bound owner; the strategy cannot exceed it after
  the manager clamps the interval to the punch timeout.

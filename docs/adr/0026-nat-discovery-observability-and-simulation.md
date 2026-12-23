# ADR 0026: NAT behavior discovery, bounded observability and a simulation plan

Status: accepted (Round 13)
Date: 2026-12-23

## Context

VecSpear had a STUN binding client and a mapping-behavior heuristic, but no
typed NAT profile, no filtering observation, no bounded connectivity metrics
and no reproducible network-scenario plan. Adaptive direct connectivity needs
evidence before it can change candidate ordering, punch timing or path policy.
The direct-first invariant also limits what evidence may be collected: no
payload, no relay and no hidden telemetry.

The development host is Windows. Linux network namespaces, nftables and tc are
not available here, and the offline registry blocks new dependencies.

## Decision

1. **NAT discovery is observation-only.** `vecspear-connectivity::nat` adds a
   `NatDiscoverer` with a typed `NatProfile`: mapping, filtering, optional
   binding lifetime, confidence, observation time and server-capability flags.
   Observations are `Known`, `Unknown`, `Inconclusive`, `Unsupported` or
   `Failed(NatProbeFailure)`.
2. **Mapping** is classified from several STUN binding observations. A
   behavior is claimed only when the observations distinguish it; a NAT pool or
   a missing test class yields inconclusive.
3. **Filtering** needs a server that advertises `OTHER-ADDRESS` and honors
   `CHANGE-REQUEST`. A server that ignores the request is reported as a
   capability gap. When every change test times out, the result is
   inconclusive, because a silent server and address-and-port-dependent
   filtering are indistinguishable. This is deliberately more conservative
   than an RFC 5780 classification.
4. **No integrity verification.** `MESSAGE-INTEGRITY` presence is reported as
   unverified. VecSpear has no STUN credentials and does not implement
   HMAC-SHA1; inventing one would violate the no-homemade-crypto rule.
5. **Bounds:** at most 8 configured servers, 16 logical tests, 3 attempts per
   test, one small request per attempt, a configured minimum request interval,
   a 10 s maximum request timeout and a TTL cache with at most 8 entries.
   Dropping the discovery future is cancellation-safe.
6. **No port prediction and no aggressive probing.** A profile is cached
   evidence with a TTL, never a connectivity guarantee, and it does not change
   punch behavior in this round.
7. **Observability is local-only and bounded.** `ConnectivityMetrics` keeps a
   configurable ring of typed events (16..4096), aggregate counters and
   windowed latency samples (16..2048). Snapshots expose P50/P95/P99 over the
   retained window, unconditional and conditional success statistics, and a
   CBOR encoding. Events carry address-family labels, never IP addresses,
   payload bytes or key material. The recorder performs no I/O and has no
   sender.
8. **Simulation is a manifest plus Linux scripts.** `scripts/net-sim/` holds
   scenarios and namespace tooling; a portable Rust test validates the manifest
   on every platform. Local masquerade topologies are approximations and are
   never reported as carrier CGNAT or real-world traversal evidence.

## Rejected alternatives

- **Treating a NAT profile as a reachability prediction or using it to gate a
  connection.** It is point-in-time evidence; the punch and QUIC authentication
  remain the authority.
- **Predicting external ports or spraying probes.** Unreliable and abusive.
- **Reporting address-and-port-dependent filtering after silent timeouts.**
  That would invent a result the observations cannot support.
- **Verifying `MESSAGE-INTEGRITY` with a hand-written HMAC-SHA1.** Forbidden.
- **Adding a telemetry exporter or writing snapshots automatically.** Hidden
  telemetry and unbounded retention are rejected; export is explicit.
- **Storing raw addresses in events for convenience.** They are identifying
  metadata; family and counters are enough for the roadmap.
- **Running the simulation matrix on Windows or claiming it ran.** The scripts
  are Linux-only and unexecuted here.
- **Adding new crates for simulation or metrics.** The offline registry blocks
  them; the existing workspace dependencies are sufficient.

## Consequences

- NAT discovery is usable as a library through `NatDiscoverer` and through
  `Node::discover_nat_profile`, but no candidate or punch decision consumes the
  profile yet.
- Filtering results depend on server support. Many public STUN servers will
  produce `Unsupported(other-address)` or `Unsupported(change-request)`, which
  is an honest result, not a bug.
- The profile contains no IP addresses. Callers that need per-server detail
  must retain it themselves.
- Observability percentiles describe the retained sample window; when the
  window wraps, older observations are represented only by the total count.
  Probe byte counters are a lower bound for punch datagrams and exclude QUIC.
- The Linux simulation matrix remains unexecuted until a Linux host is
  available. The portable test proves only that the plan is well-formed.
- `Node` now owns a recorder by default; `Node::bind_with_metrics` lets a caller
  supply one. `PeerSession` shares it, so path recovery events are recorded.

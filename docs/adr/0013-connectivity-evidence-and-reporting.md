# 13. Connectivity evidence and reporting policy

- Status: Accepted
- Date: 2026-12-22
- Deciders: VecSpear maintainers

## Context

Phase 1 needs real-device LAN, home-NAT and CGNAT evidence. Same-host loopback
and same-host LAN-interface runs exercise the code but say nothing about NAT,
firewall or cross-device behavior. A single success can be mistaken for a
traversal capability, and a bare success percentage hides the sample size, the
network class and the failure kinds.

The probe already emits JSONL with typed failures and timings. The remaining
question is what counts as evidence and how it may be reported.

## Decision

1. Every connectivity result is labeled with its network class (`lan`,
   `home-nat`, `cgnat`, `other`), role (dial or listen), device and OS labels,
   and the number of attempts.
2. Same-host results are labeled **same-host** (loopback or same-host
   LAN-interface address). They are never reported as NAT traversal.
3. A real-device claim requires two physical devices and raw JSONL from both
   roles. A number without its JSONL file is not evidence.
4. Success rates always carry the numerator, denominator and a Wilson 95%
   confidence interval. The `aggregate` tool reports counts; the interval is
   derived from them. A bare percentage is not allowed.
5. Percentiles are nearest-rank over successful attempt totals only, and are
   gated: P50 needs 5 samples, P95 needs 20, P99 needs 100. Below a gate the
   value is `n/a` with the required sample count.
6. Dial and listen results are reported separately. Network classes are never
   pooled. A LAN sample must not influence a CGNAT percentile.
7. A typed failure is a valid documented result. There is no relay fallback.
   The failure-kind distribution is reported with the sample size.
8. `nat` mapping-behavior labels are diagnostic only. They are never a
   reachability prediction and never a NAT-type classification.
9. Raw JSONL files and the aggregate report (text and JSON) are kept with the
   record: date, device models/OS, router/carrier, firewall profile, and
   anomalies.
10. Acceptance thresholds, if any, are stated before the run. The Phase 1
    default is that real-device evidence must be recorded, not that NAT
    traversal must succeed.

The `aggregate` binary (`cargo run -p vecspear-example-two-peers --bin
aggregate -- <file.jsonl...> [--json]`) enforces the grouping and the
percentile gates. It counts malformed lines and exits 1 if any exist. The
run procedures and examples are in `docs/proposals/field-tooling.md` and
`docs/connectivity.md` section 9.

## Alternatives considered

- **Report raw attempts only**: honest but hard to compare; the aggregate
  report adds grouping and gates without hiding failures.
- **One pooled success rate**: rejected; it mixes roles and network classes.
- **Treat a single success as traversal proof**: rejected; it cannot distinguish
  luck from a repeatable path.
- **Require a minimum success rate for Phase 1**: premature. The project has no
  real-device data yet, and a threshold without data would be arbitrary.

## Consequences

- Some network classes will be reported as failures. That is the intended
  outcome until evidence says otherwise.
- More attempts are needed for a meaningful P95 than for a P50.
- The operator-supplied network class is not machine-verifiable; the record
  must say who classified it and how.
- No result in this repository may claim NAT traversal until two-device JSONL
  exists.

## Verification

- `aggregate` groups by `(network_class, role)` and applies the P50/P95/P99
  gates (`examples/two-peers/src/bin/aggregate.rs`).
- `two-peers` records `network_class`, device, OS and deadlines in the `start`
  event, and per-attempt status, stage, messages, RTT and punch counters.
- `docs/connectivity.md` section 7 states which classes are verified, and
  section 9 defines the procedures.
- The current matrix has no real-device NAT result; all NAT rows are NOT RUN.

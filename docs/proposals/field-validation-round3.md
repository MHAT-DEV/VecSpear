# Field validation round 3: two-device hardening and operator checklist

Status: **proposal** (Phase 1 validation readiness). No physical-device, NAT or
CGNAT result is recorded here. No two-device run has been executed in this
environment. Every network-class row stays "not run" until raw JSONL from both
devices exists.

Scope: direct-only two-peer probe (`examples/two-peers`). No relay, no
store-and-forward, no Phase 2 work. This document audits and refines the
procedures in `docs/connectivity.md` section 9 and
`docs/proposals/field-validation-round2.md`; it does not replace the evidence
policy in ADR 0013.

Round 3 changes:

- The probe now labels every attempt with `punch_status` and
  `messages_status`, so a punch-only success and a connection with an
  incomplete exchange cannot be mistaken for an end-to-end success.
- `aggregate` now reports punch / connection / message counters, the end-to-end
  success rate with its Wilson 95% interval, device and OS labels from `start`
  events, and the raw JSONL files that fed each group.
- STUN name resolution failures are diagnostics instead of aborting the run.
- The field-report template has an explicit result-classification table, a
  status key and a "what not to claim" section.
- The Wilson formula and the percentile gates are validated against reference
  values (section 4).

## 1. Procedure audit

Checked against the current CLI (`two-peers --help`, `aggregate --help`) and by
running the variants that work on one host:

| Check | Result |
| --- | --- |
| Every flag used in the section 9 commands exists (`--role`, `--network-class`, `--device`, `--os`, `--dir`, `--peer-ticket`, `--peer-ticket-stdin`, `--bind`, `--advertise`, `--stun`, `--attempts`, `--messages`, `--wait-secs`, `--punch-secs`, `--connect-secs`, `--handshake-secs`, `--json`, `--json-out`) | PASS |
| Ticket exchange through `--dir` (two processes, IPv4 loopback) | PASS: `cargo test -p vecspear-example-two-peers`, 3 attempts |
| Ticket exchange through `--dir` (two processes, IPv6 `::1`) | PASS: 2 attempts, both roles exit 0, matching direct addresses |
| Ticket exchange through `--peer-ticket-stdin` (two processes, IPv4 loopback) | PASS: 1 attempt, both roles exit 0 |
| `--json-out` is written without `--json` and equals stdout JSONL | PASS: asserted by `tests/two_process.rs` |
| Deadline flags are recorded in `start.deadlines_secs`; zero is rejected; `--wait-secs` bounds the stdin ticket read | PASS: two-process test asserts 10/10/10; CLI validates zero; stdin timeout covered by `tests/failure_records.rs` |
| Default ticket TTL is 10 minutes | PASS: `NodeConfig` default 600 s (`crates/vecspear-runtime`) |
| IPv6 link-local is rejected by the ticket policy (no scope id) | PASS: candidate policy; documented as a tooling error |
| `aggregate` groups by `(network_class, role)`, gates percentiles, counts malformed lines and exits 1 | PASS: unit and CLI tests |
| Two-device LAN / home NAT / CGNAT | **NOT RUN**: one host, no second device, no independent NAT |

Both loopback runs used `--network-class other` with device `same-host`; they are
same-host evidence only and are not NAT results.

Audit findings fixed in this round:

1. **STUN resolution was fatal.** `resolve_stun` returned an error for a bad
   host name, before any `start` event, although the docs say a STUN failure is
   a diagnostic. It now skips the bad server and emits a `diagnostic` event; the
   run continues with the remaining servers and host candidates.
2. **Punch, connection and message success were conflated.** A `quic` or
   `auth` failure after a successful punch had no punch label, and a message
   failure was counted as a plain group failure. Both are now classified.
3. **Group reports lacked provenance and device metadata.** `aggregate` now
   carries `files`, `devices` and `os` per group.
4. **The Wilson interval was documented but not computed or tested.** It is now
   computed by `aggregate` and checked against reference values.
5. **Pre-session failures left no attempt record.** A bind, ticket exchange,
   ticket decode or ticket verify failure returned before the attempt event,
   so `aggregate` reported `not_run` for a run that had failed. The probe now
   emits the missing failure record (with `punch_status=not_attempted`), and
   `tests/failure_records.rs` proves the group becomes `failed`.
6. **`--wait-secs` did not bound stdin.** The peer-ticket read could block
   forever. It is now bounded by `--wait-secs` and recorded as a
   `ticket_exchange` failure; the same test file covers the timeout while the
   stdin pipe stays open.

## 2. Result classification

Each attempt has three independent layers:

| Layer | Field | Values | Meaning |
| --- | --- | --- | --- |
| Punch | `punch_status` | `succeeded` | An ack was received; a UDP path was observed. |
| | | `failed` | Punch timed out or errored. |
| | | `not_attempted` | Setup failed before probing (ticket/config/no candidates). |
| | | `unknown` | The record cannot say (for example a self-connection). |
| Connection | `connection_status` | `direct_established` | QUIC connected and the VecSpear session authenticated. |
| | | `not_established` | Punch or a later stage failed. |
| Messages | `messages_status` | `complete` | Every message was sent and received. |
| | | `incomplete` | The session was established but the exchange failed. |
| | | `not_attempted` | No session. |

The group `status` in `aggregate` is end-to-end:

- `not_run`: zero attempt records (a `start` event alone is enough to show it).
- `failed`: attempts exist, but no end-to-end success.
- `partial`: both end-to-end successes and failures.
- `succeeded`: every attempt completed the bidirectional exchange.

`status=failed` is not the same as "punch failed". Read the counters:

- `punch_successes` / text `punch_ok`: ack received.
- `connection_successes` / text `conn_ok`: QUIC + authenticated session.
- `message_successes` / text `msg_ok`: all messages sent and received.
- `punch_only_successes` / text `punch_only`: punch succeeded, connection did
  not.
- `messages_incomplete` / text `msg_incomplete`: connection succeeded, exchange
  did not.

Older JSONL without the new fields is inferred conservatively: a success is a
punch and message success, a `quic`/`auth`/`message` stage failure is
post-punch, a punch timeout/error is a punch failure, and anything else stays
unknown. Unknown is never counted as either a punch success or a punch failure.

## 3. Evidence a report must carry

Per network class and date, from `examples/two-peers/field-report-template.md`:

- Network class and who classified it, with the evidence (router page,
  traceroute, carrier statement). The class is operator-supplied and not
  machine-verifiable.
- Router or carrier / APN, WAN address type, NAT mapping/filtering
  classification (tool and version, or `unknown`), firewall profiles and STUN
  servers.
- Device and OS labels for both sides, and which side listened.
- Revision identification (date, artifact hash, `Cargo.lock` hash) because this
  workspace is not a git repository.
- Attempts, successes, failures, status and failure kinds per role, plus the
  per-role rate with its Wilson interval and the aggregator warnings.
- Punch / connection / message counts, punch-only successes and incomplete
  message exchanges.
- `nat` mapping behavior per side, marked diagnostic only.
- Raw JSONL file names, aggregate text and JSON. In the JSON report each group
  lists its `files`; those paths are the raw evidence references.
- Anomalies (STUN failures, firewall prompts, clock skew) and an explicit
  "not measured" list.

## 4. Wilson interval and percentile gates

Wilson score interval for `k` successes in `n` attempts, 95% (`z = 1.96`,
`p = k/n`), as in round 2 section 6:

```text
center    = (p + z^2/(2n)) / (1 + z^2/n)
halfwidth = z/(1 + z^2/n) * sqrt(p(1-p)/n + z^2/(4n^2))
interval  = [center - halfwidth, center + halfwidth] clamped to [0, 1]
```

Reference values asserted by `wilson_interval_matches_reference_values` in
`examples/two-peers/src/bin/aggregate.rs`:

| k/n | Wilson 95% interval | Width |
| --- | --- | --- |
| 0/10 | 0.0000 .. 0.2775 | 0.2775 |
| 3/10 | 0.1078 .. 0.6032 | 0.4954 |
| 30/100 | 0.2189 .. 0.3959 | 0.1769 |
| 10/10 | 0.7225 .. 1.0000 | 0.2775 |

The 3/10 interval is wider than 30/100, which is why the sample size is never
optional. Report `k/n = rate (95% CI low..high)`. The rate is end-to-end
(message) success; derive a connection-level or punch-level rate from the
counters if needed, and say which level it is.

Percentiles are nearest-rank over successful attempt totals only, per group:

| Statistic | Minimum successful samples |
| --- | --- |
| P50 | 5 |
| P95 | 20 |
| P99 | 100 |

The constants are shared by the JSON `percentile_gates` block and the gating
tests: 4/5, 19/20 and 99/100 are gated, 5/20/100 are not. Below a gate the value
is `null` with a `pNN_reason`, and the group warns. The probe's own `summary`
marks percentiles reliable at 5 samples; P95/P99 there are informational until
the aggregator gates them.

## 5. Operator checklist for two physical devices

Preflight:

- [ ] Same source snapshot on both devices; record date, artifact hash and
      `Cargo.lock` hash (no git commit exists).
- [ ] `cargo build --release -p vecspear-example-two-peers` on both.
- [ ] Record device models, OS versions, router/carrier, firewall profile, STUN
      servers, and who classified the network class and how.
- [ ] Clock roughly in sync; tickets expire after 10 minutes.
- [ ] Separate output directories per class (`runs\lan`, `runs\home-nat`,
      `runs\cgnat`); never pool them.

Firewall:

- [ ] Allow the binary inbound UDP on the active profile (Private for LAN;
      Private/Public on a hotspot). Do not disable the firewall.
- [ ] IPv6 runs: allow UDP for the binary in the OS firewall (`ip6tables`, `pf`
      or Windows Defender Firewall). Use a global or ULA address; link-local is
      rejected.
- [ ] No router port forwarding for punch scenarios; it changes the class.
      Record any exception.

Ticket exchange:

- [ ] One attempt per invocation on two devices (`--peer-ticket-stdin`); a
      ticket is single-use. `--dir` is for same-host/shared-filesystem runs.
- [ ] Both sides print `TICKET <text>`; paste the peer ticket intact and press
      Enter.
- [ ] Always pass `--json-out <file>`; add `--json` only if JSON on stdout is
      also wanted.

Run:

- [ ] Commands from `docs/connectivity.md` 9.1 (LAN IPv4), 9.1 IPv6 variant
      (global/ULA), 9.2 (home NAT) or 9.3 (CGNAT).
- [ ] `--wait-secs` is the ticket wait; `--punch-secs`, `--connect-secs` and
      `--handshake-secs` bound their phases.
- [ ] Classify each attempt: punch, connection, messages. Record a typed
      failure as the result; there is no relay fallback.
- [ ] At least 10 attempts per class pair (20 before quoting a rate); swap
      roles on half the runs.

Aggregation:

- [ ] `aggregate` over one class at a time; keep the text and JSON output.
- [ ] Check `malformed=0` and exit code 0; investigate any malformed line.
- [ ] Read `status`, `conclusion_allowed`, `warnings`, `punch_ok`, `conn_ok`,
      `msg_ok`, `punch_only`, `msg_incomplete`, `rate`, `ci95` and `files`.

Report:

- [ ] Copy the template for the class and date; fill the classification table
      and the status key.
- [ ] Attach raw JSONL, aggregate text and JSON, and the exact commands.
- [ ] State the allowed claim in one line and list what was not measured.

## 6. What not to claim

- No NAT or CGNAT traversal claim from a same-host, loopback or single-device
  run. Same-host LAN-interface runs are labeled same-host, never NAT.
- No bare percentage: always `k/n` with the Wilson 95% interval.
- No P95 below 20 successes, no P99 below 100, no P50 below 5.
- No NAT type from the `nat` mapping-behavior label; it is diagnostic only.
- No pooled dial/listen or LAN/home-NAT/CGNAT numbers.
- No connection success reported as a completed message exchange, and no
  punch-only success reported as a connection.
- No relay fallback and no "works through any NAT" claim.

## 7. Limits

- This round adds tooling and procedures, not connectivity evidence.
- The network class is operator-supplied; the tool cannot verify it.
- A punch-only success proves an observed UDP path, not that QUIC/auth can use
  it.
- IPv6 link-local stays unsupported until tickets carry a scope id.
- Phase 2 has not started.

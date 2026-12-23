# DX and diagnostic tooling, round 3

- Status: implemented (tooling and tests only; no device or NAT evidence)
- Date: 2026-12-22
- Scope: `examples/two-peers` (probe + `aggregate`), field JSONL, operator docs
- Related: ADR 0013, ADR 0014, `docs/proposals/punch-protocol-v2.md`,
  `docs/proposals/field-tooling.md`, `docs/connectivity.md` section 9,
  `docs/guides/troubleshooting.md`

## 1. Problem

Round-2 tooling recorded a typed failure and separate punch / connection /
message counters, but an operator still had to infer three things from prose:

- which phase failed (punch, QUIC, authentication or messaging),
- whether a partial success (punch only, or authenticated but not messaged)
  was being read as a complete success,
- whether a retry could plausibly help.

Punch V2 also added completion evidence (`done` / `done-ack`) that was not in
the JSONL at all: only the V1-era probe/ack counters were emitted.

## 2. What changed

All changes are additive. The schema string stays `vecspear.netprobe/1`:
existing consumers keep working because every old event and field name is
unchanged.

### 2.1 Probe events

`start` adds:

| Field | Meaning |
| --- | --- |
| `tool_version` | `two-peers` package version. |
| `punch_protocol` | `"v2"` (the punch magic is the version). |
| `punch_packet_bytes` | `45`. |
| `phase_names` | `["discovery","stun","punch","quic","auth","messages"]` in pipeline order. |

Every `attempt` adds `attempt_id` (`"<role>-<attempt>"`, for example
`dial-0`). It is not a secret and not an invocation id: Punch V2 invocation
ids are never logged.

Every `attempt` also adds `phases`, an object keyed by the six phase names.
Each value has at least `status`; the status vocabulary is:

| Status | Meaning |
| --- | --- |
| `succeeded` | The phase completed. |
| `failed` | The phase was reached and failed. |
| `partial` | Some evidence succeeded and some failed (for example one STUN server answered and one did not). |
| `not_attempted` | The pipeline stopped before this phase. |
| `not_configured` | The phase was not requested (no STUN server). |
| `unknown` | No evidence either way. |

Phase evidence:

- `discovery`: `host_candidates`, `server_reflexive_candidates`.
- `stun`: `servers_configured`, `observations`, `failures`.
- `punch`: `protocol`, `packet_bytes`, `completion_evidence`; on a failure
  also `deadline_secs` and `failure_kind`.
- `quic`, `auth`: `elapsed_ms` on success; `deadline_secs` and `failure_kind`
  on failure.
- `messages`: `sent`, `received`; `detail` on failure.

The `punch` object (success and timeout) now carries the V2 counters and the
protocol identity:

```json
"punch":{"protocol":"v2","packet_bytes":45,
         "probes_sent":3,"probes_received":2,"acks_received":2,
         "done_sent":2,"done_received":1,"done_acks_received":1,
         "send_errors":0,"completion_evidence":"done_ack",
         "elapsed_ms":1,"peer_addr":"127.0.0.1:50000"}
```

`completion_evidence` is the strongest signal in the counters:
`done_ack` > `done` > `ack` > `none`. `ack` proves only a probe/ack round
trip; `done` proves the peer asked this side to complete; `done_ack` proves the
peer accepted this side's completion.

Failure `attempt` records add `explanation`:

```json
"explanation":{"phase":"punch",
               "meaning":"no Punch V2 completion before the deadline: ...",
               "retry":{"verdict":"may_help","reason":"..."}}
```

`retry.verdict` is `helps`, `may_help`, `does_not_help` or `unknown`.

### 2.2 Aggregate report

`aggregate` keeps every existing field and adds, per group:

| Field | Meaning |
| --- | --- |
| `complete_successes` | Attempts with `outcome=success` and a complete message exchange. |
| `inconsistent_successes` | Attempts claiming success without a complete message exchange. |
| `attempt_classes` | Counts of `complete`, `authenticated_only`, `punch_only`, `punch_failed`, `unclassified`. |
| `punch_v2_attempts` | Attempts whose `punch.protocol` is `v2`. |
| `punch_done_sent` / `punch_done_received` / `punch_done_acks_received` | Sums of the V2 completion counters. |
| `punch_completion` | Counts of each `completion_evidence` value. |

Classification is per attempt:

- `complete`: QUIC + authenticated session + completed bidirectional messages.
- `authenticated_only`: session established, message exchange incomplete.
- `punch_only`: punch succeeded, no authenticated connection.
- `punch_failed`: punch was attempted and failed.
- `unclassified`: no punch evidence (for example a ticket failure).

Two rules close the partial-as-complete gap:

1. `status` is `partial` when any success lacks a complete message exchange,
   even if every attempt's `outcome` says `success`.
2. `conclusion_allowed` requires at least five **complete** successes, not
   five outcome successes.

The text report appends `complete_ok=`, `classes=`, `v2=`, `done=sent/recv/acks`
and `evidence=` after the existing counters; the prefix is unchanged.

## 3. Operator experience

- `two-peers --version` and `--help` work.
- Human output keeps the `LOCAL`, `TICKET`, `CONNECTED`, `RECV` and `OK` lines;
  `CONNECTED` includes the V2 completion counters and a `SUMMARY` line follows
  the run.
- A failed attempt prints its phase, failure kind, detail and retry verdict to
  stderr. JSONL consumers are unaffected.
- `docs/guides/troubleshooting.md` maps each failure kind to a phase, a
  meaning and a retry verdict.

## 4. Tests

Deterministic coverage, all in `examples/two-peers`:

- `tests/two_process.rs`: a real two-process loopback success asserts
  `attempt_id`, every phase `succeeded` (STUN `not_configured`), Punch V2
  protocol/packet size/counters and non-`none` completion evidence.
- `tests/punch_timeout.rs`: a valid ticket from a listener that has exited.
  The dialer records `punch_timeout` with `phases.punch.status=failed`,
  later phases `not_attempted`, V2 counters (`acks_received=0`,
  `completion_evidence=none`) and `retry.verdict=may_help`; `aggregate`
  reports `status=failed`, `punch_ok=0` and `classes={punch_failed:1}`.
- `aggregate` unit tests: punch-only, authenticated-only and complete records
  classify differently; a punch failure is not a punch-only success; five
  claimed successes with incomplete messages do not pass the conclusion gate.
- `two-peers` unit tests: phase traces keep partial successes apart, and the
  explanation phase/verdict mapping is total over the documented failure kinds.

These are loopback scenarios. They prove the tooling and classification, not
NAT traversal, real-device behavior or field success rates.

## 5. Compatibility window

The schema string does not change. Old JSONL files (without `phases`,
`attempt_id`, V2 counters or `explanation`) remain valid input for
`aggregate`: missing fields fall back to the documented conservative
inference in `attempt_connection_established`,
`attempt_messages_complete` and `attempt_punch_succeeded`. New files fed to
an old `aggregate` keep working because it ignores unknown fields.

Rollback is deleting the additive fields in the probe and report; no stored
data is migrated or rewritten.

## 6. Verification

Run on Windows in this workspace on 2026-12-22:

```text
cargo fmt --all
  exit 0, no output

cargo clippy -p vecspear-example-two-peers --all-targets -- -D warnings
  Finished `dev` profile; no warnings

cargo test -p vecspear-example-two-peers
  36 passed; 0 failed
  (aggregate unit 24, two-peers unit 5, aggregate_cli 3, failure_records 2,
   punch_timeout 1, two_process 1)
```

These runs are loopback and synthetic-input runs on one host. They are not
real-device, NAT, CGNAT, CI or fuzzing evidence.

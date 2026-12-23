# Release readiness round 2: CI, field tooling and locked verification

Date: 2026-12-22
Status: **proposal/audit.** No deployment, publication, license choice, Git
initialization or destructive Git operation was performed. No two-device,
NAT or CGNAT result is recorded here.

Scope: `.github/workflows/ci.yml`, `examples/two-peers/**`, `docs/release/**`,
`docs/connectivity.md` section 9 and `examples/two-peers/field-report-template.md`.
The workspace is shared with concurrent agents; counts below are what this
round observed, not a frozen baseline.

## 1. Summary

- **CI audit:** the 3-OS gate job is sound (read-only permissions, `--locked`,
  caching, timeout, portable cargo-only steps). Added a documentation job
  (`cargo doc --workspace --no-deps --locked` with `RUSTDOCFLAGS=-D warnings`)
  and `--no-fail-fast` on tests. Actions remain tag-pinned (owner decision).
- **Locked verification:** `cargo metadata --locked --offline` reports 165
  packages, 7 workspace members and 165 resolve nodes. `cargo test --workspace
  --locked --offline --quiet` exits 0 with 323 passed, 0 failed, 1 ignored.
  Locked offline clippy and `cargo doc` also exit 0.
- **Field tools:** three aggregation defects fixed (message completion
  overridden by equal counts, legacy message-stage records not inferred as
  connected, duplicate input files double-counted), plus one classification
  gap (`self_connection` and replay rejections reported as an unknown stage).
  Regression tests added; the example suite is 29 tests.
- **Procedures:** section 9 now covers metadata, firewall expectations, ticket
  exchange, a deadline table, role swapping, an explicit "not measured" list
  and aggregate exit codes. The report template gained a run-configuration
  table and stricter claim rules.
- **Not done:** CI has never executed; no real-device LAN/NAT/CGNAT run; no fuzz
  smoke run; no license decision.

## 2. CI audit (`.github/workflows/ci.yml`)

| Check | State | Note |
| --- | --- | --- |
| Triggers | push to `main`, pull request, manual | unchanged |
| Permissions | `contents: read` only | read-only; no secrets |
| Concurrency | per workflow/ref, cancel in progress | unchanged |
| Matrix | Ubuntu, Windows, macOS; `fail-fast: false` | unchanged |
| Timeout | 30 min on gates and docs | bounds hangs |
| `--locked` | clippy and test | `fmt` resolves no dependencies |
| Checkout | `persist-credentials: false` | no later git step needs the token |
| Caching | `Swatinem/rust-cache@v2` per OS | unchanged |
| Shell portability | plain `cargo` commands only | works in bash and pwsh |
| Toolchain record | `rustc -Vv`, `cargo -V` | unchanged |
| Documentation check | **added** | docs job, `-D warnings` |
| Test diagnostics | **added** `--no-fail-fast` | every failing binary is shown |
| Action pinning | mutable tags | needs network to resolve SHAs; owner decision |

The workflow has still never run: this workspace is not a Git repository and
has no remote. Linux and macOS behavior remains unmeasured.

## 3. Locked dependency and test evidence

Run on Windows 11, x86_64-pc-windows-msvc, warm Cargo cache:

| Command | Result |
| --- | --- |
| `cargo metadata --locked --offline --format-version 1` | exit 0; 165 packages, 7 members, 165 resolve nodes |
| `cargo check --workspace --all-targets --locked --offline` | exit 0 (warm) |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | exit 0 |
| `cargo fmt --all -- --check` | example package exit 0; workspace red at close on concurrent agents' unformatted `crates/` files |
| `cargo test --workspace --locked --offline --quiet` | exit 0; 36 binaries, 323 passed, 0 failed, 1 ignored |
| `cargo doc --workspace --no-deps --locked --offline` with `RUSTDOCFLAGS=-D warnings` | exit 0 |
| `cargo test -p vecspear-example-two-peers --locked --offline` | exit 0; 29 passed |

The workspace baseline at this round's start was 272 passed; concurrent agents
added tests while this round added two, so 323 is a point-in-time count. The
ignored test is the punch ack-drain benchmark. Re-run the command for the
current count.

## 4. Field tool audit

### Fixed

1. **Message completion was inferred from counts.** `attempt_messages_complete`
   returned true when `messages.sent == messages.received > 0`, even if
   `messages_status` was `incomplete`. An exchange that sends one message each
   way and then fails would have been counted as `msg_ok`. The explicit status
   is now authoritative; the outcome is used only when the field is absent
   (older records). Counts alone never prove completion.
   Regression test: `equal_message_counts_do_not_override_incomplete_status`.
2. **Pre-punch ticket errors had an unknown stage.** `self_connection` (from
   ticket verification) was classified as stage `other` with
   `punch_status=unknown`, and a replay rejection fell through the same way.
   They are now stage `ticket` with `punch_status=not_attempted`
   (`self_connection`, `replay_rejected`), and `NodeError::BadConfig` maps to
   `config`. The unit test asserts the new mapping.
3. **Legacy message-stage records looked punch-only.** A failure at stage
   `message` necessarily happens after the session exists, but without a
   `connection_status` field it was counted as no connection: `punch_only`
   was inflated and `msg_incomplete` undercounted. Records without the field
   now infer connection from the stage; an explicit status still wins.
4. **P95/P99 warnings used the wrong denominator.** They compared the success
   count with the sample gate while the percentile itself is gated on latency
   samples, so a success without a total could be warned about incorrectly.
   The warnings now use the latency sample count.
5. **Duplicate input files were double-counted.** Passing the same JSONL twice
   silently doubled the denominator. `aggregate` now canonicalizes each path
   and rejects duplicates with exit 1; the CLI test covers it.

### Audited, no defect found

- Wilson 95% interval: formula matches the reference values (0/10, 3/10,
  30/100, 10/10) and the interval narrows with sample size.
- Nearest-rank percentiles over successful attempt totals, with P50/P95/P99
  gates at 5/20/100 samples, applied per `(network_class, role)` group.
- Punch, QUIC connection and bidirectional message successes are separate
  counters; `punch_only` and `msg_incomplete` are derived without conflating
  them.
- Malformed lines are counted per file and make `aggregate` exit 1; an empty
  or `start`-only group is `not_run`, not `failed`.
- Error stages: ticket, punch, QUIC, auth, message. A typed failure is reported
  as the result; there is no relay fallback.

### Limits

- The workspace is shared with concurrent agents. A run can be transiently
  unbuildable or unformatted while another agent edits `crates/`; every count
  and gate here is point-in-time and must be re-run.
- The message-exchange phase has no dedicated deadline flag. It is bounded by
  the transport idle timeout (30 s default) once the session exists; the
  recorded deadlines cover ticket wait, punch, QUIC connect and authentication.
- The network class is operator-supplied and not machine-verifiable.
- No real-device JSONL exists, so none of the classification has been exercised
  against a NAT or CGNAT path.

## 5. Procedure changes

- `docs/connectivity.md` 9.0: build/revision, firewall (IPv4 and IPv6), metadata,
  ticket exchange and a deadline table (`wait`/`punch`/`connect`/`handshake`).
- 9.1: role swapping and 10/20 attempt guidance; IPv6 LAN variant uses quoted
  `--bind "[::]:0"`, an IPv6 firewall rule and global/ULA addresses only.
- 9.2/9.3: role swaps, carrier/APN/hotspot metadata.
- 9.4: aggregate exit code and malformed-line check before quoting a rate.
- 9.5: role-swap count, rate level, aggregate exit code in the required record.
- 9.6 (new): explicit "not measured" list for every report.
- `examples/two-peers/field-report-template.md`: run-configuration table,
  aggregate exit code and malformed count, rate level, message-status rule and
  stricter "what not to claim".
- `docs/release/verification-commands.md` (new): bounded gate, bench, smoke and
  aggregation commands.
- `docs/release/readiness-checklist.md`: round-2 evidence and CI state.

## 6. Commands run (exact)

```text
cargo test -p vecspear-example-two-peers --locked --offline
cargo clippy -p vecspear-example-two-peers --all-targets --locked --offline -- -D warnings
cargo metadata --locked --offline --format-version 1
cargo test --workspace --locked --offline --quiet
cargo check --workspace --all-targets --locked --offline
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo fmt --all -- --check
$env:RUSTDOCFLAGS='-D warnings'; cargo doc --workspace --no-deps --locked --offline
```

No two-device command was run: there is one host, no second device and no
independent NAT or CGNAT network.

## 7. Remaining owner decisions

1. License choice (`docs/release/license-decision.md`).
2. Toolchain pinning (floating `stable` today) and whether to enforce MSRV
   1.88 in CI.
3. Release profile hardening (strip, panic, overflow checks).
4. Repository URL and Git initialization/remote/line-ending policy.
5. CI action pinning by commit SHA (needs network access).
6. Real-device LAN, home-NAT and CGNAT evidence before any Phase 1 acceptance
   claim.

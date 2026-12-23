# Verification round 5: Phase 1 hardening + Phase 2 integration

Status: **all locally available gates PASS** at the snapshot below.
**Fuzz smoke testing BLOCKED** (missing prerequisites; nothing installed or fetched).
**CI reviewed statically, not executed** (no GitHub Actions runner here).

Date: 2026-12-23.
Environment: Windows (win32), Rust 1.99.1 stable (x86_64-pc-windows-msvc),
nightly cargo 1.103.0 (2026-12-18), cargo-audit 0.23.0. No network access was
used, nothing was installed, and no git command was run (the workspace is not a
git repository).

Snapshot caveat: this is a multi-agent round, so other agents may still be
editing the workspace. Counts below are the snapshot after the integrated
changes (Punch V2, transport accept skip + established-session cap, identity
keystore). The only test file edited by this agent is
`crates/vecspear-transport/tests/handshake_malformed.rs`; the protocol malformed
suite was reviewed and left unchanged.

## 1. Verified vs blocked

| # | Check | Status | Result |
| --- | --- | --- | --- |
| 1 | `cargo fmt --all -- --check` | **PASS** | exit 0, no diff |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | exit 0, no warnings |
| 3 | `cargo test --workspace --locked` | **PASS** | exit 0; 43 result lines; 399 passed, 0 failed, 1 ignored |
| 4 | `cargo test --workspace --locked --offline` | **PASS** | exit 0; 43 result lines; 399 passed, 0 failed, 1 ignored |
| 5 | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline` | **PASS** | exit 0; no rustdoc warnings |
| 6 | `cargo audit --no-fetch` | **PASS** | exit 0; 1667 advisories loaded; 165 crates scanned; no vulnerability reported |
| 7 | Fuzz smoke test | **BLOCKED** | no `cargo-fuzz`, no `clang`, no `libfuzzer-sys`/`arbitrary` in the offline registry, no fuzz targets; see section 4 |
| 8 | CI workflow review | **PASS (static)** | OS matrix, `--locked`, fmt/clippy/test/doc and read-only permissions present; action SHA pinning missing; see section 5 |
| 9 | `tests/handshake_malformed.rs` (focused) | **PASS** | reproduced 2 passed / 10 failed before the update; 12 passed / 0 failed after |

The single ignored test is `bench_punch_completion` in the `vecspear-connectivity`
library, marked `#[ignore = "benchmark; run with --ignored --nocapture"]`.

## 2. Exact command results

Toolchain measured this session:

```text
rustc --version          -> rustc 1.99.1 (58cf8f9c3 2026-10-13)
cargo --version          -> cargo 1.99.1 (5f94df478 2026-08-27)
cargo +nightly --version -> cargo 1.103.0-nightly (27b02cce6 2026-12-18)
rustup toolchain list    -> stable-x86_64-pc-windows-msvc (active, default)
                            nightly-x86_64-pc-windows-msvc
cargo fuzz --version     -> error: no such command: `fuzz`
cargo audit --version    -> cargo-audit-audit 0.23.0
clang                    -> not found
```

Gate results (PowerShell; `RUSTDOCFLAGS` was set with `$env:RUSTDOCFLAGS`
because the POSIX `VAR=value command` form is not available in pwsh):

```text
cargo fmt --all -- --check
  exit 0; no output

cargo clippy --workspace --all-targets -- -D warnings
  exit 0
  Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.40s
  (0 warning/error lines in the captured log)

cargo test --workspace --locked
  exit 0
  43 result lines (37 test binaries + 6 doc-test groups)
  test result totals: 399 passed; 0 failed; 1 ignored

cargo test --workspace --locked --offline
  exit 0
  43 result lines
  test result totals: 399 passed; 0 failed; 1 ignored

$env:RUSTDOCFLAGS='-D warnings'
cargo doc --workspace --no-deps --locked --offline
  exit 0
  Finished `dev` profile [unoptimized + debuginfo] target(s) in 7.74s
  Generated G:\AI\VecSpear\target\doc\vecspear_connectivity\index.html and 7 other files

cargo audit --no-fetch
  exit 0
  Loaded 1667 security advisories (from C:\Users\TheFactoORG\.cargo\advisory-db)
  Scanning Cargo.lock for vulnerabilities (165 crate dependencies)
  (no vulnerability line printed)
```

`Cargo.toml` and `Cargo.lock` were not modified: the Cargo.lock SHA-256 was
`04750DE07C7ABF456C18A931BE3AA8540AFCD94B99247039F44576C976FE5C9D` before and
after every gate. The non-`--offline` test run printed no fetch or network
activity; all dependencies were already cached.

Focused regression for the accept change:

```text
cargo test -p vecspear-transport --test handshake_malformed --locked --offline
  before the test update: 2 passed; 10 failed (finished in 2.03s)
  after the test update: 12 passed; 0 failed; 0 ignored (finished in 12.11s)
```

Per-binary results from the `--locked` run (`--offline` was identical):

| Crate | Target | Passed | Ignored |
| --- | --- | --- | --- |
| vecspear-connectivity | lib | 64 | 1 |
| vecspear-connectivity | tests/no_payload_path.rs | 2 | - |
| vecspear-connectivity | tests/parser_malformed.rs | 36 | - |
| vecspear-connectivity | tests/platform_udp.rs | 7 | - |
| vecspear-connectivity | tests/punch_adversarial.rs | 18 | - |
| vecspear-connectivity | tests/punch_packet_malformed.rs | 8 | - |
| vecspear-connectivity | tests/punch_paths.rs | 9 | - |
| vecspear-connectivity | tests/punch_reliability.rs | 8 | - |
| vecspear-connectivity | tests/punch_security_v2.rs | 10 | - |
| vecspear-connectivity | tests/replay_and_spoof.rs | 15 | - |
| vecspear-connectivity | tests/replay_lifecycle.rs | 18 | - |
| vecspear-core | lib | 4 | - |
| examples/two-peers | aggregate bin | 24 | - |
| examples/two-peers | main bin | 5 | - |
| examples/two-peers | tests/aggregate_cli.rs | 3 | - |
| examples/two-peers | tests/failure_records.rs | 2 | - |
| examples/two-peers | tests/punch_timeout.rs | 1 | - |
| examples/two-peers | tests/two_process.rs | 1 | - |
| vecspear-identity | lib | 8 | - |
| vecspear-identity | tests/keystore.rs | 13 | - |
| vecspear-identity | tests/lifecycle.rs | 14 | - |
| vecspear-protocol | lib | 13 | - |
| vecspear-protocol | tests/malformed.rs | 25 | - |
| vecspear-runtime | lib | 14 | - |
| vecspear-runtime | tests/identity_persistence.rs | 1 | - |
| vecspear-runtime | tests/lifecycle.rs | 12 | - |
| vecspear-runtime | tests/reliability.rs | 7 | - |
| vecspear-transport | lib | 12 | - |
| vecspear-transport | tests/accept_race.rs | 1 | - |
| vecspear-transport | tests/accept_resilience.rs | 1 | - |
| vecspear-transport | tests/admission.rs | 9 | - |
| vecspear-transport | tests/auth_security.rs | 4 | - |
| vecspear-transport | tests/direct_only.rs | 3 | - |
| vecspear-transport | tests/established_cap.rs | 4 | - |
| vecspear-transport | tests/failure_paths.rs | 2 | - |
| vecspear-transport | tests/handshake_malformed.rs | 12 | - |
| vecspear-transport | tests/platform_transport.rs | 6 | - |
| doc-tests | connectivity / core / identity | 0 | - |
| doc-tests | protocol / runtime / transport | 1 each (3 total) | - |

Crate totals: connectivity 195, core 4, examples 36, identity 35, protocol 38,
runtime 34, transport 54 = 396 test-binary tests + 3 doc-tests = **399 passed**.

## 3. Malformed-input and adversarial coverage

The required suites from `docs/testing.md` section 2, refreshed at this
snapshot:

| Crate | Test binary | Tests | Covered behavior |
| --- | --- | --- | --- |
| vecspear-connectivity | `tests/parser_malformed.rs` | 36 | STUN response parser and ticket envelope: truncated/oversized headers and attributes, magic/transaction/type mismatch, mapped-address validation, repeated attributes, every prefix and single-byte mutation, hostile CBOR shapes, declared-length bounds, signature/nonce/version/policy/time boundaries, exact `MAX_TICKET_CHARS`, deterministic random corpus |
| vecspear-connectivity | `tests/punch_packet_malformed.rs` | 8 | Punch datagram codec: pinned fixed layout, exact length only, magic/cookie/kind/zero-field rejection, foreign cookie, probe target rule, `u32::MAX` sequence, exhaustive single-byte mutations, 2000-case validity oracle, deterministic byte corpus |
| vecspear-connectivity | `tests/punch_adversarial.rs` | 18 | Duplicate/reordered/stale ACKs, stranger ACKs, asymmetric completion, lost ACK/DONE, delayed packets, one-way loss, probe-flood deadline, cancellation leaving the socket usable, peer closure as typed timeout, plus the Punch V2 probe-source/DONE-matching cases (was 13) |
| vecspear-connectivity | `tests/punch_security_v2.rs` | 10 | Reflected ACK with own invocation, DONE from a source that never probed, un-answered sequence, exact winner match, unlisted source winning after learning the invocation, probe-flood eviction, stale invocation across punches, zero ticket nonce aliasing, plus probe-source record and DONE-source mismatch cases (was 8) |
| vecspear-connectivity | `tests/replay_and_spoof.rs` | 15 | Expired/future tickets, truncated/extended text, expiry and clock-skew boundaries, stable cookie, concurrent attempts and consumption, failed/dropped attempt release, replay expiry and capacity fail-closed, in-flight bound, zero bounds rejected, thread safety, blind ACK redirect rejection |
| vecspear-protocol | `tests/malformed.rs` | 25 | Frame codec: every prefix incomplete, declared length checked from the header, effective frame limit, invalid limits, malformed CBOR per kind, trailing bytes, unknown kind, field/payload limits on both paths, concatenated frames, every two-chunk split, byte-at-a-time feed, 256-kind sweep, length boundary matrix, deep nesting/indefinite bombs, unknown/duplicate fields, exact payload limit (reviewed, unchanged) |
| vecspear-transport | `tests/handshake_malformed.rs` | 12 | Handshake over real QUIC: codec errors, malformed frame after Hello, sequence errors, authentication errors, truncation at every header length, wrong identity until deadline, stalled handshake timeout, repeated/out-of-order frames, oversized/empty frames from the header, unknown kind, frame at the configured limit. Each malformed peer must now be closed and skipped, and `accept` must end with a bounded error |
| examples/two-peers | `tests/failure_records.rs` | 2 | Pre-session failures still write an `attempt` record: invalid ticket aggregates as `failed` (not `not_run`), bounded stdin wait is recorded as a ticket failure |
| examples/two-peers | `tests/punch_timeout.rs` | 1 | Valid ticket for a peer that exited: Punch V2 phase trace, timeout explanation and counters are recorded, and `aggregate` classifies a punch failure rather than a punch-only success |

Required-suite total: **127 tests, all passing** (round 4: 120; +5
`punch_adversarial`, +2 `punch_security_v2`).

New or strengthened suites from this integration (all passing):
transport `accept_resilience` 1, `established_cap` 4, `admission` 9,
`auth_security` 4, `failure_paths` 2, `direct_only` 3; identity `keystore` 13,
`lifecycle` 14; runtime `identity_persistence` 1; connectivity
`replay_lifecycle` 18; transport lib 12.

Change note for `handshake_malformed.rs`: `QuicTransport::accept` now closes and
skips peers whose VecSpear exchange fails (`TransportError::Session(_)`) instead
of returning the error. The 10 tests that pinned the old abort behavior were
updated, not deleted:

- the raw quinn client must observe the server closing the connection with the
  application reason `authentication failed` (proves the VecSpear exchange ran
  and failed, so no session exists);
- `accept` must then return a bounded `ConnectTimeout` (or
  `ConnectionAttemptLimit`), never the attacker-chosen `Session` error and
  never an unbounded wait;
- the wrong-identity case still pins `ConnectTimeout`; the stalled-handshake
  case still pins `HandshakeTimeout`.

Specific `SessionError` variants are no longer observable through `accept`;
they remain covered by the in-crate unit tests in `vecspear-transport` lib
(12 tests).

At the time of this report `docs/testing.md` still had the round-4 totals. The
Lead has since refreshed it to the round-5 inventory (399 passed, 1 ignored),
including `punch_adversarial` 18, `punch_security_v2` 10, `accept_resilience`,
`established_cap`, identity `keystore` and runtime `identity_persistence`.

## 4. Fuzz smoke prerequisites

Checked without installing or fetching anything:

| Prerequisite | Check | Result | Status |
| --- | --- | --- | --- |
| Nightly toolchain | `cargo +nightly --version` | cargo 1.103.0-nightly (27b02cce6 2026-12-18) | **present** |
| cargo-fuzz | `cargo fuzz --version` | error: no such command: `fuzz` | **missing** |
| libFuzzer C++ toolchain | `clang --version` / `Get-Command clang` | clang not found on PATH | **missing** |
| `libfuzzer-sys` crate | registry `src/` and `cache/` scan | not cached | **missing** |
| `arbitrary` crate | registry `src/` and `cache/` scan | not cached | **missing** |
| Lockfile entries | `Cargo.lock` scan for `libfuzzer-sys` / `arbitrary` | none | **missing** |
| Fuzz targets | `fuzz/` directory | no `fuzz/` directory | **missing** |

Conclusion: **fuzz smoke testing is BLOCKED**. Only the nightly toolchain is
present. Nothing was installed. The deterministic malformed-input suites in
section 3 remain the committed seed corpus and the property-style substitute.

The four documented targets (from `docs/proposals/fuzzing-round2.md`) are
`frame_decode`, `frame_split`, `stun_response` and `ticket_decode_verify`; none
has an entry point or manifest in the repository yet.

## 5. CI workflow review (static)

Reviewed `.github/workflows/ci.yml` by reading it; it was not executed.

Present and correct:

- Triggers: `push` to `main`, `pull_request`, `workflow_dispatch`.
- Workflow-level `permissions: contents: read` - read-only, no write scope.
- Concurrency group with `cancel-in-progress`.
- `gates` job on a 3-OS matrix (`ubuntu-latest`, `windows-latest`,
  `macos-latest`), 30-minute timeout, `fail-fast: false`.
- `cargo fmt --all -- --check`.
- `cargo clippy --workspace --all-targets --locked -- -D warnings`.
- `cargo test --workspace --locked --no-fail-fast`.
- Separate `docs` job with `RUSTDOCFLAGS: -D warnings` and
  `cargo doc --workspace --no-deps --locked`.
- Checkout uses `persist-credentials: false`.

Remaining work:

- **Action pinning**: actions are pinned by tag, not commit SHA -
  `actions/checkout@v4`, `dtolnay/rust-toolchain@stable`,
  `Swatinem/rust-cache@v2`. Resolve the upstream commit SHAs when network is
  available and pin them; no SHA is asserted here.
- **No `cargo audit` job**: the local audit gate passes, but CI never runs it.
  Add an audit step/job once an action is chosen and pinned.
- **No fuzz job**: blocked by section 4; would need cargo-fuzz, clang and
  committed targets first.
- **No MSRV job**: the workspace declares a `rust-version`, but CI only builds
  stable.
- The `docs` job runs only on ubuntu and without `--offline`; both are fine for
  hosted CI.

## 6. Files changed and open items

Changed by Agent C in this round:

- `crates/vecspear-transport/tests/handshake_malformed.rs` - 10 tests updated
  to the accept skip-and-bounded contract; helper now asserts the server close
  reason and a bounded accept error. 12/12 pass.
- `docs/proposals/verification-round5.md` - this report.

Not changed: `Cargo.toml`/`Cargo.lock` (hash unchanged), other transport tests,
connectivity, identity and runtime source, examples, `planned.md`, `README.md`,
`docs/testing.md`, the CI workflow, and
`crates/vecspear-protocol/tests/malformed.rs` (reviewed; still accurate, 25
passing).

Open items:

1. Fuzz smoke remains blocked: cargo-fuzz, clang, `libfuzzer-sys`/`arbitrary`
   and fuzz targets are all missing.
2. CI actions still need SHA pinning; an audit job is optional.
3. `docs/testing.md` counts were stale versus this snapshot; the Lead has
   updated them to 399.

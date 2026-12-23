# Verification round 4: Phase 1 test, fuzzing and CI readiness

Status: **all locally available gates PASS** at the snapshot below.
**Fuzz smoke testing BLOCKED** (missing prerequisites; nothing installed or fetched).
**CI reviewed statically, not executed** (no GitHub Actions runner here).

Date: 2026-12-22, snapshot 23:46:34 local.
Environment: Windows (win32), Rust 1.99.1 stable (x86_64-pc-windows-msvc),
nightly 1.103.0 (2026-12-18), cargo-audit 0.23.0. No network access was used,
nothing was installed, no git command was run.

Snapshot caveat: other agents were editing the workspace during this review
(`crates/vecspear-runtime/tests/lifecycle.rs` was modified at 23:45:52). An
earlier run in this session reported 369 passed / 0 failed / 1 ignored; the
final snapshot reports 370 passed / 0 failed / 1 ignored. One runtime lifecycle
test appeared between the runs. No run had a failure. Counts below are the final
snapshot and may move again while the workspace is being edited (a further edit
to the same file landed at 23:48:12, after this snapshot).

## 1. Verified vs blocked

| # | Check | Status | Result |
| --- | --- | --- | --- |
| 1 | `cargo fmt --all -- --check` | **PASS** | exit 0, no diff |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | **PASS** | exit 0, no warnings |
| 3 | `cargo test --workspace --locked` | **PASS** | exit 0; 39 result lines; 370 passed, 0 failed, 1 ignored |
| 4 | `cargo test --workspace --locked --offline` | **PASS** | exit 0; 370 passed, 0 failed, 1 ignored |
| 5 | `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked --offline` | **PASS** | exit 0; no rustdoc warnings |
| 6 | `cargo audit --no-fetch` | **PASS** | exit 0; 1667 advisories loaded; 165 crates scanned; no vulnerability reported |
| 7 | Fuzz smoke test | **BLOCKED** | no `cargo-fuzz`, no `libfuzzer-sys`/`arbitrary` in the offline registry, no fuzz targets; see section 4 |
| 8 | CI workflow review | **PASS (static)** | matrix, locked deps, fmt/clippy/test/doc and read-only permissions are present; action SHA pinning is missing; see section 5 |
| 9 | Declared MSRV 1.88 build | **BLOCKED** | only stable 1.99.1 and nightly are installed; installing 1.88 needs network |

The single ignored test is `bench_punch_completion` in the `vecspear-connectivity`
library, marked `#[ignore = "benchmark; run with --ignored --nocapture"]`.

## 2. Exact command results

Toolchain measured this session:

```text
cargo --version          -> cargo 1.99.1 (5f94df478 2026-08-27)
rustc --version          -> rustc 1.99.1 (58cf8f9c3 2026-10-13)
cargo +nightly --version -> cargo 1.103.0-nightly (27b02cce6 2026-12-18)
rustup toolchain list    -> stable-x86_64-pc-windows-msvc (active, default)
                            nightly-x86_64-pc-windows-msvc
cargo fuzz --version     -> error: no such command: `fuzz`
cargo audit --version    -> cargo-audit-audit 0.23.0
rustdoc --version        -> rustdoc 1.99.1 (58cf8f9c3 2026-10-13)
```

Gate results (PowerShell; `RUSTDOCFLAGS` was set with `$env:RUSTDOCFLAGS`
because the POSIX `VAR=value command` form is not available in pwsh):

```text
cargo fmt --all -- --check
  exit 0; no output

cargo clippy --workspace --all-targets -- -D warnings
  exit 0
  Finished `dev` profile [unoptimized + debuginfo] target(s)

cargo test --workspace --locked
  exit 0
  39 result lines (33 test binaries + 6 doc-test groups)
  test result totals: 370 passed; 0 failed; 1 ignored

cargo test --workspace --locked --offline
  exit 0
  test result totals: 370 passed; 0 failed; 1 ignored

$env:RUSTDOCFLAGS='-D warnings'
cargo doc --workspace --no-deps --locked --offline
  exit 0
  Generated target\doc\vecspear_connectivity\index.html and 7 other files

cargo audit --no-fetch
  exit 0
  Loaded 1667 security advisories (from C:\Users\TheFactoORG\.cargo\advisory-db)
  Scanning Cargo.lock for vulnerabilities (165 crate dependencies)
  (no vulnerability line printed)
```

Additional CI-shaped variants were run for readiness:
`cargo clippy --workspace --all-targets --locked -- -D warnings` exit 0 and
`cargo test --workspace --locked --no-fail-fast --offline` exit 0
(370 passed, 0 failed, 1 ignored).

Per-binary results from the final offline run (crate context in section 3):

```text
vecspear-connectivity  lib            61 passed, 1 ignored (benchmark)
vecspear-connectivity  no_payload_path          2 passed
vecspear-connectivity  parser_malformed        36 passed
vecspear-connectivity  platform_udp             7 passed
vecspear-connectivity  punch_adversarial       13 passed
vecspear-connectivity  punch_packet_malformed   8 passed
vecspear-connectivity  punch_paths              9 passed
vecspear-connectivity  punch_reliability        8 passed
vecspear-connectivity  punch_security_v2        8 passed
vecspear-connectivity  replay_and_spoof        15 passed
vecspear-connectivity  replay_lifecycle        18 passed
vecspear-core          lib                     4 passed
vecspear-identity      lib                     8 passed
vecspear-identity      lifecycle              14 passed
vecspear-protocol      lib                    13 passed
vecspear-protocol      malformed              25 passed
vecspear-runtime       lib                    14 passed
vecspear-runtime       lifecycle              12 passed
vecspear-runtime       reliability             7 passed
vecspear-transport     lib                    12 passed
vecspear-transport     accept_race             1 passed
vecspear-transport     admission               9 passed
vecspear-transport     auth_security           4 passed
vecspear-transport     direct_only             3 passed
vecspear-transport     failure_paths           2 passed
vecspear-transport     handshake_malformed    12 passed
vecspear-transport     platform_transport      6 passed
examples/two-peers     aggregate bin          24 passed
examples/two-peers     main bin                5 passed
examples/two-peers     aggregate_cli           3 passed
examples/two-peers     failure_records         2 passed
examples/two-peers     punch_timeout           1 passed
examples/two-peers     two_process             1 passed
doc-tests              protocol                1 passed
doc-tests              runtime                 1 passed
doc-tests              transport               1 passed
(doc-tests for connectivity, core and identity ran 0 tests each)
```

## 3. Malformed-input and adversarial coverage

Required suites, with counts from the final run:

| Crate | Test binary | Tests | Covered behavior |
| --- | --- | --- | --- |
| vecspear-connectivity | `tests/parser_malformed.rs` | 36 | STUN response parser and ticket envelope: truncated/oversized headers and attributes, magic/transaction/type mismatch, mapped-address validation, repeated attributes, every prefix and single-byte mutation, hostile CBOR shapes, declared-length bounds, signature/nonce/version/policy/time boundaries, exact `MAX_TICKET_CHARS`, deterministic random corpus |
| vecspear-connectivity | `tests/punch_packet_malformed.rs` | 8 | Punch datagram codec: pinned fixed layout, exact length only, magic/cookie/kind/zero-field rejection, foreign cookie, probe target rule, `u32::MAX` sequence, exhaustive single-byte mutations, 2000-case validity oracle, deterministic byte corpus |
| vecspear-connectivity | `tests/punch_adversarial.rs` | 13 | Duplicate/reordered/stale ACKs, stranger ACKs, asymmetric completion, lost ACK/DONE, delayed packets, one-way loss, probe-flood deadline, cancellation leaving the socket usable, peer closure as typed timeout |
| vecspear-connectivity | `tests/punch_security_v2.rs` | 8 | Reflected ACK with own invocation, DONE from a source that never probed, un-answered sequence, exact winner match, unlisted source winning after learning the invocation, probe-flood eviction, stale invocation across punches, zero ticket nonce aliasing |
| vecspear-connectivity | `tests/replay_and_spoof.rs` | 15 | Expired/future tickets, truncated/extended text, expiry and clock-skew boundaries, stable cookie, concurrent attempts and consumption, failed/dropped attempt release, replay expiry and capacity fail-closed, in-flight bound, zero bounds rejected, thread safety, blind ACK redirect rejection |
| vecspear-protocol | `tests/malformed.rs` | 25 | Frame codec: every prefix incomplete, declared length checked from the header, effective frame limit, invalid limits, malformed CBOR per kind, trailing bytes, unknown kind, field/payload limits on both paths, concatenated frames, every two-chunk split, byte-at-a-time feed, 256-kind sweep, length boundary matrix, deep nesting/indefinite bombs, unknown/duplicate fields, exact payload limit |
| vecspear-transport | `tests/handshake_malformed.rs` | 12 | Handshake: codec errors typed, malformed frame after Hello, sequence errors, authentication errors, truncation at every header length, wrong identity until deadline, stalled handshake timeout, repeated/out-of-order frames, oversized/empty frames from the header, unknown kind, frame at the configured limit |
| examples/two-peers | `tests/failure_records.rs` | 2 | Pre-session failures still write an `attempt` record: invalid ticket aggregates as `failed` (not `not_run`), bounded stdin wait is recorded as a ticket failure |
| examples/two-peers | `tests/punch_timeout.rs` | 1 | Valid ticket for a peer that exited: Punch V2 phase trace, timeout explanation and counters are recorded, and `aggregate` classifies a punch failure rather than a punch-only success |

Required-suite total: **120 tests, all passing**.

Related adversarial/security suites outside the required list (all passing):
connectivity `lib` (61 + 1 ignored benchmark), `replay_lifecycle` (18),
`punch_reliability` (8), `punch_paths` (9), `platform_udp` (7),
`no_payload_path` (2); protocol `lib` (13); transport `lib` (12), `admission`
(9), `auth_security` (4), `direct_only` (3), `failure_paths` (2),
`accept_race` (1), `platform_transport` (6); runtime `reliability` (7) and
`lifecycle` (12); identity `lifecycle` (14); two-peers `aggregate` bin (24),
`main` bin (5), `aggregate_cli` (3), `two_process` (1); 3 doc tests.

Boundary observations (no tests were added in this round):

- No obvious untested boundary was found in the required suites. They cover
  every prefix, single-byte mutations, structured random corpora, exact length
  limits, `u16`/`u32`/`u64` maxima, inclusive time boundaries and deep nesting.
- STUN attribute padding is not re-checked against the declared message end
  (`crates/vecspear-connectivity/src/stun.rs` lines 95-99): a final attribute
  whose value fits the message but whose 4-byte padding is truncated is
  accepted. This is code inspection, not a demonstrated failure; it is a
  leniency, not an out-of-bounds read, because the value slice is bounded by
  `value_end`.
- Probe counter exhaustion is handled (`checked_add` at
  `crates/vecspear-connectivity/src/punch.rs` line 377 returns
  `PunchError::BadConfig` at `u32::MAX`) but not tested. It is practically
  unreachable (2^32 probes).
- Allocation proportionality is bounded structurally (header-first length
  checks, fixed buffers, ciborium recursion limit), not measured with an
  allocator probe.
- Coverage-guided fuzzing is absent; the deterministic corpora are finite
  substitutes (section 4).

## 4. Fuzz smoke readiness

| Prerequisite | Measured | Status |
| --- | --- | --- |
| Nightly toolchain | `cargo +nightly --version` = `cargo 1.103.0-nightly (27b02cce6 2026-12-18)` | present |
| `cargo-fuzz` | `cargo fuzz --version` = `error: no such command: fuzz` | **missing** |
| clang | `C:\Program Files\LLVM\bin\clang.exe`, clang 23.1.7, x86_64-pc-windows-msvc | present, **not on PATH** |
| clang-cl | `C:\Program Files\LLVM\bin\clang-cl.exe` | present, not on PATH |
| libFuzzer runtime | `C:\Program Files\LLVM\lib\clang\23\lib\windows\clang_rt.fuzzer-x86_64.lib` (plus `_no_main` and `_interceptors`) | present |
| `llvm-config` | not found | missing (normally not needed with clang) |
| `llvm-tools` (nightly) | not installed (`rustup component list --toolchain nightly --installed`) | missing (optional) |
| MSVC `cl.exe` | not on PATH | missing; cargo-fuzz linking on Windows MSVC is unverified |
| `libfuzzer-sys` | absent from registry `cache/` and `src/` | **missing** |
| `arbitrary` | absent from registry `cache/` and `src/` | **missing** |
| Fuzz deps in lockfile | `Cargo.lock` has `cc` only; no `libfuzzer-sys`, `arbitrary`, `cargo-fuzz` | missing |
| Fuzz targets | no `fuzz/` directory in the workspace | **missing** |

Conclusion: fuzz smoke testing is **not possible** with the currently installed
tools and cached dependencies. Exact missing prerequisites: the `cargo-fuzz`
binary, offline sources of `libfuzzer-sys` (and `arbitrary` if an
`Arbitrary`-based target is used), a fuzz target crate, and clang on PATH.
Installing or fetching any of these is out of scope here (no network, no
installs). Fuzz smoke result: **not executed, 0 executions, 0 findings**.

Reproducible setup that would be needed (none of it was run):

```powershell
# 1. Use the already-installed LLVM 23 clang for this shell.
$env:PATH = 'C:\Program Files\LLVM\bin;' + $env:PATH
clang --version    # clang 23.1.7

# 2. Install cargo-fuzz (network).
cargo install cargo-fuzz --locked
cargo +nightly fuzz --version

# 3. Optional: nightly LLVM tools (network).
rustup component add llvm-tools --toolchain nightly

# 4. Create fuzz/ with an empty [workspace] table and a libfuzzer-sys
#    dependency, then add targets for frame_decode, frame_split,
#    stun_response, ticket_decode_verify and punch_packet.
#    The first build resolves crates.io (network).
cargo +nightly fuzz build

# 5. Bounded smoke runs, 60 s per target.
cargo +nightly fuzz run frame_decode -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run frame_split -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run stun_response -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run ticket_decode_verify -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run punch_packet -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
```

If cargo-fuzz cannot link libFuzzer on Windows MSVC, run the same
platform-independent targets on Linux or WSL and record the cargo-fuzz,
nightly and libFuzzer versions with every result.

## 5. CI review (`.github/workflows/ci.yml`, line numbers as of this snapshot)

| Requirement | Status | Evidence |
| --- | --- | --- |
| OS matrix | **PASS** | `os: [ubuntu-latest, windows-latest, macos-latest]`, `fail-fast: false` (lines 26-29) |
| Locked dependencies | **PASS** | `--locked` on clippy (55), test (60), doc (81); fmt does not use the lockfile |
| Format gate | **PASS** | `cargo fmt --all -- --check` (51) |
| Clippy gate | **PASS** | `cargo clippy --workspace --all-targets --locked -- -D warnings` (55) |
| Test gate | **PASS** | `cargo test --workspace --locked --no-fail-fast` (60) |
| Docs gate | **PASS** | separate `docs` job (62-81): `RUSTDOCFLAGS: -D warnings` (66-67), `cargo doc --workspace --no-deps --locked` (81) |
| Permissions | **PASS** | top-level `permissions: contents: read` (10-11); checkout uses `persist-credentials: false` (34, 72) |
| Timeouts / concurrency | **PASS** | 30 min per job (25, 65); concurrency with `cancel-in-progress` (13-15) |
| Action pinning | **FAIL** | `actions/checkout@v4` (32, 70), `dtolnay/rust-toolchain@stable` (38, 75), `Swatinem/rust-cache@v2` (48, 78) are moving tags, not commit SHAs |
| Toolchain reproducibility | **FAIL / decision** | `rust-toolchain.toml` requests `channel = "stable"` and CI installs `@stable`; both move with each stable release |
| MSRV job | **Missing** | no job builds the declared `rust-version = "1.88"` |
| Dependency audit job | **Missing** | no `cargo audit` / `cargo deny` step |
| Fuzz smoke job | **Missing** | blocked by section 4 |
| Runner images | **Note** | `*-latest` labels move over time; pin exact images if reproducibility matters |

The workflow was not executed here. Exact remaining work:

1. Resolve and pin each action to a full commit SHA (needs network), keep the
   version in a trailing comment, and add Dependabot/Renovate to update them.
   SHAs were deliberately not invented.
2. Decide the toolchain policy: pin one exact stable version in both
   `rust-toolchain.toml` and CI for reproducibility, or keep tracking `stable`
   and add a scheduled "latest stable" job. Update both places together.
3. Add an MSRV job for 1.88 only after that toolchain is installed and the
   workspace is verified to build with it (blocked here).
4. Add a `cargo audit` (or `cargo deny`) step; CI has network access.
5. Optional: pin runner images instead of `*-latest`, and add the fuzz smoke
   job once section 4 is unblocked.
6. The `push` trigger assumes the default branch is `main`; this cannot be
   confirmed locally because the directory is not a git repository.

## 6. Limitations

1. The workspace was being edited concurrently; the counts are a snapshot at
   23:46:34 and an earlier run differed by one test in
   `vecspear-runtime/tests/lifecycle.rs` (369 vs 370 passed, both 0 failed).
2. CI was reviewed statically. GitHub Actions cannot run on this host, and
   action SHAs cannot be verified offline.
3. `cargo audit` used the offline advisory database (1667 advisories). It is a
   snapshot and may lag upstream.
4. The declared MSRV (1.88) is unverified: only 1.99.1 stable and nightly are
   installed, and installing another toolchain needs network.
5. Fuzzing was not executed (section 4), so no coverage-guided evidence exists
   beyond the deterministic corpora.
6. Allocation proportionality of the decoders is not measured.

## 7. Files changed in this round

- `docs/proposals/verification-round4.md` (this file)

No source, test, manifest, lockfile, CI workflow or other document was modified.

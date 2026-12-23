# Verification round 3: fuzzing, CI and reproducibility

Status: **coverage-guided fuzzing NOT executed** (toolchain and offline-registry
blockers below); deterministic malformed-input and property tests were extended
instead. CI was reviewed, not run. Dependency audit was executed offline against
the cached advisory database.
Date: 2026-12-22. Environment: Windows 11, Rust 1.99.1 stable
(x86_64-pc-windows-msvc), single host. No network access was used and nothing
was installed.

No source outside the allowed test files was changed. Nothing here relays or
forwards application payload.

## 1. Toolchain evidence (measured this session)

| Check | Command | Result |
| --- | --- | --- |
| Compiler | `rustc --version` | `rustc 1.99.1 (58cf8f9c3 2026-10-13)` |
| Cargo | `cargo --version` | `cargo 1.99.1 (5f94df478 2026-08-27)` |
| Nightly | `cargo +nightly --version` | `cargo 1.103.0-nightly (27b02cce6 2026-12-18)` |
| Toolchains | `rustup toolchain list` | stable (default), nightly, 1.99.1 |
| Active toolchain | `rustup show active-toolchain` | `stable-x86_64-pc-windows-msvc (overridden by 'G:\AI\VecSpear\rust-toolchain.toml')` |
| cargo-fuzz | `cargo fuzz --version` | `error: no such command: fuzz` |
| Nightly components | `rustup component list --installed --toolchain nightly` | cargo, clippy, rust-docs, rust-std, rustc, rustfmt; **no llvm-tools** |
| LLVM | `C:\Program Files\LLVM\bin` listing | LLVM/clang **23** installed; `clang` is **not on PATH** |
| libFuzzer runtime | `C:\Program Files\LLVM\lib\clang\23\lib\windows` | `clang_rt.fuzzer-x86_64.lib`, `clang_rt.fuzzer_no_main-x86_64.lib`, `clang_rt.fuzzer_interceptors-x86_64.lib` |
| `libfuzzer-sys` | registry `cache/` and `src/` | absent |
| `arbitrary` | registry `cache/` and `src/` | absent |
| `proptest` / `quickcheck` | registry `src/` | absent |
| Fuzz deps in lockfile | `Cargo.lock` search | none of `libfuzzer-sys`, `arbitrary`, `proptest`, `quickcheck` |
| MSVC compiler on PATH | `where cl` | not found (Visual Studio 18 is installed) |
| cargo-audit | `cargo audit --version` | `cargo-audit-audit 0.23.0` |

Conclusion: **fuzzing is still blocked**. Unlike round 2, a nightly toolchain and
the LLVM/libFuzzer runtime now exist on this host. What is missing is
`cargo-fuzz`, the `llvm-tools` component on nightly, and offline copies of
`libfuzzer-sys`/`arbitrary`. Whether `cargo-fuzz` can link libFuzzer on this
Windows MSVC host remains unverified. Fuzz smoke result: **not executed, 0
executions, 0 findings**.

## 2. Deterministic tests added instead

No new dependency was used. These files are the committed seed corpus and the
property-style substitute while fuzzing is blocked.

### 2.1 `crates/vecspear-connectivity/tests/punch_packet_malformed.rs` (new, 8 tests)

Covers `PunchPacket::decode`/`encode` in `crates/vecspear-connectivity/src/punch.rs`:

- the documented fixed 45-byte layout is re-derived and pinned (magic, cookie,
  kind, sender invocation, peer invocation, big-endian sequence), and every
  kind round-trips while a foreign cookie is rejected;
- only the exact packet length is accepted: every prefix `0..PACKET_LEN`,
  one byte too many, and arbitrary content at boundary lengths;
- each magic byte, each cookie byte, kind `0/5/0x80/0xff`, a zero sender
  invocation, a zero echoed invocation and a zero sequence are rejected;
- only probes may omit the target invocation; a probe that names one is still
  accepted (semantic matching belongs to the state machine);
- sequence boundaries `1`, `2`, `u32::MAX` are accepted, `0` is rejected, and
  byte order is proven not to be platform-dependent;
- exhaustive single-byte mutations (five values per offset, all kinds): every
  accepted mutation re-encodes to the exact input bytes;
- 2000 deterministic random packets are checked against an independently
  written validity predicate: accepted exactly when valid, rejected otherwise;
- a deterministic xorshift byte corpus (lengths `0..=128`, 8 samples each)
  stays bounded and any accepted input re-encodes identically.

### 2.2 `crates/vecspear-protocol/tests/malformed.rs` (19 -> 25 tests)

Six tests added for the `frame_decode`/`frame_split` targets:

- feeding every valid frame one byte at a time never decodes early and
  completes exactly at the last byte;
- a sweep of all 256 kind bytes with a complete empty-map body is bounded:
  unknown kinds are named, known kinds reject the missing fields;
- a declared-length boundary matrix (0, 1, 2, default max -/+ 1, absolute
  max -/+ 1, `u32::MAX`) is judged from the 5-byte header, and incomplete or
  oversized frames do not consume the header;
- 10 000-deep nested arrays, unclosed indefinite arrays/maps and indefinite
  text terminate through ciborium's recursion limit (256) instead of
  exhausting the stack;
- unknown and duplicate struct fields are rejected by `deny_unknown_fields`;
- a payload exactly at `max_payload_bytes` is accepted on decode and encode,
  one byte over is `PayloadTooLarge` on both paths.

### 2.3 `crates/vecspear-transport/tests/handshake_malformed.rs` (11 -> 12 tests)

One test added over a real QUIC stream: after a valid Hello, an oversized
declared length is `FrameTooLarge` from the header alone (no wait for a body)
and a zero-length frame is `EmptyFrame`.

### 2.4 Executed results

```text
cargo test -p vecspear-protocol --test malformed --locked
  test result: ok. 25 passed; 0 failed
cargo test -p vecspear-connectivity --test punch_packet_malformed --locked
  test result: ok. 8 passed; 0 failed
cargo test -p vecspear-transport --test handshake_malformed --locked
  test result: ok. 12 passed; 0 failed

cargo clippy -p vecspear-connectivity --test punch_packet_malformed --locked -- -D warnings
  pass
cargo clippy -p vecspear-protocol --test malformed --locked -- -D warnings
  pass
cargo clippy -p vecspear-transport --test handshake_malformed --locked -- -D warnings
  pass
```

No panic, hang or oversized allocation was found. Test counts are not a
security proof.

## 3. CI review (`.github/workflows/ci.yml`, not executed here)

| Requirement | Status | Evidence |
| --- | --- | --- |
| Ubuntu/Windows/macOS | PASS | `matrix.os: [ubuntu-latest, windows-latest, macos-latest]`, `fail-fast: false` |
| Locked dependencies | PASS | `--locked` on clippy, test and doc; fmt needs no lock |
| fmt / clippy / tests / docs | PASS | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --locked -- -D warnings`; `cargo test --workspace --locked --no-fail-fast`; `cargo doc --workspace --no-deps --locked` with `RUSTDOCFLAGS=-D warnings` |
| New protocol regression tests | PASS (automatic) | Workspace test step runs every integration target, including the new ones |
| Read-only permissions | PASS | top-level `permissions: contents: read`; checkout uses `persist-credentials: false` |
| Reproducible toolchain | **FAIL** | `rust-toolchain.toml` says `channel = "stable"` and CI uses `dtolnay/rust-toolchain@stable`: both move with each stable release |
| Action SHA pinning | **FAIL** | `actions/checkout@v4`, `dtolnay/rust-toolchain@stable`, `Swatinem/rust-cache@v2` are tags, not commit SHAs |
| MSRV job | Missing | No job builds with the declared 1.88 toolchain |
| Dependency audit job | Missing | No `cargo audit`/`cargo deny` step |
| Timeouts / concurrency | PASS | 30 min per job, concurrency with `cancel-in-progress` |

No workflow change was made in this round. SHA pinning cannot be verified
offline (SHAs must not be invented), and toolchain pinning plus MSRV policy are
owner decisions. Exact remaining work:

1. Resolve and pin each action to a full commit SHA (needs network), keeping
   the version in a trailing comment.
2. Decide whether `rust-toolchain.toml` and CI pin one exact stable version
   (recommended for reproducibility) or keep tracking `stable` with a
   separate scheduled job for the latest release.
3. Add an MSRV job only after the 1.88 build is verified (section 4.2).
4. Add a `cargo audit` step (network is available in CI) and optionally a
   `cargo deny` license/source policy.

## 4. Reproducibility assessment (recommendations, not decisions)

### 4.1 Toolchain pinning

`rust-toolchain.toml` requests `stable` with rustfmt+clippy, `profile = "minimal"`;
CI installs `stable`. Both are moving targets, so two builds on different days
can use different compilers. Recommend pinning one exact version (for example
the currently measured `1.99.1`) in both places, and adding a scheduled
"latest stable" job to detect breakage early. Nightly is only needed for
fuzzing and should stay out of the normal gate.

### 4.2 MSRV policy

- Declared: `rust-version = "1.88"` in `[workspace.package]`, inherited by all
  seven members.
- Current compiler: 1.99.1. Installed toolchains do **not** include 1.88, so
  the MSRV claim is **unverified**; no 1.88 build was attempted.
- The lockfile's maximum dependency `rust-version` is **1.88.0** (`time`,
  `time-core`, `time-macros`, `sha2 0.11.3`, `rcgen 0.14.12`), so 1.88 is exactly
  the floor currently imposed by dependencies. `Cargo.lock` format version 4
  needs Cargo 1.78+, which 1.88 satisfies.
- Recommend a documented MSRV policy (support window, when it may be raised)
  and an MSRV CI job using `--locked` once 1.88 is verified.

### 4.3 Release profile

Current `[profile.release]`: `lto = "thin"`, `codegen-units = 1`. Everything else
is the Cargo default (`panic = "unwind"`, `overflow-checks = false`,
`debug = false`, `strip = "none"`).

Recommend evaluating, not deciding now:

- `overflow-checks = true`: a network parser should fail loudly rather than
  wrap; costs some throughput.
- `panic = "abort"`: smaller/faster binaries, but no `catch_unwind` in release
  and it changes task-failure semantics.
- `strip = "symbols"` or `"debuginfo"`: smaller artifacts and less symbol
  exposure; keep a separate profile with debug info for field diagnosis.
- Keep `lto = "thin"` and `codegen-units = 1` unless build time becomes a
  problem; they are the right default for a small, security-sensitive crate.

### 4.4 Dependency audit (executed)

```text
cargo audit --no-fetch
  Loaded 1667 security advisories (from ...\.cargo\advisory-db)
  Scanning Cargo.lock for vulnerabilities (165 crate dependencies)
  exit 0, vulnerabilities.count = 0, found = false
cargo audit --no-fetch --json
  count=0 found=False
```

Advisory database commit `6fe4086e32f60eab01f048dee05c271c9b681994`
(2026-12-20), so this is recent but offline-snapshot evidence, not a guarantee.
`cargo-audit 0.23.0` is installed; `cargo-deny` is not.

No `deny.toml`/`audit.toml` exists, so there is no license or source policy.
Dependency licenses are permissive overall (107 `MIT OR Apache-2.0`, 15 MIT,
9 `Apache-2.0 OR MIT`, 3 BSD-3-Clause, 2 ISC, 1 `Unicode-3.0`, plus dual-license
alternatives that include permissive choices). The seven workspace crates
declare no license. Recommend a `cargo deny` policy before any publication.

Duplicate versions in the lockfile (11 crate names; worth watching, not a
finding): `block-buffer`, `cpufeatures`, `crypto-common`, `digest`, `getrandom`
(three), `rand`, `rand_core`, `sha2`, `syn`, `windows-link`, `windows-sys`.

### 4.5 Placeholder repository URL

`[workspace.package] repository = "https://example.invalid/vecspear"`. No
member sets `repository.workspace = true`, so `cargo metadata` reports an empty
repository for every crate: the placeholder is currently dead metadata.
Recommend either inheriting it with the real project URL or deleting it. The
actual URL is an owner decision.

### 4.6 Documentation and example build checks

- CI covers docs (`cargo doc --workspace --no-deps --locked`, warnings denied)
  and compiles examples/benches through `clippy --all-targets`.
- Locally, `cargo doc -p vecspear-protocol -p vecspear-connectivity
  -p vecspear-transport --no-deps --locked` passed, and the single protocol
  doctest passed (`cargo test -p vecspear-protocol --doc --locked`).
- A full-workspace doc/example check could not be run reliably right now:
  concurrent agents are mid-edit in `examples/two-peers` (missing
  `counts_text` in `aggregate.rs`, and a parse error in `main.rs` at fmt time).
  This is unrelated to this round and must be re-run after those edits land.

### 4.7 Formatting state

`cargo fmt --all -- --check` **fails** on files owned by other agents. The exact
list moves while they edit; observed in this session: `punch_adversarial.rs`,
the new `punch_security_v2.rs`, and several `examples/two-peers` files (a parse
error in `main.rs` was present at one point). `cargo fmt --all` was therefore
not applied, because it would rewrite other agents' files. My files were
formatted directly and pass:

```text
rustfmt --edition 2021 --check <three touched test files>
  exit 0
```

## 5. Reproducible fuzz setup (requires network and explicit approval)

None of this ran here. Correcting the round-2 instructions: nightly is now
installed, LLVM 23 exists, but `llvm-tools`, `cargo-fuzz` and the fuzzing crates
are still missing.

```powershell
# 1. Nightly toolchain with llvm-tools (libFuzzer/sanitizers are nightly-only).
rustup toolchain install nightly --component llvm-tools

# 2. cargo-fuzz, pinned through its own lockfile.
cargo install cargo-fuzz --locked

# 3. Verify before creating anything.
cargo +nightly fuzz --version
rustc +nightly --version
clang --version   # optional; not on PATH, LLVM is at C:\Program Files\LLVM

# 4. Create fuzz/ from docs/proposals/fuzzing.md section 2 (keep the empty
#    [workspace] table), then:
cargo +nightly fuzz build

# 5. Bounded smoke run, 60 s per target.
cargo +nightly fuzz run frame_decode -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run frame_split -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run stun_response -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run ticket_decode_verify -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
# New target for the punch datagram codec:
cargo +nightly fuzz run punch_packet -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25

# 6. Triage and minimize before committing a deterministic regression case.
cargo +nightly fuzz tmin punch_packet fuzz/artifacts/punch_packet/<artifact>
cargo +nightly fuzz cmin punch_packet
```

If `cargo-fuzz` cannot link libFuzzer on Windows MSVC (unverified; `cl.exe` is
not on PATH), run the same targets on Linux or WSL: the targets are
platform-independent and never touch the network. Record the cargo-fuzz,
nightly and libFuzzer versions with every smoke result.

## 6. Blockers and limitations

1. `cargo-fuzz` is not installed; installing it needs network and approval.
2. `libfuzzer-sys` and `arbitrary` are not in the offline registry, and no
   `fuzz/` manifest can resolve them offline. Committing a broken manifest is
   not acceptable.
3. Nightly lacks the `llvm-tools` component; clang is not on PATH; MSVC `cl` is
   not on PATH. cargo-fuzz linking on Windows MSVC is unverified.
4. No 1.88 toolchain is installed, so the declared MSRV is unverified.
5. CI was reviewed statically only; this host cannot run GitHub Actions, and
   action SHAs cannot be verified offline.
6. Concurrent edits by other agents currently break workspace-wide fmt,
   clippy (`punch_paths.rs`) and the two-peers example build; focused checks for
   the files touched here are green.
7. The dependency audit uses an offline advisory snapshot; a network refresh
   may find newer advisories.
8. Allocation-proportionality of the decoders is covered structurally
   (header-first length checks, fixed buffers, ciborium's recursion limit), not
   measured with an allocator probe; a fuzz harness or an allocation-counting
   test would be needed for hard evidence. An allocator probe was deliberately
   not added because it requires `unsafe` code, which this repository avoids
   everywhere.

## 7. Files changed in this round

- `crates/vecspear-connectivity/tests/punch_packet_malformed.rs` (new)
- `crates/vecspear-protocol/tests/malformed.rs`
- `crates/vecspear-transport/tests/handshake_malformed.rs`
- `docs/proposals/verification-round3.md` (this file)

Not touched: `planned.md`, `README.md`, `.github/workflows/ci.yml`,
`punch_adversarial.rs`, `punch_reliability.rs`, `punch_paths.rs`,
`platform_udp.rs`, `replay_and_spoof.rs`, `src/punch.rs`.

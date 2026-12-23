# Release readiness checklist

Date: 2026-12-22
Phase: 1 (two-peer direct connectivity PoC)
Status: **not release ready.** There is no license, no Git history and no
real-device LAN/NAT/CGNAT evidence yet.

> Round 14 update (2026-12-23): the license is now **MIT OR Apache-2.0**
> (`LICENSE-MIT`, `LICENSE-APACHE`, `NOTICE`), and the repository has git
> history with a GitHub remote. Real-device LAN/NAT/CGNAT evidence is still
> missing, so this checklist is not release ready. The Round 10 gate counts
> below are retained as history; current counts are in `docs/testing.md`.

This is the durable summary. The point-in-time reviews are
`docs/proposals/release-readiness.md` (round 1) and
`docs/proposals/release-readiness-round2.md` (round 2); dependency licenses are
in `dependency-licenses.md`; the license options are in `license-decision.md`;
the Git plan is in `git-baseline.md`; bounded commands are in
`verification-commands.md`.

## Verified on this host (Windows, x86_64-pc-windows-msvc)

| Gate | Command | Result |
| --- | --- | --- |
| Locked metadata | `cargo metadata --locked --offline --format-version 1` | exit 0; 165 packages, 7 workspace members, 165 resolve nodes |
| Locked check | `cargo check --workspace --all-targets --locked --offline` | exit 0 (warm build) |
| Formatting | `cargo fmt --all -- --check` | exit 0 (round-3 Lead-run on the integrated tree) |
| Clippy | `cargo clippy --workspace --all-targets --locked --offline -- -D warnings` | exit 0 |
| Tests | `cargo test --workspace --locked --offline --quiet` | exit 0; 666 passed, 0 failed, 1 ignored (final Lead-run count) |
| Field-tool suite | `cargo test -p vecspear-example-two-peers --locked --offline` | exit 0; 36 passed, 0 failed (aggregate unit 24, probe unit 5, aggregate CLI 3, failure records 2, punch timeout 1, two-process 1) |
| Documentation | `cargo doc --workspace --no-deps --locked --offline` with `RUSTDOCFLAGS=-D warnings` | exit 0 |
| License inventory | `pwsh -NoProfile -File scripts/license-inventory.ps1` | exit 0; wrote 165 packages; output identical to the existing file |

## Not verified

- `.github/workflows/ci.yml` has never run: the workspace is not a Git
  repository and has no remote. Linux and macOS behavior is **unmeasured**.
  Round 2 added a documentation job (`cargo doc --workspace --no-deps
  --locked` with `-D warnings`) and `--no-fail-fast`; the gates themselves are
  unchanged.
- Real-device LAN, independent home NAT and CGNAT runs are missing; Phase 1
  acceptance stays open until they are recorded with sample sizes and failure
  kinds.
- Fuzz smoke run: not executed. A nightly toolchain and the LLVM/libFuzzer
  runtime exist on this host, but `cargo-fuzz` and the offline
  `libfuzzer-sys`/`arbitrary` crates do not, and installing them needs network
  authorization. See `docs/proposals/verification-round3.md`.

## Owner decisions still open

| # | Decision | Current state | Reference |
| --- | --- | --- | --- |
| 1 | Project license | No `LICENSE`, no manifest `license`, all rights reserved by default | `license-decision.md` |
| 2 | Toolchain pinning | `rust-toolchain.toml` floats on `stable` | `docs/proposals/release-readiness.md` |
| 3 | MSRV enforcement | `rust-version = "1.88"` declared; no CI job tests it | `docs/proposals/release-readiness.md` |
| 4 | Release profile | thin LTO + `codegen-units = 1`; strip/panic/overflow checks undecided | `docs/proposals/release-readiness.md` |
| 5 | Repository URL | `https://example.invalid/vecspear` placeholder in `Cargo.toml` | `Cargo.toml` |
| 6 | Git initialization, remote and line endings | Not a repository; `core.autocrlf=true`; no `.gitattributes` | `git-baseline.md` |
| 7 | Real-device evidence | Missing for LAN, home NAT and CGNAT | `planned.md`, `docs/connectivity.md` |
| 8 | CI action pinning | Actions use mutable tags; SHA pinning needs network access | `.github/workflows/ci.yml` |

## Dependency license posture

- 165 packages: 158 from crates.io and 7 workspace path crates.
- Only the 7 workspace crates lack a license field. No registry crate does.
- No dependency is copyleft-only. `r-efi` 5.3.0 and 7.2.0 offer
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later`; a permissive alternative applies.
- `ring` is `Apache-2.0 AND ISC`; `unicode-ident` is
  `(MIT OR Apache-2.0) AND Unicode-3.0` (retain the Unicode notice).
- Every option in `license-decision.md` (MIT OR Apache-2.0, Apache-2.0, MIT,
  MPL-2.0, AGPL-3.0) remains compatible with the current dependency set for
  distribution; see that document.

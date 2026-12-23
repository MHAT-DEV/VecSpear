# Release readiness review

Date: 2026-12-22
Scope: Phase 1 repository engineering and release readiness. Read-only review;
no source, tests, examples or Cargo manifests were changed. CI and release docs
were added under `.github/`, `scripts/` and `docs/release/`.

## Baseline evidence

- Workspace: Rust, resolver 2, edition 2021, `rust-version = "1.88"`,
  version `0.1.0`, `publish = false`.
- Recorded baseline at task start: `cargo fmt --all -- --check` passes,
  `cargo clippy --workspace --all-targets -- -D warnings` passes and
  `cargo test --workspace` reports 254 passed, 0 failed, 1 ignored (the punch
  ack-drain benchmark).
- Verification in this review (workspace shared with concurrent agents, so
  counts can move): `cargo fmt --all -- --check` exit 0;
  `cargo check --workspace --all-targets --locked --offline` exit 0 (warm build,
  1.84 s); `cargo clippy --workspace --all-targets --locked --offline -- -D
  warnings` exit 0; `cargo test --workspace --locked --offline --quiet` exit 0
  with 266 passed, 0 failed, 1 ignored. The higher test count than the task
  baseline reflects concurrent changes in the shared workspace, not this
  review. No source file was touched here.
- `cargo metadata --locked --offline --format-version 1` exits 0 and reports
  165 packages, 7 workspace members and 165 resolve nodes. This proves the
  `Cargo.lock` in the workspace is complete for the current dependency set.
- This directory is not a git repository. See `docs/release/git-baseline.md`.
- Local toolchain: `stable-x86_64-pc-windows-msvc`, rustc/cargo 1.99.1,
  selected through `rust-toolchain.toml`.

## Toolchain reproducibility

Finding: `rust-toolchain.toml` requests `channel = "stable"` with `rustfmt` and
`clippy`. That is convenient but not reproducible: a release built today and one
built in six months use different compilers, rustfmt and clippy. The MSRV is
declared as 1.88 but is not tested by CI.

Options (owner/lead decision):

- Pin an exact channel such as `channel = "1.99.1"` and update it deliberately.
- Keep floating `stable` and record the exact `rustc -Vv` in each release.
- Add an MSRV job for 1.88 if the MSRV promise is meant to be enforced.
  `rust-version = "1.88"` is declared but not tested by CI today.

CI now prints `rustc -Vv` and `cargo -V` so every run records the effective
toolchain.

## Lockfile and dependency sources

- `Cargo.lock` is present in the workspace (lockfile version 4) and must be
  committed once Git is initialized.
- All 158 external packages resolve to
  `registry+https://github.com/rust-lang/crates.io-index`; there are no git
  sources. The other 7 packages are workspace path members.
- Duplicate crate versions exist (`getrandom` 0.2/0.3/0.4, `rand` 0.9/0.10,
  `sha2` 0.10/0.11, `syn` 2/3, `windows-sys` 0.52/0.61/0.101, and others). They
  come from the dependency graph, not from workspace manifests; consolidating
  them is not a release blocker.
- CI uses `--locked` for clippy and tests so the lockfile is authoritative.
- No `cargo update`/`cargo outdated` was run (no network).

## Release profile

`Cargo.toml` sets `[profile.release] lto = "thin"` and `codegen-units = 1`.
Defaults remain for everything else: `panic = "unwind"`, `debug = 0`,
`strip = "none"`, `overflow-checks = false`, `incremental = false`.

Considerations, none applied here:

- `strip`: Windows keeps symbols in separate `.pdb` files (already gitignored);
  other platforms embed them. Stripping reduces artifact size but removes
  crash-report symbolization. Decide per distribution channel.
- `panic = "abort"`: smaller binaries but changes behavior for `catch_unwind`
  and test harnesses; evaluate before changing.
- `overflow-checks` in release: a security/protocol library may want them on at
  the cost of performance.
- The current profile is already optimized for a small dependency tree
  (`codegen-units = 1` trades build time for runtime).

## Workspace and release metadata

- Six library crates plus `examples/two-peers`; all workspace-pinned to
  `0.1.0` through `[workspace.package]`.
- Internal dependencies are path-only (`workspace.dependencies`). That is
  correct for a monorepo and incompatible with publishing as-is, but
  `publish = false` makes the intent explicit.
- `repository = "https://example.invalid/vecspear"` is a placeholder.
- No `license`, `authors`, `homepage`, `documentation`, `keywords` or
  `categories` fields. License is an owner decision:
  `docs/release/license-decision.md`.
- No `rustfmt.toml`, `clippy.toml`, `.cargo/config.toml` or `.gitattributes`.
  Defaults are used; formatting therefore also depends on the toolchain version.

## Windows-specific notes

- The active host toolchain is `x86_64-pc-windows-msvc`; a Visual Studio Build
  Tools / MSVC installation is required.
- `.gitignore` covers `*.pdb` and `/target`; nothing else from a Windows build
  leaks into the tree today.
- The codebase already handles `WSAEMSGSIZE` for oversized UDP datagrams, and
  tests run over loopback. The CI matrix will add Linux and macOS coverage once
  it runs.
- `examples/two-peers` uses `$env:TEMP` in its documented demo; that is correct
  for a Windows host.
- No Windows-only `cfg` code was added or changed by this review.

## Linux and macOS compatibility (unmeasured)

- A search of `crates/` and `examples/` found no `cfg(windows)`,
  `cfg(unix)`, `cfg(target_os ...)`, `cfg!(...)` or direct `libc`/`windows-sys`
  use in workspace code. There are no platform-gated compile paths to review.
- Dependencies (tokio, quinn, rustls, ring, rcgen) support all three CI
  operating systems.
- IPv6-dependent tests are written to skip when the host cannot bind `::1`
  (`platform_transport.rs`, `reliability.rs`).
- Process-spawning tests use `CARGO_BIN_EXE_*` and `std::env::temp_dir()`,
  which are portable.
- Real socket, ICMP, firewall and NAT behavior on Linux and macOS is
  **unmeasured**: this review ran on one Windows host only. The 3-OS CI matrix
  is the first planned measurement, and it has not run.

## CI

`.github/workflows/ci.yml` runs on push to `main`, pull requests and manual
dispatch, with a 3-OS matrix (Ubuntu, Windows, macOS). Each job runs:

1. `cargo fmt --all -- --check`
2. `cargo clippy --workspace --all-targets --locked -- -D warnings`
3. `cargo test --workspace --locked`

It uses `dtolnay/rust-toolchain@stable` plus `Swatinem/rust-cache@v2`, requests
`contents: read` only, and has no publish, deploy or secret usage. The workflow
has not been run on GitHub yet (no repository exists), so its runtime is
unmeasured.

Review findings:

- The 3-OS matrix is syntactically correct. `fail-fast: false` keeps all OS
  results, and the 30-minute job timeout bounds hangs.
- `--locked` is present on both dependency-resolving commands (clippy and
  test). `cargo fmt` does not resolve dependencies, so it needs no lock flag.
- Permissions are read-only at workflow level. Concurrency cancels superseded
  runs per ref.
- Every step is a plain `cargo` command, so the Windows default PowerShell
  shell is as portable as bash. There are no bash-only expressions.
- Applied in this review: `persist-credentials: false` on checkout (no later
  git command needs the token), `RUST_BACKTRACE=1`, and a step that prints
  `rustc -Vv` and `cargo -V`.
- Residual risks: actions are referenced by mutable tags rather than commit
  SHAs (pinning needs network access); the toolchain floats on `stable`; there
  is no `.gitattributes` yet, so checkout line endings depend on
  `core.autocrlf`; and the workflow has never executed.

## Release blockers and owner decisions

Canonical checklist: `docs/release/readiness-checklist.md`.

1. No git repository and no history. Initialization plan:
   `docs/release/git-baseline.md`. `core.autocrlf=true` is set on this host; a
   line-ending policy (`.gitattributes`) should be decided before the first
   commit.
2. License undecided: no `LICENSE`, no manifest `license` field
   (`docs/release/license-decision.md`).
3. Phase 1 acceptance is still open: real-device LAN, independent NAT and
   CGNAT evidence is missing (tracked in `planned.md`).
4. Placeholder repository URL (`https://example.invalid/vecspear`).
5. Toolchain pinning policy (floating `stable` today).
6. MSRV enforcement: `rust-version = "1.88"` is declared but no CI job tests it.
7. Release profile hardening (strip/panic/overflow checks) is undecided.
8. CI action pinning (tags today; SHA pinning needs network access).

## Recommended next steps

- Add `.gitattributes` if a single line-ending policy is wanted, then initialize
  git and run the workflow on the first pushed commit.
- Make the license decision and add `LICENSE` plus the manifest field.
- Decide the toolchain pinning and MSRV policies before tagging a release.
- Keep `--locked` in every release build and record `rustc -Vv` in release notes.

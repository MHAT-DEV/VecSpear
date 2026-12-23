# Verification commands

Bounded commands that CI or an operator can run when the environment supports
them. All commands run from the repository root. `--offline` needs a populated
Cargo cache (this workspace has one); drop it when the cache is cold.
`--locked` is required everywhere so `Cargo.lock` stays authoritative.

No result is claimed here. Record the exact command, exit code and output next
to any number you quote.

## 1. Gates

CI runs the first three on Ubuntu, Windows and macOS, and the documentation
check on Ubuntu:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
cargo doc --workspace --no-deps --locked
```

Offline variant for a warm cache:

```powershell
cargo metadata --locked --offline --format-version 1
cargo clippy --workspace --all-targets --locked --offline -- -D warnings
cargo test --workspace --locked --offline --quiet
cargo doc --workspace --no-deps --locked --offline
```

Expected shape: every command exits 0. `cargo metadata` prints a large JSON
document; check `packages`, `workspace_members` and `resolve.nodes` rather than
reading it. The test run prints one `test result:` line per binary; sum them.
Counts move while agents work, so record the count you saw and the date.

The workspace run includes the security and reliability targets:
`vecspear-transport` (`direct_only`, `auth_security`, `admission`),
`vecspear-connectivity` (`replay_and_spoof`, `replay_lifecycle`,
`platform_udp`) and `vecspear-runtime` (`reliability`). To re-run one:

```powershell
cargo test -p vecspear-transport --test direct_only --locked --offline
cargo test -p vecspear-connectivity --test replay_lifecycle --locked --offline
cargo test -p vecspear-runtime --test reliability --locked --offline
```

Roadmap check for documentation warnings:

```powershell
$env:RUSTDOCFLAGS = "-D warnings"
cargo doc --workspace --no-deps --locked --offline
Remove-Item Env:RUSTDOCFLAGS
```

## 2. Focused field-tool suite

```powershell
cargo test -p vecspear-example-two-peers --locked --offline
cargo clippy -p vecspear-example-two-peers --all-targets --locked --offline -- -D warnings
```

Covers the `two-peers` probe, the `aggregate` binary, the aggregate CLI test and
the two-process directory exchange. It prints a `TICKET` line and exchanges
messages over loopback; it needs no second device.

## 3. Benchmarks (bounded, single host)

```powershell
cargo bench -p vecspear-protocol --bench codec
cargo bench -p vecspear-runtime --bench loopback
cargo test -p vecspear-connectivity --locked --offline bench_ack_drain_old_vs_new -- --ignored --nocapture
```

The first two use `harness = false` bench binaries; the third is the ignored
punch ack-drain benchmark (20 samples). They are loopback-only and say nothing
about radio, queueing or NAT behavior. Run them on a quiet host and treat small
differences as noise.

## 4. Same-host probe smoke (two processes)

`--dir` is only for same-host or shared-filesystem ticket exchange. Use a
scratch directory under the session temp folder:

```powershell
$dir = Join-Path $env:TEMP "vs-smoke"; New-Item -ItemType Directory -Force $dir | Out-Null
# terminal 1
cargo run -p vecspear-example-two-peers -- --role listen --dir $dir --attempts 3 --messages 3 --json-out "$dir\listen.jsonl"
# terminal 2
cargo run -p vecspear-example-two-peers -- --role dial --dir $dir --attempts 3 --messages 3 --json-out "$dir\dial.jsonl"
```

Then aggregate each class/role directory separately:

```powershell
cargo run -p vecspear-example-two-peers --bin aggregate -- (Get-ChildItem "$dir\*.jsonl" | ForEach-Object FullName)
cargo run -p vecspear-example-two-peers --bin aggregate -- (Get-ChildItem "$dir\*.jsonl" | ForEach-Object FullName) --json | Set-Content "$dir\report.json"
```

Same-host results are labeled `same-host`, never NAT traversal. `--dir` runs
are not field evidence.

## 5. Two-device field runs

Interactive and environment-dependent: they need two devices, firewall access
and a real network path. See `docs/connectivity.md` section 9 for LAN IPv4,
LAN IPv6, independent home NAT and CGNAT. `--peer-ticket-stdin` is the
two-device exchange mode; one attempt per invocation.

## 6. Cannot run in this workspace

- GitHub Actions itself: the workspace is not a Git repository and has no
  remote. The workflow file can only be reviewed locally.
- Coverage-guided fuzzing: no nightly, `cargo-fuzz`, LLVM/libFuzzer or fuzzing
  crates are available offline.
- Real-device NAT/CGNAT evidence: one host, no independent NAT or second device.

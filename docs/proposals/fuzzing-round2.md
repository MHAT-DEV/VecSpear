# Fuzzing round 2: parser resilience

Status: **coverage-guided fuzzing NOT executed** (offline toolchain blockers,
unchanged); the deterministic malformed-input suite was extended instead.
Date: 2026-12-22. Environment: Windows 11, Rust 1.99.1 stable
(x86_64-pc-windows-msvc), single host, no network permission.

No `fuzz/` crate was committed. An isolated manifest that cannot resolve
`libfuzzer-sys` offline would be a broken manifest, which the task rules forbid.
Nothing here relays or forwards application payload.

## 1. Toolchain evidence (measured this session, nothing installed)

| Check | Command | Result |
| --- | --- | --- |
| Compiler | `rustc --version` | `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, stable |
| Toolchains | `rustup toolchain list` | `stable-x86_64-pc-windows-msvc` (active, default), `1.99.1-x86_64-pc-windows-msvc`; **no nightly** |
| Components | `rustup component list --installed` | cargo, clippy, rust-docs, rust-src, rust-std (wasm32 + x86_64-msvc), rustc, rustfmt; **no llvm-tools** |
| Targets | `rustup target list --installed` | `wasm32-unknown-unknown`, `x86_64-pc-windows-msvc` |
| cargo-fuzz | `cargo fuzz --version` | `error: no such command: fuzz` |
| cargo-fuzz binary | `~/.cargo/bin` listing | absent (audit, cache, clippy, fmt, miri, tauri, ... only) |
| LLVM/Clang | `clang --version`, `llvm-config --version` | not found on `PATH` |
| libFuzzer runtime | no LLVM tools component or clang installation | unavailable |
| `libfuzzer-sys` | local `~/.cargo/registry/{cache,src}` | absent |
| `arbitrary` | local `~/.cargo/registry/{cache,src}` | absent (only `uuid`'s internal `arbitrary_support.rs` file matches the name) |
| Network | task rule | downloads are not permitted; installing cargo-fuzz or nightly needs approval |

Conclusion: **not available**. No nightly, no cargo-fuzz, no
LLVM/libFuzzer, and the fuzzing crates are not in the offline registry.
Whether cargo-fuzz links libFuzzer on this Windows MSVC host is therefore
unverified. Fuzz smoke result: **not executed**, 0 executions, 0 findings.

## 2. Documented targets

Same four targets as `docs/proposals/fuzzing.md` (target sketches and the full
manifest live there in section 2):

| Target | Entry point | Invariant |
| --- | --- | --- |
| `frame_decode` | `vecspear_protocol::decode` under `Limits::DEFAULT` | no panic; accepted frames re-encode and decode identically |
| `frame_split` | `decode` fed arbitrary chunk boundaries | no panic; no read past `ABSOLUTE_MAX_FRAME_BYTES + 5` |
| `stun_response` | `vecspear_connectivity::stun::parse_binding_response` | no panic; no allocation proportional to declared lengths |
| `ticket_decode_verify` | `Ticket::decode` then `verify` under loopback and default policy | bounded by `MAX_TICKET_CHARS`; no panic |

The transport `FrameReader` is crate-private, so it has no direct target; it is
covered through `frame_split` (codec) and
`crates/vecspear-transport/tests/handshake_malformed.rs` over a real QUIC
stream.

## 3. Deterministic regression tests added this round

No new dependency was used. These are the committed seed corpus and the
property-style substitute while fuzzing is blocked.

`crates/vecspear-protocol/tests/malformed.rs` - now 19 tests (was 14). Added:

- every two-chunk split of every valid frame decodes identically, and an
  incomplete decode neither consumes nor rewrites the buffered prefix;
- single-byte mutations (0x00 and 0xff at every offset) never panic, and any
  accepted mutation re-encodes and decodes identically;
- a header declaring `ABSOLUTE_MAX_FRAME_BYTES` does not resize or consume the
  buffer, and one byte over is rejected from the header alone;
- a frame exactly at the configured limit round-trips, one byte less is
  `FrameTooLarge`;
- trailing bytes are reported with the exact count for every frame kind.

`crates/vecspear-connectivity/tests/parser_malformed.rs` - now 36 tests
(was 25). Added five STUN tests:

- structured mutations (every offset set to 0x00/0xff/xor) and every prefix of
  a valid response do not panic;
- repeated mapped attributes are last-wins, XOR wins regardless of order, and
  a later malformed attribute is never masked;
- full-size datagrams of empty attribute headers terminate, and hundreds of
  them before a valid mapped address still parse;
- the declared message length bounds attribute parsing in both directions;
- family 0, cross-family value lengths and a maximal `u16` attribute length are
  validated without reading past the message.

Added six ticket tests:

- hostile CBOR shapes (array, 2^64 array/map declarations, indefinite map,
  null, integer, non-text key, nested arrays, duplicate envelope field) are
  rejected;
- signature lengths 0/1/63/65/128 and nonce lengths 0/1/15/17/32 are rejected;
- signatures over an alternate domain, no domain, or no NUL separator fail
  verification;
- policy boundaries: exactly 16 candidates accepted and 17 rejected,
  IPv4-mapped loopback judged as IPv4, `allow_unspecified` honored,
  documentation IPv6 at port 65535 accepted;
- a deterministic structured random ticket corpus (513 inputs) stays bounded;
- a text exactly at `MAX_TICKET_CHARS` with a valid prefix is bounded (not
  `TooLong`).

Two existing tests were widened instead of duplicated: unsupported versions
now cover 0, 2 and `u16::MAX`; the candidate-policy matrix adds IPv6 loopback,
unspecified and multicast.

`crates/vecspear-transport/tests/handshake_malformed.rs` - now 11 tests
(was 7). Added:

- header truncation at every length 0..=5 ends in a typed stream error;
- a repeated Hello, or Ping/Pong where Auth is required, is
  `UnexpectedFrame`;
- an unknown kind after a valid Hello is `UnsupportedKind`;
- a frame with declared length exactly at `DEFAULT_MAX_FRAME_BYTES` is read
  within the bound and rejected as malformed CBOR (no hang, no over-read).

### Executed results

```text
cargo test -p vecspear-protocol -p vecspear-connectivity -p vecspear-transport
  vecspear-protocol tests/malformed.rs         19 passed; 0 failed
  vecspear-connectivity tests/parser_malformed.rs  36 passed; 0 failed
  vecspear-transport tests/handshake_malformed.rs  11 passed; 0 failed
  all binaries in the three packages: 0 failed

cargo clippy -p vecspear-protocol -p vecspear-connectivity -p vecspear-transport --all-targets -- -D warnings
  pass
```

No panic, hang or oversized allocation was found. Test counts are not a
security proof.

## 4. Resource limits the targets and tests respect

| Layer | Limit | Value |
| --- | --- | --- |
| Frame | default / absolute frame body + kind | 64 KiB / 1 MiB (`Limits`) |
| Frame | application payload | 48 KiB |
| Frame | protocol string / close reason / error message | 32 / 256 / 256 bytes |
| Ticket | encoded text / lifetime / candidates | 8192 chars / 24 h / 16 |
| STUN | receive datagram | 1500 bytes; parser allocates nothing |
| Transport | bidi streams / pending handshakes / accept attempts | 16 / 16 / 64 |

Any allocation proportional to an attacker-declared length is a finding, not a
limit to raise.

## 5. Corpus management

- **Seed corpus**: the byte vectors in the three regression files above, valid
  frames of every kind, valid v4/v6 STUN responses (including RFC 5769
  vectors), valid tickets, and one seed per error class (bad cookie, bad txid,
  trailing bytes, bad CBOR, bad base64, bad signature, unsupported version).
- **Storage**: `fuzz/corpus/<target>/` is committed (small, reviewable);
  `fuzz/artifacts/` and `fuzz/coverage/` are gitignored. Corpus inputs are
  bytes only, never secrets or real addresses.
- **Minimization**: `cargo +nightly fuzz tmin <target> <artifact>` then
  `cmin <target>` before committing. Every minimized crash becomes a
  deterministic case in the regression files with its exact expected error.
- **Growth policy**: one seed per parser state and error class, not thousands
  of near-duplicates; refresh when the wire format or a limit changes.
- **Isolation**: `fuzz/` carries its own empty `[workspace]` table and is never
  a member of the root workspace, so `cargo test` and `cargo clippy` at the
  root never see it. Verify with `cargo metadata` before committing it.

## 6. CI policy

Fuzzing is **never** part of `cargo test`, the normal gate, or the inner loop.
When a toolchain exists:

- optional scheduled or manually dispatched job with a fixed budget:
  60 s per target for smoke, 10 min per target nightly;
- `-rss_limit_mb=2048 -timeout=25`, artifacts uploaded on failure;
- a crash is fixed or captured as a deterministic regression test before the
  job can be green;
- no target touches the network: every input is a byte slice.

The current three-OS workflow keeps running only fmt, clippy and tests.

## 7. Reproducible bootstrap on a network-enabled machine

Requires network access and explicit approval. None of this ran here.

```powershell
# 1. Nightly toolchain (libFuzzer and sanitizers are nightly-only).
rustup toolchain install nightly --component llvm-tools

# 2. cargo-fuzz, pinned through the lockfile.
cargo install cargo-fuzz --locked

# 3. Verify before creating anything.
cargo +nightly fuzz --version
rustc +nightly --version
clang --version        # optional; libfuzzer-sys builds its C++ runtime via cc

# 4. From the repository root, create fuzz/ from the layout in
#    docs/proposals/fuzzing.md section 2. Keep the empty [workspace] table.
cargo +nightly fuzz build

# 5. Bounded smoke run, 60 s per target.
cargo +nightly fuzz run frame_decode -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run frame_split -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run stun_response -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run ticket_decode_verify -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25

# 6. Triage, minimize, then commit a deterministic regression case.
cargo +nightly fuzz tmin frame_decode fuzz/artifacts/frame_decode/<artifact>
cargo +nightly fuzz cmin frame_decode
```

Record the cargo-fuzz, nightly and libFuzzer versions with the smoke results.
If cargo-fuzz cannot link libFuzzer on Windows MSVC, run the same targets on
Linux or WSL; the targets are platform-independent and never touch the network.

## 8. Interface requests

- Transport owner: if `FrameReader` becomes public or gains a byte-slice
  constructor, add it as a fuzz target so split reads are fuzzed directly.
- CI owner: add the scheduled fuzz job only after the toolchain question is
  settled; do not add fuzzing to the normal gate.
- No source-code change is requested by this round.

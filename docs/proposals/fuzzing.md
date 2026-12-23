# Fuzzing and parser quality (Phase 1)

Status: proposal plus committed deterministic regression tests. Direct-only
transport is unchanged: nothing here relays or forwards application payload.

No `fuzz/` crate was committed in this pass. `cargo-fuzz`/libFuzzer cannot be
built or run in this environment, and the task rule is explicit: do not leave a
broken manifest. The exact blocker, the intended layout and copy-paste
commands are recorded below instead.

## 1. Toolchain evaluation (measured 2026-12-22)

This was reassessed in a later session with the same result: the toolchain is
still absent, so no `fuzz/` crate is committed. An isolated manifest that
cannot resolve `libfuzzer-sys` offline would be a broken manifest, which the
task rules forbid.

| Check | Command | Result |
| --- | --- | --- |
| Compiler | `rustc --version` | `rustc 1.99.1 (58cf8f9c3 2026-10-13)`, stable |
| Host | `rustup toolchain list` | `stable-x86_64-pc-windows-msvc` (active, default) and `1.99.1-x86_64-pc-windows-msvc`; **no nightly** |
| Installed targets | `rustup target list --installed` | `wasm32-unknown-unknown`, `x86_64-pc-windows-msvc` |
| Installed components | `rustup component list --installed` | cargo, clippy, docs, rust-src, std, rustc, rustfmt; **no llvm-tools** |
| cargo-fuzz | `cargo fuzz --version` | `error: no such command: fuzz` |
| cargo-fuzz binary | `~/.cargo/bin` listing | absent (audit, cache, clippy, fmt, miri, tauri, ... only) |
| libfuzzer-sys, arbitrary | local cargo registry cache and `src` | absent |
| LLVM/Clang | `clang --version`, `llvm-config --version` | not found on `PATH` |
| libFuzzer runtime | `*fuzzer*` files under `rustc --print sysroot` | none |
| Network | task rule | downloads are not permitted; installing cargo-fuzz or nightly needs approval |

Conclusion: **not available**. `cargo-fuzz` is not installed, there is no nightly
toolchain, no LLVM/libFuzzer toolchain or runtime is present, and the fuzzing
crates are not in the offline registry. Whether cargo-fuzz works on this Windows
MSVC host at all is therefore unverified. No fuzz target was executed: **not
executed, blocked by the missing toolchain**.

## 2. Intended target layout (not committed yet)

The fuzz package must stay outside the main workspace. An empty `[workspace]`
table in its manifest is the standard cargo-fuzz opt-out; normal `cargo build`
and `cargo test` in the root never see it.

```text
fuzz/
├── Cargo.toml
├── .gitignore              # /artifacts, /coverage
├── fuzz_targets/
│   ├── frame_decode.rs
│   ├── frame_split.rs
│   ├── stun_response.rs
│   └── ticket_decode_verify.rs
├── corpus/
│   ├── frame_decode/
│   ├── frame_split/
│   ├── stun_response/
│   └── ticket_decode_verify/
└── artifacts/              # generated, never committed
```

`fuzz/Cargo.toml`:

```toml
[package]
name = "vecspear-fuzz"
version = "0.0.0"
publish = false
edition = "2021"

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"
bytes = "1.12"
ciborium = "0.2"
serde = { version = "1.0", features = ["derive"] }
serde_bytes = "0.11"
base64 = "0.22"
vecspear-core = { path = "../crates/vecspear-core" }
vecspear-identity = { path = "../crates/vecspear-identity" }
vecspear-protocol = { path = "../crates/vecspear-protocol" }
vecspear-connectivity = { path = "../crates/vecspear-connectivity" }

# Opt out of the root workspace.
[workspace]

[[bin]]
name = "frame_decode"
path = "fuzz_targets/frame_decode.rs"
test = false
doc = false
bench = false

[[bin]]
name = "frame_split"
path = "fuzz_targets/frame_split.rs"
test = false
doc = false
bench = false

[[bin]]
name = "stun_response"
path = "fuzz_targets/stun_response.rs"
test = false
doc = false
bench = false

[[bin]]
name = "ticket_decode_verify"
path = "fuzz_targets/ticket_decode_verify.rs"
test = false
doc = false
bench = false
```

### Target sketches

`frame_decode.rs` - CBOR/frame decoding, bounded by `Limits`:

```rust
#![no_main]
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use vecspear_core::Limits;
use vecspear_protocol::{decode, encode};

fuzz_target!(|data: &[u8]| {
    let limits = Limits::DEFAULT;
    let mut buf = BytesMut::from(data);
    if let Ok(Some(frame)) = decode(&mut buf, &limits) {
        // Anything accepted must re-encode and decode identically.
        let mut out = BytesMut::new();
        encode(&frame, &mut out, &limits).unwrap();
        assert_eq!(decode(&mut out, &limits).unwrap(), Some(frame));
    }
});
```

`frame_split.rs` - length-prefixed parsing across arbitrary chunk boundaries:

```rust
#![no_main]
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;
use vecspear_core::{Limits, ABSOLUTE_MAX_FRAME_BYTES};
use vecspear_protocol::decode;

fuzz_target!(|data: &[u8]| {
    let limits = Limits::DEFAULT;
    let mut buf = BytesMut::new();
    let mut rest = data;
    while !rest.is_empty() {
        let n = ((rest[0] as usize) % 64 + 1).min(rest.len());
        buf.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
        loop {
            match decode(&mut buf, &limits) {
                Ok(Some(_)) => continue,
                Ok(None) => break,
                Err(_) => return,
            }
        }
        if buf.len() > ABSOLUTE_MAX_FRAME_BYTES + 5 {
            return;
        }
    }
});
```

`stun_response.rs` - STUN response parsing:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use vecspear_connectivity::stun::parse_binding_response;

fuzz_target!(|data: &[u8]| {
    if data.len() < 12 {
        return;
    }
    let txid: [u8; 12] = data[..12].try_into().unwrap();
    let _ = parse_binding_response(&data[12..], &txid);
});
```

`ticket_decode_verify.rs` - ticket decoding, signature validation and policy
verification:

```rust
#![no_main]
use libfuzzer_sys::fuzz_target;
use vecspear_connectivity::ticket::{Ticket, MAX_TICKET_CHARS};
use vecspear_connectivity::CandidatePolicy;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else { return };
    if text.len() > MAX_TICKET_CHARS {
        return;
    }
    if let Ok(ticket) = Ticket::decode(text) {
        let _ = ticket.verify(&CandidatePolicy::loopback_for_tests(), 1_000_000);
        let _ = ticket.verify(&CandidatePolicy::default(), 1_000_000);
    }
});
```

The transport `FrameReader` is crate-private, so it has no direct fuzz target.
Its behavior is covered by `frame_split` (the codec) and by
`crates/vecspear-transport/tests/handshake_malformed.rs` (the reader over a real
QUIC stream).

## 3. Deterministic regression tests (committed)

These run in the normal test suite and are the seed corpus in disguise:

| File | Tests | Covers |
| --- | --- | --- |
| `crates/vecspear-protocol/tests/malformed.rs` | 14 | every prefix of every valid frame kind is `Ok(None)`; zero/oversized declared lengths rejected from the header alone; declared length shorter than the body is malformed; configured frame limit is the effective decode bound and rejects on encode; invalid `Limits`; malformed CBOR for all seven kinds; trailing bytes; unknown kind; protocol/close/error field bounds; payload bound on encode and decode; concatenated frames; 2048-sample deterministic byte corpus with re-encode round-trip |
| `crates/vecspear-connectivity/tests/parser_malformed.rs` | 25 | STUN header truncation/mismatch, bad cookie/transaction id, attribute overrun, bad family and address lengths, missing mapped address, trailing/partial attributes, a malformed attribute after a valid mapped address fails closed, 1028-sample corpus; ticket bad prefix/base64/CBOR/unknown field/trailing bytes, incomplete or mistyped envelopes, every prefix and single-byte mutation, 4 GiB declared CBOR length, bad nonce length, unknown candidate kind, bad signature, unsupported version, time windows and inclusive expiry/clock-skew boundaries, `u64::MAX` time, empty/duplicate/too many candidates, loopback/unspecified/multicast/broadcast/link-local/port-zero policy, invalid policy, issue-side failures |
| `crates/vecspear-transport/tests/handshake_malformed.rs` | 7 | malformed handshake bytes over a real QUIC connection: codec errors, sequence errors, self-connection, wrong protocol, oversized protocol string, auth key mismatch, bad signature, truncated stream, malformed and truncated frames after a valid Hello, peer mismatch keeps accepting until deadline, stalled handshake hits `HandshakeTimeout` |

Observed result of this pass: all 46 tests pass; no panic, hang or oversized
allocation was found. These counts are not a security proof.

## 4. Input-size and resource limits

| Layer | Limit | Value | Enforced by |
| --- | --- | --- | --- |
| Frame | default frame body + kind | 64 KiB (`DEFAULT_MAX_FRAME_BYTES`) | `Limits` in `vecspear-core`, checked before body read |
| Frame | absolute frame body + kind | 1 MiB (`ABSOLUTE_MAX_FRAME_BYTES`) | `Limits::validate` |
| Frame | application payload | 48 KiB (`DEFAULT_MAX_PAYLOAD_BYTES`) | `Limits` on encode and decode |
| Frame | protocol string | 32 bytes | `MAX_PROTOCOL_STRING` |
| Frame | close reason | 256 bytes | `MAX_CLOSE_REASON` |
| Frame | error message | 256 bytes | `MAX_ERROR_MESSAGE` |
| Ticket | encoded text | 8192 chars (`MAX_TICKET_CHARS`) | checked before base64 decode |
| Ticket | lifetime | 24 h (`MAX_TICKET_TTL`), 300 s clock skew | `verify` |
| Ticket | candidates | 16 (`MAX_CANDIDATES`) | `CandidatePolicy` |
| Ticket | replay cache | 1024 entries, 4 in flight (ADR 0012) | `ReplayConfig` |
| STUN | receive datagram | 1500 bytes | caller buffer in `discover_mapped_address`; parser allocates nothing |
| Transport | concurrent bidi streams | 16 | `TransportConfig` |
| Transport | pending incoming handshakes | 16 | `TransportConfig` |
| Transport | accept attempts | 64 | `TransportConfig` |

Fuzz targets must respect the same bounds: cap input length (1 MiB for frame
targets, 8 KiB of text for the ticket target), never lower a limit to make a
crash easier to reach, and treat any allocation proportional to an attacker
declared length as a finding.

## 5. Corpus management

- **Seed corpus**: start from the byte vectors in the three regression test
  files, valid frames of every kind, valid v4/v6 STUN responses (including the
  RFC 5769 vectors already used by `stun.rs` unit tests), valid tickets, and one
  seed per known error class (bad cookie, bad txid, trailing bytes, bad CBOR,
  bad base64, bad signature, unsupported version).
- **Storage**: `fuzz/corpus/<target>/` is committed because it is small and
  reviewable; `fuzz/artifacts/` and `fuzz/coverage/` are gitignored. Corpus
  files are inputs only, never secrets or real addresses.
- **Minimization**: after a crash, `cargo +nightly fuzz tmin <target>
  <artifact>` and `cargo +nightly fuzz cmin <target>` before committing. Every
  minimized crash becomes a deterministic test in the regression files above,
  with the exact expected error.
- **Growth policy**: prefer breadth (one seed per parser state) over thousands
  of near-duplicates; refresh only when the wire format or a limit changes.

## 6. CI policy

Fuzzing is **never** part of `cargo test`, the normal gate or a developer's
inner loop. If a toolchain becomes available:

- optional scheduled or manually dispatched job, fixed budget:
  60 s per target for a smoke run, 10 min per target nightly;
- `-rss_limit_mb=2048 -timeout=25`, artifacts uploaded on failure;
- a crash is fixed or a deterministic regression test is added before the job
  can be green;
- no fuzz target runs against the network: all inputs are byte slices.

## 7. Reproducible bootstrap on a network-enabled machine

Requires network access and explicit approval. None of this ran in the offline
environment. The targets contain no platform-specific code and do not touch the
network; every input is a byte slice.

```powershell
# 1. Nightly toolchain (libFuzzer and sanitizers are nightly-only).
rustup toolchain install nightly --component llvm-tools

# 2. cargo-fuzz (pin through the lockfile).
cargo install cargo-fuzz --locked

# 3. Verify the toolchain before creating anything.
cargo +nightly fuzz --version
rustc +nightly --version
clang --version        # optional; libfuzzer-sys builds its C++ runtime via cc

# 4. From the repository root: create fuzz/ from the layout in section 2.
#    Keep the empty [workspace] table so the root workspace never sees it.
cargo +nightly fuzz build

# 5. Bounded smoke run, 60 s per target (fixed budget, no unbounded run).
cargo +nightly fuzz run frame_decode -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run frame_split -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run stun_response -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25
cargo +nightly fuzz run ticket_decode_verify -- -max_total_time=60 -rss_limit_mb=2048 -timeout=25

# 6. Triage any artifact, then commit it as a deterministic regression case.
cargo +nightly fuzz tmin frame_decode fuzz/artifacts/frame_decode/<artifact>
cargo +nightly fuzz cmin frame_decode
```

If cargo-fuzz cannot link libFuzzer on Windows MSVC, run the same targets on a
Linux host or WSL. Before committing `fuzz/`, confirm that
`cargo metadata` at the repository root does not list it as a workspace member
and that root `cargo test` is unchanged. Record the cargo-fuzz, nightly and
libFuzzer versions next to the smoke-run results.

## 8. Interface requests

- Transport owner: if `FrameReader` becomes public (or gains a byte-slice
  constructor), add it to the fuzz layout so split reads can be fuzzed directly.
- CI owner: add the scheduled job only after the toolchain question is settled;
  do not add fuzzing to the normal gate.
- No source-code change is requested by this proposal.

# License decision

Status: **DECIDED (Round 14): MIT OR Apache-2.0.** The owner requested the
dual license. Users may choose either license; they do not comply with both.

Decision record (2026-12-23):

- Repository history shows one author identity, `MHAT-DEV
  <29307350+MHAT-DEV@users.noreply.github.com>`, so the current project code has
  a single ownership chain and can be relicensed by the owner. No other
  contributor's work is present in the git history.
- Project code, examples and the C ABI are `MIT OR Apache-2.0`.
- Third-party dependencies keep their own licenses and are not covered by the
  project license. The inventory in `docs/release/dependency-licenses.md`
  remains the third-party record.
- `LICENSE-MIT`, `LICENSE-APACHE` and `NOTICE` exist. Every workspace member
  inherits `license.workspace = true`.
- Source files carry no SPDX headers. The existing repository convention has no
  per-file headers, so the manifest metadata and the three root files are the
  single declaration. New files should not invent a different convention.
- Still open: CLA/DCO policy for future contributions, trademark policy and
  whether a future specification uses the same license. These do not block the
  current code license.

The earlier option analysis is retained below as history.

This document only lays out realistic options and their consequences; the
original text made no recommendation.

Original current state (before the decision):

- No `LICENSE` file exists.
- `Cargo.toml` has no `license` field in `[workspace.package]`; `publish = false`.
- `README.md` says the choice is pending.
- All six workspace libraries and the example crate are currently
  `license = none`, which means "all rights reserved" by default.

## Options

| Option | What it means | Attractive because | Consider before |
| --- | --- | --- | --- |
| MIT OR Apache-2.0 (dual) | Users choose either license | Rust ecosystem default; maximum downstream compatibility; Apache-2.0 adds an explicit patent grant, MIT is simple for small consumers | Two license texts to maintain; Apache notice requirements still apply to those who pick it |
| Apache-2.0 | Permissive with explicit patent grant and trademark clause | Strong patent language for a crypto/protocol project; clear contribution model | Requires NOTICE handling; some older or GPLv2-only projects cannot combine |
| MIT | Shortest permissive license | Easiest to understand and embed; near-universal compatibility | No explicit patent grant; no trademark clause |
| MPL-2.0 | File-level copyleft | Modifications to MPL-covered files must be shared, while larger proprietary works can combine | SDK vendors must track and publish modified files; less common in Rust peer-to-peer libraries |
| AGPL-3.0 | Strong network copyleft | Anyone offering a network service based on modified code must offer source | Usually blocks proprietary SDK embedding and broad commercial adoption; heavy compliance burden for app stores and closed devices |

Other options (BSD-3-Clause, proprietary/dual commercial, no license) are possible
but outside the set considered here.

## Compatibility with current dependencies

The inventory in `docs/release/dependency-licenses.md` (165 packages, 158 from
crates.io) contains only permissive dependency licenses:

- Dominant expressions: `MIT OR Apache-2.0` (107), `MIT` (15),
  `Apache-2.0 OR MIT` (9), `MIT/Apache-2.0` (5).
- Others: BSD-2/3-Clause, ISC, Zlib, Unlicense, Unicode-3.0 and LLVM-exception
  combinations.
- No dependency is copyleft-only. `r-efi` offers
  `MIT OR Apache-2.0 OR LGPL-2.1-or-later`, so a permissive alternative applies.
- `ring` is `Apache-2.0 AND ISC`, and `rustls-webpki`/`untrusted` are ISC.
- `unicode-ident` is `(MIT OR Apache-2.0) AND Unicode-3.0`; the Unicode license
  requires its notice to be retained.

Consequence: every option in the table above is compatible with the current
dependency set for distribution. The choice is about the project's goals, not
about a dependency conflict. It would only start to constrain dependencies if
the project later adds copyleft-only crates.

Re-verified 2026-12-22 by re-running `scripts/license-inventory.ps1`: the
inventory is unchanged. No license has been chosen; this remains an owner
decision.

## Downstream considerations

- Planned Kotlin, C#, Swift, C/C++ and Python SDKs sit on a C ABI. A copyleft
  license (MPL-2.0, AGPL-3.0) follows the code into those SDKs and into apps
  that link it; permissive licenses do not.
- Examples in `examples/` are part of the workspace. Decide whether they use the
  same license as the libraries.
- `publish = false` means nothing is on crates.io yet, so this decision can be
  made before the first publication without breaking existing consumers.
- Contributors may expect a DCO or CLA. That is a separate decision.

## Open questions for the owner

1. Who is the copyright holder (individual, company, or foundation)? The
   LICENSE text needs a holder and year.
2. Should proprietary products be able to embed the library? If yes, AGPL-3.0
   effectively rules that out.
3. Is a patent grant important for the cryptographic and protocol code?
4. Should contributions require a CLA, DCO, or nothing?
5. Do the SDKs, examples and future specification share one license?
6. Is a trademark policy needed separately from the code license?
7. Is there any funding or employer constraint on the choice?

## Follow-up after the owner decides

Completed in Round 14:

- [x] Add the `LICENSE` file(s) and, for Apache-2.0, a `NOTICE` if needed.
- [x] Set `license = "MIT OR Apache-2.0"` in `[workspace.package]` and every member.
- [x] Update `README.md`, `NOTICE` and `planned.md`.
- [ ] Re-run `scripts/license-inventory.ps1` if dependencies change.
- [ ] Decide CLA/DCO and trademark policy.

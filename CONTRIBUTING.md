# Contributing

## License of contributions

VecSpear is dual-licensed under **MIT OR Apache-2.0**. By submitting a
contribution you agree that it is licensed under the same terms (inbound =
outbound). No CLA is required today, and no DCO sign-off is enforced yet; that
policy may change before a public release.

Only contribute code you own or have permission to submit. Third-party code
must keep its original license and notice, and it must be compatible with
`MIT OR Apache-2.0`. Do not copy code with an unknown or incompatible license
into the tree.

## Development rules

- Preserve the Direct-first invariant: application payloads travel over
  authenticated peer-to-peer sessions. No relay, proxy or silent fallback.
- Do not add homemade cryptography. Use the existing identity and TLS
  primitives, or report the missing primitive.
- Bound every queue, retry, buffer and resource. Validate untrusted input.
- Do not put raw IP addresses, payload bytes, keys or credentials into
  telemetry.
- Add tests for behavior changes, and update `planned.md`, the relevant ADR and
  the affected documentation.

## Before submitting

Run the gates in the repository root:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
pwsh -NoProfile -File scripts/check-licenses.ps1
```

Linux network simulation scripts live in `scripts/net-sim/`. They are optional
for ordinary changes and must not be reported as executed unless they were.

## Ownership

The git history currently records a single author identity, `MHAT-DEV`. If you
contribute, your copyright remains yours and your contribution is licensed
under the project terms above. Do not relicense another person's work.

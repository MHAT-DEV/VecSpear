# ADR 0001: Rust workspace as the single implementation

- Status: accepted
- Date: 2026-12-22

## Context

`planned.md` requires one protocol implementation shared by Kotlin, C#, Swift,
C/C++ and future SDKs. Reimplementing networking or crypto per language would
create wire-format drift and multiply the security surface.

## Decision

Keep all protocol, connectivity, identity and group logic in Rust crates in one
workspace. Other languages will consume a stable C ABI (Phase 5). Crates are
created only when a real interface and tests exist.

Workspace members at the start were `vecspear-core`, `vecspear-identity`,
`vecspear-protocol`, `vecspear-connectivity`, `vecspear-transport`,
`vecspear-runtime`, and the `two-peers` example. Later rounds added
`vecspear-group`, `vecspear-mailbox` and `vecspear-ffi` once each had a real
interface and tests. The root `Cargo.toml` is the current list.

## Alternatives considered

- Kotlin/Swift/C# native cores: rejected, multiple sources of truth.
- One monolithic Rust crate: rejected for the MVP because identity, protocol,
  connectivity and transport have distinct testable invariants; splitting them
  now costs little and makes boundaries explicit.

## Consequences

- Bindings must marshal types carefully; opaque handles and explicit ownership
  will be required.
- The workspace can grow crate by crate without empty placeholders.
- Any non-Rust code will be a thin adapter, not a second implementation.

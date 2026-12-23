# ADR 0003: CBOR wire encoding instead of Protobuf

- Status: accepted
- Date: 2026-12-22

## Context

`planned.md` requires evaluating Protobuf versus CBOR for a versioned binary
protocol with deterministic, bounded parsing.

## Decision

Use CBOR (RFC 8949) via `ciborium` 0.2.2, with a length-prefixed frame and one
typed CBOR structure per frame kind. Unknown fields are rejected in v1.

## Alternatives considered

- **Protobuf/prost**: strong schema evolution and tooling, but requires a
  protoc step or a vendored compiler at build time, and generated code is less
  transparent for the small, security-sensitive frame set. Schema files add a
  second source of truth.
- **postcard/bincode**: compact and deterministic, but weak forward/backward
  compatibility and no self-describing schema for debugging.
- **Hand-written binary**: maximum control, but more parsing code to review and
  fuzz.

## Rationale

- Pure Rust, no code generation or protoc dependency.
- Self-describing enough to debug, while typed structs keep parsing strict.
- Versioning is explicit in the frame kind and protocol string, independent of
  the encoding.
- The frame length bound is enforced before CBOR decoding; typed decoding plus
  `deny_unknown_fields` bounds structure. A trailing-byte check rejects extra
  CBOR items.

## Consequences

- CBOR canonicalization is not relied on for signatures of arbitrary maps; the
  ticket signature covers a typed struct encoded by one implementation.
- If cross-language encoders are added later, they must reproduce the same
  schema exactly or use the Rust encoder through FFI.
- Re-evaluate if schema tooling becomes a bottleneck.

# ADR 0005: Minimal in-house STUN binding client

- Status: accepted
- Date: 2026-12-22

## Context

VecSpear needs only one STUN operation: send a binding request and parse the
observed UDP address (RFC 5389). `planned.md` asks to evaluate STUN
implementations and avoid unverified assumptions.

## Evidence gathered

- crates.io index lists `stun` 0.17.4 ("A pure Rust implementation of STUN",
  MIT/Apache-2.0) plus related crates (`stun-types`, `stun-codec`, ...).
- The exact API, maintenance activity and security history of the `stun` crate
  could not be fully reviewed in this session (network access to crates.io was
  intermittent).
- RFC 5769 publishes official sample STUN messages, which let our parser be
  tested against known-good data without a live server.

## Decision

Implement the narrow binding subset in `vecspear-connectivity::stun`
(about 730 lines including tests at the 2026-12-22 audit) and validate it
against RFC 5769 sample XOR-MAPPED-ADDRESS values for IPv4 and IPv6, plus
mock-server end-to-end tests over IPv4 and IPv6 loopback.

## Alternatives considered

- **`stun` 0.17.4**: more RFC coverage than needed; unverified maintenance in
  this session; adds a dependency for a small, well-specified parser.
- **Full ICE stack**: out of scope; VecSpear does its own coordinated punching.

## Consequences

- We own the parser; strict bounds and tests are required. Only unauthenticated
  binding is supported (no MESSAGE-INTEGRITY, no TURN).
- The crate remains a candidate to replace this module if it is reviewed and
  found maintained; the interface is a single function, so replacement is cheap.
- STUN is a hint only. Reachability is proven by the punch and QUIC auth.
- Oversized datagrams are ignored, a malformed response from one server no
  longer aborts discovery, and mapping classification is conservative (ADR
  0010).

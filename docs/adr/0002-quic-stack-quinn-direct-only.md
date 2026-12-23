# ADR 0002: Direct QUIC with quinn; iroh/noq not adopted for the MVP

- Status: accepted
- Date: 2026-12-22

## Context

`planned.md` asks to evaluate iroh, noq and other maintained QUIC options, and to
verify whether relay paths can be fully disabled. Phase 1 acceptance says "No
relay transport is linked or invoked", which is stronger than "relay disabled at
runtime".

## Evidence gathered

- `quinn` 0.11.12 (MIT OR Apache-2.0, rust-version 1.85, quinn-rs/quinn).
  Default features include `rustls-ring`. `Endpoint::new(config, server_config,
  socket: std::net::UdpSocket, runtime)` accepts a pre-bound UDP socket, which is
  required for punch-then-QUIC. `Connection::export_keying_material` and
  `Connection::side()` are available (docs.rs, checked 2026-12-22). Builds on
  Windows MSVC with ring in this environment.
- `iroh` 1.7.0 (MIT OR Apache-2.0, rust-version 1.91) depends on `iroh-relay`
  unconditionally in its normal dependency graph (relay is a core component even
  when direct paths succeed). `iroh` also pulls DNS, portmapper and metrics
  components by default.
- `noq` 1.7.0 (MIT OR Apache-2.0) is iroh's QUIC fork; using it alone still
  leaves hole-punch/relay integration decisions to us.

## Decision

Use `quinn` directly with rustls (ring provider) for the MVP. Implement hole
punching ourselves on the shared UDP socket. Do not depend on iroh or noq.

## Alternatives rejected

- **iroh**: excellent NAT traversal, but its relay stack is part of the linked
  dependency graph. Proving "no relay transport is linked" would be harder and
  would need ongoing review of upstream changes. It also brings a larger
  default feature surface.
- **noq**: viable QUIC engine, but adds no hole-punching value alone and is
  maintained as part of iroh's stack; quinn has a simpler standalone story.
- **libp2p/DCUtR**: broader stack, relay-capable, and much larger surface.

## Consequences

- We own NAT traversal quality (harder, honest failure states).
- The checked-in dependency graph contains no relay package; a name-based
  guard test plus review enforce this. The guard is not a behavioral proof.
- If quinn proves inadequate for a needed feature, this ADR must be revisited.

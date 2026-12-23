# ADR 0029: Shared UDP socket decision

Status: accepted (Round 15)
Date: 2026-12-23

## Context

Round 14 gives `PeerManager` several peers by owning one `Node` and one UDP
socket per concurrent attempt. Quinn itself can serve several connections from
one endpoint. The question is whether VecSpear can safely share one socket from
bind through STUN, punching and QUIC.

## Evidence

- `QuicTransport` wraps one `quinn::Endpoint` on one caller-owned socket.
  `connect(&self)` and `accept(&self)` take `&self`, so one endpoint can run
  several connections.
- `crates/vecspear-transport/tests/shared_endpoint.rs` establishes four
  authenticated direct connections between one client endpoint and one server
  endpoint, each side on a single UDP socket. All four session ids match across
  the two sides and are distinct. This is QUIC-layer evidence only: no hole
  punching happens in that test.
- `punch()` assumes one invocation owns the socket. Its receive loop answers
  probes and tracks invocation state; two concurrent punches on one socket
  would consume each other's datagrams and corrupt counters.
- `Node::connect`/`accept` consume the `Node` and hand its socket to QUIC
  immediately. A shared flow would have to serialize punches first, then hand
  one socket to one transport.
- Path migration rebinds the QUIC endpoint. With several connections on one
  endpoint, a local rebind affects all of them, not just the migrating session.
  This is not compatible with per-peer migration as implemented in Round 12.
- There is no real NAT on the development host, so pinhole lifetime while
  several peers are punched cannot be measured.

## Decision

Full shared-socket punching is **deferred**. Round 15 keeps one socket per
concurrent attempt. The QUIC layer is already multi-connection capable, and
`QuicTransport` remains the transport abstraction for a future shared endpoint.

It is not implemented in the runtime because the safe sequence is unproven:
serialize punches, preserve pinholes, then serve several QUIC connections while
keeping per-peer path migration and identity clear. Claiming socket
multiplexing without that evidence would be false.

## Rejected alternatives

- **Concurrent punches on one socket.** They would steal each other's
  datagrams.
- **Hand the socket to QUIC after one punch and keep punching peers through
  the QUIC endpoint.** Punch packets are not QUIC; the endpoint would consume
  them.
- **Rebind the shared endpoint for one peer.** It moves every connection.
- **Fake multiplexing by sharing only the identity.** Already done; it does not
  share the socket.
- **Add new dependencies for a custom UDP demultiplexer.** Offline registry and
  unnecessary risk.

## Consequences

- Socket use grows with concurrent attempts, bounded by
  `max_concurrent_attempts`.
- The manager still satisfies multi-peer connectivity through separate bounded
  sockets.
- A future shared endpoint must first redesign path migration and prove
  pinhole preservation on real NATs.
- The transport test is reusable evidence for that work.

## Round 16 update

Coordinated bidirectional racing now runs lane nodes on both sides, and each
lane still owns its socket, ticket and punch invocation. This reinforces the
deferral: no safe shared-socket punch flow exists, and no Quinn limitation was
found that would make one impossible later. The transport-level multi-connection
test remains the only sharing evidence.

## Round 17 research update

The Quinn 0.11.12 source was inspected for this round. Its endpoint rebind
documentation states that switching to a new UDP socket updates the endpoint's
address live and affects **all active connections**; incoming connections and
connections to servers unreachable from the new address are lost. The
implementation sends a `ConnectionEvent::Rebind` to every connection on the
endpoint. Quinn also documents peer-address migration for the QUIC server side
when `ServerConfig::migration` is enabled: a client may change its source
address, for example when switching networks.

Consequences for VecSpear:

- **Remote address change** can be handled per connection by QUIC migration on
  the side that is the server. This is not shared-socket punching.
- **Local address change** has no per-connection Quinn API. `Endpoint::rebind`
  is endpoint-wide, so with several connections on one socket every connection
  moves and any that cannot use the new address are lost.
- **Socket ownership** is exclusive: punch must finish before QUIC owns the
  socket, and a rebind replaces the endpoint socket for all connections.
- **Isolation and cancellation** would need a per-connection failure policy and
  replacement path around an endpoint-wide rebind, not a simple call.

Decision unchanged: shared-socket punching and multiplexed punching remain
deferred. Several QUIC connections sharing an endpoint is transport evidence,
not hole-punch multiplexing. A future design would need to prove pinhole
preservation, per-connection recovery after an endpoint rebind, and bounded
failure isolation before implementation.

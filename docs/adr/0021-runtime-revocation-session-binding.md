# ADR 0021: Runtime peer revocation and session identity binding

- Status: accepted
- Date: 2026-12-23
- Deciders: VecSpear maintainers

## Context

Lifecycle revocation and `SessionBinding` existed only in `vecspear-identity`.
The runtime accepted any verified ticket, so a locally revoked peer could still
start a punch and QUIC handshake, and sessions had no authenticated peer-id
accessor.

## Decision

1. `NodeConfig` carries `revoked_peers` (empty by default), an optional
   `SessionBinding` and `identity_generation` (default 0).
2. `Node::bind` rejects a revoked local identity or a binding that does not
   match the configured identity and generation, before binding the socket.
3. `Node::connect` and `Node::accept` reject a revoked peer immediately after
   ticket verification, before replay state, socket use, punch or QUIC.
4. `PeerSession` exposes `peer_device_id()` from the transport's authenticated
   public key, `local_device_id()` and `identity_generation()`.
5. The runtime does not own the lifecycle directory. A rotation after `bind`
   requires rebuilding the node; transport/runtime automatic session
   invalidation remains unimplemented.

## Alternatives considered

- Reading the lifecycle directory from the runtime: couples the runtime to a
  storage layout it does not own.
- Revocation at QUIC admission only: wastes punch and handshake resources
  before rejection.
- Remote revocation: needs a peer notification protocol that does not exist.

## Consequences

- Locally revoked peers cannot establish new sessions through the runtime.
- Existing sessions are not terminated by a later revocation.
- No peer is notified of revocation; this is not remote revocation.
- The binding check is a configured-value check, not a live lifecycle read.

## Verification

`crates/vecspear-runtime/tests/identity_session.rs` (8 tests): revoked peer on
connect/accept, revoked local identity, generation mismatch, valid binding,
authenticated peer id, and a working non-revoked loopback pair.

## Round 10 update

The static peer set is complemented by an in-process `RevocationRegistry` that terminates matching live sessions through a transport `ConnectionCloser` and bounds remembered ids (default 1024). Bounded reconnection with capped backoff is implemented. Remote notification, cross-process revocation and lifecycle-directory reads remain unimplemented. Details: `docs/proposals/session-revocation-round10.md`.

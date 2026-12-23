# ADR 0027: Shared device identity and a bounded multi-peer manager

Status: accepted (Round 14)
Date: 2026-12-23

## Context

`DeviceKey` deliberately cannot be cloned, and one `Node` owns one UDP socket
and establishes one session. Round 14 needs at least four concurrently managed
peer sessions under one local device identity, with bounded attempts, retries,
cancellation and cleanup. Reloading the identity from storage per peer would
risk two different keys and is not acceptable.

`QuicTransport` can already serve several connections on one endpoint, but
hole punching owns the socket before QUIC does, so a per-peer attempt still
needs its own socket and `Node`.

## Decision

1. `NodeIdentity` wraps `Arc<dyn DeviceSigner>`. `NodeConfig` holds it.
   `NodeConfig::new(bind, DeviceKey)` keeps the existing one-key ergonomics;
   `NodeConfig::with_identity(bind, NodeIdentity)` shares an already-wrapped
   identity. No seed is exported or duplicated.
2. `Ticket::issue_with_signer` signs with the shared signer. `Ticket::issue`
   remains the `DeviceKey` shorthand.
3. `PeerManager` owns one `NodeIdentity`, a bounded registry of at most
   `MAX_PEERS` peers, one connection task per peer and one session actor per
   established peer. Two semaphores bound registered peers and concurrent
   network attempts.
4. Each network attempt creates a fresh `Node` and socket. A peer ticket is
   verified at registration and again by the node. A bounded ticket channel
   lets the application deliver the attempt's local ticket out of band.
5. Peer lifecycle is explicit: `Registered`, `Connecting`, `Connected`,
   `Reconnecting`, `Failed`, `Cancelled`, `Closed`, `Removed`.
6. Cancellation uses a `oneshot` signal and a `tokio::select!` around the
   bounded attempt future. A timed-out task is aborted only after a bounded
   grace period. Dropping a `Node` future is already cancellation-safe.
7. The session actor owns `PeerSession` and receives bounded commands over an
   `mpsc` channel. `&mut` session access is serialized by the actor, not by
   holding a mutex across an await.
8. Observability is per peer and aggregate: bounded event rings, counters,
   latency windows, family and strategy labels. No address, payload or key is
   stored.

## Rejected alternatives

- **Clone or export the device key.** Violates the key-handling design.
- **Reload the identity for every peer.** Two keys could diverge and it hides
  the sharing problem.
- **One giant `Node` that multiplexes punches.** Punch assumes one invocation
  owns the socket; this would be a much larger and riskier refactor.
- **Spawn a task per retry.** Retries loop inside one bounded task.
- **Store sessions behind a mutex held across awaits.** The actor model avoids
  it.
- **Relay or forward between peers.** The manager is not a data path between
  peers.

## Consequences

- `NodeConfig::identity` changes from `DeviceKey` to `NodeIdentity`. This is a
  pre-1.0 public field break; `NodeConfig::new` keeps working.
- Four loopback sessions with one manager identity are tested. Real network
  multi-peer behavior is not.
- Each concurrent attempt costs one socket; the configured attempt cap bounds
  that cost.
- The ticket channel is part of pairing. Without it, the caller must deliver
  the local ticket another way.
- A manager shutdown is bounded: graceful close first, then a bounded wait and
  abort.

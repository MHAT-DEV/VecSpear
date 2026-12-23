# ADR 0022: Network path state, QUIC rebinding and bounded message resume

Status: accepted (Round 12)
Date: 2026-12-23

## Context

A direct QUIC session is bound to one UDP socket. When a laptop moves from
Wi-Fi to mobile data, or an address changes, the old path can stop working.
Round 11 had bounded reconnect helpers but no path state, no migration attempt
and no way to resume an application message with a stable id.

Quinn 0.11.12 exposes:

- `Endpoint::rebind(std::net::UdpSocket)`, which switches the socket for every
  connection on the endpoint and keeps the old socket only for draining.
- Server-side `ServerConfig::migration`, enabled by default, which lets a
  client change address.
- No per-connection "validate this path, then migrate" API and no rollback
  after a successful rebind.

QUIC migration is therefore asymmetric: the connection initiator (client) can
move; the accept side (server) cannot change the address the client dialed.

## Decision

1. `vecspear_transport::path` owns a bounded `PathManager` state machine:
   `Direct`, `Suspect`, `Migrating`, `Migrated`, `Suspended`,
   `ReconnectRequired`, `Closed`. Illegal transitions change nothing and return
   a typed error. History is capped at 16 transitions.
2. Only the initiator may rebind. The accept side returns
   `NodeError::PathMigrationUnsupported` and must reconnect.
3. A migration is reported as successful only after the peer answers the
   validation ping (or another peer frame arrives) on the new path. A rebind
   alone is never success.
4. Validation frames that are application messages are retained in a bounded
   deferral queue (16 frames) and returned before new reads. Overflow fails the
   migration instead of silently dropping data.
5. On validation failure the connection is closed with a dedicated close code
   and `NodeError::PathMigrationFailed`. The old socket cannot be restored
   portably, so the honest outcome is "reconnect directly", not "continue on
   the old path".
6. `vecspear_transport::resume` adds a bounded `Outbox` and `InboundDedup`.
   A message keeps its id across a reconnect. A lost session marks sent
   messages `Ambiguous`, never acknowledged. An acknowledgement removes an
   entry only when it actually arrives. Deduplication is a bounded window, not
   exactly-once delivery.
7. The runtime exposes `send_tracked`, `resume_outbox` and `next_tracked`
   (`Acknowledged`, `Delivered`, `Duplicate`), so an application can resume
   without the transport messaging layer.

## Rejected alternatives

- **Silent reconnect or relay fallback.** Violates the direct-first invariant
  and hides failure.
- **Claiming migration from `rebind` returning `Ok`.** The socket changed, but
  the peer may be unreachable. Only a peer frame proves the path.
- **Automatic rollback to the old socket.** Quinn does not return the old
  socket, and there is no portable way to rebind back without racing the
  drain.
- **Reusing a message id without receiver dedup.** A resend after an ambiguous
  outcome would be delivered twice with no way for the receiver to tell.
- **Unbounded dedup or outbox.** Memory would grow with peer behavior.
- **Server-side migration.** QUIC does not support changing the server address
  of an existing connection this way.

## Consequences

- A Wi-Fi to mobile-data transition can still fail. That is reported as a
  retryable path migration failure, and continuity is not promised.
- Real interface-change detection is not implemented in this offline
  environment. `PathChangeSource` accepts notifications from a future platform
  adapter; `PathManager` can also be driven manually.
- The endpoint carries one session in the current runtime, so rebinding affects
  only that session. Multiplexing several sessions on one endpoint would make
  this decision unsafe and requires revisiting.
- Deduplication weakens after its window fills; a very late duplicate can be
  delivered again.
- Migration evidence is loopback-only in this repository. No Wi-Fi, mobile or
  NAT-rebinding claim is made.

## Round 17 update

`PeerManager` now consumes these path states. An explicit path event can move a
managed session to `Suspect`, `Suspended` or `ReconnectRequired`. On the
initiator side a local address change first attempts validated migration; on
the accept side, or after a failed migration, bounded recovery starts instead.
A suspended path has a grace period before recovery. Recovery never treats the
old session as healthy: the peer is `Connected` again only after a fresh
authenticated session. The endpoint-wide rebind constraint above is unchanged,
and ADR 0029 records the Round 17 Quinn research on it.

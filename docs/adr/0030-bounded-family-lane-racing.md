# ADR 0030: Bounded family-lane racing in the peer manager

Status: accepted (Round 15; extended by ADR 0031 and ADR 0032)
Date: 2026-12-23

## Context

`PeerManager` tried address families sequentially: IPv6 first, wait for its
bounded timeout, then IPv4. With a dead IPv6 path that wait is pure latency
even when IPv4 is alive. The existing punch already races all candidate pairs
of one socket per round, so the remaining serialization is at the family-lane
level.

Racing several lanes means several `Node`s, sockets and tickets for one peer.
The remote side must be able to accept more than one ticket, and only one
session may be adopted.

## Decision

1. `PeerManagerConfig::race_families` (off by default) enables bounded racing
   for **dial** attempts with more than one planned family.
2. Lanes are distributed across the planned families: every family gets one
   lane, and the preferred family gets the extra lanes up to
   `max_race_lanes` (maximum 4).
3. Each lane is an independent `Node` on its own socket, sharing one
   `NodeIdentity`. It acquires the global attempt semaphore, publishes its
   local ticket on the bounded ticket channel and calls the crate-private
   `Node::connect_lane`, which selects `targets[lane::lanes]` from the same
   validated punch target list. A lane can never add an address the peer did
   not advertise.
4. Lanes run in a `JoinSet`. The first lane that authenticates a session wins.
   `abort_all` cancels the rest; aborting drops their nodes, sockets and permits.
   Any already-authenticated losing session is closed explicitly.
5. A per-peer generation counter is bumped on start and stop. A lane may only
   publish a session, or even mark an attempt started, when its generation is
   current. A stale attempt is closed and recorded, never adopted.
6. Replay-cache concurrent begins are allowed up to its configured
   `max_in_flight` (default 4), which bounds lanes. Only one session is adopted
   even if two lanes authenticate nearly simultaneously.
7. Punch V2/V3 wire formats and completion evidence are unchanged. Racing
   changes which socket's punch runs, not the protocol.

## Rejected alternatives

- **Race every target with its own ticket without coordinating the remote
  side.** The remote cannot accept a ticket it never received.
- **Share one ticket across lane sockets.** The ticket binds the socket's
  candidate address.
- **Let lanes commit independent replay entries.** The cache tolerates it, but
  only one session is adopted; a future design could defer commit to the racer.
- **Race in accept mode without a multi-dial peer.** The accept side would wait
  for a dial that may never arrive on the losing lane.
- **Default racing on.** It multiplies sockets and tickets; opt-in keeps the
  Round 14 behavior.

## Consequences

- Racing is opt-in and dial-only in Round 15.
- The peer's side must be able to accept several manager tickets; the ticket
  channel already carries them, but the application must run the matching
  accepts.
- A race can use up to `max_race_lanes` attempt permits for one peer, bounded
  globally.
- Only the adopted session counts as a peer success; lane attempts and failures
  remain visible in bounded events.
- Loopback measurement in release: sequential p50 318.3 ms versus racing p50
  8.2 ms with a dead IPv6 candidate. This proves the mechanism, not NAT
  traversal improvement.

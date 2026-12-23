# ADR 0024: Pluggable group topology without mandatory full mesh

Status: accepted (Round 12)
Date: 2026-12-23

## Context

`GroupSession::send` protects one payload and calls the direct-only
`GroupTransport` once per current member. With `n` members that is `n - 1`
direct sends per message and, if every member wants to receive from everyone,
a full mesh of `n(n-1)/2` links. The transport contract explicitly forbids a
member forwarding on behalf of another, because without MLS there is no
end-to-end authentication.

OpenMLS is still unavailable in the offline registry. No custom group
encryption may be written.

## Decision

1. `vecspear_group::topology` is a planning layer, separate from
   `GroupSession` and `GroupTransport`. It computes a bounded adjacency and a
   route per member for four kinds: `DirectFanout`, `ManagedPool`, `Tree` and
   `Hierarchical`.
2. Every kind has validated bounds: direct peers, connections, children,
   depth, forwarding hops and queue length. A full mesh is never constructed
   implicitly for the non-fan-out kinds.
3. Routes carry `DeliveryClass::Direct` or
   `DeliveryClass::MemberForwarded { via, hops }`. Metrics report edges, max
   degree, forwarding depth, estimated diameter, per-send bandwidth
   multiplier and per-member forwarding load.
4. Availability is explicit: `update_availability` rebuilds the plan and marks
   affected routes `Unreachable` instead of silently routing around them
   without bound.
5. A harness-only `ForwardingQueue` with `ForwardingPolicy` disabled by default
   enforces hop and queue bounds. `ForwardingPolicy::disabled` means no
   forwarding at all.
6. `GroupTransport`'s direct-only contract is unchanged. `GroupSession`
   continues to reject a forwarded frame whose immediate sender is not the
   claimed envelope sender. Topology is not wired into the runtime.

## Rejected alternatives

- **Mandatory full mesh.** Quadratic connections, uncontrolled fan-out.
- **Production tree forwarding now.** Without MLS a forwarder can read,
  drop, reorder or tamper with a frame and rewrite the claimed sender.
  Delivering that as a secure group feature would be a false claim.
- **Custom group encryption to make forwarding safe.** Forbidden; OpenMLS is
  the cryptographic boundary.
- **Auto-connecting every planned edge.** Topology opens no sockets; the
  runtime transport is not multiplexed and remains direct-only.
- **Silent rerouting when a member goes offline.** Hides failure; the plan
  marks routes unreachable and the caller decides.

## Consequences

- A 50-member group can be planned with tens of edges instead of 1225, while
  every route stays within the configured hop bound.
- Forwarding remains experimental, unauthenticated and harness-only. It must
  never be described as secure end-to-end group delivery.
- Duplicate frames are not suppressed by the topology layer. The existing
  per-sender strictly increasing sequence in `GroupState` rejects a replayed
  application message. Forwarding failures are typed (hop, queue or size
  bound) and affected routes are marked `Unreachable`.
- Topology and transport are separate: a plan says which connections would
  suffice, not that they exist.
- MLS integration remains behind `GroupCipher`.

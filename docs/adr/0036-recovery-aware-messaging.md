# ADR 0036: Recovery-aware outbox and inbound deduplication in the manager

- Status: Accepted (Round 18)
- Date: 2026-12-23
- Related: ADR 0022 (network path migration and resume), ADR 0033 (typed session
  recovery), ADR 0035 (fresh-ticket recovery)

## Context

`vecspear-transport::resume` already provides a bounded `Outbox`, `InboundDedup`
and stable message ids, and the protocol carries acknowledgement control
messages inside ordinary `Message` frames. Round 17 exposed
`PeerManager::send_with_id` but the manager forgot the id when the session was
replaced, so an ambiguous write could not be resumed or queried.

## Decision

1. Every managed peer owns one `Outbox` and one `InboundDedup` that survive
   session replacement. Bounds come from `PeerManagerConfig::resume`.
2. `PeerManager::send_reliable(peer, id, payload)` queues the message if new,
   rejects id reuse with a different payload, and writes it with the caller's
   id. Reusing an id with the same payload is a resend, never a second message.
3. A successful write is `Sent`. When the session is lost, `Sent` becomes
   `Ambiguous`, never `NotDelivered`: the peer may have received it. Only an
   acknowledgement control message removes an entry.
4. A replacement session resends every unacknowledged entry with its original
   id. The receiver's dedup window suppresses a repeated id and re-sends the
   acknowledgement.
5. `PeerManager::recv_reliable` processes acknowledgement controls, answers
   pings, and returns only first deliveries. It acknowledges a message when it
   hands it to the local caller; that is a local acceptance point, not proof
   that the remote application processed it.
6. `PeerManager::delivery_state` reports queued, sent, ambiguous or
   acknowledged from the bounded outbox history. Acknowledged payloads are
   freed; only their ids remain, bounded by the outbox entry bound.
7. Acknowledgement controls are ordinary authenticated-session frames. An
   off-path attacker cannot inject them. A malicious authenticated peer can
   acknowledge an id it did not process; that is the peer's own claim and is
   outside the delivery guarantee.

## Guarantees

- At-least-once delivery with a bounded duplicate window, not exactly once.
- No report of acknowledgement without an acknowledgement message.
- No silent conversion of ambiguity into definite failure.
- Bounded memory: outbox entries and bytes, dedup ids and completed-id history
  all have configured caps; at the cap new work is rejected, not dropped.

## Consequences

- Applications that need manual acknowledgement can keep using raw
  `send`/`recv`; the reliable path acknowledges at the manager boundary.
- A duplicate older than the dedup window can be delivered again. Callers must
  not treat the window as infinite.
- The outbox is in memory. A process restart loses pending entries.

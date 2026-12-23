# ADR 0031: Coordinated bidirectional racing and selection arbitration

Status: accepted (Round 16)
Date: 2026-12-23

## Context

Round 15 races family lanes only on the dial side. The accept side still runs
one attempt, and both endpoints could independently adopt different sessions
when several lanes authenticate. A race needs a ticket exchange in both
directions and one deterministic arbiter.

## Decision

1. **Bounded two-way ticket exchange.** `PeerRegistration` keeps
   `local_tickets: mpsc::Sender<Ticket>` and gains
   `peer_tickets: mpsc::Receiver<Ticket>`. Both channels are caller-owned and
   bounded. The manager only tries to send; a full channel is a typed peer
   failure.
2. **Both sides bind lanes.** With `race_families` and both channels present,
   each side plans up to `max_race_lanes` family lanes. Every lane binds its own
   `Node`, publishes its ticket and then pairs with one received ticket by
   arrival order. The plan is at most four lanes, so pairing is bounded.
3. **Dial side arbitrates.** The first dial lane that authenticates a
   `PeerSession` sends a selection message on that session:
   `VecSpear race selection v1` plus the lane byte. It then adopts the session.
4. **Accept side follows.** Accept lanes authenticate independently, then read
   for the selection with a bounded timeout. The lane whose session carries the
   selection is adopted; every other authenticated candidate is closed. An
   unexpected frame before selection fails that lane closed.
5. **One generation, one session.** `establish_session` accepts only the
   current generation and a `Connecting`/`Racing` state. A stale lane is closed
   and recorded as `StaleAttemptDiscarded`.
6. **Replay boundary.** A lane's ticket is treated as consumed when that lane
   authenticates (the node commits its replay attempt after the QUIC connection
   is established), not when the race adopts a winner. Concurrent begins are
   bounded by `ReplayConfig::max_in_flight` (default 4). A losing authenticated
   lane leaves its entry committed, which is conservative: the ticket cannot be
   reused. Only one session is adopted.
7. **Failure.** If no lane authenticates, or no selection arrives, the race
   ends with a typed failure. Nothing falls back to a relay or an unvalidated
   address.

## Rejected alternatives

- **Both sides independently adopting their first success.** They can pick
  different sessions.
- **A fixed arbitration window and lowest lane index.** The two sides can
  observe different sets at the boundary.
- **One ticket shared by several sockets.** A ticket binds a socket's
  candidate address.
- **Unbounded lanes or ticket channels.** Both are capped.
- **Application-level selection outside the manager.** It would expose
  candidate sessions before arbitration and complicate replay ownership.

## Consequences

- Coordinated racing needs both applications to exchange tickets and run the
  manager. Without both channels, Round 15's one-way dial racing or the
  sequential path remains.
- Accept-side racing is now real: the accept side can hold several candidate
  sessions while waiting for the dialer's selection.
- Selection is an application-level message consumed before the session is
  exposed. It is authenticated by the existing QUIC/VecSpear session.
- A rare simultaneous authentication can commit more than one replay attempt,
  but the generation and adoption checks prevent duplicate sessions.
- Loopback tests cover adoption, cancellation and replay counters. Real
  multi-device behavior remains untested.

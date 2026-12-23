# ADR 0039: Fresh-ticket exchange is an application-owned bounded channel

- Status: Accepted (Round 19)
- Date: 2026-12-23
- Related: ADR 0035 (fresh-ticket recovery)

## Context

Round 18 exposed `PeerManager::submit_recovery_ticket`. Applications needed a
transport-independent way to hand a peer's fresh ticket to a running recovery
without coupling it to VecSpear's payload transport.

## Decision

1. `PeerRegistration::with_recovery_tickets(mpsc::Receiver<Ticket>)` attaches a
   bounded channel. The application owns the sender, the signaling transport
   and its authentication.
2. `RecoveryTicketBook` remains the authority: signature, peer identity,
   lifetime, generation and single-use nonce are checked when a ticket is
   drained. The channel is only a bounded handoff.
3. The manager drains at most eight tickets per recovery attempt, so a flood
   cannot starve the attempt. Excess stays in the caller-bounded channel or is
   rejected by the book's capacity policy.
4. The receiver is taken by the recovery task and dropped when recovery ends.
   Dropping the sender or receiver cancels the exchange; there is no
   background task and no implicit retry.
5. Timeouts belong to the application (`tokio::time::timeout` around
   `send`/`submit`), because only it knows the signaling latency budget.
6. Signaling never carries application payload. A ticket contains connection
   metadata only, and the data plane remains direct QUIC.

## Consequences

- No mandatory signaling service exists. An application can use a file
  directory (the two-peers lab), an existing authenticated session, a push
  service it trusts, or an in-process channel.
- A stale or foreign ticket in the channel is rejected and recorded; it cannot
  replace a valid session.
- The application is responsible for delivering the peer's *new* ticket after
  an address change. Without one, recovery fails explicitly.

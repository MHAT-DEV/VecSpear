# ADR 0035: Fresh-ticket recovery bound to authenticated identity and generation

- Status: Accepted (Round 18)
- Date: 2026-12-23
- Supersedes: none
- Related: ADR 0009 (ticket out-of-band pairing), ADR 0012 (ticket replay
  policy), ADR 0033 (typed session recovery)

## Context

Round 17 recovery reused the ticket captured at registration. After a peer
changed address, that ticket named a stale endpoint, so an accept-side
reconnect could not complete. Reusing an old bearer ticket also conflicts with
the replay policy: a consumed or expired ticket must not steer a new session.

## Decision

1. A recovering peer may submit a freshly issued peer ticket through
   `PeerManager::submit_recovery_ticket`. This is an application-supplied
   out-of-band exchange. The runtime operates no signaling service, relay or
   ticket forwarding.
2. `RecoveryTicketBook` (connectivity) verifies the ticket signature, lifetime
   and candidates, requires the signer to equal the registered peer, binds the
   grant to the peer's current recovery generation and remembers its nonce.
   A nonce is single-use even after the grant is consumed or replaced.
3. The book holds at most one pending ticket per peer, a configured global
   outstanding bound and a bounded nonce history. At capacity it fails closed
   instead of evicting a live grant.
4. A taken grant is used only by the recovery run that matches its generation.
   The run discards it when that run ends. A later recovery cannot consume it.
5. `RecoveryConfig::max_stale_ticket_attempts` controls how many attempts may
   use the registered ticket. When the bound is exceeded without a fresh grant,
   recovery ends with `RecoveryTicketUnavailable` and a typed failed state. It
   never invents a ticket or silently keeps retrying a stale address.
6. Simultaneous recovery keeps the registered role for the first attempt.
   Later attempts resolve deterministically by device id (lower dials, higher
   accepts) when `resolve_simultaneous` is enabled. The existing per-peer
   generation check remains the final authority on session adoption: a stale
   attempt is closed, never adopted.
7. Cancellation, removal, shutdown, revocation and identity supersession stay
   terminal and never start recovery.

## Trust assumptions

- The peer's device key is the authentication root. A ticket is trusted only
  after its signature verifies against that key and the device id matches.
- The out-of-band channel is application-owned. It may be a QR code, clipboard,
  shared directory or an existing authenticated side channel. If it is absent,
  recovery fails explicitly rather than falling back.
- Tickets carry connection metadata, never payload or private keys.
- A compromised peer device key compromises that peer's tickets. Revocation
  and identity-generation checks are unchanged and still apply.
- The local wall clock is trusted for expiry checks, as for all ticket paths.

## Consequences

- Address-change recovery is possible on both dial and accept sides.
- The application must deliver a fresh ticket during recovery. Tests and the
  two-peers harness do this through a shared directory.
- One stale-ticket attempt is available for transient failures that did not
  change the address. Operators who want strictly fresh tickets set the bound
  to zero-tolerance by configuring a value smaller than the attempt count.
- No exactly-once or transparent-migration claim is added.

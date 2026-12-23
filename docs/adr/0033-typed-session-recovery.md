# ADR 0033: Typed session recovery with generation ownership

Status: accepted (Round 17)
Date: 2026-12-23

## Context

A managed peer could detect that its session ended, but it treated every end
as terminal: `PeerState::Closed` or `PeerState::Failed`. Round 16's Linux lab
showed the cost. Address renumbering and one second of UDP filtering broke a
long exchange and nothing reconnected.

Recovery is dangerous if it is automatic and unbounded. A stale recovery task
could replace a newer session, reconnect after cancellation or revocation, or
report an interrupted session as healthy before authentication completes.

## Decision

1. `PeerState` gains `Recovering { attempt }`. It is a non-terminal, active
   state; `start` refuses a peer that is already recovering.
2. `RecoveryConfig` is bounded: enabled flag, a `ReconnectPolicy` with at most
   five attempts, exponential backoff capped at five seconds by default, a
   suspension grace period of at most 30 seconds, and a path-validation
   deadline. Invalid settings are rejected at manager construction.
3. Recovery starts only for transient causes: QUIC timeout, transport loss, or
   a failed path migration. These map to `Timeout`, `Unreachable`,
   `NatRestriction`, `Resource` or `Other`. An explicit peer close, local close,
   cancellation, removal, shutdown, revocation close, identity-supersession
   close, or a typed `Identity`/`Revoked`/`Rejected`/`Malformed` failure is
   terminal and never reconnects.
4. Starting recovery claims the peer by incrementing its generation. Every
   attempt, adoption and terminal write checks that generation. A stale
   recovery cannot adopt a session or overwrite a newer state; a completed
   stale session is closed and counted.
5. Recovery reuses the existing per-peer attempt pipeline (family planning,
   racing, punch, QUIC, authentication) instead of a second implementation.
   It has its own bounded attempt count and backoff.
6. Path events are explicit inputs. `PeerManager::note_path_event` feeds
   `PathManager`. On the QUIC initiator side a local address change first tries
   a validated direct migration. The path is reported migrated only after a
   peer frame proves the new path. The accept side cannot rebind and moves to
   recovery instead. A suspended path gets a bounded grace period.
7. Recovery is observable: `RecoveryStarted`, `RecoveryAttempt`,
   `RecoveryFinished`, `RecoveryFailed`, `RecoveryAbandoned`, `PathChanged`,
   `PathMigrated` and `PathRecoveryFailed` events, plus bounded counters for
   recoveries, successes, failures, stale completions and path migrations.
8. Peer identity is the registered `DeviceId` and the shared
   `NodeIdentity`. It is never regenerated. `PeerManager::send_with_id` lets a
   caller reuse a stable message id after reconnect, so the peer's bounded dedup
   window can suppress a duplicate. It is not a delivery acknowledgement: an
   interrupted send stays ambiguous until the peer acknowledges the id.
9. An interrupted session is never reported as recovered. `Connected` is set
   only by an authenticated replacement session, and `RecoveryFinished` is
   emitted after that adoption.

## Rejected alternatives

- **Reconnect on every close.** A peer that deliberately closes or revokes would
  be harassed forever.
- **Unbounded retry.** Memory, tasks and network probes would grow without
  limit, and a dead peer would never become terminal.
- **A second recovery pipeline.** It would duplicate family, race and
  authentication logic and drift from the normal path.
- **Reusing the old generation.** A late lane or recovery could overwrite a
  newer session; generation ownership is the existing safety mechanism.
- **Claiming recovery on migration rebind alone.** A successful rebind is not
  proof that the peer answers on the new path.

## Consequences

- Transient loss now has a typed, bounded recovery path; terminal causes stay
  terminal.
- Recovery attempts still need a current peer ticket. If the peer rebound to a
  new address and its ticket changed, caller-side ticket refresh or discovery is
  required; the manager does not invent it.
- OS interface watching is not implemented. Applications or platform adapters
  supply path events.
- Accept-side address changes usually need a fresh inbound connection, so a
  peer that cannot redial remains unreachable.
- The multi-peer stress test runs four concurrent recoveries with two attempt
  permits; cancellation and failure stay independent per peer.

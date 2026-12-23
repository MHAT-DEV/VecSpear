# ADR 0008: Enforce Direct-only mode in the build, not only in prose

- Status: accepted
- Date: 2026-12-22

## Context

`planned.md` makes Direct-only behavior non-negotiable and Phase 1 acceptance
requires that no relay transport is linked or invoked. Documentation alone can
drift.

## Decision

1. No relay crate is a workspace dependency. The only transport is quinn on a
   caller-provided UDP socket.
2. `crates/vecspear-transport/tests/direct_only.rs` is the authoritative guard.
   It reads the workspace `Cargo.lock` and fails if any package in its
   `FORBIDDEN` list appears: the iroh family (`iroh`, `iroh-relay`, `iroh-net`,
   `iroh-gossip`), `noq`/`noq-proto`, TURN (`turn`, `turn-server`, `coturn`),
   WebRTC (`webrtc`, `webrtc-ice`), `str0m`, and `libp2p-relay`/`libp2p-dcutr`.
3. The same test screens the workspace manifest for relay/iroh/turn references
   and every member manifest for any `FORBIDDEN` dependency name.
4. Failure paths are typed: `NodeError::NoCandidates`,
   `PunchError::TimedOut`/`Io`, `TransportError::Connect`/`ConnectTimeout`/
   `HandshakeTimeout`/`ConnectionAttemptLimit`. No path retries through another
   transport.
5. Logs and tests assert that no relay wording or message plaintext appears in
   the two-process demo output.

## Alternatives considered

- **Runtime configuration flag `relay = false`**: rejected as the sole proof;
  a relay could still be linked and enabled by mistake.
- **Feature-gated relay**: rejected for the MVP; there is no relay
  implementation at all.

## Consequences

- Adding a legitimate dependency named like a forbidden package requires
  updating the guard deliberately, which is the desired friction.
- The guard checks names, not behavior; code review and the absence of any
  forwarding API remain necessary.
- Revisit if a future phase adds an optional coordination service (never for
  payloads).

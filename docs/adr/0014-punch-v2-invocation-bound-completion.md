# 14. Punch v2: invocation-bound completion handshake

- Status: Accepted
- Date: 2026-12-22
- Deciders: VecSpear maintainers
- Supersedes: the wire format and early-exit rule in ADR 0007
- Extended by: ADR 0019 (authenticated Punch V3). V2 remains supported and is
  still the default.

## Context

The v1 punch datagram was 25 bytes: `"VSPUNCH1" || cookie || flag` with
`flag` 0 for a probe and 1 for an ack. It had no invocation identity, no
sequence number and no completion signal. A successful side therefore inferred
that its peer had also completed from an ack count (`acks_from_winner >=
probes_sent + ACK_BURST`). That inference is unsound: UDP may duplicate a
datagram, a probe may be duplicated and answered twice, and a delayed or queued
ack from an earlier invocation is byte-identical to a fresh one. Any threshold
a genuine burst reaches, duplicated acks also reach. A false early exit only
costs availability (QUIC authentication remains the identity gate), but the
punch could strand the peer until its deadline.

Increasing the burst or the threshold does not fix this: the packet carries no
evidence that a particular ack belongs to this invocation. The protocol needs
identity and an explicit state transition.

## Decision

Punch protocol v2 uses one fixed 45-byte datagram:

```text
magic "VSPUNCH2" (8) || cookie (16) || kind (1) ||
sender_inv (8) || peer_inv (8) || seq (u32, big-endian)
```

- `sender_inv` is the sender's invocation id: 8 bytes from the process
  CSPRNG (`rand::rng()`), rejected and redrawn if all-zero. Invocation ids are
  per `punch` call, never derived from addresses or tickets.
- `seq` counts probes sent by one invocation, starting at 1.
- `kind` is probe (1), ack (2), done (3) or done-ack (4).

Semantics:

1. A probe carries `sender_inv = own`, `peer_inv = 0`, `seq = n`.
2. An ack to a probe carries `sender_inv = acker`, `peer_inv = probe.sender_inv`,
   `seq = probe.seq`. The punch accepts it only when `peer_inv` is its own
   invocation and `seq <= probes_sent` (every sequence up to that count was
   sent). The first accepted ack selects the peer endpoint and is never
   replaced.
3. The selected side sends `DONE` with `peer_inv` = the acker's invocation,
   `sender_inv = own`, `seq` = the acked probe sequence. It retransmits on the
   probe interval.
4. A peer accepts `DONE` only when `peer_inv` is its own invocation, `seq` is
   at most the highest probe sequence it answered, and the source is one of a
   bounded set of sources that sent a valid probe. It answers `DONE_ACK` and
   completes. `DONE` proves the sender received this side's ack (so this side's
   outbound path works) while `DONE` itself arrived (so the reverse path works).
5. The sender exits on the matching `DONE_ACK`. It otherwise drains for at most
   three probe intervals and then returns success, since its own ack already
   proved a bidirectional path.

Duplicate acks are idempotent and never end the drain. Stale datagrams fail the
invocation check. `DONE` and `DONE_ACK` are retransmitted a bounded number of
times, always bounded by the punch deadline.

### Compatibility

The magic string is the version. A v1 peer rejects v2 datagrams (wrong length
and magic) and a v2 peer rejects v1 datagrams. There is no downgrade path and no
legacy ack-count interpretation. VecSpear has no deployed peers and no release,
so a clean transition is safe; if deployed peers existed, mixed-version pairs
would fail to punch and would need an upgrade. This is documented in
`docs/protocol.md` and `docs/proposals/punch-protocol-v2.md`.

## Alternatives considered

- **Keep v1 and accept the heuristic**: rejected; the failure mode is known,
  unbounded in time under duplication, and cannot be tested as safe.
- **A single `done` flag without invocation identity**: rejected. A stale or
  replayed `done` from an earlier invocation would be accepted, and the flag
  would still be indistinguishable from a duplicate.
- **Echo only the probe sequence, no invocation id**: rejected. Sequences
  restart at 1 each invocation, so stale packets would match.
- **Negotiate v1/v2 and fall back to v1**: rejected for now. A fallback would
  silently reintroduce the unsound heuristic for the v1 side and doubles the
  state machine. No deployment requires it.
- **Authenticate punch packets cryptographically**: deferred. The cookie plus
  unpredictable invocation id already make off-path forgery impractical; QUIC
  is the identity gate. Adding a MAC would duplicate the QUIC handshake's job.

## Consequences

- Completion is based on explicit, invocation-bound evidence.
- The packet grows from 25 to 45 bytes. Still far below any path MTU.
- Loss of `DONE` or `DONE_ACK` costs at most the bounded drain; one-sided ack
  loss recovers through the `DONE` path.
- Permanent one-way loss still ends in a typed timeout.
- The cookie derivation is unchanged. The invocation id is not a secret and is
  not an authentication mechanism.
- The invocation id stays 64 bits. The collision event that matters requires
  the same ticket-pair cookie first, so even at 1000 attempts/second on one
  pair for a year the probability is ~1.7e-9. A 128-bit id would cost 8 bytes
  per datagram and a full wire/test/doc migration for no material risk
  reduction. See `docs/proposals/punch-protocol-v2.md` section 11.
- Tests assert that duplicated acks cannot end the drain and that stale
  invocations are rejected.

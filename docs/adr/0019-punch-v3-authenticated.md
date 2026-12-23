# ADR 0019: Authenticated Punch V3 alongside V2

- Status: accepted
- Date: 2026-12-23
- Deciders: VecSpear maintainers

## Context

V2 proves which invocation a punch datagram belongs to, not who sent it. The
cookie is derived from public ticket data and the invocation id is disclosed to
any prober, so a cookie-aware attacker can ACK a probe or send `DONE`, consume
the attempt and make this side dial the attacker. QUIC authentication rejects
the impostor, but availability is lost. Round 6 proposed per-packet Ed25519
authentication; round 7 implements it.

## Decision

1. V3 is a fixed 109-byte datagram: magic `VSPUNCH3`, 16-byte cookie, kind,
   8-byte sender invocation, 8-byte peer invocation, 4-byte sequence and a
   64-byte Ed25519 signature over
   `b"VecSpear punch v3 packet" || 0x00 || datagram[0..45]`.
2. The verifier uses the peer public key from the same verified ticket that was
   mixed into the cookie. A different or unknown identity fails verification.
3. Validation order: length, magic, cookie, kind, non-zero fields, reflection
   guard, kind-specific state checks, verification budget, Ed25519 verify, and
   only then state changes or responses. A bad signature never consumes the
   attempt or records a probe source.
4. `punch_v3(socket, targets, cookie, signer, peer_public, config)` signs with
   `&dyn DeviceSigner`. V2 `punch(...)` is unchanged byte for byte.
5. Verification is bounded by a time-anchored budget
   (`MAX_VERIFIES_PER_ROUND = 32` per probe interval). Exhausted budget drops
   the datagram and counts it; it never waits or queues.
6. `PunchWire { V2 (default), V3 }` is explicit configuration. V3 must be
   selected on both peers. A mixed pair times out (`TimedOut` / `V3TimedOut`);
   there is no fallback, downgrade or V3-as-V2 parsing.
7. `PunchResult` exposes `verifies`, `signature_rejections` and
   `verify_budget_drops`. V2 reports zero for them.

## Alternatives considered

- **Cookie-bound MAC**: impossible; every V2 value is public and the peers
  share no secret before QUIC.
- **Ephemeral DH preamble + MAC**: smaller steady-state packets, but needs a
  new crypto dependency and a signed preamble state machine; deferred.
- **Accept the residual**: zero cost, but leaves the Medium availability issue.
- **Sign completion only**: leaves ACK redirection, which consumes the attempt.

## Consequences

- +64 bytes per datagram (45 to 109) and one sign plus one verify per datagram.
  Measured on this host: sign 24.141 us, verify 51.527 us; V2 punch p50
  0.56-0.61 ms per side, V3 p50 1.28-1.49 ms, 20/20 both succeed.
- Amplification ratios are unchanged (probe->ack 1.0, done->done-ack 2.0,
  first ack->done burst at most 6.0), but absolute bytes grow 2.42x.
- A cookie-aware attacker can still burn verification budget with probe-shaped
  garbage and can starve the legitimate peer; on-path drop/delay still ends in
  timeout.
- V2 remains the default. Runtime selects the wire with `NodeConfig.punch_wire`;
  there is no in-band negotiation.
- No protocol-downgrade path exists, and no relay is introduced.

## Verification

- `crates/vecspear-connectivity/tests/punch_security_v3.rs`: 15 tests (valid
  exchange, forged signature, wrong identity, modified fields, replay,
  duplicates/reorder, flood budget, malformed lengths, one-sided loss,
  retransmission, timeout, V2 isolation).
- All pre-existing V2 tests pass unchanged.
- Runtime loopback tests: V3 pair establishes; mixed V2/V3 times out without
  fallback.
- Full gate set recorded in `docs/proposals/punch-v3-authenticated.md`
  section 11 and `docs/testing.md`.

## Round 10 update

Control verification is now capped per source (4 of the 16 control verifies per interval) with bounded source tracking and verified-duplicate suppression. V3 timeouts carry a bounded failure class. An invocation-aware attacker with several source addresses can still spend the control reserve; this is documented, not fixed. V2 is unchanged. Details: `docs/proposals/punch-round10.md`.

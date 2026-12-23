# ADR 0007: UDP hole punching on the QUIC socket

- Status: accepted; packet format and early-exit rule superseded by ADR 0014
- Date: 2026-12-22

## Context

VecSpear must attempt direct paths through NATs without a relay data path. QUIC
runs over UDP, so any NAT mapping opened for punching must be reused by QUIC.

## Decision

Both peers, holding each other's signed tickets, run the same symmetric probe
loop on the UDP socket that QUIC will later use:

- `cookie = SHA-256("VecSpear punch cookie v1" || for each ticket in ascending
  (nonce, device_id) order: device_id || nonce)[..16]`
- Datagrams now use the 45-byte v2 format from ADR 0014
  (`"VSPUNCH2" || cookie || kind || sender_inv || peer_inv || seq`). The v1
  `"VSPUNCH1" || cookie || flag` format is gone.
- Targets are normalized: duplicate addresses dropped; port zero, unspecified,
  multicast and limited broadcast dropped; loopback kept for tests; IPv6
  link-local kept (usable only with a scope id; tickets still reject it).
- Probes go to every normalized candidate; each candidate has its own probe
  budget. A received probe is answered with a non-blocking ack to its observed
  source.
- An ack proves a bidirectional path to its source. The observed source address
  (not the advertised candidate) is used for the QUIC dial.
- Bounded by timeout, interval and per-candidate probe count; the queued-datagram
  drain is bounded per round and stops at the deadline.
- Transient send errors (ICMP unreachable/reset) are retried to the deadline;
  transient receive errors are paced by the probe interval; oversized datagrams
  are discarded.

After punching, the socket is passed to `quinn::Endpoint::new`, preserving the
mapping. There is no relay, no TURN and no third-party forwarding.

## Alternatives considered

- **Let QUIC connect first and rely on simultaneous open**: quinn has no
  simultaneous-open dial primitive; punching before QUIC is explicit and
  testable.
- **iroh's built-in hole punching**: rejected with iroh in ADR 0002.
- **TCP hole punching**: deferred; `planned.md` lists it only as a constrained
  experiment behind a separate interface.
- **Port mapping (UPnP/NAT-PMP/PCP)**: deferred; needs explicit consent.

## Consequences

- Works only when both peers exchange tickets out of band first.
- Symmetric NAT / CGNAT may still fail; the result is a typed timeout.
- The punch cookie is not a secret; QUIC authentication is the security gate.
- Future work: parallel QUIC attempts and connection migration (candidate
  probing already races all targets per round), mDNS-discovered candidates,
  port mapping.
- Post-success completion: ADR 0014 replaces the ack-count early exit with an
  invocation-bound `DONE`/`DONE_ACK` handshake. A duplicated or stale ack can
  no longer end the drain. The drain stays bounded by three probe intervals
  and the punch deadline; permanent one-way loss still ends in a typed
  timeout. See `docs/proposals/punch-protocol-v2.md`.
- An ack from an unprobed source is still accepted and can redirect the QUIC
  dial. Identity authentication rejects the impostor, but the legitimate
  attempt is consumed. This is an accepted denial of service; see
  `docs/security-model.md`.

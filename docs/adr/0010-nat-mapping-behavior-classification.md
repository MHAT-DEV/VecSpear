# 10. NAT mapping-behavior classification from STUN observations

- Status: Accepted
- Date: 2026-12-22
- Deciders: VecSpear maintainers

## Context

A STUN binding response only says which external address a NAT assigned to
one UDP mapping. Two or more responses from the same socket reveal whether the
NAT reuses that mapping for other destinations. RFC 5780 section 4.3 describes
the classic tests; the result is useful diagnostics for interpreting punch
failures.

The classification must never be turned into a connectivity promise. Mapping
behavior says nothing about filtering behavior, firewall policy, the peer's
NAT, or whether a punch will succeed.

## Decision

Implement mapping classification only, as a pure function over
`(STUN server, observed address)` pairs plus a discovery helper. Duplicate
server addresses are ignored (first observation wins).

| Observations | Result |
| --- | --- |
| fewer than two unique servers | `inconclusive` |
| same-IP/different-port pairs disagree with each other | `not-endpoint-independent` |
| no second server IP | `inconclusive` |
| same-IP pair changed the mapping, second IP mapped the same | `not-endpoint-independent` (contradiction) |
| same-IP pair changed the mapping, second IP mapped differently | `address-and-port-dependent` |
| same-IP pair kept the mapping, second IP mapped the same | `endpoint-independent` |
| same-IP pair kept the mapping, second IP mapped differently | `address-dependent` |
| no same-IP pair, second IP mapped the same | `endpoint-independent` |
| no same-IP pair, second IP mapped differently | `not-endpoint-independent` |

Contradictory observations never yield `endpoint-independent` or a specific
dependent label. A same-IP/different-port pair alone cannot distinguish
address-dependent from endpoint-independent mapping, so it stays
`inconclusive`.

The runtime reuses the STUN queries it already performs for candidate
collection; it does not probe twice. The behavior is exposed as
`Node::mapping_behavior()` and as a `nat` event in the JSONL probe.

Filtering-behavior tests (RFC 5780 section 4.4) are deliberately not
implemented: they require a STUN server that answers from an address or port
other than the request destination. The client rejects such responses on
purpose, and no such test server is available.

## Consequences

- Operators get a defensible label instead of guessing from a single mapped
  address.
- The result is a heuristic. A NAT pool with several external IPs can look
  address-and-port-dependent, and a NAT that changes behavior under load can
  look endpoint-independent. Labels are for diagnosis, not admission.
- No candidate ordering, timeout, or retry policy depends on the label.
- Real-router behavior remains unverified until the two-device procedures in
  `docs/connectivity.md` section 9 run on actual NATs.

## Verification

- Pure classification matrix in `crates/vecspear-connectivity/src/stun.rs`
  (`mapping_behavior_classification`): empty/single observations,
  same-IP-only, endpoint-independent, not-endpoint-independent,
  address-dependent, address-and-port-dependent, duplicate servers, and the
  contradictory case (different-IP pair agrees while same-IP pair differs)
  which must yield `not-endpoint-independent`.
- Async discovery against mock STUN servers on loopback
  (`discover_mapping_behavior_same_server_ip_is_inconclusive`,
  `discover_mapping_behavior_endpoint_independent_across_two_ips`): same-IP
  stays inconclusive; two IPs classify when `127.0.0.2` is available.
- Oversized and malformed responses are ignored
  (`discover_ignores_malformed_and_oversized_datagrams`).
- Runtime test: duplicate STUN observations are deduplicated and the
  behavior is exposed.

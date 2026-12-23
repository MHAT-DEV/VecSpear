# ADR 0023: Bounded candidate pairs and disabled relay candidates

Status: accepted (Round 12)
Date: 2026-12-23

## Context

Before Round 12, a peer ticket carried host and server-reflexive candidates.
The punch code probed every ticket candidate in ticket priority order on every
round. There was no pair state, no explicit address-family handling beyond a
send-time rewrite, and no place to represent a relay candidate without
implying that a relay path exists.

VecSpear has no relay transport and the direct-only invariant forbids one. The
ticket wire format encodes a candidate kind as one `u8`, so a new kind is
parseable but is rejected by older peers as unknown.

## Decision

1. `CandidateKind` gains `Relay` (wire discriminator 3). `Candidate::relay`
   exists for modelling, but `CandidatePolicy::allow_relay` defaults to false
   and `Candidate::validate` rejects a relay candidate with
   `CandidateError::RelayDisabled` unless it is set. Ticket issue and verify
   already call `validate`, so relay candidates are refused end to end without
   touching ticket code.
2. No relay transport, relay socket or forwarding path is added. A relay
   candidate that passes an explicit policy still cannot carry payload.
3. `vecspear_connectivity::pair` adds a bounded ICE-inspired check list:
   deterministic integer priority (type preference, address-family match,
   local priority, remote priority), deduplication, family fitting through the
   existing `fit_target_family`, explicit `PairState` transitions, bounded
   in-progress checks, bounded attempts per pair, and diagnostic
   `PairFailure` classification.
4. The runtime builds punch targets from a `CheckList` instead of raw ticket
   order. Punch V2/V3 wire formats are unchanged: the same addresses are
   probed, only the order and family filtering differ.
5. The accept and connect sides both use the local ticket candidates as the
   local side of the pair list.

## Rejected alternatives

- **Add TURN or a relay transport.** Direct-only invariant; also impossible
  without new dependencies and a data-plane design.
- **Bump the ticket version to add relay.** Unnecessary: the kind field is
  already a `u8`, and relay is disabled by default. Older peers reject the
  whole ticket if a relay candidate is ever advertised, which is documented.
- **Treat pair priority as reachability.** It is a heuristic; only a valid
  punch acknowledgement proves anything.
- **Unbounded pair cross-product.** 64 x 64 candidates already needs a cap;
  `max_pairs` truncates deterministically.
- **Use pair state as punch success.** Punch completion authority stays with the
  invocation-bound V2/V3 handshake.

## Consequences

- Candidate ordering is deterministic and family-aware; a remote IPv6
  candidate is dropped for an IPv4 socket instead of producing a send error
  every round.
- Relay remains a modelled but unusable candidate kind. It is never emitted by
  VecSpear itself.
- Older peers cannot parse a ticket that advertises a relay candidate. Since no
  VecSpear code path emits one, mixed-version operation is unaffected in
  practice.
- No NAT traversal success rate is claimed. Symmetric NAT, CGNAT and
  endpoint-dependent filtering remain unproven.

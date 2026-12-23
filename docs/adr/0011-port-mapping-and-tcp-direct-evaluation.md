# 11. Port mapping and TCP direct connectivity: evaluation, not implementation

- Status: Accepted (investigation only)
- Date: 2026-12-22
- Deciders: VecSpear maintainers

## Context

Hole punching can fail on symmetric NATs and some CGNATs. Port mapping
protocols can create an inbound mapping when the gateway supports them:

| Protocol | Standard | Discovery | Wire | Auth | IPv6 | Notes |
| --- | --- | --- | --- | --- | --- | --- |
| NAT-PMP | RFC 6886 | gateway from DHCP/default route | 12-byte UDP request/response | none | no (v0) | simplest; lifetime and epoch fields |
| PCP | RFC 6887 | gateway from DHCP/default route | variable TLV UDP | optional | yes | supersedes NAT-PMP; nonce, mapping + peer opcodes |
| UPnP IGD | vendor specifications | SSDP multicast + HTTP/XML | SOAP over HTTP | none | partial | largest surface, vendor quirks, XML parsing |

TCP direct connectivity is a separate question. QUIC runs over UDP; adding
TCP would mean a second transport and framing stack. A TCP path still needs a
reachable address, so it does not solve symmetric NAT without a server, and it
would add a non-QUIC data path that must be audited for the direct-only
invariant.

## Decision

Do not implement port mapping or a TCP transport in Phase 1. Record the
evaluation instead:

- If port mapping is added later, NAT-PMP is the first candidate: smallest
  protocol, no new dependency. PCP follows only if a gateway in the test fleet
  requires it. UPnP requires SSDP, HTTP and XML and is deferred.
- Any port mapping must be **explicitly consented**: an off-by-default
  configuration flag, a user-supplied or discovered gateway address, a
  bounded lifetime, renewal while the socket lives, and best-effort deletion
  on shutdown.
- A successful mapping may add a server-reflexive candidate. It must never
  become a relay or forward another peer's payload.
- TCP direct stays an experiment. Revisit only with evidence that a real
  network class is reachable over TCP but not UDP, and with a design that
  preserves identity binding and direct-only enforcement.

## Consequences

- NATs that would accept a port mapping are handled by punching alone; some
  will fail, and the failure is typed and documented.
- No unverified code path or speculative dependency enters the tree.
- The decision is cheap to revisit: the protocols, consent rules and
  validation requirements are written down.

## Verification

None possible for the mapping protocols in this environment: there is no
router or gateway to test against, and claiming success would be false. The
test fleet requirement is recorded in `docs/connectivity.md` section 9.

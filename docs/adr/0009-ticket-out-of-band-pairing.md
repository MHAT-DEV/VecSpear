# ADR 0009: Ticket-based out-of-band pairing for the MVP

- Status: accepted
- Date: 2026-12-22

## Context

Peers must learn each other's candidate addresses and device keys. mDNS and DHT
discovery add network dependencies and test complexity. `planned.md` permits
out-of-band pairing (QR, clipboard, file) and warns that DHT cold start still
needs bootstrap infrastructure.

## Decision

For Phase 1, peers exchange a signed, expiring `vecspear1:<base64url>` ticket
through any out-of-band channel (in the example: files in a shared directory).
The ticket carries the device public key, a nonce, candidate addresses and an
expiry, signed by the device key. mDNS and DHT are deferred.

## Alternatives considered

- **mDNS now**: convenient on a LAN, but not testable across networks here and
  adds an interface-enumeration dependency. Evaluated candidates: `mdns` 3.0.0
  (MIT), `simple-mdns` 0.7.0.
- **DHT now**: needs bootstrap peers; contradicts the "no preconfigured
  infrastructure" purity goal and is unnecessary to prove direct QUIC.
- **QR code**: same ticket payload, UI concern, out of scope for this repo.

## Consequences

- Two devices can pair without any server if they can exchange text.
- Tickets are bearer metadata: anyone who obtains one learns candidate
  addresses and can attempt connections; the device key still authenticates.
- Expiry and candidate policy limit abuse.
- Discovery remains an explicit future phase with its own tests.

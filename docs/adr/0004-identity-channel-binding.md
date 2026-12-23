# ADR 0004: Ed25519 identity bound to the QUIC session with the TLS 1.3 exporter

- Status: accepted
- Date: 2026-12-22

## Context

`planned.md` requires authenticated peer sessions, binding identity to the
transport, replay protection and no invented cryptography. The TLS layer uses
ephemeral self-signed certificates (ADR 0006), so it cannot authenticate the
peer by itself.

## Decision

1. Each device has a long-term Ed25519 key (`ed25519-dalek` 3.0.0,
   BSD-3-Clause). `DeviceId = SHA-256("vecspear-device-id-v1" || public_key)`.
2. After the QUIC handshake, peers exchange `Hello` (public key + 32-byte
   nonce).
3. Both derive 32 bytes of TLS 1.3 exporter material (RFC 8446 section 7.5,
   updating RFC 5705) from the QUIC TLS session (`export_keying_material`,
   label `vecspear identity binding v1`, context `vecspear/1`).
4. Both sign
   `SHA-256(domain || version || exporter || initiator id+nonce || responder id+nonce)`
   where initiator = QUIC client, and send the signature in `Auth`.
5. Each side verifies the signature and that the key matches any expected
   `DeviceId` from the pairing ticket.

## Why this is not invented crypto

Only standard primitives are used: Ed25519 signatures (library-provided),
SHA-256 (library-provided), and rustls' exporter API. No new cipher, KDF,
signature or RNG is defined by VecSpear. The transcript construction is a
protocol design, documented and tested, not a cryptographic primitive.

## Alternatives considered

- **Certificate pinning** (map Ed25519 key into the TLS cert and verify SPKI):
  would authenticate during TLS, but requires careful X.509/SPKI handling and a
  custom verifier anyway. Channel binding is simpler and keeps identity logic in
  our protocol layer.
- **No binding, just exchange public keys**: vulnerable to relay/MITM of the
  handshake. Rejected.
- **Noise protocol framework**: solid, but a larger new dependency and protocol
  to integrate; can be revisited.

## Consequences

- A MITM that terminates QUIC on each side gets different exporter secrets and
  cannot forward a valid signature.
- Signature verification happens before any application data is accepted.
- Replay of an old handshake fails because the exporter changes per connection.
- The TLS certificate is still unauthenticated; security depends on this
  exchange. It needs independent review (tracked in the security model).

## Verification (2026-12-22)

- Independent read-only audit confirmed: exporter is called only after the QUIC
  handshake resolves (`Connecting` completes), both sides use identical label,
  context and 32-byte length, and the initiator/responder byte order is
  identical on client and server paths.
- The exporter is the TLS 1.3 exporter of RFC 8446 section 7.5 (updating RFC
  5705). This is a private channel binding, not RFC 9266 `tls-exporter`, because
  the label and context differ from that registered type.
- A per-connection `session_id = SHA-256(domain || exporter || sorted ids)[..16]`
  is now derived and exposed. Tests assert both peers agree and two connections
  differ.
- The expected peer `DeviceId` is now mandatory in `QuicTransport::connect` and
  `accept`; callers cannot request an unpinned authenticated session.
- Residual: no IANA exporter-label registration (not required for a private
  protocol), and the TLS verifier remains permissive by design.
- Ticket replay policy is separate from this handshake binding: see ADR 0012
  (bounded, in-memory, per-process).

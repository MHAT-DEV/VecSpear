# VecSpear Protocol v1

Status: implemented framing and handshake (Phase 1 prototype).
Wire encoding: CBOR (RFC 8949) via `ciborium`, length-prefixed.

## 1. Transport

- UDP, QUIC v1 (RFC 9000), TLS 1.3.
- ALPN: `vecspear/1`.
- One bidirectional QUIC stream per peer session carries all frames in both
  directions. The QUIC client opens it; the server accepts it.
- QUIC provides reliability, ordering, congestion control and encryption.

## 2. Frame format

```text
 0                   1                   2                   3
+-------------------------------+------+---------------------------+
|      body length (u32 BE)     | kind |        CBOR body          |
+-------------------------------+------+---------------------------+
|<--------- body length ----------------->|
```

- `body length` = 1 (kind) + CBOR body length.
- The length is validated against `Limits::max_frame_bytes` **before** reading
  or allocating the body.
- Default limits: 64 KiB frame, 48 KiB application payload; protocol ceiling is
  1 MiB (`vecspear-core`).
- Decoders reject: zero length, unknown kind, malformed CBOR, trailing bytes
  inside a frame, oversized payloads, over-long strings, unsupported protocol
  names.

## 3. Frame kinds

| kind | name | body (CBOR struct, unknown fields rejected) |
| --- | --- | --- |
| 1 | Hello | `protocol: text`, `device_public_key: bytes(32)`, `nonce: bytes(32)`, `features: uint` |
| 2 | Auth | `device_public_key: bytes(32)`, `signature: bytes(64)` |
| 3 | Ping | `nonce: uint` |
| 4 | Pong | `nonce: uint` |
| 5 | Message | `id: [16 bytes]`, `payload: bytes(0..=max_payload)` |
| 6 | Close | `code: uint16`, `reason: text(0..=256)` |
| 7 | Error | `code: uint16`, `message: text(0..=256)` |

`features` is a bit set; v1 senders set 0 and receivers ignore unknown bits.
`protocol` must be exactly `vecspear/1` in v1.

## 4. Handshake

After the QUIC handshake completes:

1. Both sides send `Hello` with their long-term Ed25519 public key and a fresh
   32-byte random nonce.
2. Both read the peer `Hello`. A peer whose device id equals the local id is
   rejected (`SelfConnection`).
3. Both compute 32 bytes of exporter material:
   `export_keying_material(label = "vecspear identity binding v1",
   context = "vecspear/1")`.
4. Both compute:

   ```text
   transcript = SHA-256(
       "VecSpear identity transcript v1" ||
       u16_be(PROTOCOL_VERSION) ||
       exporter[32] ||
       initiator.device_id[32] || initiator.nonce[32] ||
       responder.device_id[32] || responder.nonce[32]
   )
   ```

   The initiator is the QUIC client; the responder is the QUIC server. The
   exporter is the TLS 1.3 exporter defined by RFC 8446 section 7.5 (which
   updates RFC 5705 for TLS 1.3). VecSpear uses a private label and a non-empty
   context, so this is *not* the RFC 9266 `tls-exporter` channel binding type.
5. Both send `Auth` containing their public key and `Ed25519(transcript)`.
6. Both verify: the Auth key equals the Hello key, the key matches any expected
   peer id, and the signature is valid. Only then is application data accepted.
7. Both derive a loggable session id:
   `SHA-256("VecSpear session id v1" || exporter || sorted(device_id_a, device_id_b))[..16]`.
   It is equal on both peers of one connection and different across
   connections.

The `Hello.protocol` string is validated by the codec (exact `vecspear/1`
match) and ALPN constrains the TLS layer to the same protocol.

Device id: `SHA-256("vecspear-device-id-v1" || public_key)` - see
`vecspear-identity`.

Fixed-size byte values (device id, public key, signature, nonces, message ids)
are encoded as CBOR byte strings, not integer arrays.

## 5. Pairing ticket

Text form: `vecspear1:` + unpadded base64url(CBOR envelope).

```text
TicketEnvelope {
  body: {
    version: 1,
    device_public_key: bytes(32),
    nonce: bytes(16),
    issued_at: uint (Unix seconds),
    expires_at: uint,
    candidates: [ Candidate* ]
  },
  signature: bytes(64)          // Ed25519("VecSpear ticket v1\0" || CBOR(body))
}

Candidate { kind: 1 host | 2 server-reflexive, ip: V4(bytes4)/V6(bytes16),
            port: uint16, priority: uint8 }
```

Verification: version, `expires_at >= issued_at`, lifetime <= 24 h, not expired,
not issued more than 300 s in the future, at least one candidate, the signature
verifies under the claimed key, then the candidate count is within the policy
limit (default 16) and each candidate passes the local policy (the signed body
is authenticated before any field is trusted for policy work). Tickets are
bearer metadata; they contain no secrets.

The runtime can enforce a bounded, in-memory, TTL-scoped replay cache after
verification (ADR 0012): a ticket is consumed after one authenticated session
and released after a failed attempt. The cache does not survive a process
restart and is not shared across processes.

## 6. Hole-punch probe

45-byte UDP datagram, sent to every verified peer candidate (ADR 0014):

```text
"VSPUNCH2" (8) || cookie (16) || kind (1) ||
sender_inv (8) || peer_inv (8) || seq (u32 big-endian)
kind: 1 = probe, 2 = ack, 3 = done, 4 = done-ack
cookie = first 16 bytes of SHA-256(
    "VecSpear punch cookie v1" ||
    for each ticket in ascending (nonce, device_id) order:
        device_id[32] || nonce[16])
```

Each `punch` call draws a fresh 8-byte invocation id from the CSPRNG. A probe
carries it with an increasing sequence number. A probe is answered with an ack
to its source address (non-blocking; a full buffer drops it and the peer
retries), echoing the probe's invocation and sequence and carrying the
acker's invocation. An ack is accepted only for this invocation and a sequence
actually sent; the first one selects the QUIC endpoint.

Completion is explicit. The selected side sends `DONE` targeted at the peer's
invocation with the acked sequence; the peer accepts it only from a source that
sent a valid probe, only for its own invocation, and only for a sequence it
answered. That proves both directions. It replies `DONE_ACK`, which ends the
sender's bounded drain. `DONE` is retransmitted on the probe interval. Duplicate
acks are idempotent; stale datagrams fail the invocation check. There is no v1
fallback: a v1 peer cannot interoperate (mixed pairs time out with counters),
and no ack count is ever treated as completion. Probes are retried with a bounded interval, probe count and total
timeout. The UDP socket is then handed unchanged to QUIC so the mapping stays
open. This is coordination, not relaying: no payload is forwarded.

### 6.1 Authenticated Punch V3 (opt-in)

V2 stays the default. `PunchWire::V3` must be selected on both peers; there is
no in-band negotiation and no downgrade. The V3 datagram is fixed 109 bytes:

```text
"VSPUNCH3" (8) || cookie (16) || kind (1) ||
sender_inv (8) || peer_inv (8) || seq (u32 big-endian) ||
signature (64) = Ed25519 over
    "VecSpear punch v3 packet" || 0x00 || datagram[0..45]
```

The signature is made with the sender's device identity key and verified with
the peer public key from the same verified ticket that produced the cookie.
Length, magic, cookie, kind, non-zero fields, the reflection guard and
kind-specific state checks run before signature verification; a bad signature
never changes state or consumes the attempt. Verification is bounded per probe
interval (32 per round). A mixed V2/V3 pair times out with a typed error; a V3
datagram is never interpreted as V2 or vice versa. ADR 0019.

## 7. Error codes

Transport/QUIC close codes use the QUIC application range. Protocol frames may
carry these v1 codes (reserved for the group layer):

| code | meaning |
| --- | --- |
| 0 | normal close |
| 1 | protocol violation |
| 2 | unsupported version |
| 3 | authentication failed |
| 4 | frame too large |
| 5 | malformed frame |
| 6 | payload rejected |
| 7 | direct connection unavailable |
| 8 | peer offline |
| 9 | resource limit |
| 10 | internal error |

`PunchError` and `NodeError` in Rust carry structured variants; the numeric
mapping above will be stabilized with the C ABI in Phase 5.

## 8. Compatibility policy

- Major version is in the ALPN and in `Hello.protocol`. A v1 build rejects any
  other value; it does not guess.
- Unknown frame kinds are fatal in v1 (no silent skipping).
- Unknown CBOR fields are rejected (`deny_unknown_fields`) during the
  prototype. A future minor version may relax this to "ignore unknown fields"
  only with an explicit version bump and tests.
- `features` bits are the negotiation point for backward-compatible additions.

## 9. Open protocol questions

- Stream-per-group vs single control stream for group traffic.
- Message ids and dedup window rules for gossip (Phase 3).
- MLS epoch references in the outer envelope (Phase 3).
- Numeric error code freeze and FFI mapping (Phase 5).

## 10. Application delivery guarantees (Round 18)

Acknowledgement control messages are ordinary `Message` frames with the
reserved payload prefix and an id derived from the acknowledged id
(`ack_control` / `parse_ack_control`). They are never application payload.

The manager's reliable path provides:

- **At-least-once delivery** of a message id while it stays in the bounded
  outbox. A resend uses the same id.
- **A bounded duplicate window** on the receiver. A duplicate inside the
  window is re-acknowledged and not delivered to the application again.
- **Explicit ambiguity.** A write whose session was lost is reported as
  ambiguous, not as definitely undelivered. Only a received acknowledgement
  removes it.
- **Bounded state.** Outbox entries and bytes, dedup ids and acknowledged-id
  history all have configured caps; at a cap new work is rejected.

It does **not** provide exactly-once delivery. A duplicate older than the dedup
window can be delivered again, the outbox is in memory only, and an
acknowledgement proves the remote application-level layer accepted the id, not
that a user processed the content.

Persistence of pending messages is application-owned: VecSpear ships no
plaintext outbox file and generates no storage key. `DurableResumeStore`
documents the required sealed, atomic, corruption-detecting storage contract
(ADR 0037).

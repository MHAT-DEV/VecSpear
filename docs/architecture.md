# VecSpear Architecture

Status: Phase 0 complete; Phase 1 prototype implemented; Phase 1 acceptance open
pending real-device LAN/NAT/CGNAT evidence (see `planned.md`).
Last updated: 2026-12-23.

## 1. Invariants

1. **Direct-only data plane.** Application payloads travel only over
   authenticated peer-to-peer connections. No relay, proxy, store-and-forward
   server or third-party P2P overlay may carry them.
2. **Honest failure.** If no direct path works, the API returns a typed error.
   It never silently switches to another path.
3. **Coordination is not relaying.** Discovery and rendezvous metadata (tickets,
   STUN mappings, mDNS records) may be exchanged through other services, but
   never message content or history.
4. **Rust owns behavior.** Wire protocol, identity, connectivity, group state and
   crypto integration live in Rust. Bindings only marshal.
5. **Bounded parsing.** Every length is checked against a limit before
   allocation; unknown versions and malformed frames are rejected.

The dependency-level tripwire for invariant 1 is the `direct_only`
integration test in `crates/vecspear-transport/tests/direct_only.rs`. It fails
if iroh, noq, TURN, WebRTC, str0m or libp2p relay/DCUtR packages appear in
`Cargo.lock` or in any member manifest. It is a name-based guard, not a proof:
hand-written forwarding would need no new crate. Identity/payload-path tests
(`spoofed_punch_redirect_is_rejected_by_identity`, `no_payload_path`) and code
review cover that gap.

## 2. Layers to crates

| planned.md layer | Phase 1 crate | Status |
| --- | --- | --- |
| Public API | `vecspear-runtime` | `Node`, `PeerSession` |
| Runtime | `vecspear-runtime` | Tokio-based, one session per node, explicit punch wire selection |
| Identity | `vecspear-identity` | Ed25519 device key/id, `DeviceSigner`, encrypted `KeyStore` (v2 AEAD; DPAPI key on Windows), lifecycle rotation/revocation |
| Discovery | `vecspear-connectivity` (tickets, peer directory) | Out-of-band signed tickets; bounded discovery records and directory (no mDNS/DHT transport, not yet consumed by the runtime) |
| Connectivity | `vecspear-connectivity` | candidates, STUN, UDP hole punching (V2 default, authenticated V3 opt-in), ticket replay policy |
| Transport | `vecspear-transport` | direct QUIC (quinn), framed streams, reliable messaging layer, bounded incoming and established-session resources |
| Security | `vecspear-transport` + `vecspear-protocol` | session-bound Ed25519 auth through `DeviceSigner`; MLS later |
| Group engine | `vecspear-group` | Foundation only: identity-bound credentials, epoch state, replay rejection; OpenMLS not integrated |
| Sync | not created | Phase 4 |
| Storage | not created | Phase 4 |
| FFI | not created | Phase 5 |

Crates are created only when they have a real interface and tests, as required by
`planned.md` section 5.

## 3. Session data flow

```text
load_or_create_identity(&KeyStore) -> DeviceKey -> NodeConfig
Node::bind
  UDP socket (tokio)
  -> host candidate (bound/advertised address)
  -> optional STUN observations: server-reflexive address + mapping behavior
  -> dedupe by address (highest priority wins), sort by priority
  -> signed Ticket (device key, nonce, candidates, expiry)

Node::connect(peer_ticket) / Node::accept(peer_ticket)
  verify ticket signature + lifetime + candidates
  -> optional replay cache begin (commit only after auth; abort or guard drop otherwise)
  -> punch cookie = SHA-256(domain ||
       for each ticket in ascending (nonce, device_id) order:
         device_id || nonce)[..16]
  -> UDP probe/ack exchange on the same socket (punch v2, ADR 0014):
       fresh CSPRNG invocation id; probes carry inv + sequence
       targets normalized and in ticket priority order, deduped
       every round probes all targets with per-target budgets
       bounded queue drain that stops at the deadline
       non-blocking acks echoing the probe inv/seq; transient errors paced
       first ack with this invocation and a sent seq wins; never replaced
       after success: DONE targeted at the peer invocation, retransmitted
       each interval; peer completes on DONE (proof both ways) and answers
       DONE_ACK; bounded drain of three intervals, no ack-count proof
  -> hand socket to quinn
  -> QUIC 1.3 handshake (ephemeral self-signed certs, ALPN vecspear/1)
     bounded by max_pending_incoming, max_accept_attempts and
     AdmissionLimits (per source IP and per node) on accept
  -> VecSpear auth stream:
       Hello  { protocol, device public key, 32-byte nonce }
       Auth   { device public key, Ed25519(transcript) }
     transcript = SHA-256(domain || version || QUIC exporter ||
                          initiator id+nonce || responder id+nonce)
  -> PeerSession { authenticated peer id, local/remote addr, punch stats }
```

The QUIC client is the *initiator* in the transcript. The exporter is obtained
with `Connection::export_keying_material` (TLS 1.3 exporter, RFC 8446 section
7.5, updating RFC 5705), so a replay on another connection produces a different
transcript. Mapping behavior is diagnostic only and never changes candidate
order or timeouts.

## 4. Trust boundaries

| Boundary | Trusted for | Not trusted for |
| --- | --- | --- |
| Operating system / CSPRNG | random nonces, keys | network addresses |
| TLS layer | confidentiality, integrity of the QUIC pipe | peer identity (self-signed certs accepted) |
| VecSpear auth | peer device identity | user identity (not modeled yet) |
| Ticket channel | untampered delivery (signature checks anyway) | confidentiality of addresses |
| STUN server | observed mapping | anything else; failures are non-fatal |
| Replay cache (optional) | ticket issuing id + nonce, in process memory | replay across processes, restarts or devices |
| Admission limits | bounded pre-auth work per source IP and per node | authentication, fairness under address churn |
| Peer | authenticated device key | message content honesty, availability |

Private keys stay inside `DeviceKey`; `Debug` is redacted and the underlying
`SigningKey` zeroizes on drop. They never cross the FFI boundary by design.

## 5. Direct-only evidence

- Transport crate has no relay concepts: one `quinn::Endpoint` on one UDP socket.
- `Cargo.lock` and member manifests are checked for forbidden relay/P2P
  packages by a test (a tripwire, not a behavioral proof).
- Connectivity has no dependency on protocol/transport/runtime and carries no
  frame types, so STUN/punch code cannot forward payload.
- A spoofed punch ack redirects the QUIC dial, but authentication rejects the
  attacker with a peer-identity mismatch.
- The two-process test asserts direct addresses, matching exporter-derived
  session ids, and that logs contain no payload text or relay wording.
- A failed punch returns a typed `PunchError` (`TimedOut`, `Io`,
  `NoCandidates`, ...); a wildcard bind with no usable candidate returns
  `NodeError::NoCandidates`.

## 6. Direct dependencies (resolved 2026-12-22)

Versions are as resolved by `Cargo.lock`; licenses as reported by the crates'
manifests (`cargo info`).

| Crate | Version | License | Role |
| --- | --- | --- | --- |
| quinn | 0.11.12 | MIT OR Apache-2.0 | direct QUIC transport |
| rustls | 0.23.49 | Apache-2.0 OR ISC OR MIT | TLS 1.3 under quinn |
| rcgen | 0.14.12 | MIT OR Apache-2.0 | ephemeral self-signed certs |
| ed25519-dalek | 3.0.0 | BSD-3-Clause | device identity signatures |
| tokio | 1.55.0 | MIT | async runtime, UDP |
| rand | 0.9.5 | MIT OR Apache-2.0 | nonces, message ids |
| sha2 | 0.10.9 | MIT OR Apache-2.0 | device ids, transcripts, punch cookie |
| ciborium | 0.2.2 | Apache-2.0 | CBOR wire encoding |
| serde | 1.0.230 | MIT OR Apache-2.0 | typed encoding |
| serde_bytes | 0.11.19 | MIT OR Apache-2.0 | byte-string fields |
| serde_json | 1.0.157 | MIT OR Apache-2.0 | JSONL probe and aggregate report |
| zeroize | 1.9.2 | Apache-2.0 OR MIT | key seed wiping |
| bytes | 1.12.2 | MIT | frame buffers |
| thiserror | 2.0.21 | MIT OR Apache-2.0 | typed errors |
| base64 | 0.22.1 | MIT OR Apache-2.0 | textual tickets |
| clap | 4.6.10 | MIT OR Apache-2.0 | example CLI only |
| hex | 0.4.3 | MIT OR Apache-2.0 | id display in example only |

Evaluated and **not** adopted: `iroh` 1.7.0 and `noq` 1.7.0 (relay-linked
stack, ADR 0002), `stun` 0.17.4 (maintenance unverified in this environment,
ADR 0005), `mdns` 3.0.0
and `simple-mdns` 0.7.0 (deferred discovery, ADR 0009), OpenMLS (Phase 3),
SQLite (Phase 4), UniFFI/cbindgen (Phase 5).

## 7. Known architectural risks

1. **NAT traversal is not proven.** Only loopback and same-host LAN-address
   paths have been executed. Symmetric NAT, CGNAT, double NAT and restrictive
   firewalls are untested.
2. **Punch races candidates, QUIC does not.** Every round probes all
   candidates and the first ack wins, but QUIC dials only that acknowledged
   address. Parallel QUIC attempts and migration are future work.
3. **Discovery is not wired to dialing.** The connectivity crate has bounded
   discovery records and a peer directory, but the runtime does not consume
   them: peers still need an out-of-band ticket exchange, and a discovery
   record is a hint, never authentication.
4. **One session per node.** The socket is consumed by the first session.
5. **TLS verifier accepts any certificate.** Authentication depends entirely on
   the VecSpear auth exchange; a bug there is a full MITM. This is recorded in
   the threat model.
6. **No persistence.** Identity and sessions are ephemeral.
7. **No group/MLS layer.** Group encryption and membership are Phase 3.
8. **DoS surface before authentication.** Handshake timeout, incoming /
   accept-attempt counts and per-source/per-node admission are bounded
   (`max_pending_incoming`, `max_accept_attempts`, `AdmissionLimits`), but there
   is no global connection rate limit and no cap on established sessions.
9. **Post-quantum TLS not enabled.** The ring provider is used for Windows
   buildability; see ADR 0006.
10. **Ticket replay policy is optional and in-memory.** It does not protect
    across processes, restarts or devices (ADR 0012).
11. **Punch can still complete unilaterally.** The invocation-bound
    `DONE`/`DONE_ACK` handshake removes the duplicated/stale-ack false exit:
    completion now requires evidence bound to this invocation. Permanent
    one-way loss can still strand one side until a typed timeout, and a lost
    `DONE_ACK` costs up to the three-interval drain. An ack or done that knows
    the invocation id can still redirect the QUIC dial (accepted DoS;
    identity rejects the impostor). QUIC authentication remains the gate.
12. **Pre-1.0 API break**: `TransportConfig` is a public struct. Adding
    `max_pending_incoming`, `max_accept_attempts` and `admission` breaks
    exhaustive external struct literals. This is accepted before 1.0; no semver
    compatibility promise is made yet.

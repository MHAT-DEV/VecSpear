# VecSpear Architecture

Status: Phase 0 complete; Phase 1 prototype implemented; Phase 1 acceptance open
pending real-device LAN/NAT/CGNAT evidence. Phase 2 identity is locally
accepted. Phase 3 group foundation and the Round 12 topology, path, mailbox and
ABI foundations are implemented; group encryption and language SDKs are not.
Round 13 adds Phase A of the Adaptive Direct Connectivity roadmap: NAT behavior
discovery, bounded observability and a Linux simulation plan. Round 14 adds the
bounded multi-peer manager, IPv6-first family planning, adaptive cadence and
dual licensing. Round 15 adds bounded family-lane racing and documents the
shared-socket decision. Round 16 adds coordinated bidirectional racing, bounded
pair scheduling and Linux namespace validation through WSL2. Round 17 adds typed
bounded session recovery and per-ACK scheduling inside one punch attempt. Last
updated: 2026-12-23.

## 1. Invariants

1. **Direct-first data plane.** Application payloads travel over authenticated
   peer-to-peer connections. No relay, proxy or third-party P2P overlay may
   carry them. The one optional store-and-forward facility is an explicitly
   configured mailbox (`vecspear-mailbox`): it stores opaque ciphertext that
   the sender produced elsewhere, never plaintext, never forwards it to a
   session, and is not a data path or a delivery acknowledgement. Retrieval
   happens over a direct connection.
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
| Runtime | `vecspear-runtime` | Tokio-based, one session per node, explicit punch wire selection; `PeerManager` bounds several peers, attempts, coordinated bidirectional races, typed bounded recovery and path-event handling on one shared identity |
| Identity | `vecspear-identity` | Ed25519 device key/id, `DeviceSigner`, encrypted `KeyStore` (v2 AEAD; DPAPI key on Windows), lifecycle rotation/revocation; `NodeIdentity` shares one signer without cloning the key |
| Discovery | `vecspear-connectivity` (tickets, peer directory) | Out-of-band signed tickets; bounded discovery records and directory (no mDNS/DHT transport, not yet consumed by the runtime) |
| Connectivity | `vecspear-connectivity` | candidates, STUN, typed NAT behavior discovery, bounded local observability, adaptive strategy, UDP hole punching (V2 default, authenticated V3 opt-in), per-attempt evidence scheduling, ticket replay policy |
| Transport | `vecspear-transport` | direct QUIC (quinn), framed streams, reliable messaging layer, bounded incoming and established-session resources |
| Security | `vecspear-transport` + `vecspear-protocol` | session-bound Ed25519 auth through `DeviceSigner`; MLS later |
| Group engine | `vecspear-group` | Foundation only: identity-bound credentials, epoch state, replay rejection; OpenMLS not integrated |
| Sync | `vecspear-identity` (`update_log`) | Durable verified identity-update chains and local revocation knowledge; no gossip or CRL transport |
| Storage | `vecspear-mailbox` | Optional opaque-ciphertext mailbox (in-memory and self-hosted directory); not a live relay |
| FFI | `vecspear-ffi` | C ABI foundation (version, typed status, thread-local error text, opaque public device-id handle); no Kotlin/C#/Swift binding and no platform storage adapter |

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
  -> bounded candidate-pair check list orders punch targets
     (family-fitted, deterministic; ordering is a heuristic)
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

After the session exists, two optional mechanisms can keep it usable:

```text
path change notification -> PathManager: Direct -> Suspect -> Migrating
  -> initiator rebinds the endpoint socket (server side refuses)
  -> validation ping/pong on the new path
  -> Migrated (peer frame arrived) | ReconnectRequired (typed close)

session loss -> Outbox marks sent messages Ambiguous
reconnect    -> resend same message ids -> InboundDedup suppresses duplicates
             -> acknowledgement (not a resend) clears the outbox entry
```

Neither mechanism is a relay and neither promises that a Wi-Fi/mobile
transition survives. See ADR 0022.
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
- NAT behavior discovery sends only STUN binding requests and keeps no
  application data. The observability recorder performs no I/O, has no sender
  and stores address-family labels instead of addresses.
- `vecspear-mailbox` depends on identity only (plus serde/thiserror/ciborium):
  it has no transport or session handle and cannot forward a stored message to
  a peer. It stores opaque bytes and never parses them.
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
   `PeerManager` works around this by owning one bounded `Node` per concurrent
   peer attempt; it is not multiplexing one socket.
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
13. **Path migration is asymmetric and loopback-only.** Only the QUIC
    initiator can rebind, the rebind cannot be rolled back portably, and
    validation needs the peer to be reading. No Wi-Fi/mobile/NAT-rebinding
    evidence exists. A failed migration is a typed failure that requires a
    fresh direct connection (ADR 0022).
14. **Group topology is a plan, not a transport.** It opens no sockets and its
    forwarding harness is unauthenticated without MLS; `GroupSession` still
    rejects forwarded frames. No group encryption claim changes (ADR 0024).
15. **Candidate pairing is a heuristic.** Higher pair priority does not mean a
    path exists, and relay candidates remain unusable even when a policy
    allows them (ADR 0023).
16. **Mailbox is storage, not encryption.** The provider sees metadata and can
    withhold, delete or substitute ciphertext; end-to-end confidentiality and
    integrity are the caller's responsibility. Requests are authenticated, but
    nonce replay protection is in-process and bounded (ADR 0025).
17. **Revocation is still local knowledge.** The identity update log records
    chains durably, but there is no gossip, CRL or peer notification. An
    offline device can hold stale revocation information until it synchronizes.
18. **NAT profiles are evidence, not predictions.** STUN is unauthenticated,
    `MESSAGE-INTEGRITY` is never verified, filtering is often unsupported by
    servers, and a silent change test is deliberately reported as inconclusive.
    No real NAT has been measured (ADR 0026).
19. **Observability is bounded and windowed.** Percentiles describe the
    retained samples, probe bytes are a lower bound, and no real-network
    baseline exists yet.
20. **The simulation matrix is unexecuted.** The Linux scripts have not run on
    this Windows host, and local namespace NATs are not carrier CGNAT.
21. **Multi-peer means several nodes, not one multiplexed socket.** The manager
    bounds peers and concurrent attempts, but each attempt costs a socket and a
    task. It is not a single-endpoint session multiplexer (ADR 0027).
22. **The adaptive strategy is a heuristic over weak evidence.** A fresh NAT
    profile only adjusts interval, probe cap and family order within bounds;
    stale or contradictory evidence keeps defaults. No test shows better
    real-world traversal (ADR 0028).
23. **`NodeConfig::identity` type changed** from `DeviceKey` to `NodeIdentity`.
    `NodeConfig::new` still accepts a `DeviceKey`, but external code that names
    the field type breaks. Pre-1.0, no semver promise.
24. **Racing multiplies sockets and tickets.** Each lane is a full bounded
    `Node`; the global attempt semaphore is the only aggregate cap. Racing is
    opt-in and dial-only, and the peer side must accept several tickets
    (ADR 0030).
25. **Shared-socket punching is not implemented.** Quinn can carry several
    connections on one endpoint, but punch ownership, immediate QUIC handoff
    and endpoint-wide path rebind block a safe runtime flow (ADR 0029).
26. **Stale-lane protection is a generation check, not a distributed epoch.**
    It covers in-process restarts and removals; it cannot coordinate two
    processes using the same peer id.
27. **Bidirectional arbitration is an application-level handshake.** Both peers
    must exchange lane-tagged tickets and run the manager. The dial side selects
    and the accept side follows; a lost selection or a divergent ticket set ends
    in a typed failure, not a second session.
28. **Pair scheduling is heuristic.** Failure attribution is coarse (all lane
    targets on timeout), entries expire, and no network-time improvement has
    been measured (ADR 0032).
29. **The Linux lab is WSL2, not a carrier.** Tests ran inside a network
    namespace because this WSL instance's root loopback was broken. Namespace
    NAT is not carrier CGNAT, and no real Wi-Fi/mobile transition was tested.
30. **Shared-socket punching is still deferred.** Multi-connection QUIC works on
    one endpoint, but punch ownership, immediate handoff and endpoint-wide rebind
    remain unresolved (ADR 0029).
31. **Recovery is bounded, not guaranteed.** A transient loss enters a typed
    `Recovering` state with at most five attempts, but a successful reconnect
    needs a current peer ticket and a reachable peer. Accept-side address
    changes usually need a fresh inbound connection. No OS interface watcher
    exists; callers supply path events (ADR 0033).
32. **Per-ACK scheduling covers Punch V2 only.** V3 keeps its wire format and
    static order. The measured improvement is a loopback model with a
    delayed-ACK responder, not a NAT or field result (ADR 0034).
33. **The Linux lab still lacks a recovery harness.** Round 17 added repeated
    renumber/filter scenarios and ran the manager stress suite in a WSL2
    namespace, but the two-peers example has no reconnect loop, so address
    change and temporary filtering remain unproven end-to-end there.
34. **Recovery tickets are application-supplied and generation-bound.** The
    runtime verifies a fresh peer ticket and binds it to the current recovery
    generation, but the application owns the out-of-band exchange. With no
    fresh ticket, recovery fails explicitly after a bounded number of stale
    attempts instead of retrying an old address forever (ADR 0035).
35. **Simultaneous recovery needs an ordering rule.** The first attempt keeps
    the registered role; later attempts resolve by device id. The generation
    check still decides which session is adopted, so the ordering reduces
    wasted attempts but is not itself an adoption authority.
36. **Recovery preserves message identity, not delivery certainty.** An
    unacknowledged write stays ambiguous across sessions and is resent with the
    same id. Only an acknowledgement control message clears it (ADR 0036).
37. **Duplicates are bounded, not eliminated.** At-least-once delivery with a
    bounded dedup window is the guarantee. Exactly-once is not claimed.
38. **Network events are platform-neutral, with OS adapters behind the
    interface.** Windows IP Helper and Linux netlink adapters are bounded,
    deduplicating and non-blocking; overflow requires an explicit resync.
    Unsupported platforms say so. Events are hints, never authorization
    (ADR 0038).
39. **Signaling stays application-owned.** A bounded ticket channel is only a
    handoff; the ticket book remains the validator. No centralized signaling
    service, relay or payload forwarding is added (ADR 0039).
40. **Persistence of pending messages is deferred, not faked.** The documented
    store contract requires application-owned encryption and atomic writes.
    Without a store, a restart loses pending delivery state and never reports
    it as delivered (ADR 0037).
41. **OS notifications use narrowly contained unsafe FFI.** Unsafe code is
    denied crate-wide and allowed only in adapter modules with documented
    pointer/handle invariants.
42. **Scale evidence is bounded.** Multi-peer tests cover 2, 4, 8, 16 and the
    32-peer maximum on loopback with explicit attempt permits; they do not
    prove carrier-scale or multi-device behavior.
43. **Recovery reliability is reported with sample sizes.** Thirty-round
    matrices are bounded samples on virtual networks. Failures are listed, not
    hidden, and no P95/P99 claim is made where the sample does not support it.
44. **Cross-environment interoperability is not field evidence.** WSL2 <->
    VMware Ubuntu traffic runs over the Windows host's routing. It proves
    protocol interoperability across independent kernels, not carrier NAT
    behavior.
45. **Platform readiness documents are not support.** macOS and Android API
    and lifecycle notes (ADR 0041) do not mean an adapter exists or was
    compiled.

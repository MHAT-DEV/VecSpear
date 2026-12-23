# VecSpear Security Model

Status: Phase 1 prototype. Not audited. Not production-ready.
Last updated: 2026-12-23 (Round 16).

## 1. Assets

| Asset | Where it lives | Protection |
| --- | --- | --- |
| Device private key | `DeviceKey` (Ed25519) in process memory | never logged; zeroized on drop; no FFI exposure planned |
| Message plaintext | application memory / QUIC stream | QUIC TLS 1.3 on the wire; never logged |
| Group keys / MLS state | not implemented | Phase 3 |
| Message history | not implemented | Phase 4 |
| Peer identity | `DeviceId` = hash of public key | public |
| Pairing ticket | out-of-band text | signed, expiring, no secrets |
| Ticket replay cache (optional) | process memory | bounded, TTL-scoped, in-memory only (ADR 0012) |
| Mailbox ciphertext (optional) | `vecspear-mailbox` provider | opaque bytes; provider sees metadata, never plaintext; caller owns AEAD |
| Identity update log | `vecspear-identity` file | signed public records; signatures re-verified on load; revocation markers are local |
| Local addresses | tickets and logs | not confidential by design |

## 2. Adversaries

- **A1 Passive network observer**: reads and correlates UDP packets.
- **A2 Active on-path attacker (MITM)**: can drop, delay, replay, inject, or
  terminate QUIC at each side.
- **A3 Off-path attacker**: knows or guesses addresses/tickets, sends spoofed
  packets.
- **A4 Malicious peer**: completes the protocol but sends malformed, oversized,
  replayed, or abusive frames.
- **A5 Malicious ticket**: forged, expired, replayed, or poisoned with bad
  candidates.
- **A6 Local attacker**: reads logs, files, process memory.
- **A7 Infrastructure operator** (STUN/discovery): observes metadata or tries to
  become a data path.
- **A8 Mailbox provider**: stores, withholds, deletes or substitutes opaque
  ciphertext and observes metadata. It never receives plaintext from VecSpear.
- **A9 Group forwarder**: a member that forwards a group frame. Without MLS it
  can read, drop, reorder or tamper with it.

## 3. Threats and mitigations

| # | Threat | Mitigation | Status |
| --- | --- | --- | --- |
| T1 | Impersonation of a peer | Ed25519 auth with expected `DeviceId` check | implemented, tested |
| T2 | MITM terminating QUIC on both sides | transcript includes the per-connection TLS 1.3 exporter (RFC 8446 section 7.5, updating RFC 5705); signatures cannot be replayed across legs | implemented; argument documented, not formally verified |
| T3 | Replay of a handshake | fresh nonces + unique exporter per QUIC connection | implemented |
| T4 | Tampered ticket / candidate injection | Ed25519 ticket signature, expiry, candidate policy | implemented, tested |
| T5 | Expired or stale ticket | bounded TTL (<= 24 h), clock-skew limit | implemented, tested |
| T6 | Oversized/malformed frames | u32 length checked before allocation, 1 MiB absolute cap, strict CBOR, trailing-byte rejection | implemented, tested |
| T7 | Resource exhaustion by a peer | frame limits, handshake timeout, QUIC flow control, accept skips wrong identities, bounded pending incoming (16) and accept attempts (64) | partial; no global connection-rate limit |
| T8 | Self-connection / routing loop | peer id == local id rejected | implemented, tested |
| T9 | Silent relay fallback | no relay implementation or dependency (review); name-based dependency guard; structural no-payload test; typed failure paths | implemented; guard is not a behavioral proof |
| T10 | Plaintext or key leakage in logs | Debug redaction, example logs lengths/ids only, test asserts payload absent | implemented, tested for example |
| T11 | STUN server lies about mapping | candidate is only a hint; actual path is verified by punch + QUIC auth | partial (punch proves reachability) |
| T12 | Off-path probe injection | QUIC authentication protects the session; probes only open NAT mappings; V3 authenticates every punch datagram | V3 (opt-in): signature-gated. V2 residual: an ack can redirect the dial (DoS), identity rejects the impostor |
| T13 | Downgrade to an older protocol | ALPN + exact protocol string; no negotiation of weaker versions | implemented |
| T14 | Group member removal | foundation rejects removed members in its local state; no MLS cryptographic exclusion yet | Phase 3 BLOCKED on OpenMLS |
| T15 | Replay/duplication of application messages | message ids exist; dedup rules; group foundation rejects replayed/stale-epoch group envelopes | partial; true group layer pending |
| T16 | Compromised device key | local lifecycle rotation/revocation; in-process registry terminates matching live sessions; runtime rejects revoked peers; encrypted storage | local only: no peer notification, remote revocation or cross-process registry |
| T17 | Replay of a bearer pairing ticket | optional bounded in-memory replay cache: begin after verification, commit only after an authenticated session, abort/drop on failure, TTL-scoped, capacity fails closed (ADR 0012) | implemented; per-process only, no persistence |
| T18 | Mailbox request replay or cross-mailbox use | Ed25519 challenge binds owner, action, message id, nonce and expiry; bounded nonce guard records only verified requests | implemented; in-process window, forgotten on restart |
| T19 | Identity rollback or forged update chain | durable chains with strictly increasing generations; each stored step re-verified against the running chain head on load and merge | implemented; revocation knowledge stays local, no remote notification |
| T20 | Unauthenticated group forwarding | forwarding disabled by default and harness-only; no claim of end-to-end authentication until MLS; `GroupSession` still rejects forwarded frames | partial; experimental, not a secure delivery path |
| T21 | Path migration to an unvalidated or attacker-chosen path | initiator-only explicit rebind; success requires an authenticated peer frame; failure closes with a typed error and requires a fresh direct connection | implemented on loopback; no Wi-Fi/mobile/NAT-rebinding evidence |
| T22 | Spoofed or malformed STUN responses during NAT discovery | fresh 96-bit transaction id, source-address check, strict length/attribute parsing, bounded attempts/timeouts, no profile-based authorization | implemented; unauthenticated STUN cannot prove a mapping, and `MESSAGE-INTEGRITY` is never verified |
| T23 | Telemetry leaks addresses, payload or keys | events carry labels and counters only; no address, payload or key field exists; bounded ring and samples; no sender or automatic export | implemented by construction, tested |
| T24 | Amplification or abuse through discovery | client-only, one small request per attempt, bounded server list, tests, retries and rate; no discovery server is operated | implemented |
| T25 | One peer exhausts or blocks the multi-peer manager | per-peer bounded task and actor, bounded command queue, peer and attempt semaphores, per-attempt timeouts, independent failure states, bounded shutdown | implemented; loopback tested, no real-network evidence |
| T26 | A stale or wrong NAT profile steers punch cadence badly | profile age bound, only fresh measured behavior is used, defaults on weak evidence, interval/probe clamps, no authorization or candidate bypass | partial; no real-world benefit evidence |
| T27 | Shared identity conflates two peers or duplicates a key | one `Arc<dyn DeviceSigner>`, peer device id verified from the ticket and the QUIC handshake, per-peer sessions | implemented, tested |
| T28 | Local ticket signaling leaks or grows unbounded | caller-owned bounded channel, one ticket per attempt, no payload, tickets are already bearer documents | partial; the application owns the out-of-band channel |
| T29 | A stale racing lane replaces a newer session | per-peer generation bumped on start/stop; lane checks generation before starting or adopting; only one session is adopted; stale sessions are closed | implemented, tested (remove-while-connected and reconnect) |
| T30 | Racing multiplies tasks, sockets or replay entries | global attempt semaphore, at most 4 lanes, bounded replay `max_in_flight` (default 4), timeouts, `JoinSet` abort, one adopted session | partial; loopback tested, no real-network evidence |
| T31 | Shared endpoint confuses per-peer migration or punch state | shared-socket punching is deferred; one socket per attempt remains; transport-level sharing is tested only at the QUIC layer | documented limitation (ADR 0029) |
| T32 | Racing tickets are mispaired or injected | lane-tagged bounded channels, pairing by lane index, ticket signature verification, one lane per index, duplicate indices ignored | implemented; the application owns the out-of-band channel |
| T33 | A spoofed race selection or premature frame is exposed | selection is sent only over an authenticated `PeerSession`; the accept side consumes it before exposing the session and fails closed on any unexpected frame | implemented, tested |
| T34 | Scheduler poisoning or stale evidence steers targets | bounded entries, TTL, failure cooldown, conservative scoring, no authorization effect, only validated targets reordered | implemented; heuristic with coarse failure attribution |
| T35 | Linux namespace results are mistaken for carrier NAT evidence | separate labels and docs; `cgnat_nested` says NOT carrier CGNAT; WSL2 lab is explicitly a simulation | documented and tested by manifest checks |
| T36 | A stale, replayed or foreign recovery ticket steers a new attempt | fresh-ticket book: signature and device-id check, generation binding, single-use nonce history, bounded capacity that fails closed | implemented, tested |
| T37 | Recovery reuses a consumed or expired bearer ticket forever | `max_stale_ticket_attempts` bound; without a fresh grant recovery ends with a typed unavailable state | implemented, tested |
| T38 | A simultaneous recovery creates two adopted sessions | first attempt keeps the registered role; later attempts resolve by device id; the per-peer generation check closes stale attempts | implemented, tested |
| T39 | A message is reported delivered without a remote acknowledgement | outbox states queued/sent/ambiguous/acknowledged; only an acknowledgement control message removes an entry | implemented, tested |
| T40 | A resend after recovery is delivered twice to the application | bounded inbound dedup across sessions; duplicates are re-acknowledged and suppressed | implemented, tested; bounded window, not exactly once |
| T41 | Recovery state grows without bound | outbox entries/bytes, dedup ids, completed-id history, ticket capacity and nonce history are all capped; at the cap work is rejected | implemented, tested |
| T42 | A spoofed or malformed OS network notification steers the path | adapters consume only kernel/OS-originated notifications (netlink socket or IP Helper callbacks), validate lengths before reads, and expose typed errors; events still only produce path hints, never authorization | implemented; Linux live-tested, Windows registration/resync tested |
| T43 | An event storm exhausts memory or hides a real change | deduplication by interface/address, bounded queue, overflow clears stale events and requires explicit resync; counters carry no addresses | implemented, tested |
| T44 | A stale or foreign ticket enters through the application channel | the exchange is only a bounded handoff; the ticket book re-verifies identity, expiry, generation and single-use nonce before use | implemented, tested |
| T45 | Pending payloads leak through persistence | no persistence is implemented; the documented `DurableResumeStore` contract requires application-owned encryption, authentication and atomic writes | deferred by design; no plaintext write path exists |
| T46 | A callback outlives its adapter or races shutdown | registrations are cancelled before the callback context is released; callback state is Arc-backed and mutex-guarded; repeated open/drop is tested | implemented; Windows Drop repetition tested |
| T47 | A restart silently duplicates or loses pending messages | no persistence ships; without a store pending state is lost and never reported delivered; with a future store ids and ack state must be restored | deferred by design; bounded dedup remains, exactly-once not claimed |

## 4. Assumptions

1. The OS CSPRNG is sound.
2. Ed25519 (ed25519-dalek 3.0) and rustls/ring TLS libraries are correct.
3. The out-of-band ticket channel is not necessarily confidential; signatures
   are checked anyway.
4. Clocks are roughly synchronized (300 s skew allowance for `issued_at`;
   expiry itself is strict, so a fast verifier clock expires tickets early).
5. The local machine is not compromised. No local-attacker protection exists.
6. The user can compare device ids out of band if they want to rule out a
   malicious ticket issuer.
7. NAT mapping and filtering labels are diagnostic heuristics (ADR 0010,
   ADR 0026) and are never used for admission or candidate selection. A
   profile does not guarantee future connectivity.
8. The optional ticket replay cache is per-process and in-memory. It does not
   span processes, devices or restarts (ADR 0012).

## 4a. Session audit findings (2026-12-22)

Four independent read-only audits covered socket reuse, identity/ticket
binding, exporter authentication and direct-only/no-forwarding. Results:

- **Socket identity**: at session establishment one UDP socket value flows
  from bind through STUN and punching into `quinn::Endpoint::new`; no rebind or
  clone during establishment. Runtime and transport tests assert QUIC's local
  address equals the pre-punch address and the punch-observed address equals
  the QUIC remote address. Round 12 adds an explicit, opt-in rebind *after*
  establishment (`PeerSession::migrate_local_addr`, ADR 0022): initiator only,
  validated by a peer frame, closed as a typed failure otherwise. It is not a
  silent path change.
- **Exporter**: called only after the QUIC handshake resolves; label, context,
  output length and role ordering are identical on both sides. Same connection
  yields the same exporter-derived session id on both peers; different
  connections differ. This is a private channel binding, not RFC 9266
  `tls-exporter` (custom label and non-empty context).
- **Identity**: the ticket signature covers every body field; Auth key must
  equal Hello key; the expected device id comes from the verified ticket on
  both dial and accept. The transport API now *requires* an expected id, so
  unpinned accepts are no longer possible.
- **No High/Medium findings in this audit.** (The later re-audit in 4b found
  one Medium availability issue, now fixed.) Residual risks: punch-ack redirect
  is a DoS only (identity rejects the impostor), ticket replay is bearer-style
  until expiry, and the TLS verifier remains permissive by design.

## 4b. Re-audit (third session, 2026-12-22)

A read-only re-audit of tickets, expected identity, auth transcript, exporter
binding, replay, malformed input, DoS limits and direct-only behavior found no
High issues, one Medium availability issue, two Low issues and one Info item.
All three actionable issues were fixed:

- **Medium (Windows availability): oversized UDP datagram aborted punching.**
  A datagram larger than the 64-byte receive buffer makes Windows return
  `WSAEMSGSIZE`, which was treated as a fatal socket error. The buffer is now
  2048 bytes and `WSAEMSGSIZE` (10040) is discarded on both receive paths. Test:
  a 4096-byte datagram followed by a valid ack still punches through.
- **Low (policy bypass): IPv4-mapped IPv6 evaded candidate policy.**
  `::ffff:127.0.0.1`, `::ffff:0.0.0.0` and `::ffff:224.0.0.1` passed the
  loopback/unspecified/multicast checks. Validation now normalizes
  IPv4-mapped addresses to IPv4 first. Test includes all three plus an accepted
  mapped private address.
- **Low (DoS): accept took the first QUIC connection.** A wrong-identity peer
  could race the real one and make the single accept fail. `accept` now closes
  mismatched connections and keeps accepting until the overall deadline. Test:
  a bad client connects first, then the expected client succeeds.
- **Info: `VerifiedTicket` is freely constructible.** Fields stay public for
  now; it can only produce a mismatched punch cookie, not bypass peer
  authentication. Revisit before the FFI surface is frozen. [Resolved in 4c:
  fields are private with accessors.]

The audit also confirmed: ticket signature covers the whole body; expiry and
TTL bounds are enforced before policy work; expected id always comes from a
verified ticket and no unpinned accept path exists; Auth key must equal Hello
key; exporter is fetched after the QUIC handshake with symmetric role order;
frame parsing is bounded; and no relay/forwarding dependency or code exists.

## 4c. Parallel-agent hardening (2026-12-22)

The parallel-agent milestone integrated:
- **Ticket replay policy** (ADR 0012): bounded, TTL-scoped, in-memory
  `TicketReplayCache`; begin after verification, commit only after an
  authenticated session, abort or guard-drop on failure; 4 in-flight attempts
  per ticket; capacity 1024 fails closed; metrics. Wired through
  `NodeConfig::replay` (optional). No persistence.
- **`VerifiedTicket` private fields** with `device_id()`, `public_key()`,
  `nonce()`, `candidates()` and `expires_at()` accessors. It can no longer be
  constructed outside `ticket.rs`.
- **Punch hardening**: per-target probe budget, transient send errors retried
  to the deadline, transient ICMP receive errors paced, deadline-bounded queue
  drain, non-blocking ack sends, target normalization.
- **STUN hardening**: oversized datagrams ignored, malformed server responses
  skipped instead of aborting discovery, conservative mapping classification
  (ADR 0010).
- **Transport bounds**: `max_pending_incoming` (16), `max_accept_attempts`
  (64), bounded quinn incoming buffers, one overall accept deadline including
  authentication, and `ConnectionAttemptLimit`.

No High findings remained after fixes. Details are in
`docs/proposals/security-hardening.md`, ADR 0012 and section 4b. Accepted or
open risks: punch-ack redirect (DoS; identity rejects the impostor),
bearer-ticket replay across processes and restarts, permissive TLS verifier by
design, no global connection-rate limit, and unilateral punch completion under
bidirectional loss.

## 4d. Six-agent milestone (2026-12-22)

The six parallel agents added:
- **Admission limits** (`AdmissionLimits` on `TransportConfig`): fixed 10 s
  window, 32 attempts per source IP, 256 per node, 256 tracked peers. Over-budget
  `Incoming` handshakes are refused before QUIC accept. Peer means source IP
  before authentication; the device id is used for identity checking, not this
  budget. At capacity, expired entries are purged and then the oldest entry is
  evicted, so churn is bounded by the node budget. IPv4-mapped IPv6 is
  normalized. There is still no cap on established sessions.
- **Replay lifecycle audit**: no High/Medium findings. Round 2 fixed the clock
  rollback and future-purge windows with a monotonic watermark
  (`ClockRollback`). Remaining lows: the cache is per-process and in-memory;
  issuer nonce reuse aliases distinct tickets (issuer self-DoS); committed
  entries can occupy capacity up to the 24 h maximum TTL. Durable replay is
  deferred; the current ticket remains bearer-style across processes and
  restarts.
- **Punch v2 completion** (ADR 0014): the ack-count heuristic is gone. Every
  invocation has a fresh CSPRNG id; acks echo the probe invocation and
  sequence; `DONE` targets the peer invocation with an acked sequence and is
  accepted only from a source that sent a valid probe. Duplicated acks are
  idempotent, stale datagrams fail the invocation check, and completion is an
  explicit state transition. Retransmission and the drain are bounded by the
  probe interval and deadline. Permanent one-way loss remains a typed timeout.
- **Parser hardening**: 81 deterministic malformed-input tests (protocol 25,
  STUN/ticket 36, punch v2 8, QUIC handshake 12). A nightly toolchain and LLVM
  runtime now exist, but `cargo-fuzz` and the offline `libfuzzer-sys`/`arbitrary`
  crates do not, so no coverage-guided fuzz target has run.

## 5. Known gaps and open risks

1. **TLS accepts any certificate.** If the VecSpear auth exchange is bypassed by
   a bug, there is no PKI backstop. This is intentional (self-signed ephemeral
   certs) and must be revisited before release.
2. **No post-quantum protection.** ring provider; PQ TLS is deferred.
3. **Key storage is encrypted on Windows, unavailable elsewhere.** Identity
   persistence goes through the injectable `KeyStore` (ADR 0015). The version 2
   file is AES-256-GCM with the header as AAD (ADR 0016). On Windows the data key
   is DPAPI-wrapped (current user and machine) in a sidecar, and both files get a
   protected owner-only DACL that is verified by read-back. A copied identity
   file alone is not usable, and a missing sidecar fails closed. Non-Windows has
   no production key provider in this round: the encrypted store returns a typed
   error and never falls back to plaintext. `FileKeyStore` remains an explicit
   plaintext development adapter. DPAPI blobs do not survive a different user or
   machine; losing the sidecar loses the identity. `clear` does not securely
   erase, and rollback to an older identity+sidecar pair is not detected.
4. **Rate limiting is per node, not global.** Incoming handshakes and accept
   attempts are bounded (`max_pending_incoming`, `max_accept_attempts`,
   `AdmissionLimits`), a wrong-identity race is skipped instead of failing the
   accept, and authenticated sessions are capped per `QuicTransport` by
   `max_established_sessions` (default 64). The cap is per transport, not
   process-global, and QUIC-level limits are not yet tuned.
5. **Hole-punch cookie is derived from public ticket data.** It prevents
   accidental cross-talk, not a determined off-path attacker. QUIC auth is the
   real gate.
6. **Metadata leakage.** STUN servers and peers see IP addresses. Tickets reveal
   candidate addresses to whoever receives them.
7. **No MLS/group encryption yet.** Messages are protected only by the QUIC
   session; there is no end-to-end group layer. `vecspear-group` provides the
   identity-bound credential, epoch and replay state foundation only: OpenMLS
   is not integrated (unavailable offline), and no custom group cryptography is
   substituted. Removed members are not cryptographically excluded until MLS
   exists.
8. **No message persistence or forward secrecy story across sessions.**
9. **No coverage-guided fuzzing or formal analysis.** Unit/integration tests
   and deterministic malformed-input corpora exist; fuzz targets are documented
   but not executed (no `cargo-fuzz` or offline fuzzing crates).
10. **Logs can contain device ids and addresses.** They are public, but
    correlate-able.
11. **DoS via malformed input is only bounded, not fuzzed.** Codec limits are
    tested by hand-written cases plus a deterministic malformed corpus; no
    coverage-guided fuzzer runs yet.
12. **Punch ACK/DONE redirect is mitigated in V3, not in V2.** V3 authenticates
    every punch datagram with the device identity key (ADR 0019), so a
    cookie-aware attacker without the peer key cannot answer a probe, win an
    ACK or complete with `DONE`. V2 remains the default and keeps the residual:
    an attacker who learns the cookie and invocation can redirect the dial or
    consume the attempt; QUIC authentication still rejects the impostor. V3
    adds a verification-cost surface: a cookie-aware flood can burn the bounded
    per-round verify budget and starve the legitimate peer. On-path drop/delay
    remains a timeout in both versions.
13. **No port-mapping implementation.** NAT-PMP/PCP/UPnP are evaluated but not
    implemented (ADR 0011), so they add no attack surface and no capability.
14. **Replay protection is per-process.** The optional cache does not survive
    restart and is not shared across processes or devices; a ticket remains
    bearer-style across those boundaries (ADR 0012).
15. **Punch can still complete unilaterally.** The invocation-bound
    `DONE`/`DONE_ACK` handshake fixes the duplicated/stale-ack false exit, but
    permanent one-way loss can still strand one side until a typed timeout, and
    a lost `DONE_ACK` costs up to the three-interval drain. QUIC authentication
    remains the gate.
16. **NAT discovery is observational.** STUN responses are unauthenticated
    (no credentials, no verified `MESSAGE-INTEGRITY`), filtering often cannot be
    tested because servers ignore `CHANGE-REQUEST`, and all-silent change tests
    are reported as inconclusive. No real NAT has been measured.
17. **Telemetry is local and windowed.** Snapshots contain no addresses or
    payload, but they are only as complete as the events recorded, and
    percentiles describe the retained sample window. External reporting does
    not exist and would need a separate consent and privacy design.
18. **The multi-peer manager is loopback-tested only.** Four sessions under one
    identity work on one host. Interface changes, multiple real peers and
    NAT behavior are not tested.
19. **Adaptive cadence has no field evidence.** The strategy changes bounded
    timing and family order; it is not proven to improve traversal and may
    order the wrong family on a network the profile misdescribes.
20. **Racing has loopback evidence only.** Up to four lanes were measured on
    one host with a dead IPv6 candidate. Real NATs, multi-device accept
    coordination and accept-mode racing are not tested.
21. **The shared-endpoint evidence is QUIC-only.** Four connections shared one
    endpoint in a transport test, but no punching happened there. A shared
    socket in the runtime is not implemented.
22. **Bidirectional racing needs both applications.** The manager cannot exchange
    tickets on its own. Without both bounded channels, it falls back to one-way
    racing or the sequential path.
23. **Replay commits can outnumber adopted sessions.** Several lanes may
    authenticate for one ticket; all commit their replay entries, but only one
    session is adopted. Reuse stays forbidden.
24. **The Linux lab is a WSL2 namespace simulation.** It is not a physical Linux
    host, carrier network or multi-device field test. This WSL instance also had
    a broken root-namespace loopback, so tests ran inside a fresh namespace.
25. **Recovery classification trusts close metadata.** Revocation and identity
    supersession are recognized by local state and application close codes, not
    by a live revocation authority. An attacker who can forge a peer close code
    can at most stop recovery (denial), not start an unauthorized session:
    every replacement still passes ticket, replay, revocation and identity
    checks. Recovery never regenerates identity.
26. **Per-ACK evidence is not authentication.** An ACK or probe only reorders
    already validated targets and shifts bounded probe allowance. The
    invocation-bound completion handshake and QUIC identity authentication
    remain the gates (ADR 0034).
27. **Recovery inherits path-migration constraints.** A local rebind moves the
    whole Quinn endpoint, cannot be rolled back, and needs the peer to answer on
    the new path. A stale ticket after a peer rebind makes reconnect fail
    closed. No interface watcher or cross-process epoch exists (ADR 0022,
    ADR 0029, ADR 0033).

## 6. Key handling rules

- `DeviceKey` never implements `Clone`, `Serialize`, or `Display`.
- `Debug` prints `<redacted>`.
- `export_seed` is the only way to obtain key material; it returns
  `Zeroizing<[u8; 32]>`, which zeroizes on drop.
- Authentication signs through `DeviceSigner`; a hardware-backed signer never
  exports its private key (ADR 0017).
- Encrypted storage keeps only a DPAPI-wrapped data key on disk; the data key is
  never stored in plaintext (ADR 0016).
- Identity rotation and revocation are explicit lifecycle operations; a
  corrupted identity is never silently regenerated (ADR 0018).
- Signatures and public keys are the only identity material allowed on the wire.
- FFI (Phase 5) must use opaque handles and must never return private keys or
  Rust pointers.

## 7. Release gate

VecSpear is not production-ready until at least: Phase 2 identity persistence
and replay tests, Phase 3 MLS group encryption tests, Phase 4 crash-consistency
tests, Phase 5 FFI ownership tests, Phase 6 fuzzing/audits, and an external
security review.

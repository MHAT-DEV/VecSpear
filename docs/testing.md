# VecSpear Testing

Last executed: 2026-12-23 (Round 16; earlier recorded runs are retained below).
Environment: Windows 11 (10.0.26200), Rust 1.99.1 stable, x86_64-pc-windows-msvc,
single host. `192.168.187.1` is the LAN interface used for the recorded
same-host LAN-address run; other virtual adapters exist. Commands run from the
repository root unless stated otherwise.

## 1. Gates

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
pwsh -NoProfile -File scripts/check-licenses.ps1
```

All checks pass at integration (Lead-run). `cargo test --workspace`:
**836 passed, 0 failed, 1 ignored** (the ignored test is the punch completion
benchmark). `cargo test --workspace --locked` and `--locked --offline` give the
same result. `cargo doc --workspace --no-deps --locked --offline` with
`RUSTDOCFLAGS=-D warnings`, `cargo audit --no-fetch` and the license script also
pass.

## 2. Automated test inventory

| Package | Binary | Tests | Result |
| --- | --- | --- | --- |
| vecspear-connectivity | lib | 119 (1 ignored bench) | pass |
| vecspear-connectivity | tests/discovery.rs | 19 | pass |
| vecspear-connectivity | tests/nat.rs | 12 | pass |
| vecspear-connectivity | tests/no_payload_path.rs | 2 | pass |
| vecspear-connectivity | tests/pair.rs | 15 | pass |
| vecspear-connectivity | tests/parser_malformed.rs | 36 | pass |
| vecspear-connectivity | tests/platform_udp.rs | 7 | pass |
| vecspear-connectivity | tests/punch_adversarial.rs | 18 | pass |
| vecspear-connectivity | tests/punch_adaptation.rs | 1 | pass || vecspear-connectivity | tests/punch_packet_malformed.rs | 8 | pass |
| vecspear-connectivity | tests/punch_paths.rs | 9 | pass |
| vecspear-connectivity | tests/punch_reliability.rs | 8 | pass |
| vecspear-connectivity | tests/punch_security_v2.rs | 10 | pass |
| vecspear-connectivity | tests/punch_security_v3.rs | 27 | pass |
| vecspear-connectivity | tests/replay_and_spoof.rs | 15 | pass |
| vecspear-connectivity | tests/replay_lifecycle.rs | 18 | pass |
| vecspear-connectivity | tests/simulation_plan.rs | 3 | pass |
| vecspear-core | lib | 4 | pass |
| vecspear-core | tests/licensing.rs | 2 | pass |
| vecspear-ffi | lib | 2 | pass |
| vecspear-ffi | tests/abi.rs | 11 | pass |
| vecspear-identity | lib | 37 | pass |
| vecspear-identity | tests/keystore.rs | 25 | pass |
| vecspear-identity | tests/keystore_encrypted.rs | 16 | pass |
| vecspear-identity | tests/keystore_security.rs | 16 | pass |
| vecspear-identity | tests/lifecycle.rs | 14 | pass |
| vecspear-identity | tests/lifecycle_store.rs | 35 | pass |
| vecspear-mailbox | lib | 0 | pass |
| vecspear-mailbox | tests/mailbox.rs | 16 | pass |
| vecspear-protocol | lib | 14 | pass |
| vecspear-protocol | tests/malformed.rs | 25 | pass |
| vecspear-runtime | lib | 16 | pass |
| vecspear-runtime | tests/identity_persistence.rs | 2 | pass |
| vecspear-runtime | tests/identity_session.rs | 18 | pass |
| vecspear-runtime | tests/lifecycle.rs | 14 | pass |
| vecspear-runtime | tests/manager.rs | 26 | pass |
| vecspear-runtime | tests/paths.rs | 6 | pass |
| vecspear-runtime | tests/reliability.rs | 7 | pass |
| vecspear-runtime | tests/resilience.rs | 15 | pass |
| vecspear-transport | lib | 33 | pass |
| vecspear-transport | tests/messaging.rs | 9 | pass |
| vecspear-transport | tests/shared_endpoint.rs | 1 | pass |
| vecspear-transport | tests/accept_race.rs | 1 | pass |
| vecspear-transport | tests/accept_resilience.rs | 1 | pass |
| vecspear-transport | tests/admission.rs | 9 | pass |
| vecspear-transport | tests/auth_security.rs | 4 | pass |
| vecspear-transport | tests/direct_only.rs | 3 | pass |
| vecspear-transport | tests/established_cap.rs | 4 | pass |
| vecspear-transport | tests/failure_paths.rs | 2 | pass |
| vecspear-transport | tests/handshake_malformed.rs | 12 | pass |
| vecspear-transport | tests/platform_transport.rs | 6 | pass |
| vecspear-transport | tests/connection_status.rs | 7 | pass |
| vecspear-transport | tests/signer_auth.rs | 5 | pass |
| vecspear-group | lib | 14 | pass |
| vecspear-group | tests/group_foundation.rs | 18 | pass |
| vecspear-group | tests/group_consistency.rs | 9 | pass |
| vecspear-group | tests/group_session.rs | 10 | pass |
| vecspear-group | tests/topology.rs | 14 | pass |
| vecspear-example-two-peers | bin unit tests (two-peers) | 5 | pass |
| vecspear-example-two-peers | bin unit tests (aggregate) | 24 | pass |
| vecspear-example-two-peers | tests/aggregate_cli.rs | 3 | pass |
| vecspear-example-two-peers | tests/failure_records.rs | 2 | pass |
| vecspear-example-two-peers | tests/punch_timeout.rs | 1 | pass |
| vecspear-example-two-peers | tests/two_process.rs | 1 | pass |
| doc-tests (all crates) | - | 3 | pass |

Total: **848 automated tests, 0 failed, 1 ignored**.

## 3. Coverage added or strengthened

Core Phase 1 coverage (earlier sessions, retained):

- **Socket identity**: runtime tests assert the QUIC session's local address is
  exactly the pre-punch socket address, the remote address is the peer's socket,
  and the punch-observed address equals the QUIC remote address (IPv4 and
  IPv6). Transport tests assert the same for `QuicTransport` directly.
- **Exporter binding**: both peers of a connection report the same
  exporter-derived `session_id`; two connections between the same devices report
  different ids.
- **Spoofed punch redirect**: an attacker answers a punch probe with a valid
  ack, QUIC dials the attacker, and the dialer rejects it with
  `peer_identity_mismatch`.
- **No payload path**: the connectivity crate has no dependency on protocol,
  transport or runtime crates and its sources reference no frame/QUIC types.
- **Direct-only guard**: `Cargo.lock` and every member manifest are checked for
  relay/P2P packages (iroh family, noq, TURN, WebRTC, str0m, libp2p relay/DCUtR).
- **Two-process probe**: two independent processes exchange tickets through a
  directory, run 3 attempts, and the test parses JSONL: success, direct loopback
  addresses, matching session ids across processes, timings, summary
  percentiles, and no payload text or relay wording.

Round 12 (path, resume, pairs, topology, mailbox, ABI):

- **Path migration**: initiator rebind on loopback is validated by a peer
  frame; the accept side refuses; an unusable bind and an unvalidated path
  produce typed failures and `ReconnectRequired`; network-lost/restored events
  never claim validation.
- **Resume**: a lost session marks messages ambiguous; a fresh session resends
  the same id; the receiver deduplicates; only a real acknowledgement clears
  the outbox.
- **Candidate pairs**: deterministic priority, family fitting, dedupe,
  truncation, in-progress bound, legal/illegal transitions, and relay disabled
  by default.
- **Group topology**: four kinds under bounds, no implicit full mesh,
  50-member scaling, forwarding disabled by default with hop and queue bounds.
- **Mailbox**: quota, expiry, wrong owner, expired challenge, replayed nonce,
  substituted id, file persistence, tampered and corrupt records.
- **Identity update log**: rollback rejection, duplicate suppression, chain
  break, offline merge, revocation `Known`/`Unknown`/`Stale`, and tampered
  signature or key failing closed.
- **C ABI**: valid, null, invalid-length and invalid-key inputs, handle
  lifecycle, status names, version packing and panic containment.

Round 13 (NAT discovery, observability, simulation plan):

- **STUN attributes**: `OTHER-ADDRESS`, `RESPONSE-ORIGIN`, `LIFETIME` and
  `MESSAGE-INTEGRITY` presence parse within strict bounds; malformed lengths
  and families are rejected; `CHANGE-REQUEST` flags are encoded correctly.
- **NAT discovery**: conservative mapping classification (including
  contradictory observations), endpoint-independent filtering when a test
  double honors `CHANGE-REQUEST`, address-dependent filtering when only the
  port changes, unsupported when the request is ignored, inconclusive when
  every change test is silent, timeout/malformed/wrong-source classification,
  bounded retries, rate limiting, TTL cache, cancellation safety, IPv6, and
  mixed address families.
- **Observability**: bounded event ring with drop counting, nearest-rank
  percentiles, windowed samples, unconditional vs conditional success,
  failure-class counts, probe and recovery aggregation, CBOR round-trip, reset,
  and no address field in any event or snapshot.
- **Simulation plan**: unique and bounded scenarios, required network matrix,
  and a documentation check that nested NAT is never called carrier CGNAT.

Round 14 (multi-peer manager, adaptive strategy, licensing):

- **Strategy**: Round 12 defaults without evidence; permissive and restrictive
  profile effects; mapping-only evidence; stale, inconclusive, unsupported and
  failed fallback; low/high success adjustments; observed IPv6 failures flip
  family order but keep fallback; bounded family plans; configuration bounds;
  no reachability claim from a profile.
- **Peer manager**: four concurrent sessions under one shared identity;
  duplicate registration and capacity; independent peer failure; cancellation
  and attempt-slot release; IPv6 success; IPv6 punch timeout then IPv4; IPv6 bind
  failure then IPv4; bounded fallback exhaustion; reconnection after failure;
  repeated start; NAT profile changing applied cadence; bounded/private
  aggregate snapshot; `Send + Sync`.
- **Licensing**: both license texts, `NOTICE`, workspace declaration, every
  member inheriting the workspace license, README declaration and preserved
  third-party inventory.
- **Example**: `peer_manager` runs four loopback sessions and an aggregate
  snapshot.

Round 15 (racing, generation safety, shared endpoint):

- **Racing**: dead-IPv6 / live-IPv4 dial races; measured latency lower than
  sequential; lane count bounded by `max_race_lanes`; `RaceStarted` and
  `RaceFinished` events; exactly one adopted session; attempt counters bounded.
- **Generation safety**: a connected peer is removed and re-registered with the
  same peer id; the old session closes and the new one is usable. A failed peer
  is removed and reconnected with the same identity.
- **Shared endpoint**: four authenticated QUIC connections on one endpoint per
  side, with four distinct matching session ids. Punching is not part of that
  test.
- **Benchmark**: `cargo bench -p vecspear-runtime --bench race` prints
  sequential and racing P50/P95/P99.

Round 16 (bidirectional racing, pair scheduling, Linux lab):

- **Pair scheduling**: success promotion, recent-failure demotion, cooldown
  recovery, TTL expiry, stable evidence-driven order, capacity eviction, bounds
  and a deterministic one-probe model.
- **Bidirectional racing**: lane-tagged exchange, dial-side selection,
  accept-side adoption, one adopted session per generation, authenticated
  losers closed, cancellation bounded, replay begins/commits bounded with no
  replay, real lane outcomes feeding the scheduler.
- **Linux lab**: workspace suite in a WSL2 network namespace (one pre-existing
  Unix keystore test fixed), manager suite 20/20, scenario matrix for public
  IPv4/IPv6, LAN, NAT modes, filtering, loss, reordering, latency, address
  change and temporary filtering. Details in `docs/linux-lab.md`.

Round 17 (session recovery, per-ACK scheduling, shared-endpoint research):

- **Attempt scheduling**: seeded order from long-lived evidence, heard-target
  priority, silent-target two-probe tail after three rounds, four-extra-probe
  bound, 16-target and 512-update bounds, and a real-UDP delayed-ACK test where
  per-ACK uses fewer probes than static rounds.
- **Session recovery**: initiator path migration through `PeerManager` with a
  validated `Migrated` state and working post-migration exchange; forced
  recovery reaches a typed bounded failure; repeated recover requests are
  typed; cancellation is sticky; a revocation close starts no recovery; a
  caller-chosen message id survives the send API; four peers recover
  concurrently under two attempt permits with independent cancellation and
  failure.
- **Benchmarks**: loopback delayed-ACK punch (30 trials per strategy) and full
  runtime connect (20 trials per strategy), plus scheduling micro-overhead.
  Results are loopback models, not NAT evidence.
- **Linux lab**: the connectivity and runtime suites, including the new
  recovery and scheduling tests, ran in a fresh WSL2 network namespace.

Connectivity and identity hardening (later sessions):

- **Candidate deduplication**: host and STUN observations that agree collapse to
  one candidate (highest priority wins); a runtime test with two mock STUN
  servers proves `Node::bind` does not fail on duplicates.
- **Punch ordering and resilience**: priority order preserved and duplicates
  dropped; lossy relay with deterministic one-in-three loss and delay; bounded
  queued-datagram drain; unreachable candidate next to a live one; oversized
  datagram does not abort; mismatched cookie times out.
- **Mapping behavior**: conservative classification matrix (including the
  contradictory same-IP/different-IP case), same-IP-only stays inconclusive,
  mock STUN discovery on one and two loopback IPs, oversized/malformed responses
  ignored.
- **Ticket limits and validation**: unsupported version, trailing envelope
  bytes, candidate limit on issue and verify, oversized text, crafted TTL and
  expiry-before-issue bodies, signature coverage of nonce/expiry/candidate
  priority/device key.
- **Malformed frames**: deterministic xorshift corpus for every input length
  0..512 (four samples per length) decoded under `Limits` without panics.
- **IPv4-mapped IPv6 policy**: mapped loopback, unspecified and multicast are
  rejected; a mapped private address is accepted.
- **Accept race**: a wrong-identity QUIC connection arriving first is closed and
  skipped; the expected peer still connects and is accepted.
- **Connection failures**: closed-port dial and accept-after-close return typed
  errors instead of hanging.

Parallel-agent milestone:

- **Ticket replay** (`replay_and_spoof.rs`, runtime unit test): fresh, replayed,
  aborted, expired, capacity and concurrent attempts; a second `Node::connect`
  with a committed ticket returns `NodeError::Replay(Replayed)`.
- **`VerifiedTicket` accessors**: construction is restricted to `ticket.rs`;
  callers use `device_id()`, `public_key()`, `nonce()`, `candidates()`,
  `expires_at()`.
- **Platform UDP** (`platform_udp.rs`, 7): lossy/delaying relay with a
  ticket-derived cookie; IPv4 punch; IPv6 punch with skip; cross-family
  candidate does not abort; deadline honored; outer cancellation leaves the
  socket usable; closed port typed and bounded.
- **Runtime reliability** (`reliability.rs`, 7): IPv4 and IPv6 sessions;
  closed-port dial; peer close and peer error frame mid-exchange; four
  concurrent independent pairs; outer deadline cancels connect.
- **Transport platform** (`platform_transport.rs`, 6): IPv4 and IPv6 sessions;
  endpoint disappearing mid-session; closed-port connect; accept deadline;
  outer deadline bounds connect.
- **Transport bounds** (`auth_security.rs` plus unit tests):
  `max_pending_incoming` (16), `max_accept_attempts` (64), zero bounds rejected,
  accept deadline including auth, `ConnectionAttemptLimit`.
- **Field tooling**: `aggregate` unit tests (grouping by network class and role,
  statuses, percentile gates, malformed lines); `two-peers` metadata and JSONL
  fields exercised by the two-process test.

Six-agent milestone:

- **Replay lifecycle** (`replay_lifecycle.rs`, 16): concurrent begin/commit/
  abort interleavings, guard drop, expiry during in-flight, capacity pressure,
  boundary at `expires_at`, sibling attempts, metric invariants.
- **Identity lifecycle** (`lifecycle.rs`, 14): key/nonce/expiry handling,
  public-key encoding edges, signature rejection and device-id stability.
- **Connection admission** (`admission.rs`, 9): per-peer and per-node floods,
  wrong-identity race, retry after failure, garbage UDP, silent QUIC peer,
  garbage/wrong first frame, zero limits.
- **Punch reliability** (`punch_reliability.rs`, 6): asymmetric loss, jitter,
  delayed packets, duplicate acks, unreachable candidates and one-sided
  completion, all deterministic.
- **Malformed parsers** (46 at that milestone; 66 now): protocol frames and
  CBOR, STUN/ticket, real QUIC handshakes with garbage bytes or frames.
- **Field round 2**: aggregator `conclusion_allowed` and warning rules with 6
  unit tests; `aggregate_cli.rs` covers the JSON report, gate warnings and
  malformed-line exit code; `--json-out` is asserted equal to stdout.

Round 3 hardening:

- **Punch adversarial** (`punch_adversarial.rs`, 13, V2): duplicated ACKs far
  beyond the old threshold (the drain continues; no early exit), stale ACKs
  from a previous invocation (ignored), reordered ACKs and probes, wrong-source
  ACKs, asymmetric completion, lost `DONE_ACK`, one-sided ACK loss (both sides
  complete via `DONE`), delayed packets, deadline under flood, cancellation and
  socket closure.
- **Punch V2 unit tests** (in `punch.rs`): codec round-trip and malformed
  fields, fresh non-zero invocation ids, deterministic `DONE`/`DONE_ACK`
  handshake, `DONE`-only completion, duplicated ACKs not ending the drain,
  stale ACK rejection, mismatched `DONE` evidence rejection.
- **Punch packet malformed** (`punch_packet_malformed.rs`, 8): layout,
  exact length, magic/cookie/kind/zero fields, sequence boundaries and
  endianness, exhaustive single-byte mutations with canonical re-encode, 2000
  model-checked random packets and a deterministic byte corpus.
- **Punch security V2** (`punch_security_v2.rs`, 8): reflected ACK rejection,
  `DONE` source/sequence bounds, winner-bound `DONE_ACK`, and replay-cache
  clock/capacity behavior.
- **Replay watermark** (3 lifecycle + 2 boundary tests): clock rollback is
  rejected with a metric, and a far-future purge fails closed until catch-up.
- **Runtime lifecycle** (`runtime/tests/lifecycle.rs`, 12): cancellation,
  socket release, replay-slot abort after punch-but-QUIC-failure, typed accept
  deadline, cancel-safe `recv_frame`/`wait_closed`, repeated cancellation,
  post-close stats, drop cleanup, bidirectional message ordering, and
  cancellation after the QUIC handoff (replay aborts synchronously, socket
  release is bounded by quinn's idle timeout and pinned by the test).
- **Malformed parsers** (81): protocol frames and CBOR (25), STUN/ticket (36),
  punch v2 packets (8), real QUIC handshakes with garbage bytes or frames (12).
- **Field/DX round 3**: message status is authoritative over send/receive
  counts, duplicate JSONL inputs are rejected, gate warnings use latency
  samples, replay/self-connection/config failures are classified, phase records
  distinguish discovery/STUN/punch/QUIC/auth/messages, and aggregate attempt
  classes keep partial success partial (a conclusion needs 5 complete
  successes).

Round 5 (residual hardening and Phase 2 identity):

- **Punch availability** (`punch_adversarial.rs` 18, `punch_security_v2.rs` 10):
  the probe-source record stores the highest answered sequence per source, so
  a `DONE` can no longer borrow a sequence answered to another source. Added
  spoofed/impossible-sequence ACK, post-winner duplicate ACK, stale `DONE`,
  stale `DONE_ACK`, reordered `DONE`/probe, `DONE`-path redirect residual and
  one-ack-per-probe tests. ACK/DONE redirection by a cookie-aware attacker
  remains a documented Medium availability residual: only a MAC could fix it,
  which is a wire-format decision.
- **Transport resilience** (`accept_resilience.rs` 1, `established_cap.rs` 4):
  a malformed stranger no longer aborts `accept` (remote-induced session
  failures are closed and skipped within the deadline/attempt budget), and
  `TransportConfig::max_established_sessions` (default 64) bounds authenticated
  sessions with a permit held until connection drop.
- **Phase 2 identity/key storage** (`identity/tests/keystore.rs` 13,
  `runtime/tests/identity_persistence.rs` 1): zeroizing memory store, versioned
  file store with fail-closed corruption, create-new saves, race-safe
  `load_or_create_identity`, and a runtime test proving device identity is
  stable across reconnection from the same store.
- **Fuzzing** remains blocked (nightly and LLVM exist; `cargo-fuzz`, fuzz
  targets and offline `libfuzzer-sys`/`arbitrary` do not). No fuzz run is
  claimed.

Round 6 (identity and key-management hardening):

- **Identity lifecycle** (`identity/tests/keystore.rs` 19,
  `runtime/tests/identity_persistence.rs` 2): the file adapter now inspects the
  path without following a final link, rejects symlinks and non-regular files
  with typed errors, forces and verifies Unix `0600`, fsyncs the parent
  directory on Unix after save/clear, and exposes `is_corruption`. Added
  partial-header, version-2, directory-path, separate-store concurrency,
  memory concurrency, backup/restore and file-store restart tests.
- **Secret protection** (`identity/tests/keystore_security.rs` 5): black-box
  tests for `Debug` and error-message redaction of a known seed, memory-store
  clear, and independent `export_seed` copies. `export_seed` now returns
  `Zeroizing<[u8; 32]>`, so the seed copy zeroizes on drop instead of relying on
  caller discipline.
- **Limits**: the seed is still plaintext at rest (filesystem permissions only,
  not encrypted storage). Unix-only tests do not run on this Windows host.
  Thread races are not multi-process evidence. Windows ACLs are not tightened,
  and deletion is not a secure erase.

Round 7 (production security hardening):

- **Encrypted identity storage** (`keystore.rs` 25, `keystore_encrypted.rs` 10,
  `keystore_security.rs` 16): version 2 record is AES-256-GCM with the full
  header as AAD and the public key bound into it. On Windows the data key is
  DPAPI-wrapped in a sidecar; if the identity exists without its wrapped key the
  store fails closed instead of minting a new key. Explicit migration keeps the
  plaintext source untouched and verifies the target.
- **DeviceSigner** (`signer` unit tests, `transport/tests/signer_auth.rs` 5):
  authentication signs through `&dyn DeviceSigner`; `QuicTransport::new` is
  unchanged and `new_with_signer` accepts hardware-backed implementations.
  Mock hardware signer tests cover capabilities and every typed error.
- **Identity lifecycle** (`tests/lifecycle_store.rs` 17): public metadata
  separate from the key, generation-based stale-backup rejection, journaled
  rotation with deterministic crash recovery, local-only revocation, and
  seed-free public export.
- **Punch V3** (`punch_security_v3.rs` 15, connectivity lib 70): per-packet
  Ed25519 authentication in a 109-byte datagram, verification budget, V2
  unchanged and default, explicit `PunchWire` selection with no fallback.
- **Limits**: non-Windows encrypted storage has no production key provider
  (typed error, no plaintext fallback). Platform signers, remote revocation,
  secure erase and multi-process race evidence remain unimplemented or
  unverified. Unix-only tests did not run on this Windows host.

Round 8 (cross-platform security and Phase 3 foundation):

- **Key-provider taxonomy** (`keystore_encrypted.rs` 14): `KeyProviderError`
  distinguishes unavailable, locked, denied, invalidated, corrupt and I/O
  without secret data. Windows tests cover truncated sidecars, provider failure
  without an identity, wrapped-key reuse across restarts and clear semantics.
  Linux Secret Service, macOS Keychain and Android Keystore remain
  specifications only; nothing is compiled or tested there.
- **Lifecycle history** (`lifecycle_store.rs` 35): `identity.history` tracks a
  generation watermark and superseded device ids outside backups, so stale or
  superseded restores are rejected. `SessionBinding` detects post-rotation
  staleness, and a signed `IdentityUpdate` primitive checks old-key signature,
  expiry and generation. Transport/runtime enforcement and peer delivery are
  not implemented.
- **Punch V3 fairness** (`punch_security_v3.rs` 23): the 32-verification budget
  is split into 16 probe and 16 control allowances, so a probe flood cannot
  starve an ACK/DONE that already passed state checks. Control-reserve
  exhaustion is counted. A control-shaped flood can still exhaust the reserve.
- **Group foundation** (`vecspear-group`: lib 7, `group_foundation.rs` 18):
  identity-bound credentials, epoch-CAS membership state, replay/stale-epoch
  rejection, bounded messages and a direct-only transport contract.
  **OpenMLS is not integrated** (not available offline), no group encryption
  exists, and the test harness uses an identity codec only under `cfg(test)`.
  Three-member state tests do not prove cryptographic member removal.

Round 9 (product development):

- **Runtime identity integration** (`runtime/tests/identity_session.rs` 8):
  revoked peers are rejected on connect/accept before punch, a revoked local
  identity is rejected at bind, an optional `SessionBinding` must match the
  configured generation, and `PeerSession` exposes the authenticated peer id.
- **Transport lifecycle diagnostics** (`transport/tests/connection_status.rs`
  4): typed `ConnectionStatus` and bounded `CloseReason` for open, local close,
  peer close and real idle timeout.
- **Group session boundary** (`vecspear-group` lib 14, `group_session.rs` 8):
  bounded `GroupEnvelope`, direct-only member fanout, epoch/membership/replay
  validation before the cipher. `UnavailableCipher` never returns plaintext.
  **No group encryption exists** and OpenMLS is still not integrated.
- **Developer experience**: three runtime examples (direct loopback, ticket
  errors, V2/V3 punch selection) were compiled and executed; getting-started
  and platform-support docs added.

Round 10 (security remediation and release preparation):

- **Live revocation** (`runtime/tests/identity_session.rs` 18,
  `transport/tests/connection_status.rs` 7): an in-process `RevocationRegistry`
  marks and closes matching live QUIC sessions with a typed code/reason;
  connect/accept reject revoked ids before and after authentication;
  send/recv fail typed. Bounded reconnection with capped backoff is tested.
  No remote notification or cross-process revocation exists.
- **Storage hardening** (`keystore_encrypted.rs` 16): Windows DACLs are set
  protectively to the current user SID before secrets are written and verified
  by independent read-back; loose DACLs are repaired on read. The keywrap
  sidecar uses a versioned `VSKW` envelope with legacy read support.
- **Punch flood bounds** (`punch_security_v3.rs` 27): control verifies are
  capped at 4 per source per interval with bounded source tracking and
  verified-duplicate suppression; timeout classes are typed. An
  invocation-aware attacker with several source addresses can still spend the
  bounded control reserve.
- **Group consistency** (`group_consistency.rs` 9, `group_session.rs` 10):
  epoch/creator-validated proposals, all-or-nothing commit application,
  duplicate/stale commit rejection, and transport/cipher failure leaving state
  unchanged. Still **no group encryption** and no OpenMLS.
- **Lifecycle race fix** (lib 25): restoring into a target being claimed by a
  concurrent writer now retries a partial key read instead of surfacing
  `Truncated`; a genuinely corrupt file still fails closed after the bounded
  window.

Round 11 (peer discovery, reliable messaging, network resilience):

- **Peer discovery** (`connectivity` lib 77, `discovery.rs` 19): bounded
  `DiscoveryRecord` validation (DeviceId must hash from the advertised key,
  `verified()` is always false), a 128-entry `PeerDirectory` with manual-sticky
  entries, duplicate suppression, TTL expiry and bounded broadcast events. A
  dependency-free mDNS querier/parser is feature-gated (`mdns`); no live
  multicast test or responder is claimed. The `mdns` crate remains unusable
  offline.
- **Reliable direct messaging** (`protocol` lib 14, `transport` lib 15,
  `messaging.rs` 9): explicit `SentLocal` / `AcknowledgedRemote` /
  `NotDelivered` semantics, application acks encoded inside existing `Message`
  frames (no new frame kind or version bump), one writer and one reader task,
  bounded queues with `QueueFull`, send deadlines, cancellation-safe enqueue and
  typed close reasons. QUIC transmission is never called application delivery.
- **Network resilience** (`runtime/tests/resilience.rs` 15): registry capacity
  exhaustion fails closed for admission and live sessions; a shared
  `AtomicU64` generation source supersedes running sessions; jittered bounded
  backoff; reachability classification from real errors. Fresh node and socket
  per retry attempt; no interface-change detection is claimed.
- **Developer experience**: nine runtime examples executed, including manual
  pairing, two independent sessions in one process, session status, manual
  delivery ack, reconnect retry and discovery directory; feature-maturity,
  troubleshooting, architecture and platform docs updated.
- **Limits**: no runtime bridge to `MessagingSession`; one `Node` still serves
  one session; discovery has no runtime ticket bridge; no remote revocation;
  no group encryption.

## 4. Machine-readable probe output

`two-peers` emits JSON Lines (schema `vecspear.netprobe/1`) with `--json`, and
writes them to a file with `--json-out <path>` (the file is written even without
`--json`). No payload text or private key material is included.

Events:

| event | key fields |
| --- | --- |
| `start` | role, mode, network_class, device, os, bind, advertise, stun_servers, attempts, messages_per_attempt, wait_secs, deadlines_secs (ticket_wait, punch, connect, handshake, stun_per_server), tool_version, punch_protocol (`v2`), punch_packet_bytes (45), phase_names |
| `nat` | role, attempt, mapping_behavior, note (mapping allocation only) |
| `ticket` | role, attempt, device_id, local_addr, own_candidates, ticket (public metadata) |
| `diagnostic` | message (for example STUN failure) |
| `sent` / `received` | attempt, seq, bytes, id; `received` also has `rtt_ms` |
| `attempt` success | attempt_id, phases (discovery, stun, punch, quic, auth, messages; each status plus evidence), network_class, connection_status (`direct_established`), peer_id, local_addr, remote_addr, selected_remote, peer_candidates, session_id, messages (sent, received, bytes_sent, bytes_received, rtt_samples, p50_rtt_ms, max_rtt_ms, elapsed_ms), punch (protocol, packet_bytes, probes sent/received, acks, done_sent, done_received, done_acks_received, completion_evidence, send_errors, elapsed_ms, peer_addr), timings_ms |
| `attempt` failure | attempt_id, phases, explanation (phase, meaning, retry verdict/reason), network_class, connection_status, stage (ticket/punch/quic/auth/message/other), peer_id, peer_candidates, punch counters when timed out, failure_kind, failure, total_ms (and session fields for a post-session message failure) |
| `summary` | attempts, successes, failures, success_rate, success_rate_basis, latency_samples, p50_total_ms/p95_total_ms, percentile_method, percentiles_reliable, failure_kinds, replay (tracked_tickets, in_flight, replayed, commits, aborts) |

`timings_ms` on success: `ticket_verify`, `punch`, `quic`, `auth`, `total`.
`total` is wall-clock from the start of ticket verification to an established
session. On a failure before a session, `total_ms` starts after ticket
verification; it is not directly comparable with the success `total`.

Percentiles use nearest-rank over successful attempt totals. The probe's
`percentiles_reliable` field refers to the P50 gate and is false below 5
samples. P95 with fewer than 20 samples is still printed but is statistically
weak; the `aggregate` tool gates each percentile separately (5/20/100), so a
`true` summary flag must not be read as P95 reliability.

The `aggregate` tool emits `vecspear.netprobe.aggregate/1` (or text) and groups
by `(network_class, role)`. Status: `not_run`, `failed`, `partial`, `succeeded`.
Percentile gates: P50 >= 5, P95 >= 20, P99 >= 100 successful samples. Malformed
lines are counted and cause exit code 1.

## 5. Recorded results

### Workspace

`cargo test --workspace`: 848 passed, 0 failed, 1 ignored (Lead-run integration;
`--locked` and `--locked --offline` give the same result and the inventory above
sums to the total).

### Linux network lab (WSL2, 2026-12-23)

Environment: Windows 11 10.0.26200.7922, WSL 2.7.7.0, Ubuntu 26.04 LTS,
kernel 6.18.26.1-microsoft-standard-WSL2, Rust 1.93.1, nftables 1.1.6. WSL
networking fell back to `VirtioProxy`; the root namespace loopback was broken,
so every VecSpear run used a fresh network namespace.

- Workspace suite: all suites passed except one pre-existing Unix keystore
  mode assumption. After the test fix, that suite passed 16/16.
- Manager suite: 26 passed, 0 failed (Round 17).
- Scenario matrix (`two-peers` through `scripts/net-sim/run.sh`): public IPv4,
  public IPv6, LAN, restricted NAT, symmetric-NAT-like, nested NAT, UDP
  filtering, loss, reordering and latency connected. All-inbound UDP blocking
  failed with a typed punch timeout. Address renumbering and temporary
  filtering broke a long exchange; no recovery exists.

This is Linux namespace simulation, not carrier NAT or multi-device field
evidence. Full commands and results: `docs/linux-lab.md`.

### Platform and reliability targets

From the recorded platform-reliability runs on this host
(`docs/proposals/platform-reliability.md`):

```text
cargo test -p vecspear-connectivity --test platform_udp
  7 passed; 0 failed
cargo test -p vecspear-runtime --test reliability
  7 passed; 0 failed
cargo test -p vecspear-transport --test platform_transport
  6 passed; 0 failed

repeated runs: platform_udp 30/30, reliability 10/10, platform_transport 10/10
```

IPv6 loopback was exercised (no skip printed). Linux and macOS were not
available; their behavior is expected, not measured.

### Loopback, 5 attempts, 2 messages each direction (punch v2 integrated build)

```text
attempt=0 id=dial-0 local=127.0.0.1:54077 remote=127.0.0.1:54075 punch_ms=50 quic_ms=12 auth_ms=12 total_ms=91 punch=succeeded messages=succeeded evidence=done probes=1/2 acks=2 done=2/1/0
attempt=1 id=dial-1 local=127.0.0.1:54081 remote=127.0.0.1:54080 punch_ms=0 quic_ms=10 auth_ms=12 total_ms=37 punch=succeeded messages=succeeded evidence=done probes=1/1 acks=2 done=2/1/0
attempt=2 id=dial-2 local=127.0.0.1:54083 remote=127.0.0.1:54082 punch_ms=0 quic_ms=10 auth_ms=12 total_ms=37 punch=succeeded messages=succeeded evidence=done probes=2/1 acks=2 done=2/1/0
attempt=3 id=dial-3 local=127.0.0.1:54084 remote=127.0.0.1:54085 punch_ms=0 quic_ms=10 auth_ms=12 total_ms=38 punch=succeeded messages=succeeded evidence=done probes=1/2 acks=2 done=2/1/0
attempt=4 id=dial-4 local=127.0.0.1:54086 remote=127.0.0.1:54087 punch_ms=0 quic_ms=10 auth_ms=12 total_ms=37 punch=succeeded messages=succeeded evidence=done probes=1/2 acks=2 done=2/1/0
SUMMARY attempts=5 successes=5 rate=1 p50=37 p95=91 samples=5 reliable=true failures={} replay={"aborts":0,"commits":5,"in_flight":0,"replayed":0,"tracked_tickets":5}
aggregate [other/dial]: complete_ok=5 classes={complete:5} v2=5 done=10/5/0 evidence={done:5} msg_incomplete=0 punch_only=0 ci95=[0.566,1.000]
aggregate [other/listen]: complete_ok=5 classes={complete:5} v2=5 done=10/5/0 evidence={done:5} msg_incomplete=0 punch_only=0 ci95=[0.566,1.000]
```

Nearest-rank gives P50 37 ms (dial) and 38 ms (listen). P95 91 ms is printed
but gated: with 5 samples it is statistically weak and `aggregate` requires 20.
Every attempt is a complete success: punch, QUIC, auth and bidirectional
messages all succeeded, and both roles classify as `complete`, never
`punch_only` or `authenticated_only`. The replay cache committed one entry per
attempt, with no aborts or replays. Both sides completed via `DONE` (each sent
2, received 1, 0 `DONE_ACK`): crossing `DONE`s are already sufficient proof.
The `DONE_ACK` early-exit path is covered deterministically by the unit
handshake test.

### LAN interface address (same host, not two devices; earlier session)

`--bind 192.168.187.1:0`, 1 attempt: exit 0, outcome success, local
`192.168.187.1:<port>`, remote `192.168.187.1:<other-port>`, total 90 ms.

### IPv6 loopback (earlier session)

`--bind [::1]:0`, 1 attempt: exit 0, outcome success, local `[::1]:<port>`,
remote `[::1]:<other-port>`, total 91 ms.

### Typed failure, no fallback (earlier session)

Dialing a stale ticket whose peer port is closed, `--wait-secs 2`:

```text
EXIT=1
attempt outcome=failure failure_kind=punch_timeout
        failure=hole punch timed out (probes sent 20, probes received 0, acks 0, send errors 0) total_ms=2088
summary attempts=1 successes=0 failures=1 failure_kinds={"punch_timeout":1}
```

No alternate path is attempted.

### Benchmarks (release, this host, final integrated build)

```text
cargo bench -p vecspear-protocol --bench codec
frame: Message payload=1024B encoded=1061B
encode: samples=20000 p50=0.4us p95=0.6us p99=0.6us mean=0.5us 2188184 ops/s 2214.1 MiB/s
decode: samples=20000 p50=0.4us p95=0.5us p99=0.6us mean=0.4us 2222222 ops/s 2248.6 MiB/s

cargo bench -p vecspear-runtime --bench loopback
establish: samples=50 p50=10.3ms p95=10.6ms p99=14.5ms max=14.5ms
throughput: messages=2000 payload=1024B elapsed=39.5ms 49.5 MiB/s 50653 msg/s

cargo bench -p vecspear-runtime --bench race
sequential: samples=5 p50=318.3ms p95=323.1ms p99=323.1ms max=323.1ms
racing: samples=5 p50=8.1ms p95=18.2ms p99=18.2ms max=18.2ms

cargo run -p vecspear-connectivity --release --example per_ack_punch
static        n=30 success=30 p50=155.6ms p95=157.7ms probes=450 avg=15.0
round16-order n=30 success=30 p50=156.2ms p95=157.8ms probes=450 avg=15.0
round17-per-ack n=30 success=30 p50=93.3ms p95=94.6ms probes=330 avg=11.0

cargo run -p vecspear-runtime --release --example adaptive_punch_benchmark
scheduling overhead: round16_order=112ns/op round17_attempt=629ns/op
static  n=20 p50=9.58ms p95=10.01ms probes=60 avg=3.0
round16 n=20 p50=7.43ms p95=9.57ms probes=60 avg=3.0
round17 n=20 p50=7.52ms p95=9.76ms probes=60 avg=3.0
```

The per-ACK punch benchmark uses two dead targets and a responder that
acknowledges only after five probes. It measures scheduling behavior with real
UDP evidence on loopback, not NAT traversal. The full-connect benchmark includes
punch, QUIC and authentication; the live path answered the first probe there,
so all strategies used three probes and no per-ACK improvement is claimed. The
race benchmark uses a dead IPv6 candidate and a live IPv4 peer on loopback. It
measures the family-lane mechanism, not NAT traversal.

Establishment is one full bind + punch + QUIC + auth session on loopback.
Throughput is one direction over one session. These numbers do not describe
NAT traversal or real-network performance.

Against the recorded baseline:

- Codec: encode/decode P50 0.4 us, unchanged within timer granularity. No
  regression.
- Establishment: P50 10.3 ms, P95 10.6 ms. No regression; this is the same
  band as the pre-drain baseline.
- Throughput: 49.3-52.9 MiB/s across runs this round versus 53.7 MiB/s
  previously. The punch hardening adds no payload-path work and session stats
  are read on demand from quinn. Treated as host variance, not a verified
  regression; the 53.2 MiB/s baseline is within the spread of earlier runs.

Punch completion microbenchmark (release, 20 samples per cell, ignored test
`bench_punch_completion`):

| Interval | Scenario | Both succeed | P50 | P95 |
| --- | --- | --- | --- | --- |
| 20 ms | Clean | 20/20 | 0.76 ms | 0.82 ms |
| 20 ms | One-sided ack loss | 20/20 | 0.75 ms | 0.78 ms |
| 20 ms | First done burst lost | 20/20 | 0.76 ms | 0.77 ms |
| 100 ms | Clean | 20/20 | 0.75 ms | 0.78 ms |
| 100 ms | One-sided ack loss | 20/20 | 0.75 ms | 0.79 ms |
| 100 ms | First done burst lost | 20/20 | 0.76 ms | 0.79 ms |

Completion is now the invocation-bound `DONE`/`DONE_ACK` handshake, not an ack
count. Duplicated acks are idempotent and stale invocations are rejected. The
v1 clean early-exit baseline was 0.72-0.75 ms, so the handshake is at the same
level. Across repeated runs on this host clean P50 varied from 0.72 to 1.31 ms;
the spread is host noise, not a protocol branch. The per-source answered-sequence
hardening did not change any scenario's success rate. One-sided ack loss recovers
20/20 via `DONE`. If a `DONE_ACK` is lost, the winner drains for at most three
probe intervals instead of exiting early. Full design and adversarial matrix in
`docs/proposals/punch-protocol-v2.md`.

Resource usage is not collected by the bench binaries (no portable safe API for
RSS). To sample it during a probe run on Windows:

```powershell
$p = Start-Process .\target\release\two-peers.exe -ArgumentList $args -PassThru
while (-not $p.HasExited) { (Get-Process -Id $p.Id).WorkingSet64; Start-Sleep -Milliseconds 200 }
```

## 6. Two-device test procedures

Full step-by-step instructions for LAN, independent-NAT and CGNAT cases are in
`docs/connectivity.md` section 9, with round-2 procedures in
`docs/proposals/field-validation-round2.md` and the current audit and
two-device checklist in `docs/proposals/field-validation-round3.md`.
Windows/Linux/macOS command variants are in `docs/proposals/field-tooling.md`
section 4. The report template is
`examples/two-peers/field-report-template.md`. Collection rules:

- Every run must record: network class, device/OS, sample size, success count,
  failure kinds, and the JSONL files.
- Never publish a single success percentage without sample size, network
  categories and methodology. Use the Wilson 95% confidence interval that
  `aggregate` now computes (`wilson95_low` / `wilson95_high`).
- Distinguish punch success, connection success and bidirectional message
  success (`punch_status` / `messages_status`); a punch-only result is not a
  working session.
- P50 needs 5 successful samples, P95 needs 20, P99 needs 100 (ADR 0013).
  The probe marks fewer than 5 as unreliable; `aggregate` gates all three.
- NAT results remain unknown until performed on real devices.

## 7. Honest limitations

- No NAT, CGNAT, double-NAT, firewall or sleep/wake scenarios were executed on
  real networks. Packet loss and delay were exercised only through loopback UDP
  relays (section 3), which do not model radio, queueing or NAT behavior.
- LAN evidence is same-host through the LAN interface, not two physical
  devices.
- No real LAN IPv6 test.
- Platform behavior is measured on Windows only. Linux and macOS behavior is
  expected from documented OS semantics, not measured.
- No coverage-guided fuzzing, full property testing or full dependency audit
  yet (a deterministic malformed-frame corpus exists).
- Benchmarks and packet-loss tests are loopback-only; they do not model radio,
  queueing or NAT behavior.
- No group/MLS, storage, sync, FFI or cross-language tests yet.
- Ticket replay protection is in-memory and per process; it does not survive
  restart or span processes/devices (ADR 0012).
- Punch drains for a bounded time after success and answers retransmitted
  probes, which fixes the common one-sided ack loss. Clean connections exit
  early when the ack count suggests the peer's burst arrived, but that is a
  heuristic: duplicated or delayed stale acks can imitate it. The late winner
  under one-sided loss can still pay one quiet interval. Permanent one-way loss
  or very different peer intervals can still strand one side; QUIC
  authentication remains the gate.
- An ack from an unprobed source can redirect the QUIC dial (accepted DoS;
  identity rejects the impostor).
- The TLS verifier accepts any certificate; identity rests on the VecSpear auth
  exchange.
- Test counts are not a security proof; see `docs/security-model.md`.

## 8. Reproduce

```powershell
cargo test --workspace
cargo test -p vecspear-example-two-peers --test two_process
cargo test -p vecspear-runtime spoofed_punch_redirect -- --nocapture
cargo test -p vecspear-connectivity --test platform_udp
cargo test -p vecspear-runtime --test reliability
cargo test -p vecspear-transport --test platform_transport
cargo run -p vecspear-example-two-peers --bin aggregate -- <file.jsonl...>
cargo clippy --workspace --all-targets -- -D warnings
cargo bench -p vecspear-protocol --bench codec
cargo bench -p vecspear-runtime --bench loopback
```

## 9. Round 18 recovery tests

Focused coverage added in Round 18:

- `vecspear-connectivity` `recovery::tests`: single-use nonce, identity
  mismatch, stale generation, replacement history, expiry cap, capacity
  fail-closed, generation-scoped discard and configuration bounds.
- `vecspear-runtime` `manager.rs`:
  - `fresh_ticket_recovery_reconnects_and_rejects_bad_tickets` reconnects with
    a fresh ticket after the peer address changed, proves the old session
    cannot carry traffic, and checks stale, duplicate and foreign tickets are
    rejected with typed errors. The in-flight message is ambiguous before the
    acknowledgement and acknowledged after the resend.
  - `reliable_messaging_acknowledges_and_deduplicates` proves a stable id is
    acknowledged only by an acknowledgement control message, and that a
    repeated inbound id is suppressed while a fresh one is delivered.
  - `reliable_outbox_is_bounded_and_rejects_id_reuse` proves the configured
    outbox cap and id/payload conflict rejection.
- `vecspear-transport` `resume::tests`: bounded acknowledged-id history without
  retained payloads.
- `vecspear-transport` `path::tests`: network-event mapping and a recorded
  degradation that does not change path state.

The two-peers recovery mode (`--recovery --attempts N --dir ...`) executes
repeated reconnects with one stable identity and stable message ids. On
Windows loopback it ran three rounds with both sides renumbering (3/3
successes) and with one side fixed (3/3 successes); the repeated ids were
suppressed at the application dedup layer. Linux namespace runs are recorded in
`docs/linux-lab.md`.

Guarantee under test: at-least-once with a bounded duplicate window. No test
proves exactly-once delivery.

## 10. Round 19 network awareness and scale tests

- `vecspear-transport` `netwatch::tests`: bounded event pump and address
  mapping.
- `vecspear-transport` `netwatch::linux::tests`: netlink alignment, address
  parsing, live socket open/resync, duplicate suppression on repeated address
  notifications, queue overflow requiring resync, and resync recovery.
- `vecspear-transport` `netwatch::windows::tests`: live IP Helper registration
  plus table resynchronization, and typed failure propagation.
- `scripts/net-sim/netwatch-live.sh`: real veth/address/up/down changes observed
  by the Linux adapter in a disposable namespace (10 events in the recorded
  run).
- `vecspear-runtime` `manager.rs`: an 8-peer recovery test runs by default;
  `sixteen_peer_recovery_stays_bounded` and
  `maximum_peer_recovery_stays_bounded` (32 peers) are `#[ignore]`d records run
  explicitly because they are resource-heavy.
- `vecspear-runtime` `recovery_ticket_exchange` example exercises the bounded
  fresh-ticket channel, replacement session, stable-id resend and
  acknowledgement.

Not covered by an automated test: a live Windows interface change. The adapter
registers and resyncs against the real OS, but inducing an interface change
would modify the host's networking, so the notification callback path is only
structurally exercised there. Linux has the live veth test.

## 11. Round 20 reliability qualification

- Windows adapter: injected-notification tests for initial seeding, interface
  and address changes, deduplication, overflow, a four-thread concurrent storm,
  repeated open/drop callback lifetime and typed failure/resync. No host
  interface was disabled or reconfigured.
- Recovery trial matrix: five two-peers scenarios with 30 rounds each in WSL2
  and VMware Ubuntu. WSL2: 150/150 rounds succeeded. VMware: 147/150 (one
  `quic_connect_timeout`, two `punch_timeout`), each followed by a successful
  round. Results and counters are in `docs/linux-lab.md`.
- Repeated manager tests: 30 runs each of fresh-ticket reconnect, cancellation,
  forced bounded recovery and 8-peer recovery in both Linux environments; all
  passed (30/30 each).
- Cross-environment: WSL2 <-> VMware Ubuntu authenticated session and
  acknowledged messages, 1/1 per side.
- Punch V3: static only; ADR 0040 records why no adaptive path was added.

These are bounded sample sizes on virtual networks. No P95/P99 claim is made
for the 30-round matrix beyond the reported nearest-rank values, and none of it
is carrier NAT evidence.

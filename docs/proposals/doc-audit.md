# Documentation, ADR and QA Audit Proposal

Status: Round 1 proposal, retained as the audit record. This file was the only
file this agent could write in Round 1. No source or test was edited.

Round 2 resolution (2026-12-22): F01-F10, F12-F23 and F25-F30 were applied or
annotated in the owned documentation; F11 is annotated in `planned.md` because
the 36/87 ms loopback numbers are not reproducible from the retained samples;
F24 is documented as a measurement-scope caveat. The exporter comments in
`crates/vecspear-protocol/src/lib.rs` and `crates/vecspear-transport/src/tls.rs`
remain outside this agent's edit scope. Other agents' proposal files
(`security-hardening.md`, `platform-reliability.md`) are snapshots and were not
edited; where they say "not wired" or "changes no source code", treat that as
the state when they were written, not the integrated state.

Date: 2026-12-22
Auditor: Agent 5 (read-only documentation/ADR/QA audit)
Baseline: `cargo fmt` / `cargo clippy` pass and 92 tests pass (confirmed with
`cargo test --workspace -q` at audit start: 44 + 2 + 4 + 1 + 1 + 8 + 13 + 9 + 4 +
1 + 3 + 2 = 92, 0 failed).

## 0. Method and concurrent-change caveat

Read: `planned.md`, `README.md`, all files in `docs/` and `docs/adr/`,
`Cargo.toml`, `Cargo.lock` versions, and the source/tests needed to check each
claim (`vecspear-core`, `vecspear-identity`, `vecspear-protocol`,
`vecspear-connectivity`, `vecspear-transport`, `vecspear-runtime`,
`examples/two-peers`).

The workspace is shared with four other agents. During this audit the tree
changed: new integration test files appeared
(`vecspear-connectivity/tests/platform_udp.rs`, `punch_paths.rs`,
`replay_and_spoof.rs`; `vecspear-runtime/tests/reliability.rs`;
`vecspear-transport/tests/auth_security.rs`, `platform_transport.rs`) and
`stun.rs` / `ticket.rs` were being edited. Therefore:

- The 92-test count was true at audit start and is what `docs/testing.md`
  records.
- Any finding about test counts or the test inventory is **conditional**: it
  must be re-checked after all agents' work is integrated.
- Findings about prose, citations, methodology and capability claims are
  independent of the in-flight code changes unless stated.

Severity: **High** = misleading status or interop-breaking spec error;
**Medium** = wrong citation/count/methodology that changes interpretation or
repeatability; **Low** = precision or wording.

## 1. Findings by severity

| ID | File / section | Severity | One-line |
| --- | --- | --- | --- |
| F01 | README, Status | High | Says "Phase 1 ... is implemented"; `planned.md` says Phase 1 is INCOMPLETE three times. |
| F02 | protocol.md §6, ADR 0007, connectivity.md §4, architecture.md §3 | High | Punch-cookie canonical order is documented as `(device_id, nonce)`; code sorts by `(nonce, device_id)`. Interop-breaking if another implementation follows the docs. |
| F03 | ADR 0004 title/Decision 3, planned.md §16 | Medium | Cites RFC 5705 as the exporter; TLS 1.3 exporter is RFC 8446 §7.5 (updating RFC 5705). |
| F04 | ADR 0010 Decision/Verification, connectivity.md §3 | Medium | Same-IP-only observations: decision bullet says address-dependent; code/test say inconclusive. |
| F05 | connectivity.md §9.4 | Medium | Aggregation script pools listen and dial JSONL, double-counting runs and mixing roles for success rate/P50/P95. |
| F06 | testing.md §6 | Medium | Says packet-loss scenarios were not executed; §2 records loopback loss/jitter tests. |
| F07 | planned.md §16 next tasks, ADR 0007 Consequences | Medium | "Add candidate racing" is stale: punch already races candidates; only parallel QUIC attempts/migration remain. |
| F08 | connectivity.md §9.0 | Medium | "Same VecSpear commit" is impossible: the workspace is not a git repository. |
| F09 | testing.md §2 | Medium (conditional) | Inventory/total (92) predates new integration tests added concurrently. |
| F10 | planned.md §16 first session | Medium | "docs/adr/0001..0009" is stale; 0010 and 0011 exist. |
| F11 | planned.md §16 second session | Medium | Loopback P50/P95 (36/87 ms) disagree with the recorded testing.md run (37/82 ms). |
| F12 | protocol.md §5 | Medium | Verification order puts candidate policy before signature; code authenticates the body first. |
| F13 | connectivity.md §6 | Medium | Says session objects expose mapping behavior; only `Node` does. |
| F14 | ADR 0005 Decision | Low | "about 200 lines including tests"; `stun.rs` is 638 lines. |
| F15 | testing.md §2 | Low | "512-length xorshift corpus" is actually every input length 0..512. |
| F16 | testing.md §3 | Low | Summary fields are named `p50/p95 total ms`; actual keys are `p50_total_ms`/`p95_total_ms`. |
| F17 | ADR 0008 Decision 2 | Low | Forbidden-package list is incomplete versus `direct_only.rs`. |
| F18 | planned.md §16 first session | Low | Direct-only guard list is incomplete versus `direct_only.rs`. |
| F19 | planned.md header | Low | "Planning baseline" status is stale; implementation and accepted ADRs exist. |
| F20 | README intro | Low | "discovers peers" and "group communication core" read as current capabilities; discovery is tickets only and group is not implemented. |
| F21 | README Status | Low | "NAT testing beyond loopback/LAN" implies NAT testing happened at loopback/LAN; none has. |
| F22 | README Security | Low | Omits that the TLS verifier accepts any certificate; identity rests entirely on the auth exchange. |
| F23 | connectivity.md §4, testing.md §2, planned.md checklist | Low | Calls a fixed 2 ms delay "jitter". |
| F24 | testing.md §3 | Low | Failure `total_ms` starts after ticket verification; success `total` starts before it, so they are not comparable. |
| F25 | connectivity.md §2 | Low | "STUN mapping equal to the host address" dedupe path has no cited test. |
| F26 | connectivity.md §6 | Low | Failure table omits `TransportError::HandshakeTimeout` (auth_timeout), which §9.2 expects. |
| F27 | architecture.md header | Low | Status wording can be read as Phase 1 complete; Phase 1 acceptance is open. |
| F28 | planned.md §16 first session | Low | Direct-only "PASS" does not repeat that the guard is name-based, not behavioral proof. |
| F29 | testing.md header | Low | "the LAN interface 192.168.187.1" is one of several host interfaces. |
| F30 | connectivity.md §9.2 | Low | "Classify each side's NAT" names no comparable classifier; mapping behavior alone is not filtering/NAT type. |

Source comments with the same exporter citation error (outside this agent's
edit scope): `crates/vecspear-protocol/src/lib.rs` line 435 ("RFC 5705 exporter
label") and `crates/vecspear-transport/src/tls.rs` line 6 ("via RFC 5705
exporter material"). Both should say TLS 1.3 exporter, RFC 8446 §7.5
(updating RFC 5705).

## 2. Detailed findings

### F01 - README status contradicts planned.md

- Where: `README.md`, "## Status", first paragraph.
- Current: "Phase 1 (two-peer direct connectivity PoC) is implemented and
  tested on this machine. Real-device NAT/CGNAT validation is still open:"
- Problem: `planned.md` §16 says "Phase 1 remains INCOMPLETE" three times and
  lists real-device LAN/NAT/CGNAT evidence as an open acceptance item. The
  README sentence reads as a Phase 1 completion claim. It does qualify NAT, but
  a reader can stop at "implemented".
- Proposed: "Phase 1 prototype (two-peer direct connectivity PoC) is
  implemented and tested on this machine. Phase 1 acceptance remains open
  pending real-device LAN, NAT and CGNAT evidence:"
- Evidence: `planned.md` §16; `docs/connectivity.md` §7 (all NAT rows NOT RUN);
  `docs/testing.md` §6.

### F02 - Punch cookie order is wrong in four documents

- Where:
  - `docs/protocol.md` §6: `cookie = first 16 bytes of SHA-256("VecSpear punch
    cookie v1" || sorted[(device_id, nonce)] pairs)`
  - `docs/adr/0007-udp-hole-punching-shared-socket.md`: `cookie =
    H("VecSpear punch cookie v1", sorted[(device_id, nonce)])[..16]`
  - `docs/connectivity.md` §4: `cookie = H("VecSpear punch cookie v1",
    sorted[(device_id, nonce)] pairs)[..16]`
  - `docs/architecture.md` §3: `punch cookie = H(domain, sorted(device ids,
    nonces))` (ambiguous, reads as id-first)
- Problem: `punch_cookie` sorts the two tickets by `(nonce, device_id)` and
  hashes `device_id || nonce` for each in that order. A second implementation
  following the documented id-first order can compute a different cookie, so
  probes are ignored and the punch never succeeds.
- Proposed exact text for all four: `cookie = first 16 bytes of
  SHA-256("VecSpear punch cookie v1" || for each ticket in ascending
  (nonce, device_id) order: device_id[32] || nonce[16])`.
- Evidence: `crates/vecspear-connectivity/src/punch.rs`, `punch_cookie`
  (sorts with `key = (nonce, device_id)`).

### F03 - Exporter citation is RFC 5705 in ADR 0004 and planned.md

- Where: `docs/adr/0004-identity-channel-binding.md` title ("with RFC 5705
  exporter") and Decision 3 ("32 bytes of RFC 5705 exporter material");
  `planned.md` §16 first session ("via RFC 5705 exporter").
- Problem: quinn is TLS 1.3; the exporter is RFC 8446 §7.5, which updates RFC
  5705. ADR 0004's own Verification section says this correctly, so the ADR
  contradicts itself. `docs/protocol.md` §4, `docs/architecture.md` §3 and
  `docs/security-model.md` T2 already use the correct citation.
- Proposed title: "ADR 0004: Ed25519 identity bound to the QUIC session with
  the TLS 1.3 exporter". Proposed Decision 3: "Both derive 32 bytes of TLS 1.3
  exporter material (RFC 8446 section 7.5, updating RFC 5705) from the QUIC TLS
  session". planned.md: "... bound to the QUIC session via the TLS 1.3 exporter
  (RFC 8446 section 7.5, updating RFC 5705)."
- Evidence: `docs/adr/0004` Verification; `quinn::Connection::export_keying_material`.

### F04 - ADR 0010 same-IP rule conflicts with itself and the code

- Where: `docs/adr/0010-nat-mapping-behavior-classification.md` Decision and
  Verification; `docs/connectivity.md` §3 mapping table.
- Current: Decision bullet 2 says a same-IP/different-port pair that keeps the
  mapped address means address-dependent mapping. Decision bullet 4 says
  "Fewer than two observations, or only one server IP: inconclusive." The
  connectivity table has the same two rows. Verification says the same-IP case
  "must stay inconclusive".
- Problem: With two servers on one IP, both rules apply and give different
  labels. At audit start `classify_mapping` returned `Inconclusive` when no
  second server IP existed, and `discover_mapping_behavior_same_server_ip_is_inconclusive`
  asserted that. A concurrent agent is currently changing `classify_mapping`,
  so the final behavior is not yet fixed.
- Proposed: pick one rule and apply it everywhere. If the current intent is
  kept: "A same-IP/different-port pair is interpreted only when at least one
  observation from a different server IP also exists. With only one server IP
  the result is `inconclusive`, because an address-dependent NAT also reuses a
  mapping for the same destination IP." If the intended rule is address-
  dependent for a same-IP pair, change the code and the test instead and say so
  in the ADR.
- Evidence: `stun.rs` `classify_mapping` and its tests; ADR 0010 Verification;
  connectivity.md §3 table.
- Needs Lead: confirm intended semantics after the concurrent classifier change.

### F05 - Aggregation script pools roles and double-counts runs

- Where: `docs/connectivity.md` §9.4.
- Current: `$events = ... Where-Object { $_.event -eq 'attempt' }`; rate is
  `$ok.Count / $events.Count`; P50/P95 use all successes.
- Problem: every attempt emits one `attempt` event on the listen side and one
  on the dial side. One run therefore contributes two attempts and two latency
  samples. The headline rate is per process, not per run, and the percentiles
  mix two different roles.
- Proposed: compute one report per role, and use the dial side for the
  headline run rate. Example change:
  `$events = @(... | Where-Object { $_.event -eq 'attempt' -and $_.role -eq 'dial' })`,
  then repeat for `listen`. Also gate percentiles:
  `if ($totals.Count -lt 5) { "p50=n/a p95=n/a (need >=5 successes)" }`.
- Evidence: `examples/two-peers/src/main.rs` attempt events include `role`;
  `two_process.rs` asserts both roles produce attempts.

### F06 - testing.md says packet loss was not executed

- Where: `docs/testing.md` §6, first bullet.
- Current: "No NAT, CGNAT, double NAT, firewall, packet-loss or sleep/wake
  scenarios were executed; they cannot be reproduced on one host."
- Problem: packet loss and delay were executed through loopback UDP relays
  (`punch_survives_packet_loss_and_jitter`, and the concurrent
  `punch_survives_lossy_delaying_relay`). The next bullet says packet-loss
  tests are loopback-only, which contradicts the first bullet.
- Proposed: "No NAT, CGNAT, double-NAT, firewall or sleep/wake scenarios were
  executed on real networks. Packet loss and delay were exercised only through
  a loopback UDP relay (see §2), which does not model radio, queueing or NAT
  behavior."
- Evidence: `punch.rs` lossy relay test; `platform_udp.rs` (concurrent).

### F07 - "Candidate racing" is stale

- Where: `planned.md` §16 first session, "Next actionable tasks" item 2; `docs/adr/0007` Consequences ("Future work: candidate racing, ...").
- Problem: the punch already probes every candidate each round and returns on
  the first valid ack (`docs/connectivity.md` §4 and §8 explicitly say no
  separate racing layer is planned). What remains is QUIC-side parallel
  attempts and migration (`docs/architecture.md` §7 item 2).
- Proposed: planned.md: "2. Add parallel QUIC attempts and connection migration
  after a punch winner (see docs/architecture.md section 7)." ADR 0007:
  "Future work: parallel QUIC attempts and connection migration,
  mDNS-discovered candidates, port mapping."
- Evidence: `punch.rs` main loop; architecture.md §7.2; connectivity.md §8.

### F08 - "Same VecSpear commit" in a non-git workspace

- Where: `docs/connectivity.md` §9.0 prerequisites.
- Current: "Same VecSpear commit on both devices; Rust stable toolchain."
- Problem: the workspace is not a git repository (no `.git`, no commits).
- Proposed: "Same VecSpear source snapshot on both devices (copy the workspace
  or a build artifact from one revision; this workspace is not yet a git
  repository); Rust stable toolchain."
- Evidence: environment "Is directory a git repo: no"; root listing has no `.git`.

### F09 - Test inventory and total are conditional on concurrent work

- Where: `docs/testing.md` §2 inventory and total "92 automated tests".
- Problem: at audit start the inventory summed exactly to 92. During the audit,
  new integration tests appeared that are not in the table
  (`platform_udp.rs`, `punch_paths.rs`, `replay_and_spoof.rs`,
  `reliability.rs`, `auth_security.rs`, `platform_transport.rs`). If they stay,
  the inventory and total are wrong.
- Proposed: after integration, regenerate the table from `cargo test
  --workspace -- --list` (or per-target runs), update the total, and keep the
  rule "the table must sum to the total".
- Evidence: audit-start `cargo test --workspace -q` (92) versus current
  `crates/*/tests/` listing.
- Needs Lead: final counts after all agents merge.

### F10 - ADR range is stale

- Where: `planned.md` §16 first session, "Completed Phase 0 deliverables".
- Current: "Dependency evaluation recorded in `docs/adr/0001`..`0009`."
- Proposed: "Dependency and architecture decisions recorded in `docs/adr/`
  (0001-0011 at this audit; the directory is authoritative)."
- Evidence: `docs/adr/` contains 0001 through 0011.

### F11 - Loopback P50/P95 mismatch

- Where: `planned.md` §16 second session.
- Current: "Loopback probe, 5 attempts: 5/5 success, P50 36 ms, P95 87 ms,
  session ids matched across processes."
- Problem: `docs/testing.md` §4 records that run's totals as 82, 36, 37, 37,
  38 ms and its summary as `p50=37 p95=82`. Nearest-rank over those samples
  gives 37/82, not 36/87. Either these are two different runs or one record is
  wrong.
- Proposed: use the recorded run: "P50 37 ms, P95 82 ms (nearest-rank over
  attempts 36-82 ms)". If 36/87 came from a different run, label it and keep
  its raw JSONL.
- Evidence: testing.md §4 loopback block.

### F12 - Ticket verification order

- Where: `docs/protocol.md` §5.
- Current: "... 1..=16 unique candidates, each candidate passes the local
  policy, and the signature verifies under the claimed key."
- Problem: `Ticket::verify` checks version, expiry bounds, future skew, non-
  empty candidates, then verifies the signature, and only then applies
  `policy.max_candidates` and per-candidate policy. planned.md and the security
  model describe this as a hardening property ("authenticates the signed body
  before applying candidate policy"), so protocol.md is backwards.
- Proposed: "... 1..=16 candidates, the signature verifies under the claimed
  key, then each candidate passes the local policy."
- Evidence: `ticket.rs` `verify`; `planned.md` §16 second session;
  `docs/security-model.md` §4b.

### F13 - Session objects do not expose mapping behavior

- Where: `docs/connectivity.md` §6, last paragraph.
- Current: "Session objects expose the actual selected `local_addr` and
  `remote_addr`, plus punch statistics (...) and the STUN-derived mapping
  behavior."
- Problem: `PeerSession` exposes `peer_id`, `local_addr`, `remote_addr`,
  `session_id`, `metrics`, messaging and close. Mapping behavior is on
  `Node::mapping_behavior()` and in the `nat` JSON event only.
- Proposed: "`Node` exposes the STUN-derived mapping behavior
  (`Node::mapping_behavior`, emitted as the `nat` JSON event). `PeerSession`
  exposes the actual selected `local_addr` and `remote_addr` plus punch
  statistics (...)."
- Evidence: `vecspear-runtime/src/lib.rs` `impl PeerSession`; `Node::mapping_behavior`;
  `two-peers/src/main.rs` `nat` event.

### F14 - ADR 0005 line count is stale

- Where: `docs/adr/0005-stun-minimal-binding-client.md`, Decision.
- Current: "(about 200 lines including tests)".
- Problem: `crates/vecspear-connectivity/src/stun.rs` is 638 lines.
- Proposed: "(about 640 lines including tests at this audit)" or remove the
  line count; the size argument is weaker than claimed.
- Evidence: `stun.rs` line count.

### F15 - "512-length" corpus

- Where: `docs/testing.md` §2.
- Current: "deterministic 512-length xorshift corpus".
- Problem: the test loops over every length `0..512` (0 through 511), four
  samples each, not one 512-byte input.
- Proposed: "deterministic xorshift corpus covering every input length 0..512
  (four samples per length), decoded under `Limits` without panics."
- Evidence: `vecspear-protocol/src/lib.rs` `arbitrary_bytes_do_not_panic`.

### F16 - JSONL field names in testing.md

- Where: `docs/testing.md` §3.
- Current: summary row says "p50/p95 total ms"; sent/received row says
  "message id".
- Problem: actual keys are `p50_total_ms`, `p95_total_ms`, and `id`.
- Proposed: "`p50_total_ms`/`p95_total_ms` (nearest-rank over successful
  attempt totals)"; "`id` (message id)".
- Evidence: `examples/two-peers/src/main.rs` summary and sent/received events.

### F17/F18 - Forbidden-package lists are incomplete

- Where: `docs/adr/0008-direct-only-enforcement.md` Decision 2; `planned.md`
  §16 first session test evidence.
- Current: ADR lists `iroh`, `iroh-relay`, `noq`, `turn`, `coturn`,
  `libp2p-relay`, `webrtc`; planned.md lists
  `iroh/noq/turn/coturn/webrtc/libp2p-relay`.
- Problem: the test's authoritative `FORBIDDEN` list also contains `iroh-net`,
  `iroh-gossip`, `noq-proto`, `turn-server`, `webrtc-ice`, `str0m`,
  `libp2p-dcutr`. A reader can think those are allowed.
- Proposed: point at the code instead of repeating: "fails if any package in
  `FORBIDDEN` appears (see `crates/vecspear-transport/tests/direct_only.rs`:
  iroh family, noq, TURN/coturn, WebRTC/str0m, libp2p relay/DCUtR)."
- Evidence: `direct_only.rs` `FORBIDDEN`.

### F19 - planned.md header status is stale

- Where: `planned.md` header.
- Current: "**Status:** Planning baseline --- implementation decisions must be
  verified before adoption".
- Proposed: "**Status:** Planning baseline plus Phase 1 prototype; see section
  16 for current status and open acceptance items."
- Evidence: `planned.md` §16; accepted ADRs 0001-0011.

### F20 - README intro reads as current capability

- Where: `README.md` lines 3-9.
- Current: "Direct-first, peer-to-peer group communication core" and
  "VecSpear discovers peers, establishes authenticated direct QUIC
  connections...".
- Problem: discovery is only out-of-band signed tickets; group messaging is not
  implemented. "Direct-first" can also suggest a fallback while the data plane
  rule is direct-only.
- Proposed: "Direct-only, peer-to-peer communication core written in Rust
  (group layers planned)." and "VecSpear pairs peers with out-of-band signed
  tickets, establishes authenticated direct QUIC connections...".
- Evidence: connectivity.md §2; architecture.md §2; README Status.

### F21 - README NAT wording

- Where: `README.md` Status, "Not yet implemented" list.
- Current: "NAT testing beyond loopback/LAN".
- Problem: no NAT testing happened at loopback or LAN either; LAN is not NAT.
- Proposed: "NAT/CGNAT/firewall validation".
- Evidence: connectivity.md §7 (every NAT class NOT RUN).

### F22 - README Security omits the permissive TLS verifier

- Where: `README.md` "## Security".
- Current: "The QUIC TLS layer uses ephemeral self-signed certificates; peer
  identity is proven afterwards by Ed25519 signatures over channel-bound
  exporter material."
- Problem: it does not say the client verifier accepts any certificate. A
  reader may assume the self-signed certificate is pinned.
- Proposed: add: "The TLS verifier accepts any structurally valid certificate;
  the TLS layer provides encryption and integrity only. Peer identity depends
  entirely on the VecSpear auth exchange, so a bug there is a full MITM."
- Evidence: `docs/architecture.md` §4 trust boundaries and §7 item 5;
  `docs/security-model.md` §5 item 1; ADR 0006.

### F23 - "Jitter" is a fixed delay

- Where: `docs/connectivity.md` §4; `docs/testing.md` §2; `planned.md` checklist.
- Current: "drops one in three datagrams and adds 2 ms jitter".
- Problem: the punch test sleeps a fixed 2 ms; the newer platform test uses a
  deterministic 1-4 ms delay and its own comment says "instead of random
  jitter".
- Proposed: "adds a deterministic 2 ms delay" (or implement randomized jitter).
- Evidence: `punch.rs` `sleep(Duration::from_millis(2))`; `platform_udp.rs`
  relay comment.

### F24 - Failure total_ms is not comparable to success total

- Where: `docs/testing.md` §3.
- Current: "`total` is wall-clock from the start of ticket verification to an
  established session. On failure only `total_ms` is available."
- Problem: failure `total_ms` is measured from after `verify_ticket` in the
  example, while success `total` includes verification. A failure can look
  faster for a reason unrelated to the network.
- Proposed: "On failure `total_ms` starts after ticket verification and is not
  directly comparable to the success `timings_ms.total`." Or move the timer in
  the example so both start at the same point.
- Evidence: `two-peers/src/main.rs` `run_attempt` (`started` after
  `verify_ticket`; runtime total starts before it).

### F25 - Untested dedupe case

- Where: `docs/connectivity.md` §2.
- Current: "Several STUN servers that observe the same mapping, or a STUN
  mapping equal to the host address, therefore produce one candidate instead
  of failing ticket issuance."
- Problem: the first case is tested (`duplicate_stun_candidates_are_deduplicated`);
  the second (STUN mapping equals the host socket address) is not.
- Proposed: add a runtime test where the mock STUN server returns the host
  socket address and assert one candidate, or soften: "... produce one
  candidate (the several-STUN case is tested; the host-equal case uses the same
  dedupe path but is not separately tested)."
- Evidence: `vecspear-runtime` duplicate STUN test; `candidate.rs`
  `dedupe_keeps_highest_priority_and_orders`.

### F26 - Failure table omits HandshakeTimeout

- Where: `docs/connectivity.md` §6.
- Current: "QUIC handshake fails | `TransportError::Connection/ConnectTimeout`".
- Problem: `HandshakeTimeout` exists and is classified as `auth_timeout`, which
  §9.2 lists as an expected failure.
- Proposed: add `TransportError::HandshakeTimeout` (auth timeout) to the row.
- Evidence: `two-peers/src/main.rs` `classify_node_error`.

### F27 - Architecture status wording

- Where: `docs/architecture.md` header.
- Current: "Status: Phase 0 design + Phase 1 prototype implemented".
- Proposed: "Status: Phase 0 complete; Phase 1 prototype implemented; Phase 1
  acceptance open pending real-device NAT evidence (see planned.md)."
- Evidence: planned.md §16.

### F28 - "PASS" for direct-only guard

- Where: `planned.md` §16 first session, Phase 1 acceptance status.
- Current: "No relay transport linked or invoked: PASS (dependency guard + no
  relay code)."
- Proposed: "PASS (name-based dependency guard + code review; the guard is not
  a behavioral proof)."
- Evidence: architecture.md §1; ADR 0008 Consequences.

### F29 - "The LAN interface" is one of several

- Where: `docs/testing.md` header.
- Current: "single host with LAN interface `192.168.187.1`".
- Problem: the host has several IPv4 interfaces (`192.168.187.1`,
  `192.168.95.1`, `192.168.137.1`, `192.168.3.9`, `10.100.3.164`, plus
  link-local). The sentence can be read as the only one.
- Proposed: "single host; `192.168.187.1` is the LAN interface used for the
  recorded same-host LAN-address run (other virtual adapters exist)."
- Evidence: `Get-NetIPAddress` at audit time.

### F30 - NAT classification tool is undefined

- Where: `docs/connectivity.md` §9.2 step 4.
- Current: "Classify each side's NAT (cone / restricted / symmetric / CGNAT)
  using a tool such as `stun` diagnostics or router documentation. Record it."
- Problem: the VecSpear mapping label describes mapping allocation only, not
  filtering or NAT type; different tools use different taxonomies, so records
  will not be comparable.
- Proposed: "Record the `nat` event's `mapping_behavior`, then classify NAT
  mapping and filtering with a named tool and version (or router
  documentation). If no classifier is available, record `unknown` rather than
  guessing. Do not treat the mapping label as a NAT type."
- Evidence: `docs/connectivity.md` §3; ADR 0010.

## 3. Proposed field-testing matrix

Every row produces raw JSONL from both roles. "Expected" is a hypothesis to
test, not a claim. A typed failure is a valid result; there is no relay.

### 3.1 Matrix

| ID | Network class | Device/OS | IP family | NAT / firewall (mapping / filtering) | Expected outcome (hypothesis) | Min attempts |
| --- | --- | --- | --- | --- | --- | --- |
| T0 | Same host loopback | 1 device, current OS | IPv4 | none | success | 10 |
| T1 | Same host loopback | 1 device, current OS | IPv6 `::1` | none | success if IPv6 available | 5 |
| T2 | Same LAN | 2 devices, at least 2 OSes | IPv4 | none (L2 switch/AP) | success | 10 |
| T3 | Same LAN | 2 devices | IPv6 global/ULA | none | success if firewall allows | 5 |
| T4 | Independent home NATs | 2 devices, 2 routers | IPv4 | EIM/EIF both | success expected | 20 |
| T5 | Home NAT pair | 2 devices | IPv4 | EIM/EIF vs EIM/address-restricted | success possible; record | 20 |
| T6 | Home NAT pair | 2 devices | IPv4 | EIM/EIF vs EIM/port-restricted | success possible; record | 20 |
| T7 | Home NAT pair | 2 devices | IPv4 | EIM vs symmetric (APDM) | likely `punch_timeout`; record | 20 |
| T8 | Symmetric pair | 2 devices | IPv4 | APDM both | likely failure; record | 20 |
| T9 | Double NAT | 2 devices | IPv4 | two routers on one side | record | 20 |
| T10 | CGNAT | 2 devices | IPv4 | carrier CGNAT vs home NAT | often failure; record | 20 |
| T11 | CGNAT pair | 2 devices | IPv4 | CGNAT both | often failure; record | 20 |
| T12 | Public IPv6 | 2 devices | IPv6 | no NAT, host firewall | success if UDP permitted | 10 |
| T13 | UDP-restricted | 2 devices | IPv4 | outbound UDP blocked or proxied | typed failure expected | 10 |
| T14 | Inbound denied | 2 devices | IPv4 | firewall drops inbound | record; punch may open path | 10 |
| T15 | Wi-Fi <-> mobile change | 1+ device | IPv4 | network change mid-session | not Phase 1; expect failure/reconnect | future |
| T16 | Sleep/wake/restart/abrupt disconnect | 2 devices | IPv4 | - | not Phase 1 | future |
| T17 | Multiple peers | 3+ devices | IPv4 | - | not Phase 1 (Phase 3) | future |

### 3.2 Required JSONL fields per attempt

Record the raw file, unmodified. For every attempt:

- Common: `schema`, `ts_unix_ms`, `event`, `role`, `attempt`.
- `start`: `bind`, `advertise`, `stun_servers`, `attempts`,
  `messages_per_attempt`, `wait_secs`.
- `nat`: `mapping_behavior`, `note`.
- `ticket`: `device_id`, `local_addr`, `ticket`.
- `diagnostic`: `message`.
- Success `attempt`: `outcome`, `peer_id`, `local_addr`, `remote_addr`,
  `selected_remote`, `peer_candidates[]` (`kind`, `addr`, `priority`),
  `session_id`, `punch` (`probes_sent`, `probes_received`, `acks_received`,
  `send_errors`, `elapsed_ms`), `timings_ms` (`ticket_verify`, `punch`, `quic`,
  `auth`, `total`).
- Failure `attempt`: `outcome`, `peer_id`, `peer_candidates[]`,
  `failure_kind`, `failure`, `total_ms`.
- `summary`: `attempts`, `successes`, `failures`, `success_rate`,
  `success_rate_basis`, `latency_samples`, `p50_total_ms`, `p95_total_ms`,
  `percentile_method`, `percentiles_reliable`, `failure_kinds`.

External metadata per run (not in JSONL): date/time, device models, OS builds,
interface type and MTU, IPv4/IPv6 addresses, NAT classification tool + version
+ result per side, firewall profile, carrier, exact command lines, source
snapshot identifier, and SHA-256 of each JSONL file.

### 3.3 Sample-size rules

- Minimum 10 attempts per cell; 20 for any published success rate.
- Always report the numerator, denominator and a Wilson 95% confidence
  interval. Never a bare percentage.
- P50 only with >=5 successes. P95 only with >=20 successes. P99 only with
  >=100 successes. Otherwise print `n/a (need N)`.
- Report dial and listen separately; never pool roles or network classes.
- A "success" claim for a class needs at least 5 successes with raw JSONL; a
  "failure" claim needs the exact failure-kind counts.
- Keep raw JSONL for every reported number. A number without its file is not
  evidence.

## 4. Phase 1 acceptance checklist (measurable)

### A. Repository and documentation truth

- [ ] `cargo fmt --all -- --check` exits 0.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` exits 0.
- [ ] `cargo test --workspace` exits 0 with 0 failed; `docs/testing.md` inventory
      sums exactly to the reported total.
- [ ] No open High/Medium finding from this audit; every Low is fixed or
      explicitly waived with a reason.
- [ ] Every exporter citation says RFC 8446 §7.5 (updating RFC 5705).
- [ ] No document claims relay fallback, group/MLS, storage, sync, FFI/SDK, or
      real-device NAT success without a linked implementation/test/evidence.

### B. Same-host direct proof

- [ ] `cargo test -p vecspear-example-two-peers --test two_process` passes:
      3 attempts, both roles, direct loopback addresses, matching session ids,
      no payload or relay wording in output.
- [ ] Loopback IPv4 manual probe: 10/10 successes (if any failure, record the
      typed failure and do not call the local path stable).
- [ ] IPv6 loopback (if available): >=5 attempts, recorded separately.
- [ ] Stale ticket: exit 1, `punch_timeout`, no alternate path attempted.

### C. Two-device LAN

- [ ] Two physical devices on one subnet, IPv4: >=10 attempts, >=9/10
      successes proposed; every failure typed; P50/P95 with sample size.
- [ ] Session `local_addr`/`remote_addr` are the devices' real addresses, not
      loopback.
- [ ] IPv6 LAN (if available): >=5 attempts, reported separately.

### D. NAT/CGNAT evidence

- [ ] At least one independent home-NAT pair: >=20 attempts, success rate with
      Wilson 95% CI, P50/P95 if gates pass, NAT labels recorded.
- [ ] CGNAT pair: >=20 attempts, same reporting, no success threshold unless
      the project owner sets one in advance.
- [ ] Symmetric-NAT pair (if reproducible): >=20 attempts, same reporting.
- [ ] Every cell has a failure-kind distribution and raw JSONL.
- [ ] No "NAT traversal works" claim from a single success.

### E. Honesty and scope

- [ ] README and docs mark Phase 2-6 features as not implemented.
- [ ] Known limitations current: permissive TLS verifier, no rate limits, one
      session per node, no discovery beyond tickets, no external audit.
- [ ] License decision recorded, or the blocker is explicit.

## 5. ADRs to amend or add after integration

| ADR | Action | Reason | Depends on |
| --- | --- | --- | --- |
| 0004 | Amend | RFC 8446 §7.5 citation in title/decision; state it is not RFC 9266 | - |
| 0005 | Amend | Line count and the "minimal" size argument | - |
| 0007 | Amend | Candidate racing is implemented; future work is parallel QUIC attempts/migration | - |
| 0008 | Amend | Point to the authoritative `FORBIDDEN` list instead of repeating a subset | - |
| 0010 | Amend | Same-IP-only rule must match final code/test | Concurrent classifier change |
| 0002 / 0006 | Amend (optional) | Add dated citations for iroh/noq versions and the rustls ring-deprecation claim | - |
| new | Add | "Evidence and reporting policy for connectivity claims": sample sizes, CI, per-role aggregation, raw JSONL retention, P50/P95/P99 gates | Lead/owner |
| new | Add | "JSONL probe schema (`vecspear.netprobe/1`) as a versioned diagnostic contract" | Lead |
| new | Add | "Field-test matrix and Phase 1 acceptance gate" if not folded into the evidence ADR | Lead |
| new | Add (conditional) | "Ticket replay handling" if the concurrent replay cache lands: in-memory scope, capacity, eviction, restart behavior | Replay-cache work |
| new | Add (conditional) | "Session ownership: one session per node / consumed socket" if the runtime API changes | Runtime work |

## 6. Required capability-claim check

Checked every Markdown file for relay fallback, group/MLS, storage, sync,
FFI/SDK, and real-device NAT success described as implemented:

- Relay fallback: **not claimed**. Every mention is a prohibition, a design
  note, or the lossy test relay. No relay implementation exists.
- Group/MLS: **not claimed**. Architecture marks the group engine "not
  created / Phase 3"; security model marks MLS "not implemented"; planned Phase
  3; README says not yet implemented.
- Storage/sync: **not claimed**. Architecture "not created / Phase 4"; planned
  Phase 4.
- FFI/SDKs: **not claimed**. Architecture "not created / Phase 5"; README says
  planned; planned Phase 5.
- Real-device NAT success: **not claimed**. connectivity.md §7 marks every NAT
  class NOT RUN and explicitly says no NAT traversal was measured. README and
  planned.md say NAT/CGNAT validation is open.
- Wording caveats only: README "group communication core" / "discovers peers"
  (F20), and planned.md's TCP "constrained fallback" goal, which is an
  experiment, not an implemented fallback (ADR 0011).

## 7. Verified-correct claims (do not overcorrect)

- Audit-start test count and per-package counts: 92 total, matching
  `docs/testing.md` at that moment.
- `docs/architecture.md` §6 dependency versions and licenses match
  `Cargo.lock`/`cargo metadata` for the direct dependencies.
- Exporter citations in `docs/protocol.md` §4, `docs/architecture.md` §3,
  `docs/security-model.md` T2 and ADR 0004 Verification are correct
  (RFC 8446 §7.5, updating RFC 5705; not RFC 9266).
- Frame limits 64 KiB default, 48 KiB payload, 1 MiB ceiling match
  `vecspear-core`.
- Ticket default TTL 600 s, max 24 h, 300 s future skew, 16-candidate cap,
  `vecspear1:` base64url CBOR format.
- Candidate priorities host 200 / server-reflexive 100; policy checks port 0,
  unspecified, multicast, broadcast, loopback opt-in, IPv6 link-local; IPv4-
  mapped addresses are normalized to IPv4.
- Punch probe is 25 bytes (`VSPUNCH1` + 16-byte cookie + flag); receive buffer
  2048; queued drain 64; per-candidate probe budget; first ack wins.
- Session id formula matches `docs/protocol.md` §4 step 7.
- JSONL event names and most fields match `examples/two-peers/src/main.rs`.
- `docs/connectivity.md` §7 NAT status table and `docs/testing.md` §6
  limitations are honest about missing real-device evidence.
- No document describes a relay fallback, group/MLS, storage, sync, FFI/SDK, or
  real-device NAT success as implemented (aside from the wording caveats above).

## 8. Needs Lead-provided findings before finalizing

1. Final test inventory and total after all agents merge (six new integration
   test files were observed during this audit).
2. Final `classify_mapping` semantics: same-IP-only inconclusive or
   address-dependent? Update ADR 0010, connectivity.md §3 and the test together.
3. Whether the ticket replay cache lands; if so, update security-model T3/T5
   and add an ADR.
4. Source of the 36/87 ms loopback numbers: a second run or a typo?
5. Whether historical planned.md session entries should be annotated
   ("as of that session") or rewritten.
6. Final `FORBIDDEN` list if `direct_only.rs` changes.
7. Whether `docs/connectivity.md` §9.4 should be fixed in place or replaced by
   a tool.
8. Sample-size and success thresholds for Phase 1 NAT acceptance (owner
   decision).
9. License decision.

## 9. Blockers

- No second physical device, no independent NAT/CGNAT, no IPv6 LAN network in
  this environment: real-device evidence cannot be produced here.
- Workspace changed during the audit; final counts and some code semantics are
  not stable until integration.
- External claims (iroh/noq feature graphs, rustls ring deprecation, crates.io
  metadata) cannot be re-verified offline in this environment; they should
  carry dated citations or be marked "as recorded".
- License choice is still an owner decision.

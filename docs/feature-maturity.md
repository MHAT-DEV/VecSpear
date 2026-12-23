# Feature maturity

One row per capability, with the evidence that exists today. This is the
detailed matrix: `README.md` carries the short version and
`docs/platform-support.md` carries the per-platform view.

Status vocabulary:

| Status | Meaning |
| --- | --- |
| **Implemented, tested** | Code exists and automated tests pass on the host. |
| **Implemented, partial** | Code exists but a documented part is missing, not wired end to end, or only covered by mock tests. |
| **Experimental** | Public surface exists but is not wired end to end and may change without notice. |
| **Specified only** | A design document exists; no code. |
| **Blocked** | Cannot proceed under the current constraints (offline registry, no hardware, no second device). |
| **Not started** | No code. |
| **Out of scope** | Deliberately not planned. |

Maturity is never inferred from portability or from an API existing. A row is
"tested" only with a command or test that ran.

## 1. Runtime API (developer surface)

| Capability | Status | Public API | Evidence or gap |
| --- | --- | --- | --- |
| Bind a node and issue a signed ticket | Implemented, tested | `Node::bind`, `Node::ticket`, `Node::candidates` | Runtime unit tests; `loopback_direct`, `manual_pairing`. |
| Verify a peer ticket before dialing | Implemented, tested | `Node::verify_ticket` | `ticket_errors`. |
| Establish one direct session (punch + QUIC + identity auth) | Implemented, tested | `Node::connect`, `Node::accept` | Runtime tests; every pairing example. Loopback only; no NAT evidence. |
| Bidirectional framed messaging | Implemented, tested | `PeerSession::send_frame`, `recv_frame`, `send_message`, `exchange` | `loopback_direct`, `manual_pairing`. One QUIC stream, `&mut self` serializes access. |
| Message identity | Implemented | `send_message` returns `[u8; 16]` | The id is local and carried in the frame. It is not a delivery acknowledgement. |
| Application delivery acknowledgement | Experimental (transport only) | `vecspear_transport::{MessagingSession, DeliveryStatus, DeliveryReport}` | The transport messaging layer tracks per-message acknowledgement and bounded pending tables; the types are exported at the crate root. The runtime does not yet expose the messaging layer. Applications can build a manual convention with `ack_control` / `parse_ack_control` (`delivery_ack_manual`). Do not claim runtime delivery acks. |
| Session status and close detail | Implemented, tested | `PeerSession::status`, `close_reason`, `is_closed`, `wait_closed` | Transport connection-status tests; `session_status`. |
| Path metrics and counters | Implemented | `PeerSession::metrics`, `stats` | `manual_pairing`, `session_status`. |
| Bounded reconnect with backoff | Implemented, tested | `ReconnectPolicy`, `Jitter`, `retry_with_backoff`, `retry_with_jitter`, `connect_with_retry` | Runtime resilience tests; `reconnect_retry`. Only retryable errors are retried; no relay fallback. |
| Network path state and validated migration | Experimental | `PeerSession::migrate_local_addr`, `path_diagnostics`, `note_path_event`, `refresh_path`, `PathState`, `PathPolicy`, `PathDiagnostics` | Loopback integration tests (`paths`); initiator only; no OS interface watcher; no Wi-Fi/mobile/NAT-rebinding evidence. ADR 0022. |
| Stable-id resume and bounded dedup | Experimental | `PeerSession::send_tracked`, `resume_outbox`, `next_tracked`, `Outbox`, `InboundDedup`, `TrackedEvent` | Loopback reconnect test (`paths`); bounded window is at-least-once, not exactly-once; no persistence across processes. |
| Candidate-pair ordered punch targets | Implemented, tested | Internal `CheckList`; `vecspear_connectivity::pair` | Connectivity pair tests. Ordering is a heuristic, not reachability proof. |
| Coarse reachability classification | Implemented | `NodeError::reachability`, `Reachability` | Best-effort label from the observed error; not an active probe. |
| Typed NAT behavior discovery | Implemented, tested (mock/loopback) | `NatDiscoverer`, `NatProfile`, `NatDiscoveryConfig`, `Node::discover_nat_profile` | Mapping is conservative; filtering needs `CHANGE-REQUEST`/`OTHER-ADDRESS`; `MESSAGE-INTEGRITY` unverified; no real NAT evidence. |
| Bounded connectivity observability | Implemented, tested | `ConnectivityMetrics`, `ConnectivityEvent`, `ConnectivitySnapshot`, `Node::bind_with_metrics`, `Node::connectivity_snapshot`, `PeerSession::connectivity_snapshot` | Local-only, address-free, windowed percentiles; probe bytes are a lower bound and exclude QUIC. |
| Failure classification for metrics | Implemented | `NodeError::failure_class`, `FailureClass` | Coarse label; it carries no address and is not a probe. |
| Revocation of peers and local identity | Implemented, tested | `RevocationRegistry`, `NodeConfig::revoked_peers`, `PeerSession::revocation_exhausted` | In-process only: closes matching live sessions on nodes sharing the registry. No remote notification. |
| Identity generation binding | Implemented, tested | `NodeConfig::session_binding`, `identity_generation`, `identity_generation_source`, `PeerSession::check_binding`, `NodeError::StaleSession` | In-process check only; the runtime does not read the lifecycle directory, and a bump is observed on the next operation. Not a remote revocation. |
| Multi-peer on one node | Not implemented | - | One `Node` owns one socket and establishes one session. `PeerManager` bounds several peers on one identity by owning one node per concurrent attempt. |
| Multi-peer connection manager | Implemented, tested (loopback; Linux netns) | `PeerManager`, `PeerManagerConfig`, `PeerRegistration`, `PeerState`, `PeerSnapshot`, `PeerManagerSnapshot` | Four concurrent sessions on one shared identity; per-peer failure isolation, cancellation, removal, reconnect, bounded shutdown, coordinated bidirectional racing and typed recovery. No real multi-device evidence. ADR 0027, ADR 0031, ADR 0033. |
| Candidate-pair racing | Implemented, tested (loopback) | `PeerManagerConfig::race_families`, `max_race_lanes`; `PeerState::Racing`; race events | Dial-only, opt-in, at most four lanes, first authenticated session wins, losers aborted, stale generations rejected. ADR 0030. |
| Bidirectional racing | Implemented, tested (loopback; Linux netns) | `RaceTicket`, `PeerRegistration::with_race_tickets`, `with_peer_race_tickets` | Lane-tagged exchange; dial side selects, accept side follows; one adopted session per generation. ADR 0031. |
| Adaptive pair scheduling | Partial | `PairScheduler`, `PairOutcome`, `PairScore`, `NodeConfig::pair_scheduler` | Bounded TTL/cooldown evidence reorders validated targets and records real lane outcomes. ADR 0032. |
| Per-ACK attempt scheduling | Implemented, tested (loopback model; V2) | `PairScheduler::begin_attempt`, `AttemptScheduler`, `punch_with_scheduler`, `NodeConfig::per_ack_punch` | Real ACK/probe/timeout evidence reorders and retimes inside one attempt. Loopback benchmark: 11 vs 15 probes on average, median punch 93 ms vs 156 ms over 30 trials. Punch V3 stays static. ADR 0034. |
| Session recovery | Implemented, tested (loopback; Linux netns) | `PeerManager::recover`, `PeerManager::note_path_event`, `RecoveryConfig`, `PeerState::Recovering` | Typed transient/terminal split, bounded attempts and backoff, generation ownership, cancellation/revocation safety, four-peer stress. A successful accept-side reconnect still needs a current peer ticket. ADR 0033. |
| Validated path recovery | Implemented, tested (loopback; initiator) | `PeerManager::note_path_event`, `PeerSession::migrate_local_addr` | Migration is reported only after a peer frame on the new path. Accept side cannot rebind; it recovers instead. No OS interface watcher. |
| IPv6-first family planning | Implemented, tested (loopback) | `plan_families`, `FamilyPreference`, `FamilySelection`; applied by `PeerManager` | At most two families, bounded IPv6 attempt then IPv4 fallback. No claim that IPv6 is always reachable. |
| Adaptive punch cadence | Partial | `decide`, `AdaptiveStrategyConfig`, `StrategyDecision`, `StrategyEvidence` | Fresh NAT profile and bounded metrics change interval, probe cap and family order. No real-world benefit measured; per-pair adaptation remains. ADR 0028. |
| Peer discovery in the runtime | Not implemented | - | `Node::connect` takes a `Ticket`. Discovery records exist in connectivity but are not consumed by the runtime; see `discovery_directory`. |

## 2. Crates and the data plane

| Capability | Status | Notes |
| --- | --- | --- |
| Ed25519 device identity | Implemented, tested | Domain-separated `DeviceId`. |
| Signed, expiring pairing tickets | Implemented, tested | Out-of-band bearer documents. |
| Optional ticket replay cache | Implemented, tested | In-memory and per process; not across restarts. |
| STUN binding client | Implemented, tested | RFC 5389 subset against a mock server and recorded vectors. No NAT traversal evidence. |
| UDP hole punching V2 (default) | Implemented, tested | Invocation-bound `DONE`/`DONE_ACK`. |
| Authenticated punch V3 (opt-in) | Implemented, tested | Per-datagram Ed25519; both peers must opt in; no downgrade. |
| Direct QUIC transport | Implemented, tested | `quinn` over the punched socket. |
| Session identity authentication | Implemented, tested | Ed25519 transcript bound to the TLS exporter. |
| Bounded admission and resources | Implemented, tested | Per source, per node, established-session cap. |
| Encrypted identity storage | Implemented, partial | AES-256-GCM record with a Windows DPAPI key provider. Linux/macOS/Android providers are specified only. |
| `DeviceSigner` abstraction | Implemented, partial | Software signer and mock hardware tests only; no TPM, Secure Enclave or Android Keystore adapter. |
| Identity rotation, backup, restore | Implemented, tested (local) | Journaled and recoverable; no remote notification. |
| Peer discovery records and directory | Implemented, tested (connectivity) | Bounded records, TTL purge, manual-over-discovered priority. No mDNS socket, no DHT, no runtime wiring. |
| Candidate pairs and check list | Implemented, tested (connectivity) | Bounded ICE-inspired ordering and state; relay candidates disabled by default and unusable even when allowed. No packets sent. |
| Adaptive connectivity strategy | Implemented, tested (connectivity) | Pure bounded decision over fresh NAT profile, punch history and family availability. Defaults when evidence is weak; no reachability guarantee. |
| Shared device identity | Implemented, tested (runtime) | `NodeIdentity` shares one `Arc<dyn DeviceSigner>`; no key clone or seed export. |
| Shared UDP endpoint | Experimental (QUIC layer only) | One `QuicTransport` carries several connections on one socket in a transport test. Punch integration is deferred; Quinn's `Endpoint::rebind` affects all connections and has no per-connection local migration API (ADR 0029). |
| Group topology planning | Experimental | Bounded plans for fan-out, managed pool, tree and hierarchy; forwarding harness disabled by default and unauthenticated. Not wired to sessions. |
| C ABI foundation | Experimental | `vecspear-ffi`: version, typed status, error text, opaque public device-id handle. No Kotlin/C#/Swift binding; no platform storage adapter. |
| Group membership foundation | Implemented, partial | Identity-bound credentials, epochs, replay rejection; no encryption. |
| Identity update log | Experimental | Signed chain steps are re-verified on load and merge; offline replica sync; revocation knowledge is local only, with no gossip or CRL transport. |
| Mailbox storage foundation | Experimental | Opaque ciphertext, authenticated owner requests, bounded quota/TTL, in-memory and self-hosted file providers. Not a relay and not a delivery acknowledgement. |
| OpenMLS group encryption | Blocked | Crate not available in the offline registry. |
| Platform vaults (Linux/macOS/Android) | Blocked | Specified only. |
| Hardware-backed signers | Blocked | No adapter and no hardware. |
| FFI and language SDKs | Not started | Phase 5. |
| Relay or forwarding | Out of scope | Deliberate product invariant. |
| Project licensing | Implemented | MIT OR Apache-2.0 with `LICENSE-MIT`, `LICENSE-APACHE` and `NOTICE`; third-party dependencies keep their own licenses. |

## 3. Examples

Every example under `crates/vecspear-runtime/examples/` compiles with
`cargo check -p vecspear-runtime --examples --locked --offline` and was run on
the Windows development host. `vecspear-connectivity` also has `nat_profile`,
`connectivity_snapshot` and `adaptive_scheduling` examples; all were run.

| Example | Shows | Limit |
| --- | --- | --- |
| `loopback_direct` | Two nodes, one session, both directions. | Loopback only. |
| `manual_pairing` | Ticket text exchange, verification, outer timeout, simultaneous exchange, metrics. | Loopback only. |
| `multi_session_process` | Two independent sessions in one process. | One pair of nodes per session; no multiplexing on one node. |
| `session_status` | Message id, status, close reason, `wait_closed`, counters. | Status is not a delivery acknowledgement. |
| `delivery_ack_manual` | Application-level ack convention over the reserved control message. | Manual convention; the runtime has no built-in ack. |
| `reconnect_retry` | Retry after a punch timeout, then a new session after close. | Loopback only. |
| `discovery_directory` | Manual and discovered records, TTL purge, ticket still required. | Discovery is a hint, not authentication. |
| `ticket_errors` | Typed ticket and candidate-policy failures. | Loopback only. |
| `punch_wire` | V2, V3 and the mixed pair that times out. | Loopback only. |
| `path_migration` | Initiator socket rebind, path validation, stable-id send and acknowledgement. | Loopback only; no Wi-Fi/mobile transition. |
| `peer_manager` | Four concurrent sessions on one shared identity, per-peer sends, an aggregate snapshot, then a typed recovery request and cancellation. | Loopback only; no relay and no multi-device network. |
| `adaptive_punch_benchmark` | Three-strategy loopback comparison of static, Round 16 ordering and per-ACK adaptation with scheduling overhead. | Loopback model; no NAT. Run in release mode. |
| `bidirectional_race` | Two managers exchange lane-tagged tickets, race, adopt one session and exchange a message. | Loopback only; needs both ticket channels. |
| `adaptive_scheduling` (connectivity) | Pair scheduler promotion, demotion, cooldown and stable order. | Synthetic evidence; not a network measurement. |
| `per_ack_punch` (connectivity) | Delayed-ACK responder plus dead targets; static, Round 16 and per-ACK probe/time comparison. | Loopback model; punch time only, before QUIC. |
| `nat_profile` (connectivity) | Local STUN responders, multiple server configuration, profile states, TTL cache, failure classification and a snapshot. | Loopback has no NAT; filtering is unsupported without a `CHANGE-REQUEST` server. |
| `connectivity_snapshot` (connectivity) | Bounded event ring, windowed percentiles, conditional statistics, CBOR export. | Synthetic events; no network. |

## 4. API friction observed

Recorded while writing the runtime examples. Nothing here renames a public API;
it is feedback for a later design round.

- `Node` is consumed by `connect`/`accept`, so a bound node cannot serve a
  second peer or a retry. Every retry must rebind.
- `connect_with_retry` takes one fixed peer ticket and rebuilds only the local
  node. It fits transient loss against an already-listening peer; a peer that
  starts later needs a self-contained attempt (see `reconnect_retry`, which uses
  `retry_with_backoff`).
- Discovery records carry addresses, but `Node::connect` accepts only a
  `Ticket`; there is no runtime bridge between them.
- The transport messaging layer tracks delivery acknowledgement, but
  `PeerSession` exposes no conversion to it, so runtime users cannot reach it.
- `send_message` returns a message id, which is easy to mistake for an
  acknowledgement.
- There is no single end-to-end deadline on `connect`/`accept`; callers must add
  one with a timeout.

## 5. Known gaps that are not bugs

These are documented product limits, not regressions to "fix" silently:

- No relay or proxy path. The only store-and-forward facility is the optional
  mailbox, which stores opaque ciphertext and never delivers to a session.
- No real-device LAN, NAT, CGNAT or firewall evidence in this repository.
- No peer discovery transport (mDNS/DHT) and no runtime dialing from discovery
  records.
- No runtime application delivery acknowledgement.
- No multiplexing several peers on one node.
- No remote revocation or peer notification.
- No group encryption until OpenMLS is integrated.
- No post-quantum protection and no independent security audit.

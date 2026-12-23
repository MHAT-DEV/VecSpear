# VecSpear Connectivity Design

Status: Phase 1 prototype (loopback, same-host LAN address, IPv6 loopback).
NAT traversal claims are **not** verified. Round 13 adds NAT behavior discovery
and connectivity observability; Round 14 adds a bounded multi-peer manager,
IPv6-first family planning and adaptive cadence; Round 15 adds family-lane
racing; Round 16 adds coordinated bidirectional racing, pair scheduling and a
WSL2 Linux namespace run; Round 17 adds typed session recovery and per-ACK
scheduling inside one punch attempt. The Linux matrix is namespace simulation,
not carrier NAT. Last updated: 2026-12-23.

## 1. Principles

- Capability-driven, not assumption-driven: try what is available, report what
  failed.
- The data plane is always a direct QUIC path. Discovering an address or
  opening a mapping never forwards payload.
- A failed attempt produces a typed diagnostic, never a silent fallback.

## 2. Candidate model

`Candidate { kind: Host | ServerReflexive | Relay, addr: SocketAddr, priority: u8 }`

- Host = bound or explicitly advertised address (priority 200).
- Server-reflexive = observed mapping from STUN (priority 100).
- Relay = modelled only (priority 0). No relay transport exists. A relay
  candidate is rejected by default (`CandidatePolicy::allow_relay` is false),
  and even with the policy enabled it cannot carry payload. It is never emitted
  by VecSpear.
- Policy rejects port 0, unspecified, multicast, broadcast, IPv6 link-local
  (needs a scope id the ticket does not carry yet), and loopback unless the
  caller opts in (tests/demos only). Maximum 16 candidates.
- Collection deduplicates by address, keeping the highest priority entry, then
  sorts by priority. Several STUN servers that observe the same mapping
  therefore produce one candidate instead of failing ticket issuance (tested).
  A STUN mapping equal to the host address goes through the same dedupe path,
  but that case has no separate test.

### Candidate pairs

`vecspear_connectivity::pair` turns local and remote candidates into a bounded,
ICE-inspired check list. It ranks pairs with integer math (type preference,
address-family match, local priority, remote priority), rewrites remote
addresses into the local socket family, deduplicates, truncates to a validated
`max_pairs`, and tracks explicit `PairState` transitions with a bounded
in-progress count and per-pair attempt limit.

Pair ordering is a heuristic, not reachability proof. The check list sends no
packets: the runtime uses its order to choose punch targets, and the
invocation-bound punch V2/V3 handshake remains the success authority. Punch
wire formats are unchanged.

Tickets are signed and expiring, so a peer cannot inject arbitrary candidates
without the device key. An older peer rejects a ticket that advertises a relay
candidate (unknown kind); since VecSpear never emits one, normal mixed-version
operation is unaffected.


## 3. STUN

`vecspear-connectivity::stun` implements the RFC 5389 binding request/response
subset needed to learn the observed address:

- 20-byte header, magic cookie `0x2112A442`, 12-byte transaction id.
- Strict attribute bounds and padding checks.
- `XOR-MAPPED-ADDRESS` (IPv4/IPv6), fallback to `MAPPED-ADDRESS`.
- `OTHER-ADDRESS`, `RESPONSE-ORIGIN` and `LIFETIME` are parsed when present;
  `MESSAGE-INTEGRITY` presence is reported but never treated as verified.
- A request builder can add `CHANGE-REQUEST` flags (RFC 5780).
- Wrong transaction id is ignored; unrelated senders are ignored; timeout is
  bounded.

Validated against the RFC 5769 sample XOR-MAPPED-ADDRESS values for
`192.0.2.1:32853` and `[2001:db8:1234:5678:11:2233:4455:6677]:32853`, plus an
end-to-end mock-server test over IPv4 and IPv6 loopback. No STUN server is
contacted by the test suite.

STUN server configuration is optional and empty by default. A STUN failure is a
diagnostic, not a fatal error, as long as at least one usable candidate remains.

### Mapping behavior (diagnostic only)

When at least two STUN servers answer, VecSpear classifies NAT mapping
allocation from the observations (ADR 0010). Duplicate servers are ignored
(first observation wins).

| Observation | Label |
| --- | --- |
| Same-IP pairs disagree with each other | `not-endpoint-independent` |
| Same-IP pair changed the mapping, second IP mapped the same | `not-endpoint-independent` (contradiction) |
| Same-IP pair changed the mapping, second IP mapped differently | `address-and-port-dependent` |
| Same-IP pair kept the mapping, second IP mapped the same | `endpoint-independent` |
| Same-IP pair kept the mapping, second IP mapped differently | `address-dependent` |
| No same-IP pair, second IP mapped the same | `endpoint-independent` |
| No same-IP pair, second IP mapped differently | `not-endpoint-independent` |
| Fewer than two servers, or one server IP only | `inconclusive` |

Contradictory observations never produce `endpoint-independent` or a specific
dependent label. A same-IP pair alone cannot distinguish address-dependent from
endpoint-independent mapping, so it stays `inconclusive`.

This describes mapping allocation only. It is **not** a reachability
prediction: filtering behavior, firewall policy and the peer's NAT still decide
whether a punch works. No candidate ordering or timeout depends on the label.
The runtime-facing classifier is retained for compatibility; the Round 13
profile below is the richer API.

### NAT behavior discovery (Round 13, ADR 0026)

`vecspear_connectivity::nat` adds `NatDiscoverer`, `NatDiscoveryConfig` and a
typed `NatProfile`:

- Mapping is classified from several binding observations. A behavior is
  claimed only when the observations distinguish it; contradictory evidence
  (for example a NAT pool) stays inconclusive.
- Filtering needs a server that advertises `OTHER-ADDRESS` and honors
  `CHANGE-REQUEST`. A server that ignores the request is
  `Unsupported(change-request)`. If every change test times out, the result is
  `Inconclusive(change-request-unverified)`: a silent server and
  address-and-port-dependent filtering look identical, so no filtering label is
  invented. This is deliberately more conservative than RFC 5780.
- Results are `Known`, `Unknown`, `Inconclusive`, `Unsupported` or
  `Failed(NatProbeFailure)`; failures distinguish timeout, I/O, malformed
  response, wrong source and address-family mismatch.
- Bounds: at most 8 configured servers, 16 logical tests, 3 attempts per test,
  a minimum request interval, a 10 s maximum timeout and a TTL cache of at most
  8 profiles. Dropping the future is cancellation-safe.
- `MESSAGE-INTEGRITY` is reported as present-unverified. VecSpear has no STUN
  credentials and does not implement HMAC-SHA1.
- No port prediction, no aggressive probing and no change to punch behavior.

A profile is point-in-time evidence. Filtering can change, the peer's NAT is
unknown, and a firewall can still drop traffic. Nothing in the profile
guarantees that a future connection succeeds.

What it can report:

- whether observed mappings were reused across the servers that answered;
- whether the mapping depended on destination IP or IP+port, when the
  observations distinguish those;
- filtering behavior, only when the server supports `CHANGE-REQUEST` and
  `OTHER-ADDRESS`;
- server capability gaps and typed probe failures;
- whether a mapping stayed stable during an explicitly enabled, bounded
  lifetime window.

What it cannot do:

- predict the next external port or mapping;
- know the peer's NAT, its filtering, or a firewall's policy;
- verify `MESSAGE-INTEGRITY` without credentials;
- prove that hole punching will succeed;
- represent a carrier CGNAT from one local host.

`Node::discover_nat_profile` runs discovery on a fresh ephemeral socket without
touching the node's punch socket and records the result in the node's
connectivity snapshot.

## 4. Hole punching

Both peers know each other's signed tickets, so both can act symmetrically:

```text
cookie = SHA-256("VecSpear punch cookie v1" ||
         for each ticket in ascending (nonce, device_id) order:
           device_id || nonce)[..16]

inv = fresh 8-byte CSPRNG invocation id, seq = 1, 2, ...
repeat until completed or deadline:
    send probe(inv, seq) to every normalized peer candidate
    wait up to probe_interval for a datagram:
        valid probe -> count it, remember source,
                        ack(own inv, echo probe inv + seq)
        valid ack    -> if it echoes our inv and a sent seq and we have no
                        winner yet: select its source, send DONE(peer inv,
                        acked seq), retransmit each interval
        valid DONE   -> if it targets our inv, echoes a seq we acked and comes
                        from a source that probed us: send DONE_ACK, success
        valid DONE_ACK matching the winner -> success
```

Completion is an explicit, invocation-bound state transition (ADR 0014), not
an ack count. A duplicated ack is idempotent; a delayed or queued packet from a
previous invocation fails the invocation check. `DONE` proves both directions
even when this side never saw an ack: the echoed sequence proves our ack
reached the peer, and `DONE` itself proves the reverse path. `DONE_ACK` only
lets the sender leave its drain early.

The drain is bounded: three probe intervals after the first ack, or the punch
deadline. `DONE` is retransmitted at the probe interval inside that window. A
lost `DONE` or `DONE_ACK` therefore costs at most the drain, never a false
completion. On loopback with 20 ms and 100 ms probe intervals, clean punches
complete with both sides succeeding 20/20 at P50 0.84 ms and 0.83 ms; dropping
every ack in one direction still gives 20/20. Permanent one-way loss ends in a
typed `TimedOut` with counters. Lowering `PunchConfig::probe_interval`
shortens probing and the drain.

- Fixed 45-byte V2 packets: magic + cookie + kind + sender invocation + peer
  invocation + sequence.
- Bounded by `PunchConfig { timeout, probe_interval, max_probes_per_candidate }`,
  with the probe budget enforced per candidate.
- Targets are normalized before probing: duplicate addresses are dropped; port
  zero, unspecified, multicast and limited broadcast are dropped; loopback is
  kept (tests and same-host demos); IPv6 link-local is kept by the punch
  (usable only with a scope id), but tickets still reject it.
- Probes go to every candidate each round in ticket priority order. The first
  valid ack wins, so a dead candidate cannot block a live one.
- A send error for one candidate (for example an IPv6 target on an IPv4-only
  socket) is counted and ignored. Transient errors are retried to the deadline;
  the punch returns `PunchError::Io` only for a non-transient socket error when
  nothing was sendable in that round.
- ICMP port-unreachable resets/refusals are ignored (and paced by the probe
  interval) so other candidates can still succeed.
- Queued datagrams are drained after each timed receive, bounded to 64 per
  round and stopped at the deadline, so an ack cannot be starved behind a queue
  of probes.
- Ack sends are non-blocking: a full send buffer drops the ack and counts a send
  error; the peer retries probes.
- The **observed source address** of the successful exchange is used for QUIC,
  because NAT mappings may differ from the advertised candidate.
- The socket is then handed to `quinn` unchanged, preserving the mapping.

The punch state machine is tested through loopback sockets, including a relay
that drops one in three datagrams and adds a deterministic 2 ms delay (called
"jitter" in older text), a queued-datagram drain test, a dead-candidate test,
and deterministic asymmetric-loss, delayed-packet, duplicate-ack and
one-sided-completion tests. Those tests prove resilience on a local path only;
they are not NAT evidence. The invocation-bound `DONE`/`DONE_ACK` handshake
removes the duplicated/stale-ack false exit and recovers one-sided ack loss,
but permanent one-way loss can still strand one side until a typed timeout,
and a lost `DONE_ACK` costs up to the three-interval drain; QUIC
authentication remains the gate. See `docs/proposals/punch-protocol-v2.md` and
ADR 0014.

Authenticated Punch V3 (ADR 0019) is opt-in with `PunchWire::V3` on both
peers. Its datagrams are fixed 109 bytes: the same fields under `VSPUNCH3` plus
a 64-byte Ed25519 signature over a domain-separated transcript. The peer public
key comes from the verified ticket that produced the cookie. Length, magic,
cookie, kind, field, reflection and kind-specific state checks run before the
signature check, and a bounded 32-verification budget per probe interval limits
flood cost. V2 is the default and unchanged; a mixed pair times out with no
fallback.

This is coordinate-and-connect, not relay. No third party carries application
payload; STUN servers and punch counterparts see address metadata only.

## 5. Multi-peer manager, IPv6-first planning and adaptive cadence (Round 14)

`vecspear_runtime::PeerManager` owns one shared `NodeIdentity` and a bounded
registry of peers. Each peer has at most one connection task and one session
actor. Retries loop inside the bounded task; they never spawn a task per retry.

- Limits: at most 32 registered peers, 8 concurrent network attempts, 5 attempt
  rounds per peer, 30 s attempt timeout, 5 s retry backoff, 32 queued commands
  per peer and 1 MiB payload. Defaults are lower (8 peers, 4 attempts, 5 s).
- Lifecycle: `Registered`, `Connecting`, `Connected`, `Reconnecting`, `Failed`,
  `Cancelled`, `Closed`, `Removed`.
- Each attempt creates one `Node` and one UDP socket. A bounded ticket channel
  lets the application deliver the attempt's local ticket out of band.
- A failure, timeout or cancellation is per peer. The attempt permit and the
  socket are dropped; other peers keep running.
- The session actor serializes `&mut PeerSession` access over a bounded
  `mpsc` channel. No mutex is held across an await.

### IPv6-first family plan

`strategy::plan_families` returns at most two families:

- only IPv6 candidates -> IPv6;
- only IPv4 candidates -> IPv4;
- both -> IPv6 first with IPv4 fallback by default;
- an observed IPv6 failure history (at least four attempts, zero successes,
  and IPv4 successes) can put IPv4 first.

The IPv6 attempt uses a shorter bounded timeout (`ipv6_attempt_timeout`,
default 1.5 s) before IPv4. A failed IPv6 bind, punch or connection does not
prevent the IPv4 attempt. IPv6 is not claimed to be always superior or
reachable, and there is no relay fallback.

### Adaptive cadence and ordering

`strategy::decide` is a pure function over a NAT profile with its age, punch
history and candidate families:

| Evidence | Effect |
| --- | --- |
| Absent, stale, inconclusive, unsupported or failed profile | Round 12 defaults: 100 ms interval, 50 probes |
| Fresh permissive profile (endpoint-independent mapping or filtering) | interval at the floor (25 ms) |
| Fresh restrictive profile (address-and-port-dependent mapping or filtering) | interval at the ceiling (500 ms), probes at the floor (5) |
| Low punch success (< 250/1000 after 4 attempts) | interval +50 ms, probes -5, clamped |
| High punch success (>= 750/1000 after 4 attempts) | interval -25 ms, clamped |

A profile never authorizes a peer, bypasses ticket or QUIC authentication, or
admits a candidate. It only changes timing and family order. Defaults apply
when evidence is weak or contradictory.

### Candidate-pair racing (Round 15)

`PeerManagerConfig::race_families` (off by default) races family lanes for dial
attempts:

- Each planned family gets one lane; extra lanes (up to `max_race_lanes`, max 4)
  go to the preferred family.
- Each lane owns one bounded `Node`, UDP socket and ticket, all sharing one
  `NodeIdentity`.
- `Node::connect_lane` gives each lane a subset of the same validated punch
  target list (`targets[lane::lanes]`). A lane cannot add an unadvertised
  address.
- Lanes run in a `JoinSet`. The first authenticated session wins; the rest are
  aborted and their sockets and permits are dropped. Already-authenticated
  losers are closed.
- A per-peer generation counter is bumped by start and stop. A stale lane
  cannot adopt a session or overwrite a newer one.
- Concurrent replay-cache begins are bounded by its `max_in_flight` (default
  4). Only one session is adopted.
- Punch V2/V3 wire formats and completion evidence are unchanged. Racing is
  dial-only in this round.

Release measurement on this host with a dead IPv6 candidate and a live IPv4
peer (5 samples): sequential p50 318.3 ms / p95 323.1 ms; racing p50 8.1 ms /
p95 18.2 ms. This proves the loopback mechanism, not NAT traversal improvement.

### Coordinated bidirectional racing (Round 16)

`RaceTicket { lane, ticket }` carries a lane index. With
`race_tickets`/`peer_race_tickets` configured on both sides and
`race_families` enabled:

1. Each side binds its planned family lanes and publishes lane-tagged tickets.
2. Each side collects the peer's tickets and pairs by lane index, not arrival
   order. A missing lane fails that lane only.
3. Accept lanes call `accept` on the paired dial ticket; dial lanes call
   `connect` on the paired accept ticket.
4. The dial side is the arbiter. The first authenticated dial session sends
   `VecSpear race selection v1` plus its lane byte, then is adopted.
5. Accept lanes authenticate independently and read for that selection with a
   bounded timeout. The selected session is adopted; the rest are closed.
6. `establish_session` accepts only the current generation and a racing state.
   A stale lane is closed and recorded.

Replay boundary: a lane's ticket is consumed when that lane authenticates, not
when the race adopts a winner. Concurrent begins are bounded by the replay
cache's `max_in_flight` (default 4). A losing authenticated lane leaves its
entry committed, which is conservative: the ticket cannot be reused. Exactly
one session is adopted.

### Bounded pair scheduling (Round 16)

`vecspear_connectivity::schedule::PairScheduler` keeps at most 32 targets with a
10-minute TTL and a 30-second failure cooldown. Successes promote a target,
repeated recent failures demote it, and stale entries return to neutral.
`NodeConfig::pair_scheduler` orders already validated targets; it can never add
an address or bypass ticket checks. Snapshots expose only tracked/promoted/
demoted counts.

The model test shows the ordering effect. Ordering alone does not change how
often each target is probed: the punch still probes every target in a round.

### Per-ACK attempt scheduling (Round 17)

`PairScheduler::begin_attempt` adds a bounded view used *inside* one punch:
at most 16 targets, 512 evidence updates, and the existing per-target probe cap.
It consumes real ACK, valid-probe and unanswered-round evidence. Targets that
heard us get up to four extra probes per round; silent targets drop to a
two-probe tail after three unanswered rounds instead of being blacklisted. ACKs
are also recorded as successes in the long-lived scheduler. It only reorders
already validated targets and never authenticates a peer; the invocation-bound
completion handshake is unchanged (ADR 0034).

`punch_with_scheduler` is the V2 entry point. `NodeConfig::per_ack_punch`
(default on) selects it when a pair scheduler is configured. Punch V3 keeps its
wire format and static ordering in Round 17.

Loopback benchmark with a delayed-ACK responder, 30 trials per strategy: static
15.0 probes on average, Round 16 ordering 15.0, per-ACK 11.0. Median punch time
was about 156 ms, 156 ms and 93 ms. All 30 trials succeeded. This is a loopback
model, not NAT evidence. In the full runtime benchmark (punch + QUIC +
authentication) the live path answered the first probe, so all strategies used
3 probes and no per-ACK improvement is claimed there.

### Session recovery (Round 17)

`PeerManager` distinguishes transient from terminal session ends. Transport
timeout, transport loss and a failed path migration enter
`PeerState::Recovering { attempt }` with bounded exponential backoff (at most
five attempts, ADR 0033). Explicit peer closes, local closes, cancellation,
removal, shutdown, revocation and identity supersession are terminal.

Path events are supplied by the caller (`PeerManager::note_path_event`); the
runtime does not watch OS interfaces. On the QUIC initiator side a local address
change first attempts a validated direct migration and reports `Migrated` only
after a peer frame arrives on the new path. The accept side cannot rebind and
moves to recovery. `NetworkLost` suspends the path for a bounded grace period.
Every recovery attempt checks the peer generation, so a stale task cannot
replace a newer session. Identity is preserved and `send_with_id` lets a caller
reuse a stable message id across a retry; an interrupted send stays ambiguous
until acknowledged.

Recovery reconnects need a current peer ticket. The manager does not invent one
after a peer rebinds to a new address; discovery or caller ticket refresh is
still required.

### Linux network lab (Round 16)

The matrix was executed on Linux through WSL2 (Ubuntu 26.04, kernel 6.18.26.1)
inside network namespaces, because this WSL instance's root-namespace loopback
was broken. VecSpear sessions connected through public IPv4/IPv6, LAN,
restricted NAT, symmetric-NAT-like masquerade, nested NAT, UDP filtering, loss,
reordering and high latency. All-inbound UDP blocking failed with a typed punch
timeout. Address renumbering and one second of temporary filtering broke a long
exchange; there is no automatic recovery. Round 17 adds recovery to the manager
and repeated renumber/filter scenarios to the manifest, but the two-peers lab
binary still has no reconnect loop, so those scenarios remain a documented gap.

This is Linux namespace simulation. It is not carrier CGNAT and not real-device
field evidence. Details: `docs/linux-lab.md`.

### Shared UDP socket

One Quinn endpoint can carry several direct connections on one UDP socket;
`vecspear-transport/tests/shared_endpoint.rs` proves four authenticated
connections per endpoint. Full shared-socket punching is deferred: punch needs
exclusive socket ownership, `Node` hands the socket to QUIC immediately, and an
endpoint-wide path rebind would affect every connection. Round 17's Quinn
source review confirmed that `Endpoint::rebind` updates all active connections
and can lose those that cannot use the new address; Quinn also supports
per-connection peer-address migration on the server side. Neither enables
multiplexed punching. The manager keeps one socket per concurrent attempt. See
ADR 0029.

## 6. QUIC handoff

`QuicTransport::new(std::net::UdpSocket, ...)` uses `quinn::Endpoint::new`, which
accepts a pre-bound standard UDP socket. The same socket is used for STUN,
punching and QUIC. If the punch succeeds but QUIC fails, the error is returned;
no other path is attempted.

## 7. Diagnostics and failure modes

| Situation | Result |
| --- | --- |
| No valid candidate | `NodeError::NoCandidates { diagnostics }` |
| STUN unreachable | diagnostic; ticket may still have host candidates |
| Punch gets no ack | `PunchError::TimedOut { probes_sent, probes_received, acks_received, send_errors }` |
| QUIC handshake fails | `TransportError::Connection/ConnectTimeout/HandshakeTimeout` |
| Accept examined too many connections | `TransportError::ConnectionAttemptLimit { limit }` |
| Replay policy rejects ticket | `NodeError::Replay(ReplayError::...)` |
| Peer identity mismatch | `SessionError::PeerMismatch` |
| Peer is self | `SessionError::SelfConnection` |
| Ticket expired/forged | `TicketError::Expired` / `TicketError::Identity` |

`Node` exposes the STUN-derived mapping behavior (`Node::mapping_behavior`,
emitted as the `nat` JSON event). `PeerSession` exposes the actual selected
`local_addr` and `remote_addr`, plus punch statistics (`probes_sent`,
`probes_received`, `acks_received`, `send_errors`, elapsed). Accept resources
are bounded by `TransportConfig::max_pending_incoming` and
`max_accept_attempts`.

Round 13 adds bounded observability through `ConnectivityMetrics`:
`Node::bind_with_metrics`, `Node::connectivity_snapshot` and
`PeerSession::connectivity_snapshot`. It records STUN durations, NAT discovery
results, candidate counts, punch attempts/durations, connection results,
failure classes, selected transport/family, recovery outcomes and probe
packet/byte counters. Events hold no address or payload; snapshots are
local-only and can be encoded as CBOR. Percentiles describe the retained sample
window, and probe bytes are a lower bound that excludes QUIC.

## 8. Test matrix status

| Network class | Status | Evidence |
| --- | --- | --- |
| Same host loopback IPv4 | PASS | runtime, two-process, platform_udp and punch_paths tests |
| Same host loopback IPv6 (`::1`) | PASS | runtime test, platform_udp when available, manual two-process run |
| NAT behavior discovery (mock STUN, loopback) | PASS (mechanism only) | `tests/nat.rs`: mapping, filtering, unsupported, inconclusive, timeout, malformed, wrong source, retries, rate limit, cache, cancellation, IPv6 |
| Connectivity observability | PASS | connectivity unit tests: bounded ring, percentiles, conditional stats, failure classes, CBOR round-trip, no address fields |
| Multi-peer manager, shared identity | PASS (loopback) | runtime `manager` tests: four concurrent sessions, independent failure, cancellation, removal, reconnect, shutdown |
| Candidate-pair racing | PASS (loopback mechanism) | runtime tests: racing beats sequential with dead IPv6; lanes bounded; race events; release bench p50 8.1 ms vs 318.3 ms |
| Bidirectional racing | PASS (loopback; Linux netns) | manager tests: lane-tagged exchange, dial selection, accept adoption, one session, cancellation; replay counters bounded |
| Adaptive pair scheduling | PASS (unit/model) | scheduler promotion/demotion/TTL/cooldown/order tests; real lane outcomes recorded; no network-time improvement claimed |
| Shared UDP endpoint (QUIC layer) | PASS (transport only) | four authenticated connections on one endpoint per side; punching not included |
| IPv6-first plan with IPv4 fallback | PASS (mechanism only) | strategy unit tests and manager tests: IPv6 success, IPv6 timeout then IPv4, IPv6 bind failure then IPv4, bounded exhaustion |
| Address renumbering during a session | FAIL (typed, no recovery) | long exchange: `message_exchange`, connection lost after the address changed |
| Temporary one-second UDP filtering | TIMEOUT (no recovery) | long exchange did not recover within the 120 s harness limit |
| Adaptive cadence from NAT profile/metrics | PASS (unit/manager) | fresh profile changes applied interval and probe cap; metrics can flip family preference; no real-world benefit measured |
| Linux network simulation matrix | PASS (subset, WSL2 netns) | public IPv4/IPv6, LAN, NAT modes, filtering, loss, reordering and latency; details in `docs/linux-lab.md` |
| Socket rebind and path validation | PASS (mechanism only) | runtime `paths` tests: initiator rebind on loopback, ping/pong validation, typed failure; no interface change |
| Same LAN, IPv4 (same host, LAN interface address) | PASS (limited) | probe run 2026-12-22: direct `192.168.187.1:<port>` session, 90 ms; one device |
| Same LAN, IPv6 | NOT RUN | no confirmed IPv6 LAN address tested |
| Different networks, public IPv6 | NOT RUN | environment has one host |
| Home router IPv4 NAT | NOT RUN | cannot vary NAT from one machine |
| Double NAT | NOT RUN | not reproducible here |
| Mobile CGNAT | NOT RUN | not reproducible here |
| Symmetric NAT | NOT RUN | not reproducible here |
| UDP-restricted / TCP-restricted | NOT RUN | not reproducible here |
| Firewall-denied inbound | NOT RUN | not reproducible here |
| Wi-Fi <-> mobile change | NOT RUN | single machine |
| Sleep/wake/restart/disconnect | NOT RUN | Phase 6 impairment work |
| Multiple peers | PASS (loopback manager) / NOT RUN (multi-device) | four concurrent sessions under one identity in runtime `manager` tests |

Do not read this as a success rate: no NAT traversal was measured at all. The
loopback/LAN results only prove the QUIC + auth + framing path and the punch
state machine on a local network. Packet loss and delay were exercised only
through loopback UDP relays; they are not a network class.

### 8.1 Planned field-testing matrix

"Expected" is a hypothesis, not a claim. A typed failure is a valid result.
The per-attempt JSONL record is defined in `docs/testing.md` section 4 and
`docs/proposals/field-tooling.md`; sample gates are P50 >= 5, P95 >= 20,
P99 >= 100 successful attempts (ADR 0013).

| ID | Network class | Devices/OS | IP | NAT / firewall | Expected | Min attempts |
| --- | --- | --- | --- | --- | --- | --- |
| T0 | Same host loopback | 1 host | IPv4 | none | success | 10 |
| T1 | Same host loopback | 1 host | IPv6 `::1` | none | success if available | 5 |
| T2 | Same LAN | 2 devices, record OS pair | IPv4 | none | success | 10 |
| T3 | Same LAN | 2 devices | IPv6 global/ULA | none | success if firewall allows | 5 |
| T4 | Public IPv6 | 2 devices | IPv6 | no NAT | success if UDP allowed | 10 |
| T5 | Home NAT pair | 2 devices, 2 routers | IPv4 | EIM/EIF both | success expected | 20 |
| T6 | Home NAT pair | 2 devices | IPv4 | EIM + address-restricted | success possible | 20 |
| T7 | Home NAT pair | 2 devices | IPv4 | EIM + port-restricted | success possible | 20 |
| T8 | Home NAT pair | 2 devices | IPv4 | EIM vs symmetric | likely `punch_timeout` | 20 |
| T9 | Symmetric pair | 2 devices | IPv4 | APDM both | likely failure | 20 |
| T10 | Double NAT | 2 devices | IPv4 | two routers one side | record | 20 |
| T11 | CGNAT | 2 devices | IPv4 | CGNAT vs home NAT | often failure | 20 |
| T12 | CGNAT pair | 2 devices | IPv4 | CGNAT both | often failure | 20 |
| T13 | UDP-restricted | 2 devices | IPv4 | UDP blocked/proxied | typed failure | 10 |
| T14 | Inbound denied | 2 devices | IPv4 | firewall drops inbound | record | 10 |
| T15 | Wi-Fi <-> mobile change | 2 devices | IPv4 | network change | Phase 6; expect typed failure (no migration/reconnect yet) | future |
| T16 | Sleep/wake/restart/disconnect | 2 devices | IPv4 | - | Phase 6 | future |
| T17 | Multiple peers | 3+ devices | IPv4 | - | Phase 3 | future |

Each cell records: network class, role, device/OS, IP family, NAT/firewall
classification tool and result, attempts, successes, failure kinds, P50/P95/P99
or gate reason, and the raw JSONL. Never pool roles or network classes.

## 9. Next steps

1. Per-ACK pair adaptation is implemented for Punch V2 with a loopback
   comparison against static and Round 16 ordering (ADR 0034); V3 integration
   and real-network evidence remain open.
2. Typed session recovery is implemented in the manager (ADR 0033); the
   two-peers lab binary and a successful accept-side reconnect with refreshed
   tickets remain open.
3. Redesign path migration for a possible shared endpoint before implementing
   socket multiplexing; prove pinhole preservation on real NATs (ADR 0029).
4. Extend the Linux matrix to multi-peer races, repeat trials and confidence
   intervals; WSL2 namespace results are not carrier evidence.
5. Real-device LAN/NAT/CGNAT and Wi-Fi/mobile field testing remains blocked
   without a second device and carrier network.
6. Optional port mapping behind explicit consent; see ADR 0011 for the
   NAT-PMP/PCP/UPnP evaluation and consent rules (Phase D).
7. Multi-interface enumeration and multipath remain later phases (R7).
8. Extend the punch to IPv6 link-local candidates if scope ids are added to
   the ticket format.

The Round 16 manager coordinates bidirectional lanes on one identity and closes
all but one authenticated session. Parallel QUIC attempts inside one endpoint
and multipath remain future work (`docs/architecture.md` section 7).

## 10. Reproducible test procedures

The field procedures in 10.1-10.3 need two physical devices. No two-device run
has been executed in this environment; section 7 states which classes are
verified. A same-host run can rehearse every command and the report pipeline,
but it is never NAT evidence (ADR 0013).

Every procedure records the same core evidence (9.0). The class sections add
metadata and expectations; they never relax the core. Aggregate one network
class and device pair at a time (9.4), fill the report template (9.5), and state
what was not measured (9.6).

### 10.0 Prerequisites and common capture

#### Build and revision

- Same VecSpear source snapshot on both devices. This workspace is not a git
  repository: record how the revision was identified (SHA-256 of `Cargo.lock`
  plus a source archive, or the build artifact hash and date). Rust stable
  toolchain on both devices.
- `cargo build --release -p vecspear-example-two-peers` on each device.
  Binaries: `target/release/two-peers.exe` and `aggregate.exe` on Windows;
  `two-peers` and `aggregate` on Linux/macOS.
- Keep the exact binaries used for the run alongside the JSONL.

#### Interfaces and firewall

- Record per side: OS and version, device model, interface name, address and
  prefix, address family, default gateway, link type (Ethernet, Wi-Fi, mobile)
  and the firewall profile(s) in use. These are operator notes; the probe does
  not collect them.
- Allow the binary inbound UDP on the active profile (Private for LAN,
  Private/Public for a hotspot). Do not disable the firewall. Windows prompts
  on the first bind; accept it for the profiles in use.
- IPv6 runs need an IPv6 firewall rule too (Windows Defender Firewall,
  `ip6tables`, `pf`). Use a global or unique-local address; link-local is
  rejected until tickets carry a scope id.
- No router port forwarding for punch scenarios; it changes the network class.
  Record any exception.
- Find the address (Windows: `Get-NetIPAddress -AddressFamily IPv4` or
  `-AddressFamily IPv6`; Linux: `ip -brief -4 addr` / `ip -brief -6 addr`;
  macOS: `ifconfig`).

#### Metadata recorded before the run

Fill `examples/two-peers/field-report-template.md`:

- Network class (`--network-class`), who classified it, and the evidence
  (router page, traceroute hop, carrier statement). The class is
  operator-supplied; the tool cannot verify it.
- Router or carrier and APN, WAN address type (public, private/double NAT,
  CGNAT, unknown), and the NAT mapping and filtering classification tool and
  version (or `unknown`). Mapping and filtering are separate properties.
- Device model, OS version, and the `--device` / `--os` labels (no personal
  data).
- Firewall profile(s), extra security software, and STUN servers.
- Both devices' clocks roughly in sync. Tickets expire after 10 minutes by
  default.

#### Ticket exchange and output

- Tickets expire after 10 minutes by default. Exchange them promptly.
- `--dir` is for same-host or shared-filesystem ticket exchange. Use a fresh
  empty directory per run: a stale ticket from an earlier run can be picked up.
- Two physical devices use `--peer-ticket-stdin` (or `--peer-ticket`), one
  attempt per invocation: `--attempts > 1` requires `--dir`, and a ticket is
  single-use. With `--dir`, attempt N exchanges `<role>-N.ticket`.
- Start the listener first. Paste the peer ticket into the listener, then into
  the dialer, and record the order. Both sides print `TICKET <text>`.
- Always write JSONL with `--json-out <file>`; add `--json` only if JSON on
  stdout is also wanted (without it, stdout stays human-readable and the
  `TICKET` line is easy to copy).
- `--messages` must be at least 1.
- One directory per network class and device pair (`runs\lan-ipv4`,
  `runs\lan-ipv6`, `runs\home-nat`, `runs\cgnat`); never pool classes, device
  pairs or roles.

#### Attempt IDs and JSONL diagnostics

Every attempt emits one `attempt` record with `attempt_id` = `<role>-<attempt>`
(`dial-0`, `listen-0`, `listen-1`, ...). The ID is unique only within one JSONL
file: both devices have a `listen-0`. In the report and the aggregate file
list, key an attempt by file name plus `attempt_id`.

Events (`schema` = `vecspear.netprobe/1`): `start`, `diagnostic`, `nat`,
`ticket`, `sent`, `received`, `attempt`, `summary`. Fields used by these
procedures:

| Event | Fields |
| --- | --- |
| `start` | `role`, `mode`, `network_class`, `device`, `os`, `bind`, `advertise`, `stun_servers`, `attempts`, `messages_per_attempt`, `wait_secs`, `deadlines_secs` (`ticket_wait`, `punch`, `connect`, `handshake`, `stun_per_server`), `tool_version`, `punch_protocol` (`v2`), `punch_packet_bytes` (45), `phase_names` |
| `diagnostic` | `message` (for example a STUN name that did not resolve and was skipped); `attempt` after bind |
| `nat` | `role`, `attempt`, `mapping_behavior`, `note` (mapping allocation only; not a reachability prediction) |
| `ticket` | `role`, `attempt`, `device_id`, `local_addr`, `own_candidates` (kind, addr, priority), `ticket` |
| `attempt` | Common: `attempt_id`, `network_class`, `outcome`, `connection_status`, `punch_status`, `messages_status`, `peer_id`, `peer_candidates`, `phases`. Success adds `local_addr`/`remote_addr`/`selected_remote`, `session_id`, `punch`, `timings_ms`, `messages`. Failure adds `stage`, `failure_kind`, `failure`, `explanation`, `total_ms`, and punch counters when the punch timed out. |
| `summary` | `attempts`, `successes`, `failures`, `success_rate`, `success_rate_basis`, `latency_samples`, `p50_total_ms`/`p95_total_ms`, `percentile_method`, `percentiles_reliable`, `failure_kinds`, `replay` |

`phases` has six entries in pipeline order: `discovery`, `stun`, `punch`,
`quic`, `auth`, `messages`, each with a `status` and phase-specific evidence.
Use them to read a result, not the final outcome alone:
`discovery` carries `host_candidates` and `server_reflexive_candidates`;
`stun` carries `servers_configured`, `observations` and `failures` (status
`not_configured`, `failed`, `partial` or `succeeded`); `punch` carries
`protocol`, `packet_bytes`, `completion_evidence` and, on failure,
`deadline_secs` and `failure_kind`; `quic` and `auth` carry `elapsed_ms` on
success and `deadline_secs`/`failure_kind` on failure; `messages` carries
`sent`/`received` or the failure detail.

`timings_ms` on success: `ticket_verify`, `punch`, `quic`, `auth`, `total`.
`total` is wall-clock from ticket verification to an established session. On a
failure before a session, `total_ms` starts after ticket verification, so it is
not comparable with the success `total`.

#### Typed failure classification

Read `stage`, `failure_kind`, `punch_status`, `phases` and `explanation`
together. A typed failure is a valid documented result; there is no relay
fallback. The mapping below is the probe's classification:

| Stage | `failure_kind` | `punch_status` | Meaning |
| --- | --- | --- | --- |
| ticket | `ticket_encode`, `ticket_exchange`, `ticket_invalid`, `ticket_expired`, `replay_rejected`, `self_connection`, `config` | `not_attempted` | Failed before probing (setup, exchange, policy). |
| punch | `no_candidates` | `not_attempted` | No usable local candidate; `phases.discovery.status=failed`. |
| punch | `punch_timeout`, `punch_error` | `failed` | No completed punch before the deadline, or a socket error. |
| quic | `quic_connect_timeout`, `quic_connection_error`, `transport_error` | `succeeded` (inferred) | Punch completed; QUIC did not connect. |
| auth | `auth_timeout`, `auth_error`, `peer_identity_mismatch`, `session_error` | `succeeded` (inferred) | QUIC connected; VecSpear authentication failed. |
| message | `message_exchange` | `succeeded` (inferred) | Session authenticated; the bidirectional exchange did not complete. |

`punch_status=succeeded` after the punch stage is inferred from the strict
punch -> QUIC -> auth -> message order, not from a separate punch counter.
Check `phases.punch` and the `punch` counters when the distinction matters.
`punch_status=unknown` means the record cannot say (an unclassified error, not
a setup or punch failure).

#### Deadlines

Recorded in `start.deadlines_secs`; fix them before the sample and keep them
constant:

| Flag | Covers | Default |
| --- | --- | --- |
| `--wait-secs` | peer-ticket wait (stdin or directory) | 30 |
| `--punch-secs` | hole punch | 15 |
| `--connect-secs` | QUIC connect/accept | 10 |
| `--handshake-secs` | VecSpear authentication | 10 |

`--punch-secs`, `--connect-secs` and `--handshake-secs` must be at least 1.
`--wait-secs 0` is accepted but makes the ticket wait immediate; use a positive
value. STUN has a fixed 3 s per server. Changing a deadline after seeing
failures starts a new sample; do not tune deadlines mid-sample.

#### Sample plan and confidence intervals

- One attempt is one invocation pair: both sides run once and each writes one
  JSONL file. Because a ticket is single-use, two-device runs are one attempt
  per invocation.
- Decide the planned n before the run. Do not replace failures, retry an
  attempt into the sample, or stop early because the first results look good.
  If you stop early, report the actual n and that it is below plan.
- Aggregate warns below 10 attempts ("a rate would be anecdotal") and below 5
  successes ("no conclusion"). 10 attempts per (class, role) is the floor for
  showing a rate; 20 per role before quoting one.
- ADR 0013 percentile gates are over successful samples per (class, role)
  group: P50 needs 5, P95 needs 20, P99 needs 100. Below a gate the aggregate
  prints `n/a` with a reason. A rate and a percentile are different claims.
- `conclusion_allowed` needs 5 **complete** successes, not 5 punch successes.
- Best case (every attempt succeeds): 10 attempts per role clears P50, 20
  clears P95, 100 clears P99. Failures raise the attempts needed.
- Report `k/n = rate (Wilson 95% CI low..high)` from `aggregate`, never a bare
  percentage. The interval is the Wilson score interval with `z = 1.96`; the
  formula and reference values are in `docs/proposals/field-validation-round3.md`
  section 4.
- Split roles across the sample (role reversal) and report each role
  separately. `aggregate` groups by `(network_class, role)`.
- Use one aggregate input set per network class and device pair. Files from a
  different device pair in the same class would pool into the same role group.
- If an attempt is invalid for a protocol reason (wrong command, wrong class,
  a run that never exchanged tickets), keep the files in
  `runs/invalid-<reason>/`, exclude them from the aggregate, and say why in the
  report. Never delete a record or silently drop it.

#### Cleanup after every run

- Confirm both processes exited and record each exit code. Exit code 1 can be a
  valid typed failure (for example all attempts failed) or a setup error; read
  the JSONL, not the code alone.
- Archive the raw JSONL, the aggregate text and JSON, the exit codes and the
  exact commands per class and date.
- Remove firewall rules that were added only for the run, or record that they
  were kept and for which profile. Firewall exceptions are security-relevant.
- Restore any router setting; no port forwarding should remain. Turn mobile
  data or the hotspot off if used.
- Tickets are bearer pairing material until they expire (10 minutes). Do not
  publish raw JSONL before that; delete stale ticket files and run directories
  after archiving.
- Note anything anomalous (STUN failures, firewall prompts, clock skew, doze or
  screen lock, Wi-Fi roaming).

#### Related documents

- Full Windows PowerShell, Linux and macOS command examples:
  `docs/proposals/field-tooling.md` section 4.
- Round-2 LAN, home-NAT and CGNAT procedures and the failure-kind table:
  `docs/proposals/field-validation-round2.md`.
- Round-3 result classification, aggregate fields and Wilson reference values:
  `docs/proposals/field-validation-round3.md`.
- Round-4 procedure summary, operator checklist and not-measured list:
  `docs/proposals/field-validation-round4.md`.

### 10.1 Two-device LAN

Both devices are on the same link and no NAT sits between them. Use a wired
link or a Wi-Fi AP with client isolation off; isolation drops peer traffic and
turns the run into a firewall-denied case. Record the link type.

#### 9.1.1 LAN IPv4

Environment metadata:

- Interface, IPv4 address/prefix, gateway, link type, firewall profile.
- NAT or firewall between the devices: none expected. Record `none` or the
  exception (AP client isolation, a guest network, a router firewall).
- STUN: optional. Without `--stun`, `phases.stun.status=not_configured`; with
  STUN, record `observations`, `failures` and the `nat` mapping label. Do not
  infer a NAT that is not in the path.
- Candidate families: host IPv4 (the advertised LAN address); server-reflexive
  only when STUN is passed.

Device A (listener):

```powershell
.\target\release\two-peers.exe --role listen --bind 0.0.0.0:0 `
  --advertise <A_LAN_IP> --peer-ticket-stdin `
  --network-class lan --device "<A label>" --os "<A OS>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out a-lan-ipv4-01.jsonl
```

Device B (dialer):

```powershell
.\target\release\two-peers.exe --role dial --bind 0.0.0.0:0 `
  --advertise <B_LAN_IP> --peer-ticket-stdin `
  --network-class lan --device "<B label>" --os "<B OS>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out b-lan-ipv4-01.jsonl
```

1. Start A (listener), then B (dialer). Copy B's `TICKET` line (or the
   `ticket` value from B's `ticket` event) and paste it into A's stdin; then
   paste A's ticket into B's stdin. The listener is waiting before the dialer
   connects.
2. Expected per side: exit 0; `attempt.outcome=success`;
   `connection_status=direct_established`; `punch_status=succeeded`;
   `messages_status=complete`; `phases` all succeeded; `messages.sent` =
   `messages.received` = `--messages`; `punch.probes_sent` at least 1 and
   `punch.completion_evidence` recorded (it should not be `none` on a success);
   `session_id` equal across the two files; `selected_remote` is the peer's
   observed source address.
3. A failure is classified, not hidden: `punch_timeout` points at the firewall
   or AP isolation; `quic_connect_timeout` is a punch-only result;
   `auth_timeout` or `peer_identity_mismatch` is post-QUIC.
4. Repeat with distinct file names. Swap roles across runs (A listens in half,
   A dials in half) and keep the role groups separate.

Sample plan (per role): 10 attempts minimum, 20 before quoting a rate, 100 for
P99. P50 clears at 5 successes, P95 at 20, P99 at 100.

Cleanup: as in 9.0. Remove a temporary firewall allowance if one was added.

Explicitly NOT measured by this procedure: IPv6 (9.1.2), any NAT traversal,
packet loss and jitter, Wi-Fi versus Ethernet behavior, firewall-denied
behavior, throughput, multi-peer, sleep/wake or network migration.

#### 9.1.2 LAN IPv6 (global or ULA)

Environment metadata:

- Interface, IPv6 address/prefix, prefix type (global or ULA), gateway, link
  type, IPv6 firewall profile. Both devices must have a usable global or ULA
  address; if only link-local is available, the run is **not run** (the ticket
  policy rejects link-local until scope ids are supported).
- NAT class: none expected. Record any router/firewall between the devices.
- STUN: optional; record `observations` and `failures` when used.
- Candidate families: host IPv6; server-reflexive only when STUN is passed.
  Record the family, not just "LAN".

Commands: as 9.1.1 with `--bind "[::]:0" --advertise <IPv6 address>` on both
sides and an IPv6 inbound UDP rule for the binary. File names
`<side>-lan-ipv6-<run>.jsonl`.

Roles, reversal, deadlines, per-attempt classification, sample plan, cleanup
and the gate rules are the same as 9.1.1. Record `start.bind` (`[::]:0`) and
`start.advertise` (the IPv6 address).

Explicitly NOT measured: IPv4 (9.1.1), link-local IPv6, NAT64/464XLAT, any NAT
traversal, packet loss and jitter, firewall-denied behavior, throughput,
multi-peer, sleep/wake or migration.

### 10.2 Home NAT (two independent NATs)

Each device is behind its own router on a different network. If both devices
share a LAN path, the run is not an independent-NAT test: record it and do not
label it home NAT.

Environment metadata per side:

- Router model and firmware, WAN address type (public, private/double NAT,
  CGNAT, unknown), and the NAT mapping and filtering classification tool and
  version (or `unknown`). A router page alone is weak evidence; say what was
  used.
- Interface, address/prefix, gateway, link type, firewall profile.
- STUN servers. Use at least two servers on different IP addresses when the
  network allows: the mapping label needs two server IPs (ADR 0010). With one
  server, `mapping_behavior=inconclusive` is expected.
- Candidate families from `ticket.own_candidates` and `peer_candidates`: host
  (often the LAN address) and server-reflexive. Record both.

Both sides:

```powershell
.\target\release\two-peers.exe --role <dial|listen> --bind 0.0.0.0:0 `
  --stun stun.l.google.com:19302 --stun <second-stun-host:port> `
  --peer-ticket-stdin `
  --network-class home-nat --device "<label>" --os "<OS>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out <side>-home-nat-01.jsonl
```

Do not pass `--advertise`: the STUN-observed address is the server-reflexive
candidate, and host candidates may still be present. Exchange tickets as in
9.0 (listener first, then dialer), one attempt per invocation. Deadlines: as in
9.0; record `start.deadlines_secs` and keep them constant across the sample.

Per attempt:

1. Record `phases.stun` (`servers_configured`, `observations`, `failures`) and
   `nat.mapping_behavior` per side. Separately classify NAT mapping and
   filtering with a named tool and version, or router documentation. The
   VecSpear label is not a NAT type; record `unknown` rather than guessing.
2. Read `punch_status`, then `connection_status`, then `messages_status`, and
   the matching `phases` entries. A punch-only success is not a connection
   success; a connection with an incomplete exchange is not an end-to-end
   success.
3. Classify the failure with the table in 9.0. Expected kinds include
   `punch_timeout` (most common), `quic_connect_timeout` after a punch,
   `auth_timeout`, and `peer_identity_mismatch`. A failure is a valid
   documented result.

Roles and sample: swap roles across runs (half each) and keep the role groups
separate. Per role: 10 attempts minimum, 20 before quoting a rate, 40 for a
realistic shot at P95 (20 successes). Report the Wilson interval from
`aggregate`.

Cleanup: as in 9.0. No port forwarding should have been added; remove any
temporary rule.

Explicitly NOT measured: NAT type beyond the named external classification,
filtering behavior unless the external tool measured it, packet loss and
jitter, IPv6 if only IPv4 ran, CGNAT if it is not in the path, port mapping
(not used), relay, throughput, multi-peer, sleep/wake or migration.

### 10.3 Mobile CGNAT

One device is on mobile data or a phone hotspot; the other is on Wi-Fi (or both
are mobile, explicitly labeled a CGNAT pair). Mobile data and a phone hotspot
can have different NAT behavior: keep them in separate directories and never
pool them.

Environment metadata per side:

- Carrier, APN, phone/device model and OS, link type (mobile data, hotspot,
  Wi-Fi), interface, address family and address/prefix, firewall profile.
- CGNAT evidence: carrier statement, traceroute showing a private hop, or a
  router page. Who classified it, and how. `--network-class cgnat` is
  operator-supplied and not machine-verified.
- NAT mapping/filtering tool and version (or `unknown`). CGNAT is frequently
  symmetric; record what was actually measured.
- STUN servers and `phases.stun` observations. Candidate families: host and
  server-reflexive, split by family.

Commands: as 9.2 with `--network-class cgnat` and distinct file names
(`<side>-cgnat-01.jsonl`). Exchange tickets as in 9.0.

Expectations: `punch_timeout` is a common and valid result. A punch success
followed by a QUIC or auth failure is still only a punch success. Do not
attribute an IPv6 success to IPv4 CGNAT: run one address family per sample and
label it. If the phone has global IPv6, an IPv6 run is a separate sample, and
only if the other device can use IPv6.

Roles and sample: swap roles across runs. Per role: 10 attempts minimum, 20
before quoting a rate, more for P95/P99. If the probe runs on the phone, keep
the screen awake (doze or screen lock can suspend it) and record it; if the
phone is only a hotspot, keep the hotspot powered. Fix the deadlines before the
sample; mobile latency is not a reason to tune them after failures.

Cleanup: as in 9.0. Turn off mobile data or the hotspot; archive the JSONL.

Explicitly NOT measured: carrier NAT internals, mapping/filtering when the
carrier hides it, IPv6 when only IPv4 ran (and the reverse), radio behavior,
packet loss and jitter, throughput, battery/doze behavior beyond the note,
relay, multi-peer, sleep/wake or migration.

### 10.4 Aggregating collected JSONL

Use the `aggregate` binary. It groups attempts by `(network_class, role)` so
listen and dial are never pooled, and it gates percentiles: P50 needs 5
samples, P95 needs 20, P99 needs 100. It counts malformed lines and exits 1 if
any exist; check the exit code and `malformed=0` before quoting anything.
Duplicate input files are rejected. Each group also reports the end-to-end
success rate with its Wilson 95% interval, separate punch / connection /
message counters (`punch_ok`, `conn_ok`, `msg_ok`, `msg_incomplete`,
`punch_only`), device and OS labels, and the JSONL files that fed the group.

Round-3 additions (all additive): `complete_ok` counts successes whose message
exchange completed, `classes` separates `complete`, `authenticated_only`,
`punch_only`, `punch_failed` and `unclassified` attempts, and `v2=`,
`done=sent/recv/acks`, `evidence=` summarize the Punch V2 completion counters.
`conclusion=yes` requires five **complete** successes; a claimed success
without a complete exchange keeps the group `partial`. The probe's `attempt`
records carry the same `phases` trace and a `failure` explanation; see
`docs/proposals/dx-tooling-round3.md` and `docs/guides/troubleshooting.md`.

Linux/macOS:

```bash
./target/release/aggregate runs/*.jsonl
./target/release/aggregate runs/*.jsonl --json > runs/report.json
```

Windows PowerShell (native commands do not expand wildcards):

```powershell
.\target\release\aggregate.exe (Get-ChildItem runs\*.jsonl | ForEach-Object FullName)
.\target\release\aggregate.exe (Get-ChildItem runs\*.jsonl | ForEach-Object FullName) --json |
  Set-Content runs\report.json
```

Keep network classes and device pairs in separate directories or explicit file
lists so a LAN sample cannot inflate a CGNAT percentile. The text report always
includes the attempt and success counts and the Wilson 95% interval, so any
rate you derive has its denominator next to it; a percentage alone is not a
result. The interval is the Wilson score interval with `z = 1.96`; the formula
and reference values are validated in
`docs/proposals/field-validation-round3.md` section 4.

### 10.5 Required record per network class

- Date, device models/OS, address family, network class, router/carrier,
  firewall profile, and how the source revision was identified (not a git
  commit).
- Interface table per side (interface, address/prefix, gateway, link type) and
  the STUN servers used.
- Attempts and role-swap count, successes, failure kinds, P50/P95/P99
  establishment time or the gate reason, per role.
- Punch / connection / message counts per role, with punch-only successes and
  connections whose message exchange was incomplete called out separately.
  Include the `classes` breakdown and the Punch V2 `v2` / `done` / `evidence`
  counters when present.
- Per-attempt phase trace (`phases`) and, for failures, the `explanation`
  phase and retry verdict. Never report a punch-only or authenticated-only
  attempt as an end-to-end success.
- Success rate as `<k/n>` with the Wilson 95% interval (the aggregate output).
  The rate is end-to-end (message) success; a punch-level or connection-level
  rate derived from the counters must say which level it is.
- Mapping-behavior label (`nat` event) per side. Diagnostic only.
- The raw JSONL files and the aggregate output (text and JSON), plus the
  aggregate exit code and malformed-line count.
- Cleanup record (firewall rules removed or kept, router state, mobile data
  off) and notes on anything anomalous (STUN failures, firewall prompts, clock
  skew, doze).

### 10.6 Not measured by a field run (state explicitly)

Every report ends with an explicit list. At minimum, unless the run actually
measured them:

- Any network class that was not run, and any address family that was not run
  (for example IPv6 when only IPv4 ran, or the reverse).
- P95 below 20 successful samples and P99 below 100; P50 below 5.
- NAT type: the `nat` mapping-behavior label is diagnostic, never a NAT type.
- NAT filtering behavior unless an external tool measured it.
- Packet loss, jitter, radio behavior, throughput and resource usage.
- Relay or server-assisted paths: there is no relay.
- Port mapping (NAT-PMP/PCP/UPnP) and TCP direct paths: not used by these
  procedures.
- Multi-peer/group messaging, sleep/wake, network migration and reconnection
  (later phases; a Wi-Fi to mobile change is expected to fail today).
- Link-local IPv6 (unsupported until tickets carry a scope id).
- Cross-version interoperability: both devices run the same source snapshot in
  these procedures; mixed VecSpear versions are not measured.
- Anything else not listed in the report. A same-host or single-device run is
  never NAT evidence.

## 11. Round 18 recovery and network events

### 11.1 Fresh-ticket recovery

A recovery attempt can use a fresh peer ticket instead of the one captured at
registration. `RecoveryTicketBook` verifies the signed ticket, requires its
device id to equal the peer being recovered, binds it to the current recovery
generation and remembers its nonce. One pending ticket per peer, a global
outstanding bound and a bounded nonce history keep the state small; at capacity
the book rejects rather than evicting a live grant.

`PeerManager::submit_recovery_ticket` exposes the exchange. The application
carries the ticket out of band: the runtime has no signaling service and never
relays a ticket or payload. `RecoveryConfig::max_stale_ticket_attempts` bounds
how long recovery may keep using the registered ticket. Exceeding it without a
fresh grant produces `RecoveryTicketUnavailable` and a typed failed state.

Simultaneous recovery keeps the registered role for the first attempt. Later
attempts resolve by device id (lower dials, higher accepts) when configured.
Session adoption still checks the per-peer generation, so an older attempt can
never replace a newer session. See ADR 0035.

### 11.2 Network event interface

`vecspear_transport::path::NetworkEvent` is platform-neutral:

- interface up/down,
- address added/removed,
- availability changed,
- path degraded.

`NetworkEvent::to_path_event` maps them onto the existing `PathEvent` state
machine; a degradation is recorded without forcing a reconnect. Sources
implement `NetworkEventSource` and return typed, address-free errors.
`ManualNetworkSource` is the bounded caller-supplied implementation.
Round 19 adds OS adapters:

- Windows: IP Helper interface and unicast-address notifications.
- Linux: netlink route link/address notifications, with bounded queues,
  deduplication and explicit resynchronization after `ENOBUFS` or overflow.

`PathEventPump` composes a source with the current socket addresses and yields
`PathEvent` values for `PeerManager::note_path_event`. macOS and Android have no
adapter and report `Unsupported`; their native API and lifecycle requirements
are recorded in ADR 0041, which is not a support claim.

### 11.3 Reliable messaging across recovery

`PeerManager::send_reliable` / `recv_reliable` use a per-peer bounded `Outbox`
and `InboundDedup` that survive session replacement. A write whose session is
lost stays `Ambiguous` until an acknowledgement control message arrives. A
replacement session resends the same id; the receiver suppresses a duplicate
and acknowledges it again. The guarantee is at-least-once with a bounded
duplicate window, never exactly once. See ADR 0036.

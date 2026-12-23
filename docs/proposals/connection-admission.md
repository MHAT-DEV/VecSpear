# Connection admission proposal (Phase 1)

Status: implemented in `vecspear-transport`. Direct-only is unchanged: nothing
here relays or forwards application payload. No new dependency was added.

Scope: bound the work an unauthenticated peer can make one node do, without
locking out a legitimate pair. Relay, Phase 2 identity persistence and
per-device policy are out of scope.

## 1. What "peer" means

Before the VecSpear handshake the only peer attribute QUIC exposes is the
source address. It is attacker-controlled: UDP source addresses can be spoofed
and nothing has proven the sender can receive replies (address validation is
off unless the application asks quinn for a retry). After `Hello` the device id
is known, but by then the QUIC handshake and the first frame have already been
paid for.

So admission charges a **per-source-IP** budget before accepting the QUIC
handshake, and the per-device identity check stays where it is: `accept` skips
connections whose authenticated id differs from the expected one. IPv4-mapped
IPv6 addresses are normalized to IPv4 so one peer cannot hold two budgets.
There is no per-device-id rate limit in Phase 1; the id is only trustworthy
after the work has been spent.

This is a resource bound, not authentication. Identity remains the gate
(ADR 0004).

## 2. Admission policy

`TransportConfig::admission: AdmissionLimits` (defaults shown):

| Field | Default | Meaning |
| --- | --- | --- |
| `window` | 10 s | Fixed counting window and TTL of a peer entry |
| `max_attempts_per_peer` | 32 | Incoming attempts admitted per source IP per window |
| `max_attempts_per_node` | 256 | Incoming attempts admitted across all source IPs per window |
| `max_tracked_peers` | 256 | Fixed capacity of the per-IP table |

Algorithm, for every `Incoming` returned by `quinn::Endpoint::accept`:

1. Charge the node window. If it is already at `max_attempts_per_node`, refuse.
2. Look up the source IP (normalized). Insert an entry if absent; at capacity,
   expired entries are purged, then the oldest entry is evicted.
3. Charge the peer window. If it is at `max_attempts_per_peer`, refuse.
4. Refused attempts call `Incoming::refuse()` and never reach
   `incoming.accept()`, TLS progress or the VecSpear exchange.

The windows are fixed: an entry resets when `now - started >= window`. A burst
can therefore reach up to twice the budget across a window boundary. That is
accepted for Phase 1; a token bucket would be stricter but is not needed yet.

Every examined `Incoming` counts, including connections later rejected for a
wrong identity. A racing impostor and the real peer share one IP budget when
they share an address (always true on loopback). Defaults are sized so normal
pairing, a few retries and a racing impostor stay far below the budget.

Outgoing `connect` calls are not charged. Admission only governs what this node
does for unauthenticated inbound work.

## 3. Interaction with existing QUIC bounds

Set on the server config in `transport.rs`:

- `max_incoming = max_pending_incoming` (16): at most 16 `Incoming` objects
  exist at once; quinn refuses beyond that before the application sees them.
- `incoming_buffer_size` = 64 KiB per `Incoming`, `incoming_buffer_size_total`
  = 1 MiB. quinn defaults are 10 MiB and 100 MiB. The first packet is not
  counted by quinn.
- One `accept` call examines at most `max_accept_attempts` (64) connections.
- The whole call, QUIC plus VecSpear authentication, is bounded by
  `connect_timeout` (10 s). Authentication gets
  `min(remaining, handshake_timeout)` (10 s) and the connection is closed on
  expiry.
- A stalled QUIC handshake is also subject to the QUIC idle timeout
  (`idle_timeout`, 30 s) before it reaches the application.

Admission is layered on top: quinn bounds how much state can exist, admission
bounds how many attempts the node processes per window.

## 4. Threat model and honest limits

Adversaries from `docs/security-model.md`: A2 on-path, A3 off-path/spoofing,
A4 malicious peer. Threat T7 (resource exhaustion).

- **Spoofed source IP.** Without a retry round trip the source address is not
  validated. A spoofer can create `Incoming` entries and charge a fake IP's
  budget. The node budget is the real aggregate bound; the per-IP budget is
  fairness, not attribution.
- **Distributed flood.** Many addresses can exhaust the node budget and deny
  service for one window. That is the intended trade: bounded CPU and memory
  instead of unbounded work. Raising `max_attempts_per_node` trades the other
  way.
- **Slow handshake.** `accept` is serial. One peer that completes QUIC and
  then stays silent can consume the accept deadline and make the call return
  `HandshakeTimeout` (or `ConnectTimeout`). The caller may retry; the per-IP
  budget bounds repeats. A future improvement is to keep accepting after a
  silent attempt instead of failing the call.
- **No cap on established connections.** Each `accept` returns one session;
  concurrent sessions are limited only by the caller. The runtime must bound
  them.
- **Table churn.** An attacker cycling addresses can evict oldest entries and
  get fresh per-IP budgets. The node budget bounds the total.
- **Fixed window.** Boundary bursts can reach twice the budget.
- **No metrics.** Refusals are not counted or exported yet.
- **Per transport.** State is in-memory, per `QuicTransport`; it resets on
  restart and is not shared between processes. That is fine for a bound, not
  for reputation.

Recommended operational settings: keep the defaults for interactive pairing.
Lower `max_attempts_per_node` only on a node that must cap CPU hard and can
tolerate denial during a flood. Raise the budgets if the application retries
more than a few dozen times per 10 s from one address.

## 5. Legitimate pairing evidence

Integration tests (`crates/vecspear-transport/tests/admission.rs`):

- `per_peer_budget_bounds_loopback_flood`: 8 concurrent dials, budget 2;
  accepted at most 2, at least one dial refused.
- `per_node_budget_bounds_loopback_flood`: same with a node budget of 2 and a
  per-peer budget of 64.
- `wrong_identity_race_leaves_room_for_real_peer`: impostor dials first; the
  real peer is accepted and the impostor never authenticates.
- `retry_after_failed_expectation_is_admitted`: a failed attempt spends budget;
  a retry in the same window still pairs and exchanges a message.
- `garbage_udp_datagrams_do_not_hold_accept`: junk datagrams do not extend the
  accept past its deadline.
- `silent_quic_peer_is_cancelled_by_deadline`: QUIC finishes, VecSpear never
  starts; accept returns a typed deadline error.
- `garbage_first_frame_is_a_typed_error`,
  `wrong_first_frame_is_a_typed_error`: malformed and out-of-order first frames
  fail typed instead of hanging.
- `zero_admission_limits_rejected`: zero window, budgets or capacity are
  `TransportError::BadConfig`.

Unit tests in `transport.rs` cover TTL reset, node-wide bounding, fixed-capacity
eviction and IPv4-mapped normalization.

## 6. Breaking change and wiring

`TransportConfig` gained a field (`admission`) in a pre-1.0 crate. Exhaustive
struct literals would break; all in-tree literals already use
`..TransportConfig::default()`.

`AdmissionLimits` currently lives at
`vecspear_transport::transport::AdmissionLimits`. A root re-export in
`lib.rs` is requested from the Lead (`lib.rs` was outside this change).
`vecspear-runtime` already carries a `TransportConfig`, so defaults apply with
no runtime edit. Exposing tunables through `NodeConfig` is a runtime change and
was not made here.

Rollback: remove the admission field, the tracker and the `refuse()` branch.
No stored data or wire change is involved.

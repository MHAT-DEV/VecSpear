# Network resilience and identity lifecycle, round 11

Status: implemented.
Date: 2026-12-23.
Related: `docs/proposals/session-revocation-round10.md`,
`docs/proposals/identity-session-round8.md`,
`docs/proposals/identity-lifecycle-round7.md`,
`docs/adr/0021-runtime-revocation-session-binding.md`.

## 1. Scope

Round 10 added in-process session revocation, reconnect policy and
caller-driven binding checks, and documented one deliberate fail-open edge: a
full revocation registry cannot remember a new revoked id. This round closes
that edge and adds the remaining resilience pieces:

- fail-closed revocation-registry capacity;
- a live identity-generation source that can supersede a running session;
- bounded jitter for reconnect backoff;
- a typed reachability classification derived from real errors;
- tests and documentation for the existing fresh-node-per-attempt recovery.

Non-goals: a remote revocation protocol, cross-process revocation or
notification, reading the identity lifecycle directory, interface-change
detection, a relay fallback, unbounded background retry.

## 2. Fail-closed registry capacity

`RevocationRegistry` still lives in `vecspear-transport`: it has a fixed
`capacity` and never evicts. The runtime adds the fail-closed admission layer.

### Exhausted state

A registry is exhausted when `revoked_len() >= capacity()`. That is exactly
the state in which the next new revocation could not be remembered: the
capacity is fixed, entries are only inserted, and `revoke` fails with
`RevocationError::Full` only when the id does not fit. The state is derived
from the registry, not copied into a per-node flag, so every node and session
sharing one registry observes the same exhaustion at the same time. A flag
owned by one node would not propagate to another node sharing the registry.

`Node::revocation_exhausted` and `PeerSession::revocation_exhausted` expose
the state. A capacity of zero is always exhausted.

### Admission

`Node::connect` and `Node::accept`, after ticket verification and peer
revocation checks and before any replay slot, socket use, punch or QUIC work,
return `NodeError::RevocationRegistryExhausted { capacity }` when the registry
is exhausted. `open_session` registers the connection and then repeats the
check, so a registry that fills during the handshake still refuses the
session. The connection is closed with `REVOCATION_CLOSE_CODE` (1) and the
non-secret reason "revocation registry exhausted", and the registration is
dropped.

Seeding `NodeConfig::revoked_peers` into a registry that is already full
returns the same typed error from `Node::bind` instead of silently losing the
revocation.

### Existing sessions

`PeerSession` send, receive and exchange first run `check_usable`. On an
exhausted registry the connection is closed with the same code and reason,
and the operation returns `NodeError::RevocationRegistryExhausted`. The peer
observes a normal QUIC close; a node sharing the registry also fails its own
next operation. Nothing is evicted and no id is forgotten.

### Bounds

- At most `capacity` revoked ids are remembered (default
  `DEFAULT_REVOCATION_CAPACITY` = 1024).
- Live-session entries remain bounded by live `SessionRegistration`s.
- There is no background sweep: each session fails when it next runs an
  operation. A session that never runs one stays open until QUIC ends it.
- Exhaustion is sticky until the process rebuilds the registry; there is no
  API to remove a revoked id.

This is deliberately a denial-of-service tradeoff: once the registry is full,
all sessions using it fail closed. Silently evicting an older revoked id
would un-revoke it, which is worse. The operator must raise the capacity or
restart with a fresh registry.

## 3. Live identity generation

`NodeConfig::identity_generation` remains the static snapshot used by
`session_binding` checks and reported by `PeerSession::identity_generation`.
A new optional field carries a live signal:

```text
identity_generation_source: Option<Arc<AtomicU64>>
```

- At bind time nothing is mutated; the node keeps both the static value and
  the optional shared source.
- Admission (`connect`/`accept`) loads the source with `Acquire` and refuses
  with `NodeError::StaleSession { session_generation, current_generation }`
  when it differs from the static value. No punch or QUIC work starts.
- `open_session` repeats the check after the handshake, so a bump during
  establishment is caught before a session is handed out.
- `PeerSession` send, receive and exchange load the source before doing I/O.
  On a mismatch they close the connection with
  `IDENTITY_SUPERSEDED_CLOSE_CODE` (2) and the non-secret reason "identity
  superseded", then return `NodeError::StaleSession`.
- With no source configured, behavior is unchanged: the static generation is
  reported and nothing is compared at runtime.

This is an in-process signal, not remote revocation. It is not a durable
lifecycle record and it does not notify the peer; the peer only sees the QUIC
close (`CloseReason::Peer { code: 2, reason: "identity superseded" }`). A
bump does not wake a receive that is already blocked: the check runs at
operation entry, and the caller's timeout bounds an in-flight receive.

## 4. Bounded jitter

`ReconnectPolicy` keeps its four public fields, so existing struct literals
still compile. Jitter is a separate policy value:

```text
Jitter { ratio }        // ratio in 0..=1, Jitter::NONE = 0
```

- `Jitter::new(ratio)` rejects non-finite or out-of-range ratios as
  `NodeError::BadConfig`.
- `ReconnectPolicy::jittered_backoff(attempt, jitter, sample)` computes
  `base * (1 + ratio * sample)`, capped at `max_backoff`, where `base` is the
  plain `backoff(attempt)`. `sample` is expected in `[0, 1]`; other values,
  including NaN, are clamped.
- `retry_with_jitter(policy, jitter, sample, is_retryable, attempt)` draws one
  sample per retry, never before the first attempt or after the last one.
- `retry_with_backoff` is the same loop with `Jitter::NONE`; its behavior is
  unchanged.

Bounds: at most `max_attempts` attempts run, and no delay exceeds
`max_backoff`. Jitter only adds delay, so it cannot shorten the base backoff or
extend the configured maximum. The sample source is injected, which makes
tests deterministic without a seeded RNG. `connect_with_retry` keeps plain
backoff; callers that want jitter use `retry_with_jitter` with their own
bind/connect closure.

## 5. Network-change recovery and reachability

### Fresh node per attempt

`connect_with_retry` already called `make_config` for every attempt and bound
`Node` inside the attempt. Each retry therefore gets a fresh UDP socket, a
fresh local address and a fresh NAT mapping. A changed local address is
recovered by retrying; the runtime does not detect interface changes and
never retries on its own. This is now documented on `connect_with_retry` and
tested: two attempts keep two nodes alive and their local addresses differ.

### Reachability classification

`NodeError::reachability()` returns `Option<Reachability>` where
`Reachability` is `Offline`, `Unreachable`, `Refused` or `TimedOut`:

| Error | Class |
| --- | --- |
| `Io` / `Punch(Io)` with `NetworkDown` | `Offline` |
| `Io` / `Punch(Io)` with `NetworkUnreachable`, `HostUnreachable`, `AddrNotAvailable` | `Unreachable` |
| `Io` / `Punch(Io)` with `ConnectionRefused`, `ConnectionReset` | `Refused` |
| `Io` / `Punch(Io)` with `TimedOut`, `WouldBlock` | `TimedOut` |
| `Punch(TimedOut)` / `Punch(V3TimedOut)` | `TimedOut` |
| `Transport(ConnectTimeout)` / `Transport(HandshakeTimeout)` | `TimedOut` |
| `Transport(Endpoint(io))` | from the I/O error |

Everything else is `None`. `ConnectionReset` is a best-effort `Refused`
because a closed UDP port is often reported as a reset (ICMP port
unreachable) on Windows, but a real peer can reset too. There is no active
probing and no interface-change detection; the label describes the observed
failure only.

## 6. Tests

`crates/vecspear-runtime/tests/resilience.rs` (15 tests):

- `exhausted_registry_blocks_new_sessions`: connect and accept refuse before
  punching with `RevocationRegistryExhausted`.
- `exhausted_registry_makes_live_sessions_unusable`: a healthy pair stops
  working after the shared registry fills; send and receive fail typed and the
  connection is closed.
- `exhausted_registry_close_reason_is_visible_to_the_peer`: the peer sees
  code 1 with the exhaustion reason.
- `generation_source_bump_closes_live_session_and_fails_typed`: a bump closes
  the live connection; send and receive return `StaleSession`, and the peer
  sees code 2.
- `generation_source_bump_before_connect_refuses_admission`: no punch starts.
- `static_generation_without_source_still_works`: static generation and
  binding checks keep working with no source.
- `jitter_ratio_is_validated`, `jittered_backoff_stays_in_bounds_and_is_deterministic`:
  bounds, determinism, clamping, `Jitter::NONE` equality.
- `jittered_retry_retries_dead_address_then_succeeds`: one dead attempt then a
  live pair, with one sample per retry.
- `jittered_retry_stops_at_max_attempts`: exactly three attempts and two
  samples.
- `jittered_retry_is_cancellation_safe`: dropping the future during a long
  backoff returns immediately.
- `each_retry_attempt_binds_a_fresh_node_socket`: two live nodes from two
  attempts have different local addresses.
- `connect_with_retry_rebuilds_config_per_attempt`: `make_config` runs once
  per attempt.
- `reachability_is_classified_from_actual_errors` and
  `dead_address_error_gets_a_reachability_class`.

## 7. Verification

Run in `G:\AI\VecSpear` with Rust 1.99.1:

```text
cargo test -p vecspear-runtime --locked --offline
  unittests src\lib.rs:            14 passed
  tests\identity_persistence.rs:   2 passed
  tests\identity_session.rs:      18 passed
  tests\lifecycle.rs:             14 passed
  tests\reliability.rs:            7 passed
  tests\resilience.rs:            15 passed
  Doc-tests vecspear_runtime:      1 passed
  => 71 passed, 0 failed
```

```text
cargo clippy -p vecspear-runtime --all-targets --locked --offline --no-deps -- -D warnings
  Finished `dev` profile ... (no warnings for vecspear-runtime)
```

Without `--no-deps` the same command fails on a pre-existing lint outside this
agent's ownership: `clippy::large_enum_variant` in
`crates/vecspear-transport/src/session.rs:1419` (`OutboundCommand`).

```text
cargo fmt --all -- --check
  still reports diffs in other agents' in-flight files:
  vecspear-connectivity src/discovery.rs and tests/discovery.rs,
  vecspear-runtime examples/manual_pairing.rs, examples/multi_session_process.rs,
  examples/reconnect_retry.rs, vecspear-transport src/session.rs and
  tests/messaging.rs
```

`crates/vecspear-runtime/src/lib.rs` and `tests/resilience.rs` are formatted
with `rustfmt --edition 2021` and no longer appear in the check.

## 8. Residual risks

- No cross-process revocation: the registry, the exhaustion state and the
  generation source are process memory. A shared registry only helps nodes in
  one process.
- No remote notification beyond the QUIC close frame. A peer that never reads
  the connection may learn late; QUIC idle timeout bounds it.
- No interface-change detection. Recovery depends on the caller retrying.
- An exhausted registry blocks every session using it (deliberate fail
  closed). There is no eviction and no way to clear a revoked id short of a
  new registry.
- A generation bump does not interrupt a blocked receive. The check runs when
  an operation starts, so a stuck read is bounded by the caller's timeout.
- The static `identity_generation` and the live source can disagree if the
  caller configures them inconsistently; admission then refuses with
  `StaleSession` instead of guessing which is current.
- The generation source is trusted to be monotonic. A value stored backwards
  and then restored between two checks can evade detection (ABA).
- Reachability classification is best effort. `ConnectionReset` is
  ambiguous, and many transport errors carry no honest reachability cause.

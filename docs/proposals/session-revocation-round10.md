# Session revocation, reconnect policy and binding checks, round 10

Status: implemented.
Date: 2026-12-23.
Related: `docs/proposals/identity-session-round8.md`,
`docs/proposals/identity-lifecycle-round7.md`,
`docs/proposals/runtime-transport-audit-round4.md`.

## 1. Scope

Before this round revocation was a static set: `NodeConfig.revoked_peers` was
checked only when a node started connecting or accepting. A revocation after
that point did not touch an established session, and a live peer stayed
connected until it closed on its own.

This round adds:

- `RevocationRegistry`, a shared, bounded registry of revoked device ids and
  live sessions, with `revoke`, `is_revoked`, `register` and an RAII
  `SessionRegistration`.
- `ConnectionCloser`, a cloneable handle that closes a live
  `PeerConnection` from anywhere.
- Revocation checks on new dials and accepts, on live sends and receives, and
  on sessions registered after a revocation raced the handshake.
- `ReconnectPolicy`, `retry_with_backoff` and `connect_with_retry` for bounded,
  explicit reconnection.
- `PeerSession::status`, `close_reason`, `session_binding` and `check_binding`.

Non-goals: a remote revocation protocol (no notification is sent beyond the
QUIC close frame), reading the identity lifecycle directory, cross-process
revocation, a relay fallback, or unbounded background retry.

## 2. Revocation registry

`RevocationRegistry` lives in `vecspear-transport` and is re-exported by
`vecspear-runtime`. It is `Send + Sync`, `Clone` (clones share state) and uses
one `Mutex` for interior mutability. There is no task and no channel.

State:

| Part | Content | Bound |
| --- | --- | --- |
| `revoked` | remembered device ids | `capacity` (default `DEFAULT_REVOCATION_CAPACITY` = 1024) |
| `sessions` | registration id -> (local id, peer id, closer) | live sessions only; each `SessionRegistration` removes its entry on drop |

`with_capacity(n)` sets the revoked-id cap. `revoke(device_id)`:

1. Inserts the id if there is room.
2. Removes and closes every registered session whose local or peer id is
   `device_id`, using `REVOCATION_CLOSE_CODE` (1) and
   `REVOCATION_CLOSE_REASON` ("peer revoked").
3. Returns `RevocationError::Full` when the id could not be remembered.

Closing happens outside the lock, so a closer never runs under it. When the
registry is full the matching live sessions are still closed, but the id is
not remembered and future sessions are not rejected. Callers must treat
`Full` as fatal for their revocation workflow. This is the one deliberate
fail-open edge; the alternative (silently evicting an older revoked id) would
un-revoke it.

Registration is keyed by a monotonically wrapping `u64`. Two ids collide only
after 2^64 registrations in one process, which is not reachable in practice;
entries are removed on drop, so the table does not grow with churn.

## 3. Termination semantics

`ConnectionCloser` wraps a cloned quinn `Connection` handle:

- `close(code, reason)` closes immediately; the reason is bounded to the
  protocol close-reason limit on a character boundary.
- `is_closed()` reports whether QUIC has a close reason.

`PeerConnection::closer()` hands one out. Closing is idempotent.

Every `PeerConnection` built by a `QuicTransport` that has a registry
(`QuicTransport::with_revocation`) checks `is_revoked(peer_id)` before
`send_frame` and `recv_frame`, returning `SessionError::Revoked { device_id }`.
`QuicTransport::connect` and `accept` reject a revoked expected id up front
with `TransportError::PeerRevoked`, and re-check after authentication, closing
the connection with the typed code if a revocation raced the handshake.

The runtime registers each `PeerSession` (local id, peer id, closer) right
after establishment. If a revocation landed in between, registration closes
the connection and the session is refused (`NodeError::PeerRevoked` or
`NodeError::LocalIdentityRevoked`) instead of being handed out. `PeerSession`
send/receive/exchange check the registry first and return the typed
`NodeError::PeerRevoked`.

Observability:

- The revoked side sees `ConnectionStatus::LocallyClosed`.
- The peer sees `ConnectionStatus::ClosedByPeer` with
  `CloseReason::Peer { code: 1, reason: "peer revoked" }`.

`NodeConfig.revoked_peers` is preserved and is seeded into the registry at
bind, so existing callers keep working and the static set now also covers live
sessions. `NodeConfig.revocation` optionally supplies a shared registry;
`Node::revocation` exposes the one in use.

## 4. Reconnection policy

```text
ReconnectPolicy { max_attempts, initial_backoff, max_backoff, multiplier }
```

- `max_attempts` counts all attempts, including the first; zero is rejected.
- Backoff before retry `n` (0-based) is
  `initial_backoff * multiplier^n`, capped at `max_backoff`.
- `validate()` rejects a zero initial backoff, `max_backoff <
  initial_backoff`, and a non-finite or sub-one multiplier.
- `retry_with_backoff(policy, is_retryable, attempt)` runs at most
  `max_attempts` attempts. It retries only when the predicate accepts the
  error and attempts remain; otherwise it returns that error unchanged. It
  keeps no state between attempts and sleeps with a plain timer, so dropping
  the future cancels it immediately.
- `connect_with_retry(policy, make_config, ticket)` calls `make_config` for
  every attempt and binds a fresh `Node` (fresh socket) before connecting.
  `NodeError::is_retryable` accepts punch timeouts and QUIC
  connect/connection failures only; ticket, replay, revocation, binding,
  configuration and identity errors are permanent.

There is no relay fallback and no infinite retry.

## 5. Session binding and rotation

`PeerSession` now carries the `SessionBinding` snapshot (if any) from
`NodeConfig`, exposed by `session_binding()`. `check_binding(&current)`
compares it with a caller-supplied current binding and returns
`NodeError::SessionBindingMismatch` on a device or generation mismatch.

The runtime still does not own the identity lifecycle directory, so it cannot
notice a rotation by itself. A rotation after `bind` requires a new node and a
new session; the caller must read the current binding from the lifecycle and
call `check_binding` to detect a superseded session. This limit is stated in
the rustdoc and is not worked around by reading files.

## 6. Tests

Runtime (`crates/vecspear-runtime/tests/identity_session.rs`):

- revoking a live peer session closes the connection, makes send/receive
  return `NodeError::PeerRevoked`, and the peer observes code 1 and the
  non-secret reason;
- revoking before connect and before accept is rejected;
- an unrevoked pair still exchanges messages;
- the registry is capacity bounded and idempotent for known ids;
- registrations are removed on revocation and on drop;
- `revoked_peers` seeds the registry and a locally revoked registry id is
  rejected at bind;
- reconnect retries a dead address and succeeds on a live one, stops at
  `max_attempts`, and backoff is capped;
- only transient node errors are retryable;
- a superseded `SessionBinding` generation is detected by `check_binding`.

Transport (`crates/vecspear-transport/tests/connection_status.rs`):

- `ConnectionCloser` closes a live connection with the typed code and the
  peer reports it;
- registry revocation makes a live send fail with `SessionError::Revoked`;
- a revoked expected device is rejected before dialing and before accepting.

## 7. Residual risks

- No remote notification beyond the QUIC close frame. A peer that never reads
  the connection may not learn about the revocation promptly; QUIC idle
  timeout bounds it.
- No lifecycle-directory read. The runtime cannot detect rotation or local
  revocation that happens outside `NodeConfig`; the caller must supply the
  current binding or rebuild the node.
- No cross-process revocation. The registry is in-process memory; a revocation
  in one process does not reach another. A shared registry only helps nodes
  inside the same process.
- A full registry cannot remember a new revoked id. Matching live sessions are
  closed, but later sessions are not rejected.
- A peer's close reason text is untrusted and only used for reporting.
- Race windows are closed at registration, not atomically with the transport
  handshake: a revocation between the post-auth check and registration is
  caught by registration, which closes the connection and refuses the session.

# Reliable direct messaging (round 11)

Status: implemented in `vecspear-protocol` and `vecspear-transport`.
Scope: one authenticated, direct QUIC connection. No relay, proxy or
forwarder is added, and none exists in the data path.

## Problem

`PeerConnection` exposes raw frames: `send_message` returns a random id but
nothing ties that id to the peer application, and one `&mut self` borrow owns
both stream halves, so sends and receives cannot run concurrently. An
application cannot tell whether a message was merely written locally, accepted
by the remote application, or lost. Backpressure is implicit in QUIC flow
control with no bounded application queue and no typed `QueueFull`.

## Delivery semantics

`DeliveryStatus` has exactly three states:

| State | Meaning | Proof |
|---|---|---|
| `SentLocal` | The complete frame was written to the local QUIC send stream. | `SendStream::write_all` returned `Ok`. |
| `AcknowledgedRemote` | The remote **application** explicitly acknowledged the message id. | An acknowledgement control message carrying that id arrived and matched a tracked outbound id. |
| `NotDelivered(reason)` | No acknowledgement. `Timeout`, `SessionClosed` or `WriteFailed`. | Deadline expired, session closed, or the stream write failed. |

There is deliberately no `AcceptedRemote`. QUIC transmission proves only that
the transport moved bytes: data may be buffered, retransmitted, or received by
a peer whose application never reads it. Even a completed QUIC stream write is
not application delivery. Only an application-level acknowledgement, produced
by the remote application after it received the message, can justify
`AcknowledgedRemote`. `SentLocal` is intentionally weaker and named for what
it proves.

A timeout is not proof of non-delivery: the frame may still be written and
acknowledged later. `MessagingError::SendTimeout` carries the message id so the
caller can wait again or deduplicate a retry.

## API

Added to `vecspear_transport::session` (no runtime or Cargo changes):

```rust
impl PeerConnection {
    pub fn into_messaging(self, config: MessagingConfig)
        -> Result<MessagingSession, MessagingError>;
}

#[derive(Clone)]
pub struct MessagingSession { /* shared bounded state */ }

impl MessagingSession {
    pub fn peer_id(&self) -> DeviceId;
    pub fn stats(&self) -> MessagingStats;
    pub fn is_closed(&self) -> bool;
    pub fn close_reason(&self) -> Option<MessagingCloseReason>;
    pub fn status(&self) -> ConnectionStatus;
    pub async fn closed(&self);

    pub async fn send_message(&self, payload: &[u8]) -> Result<[u8; 16], MessagingError>;
    pub async fn send_message_until(&self, payload: &[u8], deadline: Instant)
        -> Result<[u8; 16], MessagingError>;
    pub async fn acknowledge(&self, id: [u8; 16]) -> Result<(), MessagingError>;
    pub async fn wait_for_ack(&self, id: [u8; 16], deadline: Instant)
        -> Result<DeliveryReport, MessagingError>;
    pub fn delivery(&self, id: [u8; 16]) -> Option<DeliveryReport>;
    pub async fn recv_message(&self) -> Result<([u8; 16], Vec<u8>), MessagingError>;
    pub async fn close(&self, code: u16, reason: &str);
}
```

`MessagingSession` is `Clone`: clones share the same bounded session. Sends
take `&self`, and `recv_message` takes `&self` (the inbound receiver is behind
a `tokio::sync::Mutex`), so one task can send while another receives. The raw
`PeerConnection` API is unchanged, so existing callers keep working.

`MessagingConfig` bounds: `max_message_bytes`, `outbound_capacity`,
`inbound_capacity`, `max_pending_acks`, `max_tracked_inbound`, `send_timeout`,
`close_timeout`. Defaults: 48 KiB, 32, 32, 256, 256, 10 s, 500 ms.

## Wire encoding

Acknowledgements reuse the existing `Message` frame. No frame kind is added,
so `FrameKind`, the frame layout and `PROTOCOL_VERSION` are unchanged.

```
Message {
  id:      ack_control_id(acknowledged),           // 16 bytes
  payload: "VecSpear control v1\0" || acknowledged // 20 + 16 bytes
}
```

- `CONTROL_MESSAGE_PREFIX = b"VecSpear control v1\0"` is reserved. Applications
  must not send payloads that start with it.
- `ack_control_id(id) = SHA-256("VecSpear ack id v1" || id)[..16]`.
- `parse_ack_control` accepts a message only when the payload length is exactly
  36, the prefix matches, and `message.id == ack_control_id(acknowledged)`.
  Anything else stays an ordinary application message.

The self-consistent id makes accidental misclassification of an application
payload vanishingly unlikely: a false positive needs both the reserved prefix
and a matching derived id. No custom crypto is used; this is the existing
SHA-256 dependency used for ordinary id derivation, not for authentication.

### Compatibility and migration

Mixed-version operation is safe in both directions:

- **Old peer receiving an ack**: it decodes a normal `Message` and may hand the
  opaque payload to its application. Nothing is misparsed and no connection
  state changes. Applications should ignore reserved-prefix payloads.
- **New peer with an old peer**: the old peer never sends acks, so
  `wait_for_ack` ends as `NotDelivered(Timeout)` (or `SessionClosed`). Messages
  themselves are unchanged, so delivery still works.
- **Rollback**: stop using `into_messaging`. No persistent state or protocol
  version changed, so rollback is just using `PeerConnection` again.

No negotiation is added: because the ack is an ordinary message, there is no
version gate to get wrong.

## State machine

```
send_message
    |
    | frame written
    v
 SentLocal ── ack(id) arrives ──> AcknowledgedRemote
    |
    | deadline / session closed / write failed
    v
 NotDelivered(reason)
```

Internal `AckTable` entries are `Pending` or `Done`:

- A pending entry is created *before* the frame is enqueued, so a fast ack
  cannot race the registration.
- `complete(id, AcknowledgedRemote)` transitions `Pending -> Done` once. A
  duplicate ack finds `Done` and is ignored (counted in
  `unknown_acks_ignored`); it never changes the report.
- Session close calls `fail_all(SessionClosed)`; waiters wake through a
  `watch` channel.
- `wait_for_ack` on an untracked id returns `UnknownMessageId`.
- Entries are evicted oldest-`Done`-first only when the table is full; a
  `Pending` entry is never evicted.

Inbound id tracking is symmetric: `Received -> Acknowledged`. A second
`acknowledge` is `Ok` without sending another control frame; an id that was
never received is rejected with `UnknownMessageId`. If writing an ack fails,
the state is reverted so a retry can send it (a duplicate ack is harmless).

## Concurrency and backpressure

The bidirectional QUIC stream is split by ownership:

- A **writer task** owns `SendStream` and is the only writer. It consumes a
  bounded `mpsc` command queue.
- A **reader task** owns `RecvStream` and `FrameReader`. It routes
  acknowledgements to the ack table, application messages to the bounded
  inbound queue, answers `Ping` with `Pong` best-effort, and handles `Close`.

No lock is held across an await; the two tasks never share stream state.

Bounded resources per session:

| Resource | Bound |
|---|---|
| outbound command queue | `outbound_capacity` |
| inbound message queue | `inbound_capacity` |
| pending ack table | `max_pending_acks` |
| remembered inbound ids | `max_tracked_inbound` |
| one message | `max_message_bytes` (send) / protocol `Limits` (receive) |
| tasks | exactly two per session |

`send_message` uses `try_send` and returns `MessagingError::QueueFull` when the
queue is full. `send_message_until` waits for queue space only until its
deadline. Both then wait for the writer result until the deadline. The reader's
inbound `send().await` applies backpressure: when the application stops
receiving, the reader stops reading, and QUIC flow control pushes back on the
peer. No queue or task is unbounded.

Cancellation safety: a `send_message*` future cancelled while waiting for queue
space enqueues nothing (`mpsc::send` is cancel-safe); a cancelled
`recv_message` loses no bytes (`mpsc::recv` and the retained `FrameReader`
buffer are cancel-safe). Once a command is queued, the writer finishes or
fails the whole frame; frames are encoded into one buffer and written with
`write_all`, so a cancelled caller never splits a frame. If a write is
interrupted by session teardown, the connection closes, so the peer discards
the partial frame instead of decoding it.

## Graceful shutdown and lifecycle

`close(code, reason)`:

1. enqueues a `Close` command (bounded by `close_timeout`),
2. the writer writes `Frame::Close` and calls `connection.close(code, reason)`,
3. the shared close state records `MessagingCloseReason::Local { code, reason }`,
4. every pending ack resolves as `NotDelivered(SessionClosed)`,
5. `closed()` resolves for all waiters.

Peer closes are classified from the close frame or, if stream data raced the
QUIC close, from quinn's close reason: `Peer { code, reason }`. Protocol
violations, revocations and transport failures have their own typed variants.
`closed()` is backed by a `watch` channel, so a notification is never lost by a
late waiter.

No task leak: the last `MessagingSession` clone owns a `SessionGuard` whose
`Drop` aborts both tasks, closes the connection and releases the established
session permit. Explicit `close` lets the writer finish first; drop is the
bounded fallback.

## Message size

`max_message_bytes` is validated against the connection's
`Limits::max_payload_bytes` (`BadConfig` if it is zero, above the protocol
limit, or leaves no room for the 36-byte ack control message). The check runs
before the payload is copied into a frame, so an oversized send is a typed
`MessageTooLarge { len, limit }` with no allocation proportional to the
payload. Receive-side memory stays bounded by the connection's protocol
`Limits`; configure `TransportConfig::limits` to tighten it, because peers do
not negotiate an application-level size.

## Tests

Loopback QUIC only, in `crates/vecspear-transport/tests/messaging.rs`:

| Test | Covers |
|---|---|
| `message_id_roundtrip_and_ack_success` | id roundtrip, `SentLocal` before ack, ack success |
| `ack_timeout_reports_not_delivered` | ack timeout |
| `peer_close_before_ack_reports_not_delivered` | peer close -> `NotDelivered(SessionClosed)`, typed close reason, `closed()` |
| `duplicate_ack_is_idempotent_and_unknown_ack_is_rejected` | duplicate ack idempotent (`acks_sent == 1`), unknown ack rejected |
| `concurrent_send_and_recv_under_load` | 64 messages, concurrent send/recv/ack tasks, order and counters |
| `outbound_queue_full_reports_backpressure` | bounded queue -> `QueueFull`, bounded close under backpressure |
| `cancelled_send_leaves_the_stream_decodable` | cancel while waiting for queue space, stream still decodes whole frames |
| `oversized_payload_is_a_typed_error_before_queueing` | typed size error, limit boundary, config validation |
| `messages_are_not_forwarded_to_other_sessions` | no relay path between two sessions on one node |

Protocol unit tests also cover ack control roundtrip and rejection of
truncated, extended, wrong-id and ordinary payloads. Session unit tests pin the
bounded tables: one completion per id (duplicate acks ignored), no eviction of
pending entries, and idempotent inbound acknowledgement with unknown-id
rejection.

Exact verification commands and results (Windows 11, Rust 1.99.1, no network):

```
cargo test -p vecspear-protocol -p vecspear-transport --locked --offline
  -> all test binaries pass, 0 failed (messaging: 9 passed)

cargo clippy -p vecspear-protocol -p vecspear-transport --all-targets \
  --locked --offline -- -D warnings
  -> Finished, no warnings

cargo fmt --all -- --check
  -> only other agents' in-flight files are unformatted
     (vecspear-connectivity discovery sources/tests,
      vecspear-runtime examples); all round-11 files are formatted
```

## Residual risks

- **Ack means received and acknowledged, not processed.** A peer application
  can acknowledge before doing its work, or acknowledge without ever showing
  the payload to a human.
- **No persistent dedup or delivery across restarts.** Ids are tracked in
  memory, bounded by `max_pending_acks` / `max_tracked_inbound`; eviction makes
  an old ack or an old duplicate unknown (safely ignored).
- **Timeout ambiguity.** A send timeout can still be delivered later. Callers
  that retry must deduplicate by id.
- **A blocking application stalls acks.** If the inbound queue is full and the
  application stops receiving, the reader stops reading, so acks behind
  application messages are delayed. That is deliberate backpressure, not a
  leak, and dropping the session aborts the tasks.
- **Close frame is best effort.** The QUIC application close (code and reason)
  is authoritative; the in-stream `Close` frame can lose a race with QUIC
  teardown.
- **No relay path exists to test positively**, so the guard is a negative test
  plus the dependency tripwire already in `tests/direct_only.rs`.

# Troubleshooting a two-peer direct run

This guide is for failures from the `two-peers` probe
(`examples/two-peers`). It never claims NAT traversal evidence: a loopback or
single-device run proves the tooling path, not a network class.

## 1. Read the attempt record first

Every attempt writes one `attempt` JSONL record (with `--json` on stdout and/or
`--json-out <file>`). The fields to read, in order:

1. `outcome`: `success` or `failure`.
2. `stage`: `ticket`, `punch`, `quic`, `auth`, `message` or `other`.
3. `punch_status` and `messages_status`: these separate a punch success from a
   connection success and a connection from a completed exchange.
4. `phases`: `discovery`, `stun`, `punch`, `quic`, `auth`, `messages`, each
   with a `status`.
5. `explanation`: `phase`, `meaning` and `retry.verdict`.

A `punch_status=succeeded` record with `connection_status=not_established` is a
punch-only result. A `connection_status=direct_established` record with
`messages_status=incomplete` is an authenticated session without a complete
exchange. Neither is an end-to-end success.

Status vocabulary in `phases`: `succeeded`, `failed`, `partial`,
`not_attempted`, `not_configured`, `unknown`.

## 2. Failure kinds

`retry.verdict` is recorded per attempt; this table is the same mapping in
prose.

| `failure_kind` | Phase | Meaning | Retry |
| --- | --- | --- | --- |
| `ticket_exchange` | ticket | The peer ticket did not arrive before `--wait-secs`. | Helps: the peer may not have started or pasted yet; raise `--wait-secs`. |
| `ticket_invalid` | ticket | The ticket text did not decode. | Does not help: re-copy the full ticket. |
| `ticket_expired` | ticket | The ticket is past its expiry (10 minutes by default). | Does not help: the peer must issue a fresh ticket. |
| `replay_rejected` | ticket | The ticket was already used. | Does not help: tickets are single-use. |
| `self_connection` | ticket | The peer ticket belongs to this device. | Does not help: use a separate process or device. |
| `config` | ticket | Local arguments or environment are invalid. | Does not help: fix the flags. |
| `no_candidates` | discovery | No usable local candidate was discovered. | May help: allow inbound UDP, pass `--advertise` or `--stun`, or use `--allow-loopback` for a same-host demo. |
| `punch_timeout` | punch | No Punch V2 completion before `--punch-secs`. | May help: transient loss may clear; symmetric NAT or blocked UDP needs a different network. |
| `punch_error` | punch | A local socket error stopped the punch. | Helps: retry once; persistent errors point at the bind address. |
| `quic_connect_timeout` | quic | Punch finished, QUIC did not complete before `--connect-secs`. | May help: retry; a firewall dropping QUIC needs a rule. |
| `quic_connection_error` | quic | QUIC reported a connection error. | May help: retry once; persistent errors point at a firewall or a crashed peer. |
| `transport_error` | quic | Another transport error ended the connection. | May help: retry once. |
| `auth_timeout` | auth | QUIC connected, authentication did not finish before `--handshake-secs`. | May help: retry; persistent failure suggests a version or identity mismatch. |
| `auth_error` | auth | Authentication failed. | Does not help: identity or protocol version does not match. |
| `peer_identity_mismatch` | auth | The responding device is not the one in the ticket. | Does not help: use the matching ticket. |
| `session_error` | auth | Session setup failed after QUIC. | Does not help: restart both sides. |
| `message_exchange` | messages | Session authenticated, bidirectional exchange incomplete. | May help: retry; check `--messages` and the peer's receive path. |

A typed failure is a valid result. There is no relay fallback.

## 3. Punch V2 counters

The `punch` object carries `protocol: "v2"`, `packet_bytes: 45` and:

- `probes_sent` / `probes_received`: probe rounds that left and arrived.
- `acks_received`: the peer answered a probe.
- `done_sent` / `done_received`: completion requests sent and accepted.
- `done_acks_received`: the peer accepted this side's completion.
- `send_errors`: datagrams the socket could not send.
- `completion_evidence`: `done_ack` > `done` > `ack` > `none`.

Reading it:

- `acks_received=0`: no punch packet came back. The peer may be unreachable,
  the port closed, or UDP filtered.
- `acks_received>0` but `done_*` all zero: the ack path works, completion did
  not. Retry; the drain is bounded.
- `done_received>0`: the peer asked this side to complete (the reverse path
  worked).
- `done_acks_received>0`: the peer accepted this side's completion.
- `send_errors>0`: some candidate addresses were unsendable (for example an
  IPv6 target on an IPv4-only socket); other candidates may still work.

Invocation ids are intentionally not logged: they are per-call, not secrets,
and the counters plus protocol version are enough to read the result.

## 4. Phase checklist

1. `discovery`: zero host and server-reflexive candidates means no ticket can
   be useful. Check the bind address and firewall.
2. `stun`: `not_configured` is normal without `--stun`. `failed` means no server
   answered; host candidates can still work. `partial` means one answered and
   one did not. The `nat` event's `mapping_behavior` is diagnostic only, never a
   reachability prediction.
3. `punch`: read the counters in section 3.
4. `quic`: the path was proven bidirectional by the punch, so a QUIC timeout
   points at the peer not listening, a firewall rule for QUIC, or a one-way
   path that the punch's evidence did not cover.
5. `auth`: QUIC is up; identity or version mismatch fails here.
6. `messages`: the session is authenticated; an incomplete exchange is a
   message-level failure, not a connection failure.

## 5. Aggregating the evidence

`aggregate <files...>` groups by `(network_class, role)`. Per group:

- `status`: `not_run`, `failed`, `partial` or `succeeded`. `partial` also
  covers a claimed success without a complete message exchange.
- `punch_ok`, `conn_ok`, `msg_ok`, `msg_incomplete`, `punch_only`,
  `complete_ok`, `classes`.
- `v2`, `done=sent/recv/acks`, `evidence`.
- `conclusion=yes` only with at least 5 complete successes.
- Percentile gates: P50 >= 5, P95 >= 20, P99 >= 100 samples.

Never pool network classes or roles, and never quote `punch_only` or `conn_ok`
as an end-to-end success rate. The end-to-end rate is `successes / attempts`
with its Wilson 95% interval.

## 6. Runtime examples

The examples under `crates/vecspear-runtime/examples/` are loopback-only and
use the public API. Common failures:

- **`NoCandidates` or `Candidate(Loopback)`**: loopback candidates are rejected
  by default. The examples opt in with
  `CandidatePolicy { allow_loopback: true, ..CandidatePolicy::default() }`.
  Keep that for same-host demos only.
- **`SocketConsumed`**: one `Node` owns one socket and establishes one session.
  `connect`/`accept` consume it. Bind a second node for a second peer; see the
  `multi_session_process` example.
- **No reply to a message**: there is no application delivery acknowledgement.
  `send_message` returns a local message id, not an ack. Use `exchange` when you
  need the peer's next message, and `status` / `close_reason` / `wait_closed` for
  connection state.
- **Reconnect does not happen**: reconnection is explicit. `ReconnectPolicy`
  bounds attempts and backoff, and only retryable errors (punch failures and
  transient transport errors) are retried. Ticket, replay, revocation and
  binding errors are permanent. `reconnect_retry` shows a punch timeout
  followed by a successful retry.
- **The example hangs**: an attempt has no single built-in deadline. Wrap the
  pairing in `tokio::time::timeout`; `manual_pairing` shows the pattern.

## 7. Quick checks

- Is the JSONL complete? A missing attempt record makes `aggregate` say
  `not_run`; every failure path now writes one.
- Does `aggregate` exit 1? Check `malformed=`; a malformed line invalidates the
  report.
- Do both sides agree on `session_id` for a successful attempt?
- Are the clocks roughly in sync? Ticket expiry uses wall-clock time.
- Are both binaries from the same source revision? Punch V2 has no downgrade
  path: a V1/V2 pair cannot punch.

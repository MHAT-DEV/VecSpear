# Punch protocol v2: invocation-bound completion

- Status: implemented and benchmarked on loopback (this host)
- Date: 2026-12-22
- Owner of the touched files: `crates/vecspear-connectivity/src/punch.rs`,
  its unit tests and `crates/vecspear-connectivity/tests/*`
- Related: ADR 0014, ADR 0007, `docs/protocol.md`, `docs/connectivity.md`,
  `docs/proposals/punch-adversarial.md`, `docs/proposals/punch-latency.md`

## 1. Problem

The v1 punch ended a successful side's bounded drain early when

```text
acks_from_winner >= probes_sent + ACK_BURST
```

That is an inference about the peer's behavior, not evidence. The 25-byte v1
packet had no invocation id, sequence number or completion signal, so:

- a duplicated ack is indistinguishable from a genuine extra ack;
- a duplicated probe can be answered twice;
- an ack queued or delayed from a previous invocation is byte-identical to a
  fresh one;
- any threshold a real success burst reaches can also be reached by
  duplication.

A false early exit does not create a wrong identity: QUIC authenticates the
peer afterwards. It can strand the peer until its deadline, which is an
availability failure. The project rule is to prove completion, or to state
plainly that it is not proven. This design does the former.

## 2. Requirements

- Completion must rest on explicit, invocation-bound protocol evidence.
- Duplicate acks must not satisfy completion.
- Stale packets from an earlier invocation must not satisfy a new one.
- Reordered and retransmitted packets must be idempotent.
- Recovery under bounded loss, including one-sided ack loss.
- Clean-path latency close to the existing loopback baseline.
- Source endpoint validation.
- Bounded state, bounded retransmission, deadline-controlled.
- No relay, no payload path, same UDP socket.

## 3. Wire format

One fixed 45-byte datagram for every kind:

```text
offset  size  field
0       8     magic "VSPUNCH2"
8       16    cookie (SHA-256 domain + both tickets, first 16 bytes)
24      1     kind: 1 probe, 2 ack, 3 done, 4 done-ack
25      8     sender_inv
33      8     peer_inv
41      4     seq (u32 big-endian)
```

| Kind | sender_inv | peer_inv | seq |
| --- | --- | --- | --- |
| probe | sender invocation | zero | probe sequence |
| ack | acker invocation | probe sender invocation | probe sequence |
| done | completer invocation | acked peer invocation | acked probe sequence |
| done-ack | invocation that accepted done | done sender invocation | done sequence |

`PunchPacket::encode`/`decode` are the codec. `decode` enforces exact length,
magic, cookie, known kind, non-zero sender invocation, non-zero sequence and a
non-zero echo for every non-probe kind. It never allocates.

### Invocation id

```text
inv = 8 bytes from rand::rng() (CSPRNG), redrawn if all-zero
```

Fresh per `punch` call. It is not a secret and not an authenticator; it makes
this invocation distinguishable from every earlier or later one. Combined with
the 128-bit cookie and the echoed sequence, an off-path attacker must guess at
least 64 bits of invocation id plus the sequence before the punch will consider
its datagram. The cookie is derived from both tickets, which are exchanged
out of band.

## 4. State machine

State per side:

- `inv`: own invocation.
- `probes_sent`: also the highest probe sequence sent.
- `last_ack_seq_sent`: highest probe sequence answered with an ack.
- `winner`: `(source, peer_inv, acked_seq)` from the first accepted ack.
- `probe_sources`: bounded (8) most-recent sources of valid probes.
- `next_done_at`: retransmission schedule.
- `completed_at`: drain anchor.

### Probe

Answer with an ack that echoes the probe's invocation and sequence, carrying
our invocation. Remember the source. This is the only way a peer learns our
invocation.

### Ack

Accept only if:

```text
peer_inv == own inv
sender_inv != own inv          (a reflected own packet is not the peer)
1 <= seq <= probes_sent
```

The first accepted ack sets `winner`, records the peer endpoint for the QUIC
dial, sends a `DONE` burst and schedules retransmission. Later acks, including
duplicates, change nothing.

### Done

Accept only if:

```text
peer_inv == own inv
1 <= seq <= last_ack_seq_sent
source in probe_sources
```

The sequence bound proves we sent an ack for that probe; the source check
proves the sender has been reachable from this socket; the invocation check
proves it is this run. On acceptance: send `DONE_ACK` burst and return success.
This is a complete proof even when this side has not received an ack yet.

### Done-ack

Accept only if it matches the winner exactly:

```text
peer_inv == own inv && sender_inv == winner.inv
&& seq == winner.acked_seq && source == winner.source
```

Then return success.

### Bounds

- `DONE` is sent on win and retransmitted at each probe interval.
- The drain ends at three probe intervals after the win, or at the deadline.
- Each received datagram is handled once; at most 64 queued datagrams are
  processed per round.
- `probe_sources` is capped at 8, evicting the oldest.
- No heap grows with datagram count; the only per-invocation allocations are
  the target vector and the small source ring.

## 5. Adversarial matrix

| Input | V1 behavior | V2 behavior |
| --- | --- | --- |
| Duplicated ack beyond old threshold | false early exit | idempotent; drain continues until `DONE_ACK` or the cap |
| Duplicated probe | extra acks inflate count | extra acks echo the same sequence; no new state |
| Stale ack from previous invocation | could win and feed the count | rejected by `peer_inv != own inv` |
| Delayed ack from this invocation | count/quiet window moves | accepted once, idempotent |
| Reordered acks | count unchanged | idempotent |
| Reordered probes | one ack each, bounded by sent | same |
| Wrong-source ack | can become winner (accepted DoS) | can still win if it echoes a real inv/seq; identity is still gated by QUIC |
| Wrong-source done | n/a | rejected unless source sent a valid probe |
| Duplicate done | n/a | answered each time; idempotent completion |
| Lost done-ack | n/a | bounded drain, still success |
| Lost done burst | n/a | retransmitted each interval within the drain |
| One-sided ack loss | drain recovery | `DONE` from the other side completes both |
| Asymmetric completion | drain | explicit done/done-ack |
| Permanent one-way loss | typed timeout | typed timeout |
| Cancellation / deadline | leftover datagrams | stale invocation rejects leftovers |
| Malformed / oversized | discarded | discarded by codec or socket error path |

## 6. Compatibility and migration

The version is the magic string. V2 peers reject V1 datagrams and V1 peers
reject V2 datagrams. There is no negotiation and no fallback.

Why a clean break:

- VecSpear is unreleased and has no deployed peers to interoperate with.
- A V1 fallback would silently restore the unsound ack-count heuristic for the
  V1 side, which is exactly what this change removes.
- Dual-format probing would double traffic and state for no current user.

Migration consequences: a mixed V1/V2 pair cannot punch; each side times out
with counters and no relay fallback. An operator with V1 binaries would have to
upgrade both peers. This is documented rather than hidden. If a future release
ever ships V1 and V2 peers together, it must add explicit version negotiation
with a bounded, safe V1 path, never an implicit downgrade.

## 7. Security analysis

- **Invocation uniqueness**: 64-bit CSPRNG value, redrawn if zero. Collision
  within one socket's lifetime is negligible; a stale invocation would have to
  collide as well as match the cookie and sequence. The size is a deliberate
  decision, quantified in section 11.
- **Randomness**: `rand::rng()` is the same CSPRNG already used for TLS
  nonces, ticket nonces and STUN transaction ids in this workspace.
- **Replay / cross-session isolation**: `peer_inv` binds acks and completion to
  the current invocation. Earlier packets cannot satisfy a later one.
- **DoS**: parsing is fixed-size; source ring is bounded; completion bursts are
  two packets; datagram processing per round is bounded. A flood of valid
  probes costs one ack each, as in V1. A flood of valid dones costs one done-ack
  each and requires guessing the invocation.
- **State cleanup**: all state is stack/owned by the call and dropped on
  return, including cancellation. Leftover datagrams from a cancelled call are
  rejected by the next invocation's id.
- **Residual**: an on-path attacker or one who knows the cookie can still
  inject datagrams, redirect the winner and cause availability loss. QUIC
  authentication remains the identity gate. Same class as V1, documented in
  `docs/security-model.md`.

## 8. Tests

Unit tests in `punch.rs` cover codec round-trips and malformed input,
invocation freshness, a deterministic `DONE`/`DONE_ACK` handshake, `DONE`-only
completion, duplicated acks not ending the drain, stale ack rejection,
mismatched evidence rejection, queued-datagram drain, oversized datagrams,
packet loss with jitter, cookie mismatch and candidate normalization.

Integration tests (`punch_adversarial.rs`, `punch_reliability.rs`,
`punch_paths.rs`, `platform_udp.rs`, `replay_and_spoof.rs`) are migrated to V2;
their final counts are recorded in `docs/testing.md`.

## 9. Benchmarks

`bench_punch_completion` (ignored by default, release mode) measures both-sides
success and P50/P95 for clean, one-sided ack loss and first-`DONE`-burst loss at
20 ms and 100 ms probe intervals. Release run on this host:

| Interval | Scenario | Both succeed | P50 | P95 |
| --- | --- | --- | --- | --- |
| 20 ms | Clean | 20/20 | 759.0 us | 818.4 us |
| 20 ms | One-sided ack loss | 20/20 | 753.8 us | 776.9 us |
| 20 ms | First done burst lost | 20/20 | 757.7 us | 771.3 us |
| 100 ms | Clean | 20/20 | 746.8 us | 782.3 us |
| 100 ms | One-sided ack loss | 20/20 | 748.9 us | 785.9 us |
| 100 ms | First done burst lost | 20/20 | 756.5 us | 785.2 us |

The v1 early-exit baseline was 0.72 ms at 20 ms and 0.75 ms at 100 ms
(clean). The handshake is at the same level on loopback while removing the
unsound inference; repeated runs varied between 0.72 and 1.31 ms P50, which is
host noise. The first-done-burst row still completes fast because both sides
send `DONE` and either direction suffices.

## 10. Residual risks

- Permanent one-way loss still strands one side until a typed timeout.
- A lost `DONE_ACK` costs up to the bounded drain (three probe intervals).
- On-path injection or cookie knowledge can redirect the winner (availability
  only).
- V1 peers cannot interoperate; intentional, documented.
- Real NAT behavior is not tested here; loopback only. Two-device evidence is
  still required for Phase 1 acceptance.

## 11. Invocation ID size: 64 versus 128 bits

Decision: **keep 64 bits.** A 128-bit invocation would be a wire change with no
meaningful risk reduction for the expected lifetime and session volume.

What a collision would have to defeat, in order, before it mattered:

1. The same punch cookie, which is derived from the same ticket pair. Two
   invocations of different peer pairs never share a cookie, so a global
   birthday collision across unrelated pairs is harmless.
2. The same 64-bit invocation id.
3. A sequence inside the current invocation's sent range (ACK), or an answered
   sequence plus a known probe source (DONE/DONE-ACK).

The relevant event is therefore a collision between the two invocations of one
peer pair on one punch attempt (one per side), not a birthday collision across
all users.

Quantitatively, with `N = 2^64`:

| Attempts on one peer pair | Collision probability |
| --- | --- |
| 1 | 2^-64 ~ 5.4e-20 |
| 1e6 (about one per second for 11 days) | 1e6 / 2^64 ~ 5.4e-14 |
| 3.15e10 (1000 per second for a year) | 3.15e10 / 2^64 ~ 1.7e-9 |
| 5.06e9 total ids across all pairs | ~50% birthday bound, but cookies differ |

Even the extreme single-pair rate stays below one in a hundred million. Adding
the sequence check multiplies the ACK case by roughly `probes_sent / 2^32`
(typically a few hundred over 2^32), and the DONE case additionally requires a
source that probed us. An off-path attacker also lacks the 128-bit cookie.

A 128-bit id would reduce 5.4e-20 to 2^-128, far below implementation-bug and
on-path risk, at the cost of 8 bytes per datagram (45 -> 53), every codec offset,
all packet fixtures, the JSONL `punch_packet_bytes` value, ADR 0014, the
migration document, `docs/protocol.md` and this document. That is not justified
before release. The id is a disambiguator, not the authentication mechanism;
QUIC remains the identity gate.

If the owner later requires 128 bits, the wire change is: extend `sender_inv`
and `peer_inv` to 16 bytes each, bump the magic to `"VSPUNCH3"`, update
`INVOCATION_LEN`/`PACKET_LEN`, regenerate every packet fixture, and revise ADR
0014, `docs/protocol.md`, `docs/punch-v2-migration.md`, the field report
template's packet size, and the security/testing documents. It must not
reintroduce a V1 fallback.

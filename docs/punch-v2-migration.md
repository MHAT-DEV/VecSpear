# Punch protocol v2 migration

- Date: 2026-12-22
- Related: ADR 0014, `docs/protocol.md` section 6,
  `docs/proposals/punch-protocol-v2.md`

## What changed

The UDP punch datagram changed from the 25-byte v1 format
(`"VSPUNCH1" || cookie || flag`) to the 45-byte v2 format
(`"VSPUNCH2" || cookie || kind || sender_inv || peer_inv || seq`). Completion is
now the invocation-bound `DONE`/`DONE_ACK` handshake instead of an ack count.
The punch cookie derivation, candidates, tickets, STUN, the shared UDP socket
and the QUIC layer are unchanged.

## Compatibility matrix

| Peer A | Peer B | Punch result |
| --- | --- | --- |
| v2 | v2 | works; explicit completion |
| v1 | v1 | works as before (unsound early exit remains in old binaries) |
| v1 | v2 | no path: each side ignores the other's datagrams; typed timeout with counters |
| v2 | v1 | same as above |

There is no negotiation and no downgrade. A v2 binary never interprets a v1
ack count as completion, and a v1 binary rejects v2 datagrams by length and
magic.

## Why a clean transition

VecSpear is unreleased and has no deployed peers. A v1 fallback would restore
the unsound heuristic on the v1 side and double the state machine for no
current user. Downgrade confusion is impossible because v1 packets are ignored
entirely, not parsed as a weaker mode.

## Operator steps

1. Upgrade both peers to a v2 build. Mixed pairs cannot punch.
2. Nothing else: there is no stored data, no ticket format change and no
   configuration key. Existing tickets remain valid.
3. Verify a loopback or LAN run reports `punch_status=succeeded` and non-zero
   `done_sent`/`done_acks_received` in the JSONL diagnostics where applicable.

## Rollback

Downgrade both peers to the v1 build. No data migration is required. Queued v2
datagrams in a reused socket are rejected by the v1 parser (wrong length and
magic); restarting the process clears them. There is no wire-level rollback
within one process.

## Not migrated

- In-flight punch invocations. They simply time out across the upgrade.
- No persistent punch state exists.

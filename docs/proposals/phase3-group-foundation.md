# Phase 3 group foundation (round 8)

Status: implementation + tests. Date: 2026-12-23.

Scope: `crates/vecspear-group` (`Cargo.toml`, `src/**`, `tests/**`).

Platform of record: Windows 11, PowerShell, Rust 1.99.1. No network, no new
crates, no git operations. OpenMLS is not available in the offline registry.

## 1. Summary

This round creates the Rust-owned group foundation. It does **not** add group
encryption.

- Identity-bound credentials: `GroupId`, `MemberId` (a `DeviceId`), `Epoch`,
  and `GroupCredential` with private fields, a device-id/public-key binding
  check and a 4096-byte opaque credential bound.
- An epoch-CAS state machine: `GroupState` with bounded members, staged
  invite/join/remove/leave proposals, and a commit that advances the epoch
  exactly once.
- Application-message replay rejection with a per-sender monotonic sequence.
- A direct-only `GroupTransport` contract and an in-memory test link.
- A `GroupCipher` boundary for a future MLS engine, with no production
  implementation. The only test codec is a `cfg(test)` identity transform.

The crate documentation states explicitly that it provides no cryptographic
group protection until OpenMLS is integrated.

## 2. Architecture

| Module | Owns |
| --- | --- |
| `id` | `GroupId` (32 bytes), `MemberId` (newtype over `DeviceId`), `Epoch` |
| `credential` | `GroupCredential`, `CredentialError`, credential bound |
| `policy` | `GroupPolicy`, `PolicyError`, default and absolute limits |
| `state` | `GroupState`, proposals, commit, `GroupError` |
| `message` | `GroupMessage`, `ReceivedMessage`, sequence rule |
| `cipher` | `MessageContext`, `GroupCipher`; test-only identity codec |
| `transport` | `GroupTransport`, `InMemoryDirectTransport` |

Dependencies are `vecspear-identity` (for `DeviceId` and `DevicePublicKey`)
and `thiserror`. There is no tokio, QUIC, serde or MLS dependency.

```
DeviceKey -> DevicePublicKey -> DeviceId -> MemberId -> GroupCredential
                                                          |
GroupMessage { group, epoch, sender, seq, payload } -> GroupState::receive
                                                          |
                       epoch CAS + members + pending + per-sender high-water mark
```

Ownership split:

- `vecspear-transport` authenticates a peer on a connection. This crate does
  not: a connection is never membership evidence.
- `vecspear-group` decides group membership and epoch acceptance from
  credentials and state.
- OpenMLS will own cryptographic group protection. It is not integrated.

## 3. Credential binding

`MemberId` is a newtype over `DeviceId`; one device is one member. There is no
second membership identity that could disagree with the device identity.

`GroupCredential` stores `device_id`, `public_key` and opaque `credential`
bytes as private fields. `GroupCredential::new` is the only constructor and
checks, in order:

1. `device_id == MemberId::new(public_key.device_id())`, else
   `CredentialError::DeviceIdMismatch { claimed, derived }`.
2. `credential.len() <= MAX_CREDENTIAL_BYTES` (4096), else
   `CredentialError::TooLarge { len, max }`.

`GroupCredential::from_public_key` derives the member id from the key. Because
fields are private and there is no `Deserialize` implementation, safe code
outside the crate cannot build a mismatched credential. The opaque bytes are
never interpreted here; they are a placeholder for a future MLS credential or
key package reference.

A transport link can be open between a member and an outsider, and the
outsider is still rejected with `GroupError::UnknownSender`. Test:
`connection_alone_is_not_membership`.

## 4. Epoch and state model

`Epoch` wraps `u64`, starts at `Epoch::INITIAL` (0) and advances with
`checked_next`, which returns `None` at `u64::MAX`.

`GroupState` holds one replica of a group:

- `group_id`, `epoch`, immutable `GroupPolicy`;
- `members: BTreeMap<MemberId, GroupCredential>`, bounded by
  `policy.max_members`;
- `pending: BTreeMap<MemberId, PendingChange>`, at most one change per member;
- `last_seq: BTreeMap<MemberId, u64>`, at most one high-water mark per current
  member.

Policy defaults: 32 members and 48 KiB payload. Absolute ceilings: 4096
members and 1 MiB payload. A zero or oversized limit is rejected at group
creation with `GroupError::InvalidPolicy`.

Operations:

| Method | Epoch CAS | Effect |
| --- | --- | --- |
| `create` | n/a | creator is the only member, epoch 0 |
| `invite` | yes | stage an add, kind `Invite` |
| `propose_join` | yes | stage an add, kind `Join` |
| `remove_member` | yes | stage a remove, kind `Remove` |
| `leave` | yes | stage a remove, kind `Leave` |
| `commit` | yes | apply all pending changes, epoch += 1 exactly once |
| `receive` | message epoch | accept or reject one application message |

Invariants:

1. Every mutation checks `expected == self.epoch` first and returns
   `GroupError::StaleEpoch { expected, current }` without changing anything.
2. `commit` validates against a cloned candidate member map. It swaps the map,
   epoch and clearing of pending only after every check passes. A failed
   commit (for example `LastMember`) leaves members, epoch, pending and replay
   counters untouched.
3. A successful commit increments the epoch exactly once and clears pending.
   A second commit with the same expected epoch is stale.
4. Members are applied removals first, then additions. A pending removal frees
   a slot for a pending add in the same commit. The group can never become
   empty (`LastMember`).
5. Replay memory is one `u64` per sender, not an unbounded message cache. On
   removal the entry is dropped; on add it starts at zero.

`receive` checks, in order: group id (`WrongGroup`), epoch
(`EpochMismatch`), current membership (`UnknownSender`), payload bound
(`PayloadTooLarge`), then `seq > last_seen` (`Replay`). Only a fully accepted
message updates the high-water mark. Gaps are allowed; an unseen older number
is still rejected. Sequence zero is rejected at construction
(`ZeroSequence`). The payload is bounded at construction by the absolute
ceiling and at acceptance by the group policy.

"One commit per epoch" is a local replica rule, not distributed consensus.
Two partitioned replicas can each commit locally. When both updates reach one
authority, the first wins and the second is stale. Reconciling divergent
replicas is MLS work and is not implemented.

## 5. OpenMLS boundary

`GroupCipher` is the application-message boundary a future MLS engine
implements:

```rust
pub trait GroupCipher {
    type Error;
    fn protect(&self, context: &MessageContext, plaintext: &[u8])
        -> Result<Vec<u8>, Self::Error>;
    fn unprotect(&self, context: &MessageContext, ciphertext: &[u8])
        -> Result<Vec<u8>, Self::Error>;
}
```

`MessageContext` carries `group_id`, `epoch`, `sender` and `seq`. Implementers
must authenticate all four as associated data, derive keys per epoch, never
reuse a nonce, and enforce the payload bound.

There is **no production implementation**. The test module in `cipher.rs`
defines `NoEncryptionTestCodec`, an identity transform compiled only under
`cfg(test)`. It provides no confidentiality and no authentication. It is not
encryption, it is never shipped, and it exists only to exercise the trait in
unit tests.

A future MLS engine owns the key schedule, epoch secrets, commits, welcomes,
proposal authorization and removed-member exclusion. This crate owns the
bounded state machine, epoch CAS, envelope checks and the direct-only
transport contract.

## 6. Offline behavior

VecSpear is direct-only here: there is no relay, server or third-party queue.
An offline member receives nothing, and a send with no direct link fails
instead of being stored for later. The in-memory link is not a mailbox:
closing it clears buffered frames and refuses later sends.

An offline member can recover history only if at least one reachable peer kept
the relevant messages. No serverless design can recover data that no online
peer possesses. Delivery acknowledgements (`PeerAcknowledged`) are not
implemented; acceptance is local.

## 7. Transport contract

`GroupTransport` is a single-peer direct link abstraction:

```rust
fn send_direct(&mut self, to: MemberId, frame: &[u8]) -> Result<(), Self::Error>;
fn receive_direct(&mut self) -> Option<(MemberId, Vec<u8>)>;
```

Implementations must not relay or forward for another member, must not queue
for an offline peer (store-and-forward), and must not fan out to anyone but
the addressed peer. Sending to a non-connected peer errors.

The only implementation is `InMemoryDirectTransport`: two endpoints over one
bidirectional link, a 1 MiB harness frame bound, and no offline mailbox.
Runtime QUIC integration is not implemented.

## 8. Three-member harness results

The harness in `tests/group_foundation.rs` uses deterministic Ed25519 seeds for
members A, B and C:

- Create with A at epoch 0. Invite B and propose join for C. Commit at epoch 0
  produces epoch 1 with three members. Each member sends sequence 1 and is
  accepted; each high-water mark becomes 1.
- A-B and B-C in-memory links deliver frames. A to C returns
  `NotConnected`: there is no relay through B. B to C delivers directly.
- Remove B, commit: epoch 1 becomes 2, B is gone. A B message at epoch 2 is
  `UnknownSender`; a message at epoch 1 is `EpochMismatch`.
- A stale invite/remove/leave at epoch 0 after the commit returns
  `StaleEpoch` and changes no member, pending change or epoch.
- Replaying sequence 1 returns `Replay { last_seen: 1 }`; sequence 1 after 2 is
  also rejected; sequence 4 is accepted after 2.
- Two updates built from epoch 0 against one authority: the first commit wins
  at epoch 1, the second expected-0 commit is `StaleEpoch`. The losing
  replicas stay at epoch 0.
- A credential claiming another device id is `DeviceIdMismatch`; 4097 opaque
  bytes is `TooLarge`; exactly 4096 is accepted.
- A two-member policy rejects a third member with `GroupFull`; a pending
  removal frees the slot for a pending add in the same commit.
- An 8-byte payload policy rejects 9 bytes at acceptance without consuming a
  sequence number; 1 MiB + 1 bytes is rejected at construction.
- Transport: direct delivery works, A to C fails, close drops frames,
  self-connect fails, oversized frames fail.

## 9. Exact commands

From `G:\AI\VecSpear` in PowerShell:

```powershell
cargo test -p vecspear-group --locked --offline
```

Result: `7 passed` (unit tests in `src`), `18 passed` (integration tests in
`tests/group_foundation.rs`), `0 passed` (doc tests). 25 passed, 0 failed.

```powershell
cargo clippy -p vecspear-group --all-targets --locked --offline -- -D warnings
```

Result: `Finished` with no warnings or errors.

```powershell
cargo fmt -p vecspear-group -- --check
```

Result: clean, no output.

## 10. BLOCKED

- **OpenMLS integration** - blocked: the crate is not in the offline
  registry. Nothing was added or faked.
- **Real group encryption** - blocked: needs an integrated MLS engine; no
  production `GroupCipher` implementation exists.
- **MLS commits/welcome** - blocked: needs OpenMLS; there is no MLS commit,
  welcome, proposal or key schedule.
- **Runtime transport integration** - blocked: no QUIC/runtime
  `GroupTransport` is wired in this round; only the in-memory test link
  exists.
- **Cryptographic tests of removed-member decryption** - blocked: impossible
  without real MLS keys and commits.

## 11. Non-claims

- No confidentiality, integrity or authentication for group messages.
- No cryptographic exclusion of a removed member from future epochs.
- No transport peer authentication in this crate.
- No persistence or crash recovery of group or MLS state.
- No mesh, gossip, deduplication across peers, TTL or backpressure.
- No admin governance or proposal authorization.
- No MLS wire format or interoperability.
- Epoch CAS is a local state discipline, not distributed consensus.
- The in-memory transport is a test harness, not a production transport.

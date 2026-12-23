# Phase 3 group integration boundary (round 9)

Status: implementation + tests. Date: 2026-12-23.

Scope: `crates/vecspear-group` (`Cargo.toml`, `src/**`, `tests/**`) and this
document.

Platform of record: Windows 11, PowerShell, Rust 1.99.1. No network, no new
crates, no git operations, no relay. OpenMLS is not available in the offline
registry.

## 1. Summary

This round moves the group foundation to a usable integration boundary. It
does **not** add group encryption.

**NO group encryption exists.** `GroupCipher` remains the only cryptographic
boundary. The only non-test implementation is `UnavailableCipher`, which fails
every operation with `GroupError::CipherUnavailable` and can never fall back to
plaintext. The identity codecs used by tests are test doubles with no
confidentiality or authentication, and are not encryption.

Added in this round:

- `GroupSession<C, T>`: composes `GroupState`, a `GroupCipher` and a
  `GroupTransport`. Sends protected payloads only to current members at the
  current epoch over direct links; receives through a fixed validation order
  before calling the cipher.
- `GroupEnvelope`: a versioned, bounded, magic-prefixed wire shape with a
  fixed header and an opaque protected payload.
- Typed `GroupError` variants for envelope structure, sender mismatch,
  unavailable cipher, cipher rejection and transport failure (on top of the
  existing stale-epoch, unknown-member, replay and oversized variants).
- `InMemoryDirectTransport::mesh`: one endpoint per member, each directly
  linked to every other member, still with no relay and no offline mailbox.
- Eight session-level integration tests.

No dependency was added. `Cargo.toml` is unchanged.

## 2. Implemented vs blocked

| Area | This round | State |
| --- | --- | --- |
| Versioned envelope with magic and bounds | `GroupEnvelope::new/decode/encode` | Implemented |
| Session composition | `GroupSession` over state + cipher + transport | Implemented |
| Send to current members at current epoch | `GroupSession::send` | Implemented |
| Receive validation order | group, epoch, sender/peer, membership, replay, cipher | Implemented |
| Typed errors | stale epoch, unknown member, replay, oversized, cipher unavailable, cipher rejected, transport failed | Implemented |
| Direct multi-peer test transport | `InMemoryDirectTransport::mesh` | Implemented |
| Offline member behavior | typed transport error, no queue | Implemented and documented |
| Cipher boundary | `GroupCipher`, `UnavailableCipher` | Boundary only |
| MLS welcome / commit | - | **Blocked**: no OpenMLS |
| MLS epoch secrets | - | **Blocked**: no OpenMLS |
| MLS application AEAD | - | **Blocked**: no OpenMLS |
| Real group encryption | - | **Blocked**: no MLS engine |
| Cryptographic removed-member exclusion | - | **Blocked**: no MLS keys/commits |
| Runtime QUIC transport | - | **Blocked**: not in this round |
| Persistence of group or MLS state | - | Not implemented |

## 3. Envelope format

`GroupEnvelope` is VecSpear's own shape, not an MLS message. All integers are
big-endian. Header length is 121 bytes.

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | magic `b"VSGM"` |
| 4 | 1 | version, currently `1` |
| 5 | 32 | group id |
| 37 | 8 | epoch (`u64`) |
| 45 | 64 | sender device id as lowercase hex ASCII |
| 109 | 8 | per-sender sequence (`u64`, non-zero) |
| 117 | 4 | payload length (`u32`) |
| 121 | n | opaque payload produced by the cipher |

Rules:

1. `GroupEnvelope::new` rejects sequence zero (`ZeroSequence`) and payloads
   over `MAX_ENVELOPE_PAYLOAD_BYTES` (the absolute 1 MiB application ceiling;
   cipher expansion such as an authentication tag counts against it).
2. `GroupEnvelope::decode` checks the header length first, then magic
   (`BadMagic`), version (`UnsupportedEnvelopeVersion`), sender hex
   (`InvalidEnvelopeSender`), non-zero sequence, and the declared payload
   length against the hard bound (`PayloadTooLarge`).
3. The declared length must equal the bytes actually present. Short frames are
   `TruncatedEnvelope`; extra bytes are `TrailingEnvelopeBytes`. Nothing is
   allocated from a declared length alone.
4. No parser exists for MLS wire messages, and this envelope carries no key
   package, proposal, commit or welcome.

## 4. Session state machine

`GroupSession<C, T>` owns one member's state replica, cipher and transport
endpoint. `local` must be a current member at construction
(`UnknownMember` otherwise).

Send (`GroupSession::send`):

1. Local member must still be in the state.
2. Plaintext must fit `policy.max_payload_bytes` (`PayloadTooLarge`).
3. Allocate the next local sequence, or `SequenceExhausted`.
4. Build `MessageContext { group_id, epoch, sender, seq }`.
5. Call `cipher.protect`. Failure maps into `GroupError` and consumes no
   sequence.
6. Wrap the protected bytes in a `GroupEnvelope`, then consume the sequence.
   A protected frame exists at this point and a partial fan-out cannot be
   rolled back.
7. For each current member except `local`, in member order, call
   `transport.send_direct`. The first failure returns
   `TransportFailed { peer, detail }`. There is no relay, no queue and no
   discovery payload.
8. Return `SentMessage { epoch, seq, recipients }`.

Receive (`GroupSession::receive` / `receive_frame`):

1. Take at most one `(from, frame)` from the transport; `None` means idle.
2. Decode the envelope (structure and bounds above).
3. Group id must match: `WrongGroup`.
4. Epoch must match exactly: `EpochMismatch`. The session never advances or
   rewinds its epoch from a message.
5. Envelope sender must equal the directly delivering peer:
   `SenderMismatch`.
6. Sender must be a current member: `UnknownSender`.
7. Sequence must exceed the per-sender high-water mark: `Replay`.
8. Call `cipher.unprotect` with the context. `CipherUnavailable` and
   `CipherRejected` leave the high-water mark unchanged.
9. Rebuild the message with the plaintext and call `GroupState::receive`,
   which re-validates and commits the sequence only on success. The plaintext
   policy bound is enforced here.

Invariants:

- A rejected message never consumes a sequence number.
- A stale epoch can never overwrite a newer local replica.
- Sequence numbers are monotonic, not contiguous. Gaps are allowed.
- Sequence state is per session and not persisted; a restarted session cannot
  know what peers already accepted.

## 5. OpenMLS boundary

`GroupCipher` is the only cryptographic boundary:

```rust
pub trait GroupCipher {
    type Error;
    fn protect(&self, context: &MessageContext, plaintext: &[u8])
        -> Result<Vec<u8>, Self::Error>;
    fn unprotect(&self, context: &MessageContext, ciphertext: &[u8])
        -> Result<Vec<u8>, Self::Error>;
}
```

Exactly what a future MLS engine must implement, and none of it exists:

1. **Welcome processing**: turn an MLS Welcome into a joined member's initial
   epoch state and key material.
2. **Commit processing**: apply Add/Remove/Update proposals, produce a Commit
   and Welcome, and advance the epoch exactly once.
3. **Epoch secrets**: derive and rotate the MLS key schedule (epoch secrets,
   sender ratchets, exporter secrets) and refuse messages from epochs whose
   secrets were erased.
4. **Application AEAD**: protect/unprotect application messages with the
   epoch's application key, authenticate every `MessageContext` field as
   associated data, and never reuse a nonce.
5. **Proposal authorization**: decide which member may add, remove or update
   whom.
6. **Removed-member exclusion**: ensure a removed member has no key for a
   later epoch.

OpenMLS is not integrated and is not in the offline registry. `UnavailableCipher`
is the only implementation outside `cfg(test)`; it returns
`CipherUnavailable` for every call. The test identity codecs live only in test
code.

## 6. Transport contract and offline behavior

`GroupTransport` is a direct link abstraction:

```rust
fn send_direct(&mut self, to: MemberId, frame: &[u8]) -> Result<(), Self::Error>;
fn receive_direct(&mut self) -> Option<(MemberId, Vec<u8>)>;
```

Implementations must not relay or forward for another member, must not queue
for an offline peer (store-and-forward), and must not fan out to anyone but the
addressed peer.

`InMemoryDirectTransport` now supports `connect(a, b)` (unchanged) and
`mesh(&members)` (all pairs directly linked). Each endpoint still sends only
over the direct link to the addressed peer. `close()` closes every link of the
endpoint and drops buffered frames.

Offline behavior:

- A disconnected member is not silently queued by the library.
- `GroupSession::send` to an unreachable member returns
  `TransportFailed { peer, detail }`.
- Retrying, waiting for reconnection or choosing another path is the caller's
  job.
- An offline member receives nothing; the library has no mailbox for it.
- Delivery acknowledgement is not implemented; acceptance is local.

## 7. Tests

Unit tests in `src` (14): epoch and id behavior, policy limits, envelope
roundtrip, bad magic/version, truncation, trailing bytes, declared oversize,
zero sequence, invalid sender, cipher boundary.

`tests/group_foundation.rs` (18, unchanged): credentials, epoch CAS, commit
atomicity, membership limits, replay, payload bounds, direct-only transport.

`tests/group_session.rs` (8):

| Test | Proves |
| --- | --- |
| `three_member_session_messaging_over_direct_mesh` | A, B and C exchange messages in both directions over direct links |
| `removed_member_is_rejected_by_membership` | A removed member on a diverged same-epoch replica is `UnknownSender` |
| `stale_epoch_envelope_is_rejected_without_state_change` | An old-epoch envelope is `EpochMismatch`; the replica stays at the new epoch |
| `replayed_envelope_is_rejected` | The same frame twice is `Replay`; a later sequence raises `last_seen` |
| `oversized_payloads_are_rejected_on_send_and_receive` | Send rejects 9 bytes over an 8-byte policy; receive rejects it without consuming the sequence |
| `cipher_failure_does_not_consume_sequence` | `UnavailableCipher` sends nothing; a rejecting cipher leaves the high-water mark unchanged and the same sequence still accepts a good payload |
| `unreachable_member_returns_typed_transport_error` | A closed direct link is `TransportFailed`; nothing is queued |
| `concurrent_epoch_change_cannot_be_overwritten_by_stale_envelope` | A stale-epoch frame cannot roll back a newer replica |

## 8. Exact command results

From `G:\AI\VecSpear` in PowerShell:

```powershell
cargo test -p vecspear-group --locked --offline
```

Result: `14 passed` (unit), `18 passed` (`group_foundation`), `8 passed`
(`group_session`), `0 passed` (doc tests). 40 passed, 0 failed.

```powershell
cargo clippy -p vecspear-group --all-targets --locked --offline -- -D warnings
```

Result: `Finished` with no warnings or errors.

```powershell
cargo fmt -p vecspear-group -- --check
```

Result: clean, no output.

## 9. Non-claims

- No confidentiality, integrity or authentication for group messages.
- No ciphertext production from the crate outside test code; the only
  non-test cipher is unavailable.
- No cryptographic exclusion of a removed member from future epochs.
- No MLS welcome, commit, proposal, key schedule or wire interoperability.
- No transport peer authentication in this crate.
- `SenderMismatch` compares the envelope field with the direct transport peer;
  it is not a cryptographic sender proof. A shared epoch key could not
  distinguish members anyway until MLS sender authentication exists.
- No persistence or crash recovery of group, sequence or MLS state.
- No relay, server, third-party queue, mailbox, discovery or gossip.
- No delivery acknowledgement or retransmission; retry is the caller's job.
- Epoch CAS is a local state discipline, not distributed consensus.
- The in-memory mesh is a test harness, not a production transport.

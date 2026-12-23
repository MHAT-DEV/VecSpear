# ADR 0037: Resume persistence stays behind an application-supplied sealed store

- Status: Accepted (Round 19)
- Date: 2026-12-23
- Related: ADR 0016 (encrypted identity storage), ADR 0036 (recovery-aware
  messaging)

## Context

`Outbox` keeps application payloads for unacknowledged messages. Writing those
payloads to disk in plaintext would be a security regression: anyone who can
read the file could read message contents, and a crash could expose a partial
record. VecSpear has no key-management authority for application message
storage, and inventing a local encryption scheme is out of scope.

## Decision

1. Production persistence is **deferred**. No file-backed Outbox is shipped.
2. `vecspear_transport::resume::DurableResumeStore` defines the required
   interface: `load`, atomic `store` and `clear` of already-sealed bytes.
3. The implementation contract is explicit: encrypt and authenticate at rest,
   write atomically, detect corruption, and enforce retention. The application
   owns the key and the storage backend (OS vault, encrypted database, ...).
4. Without a store, pending entries are lost on process restart. That is
   reported as loss of in-memory state, never as delivery. Acknowledgements in
   the outbox history are also lost, so a restarted sender may resend an
   already-acknowledged id. The receiver's bounded dedup window suppresses most
   repeats, but exactly-once is still not claimed.
5. If persistence is added later, it must restore message ids and
   acknowledgement state, never regenerate ids, and must be opt-in.

## Consequences

- Crash consistency is unchanged from Round 18: in-memory only.
- Applications that need durability can implement the trait with their own
  encrypted storage, but VecSpear does not yet serialize or restore Outbox
  through it. That serialization is the remaining work.
- No plaintext payload ever reaches a VecSpear-managed file.

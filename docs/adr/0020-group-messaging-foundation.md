# ADR 0020: Group messaging foundation with OpenMLS as the cryptographic engine

- Status: accepted for the boundary; OpenMLS integration blocked
- Date: 2026-12-23
- Deciders: VecSpear maintainers

## Context

`planned.md` Phase 3 requires group creation, invitation, membership changes,
encrypted group messages, replay protection and a bounded mesh. The repository
mandates OpenMLS for group key management. OpenMLS is not present in the offline
cargo registry, and the workspace has no network authorization, so it cannot be
compiled, tested or integrated in this environment.

Implementing group encryption by hand would violate the no-custom-crypto rule.
Doing nothing would leave no Rust-owned boundary for the later MLS work.

## Decision

1. A new workspace crate, `vecspear-group`, owns the Rust-side group boundary:
   `GroupId`, `MemberId` (= `DeviceId`), `Epoch`, bounded `GroupCredential`,
   `GroupPolicy`, epoch-CAS `GroupState`, bounded `GroupMessage` and replay
   rejection.
2. A `GroupCredential` binds an opaque MLS credential to an authenticated
   VecSpear `DeviceId` and `DevicePublicKey`; construction rejects a device id
   that is not derived from the public key. A transport connection alone is
   never accepted as membership proof.
3. Every membership mutation takes an expected epoch. A commit advances the
   epoch exactly once; a stale update returns `StaleEpoch` and changes nothing.
   This is local state discipline, not distributed consensus.
4. `GroupCipher` is the cryptographic boundary. It has no production
   implementation in this round. OpenMLS will implement the real engine later.
   The only harness codec is an identity transform compiled under `cfg(test)`
   and named as non-encryption.
5. `GroupTransport` forbids relays and third-party queues. Only an in-memory
   direct test transport exists; runtime QUIC integration is not implemented.
6. No custom group key schedule, no plaintext production API and no claim that
   removed members are cryptographically excluded.

## Alternatives considered

- **Hand-rolled group encryption**: rejected; violates the OpenMLS and
  no-custom-crypto requirements.
- **Vendor OpenMLS into the repository**: impossible offline without the crate
  sources and authorization.
- **Stop Phase 3 entirely**: rejected; the credential/epoch/replay boundary and
  its tests are usable groundwork and do not pretend to be MLS.
- **Fake MLS with a test cipher in production**: rejected; the test harness is
  `cfg(test)` only and the crate documents the absence of encryption.

## Consequences

- Group messaging acceptance criteria that need OpenMLS are BLOCKED, not
  passed: no MLS commits/welcome, no real encryption, no cryptographic
  removed-member exclusion.
- The crate provides state-machine and credential-binding tests only.
- No persistence, mesh/gossip, admin governance or runtime transport exists.
- Once OpenMLS is available, it plugs in behind `GroupCipher` and the existing
  `DeviceSigner`/identity binding; an ADR update is required.

## Verification

- `cargo test -p vecspear-group --locked --offline`: 25 passed (7 unit,
  18 integration).
- `cargo clippy -p vecspear-group --all-targets --locked --offline -- -D warnings`:
  clean.
- Details and non-claims: `docs/proposals/phase3-group-foundation.md`.

## Round 10 update

Proposals now carry an expected epoch and creator; creator rules are validated, pending changes are bounded, and commit application is all-or-nothing on a planned state. This remains single-authority state discipline. OpenMLS is still not integrated and no group encryption exists. Details: `docs/proposals/phase3-group-round9.md` and `docs/getting-started.md`.

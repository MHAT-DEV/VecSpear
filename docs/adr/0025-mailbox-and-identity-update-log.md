# ADR 0025: Opaque-ciphertext mailbox and durable identity-update knowledge

Status: accepted (Round 12)
Date: 2026-12-23

## Context

Offline peers cannot receive anything over a direct session. Round 11 had no
storage path at all, and identity rotation was local: an `IdentityUpdate` could
be signed and verified, but nothing recorded a chain durably or merged it
between replicas. Revocation was an in-process registry with no remote record.

Adding a mailbox is a product-invariant decision. The direct-first rule forbids
a relay, proxy or third-party overlay carrying application payloads, and no
custom cryptography may be written.

## Decision

1. `vecspear-mailbox` is an optional storage crate, not a data path. It stores
   opaque ciphertext produced elsewhere, never decrypts or parses it, and never
   forwards it to a session. A stored message is not a delivery
   acknowledgement.
2. Access is authorized by a domain-separated challenge signed with the
   existing Ed25519 `DeviceKey`/`DevicePublicKey` primitives. The envelope binds
   owner, action, message id, nonce and expiry. It is authentication only, not
   encryption and not a new signature scheme.
3. Two providers exist: `InMemoryMailbox` and `FileMailbox` (self-hosted
   directory, atomic temp-file plus rename). Quotas, message size, TTL, page
   size and mailbox count are bounded.
4. `vecspear-identity::update_log` records verified `IdentityUpdate` chains
   durably. Each step stores its signed fields and signature; load, merge and
   validation reconstruct the update with `IdentityUpdate::from_parts` and
   re-verify it against the running chain head. Generations are monotonic and a
   rollback is rejected.
5. Revocation knowledge is a local trusted-set marker with
   `Known`/`Unknown`/`Stale`. There is deliberately no `NotRevoked` variant.
   The lifecycle has no remotely verifiable signed revocation record, so none
   was invented. `Unknown` never means "valid".

## Rejected alternatives

- **Live relay or store-and-forward forwarding.** Violates the direct-first
  invariant and would make a server a data path.
- **Provider-side encryption or decryption.** The provider must not hold keys
  or plaintext; callers own end-to-end protection.
- **Custom revocation or identity signature format.** Forbidden; reuse the
  existing Ed25519 primitives or report the missing primitive.
- **Treating a mailbox write as delivery.** It is storage only; the recipient
  must fetch and acknowledge separately.
- **Treating a loaded chain as trusted without re-verification.** The first
  implementation dropped signatures after insert; that is now fixed.
- **Unbounded replay or dedup sets.** Both are bounded windows with documented
  weakening.

## Consequences

- An offline peer can retrieve ciphertext later, but nothing is delivered
  automatically and no acknowledgement is implied.
- The provider sees metadata: owner, message id, size, sequence and timing.
  `MailboxStore::stats` is unauthenticated provider metadata and must be
  protected by any deployment that exposes it.
- The auth envelope does not bind ciphertext bytes. End-to-end integrity is the
  caller's responsibility; a malicious provider can substitute ciphertext.
- Nonce replay protection is in-process and forgotten on restart; challenges
  are short-lived.
- The file provider assumes one writer per mailbox directory; quota checks can
  race across processes.
- Identity chains are durable and cryptographically re-checked, but there is
  no gossip, CRL or peer notification. An offline device may hold stale
  revocation knowledge until it synchronizes. Nothing claims otherwise.
- No mailbox delivery integration exists in the runtime yet.

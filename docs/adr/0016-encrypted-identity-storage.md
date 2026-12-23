# ADR 0016: Encrypted identity storage with an OS-protected data key

- Status: accepted
- Date: 2026-12-23
- Deciders: VecSpear maintainers
- Amends: ADR 0015

## Context

ADR 0015 stores the 32-byte Ed25519 seed as a plaintext version 1 file protected
only by filesystem permissions. Round 6 documented that as the main identity
residual: a copied file, backup, snapshot or disk image is a full identity
compromise, and Windows ACL inheritance is not verified.

Round 7 requires authenticated encryption with an independently managed key.
The workspace is offline and already vendors `ring 0.17.14` (through rustls)
and `windows-sys 0.61.2` (through tokio/mio). No new crate may be downloaded.

## Decision

1. The identity file gains a version 2 record, exactly 100 bytes:
   magic `VSPK`, big-endian `u16` version 2, algorithm byte (1 = AES-256-GCM),
   flags byte, 12-byte random nonce, 32-byte Ed25519 public key, then the
   32-byte seed encrypted in place with a 16-byte tag.
2. The whole 52-byte header (including nonce and public key) is the AEAD
   associated data. After decryption the public key is derived from the seed
   and must equal the authenticated header value; otherwise
   `PublicKeyMismatch`.
3. Nonces come from `ring::rand::SystemRandom`, are never all-zero and are
   tracked in a bounded process-local recent set. Saves are create-only, so a
   path is written at most once.
4. `StorageKeyProvider` is the key-management boundary. It returns a
   `Zeroizing<[u8; 32]>` data key and a non-secret description. The data key is
   never stored in plaintext.
5. On Windows, `WindowsDpapiKeyProvider` generates the data key from the OS
   CSPRNG, wraps it with `CryptProtectData` (current user, current machine,
   fixed VecSpear entropy) and stores only the wrapped blob in
   `<identity>.keywrap`, create-new. DPAPI plaintext output is zeroized before
   `LocalFree`. If the identity exists without its wrapped key, the provider
   fails closed and never creates a replacement key.
6. `EncryptedFileKeyStore` implements `KeyStore` over the version 2 record.
   `FileKeyStore` remains as the explicit plaintext development/desktop
   baseline and is documented as unsuitable for production.
7. Migration is explicit, non-destructive and verified:
   `migrate_plaintext_to_encrypted(source, target, provider)` refuses an
   existing target, writes and re-reads the target, checks the same
   `DeviceId`, leaves the source byte-identical and removes only a target it
   created on failure. The caller decides when to delete the source.
8. On platforms without a provider, the encrypted store returns
   `KeyProviderUnavailable`. There is no plaintext fallback.

## Alternatives considered

- **Keep plaintext storage**: rejected; it is the residual this round exists to
  remove.
- **Password-based KDF (Argon2/scrypt/PBKDF2)**: no KDF crate is available
  offline, and a hand-rolled KDF or password UX is not acceptable.
- **Derive the key from machine or user identifiers**: rejected; predictable.
- **Store the raw data key beside the file**: rejected; the sidecar holds only a
  DPAPI-wrapped key.
- **Embed the wrapped key in the identity record**: possible, but separating the
  wrapped key lets it be rotated/deleted independently and keeps the identity
  record a pure AEAD payload. The sidecar must be backed up with the identity.
- **Full platform-vault adapter now**: only Windows DPAPI is available and
  testable on this host; Keychain, Android Keystore and Secret Service remain
  specified only.

## Consequences

- Windows production storage is encrypted at rest and the key is protected by
  the user's DPAPI profile. A stolen identity file alone is not usable.
- DPAPI blobs are user- and machine-bound. Restoring on another user or machine
  fails closed with a typed error; it never regenerates the identity.
- The wrapped-key sidecar is part of the backup set. Losing it while keeping the
  identity makes the identity unrecoverable, deliberately.
- `clear` removes the identity but not the sidecar, and is not a secure erase.
  Rollback to an older valid identity+sidecar pair is not detected.
- Non-Windows platforms have no production key provider in this round: the
  encrypted path is available but returns a typed error. Plaintext remains only
  as an explicit development adapter.
- `ring`'s internal key-schedule zeroization is not guaranteed by its API.

## Verification

- `crates/vecspear-identity/tests/keystore_encrypted.rs` (Windows DPAPI):
  roundtrip, persistent wrapped key, fail-closed missing sidecar, tampering.
- `crates/vecspear-identity/tests/keystore_security.rs`: no seed in the
  encrypted file, wrong key/nonce/header/ciphertext rejected, provider
  unavailable, no rewrite on failure.
- `crates/vecspear-identity/tests/keystore.rs`: explicit migration keeps the
  source, refuses an existing target and leaves no valid target on failure.
- Full workspace gates in `docs/proposals/identity-storage-round7.md`.

## Round 10 update

The Windows key file and keywrap sidecar now receive a protected owner-only DACL (current user SID, inheritance removed) before any secret is written, and the DACL is verified by independent read-back. Loose DACLs are repaired on read; failures are typed. The sidecar uses a versioned `VSKW` envelope with legacy bare-DPAPI reads, and `clear` intentionally keeps the sidecar. Details: `docs/proposals/storage-hardening-round10.md`.

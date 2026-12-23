//! Application-message protection boundary.
//!
//! This module intentionally contains **no production cipher**. A future MLS
//! engine (OpenMLS) implements [`GroupCipher`] with epoch keys managed by the
//! group state machine. Until then, group messages have no confidentiality or
//! integrity protection.
//!
//! # What OpenMLS must implement later
//!
//! None of the following exists in this crate:
//!
//! - **Welcome processing**: turn an MLS Welcome into a joined member's
//!   initial epoch state and key material.
//! - **Commit processing**: apply Add/Remove/Update proposals, produce a
//!   Commit and Welcome, and advance the epoch exactly once.
//! - **Epoch secrets**: derive and rotate the MLS key schedule (epoch
//!   secrets, sender ratchets, exporter secrets) and refuse messages from
//!   epochs whose secrets were erased.
//! - **Application AEAD**: protect and unprotect application messages with
//!   the epoch's application key, authenticating every
//!   [`MessageContext`] field as associated data and never reusing a nonce.
//! - **Proposal authorization**: decide which member may add, remove or
//!   update whom.
//! - **Removed-member exclusion**: ensure a removed member has no key for a
//!   later epoch.
//!
//! OpenMLS is not integrated and is not present in the offline registry.
//! [`UnavailableCipher`] is the only implementation outside `cfg(test)`; it
//! fails every operation and cannot fall back to plaintext.

use crate::id::{Epoch, GroupId, MemberId};
use crate::state::GroupError;

/// Metadata that a cipher implementation must authenticate with the payload.
///
/// Binding these fields prevents a ciphertext from being replayed into another
/// group, epoch, sender or sequence slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageContext {
    /// Group the message belongs to.
    pub group_id: GroupId,
    /// Epoch whose key protects the message.
    pub epoch: Epoch,
    /// Member that sent the message.
    pub sender: MemberId,
    /// Per-sender sequence number.
    pub seq: u64,
}

/// Protection of application messages with epoch keys.
///
/// # Contract for implementers
///
/// - Authenticate every [`MessageContext`] field as associated data.
/// - Use keys derived by the MLS engine for the message's epoch; never reuse a
///   nonce with the same key.
/// - Reject ciphertexts from epochs the state machine no longer accepts.
/// - Enforce the group payload bound before returning plaintext.
///
/// There is no implementation of this trait in the crate outside
/// `cfg(test)`. The test codec is an identity transform and must never be
/// described as encryption.
pub trait GroupCipher {
    /// Error returned by the implementation.
    type Error;

    /// Encrypt and authenticate `plaintext` for `context`.
    fn protect(&self, context: &MessageContext, plaintext: &[u8]) -> Result<Vec<u8>, Self::Error>;

    /// Authenticate and decrypt `ciphertext` for `context`.
    fn unprotect(
        &self,
        context: &MessageContext,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, Self::Error>;
}

/// A cipher that never performs cryptography.
///
/// Every operation fails with [`GroupError::CipherUnavailable`]. It is the
/// only [`GroupCipher`] implementation in this crate outside `cfg(test)`; it
/// lets a [`GroupSession`](crate::GroupSession) be assembled before an MLS
/// engine is integrated and guarantees that such a session can never fall back
/// to sending plaintext.
pub struct UnavailableCipher;

impl GroupCipher for UnavailableCipher {
    type Error = GroupError;

    fn protect(
        &self,
        _context: &MessageContext,
        _plaintext: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Err(GroupError::CipherUnavailable)
    }

    fn unprotect(
        &self,
        _context: &MessageContext,
        _ciphertext: &[u8],
    ) -> Result<Vec<u8>, Self::Error> {
        Err(GroupError::CipherUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Identity transform used only to exercise state transitions in tests.
    ///
    /// It provides no confidentiality and no authentication. It is not
    /// encryption and is never compiled outside `cfg(test)`.
    struct NoEncryptionTestCodec;

    impl GroupCipher for NoEncryptionTestCodec {
        type Error = std::convert::Infallible;

        fn protect(
            &self,
            _context: &MessageContext,
            plaintext: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(plaintext.to_vec())
        }

        fn unprotect(
            &self,
            _context: &MessageContext,
            ciphertext: &[u8],
        ) -> Result<Vec<u8>, Self::Error> {
            Ok(ciphertext.to_vec())
        }
    }

    fn context(seq: u64) -> MessageContext {
        MessageContext {
            group_id: GroupId::from_bytes([1u8; crate::GROUP_ID_LEN]),
            epoch: Epoch::new(3),
            sender: MemberId::new(vecspear_identity::DeviceId::from_public_key(&[2u8; 32])),
            seq,
        }
    }

    #[test]
    fn identity_test_codec_roundtrips() {
        let codec = NoEncryptionTestCodec;
        let context = context(1);
        let protected = codec.protect(&context, b"hello").unwrap();
        assert_eq!(protected, b"hello");
        assert_eq!(codec.unprotect(&context, &protected).unwrap(), b"hello");
    }

    #[test]
    fn unavailable_cipher_never_falls_back_to_plaintext() {
        let cipher = UnavailableCipher;
        let context = context(1);
        assert_eq!(
            cipher.protect(&context, b"hello").unwrap_err(),
            GroupError::CipherUnavailable
        );
        assert_eq!(
            cipher.unprotect(&context, b"hello").unwrap_err(),
            GroupError::CipherUnavailable
        );
    }
}

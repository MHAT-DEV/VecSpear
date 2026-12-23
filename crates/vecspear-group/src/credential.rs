//! Identity-bound group credentials.
//!
//! A credential is only accepted when its claimed member identifier is the
//! device identifier derived from its public key. Callers cannot construct a
//! credential with mismatched fields because the fields are private.

use std::fmt;

use vecspear_identity::DevicePublicKey;

use crate::id::MemberId;

/// Maximum accepted size of the opaque credential bytes.
///
/// The bytes are a placeholder for the future MLS credential (for example a
/// serialized key package reference). They are opaque to this crate.
pub const MAX_CREDENTIAL_BYTES: usize = 4096;

/// A member credential bound to an authenticated device identity.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupCredential {
    device_id: MemberId,
    public_key: DevicePublicKey,
    credential: Vec<u8>,
}

impl GroupCredential {
    /// Build a credential, rejecting a mismatched identity or oversized bytes.
    ///
    /// The device binding is checked before the length so a credential that
    /// claims the wrong identity is always reported as
    /// [`CredentialError::DeviceIdMismatch`].
    pub fn new(
        device_id: MemberId,
        public_key: DevicePublicKey,
        credential: Vec<u8>,
    ) -> Result<Self, CredentialError> {
        let derived = MemberId::new(public_key.device_id());
        if device_id != derived {
            return Err(CredentialError::DeviceIdMismatch {
                claimed: device_id,
                derived,
            });
        }
        if credential.len() > MAX_CREDENTIAL_BYTES {
            return Err(CredentialError::TooLarge {
                len: credential.len(),
                max: MAX_CREDENTIAL_BYTES,
            });
        }
        Ok(Self {
            device_id,
            public_key,
            credential,
        })
    }

    /// Build a credential from a public key, deriving the member identifier.
    pub fn from_public_key(
        public_key: DevicePublicKey,
        credential: Vec<u8>,
    ) -> Result<Self, CredentialError> {
        Self::new(
            MemberId::new(public_key.device_id()),
            public_key,
            credential,
        )
    }

    /// The authenticated member this credential belongs to.
    pub fn device_id(&self) -> MemberId {
        self.device_id
    }

    /// The member's Ed25519 public key.
    pub fn public_key(&self) -> DevicePublicKey {
        self.public_key
    }

    /// Opaque credential bytes. Never interpreted by this crate.
    pub fn credential_bytes(&self) -> &[u8] {
        &self.credential
    }

    /// Length of the opaque credential bytes.
    pub fn credential_len(&self) -> usize {
        self.credential.len()
    }
}

impl fmt::Debug for GroupCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupCredential")
            .field("device_id", &self.device_id)
            .field("public_key", &self.public_key)
            .field("credential_len", &self.credential.len())
            .finish()
    }
}

/// Why a [`GroupCredential`] cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// The claimed member id is not the device id derived from the key.
    #[error("credential device id {claimed} does not match public key device id {derived}")]
    DeviceIdMismatch {
        /// Identifier carried by the credential.
        claimed: MemberId,
        /// Identifier derived from the public key.
        derived: MemberId,
    },
    /// The opaque credential bytes exceed the bound.
    #[error("credential is {len} bytes, max {max}")]
    TooLarge {
        /// Provided length.
        len: usize,
        /// Hard bound.
        max: usize,
    },
}

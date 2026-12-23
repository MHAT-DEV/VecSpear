//! Signing abstraction independent of key storage.
//!
//! [`DeviceSigner`] is the operation authentication needs: "produce a signature
//! with this device identity and tell me the public key". A software signer
//! holds a [`crate::DeviceKey`]; a hardware-backed signer can keep the private
//! key inside a vault, secure element or TPM and never export it.
//!
//! Storage ([`crate::keystore`]) and signing are separate concerns: a store
//! saves seeds, a signer signs. Hardware signers that cannot export a seed are
//! therefore not forced into the `load() -> DeviceKey` shape.

use std::fmt;

use thiserror::Error;

use crate::{DeviceKey, DevicePublicKey, SignatureBytes};

/// What a signer can do, without revealing key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignerCapabilities {
    /// The private key is held by dedicated hardware or an OS vault.
    pub hardware_backed: bool,
    /// The private key can be exported as a seed (software-backed only).
    pub exportable: bool,
    /// An unlock step (user presence, PIN, OS prompt) may be required.
    pub requires_unlock: bool,
}

impl SignerCapabilities {
    /// Capabilities of a software signer holding an in-process Ed25519 key.
    pub const SOFTWARE: Self = Self {
        hardware_backed: false,
        exportable: true,
        requires_unlock: false,
    };
}

/// A device identity that can sign without exposing its private key.
///
/// Implementations must be usable from several threads and must never put key
/// material in `Debug`, error text or returned identifiers.
pub trait DeviceSigner: Send + Sync {
    /// The public identity of this signer.
    fn public_key(&self) -> DevicePublicKey;

    /// Sign `message` with the device identity.
    ///
    /// # Errors
    ///
    /// Returns a typed [`SignerError`] when the backend is unavailable,
    /// locked, denied, invalidated or does not support the operation. Callers
    /// must not fall back to another key.
    fn sign(&self, message: &[u8]) -> Result<SignatureBytes, SignerError>;

    /// What this signer can do. Defaults to [`SignerCapabilities::SOFTWARE`].
    fn capabilities(&self) -> SignerCapabilities {
        SignerCapabilities::SOFTWARE
    }
}

/// A software identity is itself a signer: it holds an in-process Ed25519 key.
impl DeviceSigner for crate::DeviceKey {
    fn public_key(&self) -> DevicePublicKey {
        crate::DeviceKey::public_key(self)
    }

    fn sign(&self, message: &[u8]) -> Result<SignatureBytes, SignerError> {
        Ok(crate::DeviceKey::sign(self, message))
    }
}

/// A software-backed signer that holds a [`DeviceKey`] in process memory.
///
/// This is the in-process baseline for callers that want the [`DeviceSigner`]
/// shape without a hardware backend. The private key stays inside the wrapped
/// key, and `Debug` is redacted.
pub struct SoftwareSigner(DeviceKey);

impl SoftwareSigner {
    /// Wrap an existing software key.
    pub fn new(key: DeviceKey) -> Self {
        Self(key)
    }

    /// Reconstruct from a 32-byte seed.
    ///
    /// Callers are responsible for keeping the seed confidential.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(DeviceKey::from_seed(seed))
    }
}

impl DeviceSigner for SoftwareSigner {
    fn public_key(&self) -> DevicePublicKey {
        self.0.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<SignatureBytes, SignerError> {
        Ok(self.0.sign(message))
    }
}

impl fmt::Debug for SoftwareSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SoftwareSigner(<redacted>)")
    }
}

/// Typed signer failures.
///
/// Variants carry a non-secret backend label only. They never carry key bytes,
/// vault blobs or platform error payloads that could contain secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum SignerError {
    /// The backend or key is not available in this process.
    #[error("signer backend {backend} is unavailable")]
    Unavailable {
        /// Non-secret backend label, such as `software` or `dpapi`.
        backend: &'static str,
    },
    /// The key exists but is locked until the user unlocks it.
    #[error("signer backend {backend} is locked")]
    Locked {
        /// Non-secret backend label.
        backend: &'static str,
    },
    /// The platform invalidated the key (reset, policy, removed hardware).
    #[error("signer backend {backend} invalidated the key")]
    Invalidated {
        /// Non-secret backend label.
        backend: &'static str,
    },
    /// The backend cannot perform this operation (algorithm or capability).
    #[error("signer backend {backend} does not support this operation")]
    Unsupported {
        /// Non-secret backend label.
        backend: &'static str,
    },
    /// The user or platform denied the operation.
    #[error("signer backend {backend} denied the operation")]
    Denied {
        /// Non-secret backend label.
        backend: &'static str,
    },
    /// The produced signature failed an internal self-check.
    #[error("signer produced an invalid signature")]
    InvalidSignature,
}

#[cfg(test)]
mod tests {
    use super::*;

    const MOCK_BACKEND: &str = "mock-hardware";

    /// How the mock backend answers `sign`.
    #[derive(Clone, Copy)]
    enum MockBehavior {
        Sign,
        Fail(SignerError),
    }

    /// Hardware-shaped signer for tests.
    ///
    /// It wraps a software key so tests can produce real signatures, but it
    /// advertises hardware capabilities and can return any typed error. The
    /// private key is never exposed: no accessor, redacted `Debug`.
    struct MockHardwareSigner {
        key: DeviceKey,
        behavior: MockBehavior,
    }

    impl MockHardwareSigner {
        fn new(seed: [u8; 32]) -> Self {
            Self {
                key: DeviceKey::from_seed(&seed),
                behavior: MockBehavior::Sign,
            }
        }

        fn failing(error: SignerError) -> Self {
            Self {
                key: DeviceKey::from_seed(&[0x5a; 32]),
                behavior: MockBehavior::Fail(error),
            }
        }
    }

    impl fmt::Debug for MockHardwareSigner {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("MockHardwareSigner(<redacted>)")
        }
    }

    impl DeviceSigner for MockHardwareSigner {
        fn public_key(&self) -> DevicePublicKey {
            self.key.public_key()
        }

        fn sign(&self, message: &[u8]) -> Result<SignatureBytes, SignerError> {
            match self.behavior {
                MockBehavior::Sign => Ok(self.key.sign(message)),
                MockBehavior::Fail(error) => Err(error),
            }
        }

        fn capabilities(&self) -> SignerCapabilities {
            SignerCapabilities {
                hardware_backed: true,
                exportable: false,
                requires_unlock: true,
            }
        }
    }

    fn all_errors() -> [SignerError; 6] {
        [
            SignerError::Unavailable {
                backend: MOCK_BACKEND,
            },
            SignerError::Locked {
                backend: MOCK_BACKEND,
            },
            SignerError::Invalidated {
                backend: MOCK_BACKEND,
            },
            SignerError::Unsupported {
                backend: MOCK_BACKEND,
            },
            SignerError::Denied {
                backend: MOCK_BACKEND,
            },
            SignerError::InvalidSignature,
        ]
    }

    #[test]
    fn software_signer_signs_and_reports_software_capabilities() {
        let signer = SoftwareSigner::from_seed(&[7u8; 32]);
        assert_eq!(signer.capabilities(), SignerCapabilities::SOFTWARE);
        let signature = signer.sign(b"software payload").unwrap();
        signer
            .public_key()
            .verify(b"software payload", &signature)
            .unwrap();
    }

    #[test]
    fn mock_hardware_signer_reports_hardware_capabilities() {
        let signer = MockHardwareSigner::new([7u8; 32]);
        assert_eq!(
            signer.capabilities(),
            SignerCapabilities {
                hardware_backed: true,
                exportable: false,
                requires_unlock: true,
            }
        );
    }

    #[test]
    fn mock_hardware_signer_signs_correctly() {
        let signer = MockHardwareSigner::new([7u8; 32]);
        let signature = signer.sign(b"hardware payload").unwrap();
        signer
            .public_key()
            .verify(b"hardware payload", &signature)
            .unwrap();
    }

    #[test]
    fn mock_hardware_signer_returns_each_typed_error() {
        for error in all_errors() {
            let signer = MockHardwareSigner::failing(error);
            assert_eq!(signer.sign(b"payload").unwrap_err(), error);
        }
    }

    #[test]
    fn debug_and_errors_never_contain_seed_bytes() {
        let seed = [0xA5u8; 32];
        let seed_hex = "a5".repeat(32);
        let software = SoftwareSigner::from_seed(&seed);
        let mock = MockHardwareSigner::new(seed);

        for text in [format!("{software:?}"), format!("{mock:?}")] {
            assert!(
                !text.to_lowercase().contains(&seed_hex),
                "debug output leaked seed bytes: {text}"
            );
        }
        for error in all_errors() {
            let text = format!("{error} {error:?}").to_lowercase();
            assert!(
                !text.contains(&seed_hex),
                "error output leaked seed bytes: {text}"
            );
        }
    }
}

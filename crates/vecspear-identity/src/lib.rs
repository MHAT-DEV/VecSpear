#![deny(unsafe_code)]
//! Device identity for VecSpear.
//!
//! A device identity is an Ed25519 key pair. The [`DeviceId`] is a domain
//! separated SHA-256 hash of the public key, so it is stable across sessions
//! and safe to publish. Private key material never leaves [`DeviceKey`] except
//! through explicit signing operations.

use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::RngCore;
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub mod keystore;
pub mod lifecycle;
pub mod signer;
pub mod update_log;

#[cfg(windows)]
#[allow(unsafe_code)]
mod dpapi;

pub use keystore::{
    load_or_create_identity, FileKeyStore, KeyStore, KeyStoreError, MemoryKeyStore,
};
pub use update_log::{IdentityUpdateLog, RevocationKnowledge, SyncReport, UpdateLogError};

/// Domain separator for device identifiers.
pub const DEVICE_ID_DOMAIN: &[u8] = b"vecspear-device-id-v1";

/// Length of an Ed25519 public key in bytes.
pub const PUBLIC_KEY_LEN: usize = 32;

/// Length of an Ed25519 signature in bytes.
pub const SIGNATURE_LEN: usize = 64;

/// Stable identifier of a device: `SHA-256("vecspear-device-id-v1" || pk)`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DeviceId([u8; 32]);

impl DeviceId {
    /// Derive the identifier from a raw Ed25519 public key.
    pub fn from_public_key(public_key: &[u8; PUBLIC_KEY_LEN]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(DEVICE_ID_DOMAIN);
        hasher.update(public_key);
        Self(hasher.finalize().into())
    }

    /// Raw identifier bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Lowercase hexadecimal representation.
    pub fn to_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for byte in self.0 {
            use std::fmt::Write;
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    /// Parse a lowercase or uppercase hexadecimal identifier.
    pub fn from_hex(input: &str) -> Result<Self, IdParseError> {
        if input.len() != 64 {
            return Err(IdParseError::BadLength(input.len()));
        }
        let mut out = [0u8; 32];
        let raw = input.as_bytes();
        for (i, slot) in out.iter_mut().enumerate() {
            let hi = hex_nibble(raw[2 * i])?;
            let lo = hex_nibble(raw[2 * i + 1])?;
            *slot = (hi << 4) | lo;
        }
        Ok(Self(out))
    }
}

fn hex_nibble(byte: u8) -> Result<u8, IdParseError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(IdParseError::BadCharacter(other as char)),
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DeviceId({})", self.to_hex())
    }
}

impl Serialize for DeviceId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_hex())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for DeviceId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct IdVisitor;

        impl Visitor<'_> for IdVisitor {
            type Value = DeviceId;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("32 raw bytes or 64 hex characters")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; 32] = v
                    .try_into()
                    .map_err(|_| E::invalid_length(v.len(), &self))?;
                Ok(DeviceId(arr))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                DeviceId::from_hex(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(IdVisitor)
    }
}

/// Errors while parsing a [`DeviceId`] or public key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdParseError {
    /// Hex input had the wrong length.
    #[error("expected 64 hex characters, got {0}")]
    BadLength(usize),
    /// Non-hex character.
    #[error("invalid hex character {0:?}")]
    BadCharacter(char),
    /// Public key bytes were not a valid Ed25519 point.
    #[error("invalid Ed25519 public key")]
    InvalidPublicKey,
    /// Signature bytes were malformed.
    #[error("invalid Ed25519 signature")]
    InvalidSignature,
}

/// A device's Ed25519 signing key.
///
/// The inner key zeroizes itself on drop. `Debug` is redacted on purpose.
/// Persist it through the [`keystore`] abstraction;
/// [`DeviceKey::export_seed`] is the only way to obtain the raw seed and
/// callers must zeroize it.
pub struct DeviceKey(SigningKey);

impl DeviceKey {
    /// Generate a fresh key from the operating system CSPRNG.
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let key = SigningKey::from_bytes(&seed);
        zeroize::Zeroize::zeroize(&mut seed);
        Self(key)
    }

    /// Reconstruct from a 32-byte seed.
    ///
    /// Callers are responsible for keeping the seed confidential.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self(SigningKey::from_bytes(seed))
    }

    /// The matching public key.
    pub fn public_key(&self) -> DevicePublicKey {
        DevicePublicKey(self.0.verifying_key())
    }

    /// Identifier derived from the public key.
    pub fn device_id(&self) -> DeviceId {
        self.public_key().device_id()
    }

    /// Sign a message.
    pub fn sign(&self, message: &[u8]) -> SignatureBytes {
        SignatureBytes(self.0.sign(message).to_bytes())
    }

    /// Export the seed for secure persistence.
    ///
    /// This is deliberately the only way key material can leave the type. The
    /// returned buffer zeroizes itself on drop; callers must not copy it into
    /// an unguarded buffer.
    pub fn export_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.0.to_bytes())
    }
}

impl fmt::Debug for DeviceKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceKey(<redacted>)")
    }
}

/// A device's Ed25519 public key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DevicePublicKey(VerifyingKey);

impl DevicePublicKey {
    /// Parse raw public key bytes.
    pub fn from_bytes(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<Self, IdParseError> {
        VerifyingKey::from_bytes(bytes)
            .map(Self)
            .map_err(|_| IdParseError::InvalidPublicKey)
    }

    /// Raw public key bytes.
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.0.to_bytes()
    }

    /// Identifier derived from this key.
    pub fn device_id(&self) -> DeviceId {
        DeviceId::from_public_key(&self.0.to_bytes())
    }

    /// Verify a signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &SignatureBytes) -> Result<(), IdParseError> {
        let sig = Signature::from_bytes(&signature.0);
        self.0
            .verify_strict(message, &sig)
            .map_err(|_| IdParseError::InvalidSignature)
    }
}

impl fmt::Debug for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DevicePublicKey({})", self.device_id())
    }
}

impl fmt::Display for DevicePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.device_id().fmt(f)
    }
}

impl Serialize for DevicePublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let bytes = self.to_bytes();
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.device_id().to_hex())
        } else {
            serializer.serialize_bytes(&bytes)
        }
    }
}

impl<'de> Deserialize<'de> for DevicePublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;

        impl Visitor<'_> for KeyVisitor {
            type Value = DevicePublicKey;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 32-byte Ed25519 public key")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; 32] = v
                    .try_into()
                    .map_err(|_| E::invalid_length(v.len(), &self))?;
                DevicePublicKey::from_bytes(&arr).map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let id = DeviceId::from_hex(v).map_err(E::custom)?;
                // A string form is the device id, which is a hash and cannot be
                // turned back into a public key.
                Err(E::custom(format!(
                    "cannot reconstruct public key from device id {id}; send raw key bytes"
                )))
            }
        }

        deserializer.deserialize_any(KeyVisitor)
    }
}

/// An Ed25519 signature.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SignatureBytes([u8; SIGNATURE_LEN]);

impl SignatureBytes {
    /// Parse raw signature bytes.
    pub fn from_bytes(bytes: &[u8; SIGNATURE_LEN]) -> Self {
        Self(*bytes)
    }

    /// Raw signature bytes.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }
}

impl fmt::Debug for SignatureBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SignatureBytes(<opaque>)")
    }
}

impl Serialize for SignatureBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SigVisitor;

        impl Visitor<'_> for SigVisitor {
            type Value = SignatureBytes;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a 64-byte Ed25519 signature")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; 64] = v
                    .try_into()
                    .map_err(|_| E::invalid_length(v.len(), &self))?;
                Ok(SignatureBytes(arr))
            }
        }

        deserializer.deserialize_bytes(SigVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify_roundtrip() {
        let key = DeviceKey::generate();
        let public = key.public_key();
        let signature = key.sign(b"hello vecspear");
        public.verify(b"hello vecspear", &signature).unwrap();
    }

    #[test]
    fn tampered_message_rejected() {
        let key = DeviceKey::generate();
        let signature = key.sign(b"original");
        assert_eq!(
            key.public_key().verify(b"tampered", &signature),
            Err(IdParseError::InvalidSignature)
        );
    }

    #[test]
    fn wrong_key_rejected() {
        let signer = DeviceKey::generate();
        let other = DeviceKey::generate();
        let signature = signer.sign(b"payload");
        assert!(other.public_key().verify(b"payload", &signature).is_err());
    }

    #[test]
    fn device_id_hex_roundtrip() {
        let key = DeviceKey::generate();
        let id = key.device_id();
        let parsed = DeviceId::from_hex(&id.to_hex()).unwrap();
        assert_eq!(id, parsed);
    }

    #[test]
    fn device_id_rejects_bad_hex() {
        assert!(matches!(
            DeviceId::from_hex("zz"),
            Err(IdParseError::BadLength(2))
        ));
        let long = "z".repeat(64);
        assert!(matches!(
            DeviceId::from_hex(&long),
            Err(IdParseError::BadCharacter('z'))
        ));
    }

    #[test]
    fn seed_roundtrip_is_stable() {
        let key = DeviceKey::generate();
        let seed = key.export_seed();
        let rebuilt = DeviceKey::from_seed(&seed);
        assert_eq!(key.device_id(), rebuilt.device_id());
    }

    #[test]
    fn debug_never_prints_seed() {
        let key = DeviceKey::generate();
        let text = format!("{key:?}");
        assert_eq!(text, "DeviceKey(<redacted>)");
    }

    #[test]
    fn cbor_roundtrip_public_key_and_id() {
        let key = DeviceKey::generate();
        let public = key.public_key();
        let id = key.device_id();

        let mut buf = Vec::new();
        ciborium::into_writer(&public, &mut buf).unwrap();
        let decoded: DevicePublicKey = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(decoded, public);

        let mut buf = Vec::new();
        ciborium::into_writer(&id, &mut buf).unwrap();
        let decoded: DeviceId = ciborium::from_reader(buf.as_slice()).unwrap();
        assert_eq!(decoded, id);
    }
}

//! Identity lifecycle regressions: creation, persistence roundtrip, rotation,
//! encoding boundaries and concurrent generation.
//!
//! Phase 1 has no persistent key store yet, so these tests pin the properties a
//! future store must preserve: a reconstructed key keeps its `DeviceId`, a
//! rotated key replaces the old identity, and public encodings never turn an
//! identifier back into a key.

use std::collections::HashSet;

use vecspear_identity::{DeviceId, DeviceKey, DevicePublicKey, IdParseError, SignatureBytes};

#[test]
fn same_seed_is_same_identity_and_different_seed_is_not() {
    let a = DeviceKey::from_seed(&[1u8; 32]);
    let b = DeviceKey::from_seed(&[1u8; 32]);
    let c = DeviceKey::from_seed(&[2u8; 32]);
    assert_eq!(a.device_id(), b.device_id());
    assert_eq!(a.public_key(), b.public_key());
    assert_ne!(a.device_id(), c.device_id());
}

#[test]
fn reconstructed_key_preserves_identity_across_sessions() {
    let key = DeviceKey::from_seed(&[3u8; 32]);
    let id = key.device_id();
    let session_one_signature = key.sign(b"session one");

    // Simulate persisting the seed and rebuilding the identity in a later
    // process: the id must not change and old signatures must still verify.
    let mut seed = key.export_seed();
    let rebuilt = DeviceKey::from_seed(&seed);
    seed.fill(0);

    assert_eq!(rebuilt.device_id(), id);
    assert_eq!(rebuilt.public_key(), key.public_key());
    rebuilt
        .public_key()
        .verify(b"session one", &session_one_signature)
        .unwrap();
    let session_two_signature = rebuilt.sign(b"session two");
    key.public_key()
        .verify(b"session two", &session_two_signature)
        .unwrap();
}

#[test]
fn rotation_replaces_identity_and_invalidates_old_signatures() {
    let old = DeviceKey::from_seed(&[4u8; 32]);
    let new = DeviceKey::from_seed(&[5u8; 32]);
    assert_ne!(old.device_id(), new.device_id());

    let message = b"rotate me";
    let old_signature = old.sign(message);
    assert!(old.public_key().verify(message, &old_signature).is_ok());
    assert_eq!(
        new.public_key().verify(message, &old_signature),
        Err(IdParseError::InvalidSignature)
    );

    let new_signature = new.sign(message);
    assert_eq!(
        old.public_key().verify(message, &new_signature),
        Err(IdParseError::InvalidSignature)
    );
}

#[test]
fn concurrent_generation_yields_unique_identities() {
    let threads = 8;
    let per_thread = 32;
    let ids: Vec<DeviceId> = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    (0..per_thread)
                        .map(|_| DeviceKey::generate().device_id())
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|handle| handle.join().unwrap())
            .collect()
    });

    assert_eq!(ids.len(), threads * per_thread);
    let unique: HashSet<DeviceId> = ids.iter().copied().collect();
    assert_eq!(unique.len(), ids.len(), "identity collision");
}

#[test]
fn public_key_roundtrips_through_raw_bytes_and_cbor() {
    let public = DeviceKey::from_seed(&[6u8; 32]).public_key();
    let raw = public.to_bytes();
    assert_eq!(DevicePublicKey::from_bytes(&raw).unwrap(), public);

    let mut buf = Vec::new();
    ciborium::into_writer(&public, &mut buf).unwrap();
    let decoded: DevicePublicKey = ciborium::from_reader(buf.as_slice()).unwrap();
    assert_eq!(decoded, public);
    assert_eq!(decoded.device_id(), public.device_id());
}

#[test]
fn device_id_cbor_accepts_bytes_and_hex_text() {
    let id = DeviceKey::from_seed(&[7u8; 32]).device_id();

    let mut buf = Vec::new();
    ciborium::into_writer(&id, &mut buf).unwrap();
    let decoded: DeviceId = ciborium::from_reader(buf.as_slice()).unwrap();
    assert_eq!(decoded, id);

    // Human-readable persistence formats may store the hex text instead.
    let mut buf = Vec::new();
    ciborium::into_writer(&id.to_hex(), &mut buf).unwrap();
    let decoded: DeviceId = ciborium::from_reader(buf.as_slice()).unwrap();
    assert_eq!(decoded, id);
}

#[test]
fn invalid_public_key_bytes_are_rejected() {
    // First byte 2 leaves y = 2, which is not on the curve.
    let mut invalid = [0u8; 32];
    invalid[0] = 2;
    assert_eq!(
        DevicePublicKey::from_bytes(&invalid),
        Err(IdParseError::InvalidPublicKey)
    );
}

#[test]
fn weak_public_key_is_rejected_at_verification_not_parsing() {
    // y = 0 is a small-order point: parsing accepts it because decompression
    // succeeds, but verify_strict must reject it.
    let weak = DevicePublicKey::from_bytes(&[0u8; 32]).unwrap();
    let signature = DeviceKey::from_seed(&[1u8; 32]).sign(b"weak");
    assert_eq!(
        weak.verify(b"weak", &signature),
        Err(IdParseError::InvalidSignature)
    );
}

#[test]
fn device_id_is_a_hash_not_a_validity_proof() {
    // `DeviceId::from_public_key` hashes arbitrary bytes; only
    // `DevicePublicKey::from_bytes` validates an Ed25519 point. Code must not
    // treat a parsed DeviceId as proof that the key is valid.
    let mut bogus = [0u8; 32];
    bogus[0] = 2; // not on the curve
    assert!(DevicePublicKey::from_bytes(&bogus).is_err());
    let hashed = DeviceId::from_public_key(&bogus);
    assert_eq!(hashed, DeviceId::from_public_key(&bogus));
    assert_ne!(hashed, DeviceKey::from_seed(&[0u8; 32]).device_id());
}

#[test]
fn device_id_hex_roundtrip_is_case_insensitive() {
    let id = DeviceKey::from_seed(&[8u8; 32]).device_id();
    let lower = id.to_hex();
    assert_eq!(lower.len(), 64);
    assert_eq!(DeviceId::from_hex(&lower).unwrap(), id);
    assert_eq!(DeviceId::from_hex(&lower.to_uppercase()).unwrap(), id);

    assert!(matches!(
        DeviceId::from_hex("abc"),
        Err(IdParseError::BadLength(3))
    ));
    let bad = "z".repeat(64);
    assert!(matches!(
        DeviceId::from_hex(&bad),
        Err(IdParseError::BadCharacter('z'))
    ));
}

#[test]
fn signature_bytes_roundtrip_and_stay_bound_to_message() {
    let key = DeviceKey::from_seed(&[9u8; 32]);
    let signature = key.sign(b"bound message");
    let raw = *signature.as_bytes();
    let rebuilt = SignatureBytes::from_bytes(&raw);

    key.public_key().verify(b"bound message", &rebuilt).unwrap();
    assert_eq!(
        key.public_key().verify(b"other message", &rebuilt),
        Err(IdParseError::InvalidSignature)
    );
    assert_eq!(
        DeviceKey::from_seed(&[10u8; 32])
            .public_key()
            .verify(b"bound message", &rebuilt),
        Err(IdParseError::InvalidSignature)
    );
}

#[test]
fn public_key_text_form_is_the_device_id() {
    let public = DeviceKey::from_seed(&[11u8; 32]).public_key();
    assert_eq!(format!("{public}"), public.device_id().to_hex());
    assert!(format!("{public:?}").contains(&public.device_id().to_hex()));
}

#[test]
fn public_key_cannot_be_reconstructed_from_device_id_text() {
    let id = DeviceKey::from_seed(&[12u8; 32]).device_id();
    let mut buf = Vec::new();
    ciborium::into_writer(&id.to_hex(), &mut buf).unwrap();
    let err = ciborium::from_reader::<DevicePublicKey, _>(buf.as_slice()).unwrap_err();
    assert!(
        err.to_string().contains("cannot reconstruct public key"),
        "unexpected error: {err}"
    );
}

#[test]
fn debug_output_redacts_key_and_signature_material() {
    let key = DeviceKey::from_seed(&[13u8; 32]);
    let signature = key.sign(b"secret");
    let seed = key.export_seed();
    let seed_hex: String = seed.iter().map(|byte| format!("{byte:02x}")).collect();

    let key_debug = format!("{key:?}");
    assert_eq!(key_debug, "DeviceKey(<redacted>)");
    assert!(!key_debug.contains(&seed_hex));
    assert!(!key_debug.contains(&key.device_id().to_hex()));
    assert_eq!(format!("{signature:?}"), "SignatureBytes(<opaque>)");
}

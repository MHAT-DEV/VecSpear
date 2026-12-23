//! Versioned, bounded group message envelope.
//!
//! The envelope is the wire shape that carries one protected application
//! payload between members. All integers are big-endian:
//!
//! ```text
//! offset  size  field
//! 0       4     magic, b"VSGM"
//! 4       1     version, currently 1
//! 5       32    group id
//! 37      8     epoch
//! 45      64    sender device id, lowercase hex ASCII
//! 109     8     per-sender sequence number, non-zero
//! 117     4     payload length (u32)
//! 121     n     payload: opaque bytes produced by the cipher
//! ```
//!
//! Decoding never allocates from a declared length alone: the declared
//! payload length is bounded first and must exactly match the bytes present.
//! The payload is ciphertext from [`GroupCipher`](crate::GroupCipher); this
//! module performs no cryptography and does not interpret the bytes.
//!
//! # No MLS wire format
//!
//! This is VecSpear's own envelope, not an MLS message. It carries no key
//! package, proposal, commit or welcome. OpenMLS is not integrated.

use std::fmt;

use vecspear_identity::DeviceId;

use crate::id::{Epoch, GroupId, MemberId, GROUP_ID_LEN};
use crate::policy::ABSOLUTE_MAX_PAYLOAD_BYTES;
use crate::state::GroupError;

/// Magic bytes at the start of every group envelope.
pub const GROUP_ENVELOPE_MAGIC: [u8; 4] = *b"VSGM";

/// Current envelope version.
pub const GROUP_ENVELOPE_VERSION: u8 = 1;

const MAGIC_OFFSET: usize = 0;
const VERSION_OFFSET: usize = MAGIC_OFFSET + GROUP_ENVELOPE_MAGIC.len();
const GROUP_ID_OFFSET: usize = VERSION_OFFSET + 1;
const EPOCH_OFFSET: usize = GROUP_ID_OFFSET + GROUP_ID_LEN;
const EPOCH_LEN: usize = 8;
const SENDER_OFFSET: usize = EPOCH_OFFSET + EPOCH_LEN;
const SENDER_TEXT_LEN: usize = 64;
const SEQ_OFFSET: usize = SENDER_OFFSET + SENDER_TEXT_LEN;
const SEQ_LEN: usize = 8;
const PAYLOAD_LEN_OFFSET: usize = SEQ_OFFSET + SEQ_LEN;
const PAYLOAD_LEN_SIZE: usize = 4;

/// Bytes in the fixed envelope header, before the payload.
pub const GROUP_ENVELOPE_HEADER_LEN: usize = PAYLOAD_LEN_OFFSET + PAYLOAD_LEN_SIZE;

/// Maximum payload bytes one envelope can carry.
///
/// This is the absolute application payload ceiling. A cipher's expansion
/// (for example an authentication tag) counts against it.
pub const MAX_ENVELOPE_PAYLOAD_BYTES: usize = ABSOLUTE_MAX_PAYLOAD_BYTES;

/// One versioned group message envelope.
#[derive(Clone, PartialEq, Eq)]
pub struct GroupEnvelope {
    group_id: GroupId,
    epoch: Epoch,
    sender: MemberId,
    seq: u64,
    payload: Vec<u8>,
}

impl GroupEnvelope {
    /// Build an envelope, rejecting a zero sequence or an oversized payload.
    pub fn new(
        group_id: GroupId,
        epoch: Epoch,
        sender: MemberId,
        seq: u64,
        payload: Vec<u8>,
    ) -> Result<Self, GroupError> {
        if seq == 0 {
            return Err(GroupError::ZeroSequence);
        }
        if payload.len() > MAX_ENVELOPE_PAYLOAD_BYTES {
            return Err(GroupError::PayloadTooLarge {
                len: payload.len(),
                max: MAX_ENVELOPE_PAYLOAD_BYTES,
            });
        }
        Ok(Self {
            group_id,
            epoch,
            sender,
            seq,
            payload,
        })
    }

    /// Group the envelope belongs to.
    pub fn group_id(&self) -> GroupId {
        self.group_id
    }

    /// Epoch the sender built the envelope for.
    pub fn epoch(&self) -> Epoch {
        self.epoch
    }

    /// Member that sent the envelope.
    pub fn sender(&self) -> MemberId {
        self.sender
    }

    /// Per-sender sequence number.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// Opaque protected payload.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }

    /// Encode the envelope. The result is always within the envelope bound
    /// because the constructor enforces it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(GROUP_ENVELOPE_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&GROUP_ENVELOPE_MAGIC);
        out.push(GROUP_ENVELOPE_VERSION);
        out.extend_from_slice(self.group_id.as_bytes());
        out.extend_from_slice(&self.epoch.get().to_be_bytes());
        let sender = self.sender.to_string();
        debug_assert_eq!(sender.len(), SENDER_TEXT_LEN);
        out.extend_from_slice(sender.as_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    /// Decode one envelope from exactly `frame`.
    ///
    /// Every field is validated before use. The declared payload length is
    /// checked against the hard bound and against the bytes actually present,
    /// so a short frame with a huge declared length allocates nothing.
    pub fn decode(frame: &[u8]) -> Result<Self, GroupError> {
        if frame.len() < GROUP_ENVELOPE_HEADER_LEN {
            return Err(GroupError::TruncatedEnvelope {
                needed: GROUP_ENVELOPE_HEADER_LEN,
                available: frame.len(),
            });
        }

        let magic =
            read_array::<4>(frame, MAGIC_OFFSET).ok_or_else(|| truncated_header(frame.len()))?;
        if magic != GROUP_ENVELOPE_MAGIC {
            return Err(GroupError::BadMagic { found: magic });
        }

        let version = frame[VERSION_OFFSET];
        if version != GROUP_ENVELOPE_VERSION {
            return Err(GroupError::UnsupportedEnvelopeVersion { version });
        }

        let group_id = GroupId::from_bytes(
            read_array(frame, GROUP_ID_OFFSET).ok_or_else(|| truncated_header(frame.len()))?,
        );

        let epoch = Epoch::new(u64::from_be_bytes(
            read_array(frame, EPOCH_OFFSET).ok_or_else(|| truncated_header(frame.len()))?,
        ));

        let sender_bytes = frame
            .get(SENDER_OFFSET..SEQ_OFFSET)
            .ok_or_else(|| truncated_header(frame.len()))?;
        let sender_text =
            std::str::from_utf8(sender_bytes).map_err(|_| GroupError::InvalidEnvelopeSender)?;
        let sender = MemberId::new(
            DeviceId::from_hex(sender_text).map_err(|_| GroupError::InvalidEnvelopeSender)?,
        );

        let seq = u64::from_be_bytes(
            read_array(frame, SEQ_OFFSET).ok_or_else(|| truncated_header(frame.len()))?,
        );
        if seq == 0 {
            return Err(GroupError::ZeroSequence);
        }

        let payload_len = u32::from_be_bytes(
            read_array(frame, PAYLOAD_LEN_OFFSET).ok_or_else(|| truncated_header(frame.len()))?,
        ) as usize;
        if payload_len > MAX_ENVELOPE_PAYLOAD_BYTES {
            return Err(GroupError::PayloadTooLarge {
                len: payload_len,
                max: MAX_ENVELOPE_PAYLOAD_BYTES,
            });
        }
        let expected = GROUP_ENVELOPE_HEADER_LEN + payload_len;
        if frame.len() < expected {
            return Err(GroupError::TruncatedEnvelope {
                needed: expected,
                available: frame.len(),
            });
        }
        if frame.len() > expected {
            return Err(GroupError::TrailingEnvelopeBytes {
                extra: frame.len() - expected,
            });
        }

        Ok(Self {
            group_id,
            epoch,
            sender,
            seq,
            payload: frame[GROUP_ENVELOPE_HEADER_LEN..].to_vec(),
        })
    }
}

/// Read `N` bytes at `offset`, or `None` when the frame is too short.
///
/// Decoding never panics on malformed input: every field read is optional and
/// the caller turns a missing field into a typed error.
fn read_array<const N: usize>(frame: &[u8], offset: usize) -> Option<[u8; N]> {
    let end = offset.checked_add(N)?;
    frame.get(offset..end)?.try_into().ok()
}

fn truncated_header(available: usize) -> GroupError {
    GroupError::TruncatedEnvelope {
        needed: GROUP_ENVELOPE_HEADER_LEN,
        available,
    }
}

impl fmt::Debug for GroupEnvelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GroupEnvelope")
            .field("group_id", &self.group_id)
            .field("epoch", &self.epoch)
            .field("sender", &self.sender)
            .field("seq", &self.seq)
            .field("payload_len", &self.payload.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vecspear_identity::DeviceKey;

    fn sender() -> MemberId {
        MemberId::new(DeviceKey::from_seed(&[9u8; 32]).device_id())
    }

    fn envelope(payload: &[u8]) -> GroupEnvelope {
        GroupEnvelope::new(
            GroupId::from_bytes([7u8; GROUP_ID_LEN]),
            Epoch::new(3),
            sender(),
            1,
            payload.to_vec(),
        )
        .unwrap()
    }

    #[test]
    fn roundtrips_all_fields() {
        for payload in [&b""[..], b"x", b"hello world"] {
            let original = envelope(payload);
            let decoded = GroupEnvelope::decode(&original.encode()).unwrap();
            assert_eq!(decoded, original);
            assert_eq!(decoded.group_id(), original.group_id());
            assert_eq!(decoded.epoch(), original.epoch());
            assert_eq!(decoded.sender(), original.sender());
            assert_eq!(decoded.seq(), original.seq());
            assert_eq!(decoded.payload(), payload);
        }
    }

    #[test]
    fn bad_magic_and_version_rejected() {
        let mut frame = envelope(b"x").encode();
        frame[0] ^= 0xff;
        assert!(matches!(
            GroupEnvelope::decode(&frame),
            Err(GroupError::BadMagic { .. })
        ));

        let mut frame = envelope(b"x").encode();
        frame[VERSION_OFFSET] = GROUP_ENVELOPE_VERSION + 1;
        assert!(matches!(
            GroupEnvelope::decode(&frame),
            Err(GroupError::UnsupportedEnvelopeVersion { version })
                if version == GROUP_ENVELOPE_VERSION + 1
        ));
    }

    #[test]
    fn truncation_rejected() {
        let frame = envelope(b"hello").encode();
        assert!(matches!(
            GroupEnvelope::decode(&frame[..GROUP_ENVELOPE_HEADER_LEN - 1]),
            Err(GroupError::TruncatedEnvelope { needed, available })
                if needed == GROUP_ENVELOPE_HEADER_LEN
                    && available == GROUP_ENVELOPE_HEADER_LEN - 1
        ));
        assert!(matches!(
            GroupEnvelope::decode(&frame[..GROUP_ENVELOPE_HEADER_LEN + 2]),
            Err(GroupError::TruncatedEnvelope { needed, available })
                if needed == GROUP_ENVELOPE_HEADER_LEN + 5
                    && available == GROUP_ENVELOPE_HEADER_LEN + 2
        ));
    }

    #[test]
    fn trailing_bytes_rejected() {
        let mut frame = envelope(b"x").encode();
        frame.push(0);
        assert!(matches!(
            GroupEnvelope::decode(&frame),
            Err(GroupError::TrailingEnvelopeBytes { extra: 1 })
        ));
    }

    #[test]
    fn declared_oversize_rejected_before_allocation() {
        let mut frame = envelope(b"x").encode();
        let declared = (MAX_ENVELOPE_PAYLOAD_BYTES + 1) as u32;
        frame[PAYLOAD_LEN_OFFSET..PAYLOAD_LEN_OFFSET + 4].copy_from_slice(&declared.to_be_bytes());
        assert!(matches!(
            GroupEnvelope::decode(&frame),
            Err(GroupError::PayloadTooLarge { len, max })
                if len == MAX_ENVELOPE_PAYLOAD_BYTES + 1 && max == MAX_ENVELOPE_PAYLOAD_BYTES
        ));

        assert!(matches!(
            GroupEnvelope::new(
                GroupId::from_bytes([7u8; GROUP_ID_LEN]),
                Epoch::INITIAL,
                sender(),
                1,
                vec![0u8; MAX_ENVELOPE_PAYLOAD_BYTES + 1],
            ),
            Err(GroupError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn zero_sequence_and_invalid_sender_rejected() {
        assert!(matches!(
            GroupEnvelope::new(
                GroupId::from_bytes([7u8; GROUP_ID_LEN]),
                Epoch::INITIAL,
                sender(),
                0,
                Vec::new(),
            ),
            Err(GroupError::ZeroSequence)
        ));

        let mut frame = envelope(b"x").encode();
        frame[SEQ_OFFSET..SEQ_OFFSET + SEQ_LEN].fill(0);
        assert!(matches!(
            GroupEnvelope::decode(&frame),
            Err(GroupError::ZeroSequence)
        ));

        let mut frame = envelope(b"x").encode();
        frame[SENDER_OFFSET..SEQ_OFFSET].fill(b'z');
        assert!(matches!(
            GroupEnvelope::decode(&frame),
            Err(GroupError::InvalidEnvelopeSender)
        ));
    }
}

#![forbid(unsafe_code)]
//! Versioned binary protocol for VecSpear.
//!
//! Frames are length-prefixed and CBOR-encoded:
//!
//! ```text
//! +----------------+--------+-------------------+
//! | u32 body len   | u8 kind| CBOR body         |
//! | (big endian)   |        | (body len bytes)  |
//! +----------------+--------+-------------------+
//! ```
//!
//! The length covers the kind byte plus the CBOR body. Decoding is bounded by
//! [`vecspear_core::Limits`] and rejects unknown frame kinds, oversized
//! frames, malformed CBOR and trailing bytes inside a frame.

use std::io::Cursor;

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};
use vecspear_core::{Limits, PROTOCOL_NAME, PROTOCOL_VERSION};
use vecspear_identity::{DeviceId, DevicePublicKey, SignatureBytes};

use sha2::{Digest, Sha256};

/// Bytes in the frame header: 4-byte length plus 1-byte kind.
pub const FRAME_HEADER_LEN: usize = 5;

/// Maximum accepted length of the human-readable `protocol` field.
pub const MAX_PROTOCOL_STRING: usize = 32;
/// Maximum accepted length of a close reason.
pub const MAX_CLOSE_REASON: usize = 256;
/// Maximum accepted length of an error message.
pub const MAX_ERROR_MESSAGE: usize = 256;

/// Frame type discriminator.
///
/// The `repr(u8)` value is the wire discriminator and is stable for protocol
/// v1 (`Hello = 1` through `Error = 7`). Unknown values are rejected, never
/// skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameKind {
    /// Handshake introduction carrying the device public key and a nonce.
    Hello = 1,
    /// Handshake proof of possession over the identity transcript.
    Auth = 2,
    /// Liveness probe.
    Ping = 3,
    /// Liveness reply.
    Pong = 4,
    /// Application message.
    Message = 5,
    /// Graceful connection close.
    Close = 6,
    /// Protocol-level error.
    Error = 7,
}

impl TryFrom<u8> for FrameKind {
    type Error = CodecError;

    fn try_from(value: u8) -> Result<Self, CodecError> {
        match value {
            1 => Ok(Self::Hello),
            2 => Ok(Self::Auth),
            3 => Ok(Self::Ping),
            4 => Ok(Self::Pong),
            5 => Ok(Self::Message),
            6 => Ok(Self::Close),
            7 => Ok(Self::Error),
            other => Err(CodecError::UnsupportedKind(other)),
        }
    }
}

/// Handshake introduction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// Protocol name including major version.
    pub protocol: String,
    /// Long-term device public key.
    pub device_public_key: DevicePublicKey,
    /// Fresh random nonce for this connection.
    #[serde(with = "serde_bytes")]
    pub nonce: [u8; 32],
    /// Feature bits; zero in protocol v1.
    pub features: u64,
}

/// Handshake proof of possession.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    /// Public key repeated so the signature is self-contained.
    pub device_public_key: DevicePublicKey,
    /// Signature over the identity transcript.
    pub signature: SignatureBytes,
}

/// Liveness probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ping {
    /// Caller-chosen nonce echoed by [`Pong`].
    pub nonce: u64,
}

/// Liveness reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pong {
    /// Nonce from the corresponding [`Ping`].
    pub nonce: u64,
}

/// Application message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    /// Message identifier used for deduplication.
    ///
    /// Acknowledgement control messages derive this id from the acknowledged
    /// message; see [`ack_control`].
    #[serde(with = "serde_bytes")]
    pub id: [u8; 16],
    /// Opaque application payload.
    ///
    /// Payloads beginning with [`CONTROL_MESSAGE_PREFIX`] are reserved for
    /// protocol control messages and must not be produced by applications.
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
}

/// Reserved prefix of an application-level control message carried inside a
/// [`Message`] frame.
///
/// Control messages reuse the ordinary message frame on purpose: protocol v1
/// peers that do not know about them still decode a valid [`Message`] and can
/// treat the payload as opaque application data. No frame kind is added, so
/// the protocol version does not change. Applications must not send payloads
/// beginning with this prefix.
pub const CONTROL_MESSAGE_PREFIX: &[u8] = b"VecSpear control v1\0";

/// Length of an acknowledgement control payload: the reserved prefix plus the
/// 16-byte acknowledged message id.
pub const ACK_CONTROL_PAYLOAD_LEN: usize = CONTROL_MESSAGE_PREFIX.len() + 16;

/// Domain separator for the id of an acknowledgement control message.
const ACK_CONTROL_ID_DOMAIN: &[u8] = b"VecSpear ack id v1";

/// Message id used by the acknowledgement control message for `acknowledged`.
///
/// The id is derived from the acknowledged id so that a control message is
/// self-consistent: [`ack_control`] produces it and [`parse_ack_control`]
/// requires it. An application payload that merely begins with the reserved
/// prefix is therefore not mistaken for an acknowledgement.
pub fn ack_control_id(acknowledged: [u8; 16]) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(ACK_CONTROL_ID_DOMAIN);
    hasher.update(acknowledged);
    let digest = hasher.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    id
}

/// Build the acknowledgement control message for `acknowledged`.
///
/// The result is an ordinary [`Message`], so it travels in the same frame as
/// application data and needs no protocol change.
pub fn ack_control(acknowledged: [u8; 16]) -> Message {
    let mut payload = Vec::with_capacity(ACK_CONTROL_PAYLOAD_LEN);
    payload.extend_from_slice(CONTROL_MESSAGE_PREFIX);
    payload.extend_from_slice(&acknowledged);
    Message {
        id: ack_control_id(acknowledged),
        payload,
    }
}

/// Parse an acknowledgement control message.
///
/// Returns `Some(acknowledged)` only when the payload is exactly the reserved
/// prefix followed by one id and the message id equals
/// [`ack_control_id`] of that id. Every other message, including an
/// application payload that starts with the prefix but has a different length
/// or id, returns `None` and stays an application message.
pub fn parse_ack_control(message: &Message) -> Option<[u8; 16]> {
    if message.payload.len() != ACK_CONTROL_PAYLOAD_LEN {
        return None;
    }
    let (prefix, rest) = message.payload.split_at(CONTROL_MESSAGE_PREFIX.len());
    if prefix != CONTROL_MESSAGE_PREFIX {
        return None;
    }
    let mut acknowledged = [0u8; 16];
    acknowledged.copy_from_slice(rest);
    if message.id != ack_control_id(acknowledged) {
        return None;
    }
    Some(acknowledged)
}

/// Graceful close.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Close {
    /// Stable numeric close code.
    pub code: u16,
    /// Human-readable reason, never containing secrets.
    pub reason: String,
}

/// Protocol error frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorFrame {
    /// Stable numeric error code.
    pub code: u16,
    /// Human-readable detail, never containing secrets.
    pub message: String,
}

/// A decoded protocol frame.
///
/// Every variant is bounded by [`Limits`] and by the field limits in this
/// module. Frame order is enforced by the session layer, not by the codec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// Handshake introduction.
    Hello(Hello),
    /// Handshake authentication.
    Auth(Auth),
    /// Liveness probe.
    Ping(Ping),
    /// Liveness reply.
    Pong(Pong),
    /// Application message.
    Message(Message),
    /// Graceful close.
    Close(Close),
    /// Protocol error.
    Error(ErrorFrame),
}

impl Frame {
    /// Discriminator of this frame.
    pub fn kind(&self) -> FrameKind {
        match self {
            Self::Hello(_) => FrameKind::Hello,
            Self::Auth(_) => FrameKind::Auth,
            Self::Ping(_) => FrameKind::Ping,
            Self::Pong(_) => FrameKind::Pong,
            Self::Message(_) => FrameKind::Message,
            Self::Close(_) => FrameKind::Close,
            Self::Error(_) => FrameKind::Error,
        }
    }
}

/// Serialize a frame into `out`, appending to any bytes already there.
///
/// The encoded form is `u32 big-endian body length || kind || CBOR body`,
/// where the length covers the kind byte and the body. Payload and field
/// limits are checked before anything is written, so `out` is unchanged on
/// error.
///
/// # Example
///
/// ```
/// use bytes::BytesMut;
/// use vecspear_core::Limits;
/// use vecspear_protocol::{decode, encode, Frame, Ping};
///
/// let mut buf = BytesMut::new();
/// encode(&Frame::Ping(Ping { nonce: 7 }), &mut buf, &Limits::DEFAULT)?;
/// assert_eq!(
///     decode(&mut buf, &Limits::DEFAULT)?,
///     Some(Frame::Ping(Ping { nonce: 7 }))
/// );
/// # Ok::<(), vecspear_protocol::CodecError>(())
/// ```
pub fn encode(frame: &Frame, out: &mut BytesMut, limits: &Limits) -> Result<(), CodecError> {
    limits.validate()?;
    let mut body = Vec::new();
    match frame {
        Frame::Hello(f) => ciborium::into_writer(f, &mut body),
        Frame::Auth(f) => ciborium::into_writer(f, &mut body),
        Frame::Ping(f) => ciborium::into_writer(f, &mut body),
        Frame::Pong(f) => ciborium::into_writer(f, &mut body),
        Frame::Message(f) => {
            if f.payload.len() > limits.max_payload_bytes {
                return Err(CodecError::PayloadTooLarge {
                    len: f.payload.len(),
                    limit: limits.max_payload_bytes,
                });
            }
            ciborium::into_writer(f, &mut body)
        }
        Frame::Close(f) => {
            if f.reason.len() > MAX_CLOSE_REASON {
                return Err(CodecError::FieldTooLong {
                    field: "close.reason",
                    len: f.reason.len(),
                    limit: MAX_CLOSE_REASON,
                });
            }
            ciborium::into_writer(f, &mut body)
        }
        Frame::Error(f) => {
            if f.message.len() > MAX_ERROR_MESSAGE {
                return Err(CodecError::FieldTooLong {
                    field: "error.message",
                    len: f.message.len(),
                    limit: MAX_ERROR_MESSAGE,
                });
            }
            ciborium::into_writer(f, &mut body)
        }
    }
    .map_err(|e| CodecError::Encode(e.to_string()))?;

    let body_len = body.len() + 1;
    if body_len > limits.max_frame_bytes {
        return Err(CodecError::FrameTooLarge {
            declared: body_len,
            limit: limits.max_frame_bytes,
        });
    }
    if body_len > u32::MAX as usize {
        return Err(CodecError::FrameTooLarge {
            declared: body_len,
            limit: u32::MAX as usize,
        });
    }
    out.reserve(FRAME_HEADER_LEN + body.len());
    out.put_u32(body_len as u32);
    out.put_u8(frame.kind() as u8);
    out.extend_from_slice(&body);
    Ok(())
}

/// Attempt to decode one frame from `buf`.
///
/// Returns `Ok(None)` when more bytes are required; nothing is consumed in
/// that case. On success the frame's bytes are removed from `buf`, leaving a
/// following frame intact. Configured limits are validated on every call.
///
/// # Errors
///
/// Returns a [`CodecError`] when the declared length is zero or exceeds the
/// configured limit, the kind is unknown, the CBOR body is malformed, or
/// bytes remain inside the frame. On error the buffer contents are
/// unspecified and the caller must close the connection: the decoder does not
/// resynchronize.
pub fn decode(buf: &mut BytesMut, limits: &Limits) -> Result<Option<Frame>, CodecError> {
    limits.validate()?;
    if buf.len() < FRAME_HEADER_LEN {
        return Ok(None);
    }
    let declared = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    if declared == 0 {
        return Err(CodecError::EmptyFrame);
    }
    if declared > limits.max_frame_bytes {
        return Err(CodecError::FrameTooLarge {
            declared,
            limit: limits.max_frame_bytes,
        });
    }
    let total = 4 + declared;
    if buf.len() < total {
        return Ok(None);
    }
    let frame_bytes = buf.split_to(total);
    let kind = FrameKind::try_from(frame_bytes[4])?;
    let body = &frame_bytes[FRAME_HEADER_LEN..];
    let frame = decode_body(kind, body, limits)?;
    Ok(Some(frame))
}

fn decode_body(kind: FrameKind, body: &[u8], limits: &Limits) -> Result<Frame, CodecError> {
    let mut cursor = Cursor::new(body);
    let frame = match kind {
        FrameKind::Hello => {
            let hello: Hello =
                ciborium::from_reader(&mut cursor).map_err(|e| CodecError::Malformed {
                    kind,
                    detail: e.to_string(),
                })?;
            if hello.protocol.len() > MAX_PROTOCOL_STRING {
                return Err(CodecError::FieldTooLong {
                    field: "hello.protocol",
                    len: hello.protocol.len(),
                    limit: MAX_PROTOCOL_STRING,
                });
            }
            if hello.protocol != PROTOCOL_NAME {
                return Err(CodecError::UnsupportedProtocol(hello.protocol));
            }
            Frame::Hello(hello)
        }
        FrameKind::Auth => {
            let auth: Auth =
                ciborium::from_reader(&mut cursor).map_err(|e| CodecError::Malformed {
                    kind,
                    detail: e.to_string(),
                })?;
            Frame::Auth(auth)
        }
        FrameKind::Ping => {
            let ping: Ping =
                ciborium::from_reader(&mut cursor).map_err(|e| CodecError::Malformed {
                    kind,
                    detail: e.to_string(),
                })?;
            Frame::Ping(ping)
        }
        FrameKind::Pong => {
            let pong: Pong =
                ciborium::from_reader(&mut cursor).map_err(|e| CodecError::Malformed {
                    kind,
                    detail: e.to_string(),
                })?;
            Frame::Pong(pong)
        }
        FrameKind::Message => {
            let message: Message =
                ciborium::from_reader(&mut cursor).map_err(|e| CodecError::Malformed {
                    kind,
                    detail: e.to_string(),
                })?;
            if message.payload.len() > limits.max_payload_bytes {
                return Err(CodecError::PayloadTooLarge {
                    len: message.payload.len(),
                    limit: limits.max_payload_bytes,
                });
            }
            Frame::Message(message)
        }
        FrameKind::Close => {
            let close: Close =
                ciborium::from_reader(&mut cursor).map_err(|e| CodecError::Malformed {
                    kind,
                    detail: e.to_string(),
                })?;
            if close.reason.len() > MAX_CLOSE_REASON {
                return Err(CodecError::FieldTooLong {
                    field: "close.reason",
                    len: close.reason.len(),
                    limit: MAX_CLOSE_REASON,
                });
            }
            Frame::Close(close)
        }
        FrameKind::Error => {
            let error: ErrorFrame =
                ciborium::from_reader(&mut cursor).map_err(|e| CodecError::Malformed {
                    kind,
                    detail: e.to_string(),
                })?;
            if error.message.len() > MAX_ERROR_MESSAGE {
                return Err(CodecError::FieldTooLong {
                    field: "error.message",
                    len: error.message.len(),
                    limit: MAX_ERROR_MESSAGE,
                });
            }
            Frame::Error(error)
        }
    };
    if cursor.position() as usize != body.len() {
        return Err(CodecError::TrailingBytes {
            kind,
            trailing: body.len() - cursor.position() as usize,
        });
    }
    Ok(frame)
}

/// Framing and protocol errors.
///
/// Every variant is fatal for the connection that produced it; the codec has
/// no recoverable error in protocol v1.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// Configured limits were invalid.
    #[error("invalid limits: {0}")]
    Limits(#[from] vecspear_core::LimitError),
    /// Zero-length frame.
    #[error("empty frame")]
    EmptyFrame,
    /// Declared frame length exceeds the configured limit.
    #[error("frame length {declared} exceeds limit {limit}")]
    FrameTooLarge {
        /// Declared body length.
        declared: usize,
        /// Configured limit.
        limit: usize,
    },
    /// Unknown frame kind byte.
    #[error("unsupported frame kind {0}")]
    UnsupportedKind(u8),
    /// Frame kind is known but the body is not valid CBOR for it.
    #[error("malformed {kind:?} frame: {detail}")]
    Malformed {
        /// Frame kind.
        kind: FrameKind,
        /// Decoder detail.
        detail: String,
    },
    /// Extra bytes after the CBOR item inside the frame.
    #[error("{kind:?} frame has {trailing} trailing bytes")]
    TrailingBytes {
        /// Frame kind.
        kind: FrameKind,
        /// Extra byte count.
        trailing: usize,
    },
    /// Encoding failed.
    #[error("encode failed: {0}")]
    Encode(String),
    /// Payload exceeds the configured limit.
    #[error("payload length {len} exceeds limit {limit}")]
    PayloadTooLarge {
        /// Actual length.
        len: usize,
        /// Limit.
        limit: usize,
    },
    /// A field exceeds its limit.
    #[error("{field} length {len} exceeds limit {limit}")]
    FieldTooLong {
        /// Field name.
        field: &'static str,
        /// Actual length.
        len: usize,
        /// Limit.
        limit: usize,
    },
    /// Peer speaks a protocol version this build does not support.
    #[error("unsupported protocol {0:?}")]
    UnsupportedProtocol(String),
}

/// Domain separator for the identity transcript.
pub const IDENTITY_TRANSCRIPT_DOMAIN: &[u8] = b"VecSpear identity transcript v1";
/// TLS 1.3 exporter label for channel binding (RFC 8446 section 7.5).
pub const IDENTITY_EXPORTER_LABEL: &[u8] = b"vecspear identity binding v1";
/// Exporter context.
pub const IDENTITY_EXPORTER_CONTEXT: &[u8] = b"vecspear/1";

/// Compute the transcript both peers sign during authentication.
///
/// `initiator` is the QUIC client. Each tuple is the device id and the
/// per-connection nonce sent in [`Hello`]. The QUIC exporter secret binds the
/// transcript to this exact transport session, so signatures cannot be
/// replayed on another connection.
pub fn identity_transcript(
    exporter: &[u8; 32],
    initiator: (DeviceId, &[u8; 32]),
    responder: (DeviceId, &[u8; 32]),
) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(IDENTITY_TRANSCRIPT_DOMAIN);
    hasher.update(PROTOCOL_VERSION.to_be_bytes());
    hasher.update(exporter);
    hasher.update(initiator.0.as_bytes());
    hasher.update(initiator.1);
    hasher.update(responder.0.as_bytes());
    hasher.update(responder.1);
    hasher.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vecspear_core::Limits;
    use vecspear_identity::DeviceKey;

    fn limits() -> Limits {
        Limits::DEFAULT
    }

    fn sample_key() -> DeviceKey {
        DeviceKey::from_seed(&[7u8; 32])
    }

    fn roundtrip(frame: Frame) {
        let mut buf = BytesMut::new();
        encode(&frame, &mut buf, &limits()).unwrap();
        let decoded = decode(&mut buf, &limits()).unwrap().unwrap();
        assert_eq!(decoded, frame);
        assert!(buf.is_empty());
    }

    #[test]
    fn arbitrary_bytes_do_not_panic() {
        // Deterministic xorshift corpus: decoding must always return Ok/Err,
        // never panic, and stays bounded by Limits.
        let limits = Limits::DEFAULT;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for len in 0..512usize {
            for _ in 0..4 {
                let mut buf = BytesMut::with_capacity(len);
                for _ in 0..len {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    buf.put_u8(state as u8);
                }
                let _ = decode(&mut buf, &limits);
            }
        }
    }

    #[test]
    fn roundtrip_all_frame_kinds() {
        let key = sample_key();
        roundtrip(Frame::Hello(Hello {
            protocol: PROTOCOL_NAME.to_string(),
            device_public_key: key.public_key(),
            nonce: [1u8; 32],
            features: 0,
        }));
        roundtrip(Frame::Auth(Auth {
            device_public_key: key.public_key(),
            signature: key.sign(b"transcript"),
        }));
        roundtrip(Frame::Ping(Ping { nonce: 42 }));
        roundtrip(Frame::Pong(Pong { nonce: 42 }));
        roundtrip(Frame::Message(Message {
            id: [9u8; 16],
            payload: b"payload".to_vec(),
        }));
        roundtrip(Frame::Close(Close {
            code: 0,
            reason: "done".into(),
        }));
        roundtrip(Frame::Error(ErrorFrame {
            code: 1,
            message: "bad".into(),
        }));
    }

    #[test]
    fn encoding_is_deterministic() {
        let frame = Frame::Message(Message {
            id: [3u8; 16],
            payload: vec![1, 2, 3],
        });
        let mut a = BytesMut::new();
        let mut b = BytesMut::new();
        encode(&frame, &mut a, &limits()).unwrap();
        encode(&frame, &mut b, &limits()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn truncated_input_returns_none() {
        let frame = Frame::Ping(Ping { nonce: 1 });
        let mut buf = BytesMut::new();
        encode(&frame, &mut buf, &limits()).unwrap();
        for cut in 0..buf.len() {
            let mut partial = BytesMut::from(&buf[..cut]);
            assert_eq!(decode(&mut partial, &limits()).unwrap(), None);
        }
    }

    #[test]
    fn oversized_declared_length_rejected_without_allocating() {
        let mut buf = BytesMut::new();
        buf.put_u32(u32::MAX);
        buf.put_u8(FrameKind::Ping as u8);
        assert!(matches!(
            decode(&mut buf, &limits()),
            Err(CodecError::FrameTooLarge { .. })
        ));
    }

    #[test]
    fn empty_frame_rejected() {
        let mut buf = BytesMut::new();
        buf.put_u32(0);
        buf.put_u8(FrameKind::Ping as u8);
        assert_eq!(decode(&mut buf, &limits()), Err(CodecError::EmptyFrame));
    }

    #[test]
    fn unknown_kind_rejected() {
        let mut buf = BytesMut::new();
        buf.put_u32(2);
        buf.put_u8(200);
        buf.put_u8(0);
        assert_eq!(
            decode(&mut buf, &limits()),
            Err(CodecError::UnsupportedKind(200))
        );
    }

    #[test]
    fn malformed_body_rejected() {
        let mut buf = BytesMut::new();
        buf.put_u32(2);
        buf.put_u8(FrameKind::Ping as u8);
        buf.put_u8(0xff);
        assert!(matches!(
            decode(&mut buf, &limits()),
            Err(CodecError::Malformed { .. })
        ));
    }

    #[test]
    fn trailing_bytes_rejected() {
        let frame = Frame::Ping(Ping { nonce: 5 });
        let mut buf = BytesMut::new();
        encode(&frame, &mut buf, &limits()).unwrap();
        let declared = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        buf[..4].copy_from_slice(&((declared + 1) as u32).to_be_bytes());
        buf.put_u8(0xaa);
        assert!(matches!(
            decode(&mut buf, &limits()),
            Err(CodecError::TrailingBytes { .. })
        ));
    }

    #[test]
    fn unsupported_protocol_rejected() {
        let frame = Frame::Hello(Hello {
            protocol: "vecspear/99".into(),
            device_public_key: sample_key().public_key(),
            nonce: [0u8; 32],
            features: 0,
        });
        let mut buf = BytesMut::new();
        encode(&frame, &mut buf, &limits()).unwrap();
        assert!(matches!(
            decode(&mut buf, &limits()),
            Err(CodecError::UnsupportedProtocol(_))
        ));
    }

    #[test]
    fn oversized_payload_rejected_on_encode() {
        let limits = Limits {
            max_frame_bytes: 1024,
            max_payload_bytes: 16,
        };
        let frame = Frame::Message(Message {
            id: [0u8; 16],
            payload: vec![0u8; 17],
        });
        let mut buf = BytesMut::new();
        assert!(matches!(
            encode(&frame, &mut buf, &limits),
            Err(CodecError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn ack_control_is_a_plain_message_and_roundtrips() {
        let acknowledged = [42u8; 16];
        let ack = ack_control(acknowledged);
        assert_eq!(parse_ack_control(&ack), Some(acknowledged));
        roundtrip(Frame::Message(ack.clone()));

        let mut truncated = ack.clone();
        truncated.payload.truncate(ACK_CONTROL_PAYLOAD_LEN - 1);
        assert_eq!(parse_ack_control(&truncated), None);

        let mut extended = ack.clone();
        extended.payload.extend_from_slice(b"tail");
        assert_eq!(parse_ack_control(&extended), None);

        let mut wrong_id = ack.clone();
        wrong_id.id = [0u8; 16];
        assert_eq!(parse_ack_control(&wrong_id), None);

        let plain = Message {
            id: ack.id,
            payload: b"normal payload".to_vec(),
        };
        assert_eq!(parse_ack_control(&plain), None);
    }

    #[test]
    fn transcript_depends_on_role_order_and_exporter() {
        let a = DeviceKey::from_seed(&[1u8; 32]);
        let b = DeviceKey::from_seed(&[2u8; 32]);
        let na = [3u8; 32];
        let nb = [4u8; 32];
        let exporter = [5u8; 32];
        let ab = identity_transcript(&exporter, (a.device_id(), &na), (b.device_id(), &nb));
        let ba = identity_transcript(&exporter, (b.device_id(), &nb), (a.device_id(), &na));
        assert_ne!(ab, ba);

        let other_exporter =
            identity_transcript(&[6u8; 32], (a.device_id(), &na), (b.device_id(), &nb));
        assert_ne!(ab, other_exporter);
    }

    #[test]
    fn signature_over_transcript_verifies() {
        let a = DeviceKey::from_seed(&[1u8; 32]);
        let b = DeviceKey::from_seed(&[2u8; 32]);
        let transcript = identity_transcript(
            &[9u8; 32],
            (a.device_id(), &[1u8; 32]),
            (b.device_id(), &[2u8; 32]),
        );
        let sig = a.sign(&transcript);
        a.public_key().verify(&transcript, &sig).unwrap();
        b.public_key().verify(&transcript, &sig).unwrap_err();
    }
}

//! Deterministic malformed-input regressions for the length-prefixed CBOR
//! frame codec.
//!
//! These cases double as the committed seed corpus for the `frame_decode`
//! fuzz target described in `docs/proposals/fuzzing.md`. Every input stays
//! bounded by [`Limits`]: no case may panic, and a declared length alone must
//! never cause an allocation.

use bytes::{BufMut, BytesMut};
use vecspear_core::{Limits, ABSOLUTE_MAX_FRAME_BYTES, DEFAULT_MAX_FRAME_BYTES, PROTOCOL_NAME};
use vecspear_identity::DeviceKey;
use vecspear_protocol::{
    decode, encode, Auth, Close, CodecError, ErrorFrame, Frame, FrameKind, Hello, Message, Ping,
    Pong, FRAME_HEADER_LEN, MAX_CLOSE_REASON, MAX_ERROR_MESSAGE, MAX_PROTOCOL_STRING,
};

fn limits() -> Limits {
    Limits::DEFAULT
}

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

/// One valid frame of every kind, used for truncation and round-trip checks.
fn valid_frames() -> Vec<Frame> {
    let key = key(7);
    vec![
        Frame::Hello(Hello {
            protocol: PROTOCOL_NAME.to_string(),
            device_public_key: key.public_key(),
            nonce: [1u8; 32],
            features: 0,
        }),
        Frame::Auth(Auth {
            device_public_key: key.public_key(),
            signature: key.sign(b"transcript"),
        }),
        Frame::Ping(Ping { nonce: 1 }),
        Frame::Pong(Pong { nonce: 2 }),
        Frame::Message(Message {
            id: [3u8; 16],
            payload: b"payload".to_vec(),
        }),
        Frame::Close(Close {
            code: 0,
            reason: "done".into(),
        }),
        Frame::Error(ErrorFrame {
            code: 1,
            message: "bad".into(),
        }),
    ]
}

/// Header plus kind plus body. `declared` is written verbatim so callers can
/// lie about the length.
fn raw_frame(declared: u32, kind: u8, body: &[u8]) -> BytesMut {
    let mut buf = BytesMut::new();
    buf.put_u32(declared);
    buf.put_u8(kind);
    buf.extend_from_slice(body);
    buf
}

/// A frame whose declared length honestly covers the kind byte and `item`.
fn cbor_frame<T: serde::Serialize>(kind: FrameKind, item: &T) -> BytesMut {
    let mut body = Vec::new();
    ciborium::into_writer(item, &mut body).expect("serialize body");
    raw_frame((body.len() + 1) as u32, kind as u8, &body)
}

#[test]
fn every_prefix_of_a_valid_frame_is_incomplete_not_an_error() {
    for frame in valid_frames() {
        let mut full = BytesMut::new();
        encode(&frame, &mut full, &limits()).expect("encode");
        for cut in 0..full.len() {
            let mut partial = BytesMut::from(&full[..cut]);
            assert_eq!(
                decode(&mut partial, &limits()),
                Ok(None),
                "prefix of {cut} bytes of {frame:?} must be incomplete"
            );
        }
        assert_eq!(decode(&mut full, &limits()), Ok(Some(frame)));
    }
}

#[test]
fn declared_length_is_checked_before_the_body() {
    // No body bytes are present: the header alone must be rejected.
    let mut buf = raw_frame(
        DEFAULT_MAX_FRAME_BYTES as u32 + 1,
        FrameKind::Ping as u8,
        &[],
    );
    assert!(matches!(
        decode(&mut buf, &limits()),
        Err(CodecError::FrameTooLarge {
            declared,
            limit
        }) if declared == DEFAULT_MAX_FRAME_BYTES + 1 && limit == DEFAULT_MAX_FRAME_BYTES
    ));

    let mut buf = raw_frame(u32::MAX, FrameKind::Ping as u8, &[]);
    assert!(matches!(
        decode(&mut buf, &limits()),
        Err(CodecError::FrameTooLarge { .. })
    ));

    // A declared length inside the limit but without its body is incomplete.
    let mut buf = raw_frame(2, FrameKind::Ping as u8, &[]);
    assert_eq!(decode(&mut buf, &limits()), Ok(None));

    // Zero declared length is rejected even when a kind byte follows.
    let mut buf = raw_frame(0, FrameKind::Ping as u8, &[]);
    assert_eq!(decode(&mut buf, &limits()), Err(CodecError::EmptyFrame));
}

#[test]
fn configured_frame_limit_is_the_effective_bound() {
    let small = Limits {
        max_frame_bytes: 32,
        max_payload_bytes: 16,
    };
    let mut buf = raw_frame(33, FrameKind::Ping as u8, &[]);
    assert!(matches!(
        decode(&mut buf, &small),
        Err(CodecError::FrameTooLarge {
            declared: 33,
            limit: 32
        })
    ));
    // Exactly at the limit but incomplete: wait for the rest, do not reject.
    let mut buf = raw_frame(32, FrameKind::Ping as u8, &[]);
    assert_eq!(decode(&mut buf, &small), Ok(None));
}

#[test]
fn invalid_limits_are_rejected_on_both_paths() {
    let ping = Frame::Ping(Ping { nonce: 0 });
    let cases = [
        Limits {
            max_frame_bytes: 0,
            max_payload_bytes: 1,
        },
        Limits {
            max_frame_bytes: ABSOLUTE_MAX_FRAME_BYTES + 1,
            max_payload_bytes: 1,
        },
        Limits {
            max_frame_bytes: 64,
            max_payload_bytes: 0,
        },
        Limits {
            max_frame_bytes: 64,
            max_payload_bytes: 64,
        },
        Limits {
            max_frame_bytes: 64,
            max_payload_bytes: 65,
        },
    ];
    for limits in cases {
        let mut empty = BytesMut::new();
        assert!(
            matches!(decode(&mut empty, &limits), Err(CodecError::Limits(_))),
            "decode accepted {limits:?}"
        );
        let mut out = BytesMut::new();
        assert!(
            matches!(encode(&ping, &mut out, &limits), Err(CodecError::Limits(_))),
            "encode accepted {limits:?}"
        );
    }
}

#[test]
fn malformed_cbor_bodies_are_rejected_for_every_kind() {
    const NESTED_ARRAYS: [u8; 64] = [0x81; 64];
    let bodies: &[&[u8]] = &[
        &[],                             // no CBOR item at all
        &[0xff],                         // break outside an indefinite item
        &[0x9f, 0x01],                   // indefinite array without break
        &[0x18],                         // integer missing its byte
        &[0x5a, 0xff, 0xff, 0xff, 0xff], // 4 GiB byte string, no content
        &[0x7f, 0x61, 0x61],             // indefinite text without break
        &[0xa0],                         // empty map: required fields missing
        &NESTED_ARRAYS,                  // deep arrays where a map is required
    ];
    let kinds = [
        FrameKind::Hello,
        FrameKind::Auth,
        FrameKind::Ping,
        FrameKind::Pong,
        FrameKind::Message,
        FrameKind::Close,
        FrameKind::Error,
    ];
    for kind in kinds {
        for body in bodies {
            let mut buf = raw_frame((body.len() + 1) as u32, kind as u8, body);
            let result = decode(&mut buf, &limits());
            assert!(
                result.is_err(),
                "{kind:?} accepted malformed body {body:?}: {result:?}"
            );
        }
    }
}

#[test]
fn trailing_bytes_inside_a_frame_are_rejected() {
    let frame = Frame::Ping(Ping { nonce: 5 });
    let mut buf = BytesMut::new();
    encode(&frame, &mut buf, &limits()).expect("encode");
    let declared = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    buf[..4].copy_from_slice(&(declared + 1).to_be_bytes());
    buf.put_u8(0xaa);
    assert!(matches!(
        decode(&mut buf, &limits()),
        Err(CodecError::TrailingBytes {
            kind: FrameKind::Ping,
            trailing: 1
        })
    ));
}

#[test]
fn unknown_kind_is_rejected() {
    let mut buf = raw_frame(2, 200, &[0x00]);
    assert_eq!(
        decode(&mut buf, &limits()),
        Err(CodecError::UnsupportedKind(200))
    );
}

#[test]
fn field_limits_are_enforced_on_decode() {
    let key = key(7);

    let mut buf = cbor_frame(
        FrameKind::Hello,
        &Hello {
            protocol: "x".repeat(MAX_PROTOCOL_STRING + 1),
            device_public_key: key.public_key(),
            nonce: [0u8; 32],
            features: 0,
        },
    );
    assert!(matches!(
        decode(&mut buf, &limits()),
        Err(CodecError::FieldTooLong {
            field: "hello.protocol",
            ..
        })
    ));

    let mut buf = cbor_frame(
        FrameKind::Hello,
        &Hello {
            protocol: "vecspear/9".into(),
            device_public_key: key.public_key(),
            nonce: [0u8; 32],
            features: 0,
        },
    );
    assert!(matches!(
        decode(&mut buf, &limits()),
        Err(CodecError::UnsupportedProtocol(protocol)) if protocol == "vecspear/9"
    ));

    let mut buf = cbor_frame(
        FrameKind::Close,
        &Close {
            code: 1,
            reason: "x".repeat(MAX_CLOSE_REASON + 1),
        },
    );
    assert!(matches!(
        decode(&mut buf, &limits()),
        Err(CodecError::FieldTooLong {
            field: "close.reason",
            ..
        })
    ));

    let mut buf = cbor_frame(
        FrameKind::Error,
        &ErrorFrame {
            code: 1,
            message: "x".repeat(MAX_ERROR_MESSAGE + 1),
        },
    );
    assert!(matches!(
        decode(&mut buf, &limits()),
        Err(CodecError::FieldTooLong {
            field: "error.message",
            ..
        })
    ));
}

#[test]
fn payload_limit_is_enforced_on_decode_and_encode() {
    let small = Limits {
        max_frame_bytes: 256,
        max_payload_bytes: 16,
    };
    let oversized = Message {
        id: [0u8; 16],
        payload: vec![0u8; 17],
    };

    let mut buf = cbor_frame(FrameKind::Message, &oversized);
    assert!(matches!(
        decode(&mut buf, &small),
        Err(CodecError::PayloadTooLarge { len: 17, limit: 16 })
    ));

    let mut out = BytesMut::new();
    assert!(matches!(
        encode(&Frame::Message(oversized), &mut out, &small),
        Err(CodecError::PayloadTooLarge { len: 17, limit: 16 })
    ));
}

#[test]
fn field_limits_are_enforced_on_encode() {
    let mut out = BytesMut::new();
    assert!(matches!(
        encode(
            &Frame::Close(Close {
                code: 1,
                reason: "x".repeat(MAX_CLOSE_REASON + 1),
            }),
            &mut out,
            &limits()
        ),
        Err(CodecError::FieldTooLong {
            field: "close.reason",
            ..
        })
    ));

    let mut out = BytesMut::new();
    assert!(matches!(
        encode(
            &Frame::Error(ErrorFrame {
                code: 1,
                message: "x".repeat(MAX_ERROR_MESSAGE + 1),
            }),
            &mut out,
            &limits()
        ),
        Err(CodecError::FieldTooLong {
            field: "error.message",
            ..
        })
    ));

    let small = Limits {
        max_frame_bytes: 64,
        max_payload_bytes: 8,
    };
    let mut out = BytesMut::new();
    assert!(matches!(
        encode(
            &Frame::Message(Message {
                id: [0u8; 16],
                payload: vec![0u8; 9],
            }),
            &mut out,
            &small
        ),
        Err(CodecError::PayloadTooLarge { .. })
    ));
}

#[test]
fn encode_rejects_a_frame_above_the_configured_limit() {
    // Payload is inside its own limit, but the encoded frame is not.
    let small = Limits {
        max_frame_bytes: 32,
        max_payload_bytes: 16,
    };
    let mut out = BytesMut::new();
    assert!(matches!(
        encode(
            &Frame::Message(Message {
                id: [0u8; 16],
                payload: vec![0u8; 16],
            }),
            &mut out,
            &small
        ),
        Err(CodecError::FrameTooLarge { .. })
    ));
}

#[test]
fn declared_length_smaller_than_the_body_is_malformed() {
    let mut full = BytesMut::new();
    encode(&Frame::Ping(Ping { nonce: 5 }), &mut full, &limits()).expect("encode");
    let declared = u32::from_be_bytes([full[0], full[1], full[2], full[3]]);
    full[..4].copy_from_slice(&(declared - 1).to_be_bytes());
    assert!(matches!(
        decode(&mut full, &limits()),
        Err(CodecError::Malformed {
            kind: FrameKind::Ping,
            ..
        })
    ));
}

#[test]
fn concatenated_frames_decode_one_at_a_time() {
    let mut buf = BytesMut::new();
    encode(&Frame::Ping(Ping { nonce: 1 }), &mut buf, &limits()).expect("encode ping");
    encode(&Frame::Pong(Pong { nonce: 2 }), &mut buf, &limits()).expect("encode pong");

    assert_eq!(
        decode(&mut buf, &limits()),
        Ok(Some(Frame::Ping(Ping { nonce: 1 })))
    );
    assert_eq!(
        decode(&mut buf, &limits()),
        Ok(Some(Frame::Pong(Pong { nonce: 2 })))
    );
    assert_eq!(decode(&mut buf, &limits()), Ok(None));
}

#[test]
fn deterministic_byte_corpus_stays_bounded_and_roundtrips() {
    let limits = limits();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    };
    for len in 0..512usize {
        for _ in 0..4 {
            let bytes: Vec<u8> = (0..len).map(|_| next()).collect();
            let mut buf = BytesMut::from(bytes.as_slice());
            if let Ok(Some(frame)) = decode(&mut buf, &limits) {
                // Anything accepted must re-encode and decode identically.
                let mut encoded = BytesMut::new();
                encode(&frame, &mut encoded, &limits).expect("accepted frame re-encodes");
                assert_eq!(decode(&mut encoded, &limits), Ok(Some(frame)));
            }
        }
    }
}

#[test]
fn every_two_chunk_split_decodes_identically() {
    for frame in valid_frames() {
        let mut full = BytesMut::new();
        encode(&frame, &mut full, &limits()).expect("encode");
        for split in 0..=full.len() {
            let mut buf = BytesMut::from(&full[..split]);
            let first = decode(&mut buf, &limits());
            if split == full.len() {
                assert_eq!(first, Ok(Some(frame.clone())), "split {split}");
                assert!(buf.is_empty(), "split {split} left bytes behind");
                continue;
            }
            assert_eq!(first, Ok(None), "split {split} decoded {frame:?} early");
            // An incomplete frame must not consume or rewrite the buffered
            // bytes, otherwise a stream reader would lose its prefix.
            assert_eq!(&buf[..], &full[..split], "split {split} consumed bytes");
            buf.extend_from_slice(&full[split..]);
            assert_eq!(
                decode(&mut buf, &limits()),
                Ok(Some(frame.clone())),
                "split {split} did not complete"
            );
            assert!(buf.is_empty(), "split {split} left bytes behind");
        }
    }
}

#[test]
fn single_byte_mutations_stay_bounded_and_accepted_frames_roundtrip() {
    for frame in valid_frames() {
        let mut full = BytesMut::new();
        encode(&frame, &mut full, &limits()).expect("encode");
        for index in 0..full.len() {
            for value in [0x00u8, 0xff] {
                let mut mutated = full.clone();
                mutated[index] = value;
                if let Ok(Some(decoded)) = decode(&mut mutated, &limits()) {
                    // Anything accepted must survive a re-encode/decode cycle
                    // under the same limits.
                    let mut encoded = BytesMut::new();
                    encode(&decoded, &mut encoded, &limits())
                        .expect("accepted frame re-encodes within limits");
                    assert_eq!(
                        decode(&mut encoded, &limits()),
                        Ok(Some(decoded)),
                        "byte {index} := {value:#04x} broke the round trip"
                    );
                }
            }
        }
    }
}

#[test]
fn header_alone_neither_allocates_nor_consumes() {
    let limits = Limits {
        max_frame_bytes: ABSOLUTE_MAX_FRAME_BYTES,
        max_payload_bytes: ABSOLUTE_MAX_FRAME_BYTES - 1,
    };

    // Declared length exactly at the absolute limit but no body: incomplete,
    // and the declared length must not be turned into a buffer allocation.
    let mut buf = raw_frame(
        ABSOLUTE_MAX_FRAME_BYTES as u32,
        FrameKind::Message as u8,
        &[],
    );
    let capacity = buf.capacity();
    assert_eq!(decode(&mut buf, &limits), Ok(None));
    assert_eq!(buf.len(), FRAME_HEADER_LEN);
    assert_eq!(
        buf.capacity(),
        capacity,
        "declared length resized the buffer"
    );

    // One byte above the absolute limit: rejected from the header alone.
    let mut buf = raw_frame(
        ABSOLUTE_MAX_FRAME_BYTES as u32 + 1,
        FrameKind::Message as u8,
        &[],
    );
    let capacity = buf.capacity();
    assert!(matches!(
        decode(&mut buf, &limits),
        Err(CodecError::FrameTooLarge {
            declared,
            limit
        }) if declared == ABSOLUTE_MAX_FRAME_BYTES + 1 && limit == ABSOLUTE_MAX_FRAME_BYTES
    ));
    assert_eq!(buf.len(), FRAME_HEADER_LEN);
    assert_eq!(
        buf.capacity(),
        capacity,
        "rejected frame resized the buffer"
    );
}

#[test]
fn encoded_frame_exactly_at_the_configured_limit_roundtrips() {
    for frame in valid_frames() {
        let mut full = BytesMut::new();
        encode(&frame, &mut full, &limits()).expect("encode");
        let declared = u32::from_be_bytes([full[0], full[1], full[2], full[3]]) as usize;
        let max_payload = (declared - 1) / 2;

        let exact = Limits {
            max_frame_bytes: declared,
            max_payload_bytes: max_payload,
        };
        let mut buf = BytesMut::new();
        encode(&frame, &mut buf, &exact).expect("encode at exact limit");
        assert_eq!(decode(&mut buf, &exact), Ok(Some(frame.clone())));

        let one_less = Limits {
            max_frame_bytes: declared - 1,
            max_payload_bytes: max_payload,
        };
        let mut out = BytesMut::new();
        assert!(matches!(
            encode(&frame, &mut out, &one_less),
            Err(CodecError::FrameTooLarge {
                declared: got,
                limit
            }) if got == declared && limit == declared - 1
        ));
    }
}

#[test]
fn byte_at_a_time_feed_matches_the_whole_frame() {
    for frame in valid_frames() {
        let mut full = BytesMut::new();
        encode(&frame, &mut full, &limits()).expect("encode");
        let mut buf = BytesMut::new();
        for (index, byte) in full.iter().enumerate() {
            buf.put_u8(*byte);
            let result = decode(&mut buf, &limits());
            if index + 1 == full.len() {
                assert_eq!(result, Ok(Some(frame.clone())), "{frame:?}");
                assert!(buf.is_empty());
            } else {
                assert_eq!(result, Ok(None), "{frame:?} decoded early at {}", index + 1);
            }
        }
    }
}

#[test]
fn kind_byte_sweep_stays_bounded() {
    // Every possible discriminator with a complete-but-empty CBOR map body:
    // unknown kinds are named, known kinds reject the missing fields, and the
    // buffer is always consumed exactly once.
    for kind in 0..=255u8 {
        let mut buf = raw_frame(2, kind, &[0xa0]);
        match decode(&mut buf, &limits()) {
            Err(CodecError::UnsupportedKind(got)) => assert_eq!(got, kind),
            Err(_) => {}
            Ok(other) => panic!("kind {kind} returned {other:?}"),
        }
    }
}

#[test]
fn declared_length_boundary_matrix() {
    let default_max = DEFAULT_MAX_FRAME_BYTES as u32;
    let absolute_max = ABSOLUTE_MAX_FRAME_BYTES as u32;
    for declared in [
        0u32,
        1,
        2,
        default_max - 1,
        default_max,
        default_max + 1,
        absolute_max,
        absolute_max + 1,
        u32::MAX,
    ] {
        // Header only: the declared length must be judged before any body.
        let mut buf = raw_frame(declared, FrameKind::Ping as u8, &[]);
        let result = decode(&mut buf, &limits());
        if declared == 0 {
            assert_eq!(result, Err(CodecError::EmptyFrame));
        } else if declared == 1 {
            // Complete frame: kind byte only, no CBOR body.
            assert!(matches!(
                result,
                Err(CodecError::Malformed {
                    kind: FrameKind::Ping,
                    ..
                })
            ));
        } else if declared > default_max {
            assert!(
                matches!(result, Err(CodecError::FrameTooLarge { declared: got, .. }) if got == declared as usize),
                "declared {declared}: {result:?}"
            );
        } else {
            assert_eq!(result, Ok(None), "declared {declared}");
        }
        if declared == 1 {
            // The complete frame was consumed before the body was rejected.
            assert!(buf.is_empty(), "declared 1 left {}", buf.len());
        } else {
            assert_eq!(buf.len(), FRAME_HEADER_LEN, "declared {declared} consumed");
        }
    }
}

#[test]
fn deep_nesting_and_indefinite_bombs_terminate() {
    // ciborium's default recursion limit (256) must reject bombs instead of
    // exhausting the stack.
    let bombs: &[Vec<u8>] = &[
        vec![0x81; 10_000],     // nested arrays
        vec![0x9f; 10_000],     // indefinite arrays, never closed
        vec![0xbf; 10_000],     // indefinite maps, never closed
        vec![0x82, 0x82, 0x82], // short nesting
        vec![0x7f; 1_000],      // indefinite text
    ];
    for bomb in bombs {
        let mut buf = raw_frame((bomb.len() + 1) as u32, FrameKind::Ping as u8, bomb);
        assert!(
            matches!(
                decode(&mut buf, &limits()),
                Err(CodecError::Malformed {
                    kind: FrameKind::Ping,
                    ..
                })
            ),
            "bomb of {} bytes was not rejected",
            bomb.len()
        );
    }
}

#[test]
fn unknown_and_duplicate_fields_are_rejected() {
    // Ping is a struct with one field: { "nonce": u64 }.
    let unknown = [
        0xa2, 0x65, b'n', b'o', b'n', b'c', b'e', 0x01, 0x65, b'e', b'x', b't', b'r', b'a', 0x02,
    ];
    let duplicate = [
        0xa2, 0x65, b'n', b'o', b'n', b'c', b'e', 0x01, 0x65, b'n', b'o', b'n', b'c', b'e', 0x02,
    ];
    for body in [&unknown[..], &duplicate[..]] {
        let mut buf = raw_frame((body.len() + 1) as u32, FrameKind::Ping as u8, body);
        assert!(matches!(
            decode(&mut buf, &limits()),
            Err(CodecError::Malformed {
                kind: FrameKind::Ping,
                ..
            })
        ));
    }
}

#[test]
fn payload_at_the_configured_limit_is_accepted_and_one_over_rejected() {
    let small = Limits {
        max_frame_bytes: 256,
        max_payload_bytes: 16,
    };
    let exact = Message {
        id: [0u8; 16],
        payload: vec![0u8; 16],
    };
    let mut buf = cbor_frame(FrameKind::Message, &exact);
    assert_eq!(
        decode(&mut buf, &small),
        Ok(Some(Frame::Message(exact.clone())))
    );

    let mut out = BytesMut::new();
    encode(&Frame::Message(exact), &mut out, &small).expect("exact payload encodes");

    let over = Message {
        id: [0u8; 16],
        payload: vec![0u8; 17],
    };
    let mut buf = cbor_frame(FrameKind::Message, &over);
    assert!(matches!(
        decode(&mut buf, &small),
        Err(CodecError::PayloadTooLarge { len: 17, limit: 16 })
    ));
    let mut out = BytesMut::new();
    assert!(matches!(
        encode(&Frame::Message(over), &mut out, &small),
        Err(CodecError::PayloadTooLarge { len: 17, limit: 16 })
    ));
}

#[test]
fn trailing_bytes_are_reported_for_every_frame_kind() {
    for frame in valid_frames() {
        let mut buf = BytesMut::new();
        encode(&frame, &mut buf, &limits()).expect("encode");
        let declared = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        buf[..4].copy_from_slice(&(declared + 2).to_be_bytes());
        buf.extend_from_slice(&[0xaa, 0xbb]);
        assert_eq!(
            decode(&mut buf, &limits()),
            Err(CodecError::TrailingBytes {
                kind: frame.kind(),
                trailing: 2
            }),
            "{:?}",
            frame.kind()
        );
    }
}

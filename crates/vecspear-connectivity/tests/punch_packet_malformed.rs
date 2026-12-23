//! Deterministic malformed-input and property regressions for the punch v2
//! datagram codec.
//!
//! These cases are the committed seed corpus and the property substitute for a
//! `punch_packet` fuzz target while `cargo-fuzz` is unavailable offline (see
//! `docs/proposals/verification-round3.md`). Every case must stay bounded: no
//! input may panic, and anything accepted must re-encode to the exact input
//! bytes, because the layout is fixed and canonical.

use vecspear_connectivity::punch::{
    PunchPacket, COOKIE_LEN, INVOCATION_LEN, KIND_ACK, KIND_DONE, KIND_DONE_ACK, KIND_PROBE,
    PACKET_LEN, PUNCH_MAGIC,
};

// Offsets are intentionally re-derived here instead of imported: the test
// pins the documented 45-byte layout, so a layout change must update both the
// codec and this file.
const KIND_OFFSET: usize = 8 + COOKIE_LEN;
const SENDER_OFFSET: usize = KIND_OFFSET + 1;
const PEER_OFFSET: usize = SENDER_OFFSET + INVOCATION_LEN;
const SEQ_OFFSET: usize = PEER_OFFSET + INVOCATION_LEN;

fn cookie() -> [u8; COOKIE_LEN] {
    [0x5a; COOKIE_LEN]
}

fn kinds() -> [u8; 4] {
    [KIND_PROBE, KIND_ACK, KIND_DONE, KIND_DONE_ACK]
}

fn packet(kind: u8) -> PunchPacket {
    PunchPacket {
        kind,
        sender_inv: [0x11; INVOCATION_LEN],
        peer_inv: if kind == KIND_PROBE {
            [0u8; INVOCATION_LEN]
        } else {
            [0x22; INVOCATION_LEN]
        },
        seq: 7,
    }
}

/// The contract documented on `PunchPacket::decode`, mirrored independently.
fn is_valid(packet: &PunchPacket) -> bool {
    (KIND_PROBE..=KIND_DONE_ACK).contains(&packet.kind)
        && packet.sender_inv != [0u8; INVOCATION_LEN]
        && (packet.kind == KIND_PROBE || packet.peer_inv != [0u8; INVOCATION_LEN])
        && packet.seq != 0
}

#[test]
fn layout_is_fixed_and_every_kind_roundtrips() {
    assert_eq!(PUNCH_MAGIC.len(), 8);
    assert_eq!(PACKET_LEN, SEQ_OFFSET + 4, "layout constants drifted");

    for kind in kinds() {
        let packet = packet(kind);
        let bytes = packet.encode(&cookie());
        assert_eq!(bytes.len(), PACKET_LEN);
        assert_eq!(&bytes[..8], PUNCH_MAGIC);
        assert_eq!(&bytes[8..KIND_OFFSET], &cookie());
        assert_eq!(bytes[KIND_OFFSET], kind);
        assert_eq!(&bytes[SENDER_OFFSET..PEER_OFFSET], &packet.sender_inv);
        assert_eq!(&bytes[PEER_OFFSET..SEQ_OFFSET], &packet.peer_inv);
        assert_eq!(&bytes[SEQ_OFFSET..], &packet.seq.to_be_bytes());

        assert_eq!(PunchPacket::decode(&bytes, &cookie()), Some(packet));
        assert_eq!(
            PunchPacket::decode(&bytes, &[0u8; COOKIE_LEN]),
            None,
            "foreign cookie accepted for kind {kind}"
        );
    }
}

#[test]
fn only_the_exact_packet_length_is_accepted() {
    let bytes = packet(KIND_ACK).encode(&cookie());
    for len in 0..PACKET_LEN {
        assert_eq!(
            PunchPacket::decode(&bytes[..len], &cookie()),
            None,
            "prefix of {len} bytes accepted"
        );
    }
    let mut oversized = bytes.to_vec();
    oversized.push(0);
    assert_eq!(PunchPacket::decode(&oversized, &cookie()), None);

    // Arbitrary content at the boundary lengths stays bounded too.
    for len in [
        0usize,
        1,
        8,
        KIND_OFFSET,
        PACKET_LEN - 1,
        PACKET_LEN + 1,
        256,
    ] {
        for fill in [0x00u8, 0xff] {
            let datagram = vec![fill; len];
            let _ = PunchPacket::decode(&datagram, &cookie());
        }
    }
}

#[test]
fn magic_cookie_kind_and_zero_fields_are_each_rejected() {
    let original = packet(KIND_ACK).encode(&cookie());

    for index in 0..8 {
        let mut bytes = original;
        bytes[index] ^= 0xff;
        assert_eq!(
            PunchPacket::decode(&bytes, &cookie()),
            None,
            "magic {index}"
        );
    }

    for index in 0..COOKIE_LEN {
        let mut bytes = original;
        bytes[8 + index] ^= 0x01;
        assert_eq!(
            PunchPacket::decode(&bytes, &cookie()),
            None,
            "cookie {index}"
        );
    }

    for kind in [0u8, 5, 0x80, 0xff] {
        let mut bytes = original;
        bytes[KIND_OFFSET] = kind;
        assert_eq!(PunchPacket::decode(&bytes, &cookie()), None, "kind {kind}");
    }

    let mut bytes = original;
    bytes[SENDER_OFFSET..PEER_OFFSET].fill(0);
    assert_eq!(PunchPacket::decode(&bytes, &cookie()), None, "zero sender");

    let mut bytes = original;
    bytes[PEER_OFFSET..SEQ_OFFSET].fill(0);
    assert_eq!(PunchPacket::decode(&bytes, &cookie()), None, "missing echo");

    let mut bytes = original;
    bytes[SEQ_OFFSET..].fill(0);
    assert_eq!(
        PunchPacket::decode(&bytes, &cookie()),
        None,
        "zero sequence"
    );
}

#[test]
fn only_probes_may_omit_the_target_invocation() {
    let probe = packet(KIND_PROBE);
    assert_eq!(probe.peer_inv, [0u8; INVOCATION_LEN]);
    let bytes = probe.encode(&cookie());
    assert_eq!(PunchPacket::decode(&bytes, &cookie()), Some(probe));

    // A probe that names a target is still structurally valid: semantic
    // matching belongs to the punch state machine, not the codec.
    let mut naming = probe;
    naming.peer_inv = [0x33; INVOCATION_LEN];
    let bytes = naming.encode(&cookie());
    assert_eq!(PunchPacket::decode(&bytes, &cookie()), Some(naming));

    for kind in [KIND_ACK, KIND_DONE, KIND_DONE_ACK] {
        let mut bytes = packet(kind).encode(&cookie());
        bytes[PEER_OFFSET..SEQ_OFFSET].fill(0);
        assert_eq!(PunchPacket::decode(&bytes, &cookie()), None, "kind {kind}");
    }
}

#[test]
fn sequence_boundaries_are_exact_and_big_endian() {
    for seq in [1u32, 2, u32::MAX] {
        let mut packet = packet(KIND_PROBE);
        packet.seq = seq;
        let bytes = packet.encode(&cookie());
        assert_eq!(&bytes[SEQ_OFFSET..], &seq.to_be_bytes());
        assert_eq!(PunchPacket::decode(&bytes, &cookie()), Some(packet));
    }

    let mut zero = packet(KIND_PROBE);
    zero.seq = 0;
    let bytes = zero.encode(&cookie());
    assert_eq!(PunchPacket::decode(&bytes, &cookie()), None);

    // 0x01000000 is not 1: byte order must not be platform-dependent.
    let mut bytes = packet(KIND_PROBE).encode(&cookie());
    bytes[SEQ_OFFSET..].copy_from_slice(&[1, 0, 0, 0]);
    assert_eq!(
        PunchPacket::decode(&bytes, &cookie()).map(|packet| packet.seq),
        Some(0x0100_0000)
    );
}

#[test]
fn single_byte_mutations_stay_bounded_and_accepted_ones_reencode() {
    for kind in kinds() {
        let original = packet(kind).encode(&cookie());
        for index in 0..PACKET_LEN {
            for value in [0x00u8, 0x01, 0x80, 0xff, original[index] ^ 0xff] {
                let mut bytes = original;
                bytes[index] = value;
                if let Some(decoded) = PunchPacket::decode(&bytes, &cookie()) {
                    assert_eq!(
                        decoded.encode(&cookie()),
                        bytes,
                        "byte {index} := {value:#04x} did not re-encode canonically"
                    );
                }
            }
        }
    }
}

#[test]
fn random_packets_roundtrip_exactly_when_they_are_valid() {
    // Deterministic xorshift corpus. Fields are drawn from a set biased toward
    // zero so that every rejection rule is hit.
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let field = |next: &mut dyn FnMut() -> u64, len: usize| -> Vec<u8> {
        (0..len)
            .map(|_| match next() % 4 {
                0 => 0,
                1 => 1,
                _ => next() as u8,
            })
            .collect()
    };

    for _ in 0..2000 {
        let kind = (next() % 6) as u8;
        let sender: Vec<u8> = field(&mut next, INVOCATION_LEN);
        let peer: Vec<u8> = field(&mut next, INVOCATION_LEN);
        let seq = match next() % 4 {
            0 => 0,
            1 => 1,
            _ => next() as u32,
        };
        let mut cookie = [0u8; COOKIE_LEN];
        cookie.copy_from_slice(&field(&mut next, COOKIE_LEN));

        let mut packet = PunchPacket {
            kind,
            sender_inv: [0u8; INVOCATION_LEN],
            peer_inv: [0u8; INVOCATION_LEN],
            seq,
        };
        packet.sender_inv.copy_from_slice(&sender);
        packet.peer_inv.copy_from_slice(&peer);

        let bytes = packet.encode(&cookie);
        let decoded = PunchPacket::decode(&bytes, &cookie);
        if is_valid(&packet) {
            assert_eq!(decoded, Some(packet), "valid packet rejected: {packet:?}");
        } else {
            assert_eq!(decoded, None, "invalid packet accepted: {packet:?}");
        }
    }
}

#[test]
fn deterministic_byte_corpus_stays_bounded() {
    let mut state = 0x0123_4567_89ab_cdefu64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for len in 0..=128usize {
        for _ in 0..8 {
            let bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if let Some(packet) = PunchPacket::decode(&bytes, &cookie()) {
                assert_eq!(bytes, packet.encode(&cookie()));
            }
        }
    }
}

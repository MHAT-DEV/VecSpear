//! Deterministic malformed-input regressions for the STUN response parser
//! and the signed pairing-ticket parser/verifier.
//!
//! These cases double as the committed seed corpus for the `stun_response`
//! and `ticket_decode_verify` fuzz targets described in
//! `docs/proposals/fuzzing.md`. Every case is bounded: STUN parsing allocates
//! nothing, and ticket text is capped by `MAX_TICKET_CHARS` before base64
//! decoding.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ciborium::value::Value;
use serde::{Deserialize, Serialize};
use vecspear_connectivity::stun::{self, StunError, BINDING_SUCCESS, MAGIC_COOKIE};
use vecspear_connectivity::ticket::{self, Ticket, TicketError, VerifiedTicket, MAX_TICKET_CHARS};
use vecspear_connectivity::{Candidate, CandidateError, CandidatePolicy};
use vecspear_identity::{DeviceKey, DevicePublicKey, SignatureBytes};

const TXID: [u8; 12] = [0x11; 12];

fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(a, b, c, d), port))
}

fn v6(port: u16) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0x1234, 0x5678)),
        port,
    )
}

// ---------------------------------------------------------------------------
// STUN
// ---------------------------------------------------------------------------

const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

fn xor_mapped_value(addr: SocketAddr) -> Vec<u8> {
    let cookie = MAGIC_COOKIE.to_be_bytes();
    let xor_port = addr.port() ^ ((MAGIC_COOKIE >> 16) as u16);
    let mut value = Vec::new();
    match addr.ip() {
        IpAddr::V4(ip) => {
            value.push(0);
            value.push(0x01);
            value.extend_from_slice(&xor_port.to_be_bytes());
            for (i, octet) in ip.octets().iter().enumerate() {
                value.push(octet ^ cookie[i]);
            }
        }
        IpAddr::V6(ip) => {
            value.push(0);
            value.push(0x02);
            value.extend_from_slice(&xor_port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[..4].copy_from_slice(&cookie);
            mask[4..].copy_from_slice(&TXID);
            for (i, octet) in ip.octets().iter().enumerate() {
                value.push(octet ^ mask[i]);
            }
        }
    }
    value
}

fn mapped_value(addr: SocketAddr) -> Vec<u8> {
    let mut value = Vec::new();
    match addr.ip() {
        IpAddr::V4(ip) => {
            value.push(0);
            value.push(0x01);
            value.extend_from_slice(&addr.port().to_be_bytes());
            value.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            value.push(0);
            value.push(0x02);
            value.extend_from_slice(&addr.port().to_be_bytes());
            value.extend_from_slice(&ip.octets());
        }
    }
    value
}

/// Binding success response with padded attributes. `msg_len` overrides the
/// declared message length so truncation cases can be expressed exactly.
fn stun_response(attrs: &[(u16, Vec<u8>)], msg_len: Option<u16>) -> Vec<u8> {
    let body_len: usize = attrs
        .iter()
        .map(|(_, value)| 4 + ((value.len() + 3) & !3))
        .sum();
    let mut packet = Vec::new();
    packet.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
    packet.extend_from_slice(&msg_len.unwrap_or(body_len as u16).to_be_bytes());
    packet.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    packet.extend_from_slice(&TXID);
    for (kind, value) in attrs {
        packet.extend_from_slice(&kind.to_be_bytes());
        packet.extend_from_slice(&(value.len() as u16).to_be_bytes());
        packet.extend_from_slice(value);
        while packet.len() % 4 != 0 {
            packet.push(0);
        }
    }
    packet
}

fn parse(packet: &[u8]) -> Result<SocketAddr, StunError> {
    stun::parse_binding_response(packet, &TXID)
}

#[test]
fn valid_mapped_addresses_parse() {
    let a4 = v4(192, 0, 2, 7, 4321);
    let a6 = v6(9999);

    assert_eq!(
        parse(&stun_response(
            &[(ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(a4))],
            None
        ))
        .expect("parse"),
        a4
    );
    assert_eq!(
        parse(&stun_response(
            &[(ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(a6))],
            None
        ))
        .expect("parse"),
        a6
    );
    assert_eq!(
        parse(&stun_response(
            &[(ATTR_MAPPED_ADDRESS, mapped_value(a4))],
            None
        ))
        .expect("parse"),
        a4
    );
    assert_eq!(
        parse(&stun_response(
            &[(ATTR_MAPPED_ADDRESS, mapped_value(a6))],
            None
        ))
        .expect("parse"),
        a6
    );

    // XOR-MAPPED-ADDRESS wins over MAPPED-ADDRESS when both are present.
    let both = stun_response(
        &[
            (ATTR_MAPPED_ADDRESS, mapped_value(a4)),
            (ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(a6)),
        ],
        None,
    );
    assert_eq!(parse(&both).expect("parse"), a6);
}

#[test]
fn truncated_header_reports_exact_need() {
    let full = stun_response(
        &[(ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(v4(1, 2, 3, 4, 5)))],
        None,
    );
    for cut in 0..20 {
        match parse(&full[..cut]) {
            Err(StunError::Truncated { got, need }) => {
                assert_eq!((got, need), (cut, 20), "cut {cut}");
            }
            other => panic!("cut {cut}: expected Truncated, got {other:?}"),
        }
    }
}

#[test]
fn declared_message_length_beyond_packet_is_truncated() {
    let packet = stun_response(&[], Some(8));
    assert!(matches!(
        parse(&packet),
        Err(StunError::Truncated { got: 20, need: 28 })
    ));

    // A maximal u16 declared length must not overflow or allocate.
    let packet = stun_response(&[], Some(u16::MAX));
    assert!(matches!(
        parse(&packet),
        Err(StunError::Truncated {
            got: 20,
            need: 65555
        })
    ));
}

#[test]
fn header_mismatches_are_typed() {
    let mut packet = stun_response(&[], None);
    packet[..2].copy_from_slice(&0x0009u16.to_be_bytes());
    assert!(matches!(
        parse(&packet),
        Err(StunError::NotBindingSuccess(9))
    ));

    let mut packet = stun_response(&[], None);
    packet[4..8].copy_from_slice(&0xdead_beefu32.to_be_bytes());
    assert!(matches!(
        parse(&packet),
        Err(StunError::BadMagicCookie(0xdead_beef))
    ));

    let mut packet = stun_response(&[], None);
    packet[8] ^= 0xff;
    assert!(matches!(parse(&packet), Err(StunError::BadTransactionId)));
}

#[test]
fn attribute_length_beyond_message_is_rejected() {
    let mut packet = stun_response(
        &[(ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(v4(1, 2, 3, 4, 5)))],
        None,
    );
    // Attribute length field says 12 while only 8 value bytes are present.
    packet[22..24].copy_from_slice(&12u16.to_be_bytes());
    assert!(matches!(
        parse(&packet),
        Err(StunError::BadAttributeLength(12))
    ));
}

#[test]
fn address_attribute_values_are_validated() {
    // Unknown family discriminator.
    assert!(matches!(
        parse(&stun_response(
            &[(ATTR_XOR_MAPPED_ADDRESS, vec![0, 3, 0, 0, 1, 2, 3, 4])],
            None
        )),
        Err(StunError::UnsupportedFamily(3))
    ));
    assert!(matches!(
        parse(&stun_response(
            &[(ATTR_MAPPED_ADDRESS, vec![0, 3, 0, 0, 1, 2, 3, 4])],
            None
        )),
        Err(StunError::UnsupportedFamily(3))
    ));

    // Wrong value length for the declared family.
    assert!(matches!(
        parse(&stun_response(
            &[(ATTR_XOR_MAPPED_ADDRESS, vec![0, 1, 0, 0, 1, 2, 3])],
            None
        )),
        Err(StunError::BadAttributeLength(7))
    ));
    assert!(matches!(
        parse(&stun_response(
            &[(
                ATTR_XOR_MAPPED_ADDRESS,
                vec![0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            )],
            None
        )),
        Err(StunError::BadAttributeLength(19))
    ));
    assert!(matches!(
        parse(&stun_response(
            &[(ATTR_MAPPED_ADDRESS, vec![0, 1, 0, 0, 1, 2, 3, 4, 5])],
            None
        )),
        Err(StunError::BadAttributeLength(9))
    ));
    assert!(matches!(
        parse(&stun_response(
            &[(
                ATTR_MAPPED_ADDRESS,
                vec![0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            )],
            None
        )),
        Err(StunError::BadAttributeLength(21))
    ));
    assert!(matches!(
        parse(&stun_response(
            &[(ATTR_MAPPED_ADDRESS, vec![0, 1, 0])],
            None
        )),
        Err(StunError::BadAttributeLength(3))
    ));
    assert!(matches!(
        parse(&stun_response(
            &[(ATTR_XOR_MAPPED_ADDRESS, vec![0, 1, 0])],
            None
        )),
        Err(StunError::BadAttributeLength(3))
    ));
}

#[test]
fn malformed_attribute_after_a_valid_mapped_address_fails_closed() {
    // A valid XOR-MAPPED-ADDRESS is parsed first, but the parser keeps
    // scanning and must report the later malformed attribute, not mask it.
    let packet = stun_response(
        &[
            (
                ATTR_XOR_MAPPED_ADDRESS,
                xor_mapped_value(v4(10, 0, 0, 1, 1234)),
            ),
            (ATTR_XOR_MAPPED_ADDRESS, vec![0, 1, 0]),
        ],
        None,
    );
    assert!(matches!(
        parse(&packet),
        Err(StunError::BadAttributeLength(3))
    ));
}

#[test]
fn missing_mapped_address_is_rejected() {
    assert!(matches!(
        parse(&stun_response(&[], None)),
        Err(StunError::NoMappedAddress)
    ));
    assert!(matches!(
        parse(&stun_response(&[(0x8022, vec![1, 2, 3])], None)),
        Err(StunError::NoMappedAddress)
    ));
}

#[test]
fn trailing_and_partial_attribute_bytes_are_ignored() {
    let addr = v4(10, 0, 0, 1, 1234);
    let attrs = [(ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(addr))];

    // Bytes beyond the declared message length are not part of the message.
    let mut packet = stun_response(&attrs, None);
    packet.extend_from_slice(&[0xde, 0xad]);
    assert_eq!(parse(&packet).expect("parse"), addr);

    // Three bytes left over: not a full attribute header, so the loop stops.
    let mut packet = stun_response(&attrs, Some(15));
    packet.extend_from_slice(&[0, 0, 0]);
    assert_eq!(parse(&packet).expect("parse"), addr);

    // A zero-length attribute still advances by its four-byte header.
    let packet = stun_response(
        &[
            (0x0006, Vec::new()),
            (ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(addr)),
        ],
        None,
    );
    assert_eq!(parse(&packet).expect("parse"), addr);
}

#[test]
fn arbitrary_datagrams_do_not_panic() {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state as u8
    };
    for len in 0..=256usize {
        for _ in 0..4 {
            let packet: Vec<u8> = (0..len).map(|_| next()).collect();
            let _ = parse(&packet);
        }
    }
}

#[test]
fn structured_mutations_of_a_valid_response_do_not_panic() {
    let packet = stun_response(
        &[(
            ATTR_XOR_MAPPED_ADDRESS,
            xor_mapped_value(v4(10, 1, 2, 3, 4567)),
        )],
        None,
    );
    for index in 0..packet.len() {
        for value in [0x00u8, 0xff, packet[index] ^ 0xff] {
            let mut mutated = packet.clone();
            mutated[index] = value;
            let _ = parse(&mutated);
        }
    }
    // Every prefix is bounded too: the declared length never extends the
    // actual slice.
    for cut in 0..=packet.len() {
        let _ = parse(&packet[..cut]);
    }
}

#[test]
fn repeated_mapped_attributes_are_last_wins_and_fail_closed() {
    let first = v4(10, 0, 0, 1, 1111);
    let second = v4(10, 0, 0, 2, 2222);
    assert_eq!(
        parse(&stun_response(
            &[
                (ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(first)),
                (ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(second)),
            ],
            None
        ))
        .expect("parse"),
        second
    );

    // XOR-MAPPED-ADDRESS wins regardless of attribute order.
    assert_eq!(
        parse(&stun_response(
            &[
                (ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(first)),
                (ATTR_MAPPED_ADDRESS, mapped_value(second)),
            ],
            None
        ))
        .expect("parse"),
        first
    );

    // A later malformed attribute is never masked by an earlier valid one.
    for attrs in [
        vec![
            (ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(first)),
            (ATTR_MAPPED_ADDRESS, vec![0, 1, 0]),
        ],
        vec![
            (ATTR_MAPPED_ADDRESS, mapped_value(first)),
            (ATTR_XOR_MAPPED_ADDRESS, vec![0, 1, 0]),
        ],
    ] {
        assert!(matches!(
            parse(&stun_response(&attrs, None)),
            Err(StunError::BadAttributeLength(3))
        ));
    }
}

#[test]
fn zero_length_attribute_headers_stay_bounded() {
    // A full-size datagram made only of empty attribute headers: the loop
    // advances four bytes at a time and terminates without a mapped address.
    let mut packet = stun_response(&[], Some(1496));
    packet.resize(20 + 1496, 0);
    assert!(matches!(parse(&packet), Err(StunError::NoMappedAddress)));

    // Hundreds of empty attributes before a valid mapped address still parse.
    let addr = v4(10, 0, 0, 1, 1234);
    let mut attrs = vec![(0x0006u16, Vec::new()); 300];
    attrs.push((ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(addr)));
    assert_eq!(parse(&stun_response(&attrs, None)).expect("parse"), addr);
}

#[test]
fn declared_message_length_bounds_attribute_parsing() {
    // A valid mapped attribute placed past the declared message length is not
    // part of the message.
    let mut packet = stun_response(&[], Some(0));
    let attr = stun_response(
        &[(ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(v4(1, 2, 3, 4, 5)))],
        None,
    );
    packet.extend_from_slice(&attr[20..]);
    assert!(matches!(parse(&packet), Err(StunError::NoMappedAddress)));

    // A declaration that cuts an attribute value short fails closed.
    let mut packet = stun_response(
        &[(ATTR_XOR_MAPPED_ADDRESS, xor_mapped_value(v4(1, 2, 3, 4, 5)))],
        None,
    );
    let declared = u16::from_be_bytes([packet[2], packet[3]]);
    packet[2..4].copy_from_slice(&(declared - 4).to_be_bytes());
    assert!(matches!(
        parse(&packet),
        Err(StunError::BadAttributeLength(8))
    ));
}

#[test]
fn family_and_maximal_attribute_lengths_are_validated() {
    // Unknown family with a complete eight-byte value.
    assert!(matches!(
        parse(&stun_response(
            &[(ATTR_XOR_MAPPED_ADDRESS, vec![0, 0, 0, 0, 1, 2, 3, 4])],
            None
        )),
        Err(StunError::UnsupportedFamily(0))
    ));
    // A 20-byte value for an IPv4 family is a length error, not a family error.
    assert!(matches!(
        parse(&stun_response(
            &[(
                ATTR_XOR_MAPPED_ADDRESS,
                vec![0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
            )],
            None
        )),
        Err(StunError::BadAttributeLength(20))
    ));
    // A maximal u16 attribute length with no value bytes is rejected from the
    // declared length, without reading past the message.
    let mut packet = stun_response(&[], Some(4));
    packet.extend_from_slice(&0x0020u16.to_be_bytes());
    packet.extend_from_slice(&u16::MAX.to_be_bytes());
    assert!(matches!(
        parse(&packet),
        Err(StunError::BadAttributeLength(65535))
    ));
}

// ---------------------------------------------------------------------------
// Tickets
// ---------------------------------------------------------------------------

const NOW: u64 = 1_000_000;
const TTL: Duration = Duration::from_secs(60);

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn policy() -> CandidatePolicy {
    CandidatePolicy::loopback_for_tests()
}

/// Same wire shape as the private envelope in `ticket.rs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Body {
    version: u16,
    device_public_key: DevicePublicKey,
    #[serde(with = "serde_bytes")]
    nonce: [u8; 16],
    issued_at: u64,
    expires_at: u64,
    candidates: Vec<Candidate>,
}

#[derive(Serialize, Deserialize)]
struct Envelope {
    body: Body,
    signature: SignatureBytes,
}

fn sample_body(seed: u8) -> Body {
    Body {
        version: ticket::TICKET_VERSION,
        device_public_key: key(seed).public_key(),
        nonce: [seed; 16],
        issued_at: NOW,
        expires_at: NOW + TTL.as_secs(),
        candidates: vec![Candidate::host("192.168.1.10:9000".parse().unwrap())],
    }
}

/// Mirrors the private signing input: domain, NUL separator, CBOR body.
fn signing_input(body: &Body) -> Vec<u8> {
    let mut out = b"VecSpear ticket v1".to_vec();
    out.push(0);
    ciborium::into_writer(body, &mut out).expect("serialize signing input");
    out
}

fn envelope_text(body: Body, signature: SignatureBytes) -> String {
    let envelope = Envelope { body, signature };
    let mut bytes = Vec::new();
    ciborium::into_writer(&envelope, &mut bytes).expect("serialize envelope");
    text_of(&bytes)
}

fn craft(body: Body, signer: &DeviceKey) -> String {
    let signature = signer.sign(&signing_input(&body));
    envelope_text(body, signature)
}

fn text_of(bytes: &[u8]) -> String {
    format!("{}{}", ticket::TICKET_PREFIX, URL_SAFE_NO_PAD.encode(bytes))
}

fn raw_of(text: &str) -> Vec<u8> {
    let encoded = text
        .strip_prefix(ticket::TICKET_PREFIX)
        .expect("ticket prefix");
    URL_SAFE_NO_PAD.decode(encoded).expect("ticket base64")
}

fn verify_with(body: Body, policy: &CandidatePolicy) -> Result<VerifiedTicket, TicketError> {
    let ticket = Ticket::decode(&craft(body, &key(1))).expect("crafted ticket decodes");
    ticket.verify(policy, NOW)
}

#[test]
fn valid_ticket_decodes_and_verifies() {
    let ticket = Ticket::decode(&craft(sample_body(1), &key(1))).expect("decode");
    let verified = ticket.verify(&policy(), NOW).expect("verify");
    assert_eq!(verified.device_id(), key(1).device_id());
    assert_eq!(verified.nonce(), [1u8; 16]);
    assert_eq!(verified.candidates().len(), 1);
    assert_eq!(verified.expires_at(), NOW + TTL.as_secs());
}

#[test]
fn decode_rejects_text_errors() {
    assert!(matches!(
        Ticket::decode(""),
        Err(TicketError::MissingPrefix)
    ));
    assert!(matches!(
        Ticket::decode("vecspear2:AAAA"),
        Err(TicketError::MissingPrefix)
    ));
    assert!(matches!(
        Ticket::decode("VECSPEAR1:AAAA"),
        Err(TicketError::MissingPrefix)
    ));
    assert!(matches!(
        Ticket::decode("vecspear1:"),
        Err(TicketError::Malformed(_))
    ));
    assert!(matches!(
        Ticket::decode("vecspear1:!!!!"),
        Err(TicketError::Base64(_))
    ));
    // URL_SAFE_NO_PAD rejects padding and dangling single characters.
    assert!(matches!(
        Ticket::decode("vecspear1:AAA="),
        Err(TicketError::Base64(_))
    ));
    assert!(matches!(
        Ticket::decode("vecspear1:A"),
        Err(TicketError::Base64(_))
    ));

    // Length is checked before the prefix, at exactly MAX_TICKET_CHARS.
    let at_limit = "A".repeat(MAX_TICKET_CHARS);
    assert!(matches!(
        Ticket::decode(&at_limit),
        Err(TicketError::MissingPrefix)
    ));
    let over_limit = format!("vecspear1:{}", "A".repeat(MAX_TICKET_CHARS));
    assert!(matches!(
        Ticket::decode(&over_limit),
        Err(TicketError::TooLong)
    ));
}

#[test]
fn decode_rejects_cbor_errors_and_trailing_bytes() {
    for bytes in [vec![], vec![0xff], vec![0xa0], vec![0x18]] {
        assert!(
            Ticket::decode(&text_of(&bytes)).is_err(),
            "accepted CBOR {bytes:?}"
        );
    }

    let raw = raw_of(&craft(sample_body(1), &key(1)));
    let mut extended = raw.clone();
    extended.push(0);
    assert!(matches!(
        Ticket::decode(&text_of(&extended)),
        Err(TicketError::TrailingBytes(1))
    ));

    // Unknown envelope field.
    let envelope: Envelope = ciborium::from_reader(raw.as_slice()).expect("envelope");
    #[derive(Serialize)]
    struct Extra<'a> {
        body: &'a Body,
        signature: SignatureBytes,
        extra: u8,
    }
    let mut bytes = Vec::new();
    ciborium::into_writer(
        &Extra {
            body: &envelope.body,
            signature: envelope.signature,
            extra: 1,
        },
        &mut bytes,
    )
    .expect("extra envelope");
    assert!(matches!(
        Ticket::decode(&text_of(&bytes)),
        Err(TicketError::Malformed(_))
    ));
}

#[test]
fn decode_rejects_incomplete_or_mistyped_envelopes() {
    #[derive(Serialize)]
    struct BodyOnly<'a> {
        body: &'a Body,
    }
    #[derive(Serialize)]
    struct SignatureOnly {
        signature: SignatureBytes,
    }
    #[derive(Serialize)]
    struct MistypedBody {
        body: u8,
        signature: SignatureBytes,
    }

    let body = sample_body(1);
    let signature = SignatureBytes::from_bytes(&[0u8; 64]);

    let mut bytes = Vec::new();
    ciborium::into_writer(&BodyOnly { body: &body }, &mut bytes).expect("body only");
    assert!(matches!(
        Ticket::decode(&text_of(&bytes)),
        Err(TicketError::Malformed(_))
    ));

    let mut bytes = Vec::new();
    ciborium::into_writer(&SignatureOnly { signature }, &mut bytes).expect("signature only");
    assert!(matches!(
        Ticket::decode(&text_of(&bytes)),
        Err(TicketError::Malformed(_))
    ));

    let mut bytes = Vec::new();
    ciborium::into_writer(&MistypedBody { body: 1, signature }, &mut bytes).expect("mistyped");
    assert!(matches!(
        Ticket::decode(&text_of(&bytes)),
        Err(TicketError::Malformed(_))
    ));
}

#[test]
fn every_prefix_and_single_byte_mutation_is_bounded() {
    let raw = raw_of(&craft(sample_body(1), &key(1)));

    for cut in 0..raw.len() {
        assert!(
            Ticket::decode(&text_of(&raw[..cut])).is_err(),
            "prefix of {cut} bytes decoded"
        );
    }

    for index in 0..raw.len() {
        let mut mutated = raw.clone();
        mutated[index] ^= 0xff;
        if let Ok(ticket) = Ticket::decode(&text_of(&mutated)) {
            // Verification of anything that still decodes must also stay
            // bounded and panic-free.
            let _ = ticket.verify(&policy(), NOW);
        }
    }
}

#[test]
fn declared_cbor_lengths_are_bounded() {
    let raw = raw_of(&craft(sample_body(1), &key(1)));
    let nonce = [1u8; 16];
    let pos = raw
        .windows(nonce.len() + 1)
        .position(|window| window[0] == 0x50 && window[1..] == nonce[..])
        .expect("nonce byte string in envelope");

    // Byte string length patched to 4 GiB: the decoder must stop at the end of
    // the bounded input instead of allocating the declared size.
    let mut patched = raw.clone();
    patched.splice(pos..pos + 1, [0x5a, 0xff, 0xff, 0xff, 0xff]);
    assert!(matches!(
        Ticket::decode(&text_of(&patched)),
        Err(TicketError::Malformed(_))
    ));

    // Nonce shortened to 15 bytes: typed length check rejects it.
    let mut patched = raw;
    patched[pos] = 0x4f;
    assert!(matches!(
        Ticket::decode(&text_of(&patched)),
        Err(TicketError::Malformed(_))
    ));
}

#[test]
fn unknown_candidate_kind_is_rejected() {
    let raw = raw_of(&craft(sample_body(1), &key(1)));
    let mut value: Value = ciborium::from_reader(raw.as_slice()).expect("envelope value");
    let body_map = value
        .as_map_mut()
        .expect("envelope map")
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("body"))
        .map(|(_, value)| value)
        .expect("body field");
    let candidates = body_map
        .as_map_mut()
        .expect("body map")
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("candidates"))
        .map(|(_, value)| value)
        .expect("candidates field");
    let first = candidates
        .as_array_mut()
        .expect("candidates array")
        .first_mut()
        .expect("one candidate");
    for (key, value) in first.as_map_mut().expect("candidate map") {
        if key.as_text() == Some("kind") {
            *value = Value::Integer(9u8.into());
        }
    }
    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).expect("patched envelope");
    assert!(matches!(
        Ticket::decode(&text_of(&bytes)),
        Err(TicketError::Malformed(_))
    ));
}

#[test]
fn verify_rejects_unsupported_version() {
    for version in [0u16, 2, u16::MAX] {
        let mut body = sample_body(1);
        body.version = version;
        assert!(
            matches!(
                verify_with(body, &policy()),
                Err(TicketError::UnsupportedVersion(got)) if got == version
            ),
            "version {version} was accepted"
        );
    }
}

#[test]
fn verify_rejects_bad_time_windows() {
    let mut body = sample_body(1);
    body.expires_at = body.issued_at - 1;
    assert!(matches!(
        verify_with(body, &policy()),
        Err(TicketError::ExpiryBeforeIssue)
    ));

    let mut body = sample_body(1);
    body.expires_at = body.issued_at + ticket::MAX_TICKET_TTL.as_secs() + 1;
    assert!(matches!(
        verify_with(body, &policy()),
        Err(TicketError::TtlTooLong)
    ));

    let mut body = sample_body(1);
    body.issued_at = NOW + ticket::MAX_CLOCK_SKEW_SECS + 1;
    body.expires_at = body.issued_at + 60;
    assert!(matches!(
        verify_with(body, &policy()),
        Err(TicketError::IssuedInFuture { .. })
    ));

    let body = sample_body(1);
    let ticket = Ticket::decode(&craft(body, &key(1))).expect("decode");
    assert!(matches!(
        ticket.verify(&policy(), NOW + TTL.as_secs() + 1),
        Err(TicketError::Expired { .. })
    ));
}

#[test]
fn verify_time_boundaries_are_inclusive() {
    let ticket = Ticket::decode(&craft(sample_body(1), &key(1))).expect("decode");
    // Exactly at expiry is still valid; one second later is not.
    assert!(ticket.verify(&policy(), NOW + TTL.as_secs()).is_ok());
    assert!(matches!(
        ticket.verify(&policy(), NOW + TTL.as_secs() + 1),
        Err(TicketError::Expired { .. })
    ));

    // Exactly at the clock-skew allowance is accepted.
    let mut body = sample_body(1);
    body.issued_at = NOW + ticket::MAX_CLOCK_SKEW_SECS;
    body.expires_at = body.issued_at + 60;
    assert!(verify_with(body, &policy()).is_ok());

    let mut body = sample_body(1);
    body.issued_at = NOW + ticket::MAX_CLOCK_SKEW_SECS + 1;
    body.expires_at = body.issued_at + 60;
    assert!(matches!(
        verify_with(body, &policy()),
        Err(TicketError::IssuedInFuture { .. })
    ));

    // Saturating clock arithmetic must not wrap at u64::MAX.
    let mut body = sample_body(1);
    body.issued_at = u64::MAX;
    body.expires_at = u64::MAX;
    assert!(matches!(
        verify_with(body, &policy()),
        Err(TicketError::IssuedInFuture { .. })
    ));
}

#[test]
fn verify_rejects_empty_candidates() {
    let mut body = sample_body(1);
    body.candidates.clear();
    assert!(matches!(
        verify_with(body, &policy()),
        Err(TicketError::NoCandidates)
    ));
}

#[test]
fn verify_rejects_bad_signatures() {
    // Signed by a key that differs from the claimed device key.
    let mut body = sample_body(1);
    body.device_public_key = key(2).public_key();
    assert!(matches!(
        verify_with(body, &policy()),
        Err(TicketError::Identity(_))
    ));

    // Body tampered after signing: the signature no longer covers it.
    let body = sample_body(1);
    let signature = key(1).sign(&signing_input(&body));
    let mut tampered = body;
    tampered.nonce = [9u8; 16];
    let ticket = Ticket::decode(&envelope_text(tampered, signature)).expect("decode");
    assert!(matches!(
        ticket.verify(&policy(), NOW),
        Err(TicketError::Identity(_))
    ));

    // Structurally valid but zeroed signature.
    let body = sample_body(1);
    let ticket = Ticket::decode(&envelope_text(body, SignatureBytes::from_bytes(&[0u8; 64])))
        .expect("decode");
    assert!(matches!(
        ticket.verify(&policy(), NOW),
        Err(TicketError::Identity(_))
    ));
}

#[test]
fn verify_rejects_candidate_policy_violations() {
    fn with_candidate(addr: SocketAddr) -> Body {
        let mut body = sample_body(1);
        body.candidates = vec![Candidate::host(addr)];
        body
    }

    let loopback = with_candidate(v4(127, 0, 0, 1, 9));
    assert!(matches!(
        verify_with(loopback, &CandidatePolicy::default()),
        Err(TicketError::Candidate(CandidateError::Loopback(_)))
    ));

    let cases = [
        (v4(192, 168, 1, 1, 0), "port zero"),
        (v4(0, 0, 0, 0, 9), "unspecified"),
        (v4(224, 0, 0, 1, 9), "multicast"),
        (v4(255, 255, 255, 255, 9), "broadcast"),
        (
            SocketAddr::new(IpAddr::V6("fe80::1".parse().unwrap()), 9),
            "link-local v6",
        ),
        (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 9),
            "loopback v6",
        ),
        (
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 9),
            "unspecified v6",
        ),
        (
            SocketAddr::new(IpAddr::V6("ff02::1".parse().unwrap()), 9),
            "multicast v6",
        ),
    ];
    for (addr, label) in cases {
        assert!(
            matches!(
                verify_with(with_candidate(addr), &CandidatePolicy::default()),
                Err(TicketError::Candidate(_))
            ),
            "{label} ({addr}) was accepted"
        );
    }

    let mut duplicate = sample_body(1);
    let candidate = Candidate::host(v4(192, 168, 1, 1, 9));
    duplicate.candidates = vec![candidate, candidate];
    assert!(matches!(
        verify_with(duplicate, &CandidatePolicy::default()),
        Err(TicketError::Candidate(CandidateError::Duplicate(_)))
    ));

    let mut two = sample_body(1);
    two.candidates = vec![
        Candidate::host(v4(192, 168, 1, 1, 9)),
        Candidate::host(v4(192, 168, 1, 2, 9)),
    ];
    let strict = CandidatePolicy {
        max_candidates: 1,
        ..CandidatePolicy::default()
    };
    assert!(matches!(
        verify_with(two, &strict),
        Err(TicketError::TooManyCandidates { got: 2, limit: 1 })
    ));
}

#[test]
fn verify_rejects_invalid_policy() {
    for max_candidates in [0usize, 17] {
        let policy = CandidatePolicy {
            max_candidates,
            ..CandidatePolicy::default()
        };
        assert!(matches!(
            verify_with(sample_body(1), &policy),
            Err(TicketError::Candidate(CandidateError::BadCandidateLimit(limit))) if limit == max_candidates
        ));
    }
}

#[test]
fn issue_rejects_invalid_inputs() {
    let candidate = Candidate::host(v4(192, 168, 1, 1, 9));
    let valid = CandidatePolicy::default();

    assert!(matches!(
        Ticket::issue(
            &key(1),
            vec![candidate],
            [0; 16],
            NOW,
            Duration::ZERO,
            &valid
        ),
        Err(TicketError::BadTtl(_))
    ));
    assert!(matches!(
        Ticket::issue(
            &key(1),
            vec![candidate],
            [0; 16],
            NOW,
            ticket::MAX_TICKET_TTL + Duration::from_secs(1),
            &valid
        ),
        Err(TicketError::BadTtl(_))
    ));
    assert!(matches!(
        Ticket::issue(&key(1), Vec::new(), [0; 16], NOW, TTL, &valid),
        Err(TicketError::NoCandidates)
    ));

    let too_many: Vec<Candidate> = (1..=17)
        .map(|i| Candidate::host(v4(192, 168, 1, i, 9)))
        .collect();
    assert!(matches!(
        Ticket::issue(&key(1), too_many, [0; 16], NOW, TTL, &valid),
        Err(TicketError::TooManyCandidates { got: 17, limit: 16 })
    ));

    assert!(matches!(
        Ticket::issue(
            &key(1),
            vec![candidate, candidate],
            [0; 16],
            NOW,
            TTL,
            &valid
        ),
        Err(TicketError::Candidate(CandidateError::Duplicate(_)))
    ));

    let loopback = Candidate::host(v4(127, 0, 0, 1, 9));
    assert!(matches!(
        Ticket::issue(&key(1), vec![loopback], [0; 16], NOW, TTL, &valid),
        Err(TicketError::Candidate(CandidateError::Loopback(_)))
    ));

    let bad_policy = CandidatePolicy {
        max_candidates: 0,
        ..CandidatePolicy::default()
    };
    assert!(matches!(
        Ticket::issue(&key(1), vec![candidate], [0; 16], NOW, TTL, &bad_policy),
        Err(TicketError::Candidate(CandidateError::BadCandidateLimit(0)))
    ));

    assert!(matches!(
        Ticket::issue(&key(1), vec![candidate], [0; 16], u64::MAX, TTL, &valid),
        Err(TicketError::TimeOverflow)
    ));
}

fn envelope_value(signer: &DeviceKey) -> Value {
    let raw = raw_of(&craft(sample_body(1), signer));
    ciborium::from_reader(raw.as_slice()).expect("envelope value")
}

fn field_mut<'a>(map: &'a mut [(Value, Value)], name: &str) -> &'a mut Value {
    map.iter_mut()
        .find(|(key, _)| key.as_text() == Some(name))
        .map(|(_, value)| value)
        .expect("field present")
}

fn text_of_value(value: &Value) -> String {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).expect("serialize value");
    text_of(&bytes)
}

#[test]
fn decode_rejects_hostile_cbor_shapes() {
    let shapes: &[&[u8]] = &[
        &[0x80],                                                 // empty array
        &[0x81, 0x00],                                           // array item
        &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // 2^64 array
        &[0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], // 2^64 map
        &[0xbf, 0x00, 0x00, 0xff],                               // indefinite map
        &[0xf6],                                                 // null
        &[0x01],                                                 // integer
        &[0xa1, 0x01, 0x02],                                     // non-text key
        &[0x81; 64],                                             // nested arrays
    ];
    for shape in shapes {
        assert!(
            Ticket::decode(&text_of(shape)).is_err(),
            "accepted hostile CBOR {shape:?}"
        );
    }

    // Duplicate envelope field: serde must reject it, not take one silently.
    let mut value = envelope_value(&key(1));
    let root = value.as_map_mut().expect("envelope map");
    let body = field_mut(root, "body").clone();
    root.push((Value::Text("body".into()), body));
    assert!(matches!(
        Ticket::decode(&text_of_value(&value)),
        Err(TicketError::Malformed(_))
    ));
}

#[test]
fn decode_rejects_bad_signature_and_nonce_lengths() {
    for len in [0usize, 1, 63, 65, 128] {
        let mut value = envelope_value(&key(1));
        let root = value.as_map_mut().expect("envelope map");
        *field_mut(root, "signature") = Value::Bytes(vec![0u8; len]);
        assert!(
            matches!(
                Ticket::decode(&text_of_value(&value)),
                Err(TicketError::Malformed(_))
            ),
            "signature length {len} decoded"
        );
    }
    for len in [0usize, 1, 15, 17, 32] {
        let mut value = envelope_value(&key(1));
        let root = value.as_map_mut().expect("envelope map");
        let body = field_mut(root, "body");
        *field_mut(body.as_map_mut().expect("body map"), "nonce") = Value::Bytes(vec![0u8; len]);
        assert!(
            matches!(
                Ticket::decode(&text_of_value(&value)),
                Err(TicketError::Malformed(_))
            ),
            "nonce length {len} decoded"
        );
    }
}

#[test]
fn verify_rejects_signatures_over_the_wrong_domain() {
    let body = sample_body(1);
    let mut alt_domain = b"VecSpear ticket v2".to_vec();
    alt_domain.push(0);
    ciborium::into_writer(&body, &mut alt_domain).expect("alt signing input");
    let mut no_domain = Vec::new();
    ciborium::into_writer(&body, &mut no_domain).expect("bare body");
    for input in [alt_domain, no_domain, b"VecSpear ticket v1".to_vec()] {
        let signature = key(1).sign(&input);
        let ticket = Ticket::decode(&envelope_text(body.clone(), signature)).expect("decode");
        assert!(matches!(
            ticket.verify(&policy(), NOW),
            Err(TicketError::Identity(_))
        ));
    }
}

#[test]
fn verify_policy_boundaries_are_enforced() {
    // Exactly MAX_CANDIDATES is accepted; one more is rejected.
    let mut body = sample_body(1);
    body.candidates = (1..=16)
        .map(|i| Candidate::host(v4(192, 168, 1, i, 9)))
        .collect();
    let verified = verify_with(body.clone(), &CandidatePolicy::default()).expect("16 candidates");
    assert_eq!(verified.candidates().len(), 16);
    body.candidates
        .push(Candidate::host(v4(192, 168, 1, 17, 9)));
    assert!(matches!(
        verify_with(body, &CandidatePolicy::default()),
        Err(TicketError::TooManyCandidates { got: 17, limit: 16 })
    ));

    // IPv4-mapped loopback is judged as IPv4 loopback.
    let mapped = SocketAddr::new(IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()), 9);
    let mut body = sample_body(1);
    body.candidates = vec![Candidate::host(mapped)];
    assert!(matches!(
        verify_with(body.clone(), &CandidatePolicy::default()),
        Err(TicketError::Candidate(CandidateError::Loopback(_)))
    ));
    assert!(verify_with(body, &CandidatePolicy::loopback_for_tests()).is_ok());

    // Unspecified is policy-controlled rather than hard-coded.
    let mut body = sample_body(1);
    body.candidates = vec![Candidate::host(v4(0, 0, 0, 0, 9))];
    let allow = CandidatePolicy {
        allow_unspecified: true,
        ..CandidatePolicy::default()
    };
    assert!(verify_with(body, &allow).is_ok());

    // Documentation IPv6 at the maximum port is an ordinary accepted peer.
    let mut body = sample_body(1);
    body.candidates = vec![Candidate::host(v6(65535))];
    assert!(verify_with(body, &CandidatePolicy::default()).is_ok());
}

#[test]
fn structured_random_ticket_corpus_stays_bounded() {
    const ALPHABET: &[u8] =
        b"vecspear1:ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ \n";
    let mut state = 0x0bad_c0de_dead_beefu64;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for len in 0..=256usize {
        for _ in 0..2 {
            let text: String = (0..len)
                .map(|_| ALPHABET[(next() as usize) % ALPHABET.len()] as char)
                .collect();
            if let Ok(ticket) = Ticket::decode(&text) {
                let _ = ticket.verify(&policy(), NOW);
                let _ = ticket.verify(&CandidatePolicy::default(), NOW);
            }
        }
    }
}

#[test]
fn decode_at_the_exact_length_limit_is_bounded() {
    let text = format!(
        "vecspear1:{}",
        "A".repeat(MAX_TICKET_CHARS - ticket::TICKET_PREFIX.len())
    );
    assert_eq!(text.len(), MAX_TICKET_CHARS);
    assert!(matches!(
        Ticket::decode(&text),
        Err(TicketError::Malformed(_))
    ));
}

//! Malformed VecSpear handshake frames over a real direct QUIC connection.
//!
//! A raw quinn client completes TLS with a [`QuicTransport`] server but sends
//! attacker-controlled handshake bytes. `accept` closes and skips such
//! remote-induced failures, so every case must observe the connection being
//! closed and `accept` ending with a bounded error (deadline or attempt
//! limit): no panic, no hang, no attacker-chosen `Session` error, and no read
//! beyond `Limits`.
//!
//! These cases are the committed seed corpus for the transport part of the
//! fuzzing proposal in `docs/proposals/fuzzing.md`.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use bytes::BytesMut;
use vecspear_core::{Limits, DEFAULT_MAX_FRAME_BYTES, PROTOCOL_NAME};
use vecspear_identity::{DeviceId, DeviceKey, SignatureBytes};
use vecspear_protocol::{encode, Auth, Frame, FrameKind, Hello, Ping, Pong};
use vecspear_transport::tls;
use vecspear_transport::{QuicTransport, TransportConfig, TransportError};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

fn key(seed: u8) -> DeviceKey {
    DeviceKey::from_seed(&[seed; 32])
}

fn fast_config() -> TransportConfig {
    TransportConfig {
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: Duration::from_secs(1),
        ..TransportConfig::default()
    }
}

fn hello(seed: u8, protocol: &str) -> Frame {
    Frame::Hello(Hello {
        protocol: protocol.to_string(),
        device_public_key: key(seed).public_key(),
        nonce: [0u8; 32],
        features: 0,
    })
}

fn frame_bytes(frame: &Frame) -> Vec<u8> {
    let mut buf = BytesMut::new();
    encode(frame, &mut buf, &Limits::DEFAULT).expect("encode frame");
    buf.to_vec()
}

fn concat(frames: &[Frame]) -> Vec<u8> {
    frames.iter().flat_map(frame_bytes).collect()
}

/// Raw quinn client parts used to inject handshake bytes.
struct RawHandshake {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    send: quinn::SendStream,
    /// Kept alive so the server's Hello write cannot fail with `STOP_SENDING`.
    _recv: quinn::RecvStream,
}

async fn raw_handshake(addr: SocketAddr) -> RawHandshake {
    let mut endpoint = quinn::Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .expect("client endpoint");
    endpoint.set_default_client_config(tls::client_config().expect("client tls"));
    let connection = endpoint
        .connect(addr, tls::SERVER_NAME)
        .expect("connect")
        .await
        .expect("quic handshake");
    let (send, recv) = connection.open_bi().await.expect("open bi");
    RawHandshake {
        endpoint,
        connection,
        send,
        _recv: recv,
    }
}

/// Send `payload`, finish the stream, and return the error the server's
/// `accept` reports after the malformed peer was closed and skipped.
///
/// The peer completes QUIC, so the VecSpear exchange really runs. `accept`
/// must close the connection and keep waiting instead of surfacing the
/// attacker-controlled `Session` error; the join below is bounded.
async fn accept_error(expected: DeviceId, payload: Vec<u8>) -> TransportError {
    let server = QuicTransport::new(bind(), key(1), fast_config()).expect("server");
    let addr = server.local_addr().expect("local addr");
    let accept = tokio::spawn(async move { server.accept(expected).await });

    let mut raw = raw_handshake(addr).await;
    raw.send
        .write_all(&payload)
        .await
        .expect("write handshake bytes");
    raw.send.finish().expect("finish stream");

    // The server must close the attacker connection: the VecSpear exchange
    // failed, so no session can exist.
    let closed = tokio::time::timeout(Duration::from_secs(5), raw.connection.closed())
        .await
        .expect("server did not close the malformed connection");
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => assert_eq!(
            &close.reason[..],
            &b"authentication failed"[..],
            "unexpected close reason"
        ),
        other => panic!("unexpected connection close: {other:?}"),
    }

    // Then the call itself must end within its own accept budget.
    let result = tokio::time::timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept did not return")
        .expect("accept task panicked");
    let error = result.expect_err("malformed handshake was accepted");
    raw.endpoint.close(0u32.into(), b"done");
    error
}

/// A malformed peer must end `accept` with a bounded transport error, never
/// with the `Session` error chosen by the attacker's bytes.
async fn assert_malformed_rejected(expected: DeviceId, payload: Vec<u8>, case: &str) {
    let error = accept_error(expected, payload).await;
    assert!(
        matches!(
            error,
            TransportError::ConnectTimeout | TransportError::ConnectionAttemptLimit { .. }
        ),
        "{case}: expected a bounded accept error, got {error:?}"
    );
}

#[tokio::test]
async fn codec_errors_are_typed() {
    let expected = key(2).device_id();

    // Declared length above the frame limit: rejected from the header alone.
    assert_malformed_rejected(
        expected,
        vec![0xff, 0xff, 0xff, 0xff, 0x03],
        "oversized declared frame",
    )
    .await;

    // Zero-length frame.
    assert_malformed_rejected(expected, vec![0, 0, 0, 0, 0x03], "empty frame").await;

    // Unknown kind byte.
    assert_malformed_rejected(expected, vec![0, 0, 0, 2, 200, 0], "unknown kind").await;

    // Invalid CBOR body for a known kind.
    assert_malformed_rejected(expected, vec![0, 0, 0, 2, 0x03, 0xff], "malformed body").await;

    // Trailing bytes after a complete frame.
    let mut payload = frame_bytes(&Frame::Ping(Ping { nonce: 1 }));
    let declared = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    payload[..4].copy_from_slice(&(declared + 1).to_be_bytes());
    payload.push(0xaa);
    assert_malformed_rejected(expected, payload, "trailing bytes").await;
}

#[tokio::test]
async fn malformed_frame_after_hello_is_typed() {
    let expected = key(2).device_id();

    // Valid Hello, then a Ping whose CBOR body is malformed.
    let mut payload = frame_bytes(&hello(2, PROTOCOL_NAME));
    payload.extend_from_slice(&[0, 0, 0, 2, FrameKind::Ping as u8, 0xff]);
    assert_malformed_rejected(expected, payload, "malformed frame after hello").await;

    // Valid Hello, then a truncated second frame followed by FIN.
    let mut payload = frame_bytes(&hello(2, PROTOCOL_NAME));
    payload.extend_from_slice(&[0, 0, 0, 10, FrameKind::Ping as u8, 0x01]);
    assert_malformed_rejected(expected, payload, "truncated frame after hello").await;
}

#[tokio::test]
async fn handshake_sequence_errors_are_typed() {
    let expected = key(2).device_id();

    // Pong where Hello is required.
    assert_malformed_rejected(
        expected,
        frame_bytes(&Frame::Pong(Pong { nonce: 1 })),
        "pong before hello",
    )
    .await;

    // Auth where Hello is required.
    let auth = Frame::Auth(Auth {
        device_public_key: key(2).public_key(),
        signature: key(2).sign(b"not a transcript"),
    });
    assert_malformed_rejected(expected, frame_bytes(&auth), "auth before hello").await;

    // Wrong protocol version in Hello.
    assert_malformed_rejected(
        expected,
        frame_bytes(&hello(2, "vecspear/9")),
        "unsupported protocol",
    )
    .await;

    // Hello protocol string above its bound.
    let long_protocol = "x".repeat(33);
    assert_malformed_rejected(
        expected,
        frame_bytes(&hello(2, &long_protocol)),
        "oversized protocol string",
    )
    .await;

    // A peer that claims the server's own identity.
    assert_malformed_rejected(
        expected,
        frame_bytes(&hello(1, PROTOCOL_NAME)),
        "self connection",
    )
    .await;
}

#[tokio::test]
async fn authentication_errors_are_typed() {
    let expected = key(2).device_id();

    // Auth public key differs from the Hello key.
    let auth = Frame::Auth(Auth {
        device_public_key: key(3).public_key(),
        signature: key(3).sign(b"transcript"),
    });
    let payload = concat(&[hello(2, PROTOCOL_NAME), auth]);
    assert_malformed_rejected(expected, payload, "auth key mismatch").await;

    // Auth key matches but the signature does not.
    let auth = Frame::Auth(Auth {
        device_public_key: key(2).public_key(),
        signature: SignatureBytes::from_bytes(&[0u8; 64]),
    });
    let payload = concat(&[hello(2, PROTOCOL_NAME), auth]);
    assert_malformed_rejected(expected, payload, "bad signature").await;
}

#[tokio::test]
async fn truncated_handshake_is_typed() {
    let expected = key(2).device_id();

    // Header cut mid-way, then FIN.
    assert_malformed_rejected(expected, vec![0, 0, 0, 2], "partial header").await;

    // Complete header, incomplete body, then FIN.
    assert_malformed_rejected(expected, vec![0, 0, 0, 10, 0x03, 0x01], "partial body").await;
}

#[tokio::test]
async fn wrong_identity_keeps_accepting_until_deadline() {
    // PeerMismatch is deliberately not fatal for accept: it closes the
    // impostor and keeps waiting for the expected peer until the deadline.
    let err = accept_error(key(2).device_id(), frame_bytes(&hello(9, PROTOCOL_NAME))).await;
    assert!(
        matches!(err, TransportError::ConnectTimeout),
        "expected ConnectTimeout, got {err:?}"
    );
}

#[tokio::test]
async fn stalled_handshake_times_out() {
    let server = QuicTransport::new(bind(), key(1), fast_config()).expect("server");
    let addr = server.local_addr().expect("local addr");
    let accept = tokio::spawn(async move { server.accept(key(2).device_id()).await });

    let mut raw = raw_handshake(addr).await;
    // A valid Hello, then silence: the server must not wait forever for Auth.
    raw.send
        .write_all(&frame_bytes(&hello(2, PROTOCOL_NAME)))
        .await
        .expect("write hello");

    let err = tokio::time::timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept did not return")
        .expect("accept task panicked")
        .expect_err("stalled handshake was accepted");
    assert!(
        matches!(err, TransportError::HandshakeTimeout),
        "expected HandshakeTimeout, got {err:?}"
    );

    raw.connection.close(0u32.into(), b"done");
    raw.endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn header_truncation_at_every_length_is_typed() {
    let expected = key(2).device_id();
    let header = [0u8, 0, 0, 2, FrameKind::Ping as u8];
    for cut in 0..=header.len() {
        assert_malformed_rejected(
            expected,
            header[..cut].to_vec(),
            &format!("header cut at {cut}"),
        )
        .await;
    }
}

#[tokio::test]
async fn repeated_or_out_of_order_handshake_frames_are_typed() {
    let expected = key(2).device_id();
    let payloads = [
        concat(&[hello(2, PROTOCOL_NAME), hello(2, PROTOCOL_NAME)]),
        concat(&[hello(2, PROTOCOL_NAME), Frame::Ping(Ping { nonce: 1 })]),
        concat(&[hello(2, PROTOCOL_NAME), Frame::Pong(Pong { nonce: 1 })]),
    ];
    for (index, payload) in payloads.into_iter().enumerate() {
        assert_malformed_rejected(
            expected,
            payload,
            &format!("repeated or out-of-order payload {index}"),
        )
        .await;
    }
}

#[tokio::test]
async fn oversized_and_empty_frames_after_hello_are_typed_from_the_header() {
    let expected = key(2).device_id();

    // Declared length above the frame limit: rejected from the header alone,
    // without waiting for a body that will never arrive.
    let mut payload = frame_bytes(&hello(2, PROTOCOL_NAME));
    payload.extend_from_slice(&(DEFAULT_MAX_FRAME_BYTES as u32 + 1).to_be_bytes());
    payload.push(FrameKind::Ping as u8);
    assert_malformed_rejected(expected, payload, "oversized frame after hello").await;

    // Zero-length frame after a valid Hello.
    let mut payload = frame_bytes(&hello(2, PROTOCOL_NAME));
    payload.extend_from_slice(&[0, 0, 0, 0, FrameKind::Ping as u8]);
    assert_malformed_rejected(expected, payload, "empty frame after hello").await;
}

#[tokio::test]
async fn unknown_kind_after_hello_is_typed() {
    let expected = key(2).device_id();
    let mut payload = frame_bytes(&hello(2, PROTOCOL_NAME));
    payload.extend_from_slice(&[0, 0, 0, 2, 200, 0]);
    assert_malformed_rejected(expected, payload, "unknown kind after hello").await;
}

#[tokio::test]
async fn a_frame_at_the_configured_limit_is_read_and_rejected() {
    let expected = key(2).device_id();
    // Declared length exactly at the default frame limit. The server must
    // read the frame without growing past the limit, then reject the CBOR.
    let mut payload = Vec::with_capacity(4 + DEFAULT_MAX_FRAME_BYTES);
    payload.extend_from_slice(&(DEFAULT_MAX_FRAME_BYTES as u32).to_be_bytes());
    payload.push(FrameKind::Ping as u8);
    payload.resize(4 + DEFAULT_MAX_FRAME_BYTES, 0x00);
    assert_malformed_rejected(expected, payload, "frame at the configured limit").await;
}

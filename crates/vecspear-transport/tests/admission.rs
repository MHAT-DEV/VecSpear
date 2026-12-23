//! Admission control for incoming direct connections.
//!
//! These tests pin the bounded per-node and per-source-IP attempt budgets, and
//! that legitimate pairing still succeeds while unrelated peers race it.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn::{Connection, Endpoint};
use vecspear_core::Limits;
use vecspear_identity::DeviceKey;
use vecspear_protocol::{encode, Frame, Ping};
use vecspear_transport::transport::AdmissionLimits;
use vecspear_transport::{QuicTransport, TransportConfig, TransportError};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

fn transport(seed: u8, config: TransportConfig) -> QuicTransport {
    QuicTransport::new(bind(), DeviceKey::from_seed(&[seed; 32]), config).expect("transport")
}

fn admission(window: Duration, per_peer: u32, per_node: u32, capacity: usize) -> AdmissionLimits {
    AdmissionLimits {
        window,
        max_attempts_per_peer: per_peer,
        max_attempts_per_node: per_node,
        max_tracked_peers: capacity,
    }
}

fn config(admission: AdmissionLimits) -> TransportConfig {
    TransportConfig {
        admission,
        ..TransportConfig::default()
    }
}

struct FloodOutcome {
    accepted: usize,
    dial_errors: usize,
}

/// Flood one server with same-identity clients and count what gets through.
async fn flood(admission: AdmissionLimits, clients: usize) -> FloodOutcome {
    let server = transport(
        1,
        TransportConfig {
            admission,
            connect_timeout: Duration::from_secs(2),
            max_accept_attempts: 128,
            ..TransportConfig::default()
        },
    );
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let expected = DeviceKey::from_seed(&[2u8; 32]).device_id();

    let accept = tokio::spawn(async move {
        let mut accepted = 0usize;
        while let Ok(Ok(_peer)) =
            tokio::time::timeout(Duration::from_secs(3), server.accept(expected)).await
        {
            accepted += 1;
        }
        accepted
    });

    let mut dials = Vec::new();
    for _ in 0..clients {
        let dialer = transport(
            2,
            TransportConfig {
                connect_timeout: Duration::from_secs(2),
                ..TransportConfig::default()
            },
        );
        dials.push(tokio::spawn(async move {
            dialer.connect(server_addr, server_id).await
        }));
    }

    let accepted = accept.await.expect("accept task panicked");
    let mut dial_errors = 0usize;
    for dial in dials {
        match tokio::time::timeout(Duration::from_secs(5), dial).await {
            Ok(Ok(Ok(_peer))) => {}
            Ok(Ok(Err(_))) | Ok(Err(_)) => dial_errors += 1,
            Err(_) => panic!("dial hung after the server stopped accepting"),
        }
    }
    FloodOutcome {
        accepted,
        dial_errors,
    }
}

#[tokio::test]
async fn per_peer_budget_bounds_loopback_flood() {
    let outcome = flood(admission(Duration::from_secs(30), 2, 64, 32), 8).await;
    assert!(
        outcome.accepted <= 2,
        "accepted {} connections, per-peer budget is 2",
        outcome.accepted
    );
    assert!(outcome.accepted >= 1, "no connection was admitted");
    assert!(
        outcome.dial_errors > 0,
        "expected refused dials once the peer budget was spent"
    );
}

#[tokio::test]
async fn per_node_budget_bounds_loopback_flood() {
    let outcome = flood(admission(Duration::from_secs(30), 64, 2, 32), 8).await;
    assert!(
        outcome.accepted <= 2,
        "accepted {} connections, per-node budget is 2",
        outcome.accepted
    );
    assert!(outcome.accepted >= 1, "no connection was admitted");
    assert!(
        outcome.dial_errors > 0,
        "expected refused dials once the node budget was spent"
    );
}

#[tokio::test]
async fn wrong_identity_race_leaves_room_for_real_peer() {
    let server = transport(1, config(admission(Duration::from_secs(10), 8, 16, 16)));
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let good_id = DeviceKey::from_seed(&[2u8; 32]).device_id();
    let accept = tokio::spawn(async move { server.accept(good_id).await });

    // An unrelated peer races the legitimate one.
    let bad = transport(3, TransportConfig::default());
    let bad_dial = tokio::spawn(async move { bad.connect(server_addr, server_id).await });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let good = transport(2, TransportConfig::default());
    let connected = tokio::time::timeout(
        Duration::from_secs(10),
        good.connect(server_addr, server_id),
    )
    .await
    .expect("good client timed out")
    .expect("good client failed");
    let accepted = tokio::time::timeout(Duration::from_secs(10), accept)
        .await
        .expect("accept timed out")
        .expect("accept task panicked")
        .expect("accept failed");

    assert_eq!(accepted.peer_id(), good_id);
    assert_eq!(connected.peer_id(), server_id);

    let bad_outcome = tokio::time::timeout(Duration::from_secs(5), bad_dial)
        .await
        .expect("impostor dial hung")
        .expect("impostor task panicked");
    assert!(bad_outcome.is_err(), "impostor must not authenticate");
}

#[tokio::test]
async fn retry_after_failed_expectation_is_admitted() {
    let server = transport(1, config(admission(Duration::from_secs(10), 8, 16, 16)));
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let good_id = DeviceKey::from_seed(&[2u8; 32]).device_id();
    let good = transport(2, TransportConfig::default());
    let wrong_server = DeviceKey::from_seed(&[9u8; 32]).device_id();

    // First attempt fails on a wrong expectation but still spends one budget slot.
    let (first_accept, first_dial) = tokio::join!(
        server.accept(good_id),
        good.connect(server_addr, wrong_server)
    );
    assert!(first_dial.is_err(), "wrong expectation must fail");
    assert!(first_accept.is_err(), "server side must not succeed either");

    // A retry in the same window is still admitted.
    let (second_accept, second_dial) =
        tokio::join!(server.accept(good_id), good.connect(server_addr, server_id));
    let mut accepted = second_accept.expect("retry accept failed");
    let mut connected = second_dial.expect("retry connect failed");
    assert_eq!(accepted.peer_id(), good_id);
    assert_eq!(connected.peer_id(), server_id);

    connected.send_message(b"retry").await.unwrap();
    match accepted.recv_frame().await.unwrap() {
        Frame::Message(message) => assert_eq!(message.payload, b"retry"),
        other => panic!("unexpected frame {other:?}"),
    }
    connected.close(0, "done").await;
    accepted.close(0, "done").await;
}

#[tokio::test]
async fn garbage_udp_datagrams_do_not_hold_accept() {
    let server = transport(
        1,
        TransportConfig {
            connect_timeout: Duration::from_millis(500),
            ..TransportConfig::default()
        },
    );
    let server_addr = server.local_addr().unwrap();
    let attacker = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    for _ in 0..16 {
        attacker.send_to(&[0xab; 1200], server_addr).unwrap();
    }

    let started = Instant::now();
    let expected = DeviceKey::from_seed(&[9u8; 32]).device_id();
    let err = server.accept(expected).await.unwrap_err();
    assert!(
        matches!(err, TransportError::ConnectTimeout),
        "unexpected error: {err:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

async fn raw_client(server_addr: SocketAddr) -> (Endpoint, Connection) {
    let mut endpoint =
        Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("raw endpoint");
    endpoint.set_default_client_config(
        vecspear_transport::tls::client_config().expect("raw tls client config"),
    );
    let connecting = endpoint
        .connect(server_addr, vecspear_transport::tls::SERVER_NAME)
        .expect("raw connect");
    let connection = tokio::time::timeout(Duration::from_secs(5), connecting)
        .await
        .expect("raw quic handshake timed out")
        .expect("raw quic handshake");
    (endpoint, connection)
}

#[tokio::test]
async fn silent_quic_peer_is_cancelled_by_deadline() {
    let server = transport(
        1,
        TransportConfig {
            connect_timeout: Duration::from_secs(2),
            handshake_timeout: Duration::from_secs(30),
            ..TransportConfig::default()
        },
    );
    let server_addr = server.local_addr().unwrap();
    let expected = DeviceKey::from_seed(&[9u8; 32]).device_id();
    let accept = tokio::spawn(async move { server.accept(expected).await });

    let started = Instant::now();
    let (endpoint, connection) = raw_client(server_addr).await;
    // Complete QUIC but never start the VecSpear exchange.

    let err = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .expect("accept hung")
        .expect("accept task panicked")
        .unwrap_err();
    assert!(
        matches!(
            err,
            TransportError::HandshakeTimeout | TransportError::ConnectTimeout
        ),
        "unexpected error: {err:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));

    connection.close(0u32.into(), b"done");
    endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn garbage_first_frame_is_skipped_and_deadline_is_typed() {
    // A malformed handshake is remote-induced: accept closes that connection
    // and keeps waiting for the expected peer until its deadline.
    let server = transport(
        1,
        TransportConfig {
            connect_timeout: Duration::from_millis(500),
            ..TransportConfig::default()
        },
    );
    let server_addr = server.local_addr().unwrap();
    let expected = DeviceKey::from_seed(&[9u8; 32]).device_id();
    let accept = tokio::spawn(async move { server.accept(expected).await });

    let (endpoint, connection) = raw_client(server_addr).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&[0xff; 64]).await.unwrap();

    let err = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .expect("accept hung")
        .expect("accept task panicked")
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ConnectTimeout),
        "unexpected error: {err:?}"
    );

    connection.close(0u32.into(), b"done");
    endpoint.close(0u32.into(), b"done");
}

#[tokio::test]
async fn wrong_first_frame_is_skipped_and_deadline_is_typed() {
    let server = transport(
        1,
        TransportConfig {
            connect_timeout: Duration::from_millis(500),
            ..TransportConfig::default()
        },
    );
    let server_addr = server.local_addr().unwrap();
    let expected = DeviceKey::from_seed(&[9u8; 32]).device_id();
    let accept = tokio::spawn(async move { server.accept(expected).await });

    let (endpoint, connection) = raw_client(server_addr).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    let mut buf = BytesMut::new();
    encode(&Frame::Ping(Ping { nonce: 1 }), &mut buf, &Limits::DEFAULT).unwrap();
    send.write_all(&buf).await.unwrap();

    let err = tokio::time::timeout(Duration::from_secs(5), accept)
        .await
        .expect("accept hung")
        .expect("accept task panicked")
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ConnectTimeout),
        "unexpected error: {err:?}"
    );

    connection.close(0u32.into(), b"done");
    endpoint.close(0u32.into(), b"done");
}

#[test]
fn zero_admission_limits_rejected() {
    let cases = [
        admission(Duration::ZERO, 1, 1, 1),
        admission(Duration::from_secs(1), 0, 1, 1),
        admission(Duration::from_secs(1), 1, 0, 1),
        admission(Duration::from_secs(1), 1, 1, 0),
    ];
    for admission in cases {
        let err = QuicTransport::new(bind(), DeviceKey::from_seed(&[1u8; 32]), config(admission))
            .unwrap_err();
        assert!(
            matches!(err, TransportError::BadConfig),
            "unexpected error: {err:?}"
        );
    }
}

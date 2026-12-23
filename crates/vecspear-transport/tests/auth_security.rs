//! Authentication and resource-bound regressions for the direct transport.
//!
//! These tests complement `accept_race.rs`: they cover a wrong *expected*
//! identity, the accept deadline, and the configured accept-attempt budget.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

use vecspear_identity::DeviceKey;
use vecspear_transport::{QuicTransport, SessionError, TransportConfig, TransportError};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

fn transport(seed: u8, config: TransportConfig) -> QuicTransport {
    QuicTransport::new(bind(), DeviceKey::from_seed(&[seed; 32]), config).expect("transport")
}

#[tokio::test]
async fn connect_rejects_unexpected_server_identity() {
    let server = transport(1, TransportConfig::default());
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let client = transport(2, TransportConfig::default());
    let client_id = client.device_id();
    let wrong = DeviceKey::from_seed(&[9u8; 32]).device_id();

    // The server expects the real client, so its side of the exchange is
    // legitimate; only the client's expectation is wrong.
    let accept = tokio::spawn(async move { server.accept(client_id).await });

    let err = client.connect(server_addr, wrong).await.unwrap_err();
    match err {
        TransportError::Session(SessionError::PeerMismatch { expected, actual }) => {
            assert_eq!(expected, wrong);
            assert_eq!(actual, server_id);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // The server sees the peer close after the mismatch; either outcome is
    // fine, but it must not hang.
    let _ = tokio::time::timeout(Duration::from_secs(5), accept).await;
}

#[tokio::test]
async fn accept_of_unexpected_identity_respects_connect_deadline() {
    let config = TransportConfig {
        connect_timeout: Duration::from_millis(500),
        handshake_timeout: Duration::from_secs(30),
        ..TransportConfig::default()
    };
    let server = transport(1, config);
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let client = transport(2, TransportConfig::default());
    let wrong = DeviceKey::from_seed(&[9u8; 32]).device_id();

    let dial = tokio::spawn(async move { client.connect(server_addr, server_id).await });
    // Let the QUIC Initial reach the server before starting the accept.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let started = Instant::now();
    let err = server.accept(wrong).await.unwrap_err();
    assert!(
        matches!(err, TransportError::ConnectTimeout),
        "unexpected error: {err:?}"
    );
    // The VecSpear exchange must not extend the accept past its deadline by a
    // full handshake timeout.
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "accept took {:?}",
        started.elapsed()
    );

    let _ = tokio::time::timeout(Duration::from_secs(5), dial).await;
}

#[tokio::test]
async fn accept_attempt_budget_bounds_unrelated_peers() {
    let config = TransportConfig {
        connect_timeout: Duration::from_secs(10),
        max_accept_attempts: 1,
        ..TransportConfig::default()
    };
    let server = transport(1, config);
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let bad = transport(2, TransportConfig::default());
    let expected = DeviceKey::from_seed(&[9u8; 32]).device_id();

    let dial = tokio::spawn(async move { bad.connect(server_addr, server_id).await });
    tokio::time::sleep(Duration::from_millis(500)).await;

    let err = server.accept(expected).await.unwrap_err();
    assert!(
        matches!(err, TransportError::ConnectionAttemptLimit { limit: 1 }),
        "unexpected error: {err:?}"
    );

    let _ = tokio::time::timeout(Duration::from_secs(5), dial).await;
}

#[test]
fn zero_resource_bounds_rejected() {
    let cases = [
        TransportConfig {
            max_pending_incoming: 0,
            ..TransportConfig::default()
        },
        TransportConfig {
            max_accept_attempts: 0,
            ..TransportConfig::default()
        },
    ];
    for config in cases {
        let err = QuicTransport::new(bind(), DeviceKey::from_seed(&[1u8; 32]), config).unwrap_err();
        assert!(
            matches!(err, TransportError::BadConfig),
            "unexpected error: {err:?}"
        );
    }
}

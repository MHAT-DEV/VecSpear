//! Established-session cap.
//!
//! One `QuicTransport` holds at most `max_established_sessions` authenticated
//! sessions. A permit is charged only after authentication and lives in the
//! `PeerConnection`, so dropping or closing a session releases capacity.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use vecspear_identity::DeviceKey;
use vecspear_transport::{QuicTransport, TransportConfig, TransportError};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

fn transport(seed: u8, config: TransportConfig) -> QuicTransport {
    QuicTransport::new(bind(), DeviceKey::from_seed(&[seed; 32]), config).expect("transport")
}

#[test]
fn default_established_cap_is_defensible() {
    let config = TransportConfig::default();
    assert_eq!(config.max_established_sessions, 64);
    assert!(config.validate().is_ok());
}

#[test]
fn zero_established_cap_rejected() {
    let config = TransportConfig {
        max_established_sessions: 0,
        ..TransportConfig::default()
    };
    let err = QuicTransport::new(bind(), DeviceKey::from_seed(&[1u8; 32]), config).unwrap_err();
    assert!(
        matches!(err, TransportError::BadConfig),
        "unexpected: {err:?}"
    );
}

#[tokio::test]
async fn accept_side_cap_rejects_excess_and_drop_releases_capacity() {
    let server = transport(
        1,
        TransportConfig {
            max_established_sessions: 1,
            ..TransportConfig::default()
        },
    );
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();

    let first = transport(2, TransportConfig::default());
    let first_id = first.device_id();
    let (accepted1, connected1) = tokio::join!(
        server.accept(first_id),
        first.connect(server_addr, server_id)
    );
    let accepted1 = accepted1.expect("first accept");
    let connected1 = connected1.expect("first connect");

    // The cap is held by the first session: a second authenticated peer is
    // closed and reported deterministically.
    let second = transport(3, TransportConfig::default());
    let second_id = second.device_id();
    let (accepted2, _dial2) = tokio::join!(
        server.accept(second_id),
        second.connect(server_addr, server_id)
    );
    match accepted2 {
        Err(TransportError::ConnectionLimit { limit }) => assert_eq!(limit, 1),
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("accept succeeded over the established-session cap"),
    }

    // Dropping the session releases its permit.
    drop(accepted1);
    let third = transport(4, TransportConfig::default());
    let third_id = third.device_id();
    let (accepted3, connected3) = tokio::join!(
        server.accept(third_id),
        third.connect(server_addr, server_id)
    );
    let accepted3 = accepted3.expect("accept after capacity was released");
    let connected3 = connected3.expect("connect after capacity was released");

    accepted3.close(0, "done").await;
    connected3.close(0, "done").await;
    connected1.close(0, "done").await;
}

#[tokio::test]
async fn connect_side_cap_rejects_excess_and_drop_releases_capacity() {
    let server = transport(
        5,
        TransportConfig {
            // Short accept deadline: after the capped client closes, the
            // server's accept waits for the next peer only briefly.
            connect_timeout: Duration::from_secs(1),
            ..TransportConfig::default()
        },
    );
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let client = transport(
        6,
        TransportConfig {
            max_established_sessions: 1,
            ..TransportConfig::default()
        },
    );
    let client_id = client.device_id();

    let (accepted1, connected1) = tokio::join!(
        server.accept(client_id),
        client.connect(server_addr, server_id)
    );
    let accepted1 = accepted1.expect("first accept");
    let connected1 = connected1.expect("first connect");

    let (accepted2, connected2) = tokio::join!(
        server.accept(client_id),
        client.connect(server_addr, server_id)
    );
    match connected2 {
        Err(TransportError::ConnectionLimit { limit }) => assert_eq!(limit, 1),
        Err(other) => panic!("unexpected error: {other:?}"),
        Ok(_) => panic!("connect succeeded over the established-session cap"),
    }
    drop(accepted2);

    // Dropping the session releases its permit.
    drop(connected1);
    let (accepted3, connected3) = tokio::join!(
        server.accept(client_id),
        client.connect(server_addr, server_id)
    );
    let accepted3 = accepted3.expect("accept after capacity was released");
    let connected3 = connected3.expect("connect after capacity was released");

    accepted3.close(0, "done").await;
    connected3.close(0, "done").await;
    accepted1.close(0, "done").await;
}

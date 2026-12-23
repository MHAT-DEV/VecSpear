//! Cross-platform transport behavior on loopback.
//!
//! IPv6 tests skip cleanly when the host cannot bind `::1`. No NAT, firewall
//! or interface-change behavior is claimed.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use tokio::time::timeout;
use vecspear_identity::DeviceKey;
use vecspear_protocol::{Frame, Ping};
use vecspear_transport::{
    PeerConnection, QuicTransport, SessionError, TransportConfig, TransportError,
};

fn v4_loopback() -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
}

fn v6_loopback() -> SocketAddr {
    SocketAddr::from((Ipv6Addr::LOCALHOST, 0))
}

fn transport(seed: u8, bind: SocketAddr) -> Option<QuicTransport> {
    let socket = match UdpSocket::bind(bind) {
        Ok(socket) => socket,
        Err(err) if bind.is_ipv6() => {
            eprintln!("IPv6 loopback unavailable ({err}); skipping");
            return None;
        }
        Err(err) => panic!("bind {bind} failed: {err}"),
    };
    Some(
        QuicTransport::new(
            socket,
            DeviceKey::from_seed(&[seed; 32]),
            TransportConfig::default(),
        )
        .expect("create transport"),
    )
}

/// Establish one accept/connect pair, or return None when IPv6 is unavailable.
async fn pair(
    bind: SocketAddr,
    seed_a: u8,
    seed_b: u8,
) -> Option<(QuicTransport, QuicTransport, PeerConnection, PeerConnection)> {
    let a = transport(seed_a, bind)?;
    let b = transport(seed_b, bind).expect("second transport");
    let a_id = a.device_id();
    let b_id = b.device_id();
    let b_addr = b.local_addr().unwrap();
    let (server, client) = tokio::join!(b.accept(a_id), a.connect(b_addr, b_id));
    Some((a, b, server.expect("accept"), client.expect("connect")))
}

#[tokio::test]
async fn ipv4_loopback_session_roundtrips_frames() {
    let (_a, _b, mut server, mut client) = pair(v4_loopback(), 1, 2)
        .await
        .expect("IPv4 loopback must be available");
    assert!(client.local_addr().is_ipv4());
    assert_eq!(client.remote_addr(), server.local_addr());
    assert_eq!(server.remote_addr(), client.local_addr());
    assert_eq!(client.session_id(), server.session_id());

    client.send_message(b"one").await.unwrap();
    match server.recv_frame().await.unwrap() {
        Frame::Message(message) => assert_eq!(message.payload, b"one"),
        other => panic!("unexpected frame {other:?}"),
    }

    server
        .send_frame(&Frame::Ping(Ping { nonce: 5 }))
        .await
        .unwrap();
    match client.recv_frame().await.unwrap() {
        Frame::Ping(ping) => assert_eq!(ping.nonce, 5),
        other => panic!("unexpected frame {other:?}"),
    }

    client.close(0, "done").await;
    server.close(0, "done").await;
}

#[tokio::test]
async fn ipv6_loopback_session_roundtrips_frames_when_available() {
    let Some((_a, _b, mut server, mut client)) = pair(v6_loopback(), 3, 4).await else {
        return;
    };
    assert!(client.local_addr().is_ipv6());
    assert_eq!(client.remote_addr(), server.local_addr());
    assert_eq!(client.session_id(), server.session_id());

    client.send_message(b"v6").await.unwrap();
    match server.recv_frame().await.unwrap() {
        Frame::Message(message) => assert_eq!(message.payload, b"v6"),
        other => panic!("unexpected frame {other:?}"),
    }

    client.close(0, "done").await;
    server.close(0, "done").await;
}

#[tokio::test]
async fn peer_going_away_mid_session_is_typed() {
    let (a, _b, _server, mut client) = pair(v4_loopback(), 5, 6).await.expect("IPv4 loopback");
    let waiter = tokio::spawn(async move { client.recv_frame().await });
    tokio::time::sleep(Duration::from_millis(20)).await;

    // Close the endpoint out from under the pending receive.
    a.close();

    let outcome = timeout(Duration::from_secs(5), waiter)
        .await
        .expect("recv hung after endpoint close")
        .expect("waiter panicked");
    let err = outcome.expect_err("recv unexpectedly succeeded");
    assert!(
        matches!(
            err,
            SessionError::Connection(_) | SessionError::Read(_) | SessionError::StreamClosed
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn connect_to_closed_port_is_bounded_typed_error() {
    let dead_port = {
        let socket = UdpSocket::bind(v4_loopback()).unwrap();
        socket.local_addr().unwrap().port()
    };
    let config = TransportConfig {
        connect_timeout: Duration::from_millis(500),
        ..TransportConfig::default()
    };
    let client = QuicTransport::new(
        UdpSocket::bind(v4_loopback()).unwrap(),
        DeviceKey::from_seed(&[7u8; 32]),
        config,
    )
    .unwrap();
    let expected = DeviceKey::from_seed(&[8u8; 32]).device_id();

    let started = Instant::now();
    let err = timeout(
        Duration::from_secs(5),
        client.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, dead_port)), expected),
    )
    .await
    .expect("connect hung")
    .unwrap_err();
    assert!(
        matches!(
            err,
            TransportError::ConnectTimeout | TransportError::Connection(_)
        ),
        "unexpected error: {err:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn accept_without_incoming_peer_is_bounded() {
    let config = TransportConfig {
        connect_timeout: Duration::from_millis(300),
        ..TransportConfig::default()
    };
    let server = QuicTransport::new(
        UdpSocket::bind(v4_loopback()).unwrap(),
        DeviceKey::from_seed(&[11u8; 32]),
        config,
    )
    .unwrap();
    let expected = DeviceKey::from_seed(&[12u8; 32]).device_id();

    let started = Instant::now();
    let err = timeout(Duration::from_secs(5), server.accept(expected))
        .await
        .expect("accept hung")
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ConnectTimeout),
        "unexpected error: {err:?}"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn outer_deadline_bounds_connect() {
    // Bound but silent peer: QUIC gets no response.
    let silent = UdpSocket::bind(v4_loopback()).unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let config = TransportConfig {
        connect_timeout: Duration::from_secs(30),
        ..TransportConfig::default()
    };
    let client = QuicTransport::new(
        UdpSocket::bind(v4_loopback()).unwrap(),
        DeviceKey::from_seed(&[9u8; 32]),
        config,
    )
    .unwrap();
    let expected = DeviceKey::from_seed(&[10u8; 32]).device_id();

    let started = Instant::now();
    let outcome = timeout(
        Duration::from_millis(300),
        client.connect(silent_addr, expected),
    )
    .await;
    assert!(outcome.is_err(), "outer deadline did not fire: {outcome:?}");
    assert!(started.elapsed() < Duration::from_secs(5));
    client.close();
}

//! Connection lifecycle status on direct QUIC sessions.
//!
//! The status is derived from quinn's close reason, so these tests drive real
//! QUIC events (explicit close, endpoint shutdown, idle timeout) and classify
//! the observed state instead of assuming timing.

use std::net::UdpSocket;
use std::sync::Arc;
use std::time::Duration;

use vecspear_identity::DeviceKey;
use vecspear_protocol::{Frame, Ping};
use vecspear_transport::session::{
    CloseReason, ConnectionStatus, PeerConnection, RevocationRegistry, SessionError,
    REVOCATION_CLOSE_CODE, REVOCATION_CLOSE_REASON,
};
use vecspear_transport::{QuicTransport, TransportConfig, TransportError};

fn transport(seed: u8, config: TransportConfig) -> QuicTransport {
    QuicTransport::new(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        DeviceKey::from_seed(&[seed; 32]),
        config,
    )
    .unwrap()
}

/// Establish one authenticated pair: `b` accepts, `a` dials.
async fn connect_pair(a: &QuicTransport, b: &QuicTransport) -> (PeerConnection, PeerConnection) {
    let a_id = a.device_id();
    let b_id = b.device_id();
    let b_addr = b.local_addr().unwrap();
    let (server, client) = tokio::join!(b.accept(a_id), a.connect(b_addr, b_id));
    (server.unwrap(), client.unwrap())
}

#[tokio::test]
async fn live_pair_is_open_and_reports_the_direct_path() {
    let a = transport(1, TransportConfig::default());
    let b = transport(2, TransportConfig::default());
    let a_addr = a.local_addr().unwrap();
    let b_addr = b.local_addr().unwrap();
    let (server, client) = connect_pair(&a, &b).await;

    assert_eq!(client.status(), ConnectionStatus::Open);
    assert_eq!(server.status(), ConnectionStatus::Open);
    assert!(client.status().is_open());
    assert!(!client.status().is_closed());
    assert!(!client.is_closed());
    assert_eq!(client.close_reason(), None);

    // The QUIC path address is the direct endpoint, no relay in between.
    assert_eq!(client.remote_addr(), b_addr);
    assert_eq!(server.remote_addr(), a_addr);
    assert_eq!(client.local_addr(), a_addr);
    assert_eq!(server.local_addr(), b_addr);

    client.close(0, "done").await;
    server.close(0, "done").await;
}

#[tokio::test]
async fn endpoint_shutdown_is_locally_closed() {
    let a = transport(3, TransportConfig::default());
    let b = transport(4, TransportConfig::default());
    let (server, client) = connect_pair(&a, &b).await;
    assert_eq!(client.status(), ConnectionStatus::Open);

    // Closing the endpoint is the local-close path that leaves the
    // PeerConnection handle alive for inspection: PeerConnection::close
    // consumes it.
    a.close();
    tokio::time::timeout(Duration::from_secs(5), client.wait_closed())
        .await
        .expect("connection did not close after endpoint shutdown");

    assert_eq!(client.status(), ConnectionStatus::LocallyClosed);
    assert_eq!(client.close_reason(), Some(CloseReason::Local));
    assert!(client.is_closed());

    // Accessors stay safe after close.
    assert!(client.remote_addr().ip().is_loopback());
    assert!(client.local_addr().ip().is_loopback());
    assert_eq!(client.session_id(), server.session_id());
    let _ = client.stats();
    let _ = client.stable_id();
    let _ = client.timings();
    b.close();
}

#[tokio::test]
async fn peer_close_is_observed_with_code_and_reason() {
    let a = transport(5, TransportConfig::default());
    let b = transport(6, TransportConfig::default());
    let (server, client) = connect_pair(&a, &b).await;
    assert_eq!(server.status(), ConnectionStatus::Open);

    client.close(7, "leaving").await;
    tokio::time::timeout(Duration::from_secs(5), server.wait_closed())
        .await
        .expect("peer close was not observed");

    assert_eq!(server.status(), ConnectionStatus::ClosedByPeer);
    assert_eq!(
        server.close_reason(),
        Some(CloseReason::Peer {
            code: 7,
            reason: "leaving".to_string(),
        })
    );
    assert!(server.is_closed());

    // Accessors stay safe after close.
    assert!(server.remote_addr().ip().is_loopback());
    let _ = server.stats();
    let _ = server.peer_id();
    a.close();
    b.close();
}

#[tokio::test]
async fn idle_timeout_is_classified_as_timed_out() {
    let config = || TransportConfig {
        idle_timeout: Duration::from_secs(1),
        ..TransportConfig::default()
    };
    let a = transport(7, config());
    let b = transport(8, config());
    let (server, client) = connect_pair(&a, &b).await;
    assert_eq!(client.status(), ConnectionStatus::Open);

    // Wait for the negotiated idle timeout to fire instead of sleeping for
    // it; the outer bound only keeps a broken test from hanging.
    tokio::time::timeout(Duration::from_secs(15), async {
        server.wait_closed().await;
        client.wait_closed().await;
    })
    .await
    .expect("connections did not hit the idle timeout");

    assert_eq!(server.status(), ConnectionStatus::TimedOut);
    assert_eq!(client.status(), ConnectionStatus::TimedOut);
    assert_eq!(server.close_reason(), Some(CloseReason::TimedOut));
    assert_eq!(client.close_reason(), Some(CloseReason::TimedOut));

    a.close();
    b.close();
}

#[tokio::test]
async fn closer_closes_the_connection_with_a_typed_code() {
    let a = transport(9, TransportConfig::default());
    let b = transport(10, TransportConfig::default());
    let (server, client) = connect_pair(&a, &b).await;

    let closer = client.closer();
    assert!(!closer.is_closed());
    closer.close(REVOCATION_CLOSE_CODE, REVOCATION_CLOSE_REASON);
    assert!(closer.is_closed());
    assert_eq!(client.status(), ConnectionStatus::LocallyClosed);

    tokio::time::timeout(Duration::from_secs(5), server.wait_closed())
        .await
        .expect("peer did not observe the closer");
    assert_eq!(
        server.close_reason(),
        Some(CloseReason::Peer {
            code: u64::from(REVOCATION_CLOSE_CODE),
            reason: REVOCATION_CLOSE_REASON.to_string(),
        })
    );
    a.close();
    b.close();
}

#[tokio::test]
async fn registry_revocation_fails_send_with_typed_error() {
    let registry = Arc::new(RevocationRegistry::new());
    let a = transport(11, TransportConfig::default()).with_revocation(Arc::clone(&registry));
    let b = transport(12, TransportConfig::default());
    let a_id = a.device_id();
    let b_id = b.device_id();
    let (server, mut client) = connect_pair(&a, &b).await;

    let registration = registry.register(a_id, b_id, client.closer());
    assert_eq!(registry.session_count(), 1);

    registry.revoke(b_id).expect("within capacity");
    assert_eq!(registry.session_count(), 0);
    assert_eq!(client.status(), ConnectionStatus::LocallyClosed);
    assert!(matches!(
        client.send_frame(&Frame::Ping(Ping { nonce: 1 })).await,
        Err(SessionError::Revoked { device_id }) if device_id == b_id
    ));

    drop(registration);
    a.close();
    b.close();
    drop(server);
}

#[tokio::test]
async fn revoked_device_is_rejected_before_connecting_or_accepting() {
    // Accept side: the expected peer is revoked.
    let accept_registry = Arc::new(RevocationRegistry::new());
    let a = transport(13, TransportConfig::default());
    let b = transport(14, TransportConfig::default()).with_revocation(accept_registry.clone());
    let a_id = a.device_id();
    accept_registry.revoke(a_id).expect("within capacity");
    match b.accept(a_id).await {
        Err(TransportError::PeerRevoked { device_id }) => assert_eq!(device_id, a_id),
        other => panic!("unexpected accept result: {other:?}"),
    }

    // Dial side: the expected peer is revoked.
    let connect_registry = Arc::new(RevocationRegistry::new());
    let c = transport(15, TransportConfig::default()).with_revocation(connect_registry.clone());
    let b_id = b.device_id();
    connect_registry.revoke(b_id).expect("within capacity");
    let b_addr = b.local_addr().unwrap();
    match c.connect(b_addr, b_id).await {
        Err(TransportError::PeerRevoked { device_id }) => assert_eq!(device_id, b_id),
        other => panic!("unexpected connect result: {other:?}"),
    }

    a.close();
    b.close();
    c.close();
}

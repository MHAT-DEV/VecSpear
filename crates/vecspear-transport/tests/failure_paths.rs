//! Connection-failure paths return typed errors instead of hanging.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use vecspear_identity::DeviceKey;
use vecspear_transport::{QuicTransport, TransportConfig, TransportError};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

#[tokio::test]
async fn connect_to_closed_port_is_a_typed_error() {
    let dead_port = {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.local_addr().unwrap().port()
    };
    let config = TransportConfig {
        connect_timeout: Duration::from_millis(500),
        ..TransportConfig::default()
    };
    let client = QuicTransport::new(bind(), DeviceKey::from_seed(&[9u8; 32]), config).unwrap();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, dead_port));
    let expected = DeviceKey::from_seed(&[8u8; 32]).device_id();
    let err = client.connect(addr, expected).await.unwrap_err();
    assert!(
        matches!(
            err,
            TransportError::ConnectTimeout | TransportError::Connection(_)
        ),
        "unexpected error: {err:?}"
    );
}

#[tokio::test]
async fn accept_after_endpoint_close_is_typed() {
    let transport = QuicTransport::new(
        bind(),
        DeviceKey::from_seed(&[7u8; 32]),
        TransportConfig::default(),
    )
    .unwrap();
    transport.close();
    let err = transport
        .accept(DeviceKey::from_seed(&[6u8; 32]).device_id())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            TransportError::EndpointClosed | TransportError::ConnectTimeout
        ),
        "unexpected error: {err:?}"
    );
}

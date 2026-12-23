//! Accept resilience: a malformed stranger must not deny the legitimate peer.
//!
//! `accept` is serial. A peer that completes QUIC and then violates the
//! VecSpear handshake is remote-induced: its connection is closed and skipped
//! within the accept deadline and attempt budget, instead of ending the call.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;

use quinn::{Connection, Endpoint, RecvStream, SendStream};
use vecspear_identity::DeviceKey;
use vecspear_transport::tls;
use vecspear_transport::{QuicTransport, TransportConfig};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

fn transport(seed: u8, config: TransportConfig) -> QuicTransport {
    QuicTransport::new(bind(), DeviceKey::from_seed(&[seed; 32]), config).expect("transport")
}

/// Raw quinn client used to inject handshake bytes.
struct RawHandshake {
    endpoint: Endpoint,
    connection: Connection,
    send: SendStream,
    /// Kept alive so the server's Hello write cannot fail with `STOP_SENDING`.
    _recv: RecvStream,
}

async fn raw_handshake(addr: SocketAddr) -> RawHandshake {
    let mut endpoint =
        Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).expect("client endpoint");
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

#[tokio::test]
async fn malformed_stranger_first_does_not_deny_legitimate_accept() {
    let server = transport(
        1,
        TransportConfig {
            connect_timeout: Duration::from_secs(5),
            ..TransportConfig::default()
        },
    );
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();
    let good_key = DeviceKey::from_seed(&[2u8; 32]);
    let good_id = good_key.device_id();
    let accept = tokio::spawn(async move { server.accept(good_id).await });

    // The stranger completes QUIC, then sends a frame with an impossible
    // declared length. The server must close it, not fail the accept.
    let mut raw = raw_handshake(server_addr).await;
    raw.send
        .write_all(&[0xff; 64])
        .await
        .expect("write malformed handshake bytes");
    tokio::time::timeout(Duration::from_secs(5), raw.connection.closed())
        .await
        .expect("server did not close the malformed connection");

    // Now the legitimate peer dials. The accept call must still be alive.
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
        .expect("accept timed out after a malformed stranger")
        .expect("accept task panicked")
        .expect("accept failed after a malformed stranger");

    assert_eq!(accepted.peer_id(), good_id);
    assert_eq!(connected.peer_id(), server_id);

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
    raw.endpoint.close(0u32.into(), b"done");
}

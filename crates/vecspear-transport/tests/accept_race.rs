//! A wrong-identity connection arriving first must not deny the real peer.

use std::net::{Ipv4Addr, UdpSocket};
use std::time::Duration;

use vecspear_identity::DeviceKey;
use vecspear_transport::{QuicTransport, TransportConfig};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

#[tokio::test]
async fn wrong_identity_first_does_not_fail_accept() {
    let server_key = DeviceKey::from_seed(&[1u8; 32]);
    let server_id = server_key.device_id();
    let good_client_key = DeviceKey::from_seed(&[2u8; 32]);
    let good_client_id = good_client_key.device_id();
    let bad_client_key = DeviceKey::from_seed(&[3u8; 32]);

    let server = QuicTransport::new(bind(), server_key, TransportConfig::default()).unwrap();
    let server_addr = server.local_addr().unwrap();
    let accept = tokio::spawn(async move { server.accept(good_client_id).await });

    // An unrelated peer races the legitimate one.
    let bad = QuicTransport::new(bind(), bad_client_key, TransportConfig::default()).unwrap();
    let bad_task = tokio::spawn(async move { bad.connect(server_addr, server_id).await });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let good = QuicTransport::new(bind(), good_client_key, TransportConfig::default()).unwrap();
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

    assert_eq!(accepted.peer_id(), good_client_id);
    assert_eq!(connected.peer_id(), server_id);
    // The impostor is never accepted; its own handshake errors out.
    let _ = tokio::time::timeout(Duration::from_secs(5), bad_task).await;
}

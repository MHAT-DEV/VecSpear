//! One QUIC endpoint (one UDP socket) can carry several authenticated direct
//! connections.
//!
//! This is the QUIC layer only: no hole punching happens here. It is the
//! evidence for the shared-socket decision in ADR 0029.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use vecspear_identity::DeviceKey;
use vecspear_transport::{QuicTransport, TransportConfig};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

#[tokio::test]
async fn one_endpoint_carries_four_direct_connections() {
    let server = Arc::new(
        QuicTransport::new(
            bind(),
            DeviceKey::from_seed(&[41u8; 32]),
            TransportConfig::default(),
        )
        .expect("server"),
    );
    let client = Arc::new(
        QuicTransport::new(
            bind(),
            DeviceKey::from_seed(&[42u8; 32]),
            TransportConfig::default(),
        )
        .expect("client"),
    );
    let server_addr = server.local_addr().expect("server addr");
    let server_id = server.device_id();
    let client_id = client.device_id();

    let mut tasks = Vec::new();
    for _ in 0..4 {
        let server = Arc::clone(&server);
        let client = Arc::clone(&client);
        tasks.push(tokio::spawn(async move {
            let accept = tokio::spawn(async move { server.accept(client_id).await });
            let connected = client
                .connect(server_addr, server_id)
                .await
                .expect("connect");
            let accepted = accept.await.expect("accept join").expect("accept");
            (accepted, connected)
        }));
    }

    let mut accepted_ids = BTreeSet::new();
    let mut connected_ids = BTreeSet::new();
    for task in tasks {
        let (accepted, connected) = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("join timeout")
            .expect("task");
        assert_eq!(accepted.peer_id(), client_id);
        assert_eq!(connected.peer_id(), server_id);
        accepted_ids.insert(accepted.session_id());
        connected_ids.insert(connected.session_id());
        accepted.close(0, "shared endpoint test").await;
        connected.close(0, "shared endpoint test").await;
    }
    assert_eq!(accepted_ids, connected_ids);
    assert_eq!(accepted_ids.len(), 4);
}

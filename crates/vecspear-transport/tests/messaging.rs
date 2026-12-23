//! Reliable direct messaging: ids, acknowledgements, backpressure, lifecycle.
//!
//! Every test uses loopback QUIC endpoints only. The messaging layer is built
//! on one direct authenticated connection; no relay or forwarder is involved.

use std::net::UdpSocket;
use std::time::{Duration, Instant};

use vecspear_core::Limits;
use vecspear_identity::DeviceKey;
use vecspear_transport::session::{
    DeliveryStatus, MessagingCloseReason, MessagingConfig, MessagingError, MessagingSession,
    NotDeliveredReason, PeerConnection,
};
use vecspear_transport::{QuicTransport, TransportConfig};

fn transport(seed: u8) -> QuicTransport {
    QuicTransport::new(
        UdpSocket::bind("127.0.0.1:0").unwrap(),
        DeviceKey::from_seed(&[seed; 32]),
        TransportConfig::default(),
    )
    .unwrap()
}

/// Establish one authenticated pair: `b` accepts, `a` dials.
async fn pair(a: &QuicTransport, b: &QuicTransport) -> (PeerConnection, PeerConnection) {
    let (server, client) = tokio::join!(
        b.accept(a.device_id()),
        a.connect(b.local_addr().unwrap(), b.device_id())
    );
    (server.unwrap(), client.unwrap())
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// Fill the writer path until QUIC flow control blocks it and the bounded
/// outbound queue reports full. Returns the number of writes that succeeded.
async fn block_writer(session: &MessagingSession) -> usize {
    let payload = vec![0x5au8; 48 * 1024];
    for sent in 0..512 {
        match session.send_message(&payload).await {
            Ok(_) => {}
            // The writer is blocked; the frame may still complete later.
            Err(MessagingError::SendTimeout { .. }) => {}
            Err(MessagingError::QueueFull { .. }) => return sent,
            Err(other) => panic!("unexpected send error: {other:?}"),
        }
    }
    panic!("writer never became blocked");
}

#[tokio::test]
async fn message_id_roundtrip_and_ack_success() {
    let a = transport(1);
    let b = transport(2);
    let (server, client) = pair(&a, &b).await;
    let alice = client.into_messaging(MessagingConfig::default()).unwrap();
    let bob = server.into_messaging(MessagingConfig::default()).unwrap();

    let id = alice.send_message(b"hello").await.unwrap();
    let (received_id, payload) = bob.recv_message().await.unwrap();
    assert_eq!(received_id, id, "the id must survive the roundtrip");
    assert_eq!(payload, b"hello");
    assert_eq!(
        alice.delivery(id).unwrap().status,
        DeliveryStatus::SentLocal,
        "a local write is not a remote acceptance"
    );

    bob.acknowledge(id).await.unwrap();
    let report = alice.wait_for_ack(id, deadline()).await.unwrap();
    assert_eq!(report.id, id);
    assert_eq!(report.status, DeliveryStatus::AcknowledgedRemote);
    assert_eq!(
        alice.delivery(id).unwrap().status,
        DeliveryStatus::AcknowledgedRemote
    );
}

#[tokio::test]
async fn ack_timeout_reports_not_delivered() {
    let a = transport(3);
    let b = transport(4);
    let (server, client) = pair(&a, &b).await;
    let alice = client.into_messaging(MessagingConfig::default()).unwrap();
    let bob = server.into_messaging(MessagingConfig::default()).unwrap();

    let id = alice.send_message(b"no ack coming").await.unwrap();
    let _ = bob.recv_message().await.unwrap();

    let report = alice
        .wait_for_ack(id, Instant::now() + Duration::from_millis(50))
        .await
        .unwrap();
    assert_eq!(
        report.status,
        DeliveryStatus::NotDelivered(NotDeliveredReason::Timeout)
    );
}

#[tokio::test]
async fn peer_close_before_ack_reports_not_delivered() {
    let a = transport(5);
    let b = transport(6);
    let (server, client) = pair(&a, &b).await;
    let alice = client.into_messaging(MessagingConfig::default()).unwrap();
    let bob = server.into_messaging(MessagingConfig::default()).unwrap();

    let id = alice.send_message(b"in flight").await.unwrap();
    let (received, _) = bob.recv_message().await.unwrap();
    assert_eq!(received, id);

    bob.close(7, "going away").await;
    assert_eq!(
        bob.close_reason(),
        Some(MessagingCloseReason::Local {
            code: 7,
            reason: "going away".into()
        })
    );

    let report = alice.wait_for_ack(id, deadline()).await.unwrap();
    assert_eq!(
        report.status,
        DeliveryStatus::NotDelivered(NotDeliveredReason::SessionClosed)
    );

    alice.closed().await;
    assert!(alice.is_closed());
    match alice.close_reason() {
        Some(MessagingCloseReason::Peer { code, reason }) => {
            assert_eq!(code, 7);
            assert_eq!(reason, "going away");
        }
        other => panic!("unexpected close reason: {other:?}"),
    }
}

#[tokio::test]
async fn duplicate_ack_is_idempotent_and_unknown_ack_is_rejected() {
    let a = transport(7);
    let b = transport(8);
    let (server, client) = pair(&a, &b).await;
    let alice = client.into_messaging(MessagingConfig::default()).unwrap();
    let bob = server.into_messaging(MessagingConfig::default()).unwrap();

    let id = alice.send_message(b"once").await.unwrap();
    let (received, _) = bob.recv_message().await.unwrap();
    assert_eq!(received, id);

    bob.acknowledge(id).await.unwrap();
    bob.acknowledge(id).await.unwrap();
    assert_eq!(
        bob.stats().acks_sent,
        1,
        "a duplicate acknowledgement must not be re-sent"
    );

    match bob.acknowledge([0xee; 16]).await {
        Err(MessagingError::UnknownMessageId(unknown)) => assert_eq!(unknown, [0xee; 16]),
        other => panic!("unknown ack was not rejected: {other:?}"),
    }

    assert_eq!(
        alice.wait_for_ack(id, deadline()).await.unwrap().status,
        DeliveryStatus::AcknowledgedRemote
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_send_and_recv_under_load() {
    const COUNT: usize = 64;
    let a = transport(9);
    let b = transport(10);
    let (server, client) = pair(&a, &b).await;
    let alice = client.into_messaging(MessagingConfig::default()).unwrap();
    let bob = server.into_messaging(MessagingConfig::default()).unwrap();

    let sender = {
        let alice = alice.clone();
        tokio::spawn(async move {
            let mut sent = Vec::with_capacity(COUNT);
            for index in 0..COUNT {
                let payload = format!("payload-{index}").into_bytes();
                let id = alice
                    .send_message_until(&payload, deadline())
                    .await
                    .unwrap();
                sent.push((id, payload));
            }
            for (id, _) in &sent {
                let report = alice.wait_for_ack(*id, deadline()).await.unwrap();
                assert_eq!(report.status, DeliveryStatus::AcknowledgedRemote);
            }
            sent
        })
    };
    let receiver = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let mut seen = Vec::with_capacity(COUNT);
            for _ in 0..COUNT {
                let (id, payload) = bob.recv_message().await.unwrap();
                bob.acknowledge(id).await.unwrap();
                seen.push((id, payload));
            }
            seen
        })
    };

    let (sent, seen) = tokio::join!(sender, receiver);
    assert_eq!(sent.unwrap(), seen.unwrap(), "one stream preserves order");
    assert_eq!(alice.stats().messages_sent, COUNT as u64);
    assert_eq!(bob.stats().messages_received, COUNT as u64);
    assert_eq!(alice.stats().acks_received, COUNT as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn outbound_queue_full_reports_backpressure() {
    let a = transport(11);
    let b = transport(12);
    let (server, client) = pair(&a, &b).await;
    let config = MessagingConfig {
        outbound_capacity: 1,
        inbound_capacity: 1,
        send_timeout: Duration::from_millis(200),
        ..MessagingConfig::default()
    };
    let alice = client.into_messaging(config).unwrap();
    // The peer keeps its inbox: its reader stops reading once the queue is full,
    // which is what applies QUIC flow-control backpressure.
    let _bob = server.into_messaging(MessagingConfig::default()).unwrap();

    let written = block_writer(&alice).await;
    assert!(written > 0, "some frames must have been written first");
    assert!(alice.stats().outbound_queue_full >= 1);

    // A backpressured session still closes in bounded time.
    tokio::time::timeout(Duration::from_secs(2), alice.close(0, "done"))
        .await
        .expect("close must stay bounded under backpressure");
    assert!(alice.is_closed());
    assert_eq!(
        alice.close_reason(),
        Some(MessagingCloseReason::Local {
            code: 0,
            reason: "done".into()
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_send_leaves_the_stream_decodable() {
    let a = transport(13);
    let b = transport(14);
    let (server, client) = pair(&a, &b).await;
    let config = MessagingConfig {
        outbound_capacity: 1,
        inbound_capacity: 1,
        send_timeout: Duration::from_millis(200),
        ..MessagingConfig::default()
    };
    let alice = client.into_messaging(config).unwrap();
    let bob = server.into_messaging(MessagingConfig::default()).unwrap();

    block_writer(&alice).await;

    // Waiting for queue space: poll it once, then cancel by dropping it.
    let mut pending =
        Box::pin(alice.send_message_until(b"cancelled", Instant::now() + Duration::from_secs(30)));
    assert!(
        tokio::time::timeout(Duration::from_millis(20), &mut pending)
            .await
            .is_err(),
        "the send should be waiting for queue space"
    );
    drop(pending);

    // Drain on the peer: if cancellation had left a partial frame, the
    // decoder would fail before the sentinel arrives.
    let drain = {
        let bob = bob.clone();
        tokio::spawn(async move {
            let sentinel = b"sentinel".to_vec();
            let mut received = 0usize;
            loop {
                match bob.recv_message().await {
                    Ok((_, payload)) => {
                        received += 1;
                        if payload == sentinel {
                            return received;
                        }
                        assert!(received < 4096, "sentinel never arrived");
                    }
                    Err(error) => panic!("stream stopped decoding: {error:?}"),
                }
            }
        })
    };

    let sentinel_id = alice
        .send_message_until(b"sentinel", Instant::now() + Duration::from_secs(30))
        .await
        .unwrap();
    let received = drain.await.unwrap();
    assert!(received >= 1);
    assert_eq!(
        alice.delivery(sentinel_id).unwrap().status,
        DeliveryStatus::SentLocal
    );
}

#[tokio::test]
async fn oversized_payload_is_a_typed_error_before_queueing() {
    let a = transport(15);
    let b = transport(16);
    let (server, client) = pair(&a, &b).await;
    let config = MessagingConfig {
        max_message_bytes: 16,
        ..MessagingConfig::default()
    };
    let alice = client.into_messaging(config.clone()).unwrap();
    let bob = server.into_messaging(config).unwrap();

    match alice.send_message(&[0u8; 17]).await {
        Err(MessagingError::MessageTooLarge { len: 17, limit: 16 }) => {}
        other => panic!("oversized send was not rejected: {other:?}"),
    }

    // The session is unharmed and exactly at the limit still works.
    let id = alice.send_message(&[0u8; 16]).await.unwrap();
    let (received, payload) = bob.recv_message().await.unwrap();
    assert_eq!(received, id);
    assert_eq!(payload.len(), 16);

    // A limit above the connection's protocol limit is a configuration error.
    let too_big = MessagingConfig {
        max_message_bytes: Limits::DEFAULT.max_payload_bytes + 1,
        ..MessagingConfig::default()
    };
    assert!(matches!(
        too_big.validate(&Limits::DEFAULT),
        Err(MessagingError::BadConfig(_))
    ));
}

#[tokio::test]
async fn messages_are_not_forwarded_to_other_sessions() {
    let a = transport(17);
    let b = transport(18);
    let c = transport(19);

    let (b_from_a, a_side) = pair(&a, &b).await;
    let (b_from_c, c_side) = pair(&c, &b).await;

    let alice = a_side.into_messaging(MessagingConfig::default()).unwrap();
    let bob = b_from_a.into_messaging(MessagingConfig::default()).unwrap();
    let carol = c_side.into_messaging(MessagingConfig::default()).unwrap();
    let _bob_to_carol = b_from_c.into_messaging(MessagingConfig::default()).unwrap();

    alice.send_message(b"direct only").await.unwrap();
    let (id, payload) = bob.recv_message().await.unwrap();
    assert_eq!(payload, b"direct only");
    bob.acknowledge(id).await.unwrap();

    // The unrelated session never sees the message or its acknowledgement.
    assert!(
        tokio::time::timeout(Duration::from_millis(100), carol.recv_message())
            .await
            .is_err(),
        "a message leaked into another session's path"
    );
}

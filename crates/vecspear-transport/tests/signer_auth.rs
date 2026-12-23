//! Signer-backed authentication.
//!
//! `QuicTransport::new_with_signer` accepts any `DeviceSigner`, so a signer
//! whose private key never leaves its backend can authenticate. A signer that
//! is locked, denies the operation or is unavailable fails the handshake with a
//! typed error; the connection is closed and no peer session is produced.

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use vecspear_identity::signer::{DeviceSigner, SignerCapabilities, SignerError};
use vecspear_identity::{DeviceKey, DevicePublicKey, SignatureBytes};
use vecspear_transport::{QuicTransport, TransportConfig, TransportError};

fn bind() -> UdpSocket {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind")
}

/// Hardware-shaped signer for transport tests.
///
/// Wraps a software key so it can produce real signatures, advertises
/// hardware capabilities, and can fail with a configured typed error. The
/// private key is never exposed: no accessor, redacted `Debug`.
struct MockHardwareSigner {
    key: DeviceKey,
    failure: Option<SignerError>,
}

impl MockHardwareSigner {
    fn new(seed: [u8; 32]) -> Self {
        Self {
            key: DeviceKey::from_seed(&seed),
            failure: None,
        }
    }

    fn failing(seed: [u8; 32], failure: SignerError) -> Self {
        Self {
            key: DeviceKey::from_seed(&seed),
            failure: Some(failure),
        }
    }
}

impl std::fmt::Debug for MockHardwareSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MockHardwareSigner(<redacted>)")
    }
}

impl DeviceSigner for MockHardwareSigner {
    fn public_key(&self) -> DevicePublicKey {
        self.key.public_key()
    }

    fn sign(&self, message: &[u8]) -> Result<SignatureBytes, SignerError> {
        match self.failure {
            Some(error) => Err(error),
            None => Ok(self.key.sign(message)),
        }
    }

    fn capabilities(&self) -> SignerCapabilities {
        SignerCapabilities {
            hardware_backed: true,
            exportable: false,
            requires_unlock: true,
        }
    }
}

#[tokio::test]
async fn device_id_comes_from_the_signer_public_key() {
    let transport = QuicTransport::new_with_signer(
        bind(),
        Arc::new(MockHardwareSigner::new([3u8; 32])),
        TransportConfig::default(),
    )
    .unwrap();
    assert_eq!(
        transport.device_id(),
        DeviceKey::from_seed(&[3u8; 32]).device_id()
    );
}

#[tokio::test]
async fn mock_hardware_signer_completes_handshake() {
    let server = QuicTransport::new(
        bind(),
        DeviceKey::from_seed(&[1u8; 32]),
        TransportConfig::default(),
    )
    .unwrap();
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();

    let signer = Arc::new(MockHardwareSigner::new([2u8; 32]));
    assert_eq!(
        signer.capabilities(),
        SignerCapabilities {
            hardware_backed: true,
            exportable: false,
            requires_unlock: true,
        }
    );
    let client =
        QuicTransport::new_with_signer(bind(), signer, TransportConfig::default()).unwrap();
    let client_id = client.device_id();
    assert_eq!(client_id, DeviceKey::from_seed(&[2u8; 32]).device_id());

    let (accepted, connected) = tokio::join!(
        server.accept(client_id),
        client.connect(server_addr, server_id)
    );
    let accepted = accepted.expect("accept with a hardware-shaped signer");
    let connected = connected.expect("connect with a hardware-shaped signer");
    assert_eq!(accepted.peer_id(), client_id);
    assert_eq!(connected.peer_id(), server_id);

    accepted.close(0, "done").await;
    connected.close(0, "done").await;
}

#[tokio::test]
async fn failing_signer_yields_typed_error_and_no_session() {
    for failure in [
        SignerError::Locked {
            backend: "mock-hardware",
        },
        SignerError::Denied {
            backend: "mock-hardware",
        },
        SignerError::Unavailable {
            backend: "mock-hardware",
        },
    ] {
        let server = QuicTransport::new(
            bind(),
            DeviceKey::from_seed(&[1u8; 32]),
            TransportConfig {
                connect_timeout: Duration::from_secs(1),
                ..TransportConfig::default()
            },
        )
        .unwrap();
        let server_id = server.device_id();
        let server_addr = server.local_addr().unwrap();
        let client_id = DeviceKey::from_seed(&[2u8; 32]).device_id();

        let client = QuicTransport::new_with_signer(
            bind(),
            Arc::new(MockHardwareSigner::failing([2u8; 32], failure)),
            TransportConfig::default(),
        )
        .unwrap();

        let (accepted, connected) = tokio::join!(
            server.accept(client_id),
            client.connect(server_addr, server_id)
        );
        match connected.unwrap_err() {
            TransportError::Signer(actual) => assert_eq!(actual, failure),
            other => panic!("unexpected error: {other:?}"),
        }
        // No peer session: the connection was closed, so accept ends at its
        // deadline instead of authenticating a peer.
        assert!(
            matches!(accepted.unwrap_err(), TransportError::ConnectTimeout),
            "accept unexpectedly produced a session for a failing signer"
        );
    }
}

#[tokio::test]
async fn accept_side_signer_failure_is_fatal_and_closes_the_connection() {
    let server = QuicTransport::new_with_signer(
        bind(),
        Arc::new(MockHardwareSigner::failing(
            [1u8; 32],
            SignerError::Denied {
                backend: "mock-hardware",
            },
        )),
        TransportConfig {
            connect_timeout: Duration::from_secs(2),
            ..TransportConfig::default()
        },
    )
    .unwrap();
    let server_id = server.device_id();
    let server_addr = server.local_addr().unwrap();

    let client = QuicTransport::new(
        bind(),
        DeviceKey::from_seed(&[2u8; 32]),
        TransportConfig::default(),
    )
    .unwrap();
    let client_id = client.device_id();

    let (accepted, connected) = tokio::join!(
        server.accept(client_id),
        client.connect(server_addr, server_id)
    );
    match accepted.unwrap_err() {
        TransportError::Signer(SignerError::Denied { .. }) => {}
        other => panic!("unexpected error: {other:?}"),
    }
    // The peer observed the close: it must fail fast instead of waiting for
    // the server's Auth frame until its own handshake timeout.
    assert!(connected.is_err(), "peer unexpectedly authenticated");
}

#[tokio::test]
async fn debug_and_error_output_never_contains_seed_bytes() {
    let seed = [0xABu8; 32];
    let seed_hex = "ab".repeat(32);

    let transport = QuicTransport::new_with_signer(
        bind(),
        Arc::new(MockHardwareSigner::new(seed)),
        TransportConfig::default(),
    )
    .unwrap();
    let debug = format!("{transport:?}").to_lowercase();
    assert!(
        !debug.contains(&seed_hex),
        "transport debug leaked seed bytes: {debug}"
    );

    let signer = MockHardwareSigner::new(seed);
    let debug = format!("{signer:?}").to_lowercase();
    assert!(
        !debug.contains(&seed_hex),
        "signer debug leaked seed bytes: {debug}"
    );

    for error in [
        SignerError::Unavailable {
            backend: "mock-hardware",
        },
        SignerError::Locked {
            backend: "mock-hardware",
        },
        SignerError::Denied {
            backend: "mock-hardware",
        },
        SignerError::InvalidSignature,
    ] {
        let text = format!("{error} {error:?}").to_lowercase();
        assert!(
            !text.contains(&seed_hex),
            "error output leaked seed bytes: {text}"
        );
    }
}

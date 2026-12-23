//! TLS configuration for the direct QUIC transport.
//!
//! VecSpear uses ephemeral self-signed certificates only to satisfy the QUIC
//! TLS handshake. Peer identity is authenticated afterwards at the
//! application layer using Ed25519 signatures over a transcript that is
//! bound to the QUIC session via the TLS 1.3 exporter (RFC 8446 section 7.5,
//! updating RFC 5705). Accepting an
//! arbitrary certificate at the TLS layer is therefore intentional; it is not
//! sufficient for authentication on its own.

use std::sync::Arc;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{ring, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use vecspear_core::ALPN;

/// SNI used for all direct connections. The certificate verifier ignores it.
pub const SERVER_NAME: &str = "vecspear.invalid";

/// An ephemeral TLS certificate and key for the QUIC server side.
pub struct TlsIdentity {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

impl std::fmt::Debug for TlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TlsIdentity(<ephemeral>)")
    }
}

/// Generate a fresh self-signed certificate for this process.
pub fn generate_identity() -> Result<TlsIdentity, TlsError> {
    let certified = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])
        .map_err(|e| TlsError::Certificate(e.to_string()))?;
    let cert = certified.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    Ok(TlsIdentity { cert, key })
}

/// Build a rustls crypto provider.
///
/// The ring provider is used because it builds on Windows MSVC without
/// cmake/nasm. rustls marks it deprecated in favor of post-quantum capable
/// providers; post-quantum TLS is out of scope for the MVP (see ADR 0006).
#[allow(deprecated)]
fn rustls_provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

/// Build a QUIC client configuration.
pub fn client_config() -> Result<quinn::ClientConfig, TlsError> {
    let provider = rustls_provider();
    let mut config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert { provider }))
        .with_no_client_auth();
    config.alpn_protocols = vec![ALPN.to_vec()];
    let quic = QuicClientConfig::try_from(config).map_err(|e| TlsError::Config(e.to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic)))
}

/// Build a QUIC server configuration from an ephemeral TLS identity.
pub fn server_config(identity: &TlsIdentity) -> Result<quinn::ServerConfig, TlsError> {
    let provider = rustls_provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| TlsError::Config(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(vec![identity.cert.clone()], identity.key.clone_key().into())
        .map_err(|e| TlsError::Config(e.to_string()))?;
    config.alpn_protocols = vec![ALPN.to_vec()];
    let quic = QuicServerConfig::try_from(config).map_err(|e| TlsError::Config(e.to_string()))?;
    Ok(quinn::ServerConfig::with_crypto(Arc::new(quic)))
}

#[derive(Debug)]
struct AcceptAnyServerCert {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // Identity is proven at the VecSpear layer with channel binding.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// TLS setup failures.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Certificate generation failed.
    #[error("tls certificate generation failed: {0}")]
    Certificate(String),
    /// rustls/quinn configuration failed.
    #[error("tls configuration failed: {0}")]
    Config(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn certificate_verification_is_intentionally_permissive() {
        // The TLS layer is explicitly not the identity gate (ADR 0004/0006):
        // any certificate is accepted, including one for an unrelated name.
        // If this ever fails, the security model and ADR 0006 must change too.
        let verifier = AcceptAnyServerCert {
            provider: rustls_provider(),
        };
        let cert = CertificateDer::from(vec![0x30, 0x00]);
        let name = ServerName::try_from("unrelated.example").expect("server name");
        let now = UnixTime::since_unix_epoch(Duration::from_secs(0));
        assert!(verifier
            .verify_server_cert(&cert, &[], &name, &[], now)
            .is_ok());
    }
}

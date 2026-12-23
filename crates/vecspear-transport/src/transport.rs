//! QUIC endpoint construction and connection establishment.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::{Endpoint, EndpointConfig, TokioRuntime};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use vecspear_core::Limits;
use vecspear_identity::signer::{DeviceSigner, SignerError};
use vecspear_identity::{DeviceId, DeviceKey};

use crate::session::{
    authenticate, PeerConnection, PeerPath, RevocationRegistry, SessionError, TransportTimings,
};
use crate::tls::{self, TlsError};

/// Tunables for the direct QUIC transport.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use vecspear_transport::TransportConfig;
///
/// let mut config = TransportConfig::default();
/// config.connect_timeout = Duration::from_secs(3);
/// config.handshake_timeout = Duration::from_secs(2);
/// assert!(config.validate().is_ok());
/// ```
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Frame and payload limits.
    pub limits: Limits,
    /// QUIC idle timeout. A connection with no traffic for this long is
    /// closed by QUIC.
    pub idle_timeout: Duration,
    /// Deadline for the VecSpear authentication exchange.
    ///
    /// On the accept side it is additionally capped by the remaining
    /// [`TransportConfig::connect_timeout`] budget.
    pub handshake_timeout: Duration,
    /// Connection deadline.
    ///
    /// On the connect side it bounds QUIC establishment (including punch
    /// races); authentication is then bounded separately by
    /// [`TransportConfig::handshake_timeout`]. On the accept side it bounds
    /// the whole accept call, including QUIC and authentication.
    pub connect_timeout: Duration,
    /// Maximum concurrently open bidirectional streams.
    pub max_concurrent_bidi_streams: u32,
    /// Maximum incoming QUIC handshakes the endpoint buffers before the
    /// application accepts them.
    pub max_pending_incoming: usize,
    /// Maximum QUIC connections one [`QuicTransport::accept`] call examines
    /// before giving up.
    pub max_accept_attempts: u32,
    /// Maximum authenticated sessions held at once by one [`QuicTransport`].
    ///
    /// A permit is taken only after the VecSpear authentication succeeds and
    /// is held by the [`PeerConnection`] until it is dropped or closed, so
    /// this bounds established connections on both the connect and the accept
    /// side. Connections over the cap are closed and reported as
    /// [`TransportError::ConnectionLimit`].
    pub max_established_sessions: usize,
    /// Optional QUIC keep-alive interval.
    pub keep_alive: Option<Duration>,
    /// Admission limits for incoming connection attempts.
    pub admission: AdmissionLimits,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            limits: Limits::DEFAULT,
            idle_timeout: Duration::from_secs(30),
            handshake_timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(10),
            max_concurrent_bidi_streams: 16,
            max_pending_incoming: 16,
            max_accept_attempts: 64,
            max_established_sessions: 64,
            keep_alive: None,
            admission: AdmissionLimits::default(),
        }
    }
}

impl TransportConfig {
    /// Reject nonsensical settings.
    pub fn validate(&self) -> Result<(), TransportError> {
        self.limits.validate()?;
        self.admission.validate()?;
        if self.idle_timeout.is_zero()
            || self.handshake_timeout.is_zero()
            || self.connect_timeout.is_zero()
            || self.max_concurrent_bidi_streams == 0
            || self.max_pending_incoming == 0
            || self.max_accept_attempts == 0
            || self.max_established_sessions == 0
        {
            return Err(TransportError::BadConfig);
        }
        Ok(())
    }

    fn quinn_transport(&self) -> Result<quinn::TransportConfig, TransportError> {
        let mut transport = quinn::TransportConfig::default();
        let idle = quinn::IdleTimeout::try_from(self.idle_timeout)
            .map_err(|_| TransportError::BadConfig)?;
        transport.max_idle_timeout(Some(idle));
        transport.max_concurrent_bidi_streams(self.max_concurrent_bidi_streams.into());
        transport.keep_alive_interval(self.keep_alive);
        Ok(transport)
    }
}

/// Admission limits for incoming connection attempts.
///
/// These budgets are charged before the VecSpear handshake, so "peer" means
/// the source IP address: that is all an unauthenticated QUIC connection
/// reveals. After `Hello` the device id is known, but it is used for identity
/// checking, not for these budgets. The limits bound work; they do not
/// authenticate anyone.
#[derive(Debug, Clone)]
pub struct AdmissionLimits {
    /// Window over which attempts are counted, and TTL of a peer entry.
    pub window: Duration,
    /// Maximum admitted attempts per source IP within one window.
    pub max_attempts_per_peer: u32,
    /// Maximum admitted attempts across all source IPs within one window.
    pub max_attempts_per_node: u32,
    /// Fixed capacity of the per-peer table.
    pub max_tracked_peers: usize,
}

impl Default for AdmissionLimits {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(10),
            max_attempts_per_peer: 32,
            max_attempts_per_node: 256,
            max_tracked_peers: 256,
        }
    }
}

impl AdmissionLimits {
    fn validate(&self) -> Result<(), TransportError> {
        if self.window.is_zero()
            || self.max_attempts_per_peer == 0
            || self.max_attempts_per_node == 0
            || self.max_tracked_peers == 0
        {
            return Err(TransportError::BadConfig);
        }
        Ok(())
    }
}

/// One fixed-window attempt counter.
#[derive(Debug, Clone, Copy)]
struct AttemptWindow {
    started: Instant,
    attempts: u32,
}

impl AttemptWindow {
    fn new(now: Instant) -> Self {
        Self {
            started: now,
            attempts: 0,
        }
    }

    fn expired(&self, now: Instant, window: Duration) -> bool {
        now.saturating_duration_since(self.started) >= window
    }

    fn reset_if_expired(&mut self, now: Instant, window: Duration) {
        if self.expired(now, window) {
            *self = Self::new(now);
        }
    }

    /// Count one attempt, returning whether it is within `max`.
    fn charge(&mut self, now: Instant, window: Duration, max: u32) -> bool {
        self.reset_if_expired(now, window);
        if self.attempts >= max {
            return false;
        }
        self.attempts = self.attempts.saturating_add(1);
        true
    }
}

/// Bounded per-node and per-source-IP attempt accounting.
#[derive(Debug, Default)]
struct AdmissionState {
    node: Option<AttemptWindow>,
    peers: HashMap<IpAddr, AttemptWindow>,
}

impl AdmissionState {
    fn admit(&mut self, peer: IpAddr, now: Instant, limits: &AdmissionLimits) -> bool {
        // One peer must not get two budgets by mixing IPv4 and IPv4-mapped IPv6.
        let peer = match peer {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(peer, IpAddr::V4),
            IpAddr::V4(_) => peer,
        };
        let node = self.node.get_or_insert_with(|| AttemptWindow::new(now));
        node.reset_if_expired(now, limits.window);
        if node.attempts >= limits.max_attempts_per_node {
            return false;
        }
        node.attempts = node.attempts.saturating_add(1);

        if !self.peers.contains_key(&peer) {
            if self.peers.len() >= limits.max_tracked_peers {
                self.make_room(now, limits);
            }
            self.peers.insert(peer, AttemptWindow::new(now));
        }
        let window = self
            .peers
            .get_mut(&peer)
            .expect("peer entry was just inserted");
        window.charge(now, limits.window, limits.max_attempts_per_peer)
    }

    /// Evict expired entries, then the oldest entry if the table is still full.
    fn make_room(&mut self, now: Instant, limits: &AdmissionLimits) {
        self.peers
            .retain(|_, window| !window.expired(now, limits.window));
        if self.peers.len() < limits.max_tracked_peers {
            return;
        }
        if let Some(oldest) = self
            .peers
            .iter()
            .min_by_key(|(_, window)| window.started)
            .map(|(peer, _)| *peer)
        {
            self.peers.remove(&oldest);
        }
    }

    #[cfg(test)]
    fn tracked_peers(&self) -> usize {
        self.peers.len()
    }
}

/// Thread-safe admission gate for incoming connection attempts.
#[derive(Debug)]
struct Admission {
    limits: AdmissionLimits,
    state: Mutex<AdmissionState>,
}

impl Admission {
    fn new(limits: AdmissionLimits) -> Self {
        Self {
            limits,
            state: Mutex::new(AdmissionState::default()),
        }
    }

    /// Charge one incoming attempt. `false` means the attempt is over budget.
    fn admit(&self, peer: IpAddr, now: Instant) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.admit(peer, now, &self.limits)
    }
}

/// Receive buffer reserved per buffered incoming QUIC handshake.
///
/// A QUIC Initial is about 1.2 KiB; 64 KiB leaves room for retransmits and
/// early data before the application accepts the connection.
const INCOMING_BUFFER_SIZE: u64 = 64 * 1024;

/// A QUIC endpoint bound to a caller-owned UDP socket.
pub struct QuicTransport {
    endpoint: Endpoint,
    /// Device identity used to authenticate peers.
    ///
    /// A trait object so a hardware-backed signer can keep its private key
    /// outside this process. It is never printed: `Debug` shows only the
    /// derived device id.
    signer: Arc<dyn DeviceSigner>,
    config: TransportConfig,
    admission: Admission,
    /// Capacity for authenticated sessions; a permit lives in each
    /// [`PeerConnection`] until it is dropped or closed.
    sessions: Arc<Semaphore>,
    /// Optional shared revocation state for new and live sessions.
    revocation: Option<Arc<RevocationRegistry>>,
    _tls: tls::TlsIdentity,
}

impl std::fmt::Debug for QuicTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QuicTransport")
            .field("local_addr", &self.local_addr().ok())
            .field("device_id", &self.signer.public_key().device_id())
            .finish_non_exhaustive()
    }
}

impl QuicTransport {
    /// Build an endpoint on `socket` from a software device key.
    ///
    /// The socket is consumed. Callers that punch a hole must do so on the
    /// same socket beforehand.
    pub fn new(
        socket: std::net::UdpSocket,
        identity: DeviceKey,
        config: TransportConfig,
    ) -> Result<Self, TransportError> {
        Self::new_with_signer(socket, Arc::new(identity), config)
    }

    /// Build an endpoint on `socket` with any [`DeviceSigner`].
    ///
    /// Use this for hardware-backed signers that cannot export their private
    /// key. [`QuicTransport::new`] is the software-key shorthand. The socket is
    /// consumed; punch a hole on it beforehand if needed.
    pub fn new_with_signer(
        socket: std::net::UdpSocket,
        signer: Arc<dyn DeviceSigner>,
        config: TransportConfig,
    ) -> Result<Self, TransportError> {
        config.validate()?;
        let tls_identity = tls::generate_identity()?;
        let quinn_transport = Arc::new(config.quinn_transport()?);

        let mut server_config = tls::server_config(&tls_identity)?;
        // Bound how much unauthenticated state the endpoint buffers before
        // the application accepts a connection (quinn-proto defaults are
        // 65536 pending handshakes, 10 MiB each and 100 MiB total).
        server_config
            .max_incoming(config.max_pending_incoming)
            .incoming_buffer_size(INCOMING_BUFFER_SIZE)
            .incoming_buffer_size_total(
                INCOMING_BUFFER_SIZE.saturating_mul(config.max_pending_incoming as u64),
            );
        server_config.transport_config(quinn_transport.clone());
        let mut client_config = tls::client_config()?;
        client_config.transport_config(quinn_transport);

        let mut endpoint = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config),
            socket,
            Arc::new(TokioRuntime),
        )
        .map_err(TransportError::Endpoint)?;
        endpoint.set_default_client_config(client_config);

        Ok(Self {
            endpoint,
            signer,
            admission: Admission::new(config.admission.clone()),
            sessions: Arc::new(Semaphore::new(config.max_established_sessions)),
            revocation: None,
            config,
            _tls: tls_identity,
        })
    }

    /// Attach a shared revocation registry to this transport.
    ///
    /// New [`QuicTransport::connect`] and [`QuicTransport::accept`] calls
    /// reject revoked device ids, and every established [`PeerConnection`]
    /// checks the registry before sending or receiving. Attach the same
    /// registry to the sessions that must be terminated together.
    #[must_use]
    pub fn with_revocation(mut self, registry: Arc<RevocationRegistry>) -> Self {
        self.revocation = Some(registry);
        self
    }

    /// Reject `device_id` when the attached registry has revoked it.
    fn reject_revoked(&self, device_id: DeviceId) -> Result<(), TransportError> {
        if self
            .revocation
            .as_ref()
            .is_some_and(|registry| registry.is_revoked(device_id))
        {
            return Err(TransportError::PeerRevoked { device_id });
        }
        Ok(())
    }

    /// Address the underlying socket is bound to.
    pub fn local_addr(&self) -> Result<SocketAddr, TransportError> {
        self.endpoint.local_addr().map_err(TransportError::Endpoint)
    }

    /// The local device identifier, derived from the signer's public key.
    pub fn device_id(&self) -> DeviceId {
        self.signer.public_key().device_id()
    }

    /// Dial a direct QUIC connection to `addr`.
    ///
    /// QUIC establishment is bounded by [`TransportConfig::connect_timeout`]
    /// and the following identity exchange by
    /// [`TransportConfig::handshake_timeout`].
    ///
    /// Dropping the returned future abandons the wait but does not abort the
    /// QUIC attempt itself: the connection is reclaimed by the idle timeout,
    /// or immediately when the endpoint is closed. [`QuicTransport::close`]
    /// therefore tears down every in-flight attempt.
    pub async fn connect(
        &self,
        addr: SocketAddr,
        expected: DeviceId,
    ) -> Result<PeerConnection, TransportError> {
        self.reject_revoked(expected)?;
        let started = Instant::now();
        let connecting = self
            .endpoint
            .connect(addr, tls::SERVER_NAME)
            .map_err(TransportError::Connect)?;
        let connection = timeout(self.config.connect_timeout, connecting)
            .await
            .map_err(|_| TransportError::ConnectTimeout)?
            .map_err(TransportError::Connection)?;
        let quic = started.elapsed();
        self.establish(connection, expected, quic, self.config.handshake_timeout)
            .await
    }

    /// Accept one direct QUIC connection from `expected`.
    ///
    /// The whole call is bounded by [`TransportConfig::connect_timeout`],
    /// measured from entry: waiting for an incoming connection, the QUIC
    /// handshake and the identity exchange are all inside that budget. The
    /// identity exchange is additionally capped by
    /// [`TransportConfig::handshake_timeout`].
    ///
    /// Connections that complete QUIC but fail VecSpear authentication are
    /// closed and skipped until the deadline: a malformed or unrelated peer
    /// must not deny the legitimate accept. Only local or fatal conditions
    /// (endpoint closed, exhausted attempt budget, expired deadline, reached
    /// session cap) end the call.
    ///
    /// Dropping the returned future refuses an incoming connection that was
    /// not yet accepted. A connection already in the QUIC handshake may
    /// continue in the endpoint until it completes, times out or the endpoint
    /// closes.
    pub async fn accept(&self, expected: DeviceId) -> Result<PeerConnection, TransportError> {
        self.reject_revoked(expected)?;
        let started = Instant::now();
        let deadline = started + self.config.connect_timeout;
        let mut attempts = 0u32;
        loop {
            if attempts >= self.config.max_accept_attempts {
                return Err(TransportError::ConnectionAttemptLimit {
                    limit: self.config.max_accept_attempts,
                });
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(TransportError::ConnectTimeout);
            }
            let incoming = match timeout(remaining, self.endpoint.accept()).await {
                Err(_) => return Err(TransportError::ConnectTimeout),
                Ok(None) => return Err(TransportError::EndpointClosed),
                Ok(Some(incoming)) => incoming,
            };
            attempts = attempts.saturating_add(1);
            if !self
                .admission
                .admit(incoming.remote_address().ip(), Instant::now())
            {
                // Over budget: reject before accepting the QUIC handshake.
                incoming.refuse();
                continue;
            }
            let connecting = match incoming.accept() {
                Ok(connecting) => connecting,
                // The peer vanished between Initial and accept; keep waiting.
                Err(_) => continue,
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            let connection = match timeout(remaining, connecting).await {
                Err(_) => return Err(TransportError::ConnectTimeout),
                Ok(Err(_)) => continue,
                Ok(Ok(connection)) => connection,
            };
            // Do not let the VecSpear exchange outlive the accept deadline.
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                connection.close(0u32.into(), b"accept deadline");
                return Err(TransportError::ConnectTimeout);
            }
            let auth_timeout = remaining.min(self.config.handshake_timeout);
            match self
                .establish(connection, expected, started.elapsed(), auth_timeout)
                .await
            {
                Ok(peer) => return Ok(peer),
                // Remote-induced handshake failure (malformed frames, bad
                // signature, wrong identity, stream closed): the connection
                // is already closed, so keep waiting within the remaining
                // deadline and attempt budget.
                Err(TransportError::Session(_)) => continue,
                // Local or fatal: endpoint closed, deadline, cap, config.
                Err(err) => return Err(err),
            }
        }
    }

    async fn establish(
        &self,
        connection: quinn::Connection,
        expected: DeviceId,
        quic: Duration,
        auth_timeout: Duration,
    ) -> Result<PeerConnection, TransportError> {
        let local_addr = self
            .endpoint
            .local_addr()
            .map_err(TransportError::Endpoint)?;
        let remote_addr = connection.remote_address();
        let auth_started = Instant::now();
        let outcome = match timeout(
            auth_timeout,
            authenticate(
                &connection,
                self.signer.as_ref(),
                expected,
                &self.config.limits,
            ),
        )
        .await
        {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(err)) => {
                // Covers a signer failure too: the connection is closed and
                // no fallback key is tried.
                connection.close(0u32.into(), b"authentication failed");
                return Err(match err {
                    // A local signer failure is fatal, not remote-induced:
                    // `accept` must surface it instead of retrying.
                    SessionError::Signer(err) => TransportError::Signer(err),
                    other => other.into(),
                });
            }
            Err(_) => {
                connection.close(0u32.into(), b"authentication timeout");
                return Err(TransportError::HandshakeTimeout);
            }
        };
        let auth = auth_started.elapsed();

        // Revocation may race the handshake: check again before the session is
        // handed out, and close it with the typed revocation code if it lost.
        if let Some(registry) = &self.revocation {
            let device_id = outcome.peer_public_key.device_id();
            if registry.is_revoked(device_id) {
                connection.close(
                    crate::session::REVOCATION_CLOSE_CODE.into(),
                    crate::session::REVOCATION_CLOSE_REASON.as_bytes(),
                );
                return Err(TransportError::PeerRevoked { device_id });
            }
        }

        // The session cap is charged only after authentication, so an
        // unauthenticated peer cannot consume established-session capacity.
        let permit = match self.sessions.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                connection.close(0u32.into(), b"connection limit");
                return Err(TransportError::ConnectionLimit {
                    limit: self.config.max_established_sessions,
                });
            }
        };

        Ok(PeerConnection::new(
            connection,
            outcome,
            permit,
            PeerPath {
                local: local_addr,
                remote: remote_addr,
                endpoint: self.endpoint.clone(),
            },
            self.config.limits,
            TransportTimings { quic, auth },
        )
        .with_revocation(self.revocation.clone()))
    }

    /// Close the endpoint, stopping all connections and in-flight attempts.
    pub fn close(&self) {
        self.endpoint.close(0u32.into(), b"shutdown");
    }

    /// Wait until all connections have finished.
    ///
    /// Waits indefinitely while a connection is alive; bound it with a
    /// timeout when peers may be unresponsive.
    pub async fn wait_idle(&self) {
        self.endpoint.wait_idle().await;
    }
}

/// Transport establishment failures.
///
/// Session-phase failures are reported as [`TransportError::Session`] with a
/// [`SessionError`] inside. The flat variants that mirror `SessionError`
/// (`PeerMismatch`, `SelfConnection`, `ProtocolViolation`, `Identity`,
/// `Codec`, `StreamClosed`, `Exporter`, `Write`, `Read`) are retained for
/// compatibility and are not produced by the current implementation; match on
/// `Session(..)` for new code.
#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    /// Invalid configuration.
    #[error(
        "invalid transport configuration (timeouts, stream and attempt limits, admission window and capacity must be non-zero)"
    )]
    BadConfig,
    /// Frame limits were invalid.
    #[error(transparent)]
    Limits(#[from] vecspear_core::LimitError),
    /// TLS setup failed.
    #[error(transparent)]
    Tls(#[from] TlsError),
    /// Endpoint creation or address lookup failed.
    #[error("quic endpoint error: {0}")]
    Endpoint(#[from] std::io::Error),
    /// Outgoing connection could not be initiated.
    #[error("quic connect error: {0}")]
    Connect(#[from] quinn::ConnectError),
    /// QUIC connection failed.
    #[error("quic connection error: {0}")]
    Connection(#[from] quinn::ConnectionError),
    /// QUIC connection establishment timed out.
    #[error("quic connect timed out (see TransportConfig::connect_timeout)")]
    ConnectTimeout,
    /// One accept call examined the configured number of connections.
    #[error("connection attempt limit {limit} reached while accepting")]
    ConnectionAttemptLimit {
        /// Configured limit.
        limit: u32,
    },
    /// The authenticated-session cap is already in use.
    #[error(
        "established session limit {limit} reached (see TransportConfig::max_established_sessions)"
    )]
    ConnectionLimit {
        /// Configured cap.
        limit: usize,
    },
    /// The expected peer device id is revoked.
    #[error("peer {device_id} is revoked")]
    PeerRevoked {
        /// Revoked device id.
        device_id: DeviceId,
    },
    /// VecSpear authentication timed out.
    #[error("vecspear handshake timed out (see TransportConfig::handshake_timeout)")]
    HandshakeTimeout,
    /// Endpoint was closed while accepting.
    #[error("quic endpoint closed")]
    EndpointClosed,
    /// Exporter keying material unavailable.
    #[error("tls exporter unavailable: {0}")]
    Exporter(String),
    /// Peer key differed from the expected identity.
    #[error("peer identity mismatch: expected {expected}, got {actual}")]
    PeerMismatch {
        /// Expected device.
        expected: DeviceId,
        /// Actual device.
        actual: DeviceId,
    },
    /// A peer tried to connect to itself.
    #[error("peer is this device")]
    SelfConnection,
    /// Peer violated the handshake protocol.
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),
    /// Peer key material was invalid.
    #[error(transparent)]
    Identity(#[from] vecspear_identity::IdParseError),
    /// Frame codec failed during the handshake.
    #[error(transparent)]
    Codec(#[from] vecspear_protocol::CodecError),
    /// Stream closed during the handshake.
    #[error("stream closed during handshake")]
    StreamClosed,
    /// Stream write failed.
    #[error("stream write failed: {0}")]
    Write(#[from] quinn::WriteError),
    /// Stream read failed.
    #[error("stream read failed: {0}")]
    Read(#[from] quinn::ReadError),
    /// The local device signer failed during authentication.
    ///
    /// The wrapped [`SignerError`] carries a non-secret backend label only.
    /// This is a local failure: `accept` surfaces it instead of retrying.
    #[error(transparent)]
    Signer(#[from] SignerError),
    /// Session setup failed.
    #[error(transparent)]
    Session(#[from] SessionError),
}

#[cfg(test)]
mod tests {
    use super::*;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    fn limits(window: Duration, per_peer: u32, per_node: u32, capacity: usize) -> AdmissionLimits {
        AdmissionLimits {
            window,
            max_attempts_per_peer: per_peer,
            max_attempts_per_node: per_node,
            max_tracked_peers: capacity,
        }
    }

    #[test]
    fn peer_budget_expires_after_window() {
        let limits = limits(Duration::from_secs(10), 2, 100, 8);
        let mut state = AdmissionState::default();
        let t0 = Instant::now();

        assert!(state.admit(PEER, t0, &limits));
        assert!(state.admit(PEER, t0, &limits));
        assert!(!state.admit(PEER, t0, &limits));
        assert!(state.admit(PEER, t0 + Duration::from_secs(10), &limits));
    }

    #[test]
    fn ipv4_mapped_address_shares_the_peer_budget() {
        let limits = limits(Duration::from_secs(10), 2, 100, 8);
        let mut state = AdmissionState::default();
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        let t0 = Instant::now();

        assert!(state.admit(PEER, t0, &limits));
        assert!(state.admit(mapped, t0, &limits));
        assert!(!state.admit(PEER, t0, &limits));
    }

    #[test]
    fn node_budget_bounds_all_peers() {
        let limits = limits(Duration::from_secs(10), 100, 2, 8);
        let mut state = AdmissionState::default();
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        let t0 = Instant::now();

        assert!(state.admit(PEER, t0, &limits));
        assert!(state.admit(other, t0, &limits));
        assert!(!state.admit(PEER, t0, &limits));
        assert!(state.admit(PEER, t0 + Duration::from_secs(10), &limits));
    }

    #[test]
    fn peer_table_is_capacity_bounded_and_evicts_expired() {
        let limits = limits(Duration::from_secs(10), 1, 100, 2);
        let mut state = AdmissionState::default();
        let t0 = Instant::now();

        for i in 1..=3u8 {
            let peer: IpAddr = format!("127.0.0.{i}").parse().unwrap();
            assert!(state.admit(peer, t0, &limits));
        }
        assert_eq!(state.tracked_peers(), 2, "capacity must bound the table");

        // All old entries expire; a new peer replaces them without growing.
        let later = t0 + Duration::from_secs(11);
        let fresh: IpAddr = "127.0.0.9".parse().unwrap();
        assert!(state.admit(fresh, later, &limits));
        assert!(state.tracked_peers() <= 2);
    }

    #[test]
    fn peer_refusal_still_charges_the_node_budget() {
        // Pins the documented accounting: every examined Incoming counts, so a
        // peer that is over its own budget keeps draining the node window.
        let limits = limits(Duration::from_secs(10), 1, 2, 8);
        let mut state = AdmissionState::default();
        let t0 = Instant::now();
        assert!(state.admit(PEER, t0, &limits));
        assert!(!state.admit(PEER, t0, &limits), "peer budget is spent");
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        assert!(
            !state.admit(other, t0, &limits),
            "node budget was spent by the refused peer attempt"
        );
    }

    #[test]
    fn capacity_eviction_resets_the_oldest_peers_budget() {
        // Pins the documented churn trade-off: at capacity the oldest entry is
        // evicted, so that peer starts a fresh window. Only the node budget
        // bounds the total.
        let limits = limits(Duration::from_secs(10), 1, 100, 1);
        let mut state = AdmissionState::default();
        let t0 = Instant::now();
        let other: IpAddr = "127.0.0.2".parse().unwrap();
        assert!(state.admit(PEER, t0, &limits));
        assert!(state.admit(other, t0, &limits));
        assert!(
            state.admit(PEER, t0, &limits),
            "evicted peer got a fresh window"
        );
        assert_eq!(state.tracked_peers(), 1);
    }
}

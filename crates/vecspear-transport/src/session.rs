//! Authenticated peer sessions over direct QUIC connections.

use std::collections::{BTreeSet, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::BytesMut;
use quinn::{Connection, RecvStream, SendStream, Side};
use rand::RngCore;
use sha2::{Digest, Sha256};
use std::time::Duration;
use tokio::sync::OwnedSemaphorePermit;
use vecspear_core::{Limits, PROTOCOL_NAME};
use vecspear_identity::signer::{DeviceSigner, SignerError};
use vecspear_identity::{DeviceId, DevicePublicKey};
use vecspear_protocol::{
    decode, encode, identity_transcript, Auth, CodecError, Frame, Hello, Message,
    IDENTITY_EXPORTER_CONTEXT, IDENTITY_EXPORTER_LABEL, MAX_CLOSE_REASON,
};

/// Read side of a framed stream that retains undecoded bytes between frames.
pub(crate) struct FrameReader {
    buf: BytesMut,
    limits: Limits,
}

impl FrameReader {
    pub(crate) fn new(limits: Limits) -> Self {
        Self {
            buf: BytesMut::new(),
            limits,
        }
    }

    pub(crate) async fn read(&mut self, recv: &mut RecvStream) -> Result<Frame, SessionError> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(frame) = decode(&mut self.buf, &self.limits)? {
                return Ok(frame);
            }
            match recv.read(&mut chunk).await? {
                Some(0) => continue,
                Some(n) => self.buf.extend_from_slice(&chunk[..n]),
                None => return Err(SessionError::StreamClosed),
            }
        }
    }
}

pub(crate) async fn write_frame(
    send: &mut SendStream,
    frame: &Frame,
    limits: &Limits,
) -> Result<(), SessionError> {
    let mut buf = BytesMut::new();
    encode(frame, &mut buf, limits)?;
    send.write_all(&buf).await?;
    Ok(())
}

pub(crate) struct AuthOutcome {
    pub send: SendStream,
    pub recv: RecvStream,
    pub reader: FrameReader,
    pub peer_public_key: DevicePublicKey,
    pub session_id: [u8; 16],
}

/// Wall-clock timings of a transport establishment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransportTimings {
    /// Time until the QUIC connection was available.
    pub quic: Duration,
    /// Time spent in the VecSpear authentication exchange.
    pub auth: Duration,
}

/// Snapshot of QUIC counters and current path estimates for one connection.
///
/// The values are aggregates reported by the QUIC stack: no payload bytes,
/// addresses or key material are exposed. Counters grow monotonically for the
/// life of the connection; `rtt`, `cwnd` and `current_mtu` are current
/// estimates. A snapshot is cheap to copy and stays readable after the
/// connection closes, so it can be used for post-mortem accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SessionStats {
    /// Current smoothed round-trip time estimate.
    pub rtt: Duration,
    /// Minimum round-trip time observed, ignoring ack delay.
    pub min_rtt: Duration,
    /// Current congestion window in bytes.
    pub cwnd: u64,
    /// Number of congestion events on the path.
    pub congestion_events: u64,
    /// Packets lost on the path.
    pub lost_packets: u64,
    /// Packets sent on the path.
    pub sent_packets: u64,
    /// Largest UDP payload the path currently supports.
    pub current_mtu: u16,
    /// UDP datagrams sent.
    pub udp_datagrams_sent: u64,
    /// UDP payload bytes sent.
    pub udp_bytes_sent: u64,
    /// UDP datagrams received.
    pub udp_datagrams_received: u64,
    /// UDP payload bytes received.
    pub udp_bytes_received: u64,
}

impl SessionStats {
    fn from_quinn(stats: quinn::ConnectionStats) -> Self {
        Self {
            rtt: stats.path.rtt,
            min_rtt: stats.path.min_rtt,
            cwnd: stats.path.cwnd,
            congestion_events: stats.path.congestion_events,
            lost_packets: stats.path.lost_packets,
            sent_packets: stats.path.sent_packets,
            current_mtu: stats.path.current_mtu,
            udp_datagrams_sent: stats.udp_tx.datagrams,
            udp_bytes_sent: stats.udp_tx.bytes,
            udp_datagrams_received: stats.udp_rx.datagrams,
            udp_bytes_received: stats.udp_rx.bytes,
        }
    }
}

/// Upper bound on peer-supplied close reason text kept in a
/// [`CloseReason::Peer`].
///
/// QUIC close reasons are opaque, peer-controlled bytes and may be as large
/// as a packet. VecSpear keeps only the first 256 bytes, cut on a UTF-8
/// character boundary, so lifecycle inspection stays cheap and bounded.
pub const MAX_CLOSE_REASON_DETAIL: usize = 256;

/// Coarse lifecycle state of a [`PeerConnection`].
///
/// Derived from quinn's stored close reason. Reading it is cheap and
/// non-blocking: no I/O, no task and no queue. Finer detail, including a
/// peer's QUIC code and reason text, is available from
/// [`PeerConnection::close_reason`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionStatus {
    /// The QUIC connection is still open.
    Open,
    /// This process closed the connection, either explicitly or by closing
    /// the endpoint.
    LocallyClosed,
    /// The peer ended the connection with a QUIC close frame.
    ClosedByPeer,
    /// The connection timed out: QUIC idle timeout or handshake timeout.
    ///
    /// A connect-phase timeout surfaces as
    /// [`crate::TransportError::ConnectTimeout`] before a [`PeerConnection`]
    /// exists.
    TimedOut,
    /// QUIC ended the connection on a transport or protocol error, or the
    /// peer reset it without a close frame.
    TransportClosed,
}

impl ConnectionStatus {
    /// Whether the connection is still open (`Open`).
    pub fn is_open(self) -> bool {
        matches!(self, Self::Open)
    }

    /// Whether the connection has ended (every state except `Open`).
    pub fn is_closed(self) -> bool {
        !self.is_open()
    }
}

/// Detail of why a [`PeerConnection`] ended.
///
/// Obtained from [`PeerConnection::close_reason`]. Variants follow quinn's
/// typed close cause; peer text is untrusted and bounded by
/// [`MAX_CLOSE_REASON_DETAIL`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloseReason {
    /// This process closed the QUIC connection.
    ///
    /// quinn does not retain the local close code or reason.
    Local,
    /// The peer ended the connection with a QUIC close frame.
    Peer {
        /// QUIC application or transport error code exactly as received.
        ///
        /// QUIC codes are varints in `0..=2^62-1`. VecSpear's own close codes
        /// are `u16` values and are carried unchanged.
        code: u64,
        /// Peer-supplied reason text: UTF-8 lossy, at most
        /// [`MAX_CLOSE_REASON_DETAIL`] bytes.
        ///
        /// Untrusted: never treat it as a secret or as structured data.
        reason: String,
    },
    /// The connection timed out (QUIC idle timeout or handshake timeout).
    TimedOut,
    /// QUIC ended the connection on a transport or protocol error, or the
    /// peer reset it without a close frame.
    Transport,
}

impl CloseReason {
    fn from_quinn(error: quinn::ConnectionError) -> Self {
        match error {
            quinn::ConnectionError::LocallyClosed => Self::Local,
            quinn::ConnectionError::ApplicationClosed(close) => Self::Peer {
                code: close.error_code.into_inner(),
                reason: bounded_close_detail(&close.reason),
            },
            quinn::ConnectionError::ConnectionClosed(close) => Self::Peer {
                code: u64::from(close.error_code),
                reason: bounded_close_detail(&close.reason),
            },
            quinn::ConnectionError::TimedOut => Self::TimedOut,
            // Version mismatch, transport errors, resets and exhausted CID
            // space carry no application close detail.
            _ => Self::Transport,
        }
    }

    fn status(&self) -> ConnectionStatus {
        match self {
            Self::Local => ConnectionStatus::LocallyClosed,
            Self::Peer { .. } => ConnectionStatus::ClosedByPeer,
            Self::TimedOut => ConnectionStatus::TimedOut,
            Self::Transport => ConnectionStatus::TransportClosed,
        }
    }
}

/// Bound peer close detail to [`MAX_CLOSE_REASON_DETAIL`] bytes on a
/// character boundary, replacing invalid UTF-8.
fn bounded_close_detail(reason: &[u8]) -> String {
    let text = String::from_utf8_lossy(reason);
    let mut out = String::new();
    for ch in text.chars() {
        if out.len() + ch.len_utf8() > MAX_CLOSE_REASON_DETAIL {
            break;
        }
        out.push(ch);
    }
    out
}

/// Default cap on revoked device ids remembered by a
/// [`RevocationRegistry`].
pub const DEFAULT_REVOCATION_CAPACITY: usize = 1024;

/// Application close code used when a session is terminated by revocation.
///
/// Carried unchanged in the QUIC application close frame, so the peer can
/// classify the close from [`CloseReason::Peer`].
pub const REVOCATION_CLOSE_CODE: u16 = 1;

/// Non-secret close reason sent with [`REVOCATION_CLOSE_CODE`].
pub const REVOCATION_CLOSE_REASON: &str = "peer revoked";

/// Cloneable handle that can close one live [`PeerConnection`] from anywhere.
///
/// Obtained from [`PeerConnection::closer`]. It owns a QUIC connection handle,
/// not the framed streams, so it can be stored in a registry or another task
/// while the [`PeerConnection`] keeps sending and receiving.
#[derive(Clone, Debug)]
pub struct ConnectionCloser {
    connection: Connection,
}

impl ConnectionCloser {
    /// Close the connection with an application code and reason.
    ///
    /// The reason is bounded to the protocol's close-reason limit on a
    /// character boundary. Closing an already-closed connection is a no-op.
    pub fn close(&self, code: u16, reason: &str) {
        let reason = bounded_close_reason(reason);
        self.connection.close(code.into(), reason.as_bytes());
    }

    /// Whether the underlying QUIC connection has already closed.
    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }
}

/// A live session as tracked by a [`RevocationRegistry`].
#[derive(Debug)]
struct RegisteredSession {
    local_device_id: DeviceId,
    peer_device_id: DeviceId,
    closer: ConnectionCloser,
}

#[derive(Debug, Default)]
struct RevocationInner {
    revoked: BTreeSet<DeviceId>,
    /// Live sessions by registration id. Bounded by the number of live
    /// sessions because a [`SessionRegistration`] removes its entry on drop.
    sessions: HashMap<u64, RegisteredSession>,
    next_id: u64,
}

fn lock_revocation(inner: &Mutex<RevocationInner>) -> std::sync::MutexGuard<'_, RevocationInner> {
    inner
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Shared, bounded registry of revoked device ids and their live sessions.
///
/// Cheap to clone: every clone shares the same state. It is `Send + Sync` and
/// uses a mutex for interior mutability, so [`RevocationRegistry::revoke`] can
/// be called from any task or thread.
///
/// # Bounds
///
/// The set of remembered device ids is capped at [`RevocationRegistry::capacity`]
/// (see [`RevocationRegistry::with_capacity`]); [`RevocationRegistry::revoke`]
/// returns [`RevocationError::Full`] when a new id does not fit. Session
/// entries are not capped separately: each one is removed when its
/// [`SessionRegistration`] is dropped, so the table is bounded by the number of
/// live sessions.
///
/// # Termination
///
/// [`RevocationRegistry::revoke`] closes every registered session whose local
/// or peer device id matches, using [`REVOCATION_CLOSE_CODE`] and
/// [`REVOCATION_CLOSE_REASON`]. No background task is involved: the close is
/// driven synchronously by the `revoke` call.
#[derive(Debug, Clone)]
pub struct RevocationRegistry {
    inner: Arc<Mutex<RevocationInner>>,
    capacity: usize,
}

impl Default for RevocationRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationRegistry {
    /// Registry remembering up to [`DEFAULT_REVOCATION_CAPACITY`] device ids.
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_REVOCATION_CAPACITY)
    }

    /// Registry remembering at most `max_revoked` device ids.
    ///
    /// A capacity of zero is allowed but makes every new revocation fail with
    /// [`RevocationError::Full`]; live matching sessions are still closed.
    pub fn with_capacity(max_revoked: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RevocationInner::default())),
            capacity: max_revoked,
        }
    }

    /// Maximum number of remembered revoked device ids.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Whether `device_id` is currently remembered as revoked.
    pub fn is_revoked(&self, device_id: DeviceId) -> bool {
        lock_revocation(&self.inner).revoked.contains(&device_id)
    }

    /// Number of remembered revoked device ids (at most [`Self::capacity`]).
    pub fn revoked_len(&self) -> usize {
        lock_revocation(&self.inner).revoked.len()
    }

    /// Number of currently registered live sessions.
    pub fn session_count(&self) -> usize {
        lock_revocation(&self.inner).sessions.len()
    }

    /// Mark `device_id` revoked and close every matching live session.
    ///
    /// A session matches when either its local or its peer device id is
    /// `device_id`, so revoking one device also ends sessions where it is the
    /// local identity. Matching sessions are closed with
    /// [`REVOCATION_CLOSE_CODE`] even when the registry is full and the id
    /// cannot be remembered; in that case [`RevocationError::Full`] is
    /// returned and future sessions are *not* rejected, so callers must treat
    /// the error as fatal for their revocation workflow.
    pub fn revoke(&self, device_id: DeviceId) -> Result<(), RevocationError> {
        let (closers, full) = {
            let mut inner = lock_revocation(&self.inner);
            let mut full = false;
            if !inner.revoked.contains(&device_id) {
                if inner.revoked.len() < self.capacity {
                    inner.revoked.insert(device_id);
                } else {
                    full = true;
                }
            }
            let matching: Vec<u64> = inner
                .sessions
                .iter()
                .filter(|(_, session)| {
                    session.local_device_id == device_id || session.peer_device_id == device_id
                })
                .map(|(id, _)| *id)
                .collect();
            let closers: Vec<ConnectionCloser> = matching
                .into_iter()
                .filter_map(|id| inner.sessions.remove(&id))
                .map(|session| session.closer)
                .collect();
            (closers, full)
        };
        for closer in closers {
            closer.close(REVOCATION_CLOSE_CODE, REVOCATION_CLOSE_REASON);
        }
        if full {
            return Err(RevocationError::Full {
                capacity: self.capacity,
            });
        }
        Ok(())
    }

    /// Track one live session until the returned guard is dropped.
    ///
    /// If `device_id` (local or peer) is already revoked, the closer is closed
    /// immediately and the guard is still returned so the caller can drop it
    /// normally.
    pub fn register(
        &self,
        local_device_id: DeviceId,
        peer_device_id: DeviceId,
        closer: ConnectionCloser,
    ) -> SessionRegistration {
        let (id, revoked) = {
            let mut inner = lock_revocation(&self.inner);
            let id = inner.next_id;
            inner.next_id = inner.next_id.wrapping_add(1);
            let revoked =
                inner.revoked.contains(&local_device_id) || inner.revoked.contains(&peer_device_id);
            inner.sessions.insert(
                id,
                RegisteredSession {
                    local_device_id,
                    peer_device_id,
                    closer: closer.clone(),
                },
            );
            (id, revoked)
        };
        if revoked {
            closer.close(REVOCATION_CLOSE_CODE, REVOCATION_CLOSE_REASON);
        }
        SessionRegistration {
            inner: Arc::clone(&self.inner),
            id,
        }
    }
}

/// RAII registration of one live session in a [`RevocationRegistry`].
///
/// Dropping it removes the session from the registry; a revocation may also
/// have removed it already, in which case dropping is a no-op.
#[derive(Debug)]
pub struct SessionRegistration {
    inner: Arc<Mutex<RevocationInner>>,
    id: u64,
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        lock_revocation(&self.inner).sessions.remove(&self.id);
    }
}

/// Failures of a [`RevocationRegistry`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RevocationError {
    /// The registry already remembers the configured number of revoked ids.
    #[error("revocation registry is full ({capacity} device ids)")]
    Full {
        /// Configured capacity.
        capacity: usize,
    },
}

/// Derive a symmetric, per-connection session identifier from the TLS
/// exporter secret and both device ids.
///
/// Both peers compute the same value; it is not secret (it is a hash of
/// secret-derived material) and is safe to log for correlation.
pub(crate) fn derive_session_id(exporter: &[u8; 32], a: DeviceId, b: DeviceId) -> [u8; 16] {
    let mut hasher = Sha256::new();
    hasher.update(b"VecSpear session id v1");
    hasher.update(exporter);
    let (first, second) = if a <= b { (a, b) } else { (b, a) };
    hasher.update(first.as_bytes());
    hasher.update(second.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

/// Perform the VecSpear identity handshake on a fresh QUIC connection.
///
/// Both peers prove possession of their Ed25519 key over a transcript that
/// includes the QUIC exporter secret, both nonces and both device ids in role
/// order. A man-in-the-middle that terminates QUIC on each side cannot make
/// the transcripts match.
///
/// `signer` owns the private key: it may be software-backed or a hardware
/// backend that never exports it. A signing failure is returned as
/// [`SessionError::Signer`] and the caller must close the connection.
pub(crate) async fn authenticate(
    connection: &Connection,
    signer: &dyn DeviceSigner,
    expected: DeviceId,
    limits: &Limits,
) -> Result<AuthOutcome, SessionError> {
    let is_initiator = connection.side() == Side::Client;
    let (mut send, mut recv) = if is_initiator {
        connection.open_bi().await?
    } else {
        connection.accept_bi().await?
    };
    let mut reader = FrameReader::new(*limits);

    let mut nonce = [0u8; 32];
    rand::rng().fill_bytes(&mut nonce);
    let own_public = signer.public_key();
    let own_id = own_public.device_id();
    write_frame(
        &mut send,
        &Frame::Hello(Hello {
            protocol: PROTOCOL_NAME.to_string(),
            device_public_key: own_public,
            nonce,
            features: 0,
        }),
        limits,
    )
    .await?;

    let peer_hello = match reader.read(&mut recv).await? {
        Frame::Hello(hello) => hello,
        other => {
            return Err(SessionError::UnexpectedFrame {
                expected: "Hello",
                got: format!("{:?}", other.kind()),
            })
        }
    };
    let peer_public = peer_hello.device_public_key;
    let peer_id = peer_public.device_id();
    if peer_id == own_id {
        return Err(SessionError::SelfConnection);
    }
    if expected != peer_id {
        return Err(SessionError::PeerMismatch {
            expected,
            actual: peer_id,
        });
    }

    let mut exporter = [0u8; 32];
    connection
        .export_keying_material(
            &mut exporter,
            IDENTITY_EXPORTER_LABEL,
            IDENTITY_EXPORTER_CONTEXT,
        )
        .map_err(|_| SessionError::Exporter("export_keying_material failed".into()))?;

    let (initiator_id, initiator_nonce, responder_id, responder_nonce) = if is_initiator {
        (own_id, nonce, peer_id, peer_hello.nonce)
    } else {
        (peer_id, peer_hello.nonce, own_id, nonce)
    };
    let transcript = identity_transcript(
        &exporter,
        (initiator_id, &initiator_nonce),
        (responder_id, &responder_nonce),
    );
    let session_id = derive_session_id(&exporter, own_id, peer_id);

    // Sign before writing: a backend that is locked or denies the operation
    // must fail the handshake, never fall back to another key.
    let signature = signer.sign(&transcript)?;
    write_frame(
        &mut send,
        &Frame::Auth(Auth {
            device_public_key: own_public,
            signature,
        }),
        limits,
    )
    .await?;

    let peer_auth = match reader.read(&mut recv).await? {
        Frame::Auth(auth) => auth,
        other => {
            return Err(SessionError::UnexpectedFrame {
                expected: "Auth",
                got: format!("{:?}", other.kind()),
            })
        }
    };
    if peer_auth.device_public_key != peer_public {
        return Err(SessionError::ProtocolViolation(
            "auth public key differs from hello public key".into(),
        ));
    }
    peer_public.verify(&transcript, &peer_auth.signature)?;

    Ok(AuthOutcome {
        send,
        recv,
        reader,
        peer_public_key: peer_public,
        session_id,
    })
}

/// An authenticated direct peer connection carrying framed messages.
pub struct PeerConnection {
    connection: Connection,
    send: SendStream,
    recv: RecvStream,
    reader: FrameReader,
    peer_public_key: DevicePublicKey,
    session_id: [u8; 16],
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    limits: Limits,
    timings: TransportTimings,
    /// Optional shared revocation state, checked before every send/receive.
    revocation: Option<Arc<RevocationRegistry>>,
    /// Established-session capacity, released when this session is dropped or
    /// closed.
    _permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for PeerConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnection")
            .field("peer_id", &self.peer_id())
            .field("local_addr", &self.local_addr)
            .field("remote_addr", &self.remote_addr)
            .finish_non_exhaustive()
    }
}

impl PeerConnection {
    pub(crate) fn new(
        connection: Connection,
        outcome: AuthOutcome,
        permit: OwnedSemaphorePermit,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        limits: Limits,
        timings: TransportTimings,
    ) -> Self {
        Self {
            connection,
            send: outcome.send,
            recv: outcome.recv,
            reader: outcome.reader,
            peer_public_key: outcome.peer_public_key,
            session_id: outcome.session_id,
            local_addr,
            remote_addr,
            limits,
            timings,
            revocation: None,
            _permit: permit,
        }
    }

    /// Attach the shared revocation state checked before sends and receives.
    pub(crate) fn with_revocation(mut self, revocation: Option<Arc<RevocationRegistry>>) -> Self {
        self.revocation = revocation;
        self
    }

    /// Authenticated peer device id.
    pub fn peer_id(&self) -> DeviceId {
        self.peer_public_key.device_id()
    }

    /// Authenticated peer public key.
    pub fn peer_public_key(&self) -> DevicePublicKey {
        self.peer_public_key
    }

    /// Local socket address of the QUIC endpoint.
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Peer UDP address as seen by QUIC.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }

    /// Local IP selected for this connection, when the platform reports it.
    pub fn local_ip(&self) -> Option<std::net::IpAddr> {
        self.connection.local_ip()
    }

    /// Stable per-process connection identifier.
    pub fn stable_id(&self) -> usize {
        self.connection.stable_id()
    }

    /// Symmetric per-connection identifier derived from the TLS exporter.
    ///
    /// Both peers of one connection report the same value; two connections
    /// report different values.
    pub fn session_id(&self) -> [u8; 16] {
        self.session_id
    }

    /// A cloneable handle that can close this connection from elsewhere.
    ///
    /// Useful to register the session with a [`RevocationRegistry`] or to
    /// terminate it from another task without owning the streams.
    pub fn closer(&self) -> ConnectionCloser {
        ConnectionCloser {
            connection: self.connection.clone(),
        }
    }

    /// Fail with [`SessionError::Revoked`] when the peer has been revoked.
    fn check_revoked(&self) -> Result<(), SessionError> {
        if let Some(registry) = &self.revocation {
            let device_id = self.peer_id();
            if registry.is_revoked(device_id) {
                return Err(SessionError::Revoked { device_id });
            }
        }
        Ok(())
    }

    /// Wall-clock timings measured while establishing this connection.
    pub fn timings(&self) -> TransportTimings {
        self.timings
    }

    /// Snapshot of QUIC counters and current path estimates.
    ///
    /// Aggregate values only: no payload bytes, addresses or key material.
    /// See [`SessionStats`].
    pub fn stats(&self) -> SessionStats {
        SessionStats::from_quinn(self.connection.stats())
    }

    /// Whether the QUIC connection has closed for any reason.
    ///
    /// Use [`PeerConnection::wait_closed`] to wait for the transition.
    pub fn is_closed(&self) -> bool {
        self.connection.close_reason().is_some()
    }

    /// Current lifecycle state of the QUIC connection.
    ///
    /// Cheap and non-blocking: it reads quinn's stored close reason, starts
    /// no task and performs no I/O. It stays safe to call after the
    /// connection has closed.
    pub fn status(&self) -> ConnectionStatus {
        self.close_reason()
            .map_or(ConnectionStatus::Open, |reason| reason.status())
    }

    /// Why the QUIC connection ended, with bounded peer detail.
    ///
    /// Returns `None` while the connection is open. A peer reason is
    /// untrusted text truncated to [`MAX_CLOSE_REASON_DETAIL`] bytes; no key
    /// material or application payload is included. Cheap and non-blocking,
    /// and safe to call after close.
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.connection.close_reason().map(CloseReason::from_quinn)
    }

    /// Wait until the QUIC connection closes, from either side.
    ///
    /// Returns immediately when the connection is already closed. It waits
    /// indefinitely otherwise, so bound it with a timeout when the peer may be
    /// unresponsive. Cancel-safe: dropping the future loses no notification,
    /// and a later call resolves immediately once the connection is closed.
    ///
    /// The close cause is intentionally not exposed here; use
    /// [`SessionError`] from a read or write for the typed cause.
    pub async fn wait_closed(&self) {
        let _ = self.connection.closed().await;
    }

    /// Send one frame to the peer.
    ///
    /// Not cancellation-safe: a write cancelled after partial progress can
    /// leave a partial frame on the stream, and the peer's decoder would then
    /// see a corrupt frame. Close the connection after cancelling a send.
    pub async fn send_frame(&mut self, frame: &Frame) -> Result<(), SessionError> {
        self.check_revoked()?;
        write_frame(&mut self.send, frame, &self.limits).await
    }

    /// Receive one frame from the peer.
    ///
    /// Cancellation-safe: bytes already read are retained in the session, so a
    /// later call resumes the same frame.
    pub async fn recv_frame(&mut self) -> Result<Frame, SessionError> {
        self.check_revoked()?;
        self.reader.read(&mut self.recv).await
    }

    /// Convenience: send an application message with a fresh id.
    pub async fn send_message(&mut self, payload: &[u8]) -> Result<[u8; 16], SessionError> {
        let mut id = [0u8; 16];
        rand::rng().fill_bytes(&mut id);
        self.send_frame(&Frame::Message(Message {
            id,
            payload: payload.to_vec(),
        }))
        .await?;
        Ok(id)
    }

    /// Send a close frame (best effort) and close the QUIC connection.
    ///
    /// The reason is truncated to the protocol's byte limit on a character
    /// boundary, so a non-ASCII reason cannot make the close frame fail to
    /// encode. The frame write is bounded; the QUIC teardown always runs even
    /// when the peer is gone or the stream is backpressured, so this method
    /// cannot hang on an unresponsive peer. Consumes the connection.
    pub async fn close(mut self, code: u16, reason: &str) {
        let reason = bounded_close_reason(reason);
        let frame = Frame::Close(vecspear_protocol::Close {
            code,
            reason: reason.clone(),
        });
        let _ = tokio::time::timeout(CLOSE_FRAME_TIMEOUT, self.send_frame(&frame)).await;
        self.connection.close(code.into(), reason.as_bytes());
    }
}

/// Best-effort bound on delivering the application close frame.
///
/// The frame is a few hundred bytes. If the stream cannot buffer it in this
/// time, a graceful close is not possible anyway; the QUIC close still runs.
const CLOSE_FRAME_TIMEOUT: Duration = Duration::from_millis(500);

/// Truncate a close reason to [`MAX_CLOSE_REASON`] bytes on a character
/// boundary.
fn bounded_close_reason(reason: &str) -> String {
    let mut out = String::new();
    for ch in reason.chars() {
        if out.len() + ch.len_utf8() > MAX_CLOSE_REASON {
            break;
        }
        out.push(ch);
    }
    out
}

/// Session-level failures.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Frame codec failed.
    #[error(transparent)]
    Codec(#[from] CodecError),
    /// Stream write failed.
    #[error("stream write failed: {0}")]
    Write(#[from] quinn::WriteError),
    /// Stream read failed.
    #[error("stream read failed: {0}")]
    Read(#[from] quinn::ReadError),
    /// QUIC connection failed.
    #[error("quic connection failed: {0}")]
    Connection(#[from] quinn::ConnectionError),
    /// Stream ended unexpectedly.
    #[error("stream closed")]
    StreamClosed,
    /// Peer key material was invalid or a signature failed.
    #[error(transparent)]
    Identity(#[from] vecspear_identity::IdParseError),
    /// Exporter material unavailable.
    #[error("tls exporter unavailable: {0}")]
    Exporter(String),
    /// The local device signer failed during authentication.
    ///
    /// The wrapped [`SignerError`] carries a non-secret backend label only.
    #[error(transparent)]
    Signer(#[from] SignerError),
    /// Peer identity differed from expectation.
    #[error("peer identity mismatch: expected {expected}, got {actual}")]
    PeerMismatch {
        /// Expected device.
        expected: DeviceId,
        /// Actual device.
        actual: DeviceId,
    },
    /// A peer connected to itself.
    #[error("peer is this device")]
    SelfConnection,
    /// Handshake frame was not the expected one.
    #[error("expected {expected} frame, got {got}")]
    UnexpectedFrame {
        /// Expected frame kind.
        expected: &'static str,
        /// Actual frame kind.
        got: String,
    },
    /// Peer violated handshake rules.
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),
    /// The peer was revoked while the session was live.
    ///
    /// The connection has been (or is being) closed with
    /// [`REVOCATION_CLOSE_CODE`]; no further frames are sent or received.
    #[error("peer {device_id} is revoked")]
    Revoked {
        /// Revoked peer device id.
        device_id: DeviceId,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{QuicTransport, TransportConfig, TransportError};
    use vecspear_identity::DeviceKey;
    use vecspear_protocol::{Ping, Pong};

    fn transport(seed: u8) -> QuicTransport {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        QuicTransport::new(
            socket,
            DeviceKey::from_seed(&[seed; 32]),
            TransportConfig::default(),
        )
        .unwrap()
    }

    #[test]
    fn revocation_types_are_send_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RevocationRegistry>();
        assert_send_sync::<SessionRegistration>();
        assert_send_sync::<ConnectionCloser>();
    }

    #[tokio::test]
    async fn authenticated_bidirectional_session() {
        let a = transport(1);
        let b = transport(2);
        let a_id = a.device_id();
        let b_id = b.device_id();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();

        let (server, client) = tokio::join!(b.accept(a_id), a.connect(b_addr, b_id));
        let mut server = server.unwrap();
        let mut client = client.unwrap();

        assert_eq!(server.peer_id(), a_id);
        assert_eq!(client.peer_id(), b_id);
        assert_eq!(client.remote_addr(), b_addr);
        assert_eq!(server.remote_addr(), a_addr);
        // The QUIC endpoint must be the same socket that was passed in.
        assert_eq!(client.local_addr(), a_addr);
        assert_eq!(server.local_addr(), b_addr);
        assert_eq!(client.session_id(), server.session_id());
        assert!(client.timings().auth > std::time::Duration::ZERO);
        assert!(client.local_addr().ip().is_loopback());

        client.send_message(b"from-a").await.unwrap();
        match server.recv_frame().await.unwrap() {
            Frame::Message(msg) => assert_eq!(msg.payload, b"from-a"),
            other => panic!("unexpected {other:?}"),
        }

        server
            .send_frame(&Frame::Ping(Ping { nonce: 7 }))
            .await
            .unwrap();
        match client.recv_frame().await.unwrap() {
            Frame::Ping(ping) => assert_eq!(ping.nonce, 7),
            other => panic!("unexpected {other:?}"),
        }
        client
            .send_frame(&Frame::Pong(Pong { nonce: 7 }))
            .await
            .unwrap();
        match server.recv_frame().await.unwrap() {
            Frame::Pong(pong) => assert_eq!(pong.nonce, 7),
            other => panic!("unexpected {other:?}"),
        }

        let stats = client.stats();
        assert!(stats.udp_datagrams_sent >= 1, "{stats:?}");
        assert!(stats.udp_datagrams_received >= 1, "{stats:?}");
        assert!(stats.udp_bytes_sent > 0, "{stats:?}");
        assert!(!client.is_closed());

        client.close(0, "done").await;
        tokio::time::timeout(Duration::from_secs(5), server.wait_closed())
            .await
            .expect("server did not observe the peer close");
        assert!(server.is_closed());
        server.close(0, "done").await;
    }

    #[test]
    fn close_reason_is_bounded_on_a_character_boundary() {
        let ascii = "x".repeat(MAX_CLOSE_REASON + 50);
        assert_eq!(bounded_close_reason(&ascii).len(), MAX_CLOSE_REASON);

        let multibyte = "é".repeat(300);
        let bounded = bounded_close_reason(&multibyte);
        assert!(bounded.len() <= MAX_CLOSE_REASON);
        assert!(bounded.is_char_boundary(bounded.len()));
        assert!(multibyte.starts_with(&bounded));

        assert_eq!(bounded_close_reason("short"), "short");
    }

    #[tokio::test]
    async fn session_ids_are_symmetric_and_unique_per_connection() {
        let a = transport(6);
        let b = transport(7);
        let a_id = a.device_id();
        let b_id = b.device_id();
        let b_addr = b.local_addr().unwrap();

        let (server1, client1) = tokio::join!(b.accept(a_id), a.connect(b_addr, b_id));
        let (server1, client1) = (server1.unwrap(), client1.unwrap());
        let first = client1.session_id();
        assert_eq!(first, server1.session_id());
        client1.close(0, "done").await;
        server1.close(0, "done").await;

        let (server2, client2) = tokio::join!(b.accept(a_id), a.connect(b_addr, b_id));
        let (server2, client2) = (server2.unwrap(), client2.unwrap());
        assert_eq!(client2.session_id(), server2.session_id());
        assert_ne!(
            first,
            client2.session_id(),
            "exporter-derived session id must differ between connections"
        );
        client2.close(0, "done").await;
        server2.close(0, "done").await;
    }

    #[tokio::test]
    async fn wrong_expected_identity_rejected() {
        let a = transport(3);
        let b = QuicTransport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            DeviceKey::from_seed(&[4u8; 32]),
            TransportConfig {
                connect_timeout: Duration::from_secs(1),
                ..TransportConfig::default()
            },
        )
        .unwrap();
        let a_id = a.device_id();
        let b_addr = b.local_addr().unwrap();
        let stranger = DeviceKey::from_seed(&[9u8; 32]).device_id();

        let (server, client) = tokio::join!(b.accept(a_id), a.connect(b_addr, stranger));
        assert!(matches!(
            client.unwrap_err(),
            crate::TransportError::Session(SessionError::PeerMismatch { .. })
        ));
        // PeerMismatch is remote-induced: accept closes it and stays bounded
        // by its deadline.
        assert!(matches!(
            server.unwrap_err(),
            crate::TransportError::ConnectTimeout
        ));
    }

    #[tokio::test]
    async fn self_connection_rejected() {
        let a = QuicTransport::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            DeviceKey::from_seed(&[5u8; 32]),
            TransportConfig {
                connect_timeout: Duration::from_secs(1),
                ..TransportConfig::default()
            },
        )
        .unwrap();
        let a_id = a.device_id();
        let addr = a.local_addr().unwrap();
        let (server, client) = tokio::join!(a.accept(a_id), a.connect(addr, a_id));
        // Both sides are the same device. Accept treats that as a
        // remote-induced session failure: it closes the connection and stays
        // bounded by its deadline instead of returning the peer's error.
        assert!(
            matches!(server.unwrap_err(), TransportError::ConnectTimeout),
            "accept must skip the self-connection and time out"
        );
        // The dial side either detects the self-connection locally or loses
        // the connection when the accept side closes it. Either way it fails.
        assert!(client.is_err(), "client unexpectedly succeeded");
    }
}

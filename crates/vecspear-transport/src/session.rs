//! Authenticated peer sessions over direct QUIC connections.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn::{Connection, Endpoint, RecvStream, SendStream, Side};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit};
use tokio::task::JoinHandle;
use vecspear_core::{Limits, DEFAULT_MAX_PAYLOAD_BYTES, PROTOCOL_NAME};
use vecspear_identity::signer::{DeviceSigner, SignerError};
use vecspear_identity::{DeviceId, DevicePublicKey};
use vecspear_protocol::{
    ack_control, decode, encode, identity_transcript, parse_ack_control, Auth, Close, CodecError,
    Frame, Hello, Message, Pong, ACK_CONTROL_PAYLOAD_LEN, IDENTITY_EXPORTER_CONTEXT,
    IDENTITY_EXPORTER_LABEL, MAX_CLOSE_REASON,
};

use crate::path::{PathDiagnostics, PathError, PathEvent, PathManager};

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

/// Socket addresses and endpoint handle bound to one session path.
pub(crate) struct PeerPath {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub endpoint: Endpoint,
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
    /// Endpoint handle used for path rebinding and local-address diagnostics.
    endpoint: Endpoint,
    /// Bounded path state and transition history.
    path: PathManager,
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
        path: PeerPath,
        limits: Limits,
        timings: TransportTimings,
    ) -> Self {
        let PeerPath {
            local,
            remote,
            endpoint,
        } = path;
        let path = PathManager::new(local, remote);
        Self {
            connection,
            send: outcome.send,
            recv: outcome.recv,
            reader: outcome.reader,
            peer_public_key: outcome.peer_public_key,
            session_id: outcome.session_id,
            local_addr: local,
            remote_addr: remote,
            limits,
            timings,
            endpoint,
            path,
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
    ///
    /// Read live from the endpoint, so a successful path rebind is reflected
    /// immediately. Falls back to the address captured at establishment if the
    /// endpoint can no longer report one.
    pub fn local_addr(&self) -> SocketAddr {
        self.endpoint.local_addr().unwrap_or(self.local_addr)
    }

    /// Peer UDP address as seen by QUIC.
    ///
    /// Read live: after a peer migrates (when the server permits it) this is
    /// the peer's current address, not the one captured at establishment.
    pub fn remote_addr(&self) -> SocketAddr {
        self.connection.remote_address()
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

    /// Whether this side initiated the QUIC connection.
    ///
    /// Only the initiator can migrate its address: QUIC does not let a server
    /// change the address the client dialed. The accept side must reconnect.
    pub fn is_initiator(&self) -> bool {
        matches!(self.connection.side(), Side::Client)
    }

    /// Bounded path state and transition history.
    pub fn path_diagnostics(&self) -> PathDiagnostics {
        self.path.diagnostics()
    }

    /// Apply a path event to the bounded state machine.
    ///
    /// Used by the runtime to record network changes and validation results.
    pub fn note_path_event(&mut self, event: PathEvent) -> Result<PathDiagnostics, SessionError> {
        self.path.apply(event)?;
        Ok(self.path.diagnostics())
    }

    /// Re-read the local and peer addresses and record changes.
    ///
    /// This is how an externally detected interface or address change enters
    /// the path state. It never claims the new path is validated.
    pub fn refresh_path(&mut self) -> Result<PathDiagnostics, SessionError> {
        let local = self
            .endpoint
            .local_addr()
            .map_err(SessionError::PathRebind)?;
        if self.path.local() != Some(local) {
            self.path.apply(PathEvent::LocalAddressChanged { local })?;
        }
        let remote = self.connection.remote_address();
        if self.path.remote() != Some(remote) {
            self.path
                .apply(PathEvent::RemoteAddressChanged { remote })?;
        }
        self.local_addr = local;
        self.remote_addr = remote;
        Ok(self.path.diagnostics())
    }

    /// Switch this endpoint to a new UDP socket.
    ///
    /// The socket must be non-blocking and bound already. The endpoint keeps
    /// the old socket only for draining; there is no portable rollback after a
    /// successful rebind. Subsequent QUIC path validation is internal; the
    /// caller must not treat this call as proof that the new path works.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::PathMigrationUnsupported`] on the QUIC server
    /// (accept) side, or [`SessionError::PathRebind`] when the endpoint refuses
    /// the socket. On a rebind error the old socket is retained.
    pub fn rebind_local(
        &mut self,
        socket: std::net::UdpSocket,
    ) -> Result<PathDiagnostics, SessionError> {
        if !self.is_initiator() {
            return Err(SessionError::PathMigrationUnsupported);
        }
        let new_local = socket.local_addr().map_err(SessionError::PathRebind)?;
        self.endpoint
            .rebind(socket)
            .map_err(SessionError::PathRebind)?;
        self.local_addr = self
            .endpoint
            .local_addr()
            .map_err(SessionError::PathRebind)?;
        self.path
            .apply(PathEvent::LocalAddressChanged { local: new_local })?;
        Ok(self.path.diagnostics())
    }

    /// Send one application message with a caller-chosen stable id.
    ///
    /// A stable id lets a receiver deduplicate a resend after a reconnect.
    /// This is not a delivery acknowledgement.
    pub async fn send_message_with_id(
        &mut self,
        id: [u8; 16],
        payload: &[u8],
    ) -> Result<(), SessionError> {
        self.send_frame(&Frame::Message(Message {
            id,
            payload: payload.to_vec(),
        }))
        .await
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
        let frame = Frame::Close(Close {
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
    /// Path migration was requested on the QUIC server (accept) side.
    ///
    /// QUIC does not support a server changing the address the client dialed.
    /// A fresh direct connection is required instead.
    #[error("path migration is not supported on the QUIC server side")]
    PathMigrationUnsupported,
    /// The endpoint refused to switch to the new UDP socket.
    ///
    /// The old socket is retained by the endpoint.
    #[error("path rebind failed: {0}")]
    PathRebind(#[source] std::io::Error),
    /// The path state machine rejected a transition.
    #[error(transparent)]
    Path(#[from] PathError),
}

// ---------------------------------------------------------------------------
// Reliable messaging over one authenticated bidirectional stream
// ---------------------------------------------------------------------------

/// Default bound on queued outbound frames in a messaging session.
pub const DEFAULT_MESSAGING_OUTBOUND_CAPACITY: usize = 32;
/// Default bound on queued inbound messages in a messaging session.
pub const DEFAULT_MESSAGING_INBOUND_CAPACITY: usize = 32;
/// Default bound on outbound messages tracked for acknowledgement.
pub const DEFAULT_MAX_PENDING_ACKS: usize = 256;
/// Default bound on remembered inbound message ids.
pub const DEFAULT_MAX_TRACKED_INBOUND: usize = 256;

/// Tunables for the reliable messaging layer.
///
/// Every queue and table created from this configuration has a fixed
/// capacity; nothing grows past it.
#[derive(Debug, Clone)]
pub struct MessagingConfig {
    /// Maximum application payload accepted by [`MessagingSession::send_message`].
    ///
    /// Must be in `1..=Limits::max_payload_bytes` of the connection. It is
    /// checked before the payload is copied.
    pub max_message_bytes: usize,
    /// Capacity of the outbound command queue.
    pub outbound_capacity: usize,
    /// Capacity of the inbound message queue.
    pub inbound_capacity: usize,
    /// Maximum outbound messages tracked while awaiting acknowledgement.
    pub max_pending_acks: usize,
    /// Maximum inbound message ids remembered for acknowledgement
    /// idempotence. Must be at least [`MessagingConfig::inbound_capacity`].
    pub max_tracked_inbound: usize,
    /// Deadline for a default send or acknowledgement write.
    pub send_timeout: Duration,
    /// Deadline for writing the close frame and closing the connection.
    pub close_timeout: Duration,
}

impl Default for MessagingConfig {
    fn default() -> Self {
        Self {
            max_message_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            outbound_capacity: DEFAULT_MESSAGING_OUTBOUND_CAPACITY,
            inbound_capacity: DEFAULT_MESSAGING_INBOUND_CAPACITY,
            max_pending_acks: DEFAULT_MAX_PENDING_ACKS,
            max_tracked_inbound: DEFAULT_MAX_TRACKED_INBOUND,
            send_timeout: Duration::from_secs(10),
            close_timeout: Duration::from_millis(500),
        }
    }
}

impl MessagingConfig {
    /// Reject settings that cannot work with `limits`.
    ///
    /// `limits` is the connection's protocol limit set
    /// ([`vecspear_core::Limits`]).
    pub fn validate(&self, limits: &Limits) -> Result<(), MessagingError> {
        limits.validate()?;
        if limits.max_payload_bytes < ACK_CONTROL_PAYLOAD_LEN {
            return Err(MessagingError::BadConfig(
                "max_payload_bytes leaves no room for acknowledgement control messages",
            ));
        }
        if self.max_message_bytes == 0 || self.max_message_bytes > limits.max_payload_bytes {
            return Err(MessagingError::BadConfig(
                "max_message_bytes must be in 1..=max_payload_bytes",
            ));
        }
        if self.outbound_capacity == 0 {
            return Err(MessagingError::BadConfig(
                "outbound_capacity must be non-zero",
            ));
        }
        if self.inbound_capacity == 0 {
            return Err(MessagingError::BadConfig(
                "inbound_capacity must be non-zero",
            ));
        }
        if self.max_pending_acks == 0 {
            return Err(MessagingError::BadConfig(
                "max_pending_acks must be non-zero",
            ));
        }
        if self.max_tracked_inbound < self.inbound_capacity {
            return Err(MessagingError::BadConfig(
                "max_tracked_inbound must be at least inbound_capacity",
            ));
        }
        if self.send_timeout.is_zero() || self.close_timeout.is_zero() {
            return Err(MessagingError::BadConfig(
                "send_timeout and close_timeout must be non-zero",
            ));
        }
        Ok(())
    }
}

/// Why a delivery ended without a remote acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotDeliveredReason {
    /// The acknowledgement deadline passed first.
    Timeout,
    /// The session closed (peer close, transport failure or local close).
    SessionClosed,
    /// The frame could not be written to the QUIC stream.
    WriteFailed,
}

/// Exact delivery state of one outbound message.
///
/// The three states are deliberately limited to facts this process can prove:
///
/// - [`DeliveryStatus::SentLocal`]: the complete frame was written to the
///   local QUIC send stream.
/// - [`DeliveryStatus::AcknowledgedRemote`]: the remote *application*
///   explicitly acknowledged the message id.
/// - [`DeliveryStatus::NotDelivered`]: the attempt failed, timed out or the
///   session closed before an acknowledgement.
///
/// There is no `AcceptedRemote` state. QUIC transmission only proves the
/// transport moved bytes; it cannot prove the remote application accepted or
/// processed them. Only an application-level acknowledgement can.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryStatus {
    /// Written to the local QUIC stream, not yet acknowledged.
    SentLocal,
    /// The remote application acknowledged the message id.
    AcknowledgedRemote,
    /// No acknowledgement was received; see the reason.
    NotDelivered(NotDeliveredReason),
}

impl DeliveryStatus {
    /// Whether the remote application acknowledged this message.
    pub fn is_acknowledged(&self) -> bool {
        matches!(self, Self::AcknowledgedRemote)
    }
}

/// Snapshot of one message's delivery state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryReport {
    /// Message id.
    pub id: [u8; 16],
    /// Current or final state.
    pub status: DeliveryStatus,
}

/// Why a messaging session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MessagingCloseReason {
    /// Closed by this side through [`MessagingSession::close`].
    Local {
        /// Application close code.
        code: u16,
        /// Bounded reason text.
        reason: String,
    },
    /// The peer sent a close frame or closed the QUIC connection.
    Peer {
        /// Application close code (saturated to `u16`).
        code: u16,
        /// Bounded reason text.
        reason: String,
    },
    /// The peer or transport violated framing rules.
    ProtocolViolation(String),
    /// The peer was revoked while the session was live.
    Revoked {
        /// Revoked device id.
        device_id: DeviceId,
    },
    /// The QUIC connection ended without an application close.
    Transport,
}

impl std::fmt::Display for MessagingCloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Local { code, reason } => write!(f, "closed locally ({code}): {reason}"),
            Self::Peer { code, reason } => write!(f, "closed by peer ({code}): {reason}"),
            Self::ProtocolViolation(detail) => write!(f, "protocol violation: {detail}"),
            Self::Revoked { device_id } => write!(f, "peer {device_id} revoked"),
            Self::Transport => f.write_str("transport closed"),
        }
    }
}

/// Failures of the reliable messaging layer.
#[derive(Debug, thiserror::Error)]
pub enum MessagingError {
    /// Configured limits were invalid.
    #[error(transparent)]
    Limits(#[from] vecspear_core::LimitError),
    /// Invalid messaging configuration.
    #[error("invalid messaging configuration: {0}")]
    BadConfig(&'static str),
    /// Outbound queue is full; back off and retry.
    #[error("outbound queue is full (capacity {capacity})")]
    QueueFull {
        /// Configured queue capacity.
        capacity: usize,
    },
    /// The pending acknowledgement table is full.
    #[error("pending acknowledgement table is full ({limit} entries)")]
    AckTableFull {
        /// Configured table limit.
        limit: usize,
    },
    /// Payload exceeds the configured message limit.
    #[error("message payload length {len} exceeds limit {limit}")]
    MessageTooLarge {
        /// Actual length.
        len: usize,
        /// Configured limit.
        limit: usize,
    },
    /// The send did not complete before its deadline.
    ///
    /// The frame may still be written later: a timeout is not proof of
    /// non-delivery. Use the carried id to wait for or deduplicate it.
    #[error("send of message {id:?} did not complete before its deadline")]
    SendTimeout {
        /// Message id.
        id: [u8; 16],
    },
    /// The id is not tracked (never received, or already evicted).
    #[error("message id {0:?} is not tracked by this session")]
    UnknownMessageId([u8; 16]),
    /// The session closed.
    #[error("messaging session closed: {0}")]
    Closed(String),
    /// The stream write failed.
    #[error("stream write failed: {0}")]
    WriteFailed(String),
    /// The stream read failed.
    #[error("stream read failed: {0}")]
    ReadFailed(String),
    /// The peer broke the frame protocol.
    #[error("protocol violation: {0}")]
    ProtocolViolation(String),
}

/// Counters of one messaging session. Monotonic for the session's life.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MessagingStats {
    /// Application messages written to the stream.
    pub messages_sent: u64,
    /// Application messages queued for the local application.
    pub messages_received: u64,
    /// Acknowledgement control messages written to the stream.
    pub acks_sent: u64,
    /// Acknowledgement control messages read from the stream.
    pub acks_received: u64,
    /// Acknowledgements for unknown or already-completed ids.
    pub unknown_acks_ignored: u64,
    /// Inbound messages with an id already seen.
    pub duplicate_messages_ignored: u64,
    /// Pings answered with a pong.
    pub pings_answered: u64,
    /// Pongs dropped because the outbound queue was full.
    pub pongs_dropped: u64,
    /// Sends that found the outbound queue full.
    pub outbound_queue_full: u64,
}

#[derive(Debug, Default)]
struct MessagingCounters {
    messages_sent: AtomicU64,
    messages_received: AtomicU64,
    acks_sent: AtomicU64,
    acks_received: AtomicU64,
    unknown_acks_ignored: AtomicU64,
    duplicate_messages_ignored: AtomicU64,
    pings_answered: AtomicU64,
    pongs_dropped: AtomicU64,
    outbound_queue_full: AtomicU64,
}

impl MessagingCounters {
    fn snapshot(&self) -> MessagingStats {
        MessagingStats {
            messages_sent: self.messages_sent.load(Ordering::Relaxed),
            messages_received: self.messages_received.load(Ordering::Relaxed),
            acks_sent: self.acks_sent.load(Ordering::Relaxed),
            acks_received: self.acks_received.load(Ordering::Relaxed),
            unknown_acks_ignored: self.unknown_acks_ignored.load(Ordering::Relaxed),
            duplicate_messages_ignored: self.duplicate_messages_ignored.load(Ordering::Relaxed),
            pings_answered: self.pings_answered.load(Ordering::Relaxed),
            pongs_dropped: self.pongs_dropped.load(Ordering::Relaxed),
            outbound_queue_full: self.outbound_queue_full.load(Ordering::Relaxed),
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AckState {
    Pending,
    Done,
}

struct AckEntry {
    state: AckState,
    status: DeliveryStatus,
    changed: watch::Sender<DeliveryStatus>,
}

/// Bounded table of outbound messages and their acknowledgement state.
struct AckTable {
    entries: HashMap<[u8; 16], AckEntry>,
    order: VecDeque<[u8; 16]>,
    limit: usize,
}

impl AckTable {
    fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            limit,
        }
    }

    fn make_room(&mut self) {
        if self.entries.len() < self.limit {
            return;
        }
        let victim = self.order.iter().find_map(|id| {
            self.entries
                .get(id)
                .filter(|entry| entry.state == AckState::Done)
                .map(|_| *id)
        });
        if let Some(victim) = victim {
            self.entries.remove(&victim);
            self.order.retain(|id| *id != victim);
        }
    }

    fn insert_pending(&mut self, id: [u8; 16]) -> Result<(), MessagingError> {
        if self.entries.contains_key(&id) {
            // A 16-byte collision with a live id: never lose a waiter silently.
            return Err(MessagingError::AckTableFull { limit: self.limit });
        }
        self.make_room();
        if self.entries.len() >= self.limit {
            return Err(MessagingError::AckTableFull { limit: self.limit });
        }
        let (changed, _) = watch::channel(DeliveryStatus::SentLocal);
        self.entries.insert(
            id,
            AckEntry {
                state: AckState::Pending,
                status: DeliveryStatus::SentLocal,
                changed,
            },
        );
        self.order.push_back(id);
        Ok(())
    }

    /// Forget a pending entry that was never written (queue rejection).
    fn remove_pending(&mut self, id: [u8; 16]) {
        if self
            .entries
            .get(&id)
            .is_some_and(|entry| entry.state == AckState::Pending)
        {
            self.entries.remove(&id);
            self.order.retain(|tracked| *tracked != id);
        }
    }

    /// Record an acknowledgement. Returns `false` for duplicate or unknown ids.
    fn complete(&mut self, id: [u8; 16], status: DeliveryStatus) -> bool {
        match self.entries.get_mut(&id) {
            Some(entry) if entry.state == AckState::Pending => {
                entry.state = AckState::Done;
                entry.status = status.clone();
                entry.changed.send_replace(status);
                true
            }
            _ => false,
        }
    }

    /// Mark every pending entry as not delivered.
    fn fail_all(&mut self, reason: NotDeliveredReason) {
        for entry in self.entries.values_mut() {
            if entry.state == AckState::Pending {
                let status = DeliveryStatus::NotDelivered(reason);
                entry.state = AckState::Done;
                entry.status = status.clone();
                entry.changed.send_replace(status);
            }
        }
    }

    fn status(&self, id: [u8; 16]) -> Option<DeliveryStatus> {
        self.entries.get(&id).map(|entry| entry.status.clone())
    }

    fn subscribe(&self, id: [u8; 16]) -> Option<watch::Receiver<DeliveryStatus>> {
        self.entries.get(&id).map(|entry| entry.changed.subscribe())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundState {
    Received,
    Acknowledged,
}

struct InboundTable {
    entries: HashMap<[u8; 16], InboundState>,
    order: VecDeque<[u8; 16]>,
    limit: usize,
}

impl InboundTable {
    fn new(limit: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            limit,
        }
    }

    /// Remember a received id. Returns `false` when it was already known.
    fn record(&mut self, id: [u8; 16]) -> bool {
        if self.entries.contains_key(&id) {
            return false;
        }
        if self.entries.len() >= self.limit {
            let victim = self
                .order
                .iter()
                .find(|tracked| self.entries.get(*tracked) == Some(&InboundState::Acknowledged))
                .copied()
                .or_else(|| self.order.front().copied());
            if let Some(victim) = victim {
                self.entries.remove(&victim);
                self.order.retain(|tracked| *tracked != victim);
            }
        }
        self.entries.insert(id, InboundState::Received);
        self.order.push_back(id);
        true
    }

    /// Mark an id acknowledged. `Ok(true)` means an ack must be sent,
    /// `Ok(false)` means it was already acknowledged (idempotent), and
    /// [`MessagingError::UnknownMessageId`] means it was never received.
    fn acknowledge(&mut self, id: [u8; 16]) -> Result<bool, MessagingError> {
        match self.entries.get_mut(&id) {
            None => Err(MessagingError::UnknownMessageId(id)),
            Some(InboundState::Acknowledged) => Ok(false),
            Some(state @ InboundState::Received) => {
                *state = InboundState::Acknowledged;
                Ok(true)
            }
        }
    }

    /// Undo a mark whose acknowledgement could not be written, so a retry
    /// sends it again. A duplicate ack is harmless: the peer ignores it.
    fn revert(&mut self, id: [u8; 16]) {
        if let Some(state) = self.entries.get_mut(&id) {
            if *state == InboundState::Acknowledged {
                *state = InboundState::Received;
            }
        }
    }
}

struct InboundMessage {
    id: [u8; 16],
    payload: Vec<u8>,
}

type WriteResult = Result<(), MessagingError>;

enum OutboundCommand {
    Frame {
        // Boxed: the frame is the large variant and the queue moves commands.
        frame: Box<Frame>,
        done: Option<oneshot::Sender<WriteResult>>,
    },
    Close {
        code: u16,
        reason: String,
        done: oneshot::Sender<()>,
    },
}

struct MessagingShared {
    connection: Connection,
    limits: Limits,
    config: MessagingConfig,
    peer_id: DeviceId,
    revocation: Option<Arc<RevocationRegistry>>,
    outbound: mpsc::Sender<OutboundCommand>,
    pending: Mutex<AckTable>,
    inbound: Mutex<InboundTable>,
    close_tx: watch::Sender<Option<MessagingCloseReason>>,
    closed: AtomicBool,
    counters: MessagingCounters,
}

impl MessagingShared {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn close_reason(&self) -> Option<MessagingCloseReason> {
        self.close_tx.borrow().clone()
    }

    fn close_text(&self) -> String {
        self.close_reason()
            .map_or_else(|| "session closed".to_string(), |reason| reason.to_string())
    }

    /// Record the first close reason and fail every pending acknowledgement.
    fn finish(&self, reason: MessagingCloseReason) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        self.close_tx.send_replace(Some(reason));
        lock(&self.pending).fail_all(NotDeliveredReason::SessionClosed);
    }

    fn revoked(&self) -> bool {
        self.revocation
            .as_ref()
            .is_some_and(|registry| registry.is_revoked(self.peer_id))
    }

    fn close_revoked(&self) {
        self.connection.close(
            REVOCATION_CLOSE_CODE.into(),
            REVOCATION_CLOSE_REASON.as_bytes(),
        );
        self.finish(MessagingCloseReason::Revoked {
            device_id: self.peer_id,
        });
    }

    /// Best available typed reason from the QUIC close state.
    fn transport_close_reason(&self) -> MessagingCloseReason {
        if let Some(existing) = self.close_reason() {
            return existing;
        }
        match self.connection.close_reason() {
            Some(error) => match CloseReason::from_quinn(error) {
                CloseReason::Peer { code, reason } => MessagingCloseReason::Peer {
                    code: u16::try_from(code).unwrap_or(u16::MAX),
                    reason,
                },
                _ => MessagingCloseReason::Transport,
            },
            None => MessagingCloseReason::Transport,
        }
    }
}

/// Aborts the messaging tasks and closes the connection when the last
/// session handle is dropped, so no task outlives its owner.
struct SessionGuard {
    tasks: Mutex<Vec<JoinHandle<()>>>,
    connection: Connection,
    _permit: OwnedSemaphorePermit,
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.connection
            .close(0u32.into(), b"messaging session dropped");
        for task in lock(&self.tasks).drain(..) {
            task.abort();
        }
    }
}

/// Cloneable handle to a reliable messaging session.
///
/// The QUIC stream is split internally: a writer task owns the send half and a
/// reader task owns the receive half, so `send_message` and `recv_message` can
/// run concurrently from different tasks. All state is bounded by
/// [`MessagingConfig`].
///
/// The last dropped clone aborts both tasks, closes the connection and marks
/// pending acknowledgements as [`NotDeliveredReason::SessionClosed`].
#[derive(Clone)]
pub struct MessagingSession {
    shared: Arc<MessagingShared>,
    _guard: Arc<SessionGuard>,
    inbound: Arc<tokio::sync::Mutex<mpsc::Receiver<InboundMessage>>>,
}

impl std::fmt::Debug for MessagingSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessagingSession")
            .field("peer_id", &self.shared.peer_id)
            .field("closed", &self.shared.is_closed())
            .field("stats", &self.shared.counters.snapshot())
            .finish_non_exhaustive()
    }
}

impl PeerConnection {
    /// Start the reliable messaging layer on this connection.
    ///
    /// Consumes the raw framed connection: the messaging layer owns the
    /// bidirectional stream from now on. Requires a running tokio runtime.
    ///
    /// # Errors
    ///
    /// Returns [`MessagingError::BadConfig`] when `config` is invalid for this
    /// connection's [`Limits`] or when no runtime is running.
    pub fn into_messaging(
        self,
        config: MessagingConfig,
    ) -> Result<MessagingSession, MessagingError> {
        config.validate(&self.limits)?;
        let runtime = tokio::runtime::Handle::try_current()
            .map_err(|_| MessagingError::BadConfig("messaging requires a running tokio runtime"))?;

        let Self {
            connection,
            send,
            recv,
            reader,
            limits,
            peer_public_key,
            revocation,
            _permit,
            ..
        } = self;
        let peer_id = peer_public_key.device_id();
        let (outbound, outbound_rx) = mpsc::channel(config.outbound_capacity);
        let (inbound, inbound_rx) = mpsc::channel(config.inbound_capacity);
        let (close_tx, _) = watch::channel(None);
        let shared = Arc::new(MessagingShared {
            connection: connection.clone(),
            limits,
            config: config.clone(),
            peer_id,
            revocation,
            outbound,
            pending: Mutex::new(AckTable::new(config.max_pending_acks)),
            inbound: Mutex::new(InboundTable::new(config.max_tracked_inbound)),
            close_tx,
            closed: AtomicBool::new(false),
            counters: MessagingCounters::default(),
        });

        let writer = runtime.spawn(write_loop(Arc::clone(&shared), send, outbound_rx));
        let reader = runtime.spawn(read_loop(Arc::clone(&shared), recv, reader, inbound));
        let guard = Arc::new(SessionGuard {
            tasks: Mutex::new(vec![writer, reader]),
            connection,
            _permit,
        });
        Ok(MessagingSession {
            shared,
            _guard: guard,
            inbound: Arc::new(tokio::sync::Mutex::new(inbound_rx)),
        })
    }
}

impl MessagingSession {
    /// Authenticated peer device id.
    pub fn peer_id(&self) -> DeviceId {
        self.shared.peer_id
    }

    /// Counter snapshot for this session.
    pub fn stats(&self) -> MessagingStats {
        self.shared.counters.snapshot()
    }

    /// Whether the session has ended.
    pub fn is_closed(&self) -> bool {
        self.shared.is_closed()
    }

    /// Why the session ended, once it has.
    pub fn close_reason(&self) -> Option<MessagingCloseReason> {
        self.shared.close_reason()
    }

    /// Coarse QUIC lifecycle state.
    pub fn status(&self) -> ConnectionStatus {
        self.shared
            .connection
            .close_reason()
            .map_or(ConnectionStatus::Open, |error| {
                CloseReason::from_quinn(error).status()
            })
    }

    /// Wait until the session ends. Returns immediately when it already has.
    ///
    /// Cancel-safe: the notification is a watch channel, so a later call still
    /// observes the close.
    pub async fn closed(&self) {
        let mut receiver = self.shared.close_tx.subscribe();
        if receiver.borrow().is_some() {
            return;
        }
        let _ = receiver.changed().await;
    }

    /// Send one message, waiting for a queue slot and for the frame write.
    ///
    /// Fails immediately with [`MessagingError::QueueFull`] when the outbound
    /// queue is full: this call does not wait for queue space. The write
    /// itself is bounded by [`MessagingConfig::send_timeout`].
    ///
    /// On success the message is [`DeliveryStatus::SentLocal`] and the
    /// returned id can be passed to [`Self::wait_for_ack`].
    pub async fn send_message(&self, payload: &[u8]) -> Result<[u8; 16], MessagingError> {
        let deadline = Instant::now() + self.shared.config.send_timeout;
        self.send_message_inner(payload, deadline, false).await
    }

    /// Send one message, waiting for queue space until `deadline`.
    ///
    /// Same delivery state as [`Self::send_message`], but instead of failing
    /// with [`MessagingError::QueueFull`] it waits for the bounded queue to
    /// drain. Cancellation while waiting enqueues nothing.
    pub async fn send_message_until(
        &self,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<[u8; 16], MessagingError> {
        self.send_message_inner(payload, deadline, true).await
    }

    async fn send_message_inner(
        &self,
        payload: &[u8],
        deadline: Instant,
        wait_for_queue: bool,
    ) -> Result<[u8; 16], MessagingError> {
        if self.shared.is_closed() {
            return Err(MessagingError::Closed(self.shared.close_text()));
        }
        let limit = self.shared.config.max_message_bytes;
        // Checked before the payload is copied into the frame.
        if payload.len() > limit {
            return Err(MessagingError::MessageTooLarge {
                len: payload.len(),
                limit,
            });
        }
        let mut id = [0u8; 16];
        rand::rng().fill_bytes(&mut id);
        lock(&self.shared.pending).insert_pending(id)?;

        let frame = Frame::Message(Message {
            id,
            payload: payload.to_vec(),
        });
        let (done_tx, done_rx) = oneshot::channel();
        let command = OutboundCommand::Frame {
            frame: Box::new(frame),
            done: Some(done_tx),
        };
        let enqueued = if wait_for_queue {
            match tokio::time::timeout_at(deadline.into(), self.shared.outbound.send(command)).await
            {
                Ok(result) => result.map_err(|_| MessagingError::Closed(self.shared.close_text())),
                Err(_) => Err(MessagingError::SendTimeout { id }),
            }
        } else {
            self.shared
                .outbound
                .try_send(command)
                .map_err(|error| match error {
                    mpsc::error::TrySendError::Full(_) => {
                        self.shared
                            .counters
                            .outbound_queue_full
                            .fetch_add(1, Ordering::Relaxed);
                        MessagingError::QueueFull {
                            capacity: self.shared.config.outbound_capacity,
                        }
                    }
                    mpsc::error::TrySendError::Closed(_) => {
                        MessagingError::Closed(self.shared.close_text())
                    }
                })
        };
        if let Err(error) = enqueued {
            lock(&self.shared.pending).remove_pending(id);
            return Err(error);
        }

        match tokio::time::timeout_at(deadline.into(), done_rx).await {
            Ok(Ok(Ok(()))) => {
                self.shared
                    .counters
                    .messages_sent
                    .fetch_add(1, Ordering::Relaxed);
                Ok(id)
            }
            Ok(Ok(Err(error))) => {
                let reason = match error {
                    MessagingError::WriteFailed(_) => NotDeliveredReason::WriteFailed,
                    _ => NotDeliveredReason::SessionClosed,
                };
                lock(&self.shared.pending).complete(id, DeliveryStatus::NotDelivered(reason));
                Err(error)
            }
            Ok(Err(_)) => {
                lock(&self.shared.pending).complete(
                    id,
                    DeliveryStatus::NotDelivered(NotDeliveredReason::SessionClosed),
                );
                Err(MessagingError::Closed(self.shared.close_text()))
            }
            // The frame is already queued; the writer may still complete it.
            Err(_) => Err(MessagingError::SendTimeout { id }),
        }
    }

    /// Acknowledge one received message.
    ///
    /// Idempotent: a second acknowledgement of the same id succeeds without
    /// sending another control frame. An id this session never received is
    /// rejected with [`MessagingError::UnknownMessageId`].
    pub async fn acknowledge(&self, id: [u8; 16]) -> Result<(), MessagingError> {
        let should_send = lock(&self.shared.inbound).acknowledge(id)?;
        if !should_send {
            return Ok(());
        }
        let deadline = Instant::now() + self.shared.config.send_timeout;
        let (done_tx, done_rx) = oneshot::channel();
        let command = OutboundCommand::Frame {
            frame: Box::new(Frame::Message(ack_control(id))),
            done: Some(done_tx),
        };
        let result = match tokio::time::timeout_at(
            deadline.into(),
            self.shared.outbound.send(command),
        )
        .await
        {
            Ok(Ok(())) => match tokio::time::timeout_at(deadline.into(), done_rx).await {
                Ok(Ok(Ok(()))) => {
                    self.shared
                        .counters
                        .acks_sent
                        .fetch_add(1, Ordering::Relaxed);
                    Ok(())
                }
                Ok(Ok(Err(error))) => Err(error),
                Ok(Err(_)) => Err(MessagingError::Closed(self.shared.close_text())),
                Err(_) => Err(MessagingError::SendTimeout { id }),
            },
            Ok(Err(_)) => Err(MessagingError::Closed(self.shared.close_text())),
            Err(_) => Err(MessagingError::SendTimeout { id }),
        };
        if result.is_err() {
            // Allow a retry; a duplicated ack is ignored by the peer.
            lock(&self.shared.inbound).revert(id);
        }
        result
    }

    /// Wait for the remote application's acknowledgement of `id`.
    ///
    /// Returns [`DeliveryStatus::AcknowledgedRemote`] as soon as an ack for a
    /// tracked id arrives, or [`DeliveryStatus::NotDelivered`] with
    /// [`NotDeliveredReason::Timeout`] at `deadline` or
    /// [`NotDeliveredReason::SessionClosed`] when the session ends first.
    /// A timeout is not final: a later call can still observe an ack.
    ///
    /// # Errors
    ///
    /// [`MessagingError::UnknownMessageId`] when `id` is not tracked (never
    /// sent here, or its entry was evicted).
    pub async fn wait_for_ack(
        &self,
        id: [u8; 16],
        deadline: Instant,
    ) -> Result<DeliveryReport, MessagingError> {
        let mut changed = lock(&self.shared.pending)
            .subscribe(id)
            .ok_or(MessagingError::UnknownMessageId(id))?;
        let current = changed.borrow().clone();
        if current != DeliveryStatus::SentLocal {
            return Ok(DeliveryReport {
                id,
                status: current,
            });
        }
        let status = match tokio::time::timeout_at(deadline.into(), changed.changed()).await {
            Ok(Ok(())) => changed.borrow().clone(),
            Ok(Err(_)) => DeliveryStatus::NotDelivered(NotDeliveredReason::SessionClosed),
            Err(_) => DeliveryStatus::NotDelivered(NotDeliveredReason::Timeout),
        };
        Ok(DeliveryReport { id, status })
    }

    /// Current delivery state of `id`, or `None` when it is not tracked.
    pub fn delivery(&self, id: [u8; 16]) -> Option<DeliveryReport> {
        lock(&self.shared.pending)
            .status(id)
            .map(|status| DeliveryReport { id, status })
    }

    /// Receive one application message.
    ///
    /// Control messages (including acknowledgements) are consumed by the
    /// session and never returned here. Fails with
    /// [`MessagingError::Closed`] once the session ended and the inbound queue
    /// is drained.
    pub async fn recv_message(&self) -> Result<([u8; 16], Vec<u8>), MessagingError> {
        let mut inbound = self.inbound.lock().await;
        match inbound.recv().await {
            Some(message) => Ok((message.id, message.payload)),
            None => Err(MessagingError::Closed(self.shared.close_text())),
        }
    }

    /// Close the session with a typed application code and reason.
    ///
    /// Best effort like [`PeerConnection::close`]: it tries to write a close
    /// frame within [`MessagingConfig::close_timeout`] and always closes the
    /// QUIC connection. Pending acknowledgements resolve as
    /// [`NotDeliveredReason::SessionClosed`] and [`Self::closed`] resolves.
    pub async fn close(&self, code: u16, reason: &str) {
        if self.shared.is_closed() {
            return;
        }
        let reason = bounded_close_reason(reason);
        let (done_tx, done_rx) = oneshot::channel();
        let command = OutboundCommand::Close {
            code,
            reason: reason.clone(),
            done: done_tx,
        };
        let deadline = Instant::now() + self.shared.config.close_timeout;
        if matches!(
            tokio::time::timeout_at(deadline.into(), self.shared.outbound.send(command)).await,
            Ok(Ok(()))
        ) {
            let _ = tokio::time::timeout_at(deadline.into(), done_rx).await;
        }
        self.shared.connection.close(code.into(), reason.as_bytes());
        self.shared
            .finish(MessagingCloseReason::Local { code, reason });
    }
}

async fn write_loop(
    shared: Arc<MessagingShared>,
    mut send: SendStream,
    mut outbound: mpsc::Receiver<OutboundCommand>,
) {
    while let Some(command) = outbound.recv().await {
        if shared.revoked() {
            shared.close_revoked();
            break;
        }
        match command {
            OutboundCommand::Frame { frame, done } => {
                let mut buf = BytesMut::new();
                if let Err(error) = encode(&frame, &mut buf, &shared.limits) {
                    if let Some(done) = done {
                        let _ =
                            done.send(Err(MessagingError::ProtocolViolation(error.to_string())));
                    }
                    continue;
                }
                match send.write_all(&buf).await {
                    Ok(()) => {
                        if let Some(done) = done {
                            let _ = done.send(Ok(()));
                        }
                    }
                    Err(error) => {
                        if let Some(done) = done {
                            let _ = done.send(Err(MessagingError::WriteFailed(error.to_string())));
                        }
                        shared.finish(MessagingCloseReason::Transport);
                        shared.connection.close(0u32.into(), b"stream write failed");
                        break;
                    }
                }
            }
            OutboundCommand::Close { code, reason, done } => {
                let frame = Frame::Close(Close {
                    code,
                    reason: reason.clone(),
                });
                let _ = write_frame(&mut send, &frame, &shared.limits).await;
                let _ = done.send(());
                shared.connection.close(code.into(), reason.as_bytes());
                shared.finish(MessagingCloseReason::Local { code, reason });
                break;
            }
        }
    }
    shared.finish(shared.transport_close_reason());
}

async fn read_loop(
    shared: Arc<MessagingShared>,
    mut recv: RecvStream,
    mut reader: FrameReader,
    inbound: mpsc::Sender<InboundMessage>,
) {
    loop {
        if shared.revoked() {
            shared.close_revoked();
            break;
        }
        let frame = match reader.read(&mut recv).await {
            Ok(frame) => frame,
            Err(_) => {
                shared.finish(shared.transport_close_reason());
                break;
            }
        };
        match frame {
            Frame::Message(message) => {
                if let Some(acknowledged) = parse_ack_control(&message) {
                    shared
                        .counters
                        .acks_received
                        .fetch_add(1, Ordering::Relaxed);
                    let completed = lock(&shared.pending)
                        .complete(acknowledged, DeliveryStatus::AcknowledgedRemote);
                    if !completed {
                        shared
                            .counters
                            .unknown_acks_ignored
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    continue;
                }
                if !lock(&shared.inbound).record(message.id) {
                    shared
                        .counters
                        .duplicate_messages_ignored
                        .fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let message = InboundMessage {
                    id: message.id,
                    payload: message.payload,
                };
                if inbound.send(message).await.is_err() {
                    break;
                }
                shared
                    .counters
                    .messages_received
                    .fetch_add(1, Ordering::Relaxed);
            }
            Frame::Ping(ping) => {
                shared
                    .counters
                    .pings_answered
                    .fetch_add(1, Ordering::Relaxed);
                let pong = OutboundCommand::Frame {
                    frame: Box::new(Frame::Pong(Pong { nonce: ping.nonce })),
                    done: None,
                };
                if shared.outbound.try_send(pong).is_err() {
                    shared
                        .counters
                        .pongs_dropped
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            Frame::Pong(_) => {}
            Frame::Close(close) => {
                shared.finish(MessagingCloseReason::Peer {
                    code: close.code,
                    reason: close.reason,
                });
                shared.connection.close(close.code.into(), b"peer closed");
                break;
            }
            other => {
                let detail = format!("unexpected {:?} frame after handshake", other.kind());
                shared.finish(MessagingCloseReason::ProtocolViolation(detail));
                shared.connection.close(0u32.into(), b"protocol violation");
                break;
            }
        }
    }
    shared.finish(shared.transport_close_reason());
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
    fn ack_table_is_bounded_and_completes_once() {
        let mut table = AckTable::new(1);
        table.insert_pending([1u8; 16]).unwrap();
        assert!(
            matches!(
                table.insert_pending([2u8; 16]),
                Err(MessagingError::AckTableFull { .. })
            ),
            "a pending entry must never be evicted for a new one"
        );
        assert!(table.complete([1u8; 16], DeliveryStatus::AcknowledgedRemote));
        assert!(
            !table.complete([1u8; 16], DeliveryStatus::AcknowledgedRemote),
            "a duplicate acknowledgement is ignored"
        );
        assert_eq!(
            table.status([1u8; 16]),
            Some(DeliveryStatus::AcknowledgedRemote)
        );
        table.insert_pending([2u8; 16]).unwrap();
        assert_eq!(table.status([1u8; 16]), None, "done entries are evicted");
    }

    #[test]
    fn inbound_acknowledgement_is_idempotent_and_rejects_unknown_ids() {
        let mut table = InboundTable::new(2);
        assert!(table.record([1u8; 16]));
        assert!(
            !table.record([1u8; 16]),
            "duplicate message ids are not queued"
        );
        assert!(table.acknowledge([1u8; 16]).unwrap());
        assert!(
            !table.acknowledge([1u8; 16]).unwrap(),
            "a second acknowledgement sends nothing"
        );
        assert!(matches!(
            table.acknowledge([2u8; 16]),
            Err(MessagingError::UnknownMessageId(_))
        ));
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

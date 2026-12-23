//! UDP hole-punch coordination (protocol v2).
//!
//! Both peers send small fixed-size probes to every candidate of the other
//! peer. A probe that arrives proves the inbound path; the receiver answers
//! with an acknowledgement to the observed source address, and an
//! acknowledgement proves a bidirectional path. QUIC is started on the same
//! UDP socket afterwards.
//!
//! # Completion evidence
//!
//! Each punch invocation draws a fresh unpredictable invocation id. Every
//! probe carries that id and a sequence number; every acknowledgement echoes
//! both. Duplicated acknowledgements therefore prove nothing new, and delayed
//! datagrams from an earlier invocation fail the id check.
//!
//! Completion is an explicit handshake bound to the invocation, not an
//! acknowledgement count:
//!
//! 1. A probe from `A` is answered by `B` with an ack that echoes `A`'s
//!    invocation and probe sequence and carries `B`'s invocation.
//! 2. On that ack, `A` has bidirectional proof and sends `DONE` targeted at
//!    `B`'s invocation, echoing the acked sequence.
//! 3. `B` accepts `DONE` only from a source that sent a valid probe in this
//!    invocation, only when it targets `B`'s invocation, and only when the
//!    echoed sequence is one `B` answered. That proves `B`'s ack reached `A`
//!    (so `B` -> `A` works) while `DONE` itself proves `A` -> `B`. `B`
//!    answers with `DONE_ACK` and completes.
//! 4. `A` exits as soon as the matching `DONE_ACK` arrives.
//!
//! `DONE` is retransmitted at the probe interval while draining, bounded by
//! the same drain cap and deadline as before. A lost `DONE` or `DONE_ACK`
//! costs at most the bounded drain; it cannot cause a false completion. A
//! duplicated, reordered or stale datagram is idempotent: it either matches
//! the current invocation or is ignored.
//!
//! This module performs no relaying and does not implement TURN or any
//! server-assisted forwarding.
//!
//! Traversal limits: punching can only work when both NATs eventually let the
//! peers' datagrams in. Address-and-port-dependent (symmetric) NATs, some
//! CGNAT deployments and double NAT can make the observed mapping unusable by
//! the peer; the result is [`PunchError::TimedOut`] with counters, never a
//! fallback path. Port mapping (NAT-PMP/PCP/UPnP) is evaluated in ADR 0011 and
//! is not implemented.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout, Instant};
use vecspear_identity::signer::{DeviceSigner, SignerError};
use vecspear_identity::{DevicePublicKey, SignatureBytes, SIGNATURE_LEN};

use crate::candidate::fit_target_family;
use crate::is_oversized_datagram_error;
use crate::schedule::{AttemptScheduler, PairScheduler};
use crate::ticket::VerifiedTicket;

/// Magic prefix of a punch v2 datagram.
pub const PUNCH_MAGIC: &[u8; 8] = b"VSPUNCH2";
/// Length of the shared punch cookie.
pub const COOKIE_LEN: usize = 16;
/// Length of an invocation id.
pub const INVOCATION_LEN: usize = 8;
/// Total length of every punch v2 datagram.
pub const PACKET_LEN: usize = 8 + COOKIE_LEN + 1 + INVOCATION_LEN + INVOCATION_LEN + 4;
/// Kind byte for a probe.
pub const KIND_PROBE: u8 = 1;
/// Kind byte for an acknowledgement.
pub const KIND_ACK: u8 = 2;
/// Kind byte for an explicit completion.
pub const KIND_DONE: u8 = 3;
/// Kind byte for a completion acknowledgement.
pub const KIND_DONE_ACK: u8 = 4;

/// Magic prefix of a punch v3 datagram.
pub const PUNCH_V3_MAGIC: &[u8; 8] = b"VSPUNCH3";
/// Total length of every punch v3 datagram: the 45-byte v2 body plus an
/// Ed25519 signature.
pub const PACKET_V3_LEN: usize = PACKET_LEN + SIGNATURE_LEN;

const KIND_OFFSET: usize = 8 + COOKIE_LEN;
const SENDER_INV_OFFSET: usize = KIND_OFFSET + 1;
const PEER_INV_OFFSET: usize = SENDER_INV_OFFSET + INVOCATION_LEN;
const SEQ_OFFSET: usize = PEER_INV_OFFSET + INVOCATION_LEN;
/// Offset of the Ed25519 signature in a v3 datagram.
const SIGNATURE_V3_OFFSET: usize = PACKET_LEN;

const COOKIE_DOMAIN: &[u8] = b"VecSpear punch cookie v1";
/// Domain separator for the v3 packet signature.
const PUNCH_V3_DOMAIN: &[u8] = b"VecSpear punch v3 packet";
/// Upper bound on queued datagrams processed after each timed receive.
///
/// Bounded so a flood of probes cannot keep one punch round alive past its
/// deadline.
const MAX_DATAGRAMS_PER_ROUND: usize = 64;
/// Upper bound on signature verifications per probe interval in a v3 punch.
///
/// A verify is the expensive operation, so it is budgeted independently of
/// the datagram drain cap: at most this many verifications per
/// `probe_interval` window, no matter how many cookie-valid datagrams arrive.
/// The value is half the drain cap and twice [`crate::candidate::MAX_CANDIDATES`],
/// so one probe from every candidate plus one ack for every probe we sent fits
/// in a window, while a garbage-signature flood is bounded to
/// `MAX_VERIFIES_PER_ROUND * (ceil(timeout / probe_interval) + 1)` verifies for
/// the whole invocation (the initial allowance plus one refill per elapsed
/// window). Exhausting the budget drops datagrams; it never extends the
/// deadline.
///
/// The budget is split into two independent allowances so a probe flood
/// cannot starve completion: [`PROBE_VERIFY_ALLOWANCE`] for probe-shaped
/// datagrams and [`CONTROL_VERIFY_RESERVE`] for `ACK`, `DONE` and `DONE_ACK`
/// datagrams that already passed the kind-specific state checks. Their sum is
/// this constant, so the total bound is unchanged.
const MAX_VERIFIES_PER_ROUND: u32 = 32;
/// Verifications per interval reserved for control datagrams.
///
/// Half the total budget, equal to [`crate::candidate::MAX_CANDIDATES`]: enough
/// for one ack from every candidate per interval. Probe-shaped datagrams can
/// never consume this reserve, so a cookie-aware attacker who floods probes
/// cannot starve an ack or completion. Unused reserve is not lent to probes:
/// lending would let a flood drain it before the control datagram arrives.
const CONTROL_VERIFY_RESERVE: u32 = MAX_VERIFIES_PER_ROUND / 2;
/// Verifications per interval available to probe-shaped datagrams.
///
/// One probe per candidate per interval, the capacity the shared budget was
/// sized for. A probe flood beyond this is dropped and counted; it does not
/// touch the control reserve.
const PROBE_VERIFY_ALLOWANCE: u32 = MAX_VERIFIES_PER_ROUND - CONTROL_VERIFY_RESERVE;
/// Most control verifications one source address may consume per interval.
///
/// The control reserve is shared fairly: one source can spend at most a
/// quarter of it per window. An honest peer needs at most three per window
/// (one `ACK`, one `DONE` burst and one `DONE_ACK` burst; byte-identical
/// duplicates are free), and a NAT-mapped peer is a fresh source that always
/// gets its first share, so an ack whose source is not the advertised
/// candidate is still verified. A single-source control flood can therefore
/// no longer exhaust the reserve; it takes at least
/// `CONTROL_VERIFY_RESERVE / CONTROL_PER_SOURCE` distinct sources.
const CONTROL_PER_SOURCE: u32 = CONTROL_VERIFY_RESERVE / 4;
/// Bound on remembered control sources per interval.
///
/// The map is cleared on every budget refill, so spaced spoofed sources
/// cannot grow it across the invocation; within one interval the oldest entry
/// is evicted. Memory is fixed at this many entries, never more.
const MAX_CONTROL_SOURCES: usize = 32;
/// Bound on remembered verified control datagrams per interval.
///
/// Only datagrams whose signature verified are remembered, and each costs one
/// control verification to get in, so the set can never exceed the control
/// reserve per interval.
const MAX_CONTROL_SEEN: usize = CONTROL_VERIFY_RESERVE as usize;
/// Receive buffer. Larger than a packet so unrelated datagrams are discarded
/// instead of surfacing as an error on Windows.
const RECV_BUF_LEN: usize = 2048;
/// Copies of an ack, done or done-ack sent for one event.
const BURST: u32 = 2;
/// Maximum post-success drain, in probe intervals.
const ACK_DRAIN_INTERVALS: u32 = 3;
/// Bound on remembered probe sources (used to validate `DONE`).
///
/// Each entry also records the highest probe sequence this side answered to
/// that source, so a `DONE` cannot borrow another source's sequence.
const MAX_PROBE_SOURCES: usize = 8;
/// Extra probes per round allowed for targets that showed evidence.
const MAX_EXTRA_PROBES_PER_ROUND: usize = 4;
/// Upper bound on a punch timeout.
///
/// Bounds `Instant + Duration` and `probe_interval * ACK_DRAIN_INTERVALS` so
/// an extreme configuration cannot panic on overflow. A punch is expected to
/// take seconds, never an hour.
const MAX_TIMEOUT: Duration = Duration::from_secs(3600);

/// Derive the shared punch cookie from two verified tickets.
///
/// The derivation is symmetric: both peers compute the same value regardless
/// of argument order. The cookie is a filter, not a secret; the invocation id
/// and the QUIC authentication are what make completion meaningful.
pub fn punch_cookie(a: &VerifiedTicket, b: &VerifiedTicket) -> [u8; COOKIE_LEN] {
    let key = |t: &VerifiedTicket| (t.nonce(), t.device_id());
    let (first, second) = if key(a) <= key(b) { (a, b) } else { (b, a) };
    let mut hasher = Sha256::new();
    hasher.update(COOKIE_DOMAIN);
    hasher.update(first.device_id().as_bytes());
    hasher.update(first.nonce());
    hasher.update(second.device_id().as_bytes());
    hasher.update(second.nonce());
    let digest = hasher.finalize();
    let mut cookie = [0u8; COOKIE_LEN];
    cookie.copy_from_slice(&digest[..COOKIE_LEN]);
    cookie
}

/// One punch v2 datagram.
///
/// All variants share one fixed 45-byte layout, so parsing is a length check
/// plus fixed-offset reads and never allocates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchPacket {
    /// One of [`KIND_PROBE`], [`KIND_ACK`], [`KIND_DONE`] or [`KIND_DONE_ACK`].
    pub kind: u8,
    /// Invocation id of the sender.
    pub sender_inv: [u8; INVOCATION_LEN],
    /// Invocation id being answered or targeted; all-zero on a probe.
    pub peer_inv: [u8; INVOCATION_LEN],
    /// Probe sequence number, echoed by acks and completion.
    pub seq: u32,
}

impl PunchPacket {
    /// Encode this packet with the shared punch cookie.
    pub fn encode(&self, cookie: &[u8; COOKIE_LEN]) -> [u8; PACKET_LEN] {
        let mut out = [0u8; PACKET_LEN];
        out[..8].copy_from_slice(PUNCH_MAGIC);
        out[8..8 + COOKIE_LEN].copy_from_slice(cookie);
        out[KIND_OFFSET] = self.kind;
        out[SENDER_INV_OFFSET..SENDER_INV_OFFSET + INVOCATION_LEN]
            .copy_from_slice(&self.sender_inv);
        out[PEER_INV_OFFSET..PEER_INV_OFFSET + INVOCATION_LEN].copy_from_slice(&self.peer_inv);
        out[SEQ_OFFSET..].copy_from_slice(&self.seq.to_be_bytes());
        out
    }

    /// Decode and length-check a datagram.
    ///
    /// Returns `None` for a wrong length, magic or cookie, an unknown kind, a
    /// zero invocation id, a zero sequence number, or a non-probe without an
    /// echoed invocation. Semantic checks (what the echo must match) belong to
    /// the punch state machine.
    pub fn decode(datagram: &[u8], cookie: &[u8; COOKIE_LEN]) -> Option<Self> {
        if datagram.len() != PACKET_LEN {
            return None;
        }
        if &datagram[..8] != PUNCH_MAGIC {
            return None;
        }
        if &datagram[8..8 + COOKIE_LEN] != cookie {
            return None;
        }
        let kind = datagram[KIND_OFFSET];
        if !(KIND_PROBE..=KIND_DONE_ACK).contains(&kind) {
            return None;
        }
        let mut sender_inv = [0u8; INVOCATION_LEN];
        sender_inv
            .copy_from_slice(&datagram[SENDER_INV_OFFSET..SENDER_INV_OFFSET + INVOCATION_LEN]);
        if sender_inv == [0u8; INVOCATION_LEN] {
            return None;
        }
        let mut peer_inv = [0u8; INVOCATION_LEN];
        peer_inv.copy_from_slice(&datagram[PEER_INV_OFFSET..PEER_INV_OFFSET + INVOCATION_LEN]);
        if kind != KIND_PROBE && peer_inv == [0u8; INVOCATION_LEN] {
            return None;
        }
        let seq = u32::from_be_bytes(datagram[SEQ_OFFSET..SEQ_OFFSET + 4].try_into().ok()?);
        if seq == 0 {
            return None;
        }
        Some(Self {
            kind,
            sender_inv,
            peer_inv,
            seq,
        })
    }
}

/// One punch v3 datagram: the v2 body with the v3 magic, plus an Ed25519
/// signature by the sender's device key.
///
/// [`PunchV3Packet::parse`] performs only cheap structural checks. The
/// signature is verified separately with [`PunchV3Packet::verify`], so the
/// punch state machine can reject datagrams that cannot matter before paying
/// for crypto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchV3Packet {
    /// One of [`KIND_PROBE`], [`KIND_ACK`], [`KIND_DONE`] or [`KIND_DONE_ACK`].
    pub kind: u8,
    /// Invocation id of the sender.
    pub sender_inv: [u8; INVOCATION_LEN],
    /// Invocation id being answered or targeted; all-zero on a probe.
    pub peer_inv: [u8; INVOCATION_LEN],
    /// Probe sequence number, echoed by acks and completion.
    pub seq: u32,
    /// Ed25519 signature over the domain-separated 45-byte body.
    pub signature: SignatureBytes,
}

impl PunchV3Packet {
    /// Encode the signed 45-byte body: magic, cookie, kind, invocations, seq.
    fn body(&self, cookie: &[u8; COOKIE_LEN]) -> [u8; PACKET_LEN] {
        let mut out = [0u8; PACKET_LEN];
        out[..8].copy_from_slice(PUNCH_V3_MAGIC);
        out[8..8 + COOKIE_LEN].copy_from_slice(cookie);
        out[KIND_OFFSET] = self.kind;
        out[SENDER_INV_OFFSET..SENDER_INV_OFFSET + INVOCATION_LEN]
            .copy_from_slice(&self.sender_inv);
        out[PEER_INV_OFFSET..PEER_INV_OFFSET + INVOCATION_LEN].copy_from_slice(&self.peer_inv);
        out[SEQ_OFFSET..].copy_from_slice(&self.seq.to_be_bytes());
        out
    }

    /// The exact byte string a v3 sender signs:
    /// `"VecSpear punch v3 packet" || 0x00 || body`.
    fn signed_input(body: &[u8; PACKET_LEN]) -> [u8; PUNCH_V3_DOMAIN.len() + 1 + PACKET_LEN] {
        let mut input = [0u8; PUNCH_V3_DOMAIN.len() + 1 + PACKET_LEN];
        input[..PUNCH_V3_DOMAIN.len()].copy_from_slice(PUNCH_V3_DOMAIN);
        // The separator byte stays zero, matching the ticket style.
        input[PUNCH_V3_DOMAIN.len() + 1..].copy_from_slice(body);
        input
    }

    /// Sign and encode one datagram with the local device identity.
    ///
    /// # Errors
    ///
    /// [`PunchError::Signer`] when the signer cannot produce a signature
    /// (locked, unavailable, denied). There is no fallback key.
    pub fn sign(
        kind: u8,
        sender_inv: [u8; INVOCATION_LEN],
        peer_inv: [u8; INVOCATION_LEN],
        seq: u32,
        cookie: &[u8; COOKIE_LEN],
        signer: &dyn DeviceSigner,
    ) -> Result<[u8; PACKET_V3_LEN], PunchError> {
        let unsigned = Self {
            kind,
            sender_inv,
            peer_inv,
            seq,
            signature: SignatureBytes::from_bytes(&[0u8; SIGNATURE_LEN]),
        };
        let input = Self::signed_input(&unsigned.body(cookie));
        let signature = signer.sign(&input).map_err(PunchError::Signer)?;
        Ok(Self {
            signature,
            ..unsigned
        }
        .encode(cookie))
    }

    /// Encode this packet, signature included, with the shared punch cookie.
    pub fn encode(&self, cookie: &[u8; COOKIE_LEN]) -> [u8; PACKET_V3_LEN] {
        let mut out = [0u8; PACKET_V3_LEN];
        out[..PACKET_LEN].copy_from_slice(&self.body(cookie));
        out[SIGNATURE_V3_OFFSET..].copy_from_slice(self.signature.as_bytes());
        out
    }

    /// Decode the cheap fields of a datagram without verifying the signature.
    ///
    /// Returns `None` for a wrong length, magic or cookie, an unknown kind, a
    /// zero invocation id, a zero sequence number, or a non-probe without an
    /// echoed invocation. A v2 datagram is never accepted: both the length
    /// (45 vs 109) and the magic differ.
    pub fn parse(datagram: &[u8], cookie: &[u8; COOKIE_LEN]) -> Option<Self> {
        if datagram.len() != PACKET_V3_LEN {
            return None;
        }
        if &datagram[..8] != PUNCH_V3_MAGIC {
            return None;
        }
        if &datagram[8..8 + COOKIE_LEN] != cookie {
            return None;
        }
        let kind = datagram[KIND_OFFSET];
        if !(KIND_PROBE..=KIND_DONE_ACK).contains(&kind) {
            return None;
        }
        let mut sender_inv = [0u8; INVOCATION_LEN];
        sender_inv
            .copy_from_slice(&datagram[SENDER_INV_OFFSET..SENDER_INV_OFFSET + INVOCATION_LEN]);
        if sender_inv == [0u8; INVOCATION_LEN] {
            return None;
        }
        let mut peer_inv = [0u8; INVOCATION_LEN];
        peer_inv.copy_from_slice(&datagram[PEER_INV_OFFSET..PEER_INV_OFFSET + INVOCATION_LEN]);
        if kind != KIND_PROBE && peer_inv == [0u8; INVOCATION_LEN] {
            return None;
        }
        let seq = u32::from_be_bytes(datagram[SEQ_OFFSET..SEQ_OFFSET + 4].try_into().ok()?);
        if seq == 0 {
            return None;
        }
        let signature =
            SignatureBytes::from_bytes(datagram[SIGNATURE_V3_OFFSET..].try_into().ok()?);
        Some(Self {
            kind,
            sender_inv,
            peer_inv,
            seq,
            signature,
        })
    }

    /// Verify the signature against the peer's device key.
    ///
    /// The body is reconstructed from the parsed fields and the cookie that
    /// was already checked, so this is the same byte string the sender signed.
    pub fn verify(&self, cookie: &[u8; COOKIE_LEN], peer_public: DevicePublicKey) -> bool {
        let input = Self::signed_input(&self.body(cookie));
        peer_public.verify(&input, &self.signature).is_ok()
    }
}

/// Draw a fresh unpredictable invocation id from the process CSPRNG.
fn fresh_invocation() -> [u8; INVOCATION_LEN] {
    let mut inv = [0u8; INVOCATION_LEN];
    loop {
        rand::rng().fill_bytes(&mut inv);
        if inv != [0u8; INVOCATION_LEN] {
            return inv;
        }
    }
}

/// Punch datagram version policy.
///
/// V2 is the default and remains unchanged. V3 authenticates every datagram
/// with the device identity and must be selected explicitly on both peers: a
/// mixed pair times out with no fallback.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PunchWire {
    /// Invocation-bound V2 datagrams (45 bytes, no identity authentication).
    #[default]
    V2,
    /// Ed25519-authenticated V3 datagrams (109 bytes).
    V3,
}

/// Hole-punch timing and bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchConfig {
    /// Total time budget.
    pub timeout: Duration,
    /// Delay between probe rounds and between completion retransmissions.
    pub probe_interval: Duration,
    /// Upper bound on probes sent per peer candidate.
    pub max_probes_per_candidate: u32,
}

impl Default for PunchConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(5),
            probe_interval: Duration::from_millis(100),
            max_probes_per_candidate: 50,
        }
    }
}

impl PunchConfig {
    /// Reject nonsensical configurations.
    pub fn validate(&self) -> Result<(), PunchError> {
        if self.timeout.is_zero()
            || self.timeout > MAX_TIMEOUT
            || self.probe_interval.is_zero()
            || self.probe_interval > self.timeout
            || self.max_probes_per_candidate == 0
        {
            return Err(PunchError::BadConfig);
        }
        Ok(())
    }
}

/// Successful hole punch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PunchResult {
    /// Observed peer source address that answered.
    pub peer_addr: SocketAddr,
    /// Probes sent successfully.
    pub probes_sent: u32,
    /// Valid probes received.
    pub probes_received: u32,
    /// Valid acknowledgements received.
    pub acks_received: u32,
    /// Completion datagrams sent (including retransmissions).
    pub done_sent: u32,
    /// Valid completion datagrams received.
    pub done_received: u32,
    /// Valid completion acknowledgements received.
    pub done_acks_received: u32,
    /// Datagrams that could not be sent (per-candidate socket errors).
    pub send_errors: u32,
    /// V3 signature verifications attempted (always zero for V2).
    pub verifies: u32,
    /// V3 datagrams rejected by signature verification (always zero for V2).
    pub signature_rejections: u32,
    /// V3 datagrams dropped because their verify allowance was spent (always
    /// zero for V2).
    pub verify_budget_drops: u32,
    /// V3 control datagrams (`ACK`, `DONE`, `DONE_ACK`) dropped because the
    /// reserved control allowance or the per-source control share was spent
    /// (always zero for V2). Non-zero means even the starvation reserve was
    /// exhausted or one source tried to spend more than its share, which needs
    /// a control-shaped flood that passes the state checks.
    pub control_budget_drops: u32,
    /// Time spent.
    pub elapsed: Duration,
}

/// Hole-punch on `socket` towards any of `peer_candidates`.
///
/// The socket must later be handed to QUIC unchanged so the pinhole stays
/// valid, and it must be owned by one punch invocation at a time: concurrent
/// calls on the same socket would both answer probes and confuse counters.
/// Candidate order is preserved (the ticket lists highest priority first) and
/// duplicate addresses are probed once. Every round probes every
/// candidate that still has budget, so a dead candidate cannot block a live
/// one; the first valid acknowledgement selects the peer endpoint.
///
/// Completion uses the invocation-bound `DONE`/`DONE_ACK` handshake described
/// in the module docs. Duplicate acknowledgements cannot satisfy it, and
/// packets from a previous invocation are rejected by the invocation id.
///
/// # Errors
///
/// [`PunchError::NoCandidates`] when nothing usable is left after
/// normalization, [`PunchError::BadConfig`] for an invalid configuration,
/// [`PunchError::Io`] for a non-transient socket failure, or
/// [`PunchError::TimedOut`] with counters when no path completes in time.
pub async fn punch(
    socket: &UdpSocket,
    peer_candidates: &[SocketAddr],
    cookie: [u8; COOKIE_LEN],
    config: &PunchConfig,
) -> Result<PunchResult, PunchError> {
    punch_with_scheduler(socket, peer_candidates, cookie, config, None).await
}

/// Hole-punch with an optional bounded per-attempt scheduler.
///
/// Identical wire protocol and completion evidence as [`punch`]. When a
/// [`PairScheduler`] is supplied, its prior evidence seeds the target order and
/// real ACKs, valid probes and unanswered rounds adapt the order and probe
/// allowance inside this one attempt. Adaptation never adds a target, changes a
/// packet or authenticates a peer. The scheduler's capacity and TTL bound the
/// long-lived evidence; this attempt is additionally bounded by
/// [`crate::schedule::MAX_ATTEMPT_TARGETS`], a per-target probe cap and a fixed
/// update budget.
pub async fn punch_with_scheduler(
    socket: &UdpSocket,
    peer_candidates: &[SocketAddr],
    cookie: [u8; COOKIE_LEN],
    config: &PunchConfig,
    scheduler: Option<&PairScheduler>,
) -> Result<PunchResult, PunchError> {
    config.validate()?;
    let local_ip = socket.local_addr().ok().map(|addr| addr.ip());
    let targets = normalize_targets(peer_candidates, local_ip);
    if targets.is_empty() {
        return Err(PunchError::NoCandidates);
    }
    let adapt = scheduler.map(|scheduler| {
        scheduler.begin_attempt(
            &targets,
            config.max_probes_per_candidate,
            std::time::Instant::now(),
        )
    });
    let run = PunchRun {
        socket,
        config,
        cookie,
        inv: fresh_invocation(),
        sent_per_target: vec![0u32; targets.len()],
        targets,
        counters: Counters::default(),
        winner: None,
        peer_addr: None,
        next_done_at: None,
        completed_at: Instant::now(),
        probe_sources: Vec::new(),
        adapt,
    };
    run.run().await
}

/// Authenticated hole punch on `socket` towards any of `peer_candidates`.
///
/// Same protocol and completion evidence as [`punch`], with every datagram in
/// the v3 format: a fixed 109-byte packet signed by `signer` and verified
/// against `peer_public`, the device key from the verified peer ticket that
/// was also mixed into `cookie`. A datagram whose signature does not verify
/// changes no state: it cannot win an ack, complete a `DONE`, add a probe
/// source or consume the attempt.
///
/// `peer_public` must be the key of the peer that owns the candidates. A wrong
/// or foreign key fails closed: every datagram is rejected and the punch times
/// out. V2 and V3 never fall back to each other; a mixed pair times out.
///
/// Verification work is bounded per probe interval and split between
/// probe-shaped datagrams and control datagrams (`ACK`, `DONE`, `DONE_ACK`) that
/// already passed the kind-specific state checks, so a flood of cookie-valid
/// probes cannot starve an ack or completion. The total bound is unchanged: at
/// most `MAX_VERIFIES_PER_ROUND` verifications per interval. Within the control
/// reserve one source address can spend only a bounded share, and a control
/// datagram whose signature already verified in the interval is applied
/// without a second verification. A probe flood can only consume the probe
/// allowance; exhausting an allowance increments `verify_budget_drops`
/// without extending the deadline.
///
/// Target order is static (ticket order). Per-ACK scheduling is V2-only:
/// Round 18 measured a static V3 baseline and did not demonstrate a safe,
/// beneficial adaptive V3, so V3 keeps its static order. Nothing here reads the
/// `PairScheduler`.
///
/// # Errors
///
/// [`PunchError::NoCandidates`], [`PunchError::BadConfig`],
/// [`PunchError::Io`], [`PunchError::Signer`] when the signer cannot sign, or
/// [`PunchError::V3TimedOut`] with counters when no authenticated path
/// completes in time.
pub async fn punch_v3(
    socket: &UdpSocket,
    peer_candidates: &[SocketAddr],
    cookie: [u8; COOKIE_LEN],
    signer: &dyn DeviceSigner,
    peer_public: DevicePublicKey,
    config: &PunchConfig,
) -> Result<PunchResult, PunchError> {
    config.validate()?;
    let local_ip = socket.local_addr().ok().map(|addr| addr.ip());
    let targets = normalize_targets(peer_candidates, local_ip);
    if targets.is_empty() {
        return Err(PunchError::NoCandidates);
    }
    let run = PunchV3Run {
        socket,
        config,
        cookie,
        inv: fresh_invocation(),
        sent_per_target: vec![0u32; targets.len()],
        targets,
        counters: Counters::default(),
        winner: None,
        peer_addr: None,
        next_done_at: None,
        completed_at: Instant::now(),
        probe_sources: Vec::new(),
        signer,
        peer_public,
    };
    run.run().await
}

/// A peer that answered one of our probes.
#[derive(Debug, Clone, Copy)]
struct Winner {
    /// Observed source address of the ack.
    source: SocketAddr,
    /// The peer's invocation id, echoed by the ack.
    inv: [u8; INVOCATION_LEN],
    /// The probe sequence the peer acknowledged.
    ack_seq: u32,
}

/// One remembered probe source.
#[derive(Debug, Clone, Copy)]
struct ProbeSource {
    /// Address the probe came from.
    source: SocketAddr,
    /// Highest probe sequence answered to this source.
    answered_seq: u32,
}

/// State of one punch invocation.
struct PunchRun<'a> {
    socket: &'a UdpSocket,
    config: &'a PunchConfig,
    cookie: [u8; COOKIE_LEN],
    inv: [u8; INVOCATION_LEN],
    targets: Vec<SocketAddr>,
    sent_per_target: Vec<u32>,
    counters: Counters,
    winner: Option<Winner>,
    /// First endpoint that proved a bidirectional path.
    peer_addr: Option<SocketAddr>,
    /// When the next `DONE` retransmission is due.
    next_done_at: Option<Instant>,
    /// When the first ack arrived; anchors the bounded drain.
    completed_at: Instant,
    /// Sources that sent a valid probe, with the highest sequence answered to
    /// each; `DONE` must match one of them.
    probe_sources: Vec<ProbeSource>,
    /// Bounded per-attempt evidence view, when adaptive scheduling is enabled.
    adapt: Option<AttemptScheduler<'a>>,
}

/// What processing one datagram did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Handled {
    /// Not meaningful in the current state.
    Ignored,
    /// A probe was answered.
    ProbeAnswered,
    /// An ack was accepted (the first one selects the winner).
    AckAccepted,
    /// The peer's completion was proven; the punch can return.
    PeerCompleted,
}

impl PunchRun<'_> {
    async fn run(mut self) -> Result<PunchResult, PunchError> {
        let started = Instant::now();
        let deadline = started + self.config.timeout;
        self.completed_at = started;
        let mut buf = [0u8; RECV_BUF_LEN];

        'punch: loop {
            if self.winner.is_none() {
                let mut sent_this_round = 0u32;
                let mut last_send_error = None;
                let order: Vec<usize> = match &self.adapt {
                    Some(adapt) => adapt.order(),
                    None => (0..self.targets.len()).collect(),
                };
                for index in order {
                    if self
                        .adapt
                        .as_ref()
                        .is_some_and(|adapt| adapt.remaining(index) == 0)
                    {
                        continue;
                    }
                    match self.send_probe(index).await {
                        Ok(Some(err)) => last_send_error = Some(err),
                        Ok(None) => sent_this_round = sent_this_round.saturating_add(1),
                        Err(error) => return Err(error),
                    }
                }
                if self.adapt.is_some() {
                    let promising = self
                        .adapt
                        .as_ref()
                        .map(AttemptScheduler::promising)
                        .unwrap_or_default();
                    for index in promising.into_iter().take(MAX_EXTRA_PROBES_PER_ROUND) {
                        match self.send_probe(index).await {
                            Ok(Some(err)) => last_send_error = Some(err),
                            Ok(None) => sent_this_round = sent_this_round.saturating_add(1),
                            Err(error) => return Err(error),
                        }
                    }
                    if let Some(adapt) = &mut self.adapt {
                        adapt.end_round();
                    }
                }
                if sent_this_round == 0 {
                    // A transient per-destination error (ICMP
                    // unreachable/reset) is retried until the deadline. Only a
                    // real socket failure aborts.
                    match last_send_error {
                        Some(err) if !is_transient_udp_error(&err) => {
                            return Err(PunchError::Io(err));
                        }
                        Some(_) | None => {}
                    }
                }
            }

            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if self.winner.is_none()
                && (self
                    .sent_per_target
                    .iter()
                    .all(|sent| *sent >= self.config.max_probes_per_candidate)
                    || self.adapt.as_ref().is_some_and(|adapt| {
                        adapt.len() == self.targets.len() && adapt.exhausted()
                    }))
            {
                break;
            }

            let wait_until = match self.winner {
                None => (now + self.config.probe_interval).min(deadline),
                Some(_) => {
                    let drain_end =
                        self.completed_at + self.config.probe_interval * ACK_DRAIN_INTERVALS;
                    self.next_done_at
                        .unwrap_or(drain_end)
                        .min(drain_end)
                        .min(deadline)
                }
            };
            let wait = wait_until.saturating_duration_since(now);
            if wait.is_zero() {
                if !self.retransmit_done(deadline) {
                    break;
                }
                continue;
            }
            match timeout(wait, self.socket.recv_from(&mut buf)).await {
                Ok(Ok((len, source))) => {
                    if let Some(packet) = PunchPacket::decode(&buf[..len], &self.cookie) {
                        if self.handle(source, packet) == Handled::PeerCompleted {
                            break 'punch;
                        }
                    }
                }
                Ok(Err(err)) if is_oversized_datagram_error(&err) => {
                    // Windows reports WSAEMSGSIZE when a datagram is larger
                    // than the receive buffer. The datagram is discarded.
                }
                Ok(Err(err)) if is_transient_udp_error(&err) => {
                    // ICMP port unreachable surfaces as a reset (Windows) or
                    // refused (Linux) on UDP sockets. Another candidate may
                    // still work; pace the retry and never sleep past the
                    // deadline.
                    let pause = self
                        .config
                        .probe_interval
                        .min(deadline.saturating_duration_since(Instant::now()));
                    sleep(pause).await;
                }
                Ok(Err(err)) => return Err(PunchError::Io(err)),
                Err(_) => {}
            }
            let _ = self.retransmit_done(deadline);

            // Drain already-queued datagrams so a busy peer cannot starve an
            // ack behind a queue of probes. Bounded per round and by deadline.
            for _ in 0..MAX_DATAGRAMS_PER_ROUND {
                if Instant::now() >= deadline {
                    break;
                }
                match self.socket.try_recv_from(&mut buf) {
                    Ok((len, source)) => {
                        if let Some(packet) = PunchPacket::decode(&buf[..len], &self.cookie) {
                            if self.handle(source, packet) == Handled::PeerCompleted {
                                break 'punch;
                            }
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) if is_oversized_datagram_error(&err) => continue,
                    Err(err) if is_transient_udp_error(&err) => break,
                    Err(err) => return Err(PunchError::Io(err)),
                }
            }
        }

        match self.peer_addr {
            Some(peer_addr) => Ok(PunchResult {
                peer_addr,
                probes_sent: self.counters.probes_sent,
                probes_received: self.counters.probes_received,
                acks_received: self.counters.acks_received,
                done_sent: self.counters.done_sent,
                done_received: self.counters.done_received,
                done_acks_received: self.counters.done_acks_received,
                send_errors: self.counters.send_errors,
                verifies: self.counters.verifies,
                signature_rejections: self.counters.signature_rejections,
                verify_budget_drops: self.counters.verify_budget_drops,
                control_budget_drops: 0,
                elapsed: started.elapsed(),
            }),
            None => Err(PunchError::TimedOut {
                probes_sent: self.counters.probes_sent,
                probes_received: self.counters.probes_received,
                acks_received: self.counters.acks_received,
                done_sent: self.counters.done_sent,
                done_received: self.counters.done_received,
                done_acks_received: self.counters.done_acks_received,
                send_errors: self.counters.send_errors,
            }),
        }
    }

    /// Send one probe to `index`, respecting the static and adaptive caps.
    ///
    /// Returns `Ok(None)` when sent, `Ok(Some(error))` when the socket refused
    /// this destination, and a typed error only for an impossible sequence.
    async fn send_probe(&mut self, index: usize) -> Result<Option<std::io::Error>, PunchError> {
        if self.sent_per_target[index] >= self.config.max_probes_per_candidate {
            return Ok(None);
        }
        let Some(seq) = self.counters.probes_sent.checked_add(1) else {
            return Err(PunchError::BadConfig);
        };
        let probe = PunchPacket {
            kind: KIND_PROBE,
            sender_inv: self.inv,
            peer_inv: [0u8; INVOCATION_LEN],
            seq,
        };
        match self
            .socket
            .send_to(&probe.encode(&self.cookie), self.targets[index])
            .await
        {
            Ok(_) => {
                self.sent_per_target[index] = self.sent_per_target[index].saturating_add(1);
                self.counters.probes_sent = seq;
                if let Some(adapt) = &mut self.adapt {
                    adapt.record_probe(index);
                }
                Ok(None)
            }
            Err(err) => {
                // One unreachable candidate (for example an IPv6 address on an
                // IPv4-only socket) must not abort the punch.
                self.counters.send_errors = self.counters.send_errors.saturating_add(1);
                Ok(Some(err))
            }
        }
    }

    /// Retransmit `DONE` if its interval elapsed and the drain still allows it.
    fn retransmit_done(&mut self, deadline: Instant) -> bool {
        let Some(next) = self.next_done_at else {
            return false;
        };
        let now = Instant::now();
        let drain_end = self.completed_at + self.config.probe_interval * ACK_DRAIN_INTERVALS;
        if now < next || now >= drain_end || now >= deadline {
            return false;
        }
        self.send_done_burst();
        self.next_done_at = Some(now + self.config.probe_interval);
        true
    }

    /// Process one decoded datagram.
    fn handle(&mut self, source: SocketAddr, packet: PunchPacket) -> Handled {
        match packet.kind {
            KIND_PROBE => {
                self.counters.probes_received = self.counters.probes_received.saturating_add(1);
                remember_source(&mut self.probe_sources, source, packet.seq);
                if let Some(adapt) = &mut self.adapt {
                    adapt.record_probe_seen(source);
                }
                let ack = PunchPacket {
                    kind: KIND_ACK,
                    sender_inv: self.inv,
                    peer_inv: packet.sender_inv,
                    seq: packet.seq,
                };
                // One answer per probe: a burst here would double reflection
                // cost for every spoofed probe. The burst is reserved for
                // completion.
                self.send_once(source, &ack);
                Handled::ProbeAnswered
            }
            KIND_ACK => {
                // The ack must echo this invocation and a probe we actually
                // sent. A reflected copy of our own packet is not the peer.
                if packet.peer_inv != self.inv
                    || packet.sender_inv == self.inv
                    || packet.seq > self.counters.probes_sent
                {
                    return Handled::Ignored;
                }
                self.counters.acks_received = self.counters.acks_received.saturating_add(1);
                if let Some(adapt) = &mut self.adapt {
                    adapt.record_ack(source);
                }
                if self.winner.is_none() {
                    self.winner = Some(Winner {
                        source,
                        inv: packet.sender_inv,
                        ack_seq: packet.seq,
                    });
                    self.peer_addr = Some(source);
                    self.completed_at = Instant::now();
                    self.send_done_burst();
                    self.next_done_at = Some(Instant::now() + self.config.probe_interval);
                    Handled::AckAccepted
                } else {
                    // Later acks (including duplicates) are idempotent: the
                    // winner is never replaced and no count is trusted.
                    Handled::AckAccepted
                }
            }
            KIND_DONE => {
                // The echoed sequence must be one we answered to this same
                // source, and the source must have sent a valid probe.
                // Together with the targeted invocation this proves both
                // directions for an honest peer.
                if packet.peer_inv != self.inv
                    || !source_answered(&self.probe_sources, source, packet.seq)
                {
                    return Handled::Ignored;
                }
                self.counters.done_received = self.counters.done_received.saturating_add(1);
                let done_ack = PunchPacket {
                    kind: KIND_DONE_ACK,
                    sender_inv: self.inv,
                    peer_inv: packet.sender_inv,
                    seq: packet.seq,
                };
                self.send_burst(source, &done_ack);
                self.peer_addr.get_or_insert(source);
                Handled::PeerCompleted
            }
            KIND_DONE_ACK => {
                let Some(winner) = self.winner else {
                    return Handled::Ignored;
                };
                if packet.peer_inv != self.inv
                    || packet.sender_inv != winner.inv
                    || packet.seq != winner.ack_seq
                    || source != winner.source
                {
                    return Handled::Ignored;
                }
                self.counters.done_acks_received =
                    self.counters.done_acks_received.saturating_add(1);
                self.peer_addr.get_or_insert(source);
                Handled::PeerCompleted
            }
            _ => Handled::Ignored,
        }
    }

    /// Send `DONE` for the current winner, twice.
    fn send_done_burst(&mut self) {
        let Some(winner) = self.winner else {
            return;
        };
        let done = PunchPacket {
            kind: KIND_DONE,
            sender_inv: self.inv,
            peer_inv: winner.inv,
            seq: winner.ack_seq,
        };
        let sent = self.send_burst(winner.source, &done);
        self.counters.done_sent = self.counters.done_sent.saturating_add(sent);
    }

    /// Send one packet, non-blocking. Returns whether it was handed to the
    /// socket.
    fn send_once(&mut self, peer: SocketAddr, packet: &PunchPacket) -> bool {
        match self.socket.try_send_to(&packet.encode(&self.cookie), peer) {
            Ok(_) => true,
            Err(_) => {
                self.counters.send_errors = self.counters.send_errors.saturating_add(1);
                false
            }
        }
    }

    /// Send a packet `BURST` times, non-blocking. Returns the successful sends.
    ///
    /// A full send buffer drops the copy instead of stalling the punch past
    /// its deadline; the peer retries probes and completion is retransmitted.
    fn send_burst(&mut self, peer: SocketAddr, packet: &PunchPacket) -> u32 {
        let bytes = packet.encode(&self.cookie);
        let mut sent = 0u32;
        for _ in 0..BURST {
            match self.socket.try_send_to(&bytes, peer) {
                Ok(_) => sent = sent.saturating_add(1),
                Err(_) => {
                    self.counters.send_errors = self.counters.send_errors.saturating_add(1);
                }
            }
        }
        sent
    }
}

/// What a cheap v3 check decided a datagram would do if its signature holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum V3Action {
    /// Answer the probe with one ack.
    AnswerProbe,
    /// Accept the first ack: select the winner and start completion.
    WinAck,
    /// Count a later or duplicate ack without changing the winner.
    CountAck,
    /// The peer proved completion with `DONE`; answer `DONE_ACK`.
    CompleteDone,
    /// The peer acknowledged our completion.
    CompleteDoneAck,
}

/// Which allowance a datagram draws its verification from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifyClass {
    /// Probe-shaped: what the state machine would answer.
    Probe,
    /// Control: `ACK`, `DONE` or `DONE_ACK` that passed the state checks.
    Control,
}

/// Outcome of asking the verify budget for a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VerifySlot {
    /// Spend one verification on this datagram.
    Verify,
    /// This exact control datagram already verified in this interval: apply
    /// it without verifying again.
    Duplicate,
    /// No allowance left: drop the datagram.
    Denied,
}

/// Time-anchored verify budget for one v3 punch.
///
/// Two independent allowances refill together once per `probe_interval`:
/// [`PROBE_VERIFY_ALLOWANCE`] for probe-shaped datagrams and
/// [`CONTROL_VERIFY_RESERVE`] for control datagrams. Their sum is
/// [`MAX_VERIFIES_PER_ROUND`], so the total number of verifications over an
/// invocation is still bounded by
/// `MAX_VERIFIES_PER_ROUND * ceil(timeout / probe_interval) + 1` even when a
/// flood keeps the receive loop spinning faster than the clock. A probe flood
/// can only exhaust the probe allowance; the control reserve stays available
/// for acks and completion.
struct VerifyBudget {
    probe_max: u32,
    probe_left: u32,
    control_max: u32,
    control_left: u32,
    interval: Duration,
    next_refill: Instant,
    /// Control verifications taken per source this interval. Bounded by
    /// [`MAX_CONTROL_SOURCES`] and cleared on every refill.
    control_sources: Vec<(SocketAddr, u32)>,
    /// Control datagrams whose signature already verified this interval.
    /// Replaying one is free and still applied; only verified datagrams are
    /// remembered, so garbage never becomes a free pass. Bounded by
    /// [`MAX_CONTROL_SEEN`] and cleared on every refill.
    control_seen: Vec<PunchV3Packet>,
}

impl VerifyBudget {
    fn new(interval: Duration, now: Instant) -> Self {
        Self {
            probe_max: PROBE_VERIFY_ALLOWANCE,
            probe_left: PROBE_VERIFY_ALLOWANCE,
            control_max: CONTROL_VERIFY_RESERVE,
            control_left: CONTROL_VERIFY_RESERVE,
            interval,
            next_refill: now + interval,
            control_sources: Vec::new(),
            control_seen: Vec::new(),
        }
    }

    /// Take one verification slot of `class`, refilling first when an
    /// interval elapsed.
    ///
    /// Control slots are additionally capped per source address, and a
    /// byte-identical datagram that already verified this interval is free.
    /// Probes have no per-source cap: one peer may legitimately probe every
    /// local candidate from a single mapped source.
    fn take(
        &mut self,
        now: Instant,
        class: VerifyClass,
        source: SocketAddr,
        packet: &PunchV3Packet,
    ) -> VerifySlot {
        if now >= self.next_refill {
            self.probe_left = self.probe_max;
            self.control_left = self.control_max;
            self.control_sources.clear();
            self.control_seen.clear();
            self.next_refill = now + self.interval;
        }
        match class {
            VerifyClass::Probe => {
                if self.probe_left == 0 {
                    return VerifySlot::Denied;
                }
                self.probe_left -= 1;
                VerifySlot::Verify
            }
            VerifyClass::Control => {
                // Only a datagram whose signature verified is remembered, so
                // a hit here is known to be authentic and applying it again is
                // idempotent. Garbage duplicates are never hits.
                if self.control_seen.contains(packet) {
                    return VerifySlot::Duplicate;
                }
                let index = match self
                    .control_sources
                    .iter()
                    .position(|(addr, _)| *addr == source)
                {
                    Some(index) => index,
                    None => {
                        if self.control_sources.len() == MAX_CONTROL_SOURCES {
                            self.control_sources.remove(0);
                        }
                        self.control_sources.push((source, 0));
                        self.control_sources.len() - 1
                    }
                };
                let used = &mut self.control_sources[index].1;
                if *used >= CONTROL_PER_SOURCE || self.control_left == 0 {
                    return VerifySlot::Denied;
                }
                *used += 1;
                self.control_left -= 1;
                VerifySlot::Verify
            }
        }
    }

    /// Remember a control datagram whose signature verified.
    fn remember_verified(&mut self, packet: &PunchV3Packet) {
        if self.control_seen.len() == MAX_CONTROL_SEEN {
            self.control_seen.remove(0);
        }
        self.control_seen.push(*packet);
    }
}

/// State of one authenticated punch invocation.
struct PunchV3Run<'a> {
    socket: &'a UdpSocket,
    config: &'a PunchConfig,
    cookie: [u8; COOKIE_LEN],
    inv: [u8; INVOCATION_LEN],
    targets: Vec<SocketAddr>,
    sent_per_target: Vec<u32>,
    counters: Counters,
    winner: Option<Winner>,
    /// First endpoint that proved a bidirectional path.
    peer_addr: Option<SocketAddr>,
    /// When the next `DONE` retransmission is due.
    next_done_at: Option<Instant>,
    /// When the first ack arrived; anchors the bounded drain.
    completed_at: Instant,
    /// Sources that sent a verified probe, with the highest sequence answered
    /// to each; `DONE` must match one of them.
    probe_sources: Vec<ProbeSource>,
    /// Local device identity that signs every outgoing datagram.
    signer: &'a dyn DeviceSigner,
    /// Device key of the expected peer; every incoming datagram must verify
    /// against it.
    peer_public: DevicePublicKey,
}

impl PunchV3Run<'_> {
    async fn run(mut self) -> Result<PunchResult, PunchError> {
        let started = Instant::now();
        let deadline = started + self.config.timeout;
        self.completed_at = started;
        let mut budget = VerifyBudget::new(self.config.probe_interval, started);
        let mut buf = [0u8; RECV_BUF_LEN];

        'punch: loop {
            if self.winner.is_none() {
                let mut sent_this_round = 0u32;
                let mut last_send_error = None;
                for index in 0..self.targets.len() {
                    if self.sent_per_target[index] >= self.config.max_probes_per_candidate {
                        continue;
                    }
                    let Some(seq) = self.counters.probes_sent.checked_add(1) else {
                        return Err(PunchError::BadConfig);
                    };
                    let bytes = PunchV3Packet::sign(
                        KIND_PROBE,
                        self.inv,
                        [0u8; INVOCATION_LEN],
                        seq,
                        &self.cookie,
                        self.signer,
                    )?;
                    match self.socket.send_to(&bytes, self.targets[index]).await {
                        Ok(_) => {
                            self.sent_per_target[index] =
                                self.sent_per_target[index].saturating_add(1);
                            self.counters.probes_sent = seq;
                            sent_this_round = sent_this_round.saturating_add(1);
                        }
                        Err(err) => {
                            self.counters.send_errors = self.counters.send_errors.saturating_add(1);
                            last_send_error = Some(err);
                        }
                    }
                }
                if sent_this_round == 0 {
                    match last_send_error {
                        Some(err) if !is_transient_udp_error(&err) => {
                            return Err(PunchError::Io(err));
                        }
                        Some(_) | None => {}
                    }
                }
            }

            let now = Instant::now();
            if now >= deadline {
                break;
            }
            if self.winner.is_none()
                && self
                    .sent_per_target
                    .iter()
                    .all(|sent| *sent >= self.config.max_probes_per_candidate)
            {
                break;
            }

            let wait_until = match self.winner {
                None => (now + self.config.probe_interval).min(deadline),
                Some(_) => {
                    let drain_end =
                        self.completed_at + self.config.probe_interval * ACK_DRAIN_INTERVALS;
                    self.next_done_at
                        .unwrap_or(drain_end)
                        .min(drain_end)
                        .min(deadline)
                }
            };
            let wait = wait_until.saturating_duration_since(now);
            if wait.is_zero() {
                if !self.retransmit_done(deadline)? {
                    break;
                }
                continue;
            }
            match timeout(wait, self.socket.recv_from(&mut buf)).await {
                Ok(Ok((len, source))) => {
                    if self.process(source, &buf[..len], &mut budget)? == Handled::PeerCompleted {
                        break 'punch;
                    }
                }
                Ok(Err(err)) if is_oversized_datagram_error(&err) => {}
                Ok(Err(err)) if is_transient_udp_error(&err) => {
                    let pause = self
                        .config
                        .probe_interval
                        .min(deadline.saturating_duration_since(Instant::now()));
                    sleep(pause).await;
                }
                Ok(Err(err)) => return Err(PunchError::Io(err)),
                Err(_) => {}
            }
            let _ = self.retransmit_done(deadline)?;

            for _ in 0..MAX_DATAGRAMS_PER_ROUND {
                if Instant::now() >= deadline {
                    break;
                }
                match self.socket.try_recv_from(&mut buf) {
                    Ok((len, source)) => {
                        if self.process(source, &buf[..len], &mut budget)? == Handled::PeerCompleted
                        {
                            break 'punch;
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(err) if is_oversized_datagram_error(&err) => continue,
                    Err(err) if is_transient_udp_error(&err) => break,
                    Err(err) => return Err(PunchError::Io(err)),
                }
            }
        }

        match self.peer_addr {
            Some(peer_addr) => Ok(PunchResult {
                peer_addr,
                probes_sent: self.counters.probes_sent,
                probes_received: self.counters.probes_received,
                acks_received: self.counters.acks_received,
                done_sent: self.counters.done_sent,
                done_received: self.counters.done_received,
                done_acks_received: self.counters.done_acks_received,
                send_errors: self.counters.send_errors,
                verifies: self.counters.verifies,
                signature_rejections: self.counters.signature_rejections,
                verify_budget_drops: self.counters.verify_budget_drops,
                control_budget_drops: self.counters.control_budget_drops,
                elapsed: started.elapsed(),
            }),
            None => Err(PunchError::V3TimedOut {
                probes_sent: self.counters.probes_sent,
                probes_received: self.counters.probes_received,
                acks_received: self.counters.acks_received,
                done_sent: self.counters.done_sent,
                done_received: self.counters.done_received,
                done_acks_received: self.counters.done_acks_received,
                send_errors: self.counters.send_errors,
                verifies: self.counters.verifies,
                signature_rejections: self.counters.signature_rejections,
                verify_budget_drops: self.counters.verify_budget_drops,
                control_budget_drops: self.counters.control_budget_drops,
                class: PunchTimeoutClass::from_counters(
                    self.counters.probes_received,
                    self.counters.signature_rejections,
                    self.counters.verify_budget_drops,
                ),
            }),
        }
    }

    /// Retransmit `DONE` if its interval elapsed and the drain still allows it.
    fn retransmit_done(&mut self, deadline: Instant) -> Result<bool, PunchError> {
        let Some(next) = self.next_done_at else {
            return Ok(false);
        };
        let now = Instant::now();
        let drain_end = self.completed_at + self.config.probe_interval * ACK_DRAIN_INTERVALS;
        if now < next || now >= drain_end || now >= deadline {
            return Ok(false);
        }
        self.send_done_burst()?;
        self.next_done_at = Some(now + self.config.probe_interval);
        Ok(true)
    }

    /// Cheap checks, then the class allowance, then the signature, then state.
    ///
    /// No counter and no probe source changes before the signature verified.
    fn process(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
        budget: &mut VerifyBudget,
    ) -> Result<Handled, PunchError> {
        let Some(packet) = PunchV3Packet::parse(datagram, &self.cookie) else {
            return Ok(Handled::Ignored);
        };
        // Universal reflection guard, all kinds: we never answer or accept
        // our own invocation. The signature check would also reject it.
        if packet.sender_inv == self.inv {
            return Ok(Handled::Ignored);
        }
        let Some(action) = self.classify(source, &packet) else {
            return Ok(Handled::Ignored);
        };
        // Probes and controls draw from separate allowances: a probe flood
        // can exhaust only the probe share and never the completion reserve.
        // Controls are also capped per source and deduplicated once verified.
        let class = match action {
            V3Action::AnswerProbe => VerifyClass::Probe,
            V3Action::WinAck
            | V3Action::CountAck
            | V3Action::CompleteDone
            | V3Action::CompleteDoneAck => VerifyClass::Control,
        };
        match budget.take(Instant::now(), class, source, &packet) {
            VerifySlot::Denied => {
                self.counters.verify_budget_drops =
                    self.counters.verify_budget_drops.saturating_add(1);
                if class == VerifyClass::Control {
                    self.counters.control_budget_drops =
                        self.counters.control_budget_drops.saturating_add(1);
                }
                return Ok(Handled::Ignored);
            }
            VerifySlot::Duplicate => {}
            VerifySlot::Verify => {
                self.counters.verifies = self.counters.verifies.saturating_add(1);
                if !packet.verify(&self.cookie, self.peer_public) {
                    self.counters.signature_rejections =
                        self.counters.signature_rejections.saturating_add(1);
                    return Ok(Handled::Ignored);
                }
                if class == VerifyClass::Control {
                    budget.remember_verified(&packet);
                }
            }
        }
        self.apply(source, &packet, action)
    }

    /// Kind-specific state checks that need no crypto.
    ///
    /// `None` means the datagram cannot matter in the current state, so it is
    /// dropped without a verify.
    fn classify(&self, source: SocketAddr, packet: &PunchV3Packet) -> Option<V3Action> {
        match packet.kind {
            KIND_PROBE => Some(V3Action::AnswerProbe),
            KIND_ACK => {
                if packet.peer_inv != self.inv || packet.seq > self.counters.probes_sent {
                    return None;
                }
                if self.winner.is_none() {
                    Some(V3Action::WinAck)
                } else {
                    Some(V3Action::CountAck)
                }
            }
            KIND_DONE => {
                if packet.peer_inv != self.inv
                    || !source_answered(&self.probe_sources, source, packet.seq)
                {
                    return None;
                }
                Some(V3Action::CompleteDone)
            }
            KIND_DONE_ACK => {
                let winner = self.winner?;
                if packet.peer_inv != self.inv
                    || packet.sender_inv != winner.inv
                    || packet.seq != winner.ack_seq
                    || source != winner.source
                {
                    return None;
                }
                Some(V3Action::CompleteDoneAck)
            }
            _ => None,
        }
    }

    /// Apply the state change and send the response for a verified datagram.
    fn apply(
        &mut self,
        source: SocketAddr,
        packet: &PunchV3Packet,
        action: V3Action,
    ) -> Result<Handled, PunchError> {
        match action {
            V3Action::AnswerProbe => {
                self.counters.probes_received = self.counters.probes_received.saturating_add(1);
                remember_source(&mut self.probe_sources, source, packet.seq);
                // One answer per probe: a burst here would double reflection
                // cost for every replayed probe.
                self.send_signed_once(source, KIND_ACK, packet.sender_inv, packet.seq)?;
                Ok(Handled::ProbeAnswered)
            }
            V3Action::WinAck => {
                self.counters.acks_received = self.counters.acks_received.saturating_add(1);
                self.winner = Some(Winner {
                    source,
                    inv: packet.sender_inv,
                    ack_seq: packet.seq,
                });
                self.peer_addr = Some(source);
                self.completed_at = Instant::now();
                self.send_done_burst()?;
                self.next_done_at = Some(Instant::now() + self.config.probe_interval);
                Ok(Handled::AckAccepted)
            }
            V3Action::CountAck => {
                self.counters.acks_received = self.counters.acks_received.saturating_add(1);
                Ok(Handled::AckAccepted)
            }
            V3Action::CompleteDone => {
                self.counters.done_received = self.counters.done_received.saturating_add(1);
                self.send_signed_burst(source, KIND_DONE_ACK, packet.sender_inv, packet.seq)?;
                self.peer_addr.get_or_insert(source);
                Ok(Handled::PeerCompleted)
            }
            V3Action::CompleteDoneAck => {
                self.counters.done_acks_received =
                    self.counters.done_acks_received.saturating_add(1);
                self.peer_addr.get_or_insert(source);
                Ok(Handled::PeerCompleted)
            }
        }
    }

    /// Send `DONE` for the current winner, in a burst.
    fn send_done_burst(&mut self) -> Result<(), PunchError> {
        let Some(winner) = self.winner else {
            return Ok(());
        };
        let sent = self.send_signed_burst(winner.source, KIND_DONE, winner.inv, winner.ack_seq)?;
        self.counters.done_sent = self.counters.done_sent.saturating_add(sent);
        Ok(())
    }

    /// Sign one packet and send it once, non-blocking.
    fn send_signed_once(
        &mut self,
        peer: SocketAddr,
        kind: u8,
        peer_inv: [u8; INVOCATION_LEN],
        seq: u32,
    ) -> Result<bool, PunchError> {
        let bytes = PunchV3Packet::sign(kind, self.inv, peer_inv, seq, &self.cookie, self.signer)?;
        match self.socket.try_send_to(&bytes, peer) {
            Ok(_) => Ok(true),
            Err(_) => {
                self.counters.send_errors = self.counters.send_errors.saturating_add(1);
                Ok(false)
            }
        }
    }

    /// Sign one packet and send it [`BURST`] times, non-blocking.
    fn send_signed_burst(
        &mut self,
        peer: SocketAddr,
        kind: u8,
        peer_inv: [u8; INVOCATION_LEN],
        seq: u32,
    ) -> Result<u32, PunchError> {
        let bytes = PunchV3Packet::sign(kind, self.inv, peer_inv, seq, &self.cookie, self.signer)?;
        let mut sent = 0u32;
        for _ in 0..BURST {
            match self.socket.try_send_to(&bytes, peer) {
                Ok(_) => sent = sent.saturating_add(1),
                Err(_) => {
                    self.counters.send_errors = self.counters.send_errors.saturating_add(1);
                }
            }
        }
        Ok(sent)
    }
}

/// Probe counters for one punch run.
#[derive(Debug, Default, Clone, Copy)]
struct Counters {
    probes_sent: u32,
    probes_received: u32,
    acks_received: u32,
    done_sent: u32,
    done_received: u32,
    done_acks_received: u32,
    send_errors: u32,
    verifies: u32,
    signature_rejections: u32,
    verify_budget_drops: u32,
    control_budget_drops: u32,
}

/// Remember a probe source in a bounded set.
///
/// A source keeps one entry; a later probe raises its answered sequence. When
/// the set is full, the oldest entry (by first appearance) is evicted.
fn remember_source(sources: &mut Vec<ProbeSource>, source: SocketAddr, seq: u32) {
    if let Some(entry) = sources.iter_mut().find(|entry| entry.source == source) {
        entry.answered_seq = entry.answered_seq.max(seq);
        return;
    }
    if sources.len() == MAX_PROBE_SOURCES {
        sources.remove(0);
    }
    sources.push(ProbeSource {
        source,
        answered_seq: seq,
    });
}

/// Whether this source was answered at least up to `seq`.
fn source_answered(sources: &[ProbeSource], source: SocketAddr, seq: u32) -> bool {
    sources
        .iter()
        .any(|entry| entry.source == source && seq <= entry.answered_seq)
}

/// Deduplicate candidates while preserving the caller's priority order.
///
/// Addresses that cannot be a unicast destination are dropped: port zero,
/// unspecified, multicast and limited broadcast. Loopback stays usable for
/// tests, and IPv6 link-local stays usable when the caller supplies a scope id
/// in the socket address. When the local address family is known, targets are
/// rewritten into a form the socket can send to (IPv4-mapped on a dual-stack
/// IPv6 socket, plain IPv4 on an IPv4 socket) and unreachable families are
/// dropped instead of failing every round.
fn normalize_targets(peer_candidates: &[SocketAddr], local_ip: Option<IpAddr>) -> Vec<SocketAddr> {
    let mut seen = std::collections::BTreeSet::new();
    peer_candidates
        .iter()
        .copied()
        .filter_map(|addr| match local_ip {
            Some(ip) => fit_target_family(ip, addr),
            None => Some(addr),
        })
        .filter(is_unicast_target)
        .filter(|addr| seen.insert(*addr))
        .collect()
}

fn is_unicast_target(addr: &SocketAddr) -> bool {
    if addr.port() == 0 {
        return false;
    }
    // An IPv4-mapped IPv6 address reaches the same IPv4 destination on a
    // dual-stack socket, so apply the same rules to the embedded address.
    let ip = match addr.ip() {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        ip => ip,
    };
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
}

fn is_transient_udp_error(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::HostUnreachable
            | std::io::ErrorKind::NetworkUnreachable
    )
}

/// Coarse, non-secret classification of a V3 punch timeout.
///
/// Derived only from counters already carried by
/// [`PunchError::V3TimedOut`], so it adds no state and cannot grow.
///
/// Two states from the design space are deliberately absent. "Ack seen but
/// completion lost" cannot be a timeout class: an accepted ack sets the
/// winner and the punch returns a successful [`PunchResult`] after the bounded
/// drain even when no `DONE_ACK` arrives. "One-sided completion" is likewise a
/// success: a verified `DONE` or `DONE_ACK` ends the punch with a peer address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchTimeoutClass {
    /// No datagram from the peer passed verification: nothing came back.
    NoResponse,
    /// Datagrams arrived but none was verified: wrong peer key, forged
    /// traffic, or the verify allowance was exhausted.
    UnverifiedTraffic,
    /// The peer's probes were verified but no acknowledgement arrived: the
    /// inbound direction works, ours (or the ack path) does not.
    ProbesSeenNoAck,
}

impl PunchTimeoutClass {
    fn from_counters(
        probes_received: u32,
        signature_rejections: u32,
        verify_budget_drops: u32,
    ) -> Self {
        if probes_received > 0 {
            Self::ProbesSeenNoAck
        } else if signature_rejections > 0 || verify_budget_drops > 0 {
            Self::UnverifiedTraffic
        } else {
            Self::NoResponse
        }
    }
}

/// Hole-punch failures.
#[derive(Debug, thiserror::Error)]
pub enum PunchError {
    /// No usable peer candidates.
    #[error(
        "no usable peer candidates to punch towards (empty, non-unicast or unreachable address family)"
    )]
    NoCandidates,
    /// Invalid configuration.
    #[error("invalid punch configuration")]
    BadConfig,
    /// UDP I/O failed.
    #[error("punch udp error: {0}")]
    Io(#[from] std::io::Error),
    /// No completed path before the deadline.
    #[error(
        "hole punch timed out (probes sent {probes_sent}, probes received {probes_received}, acks {acks_received}, done sent {done_sent}, done received {done_received}, done acks {done_acks_received}, send errors {send_errors})"
    )]
    TimedOut {
        /// Probes sent successfully.
        probes_sent: u32,
        /// Valid probes received.
        probes_received: u32,
        /// Valid acknowledgements received.
        acks_received: u32,
        /// Completion datagrams sent.
        done_sent: u32,
        /// Valid completion datagrams received.
        done_received: u32,
        /// Valid completion acknowledgements received.
        done_acks_received: u32,
        /// Datagrams that could not be sent.
        send_errors: u32,
    },
    /// Signing a v3 datagram failed.
    #[error("punch signing failed: {0}")]
    Signer(#[from] SignerError),
    /// No authenticated v3 path completed before the deadline.
    #[error(
        "authenticated hole punch timed out (probes sent {probes_sent}, probes received {probes_received}, acks {acks_received}, done sent {done_sent}, done received {done_received}, done acks {done_acks_received}, send errors {send_errors}, verifies {verifies}, signature rejects {signature_rejections}, verify budget drops {verify_budget_drops}, control budget drops {control_budget_drops}, class {class:?})"
    )]
    V3TimedOut {
        /// Probes sent successfully.
        probes_sent: u32,
        /// Verified probes received.
        probes_received: u32,
        /// Verified acknowledgements received.
        acks_received: u32,
        /// Completion datagrams sent.
        done_sent: u32,
        /// Verified completion datagrams received.
        done_received: u32,
        /// Verified completion acknowledgements received.
        done_acks_received: u32,
        /// Datagrams that could not be sent.
        send_errors: u32,
        /// Signature verifications attempted.
        verifies: u32,
        /// Datagrams dropped after a failed signature verification.
        signature_rejections: u32,
        /// Datagrams dropped because their verify allowance was spent.
        verify_budget_drops: u32,
        /// Control datagrams dropped because the reserved control allowance
        /// or the per-source control share was spent.
        control_budget_drops: u32,
        /// Coarse reason derived from the counters above.
        class: PunchTimeoutClass,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::candidate::Candidate;
    use crate::ticket::Ticket;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Duration;
    use vecspear_identity::DeviceKey;

    fn verified(addr: SocketAddr, seed: u8, nonce: [u8; 16]) -> VerifiedTicket {
        let key = DeviceKey::from_seed(&[seed; 32]);
        Ticket::issue(
            &key,
            vec![Candidate::host(addr)],
            nonce,
            1_000_000,
            Duration::from_secs(60),
            &crate::candidate::CandidatePolicy::loopback_for_tests(),
        )
        .unwrap()
        .verify(
            &crate::candidate::CandidatePolicy::loopback_for_tests(),
            1_000_001,
        )
        .unwrap()
    }

    fn config(timeout: Duration, interval: Duration, max: u32) -> PunchConfig {
        PunchConfig {
            timeout,
            probe_interval: interval,
            max_probes_per_candidate: max,
        }
    }

    async fn recv_packet(
        socket: &UdpSocket,
        cookie: &[u8; COOKIE_LEN],
    ) -> (PunchPacket, SocketAddr) {
        let mut buf = [0u8; RECV_BUF_LEN];
        loop {
            let (len, from) = socket.recv_from(&mut buf).await.unwrap();
            if let Some(packet) = PunchPacket::decode(&buf[..len], cookie) {
                return (packet, from);
            }
        }
    }

    /// Wait for a packet of `kind`, ignoring the other kinds.
    async fn recv_kind(
        socket: &UdpSocket,
        cookie: &[u8; COOKIE_LEN],
        kind: u8,
    ) -> (PunchPacket, SocketAddr) {
        loop {
            let (packet, from) = recv_packet(socket, cookie).await;
            if packet.kind == kind {
                return (packet, from);
            }
        }
    }

    #[test]
    fn fresh_invocations_are_nonzero_and_distinct() {
        let a = fresh_invocation();
        let b = fresh_invocation();
        assert_ne!(a, [0u8; INVOCATION_LEN]);
        assert_ne!(b, [0u8; INVOCATION_LEN]);
        assert_ne!(a, b);
    }

    #[test]
    fn probe_source_record_binds_a_sequence_to_its_source() {
        let mut sources = Vec::new();
        let first = SocketAddr::from((Ipv4Addr::LOCALHOST, 1001));
        let second = SocketAddr::from((Ipv4Addr::LOCALHOST, 1002));
        remember_source(&mut sources, first, 3);
        remember_source(&mut sources, second, 5);

        assert!(source_answered(&sources, first, 3));
        // The second source's higher sequence does not widen the first.
        assert!(!source_answered(&sources, first, 4));
        assert!(source_answered(&sources, second, 5));
        assert!(!source_answered(&sources, second, 6));

        // A later probe raises only that source's bound.
        remember_source(&mut sources, first, 7);
        assert_eq!(sources.len(), 2);
        assert!(source_answered(&sources, first, 7));
        assert!(source_answered(&sources, second, 5));
    }

    #[test]
    fn probe_source_record_is_bounded_and_evicts_oldest() {
        let mut sources = Vec::new();
        let oldest = SocketAddr::from((Ipv4Addr::LOCALHOST, 1000));
        for offset in 0..MAX_PROBE_SOURCES as u16 {
            remember_source(
                &mut sources,
                SocketAddr::from((Ipv4Addr::LOCALHOST, 1000 + offset)),
                1,
            );
        }
        assert_eq!(sources.len(), MAX_PROBE_SOURCES);
        assert!(source_answered(&sources, oldest, 1));

        let newest = SocketAddr::from((Ipv4Addr::LOCALHOST, 1000 + MAX_PROBE_SOURCES as u16));
        remember_source(&mut sources, newest, 1);
        assert_eq!(sources.len(), MAX_PROBE_SOURCES);
        assert!(
            !source_answered(&sources, oldest, 1),
            "oldest entry is evicted"
        );
        assert!(source_answered(&sources, newest, 1));
    }

    #[tokio::test]
    async fn done_sequence_is_bound_to_the_probing_source() {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let first_addr = first.local_addr().unwrap();
        let second = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let second_addr = second.local_addr().unwrap();
        let inv = [0x31u8; INVOCATION_LEN];
        let cfg = PunchConfig::default();
        let mut run = PunchRun {
            socket: &socket,
            config: &cfg,
            cookie: [9u8; COOKIE_LEN],
            inv,
            targets: Vec::new(),
            sent_per_target: Vec::new(),
            counters: Counters::default(),
            winner: None,
            peer_addr: None,
            next_done_at: None,
            completed_at: Instant::now(),
            probe_sources: Vec::new(),
            adapt: None,
        };
        let probe = |seq| PunchPacket {
            kind: KIND_PROBE,
            sender_inv: [0x41u8; INVOCATION_LEN],
            peer_inv: [0u8; INVOCATION_LEN],
            seq,
        };
        assert_eq!(run.handle(first_addr, probe(3)), Handled::ProbeAnswered);
        assert_eq!(run.handle(second_addr, probe(5)), Handled::ProbeAnswered);
        let done = |seq| PunchPacket {
            kind: KIND_DONE,
            sender_inv: [0x41u8; INVOCATION_LEN],
            peer_inv: inv,
            seq,
        };
        // Borrowing the other source's sequence is rejected.
        assert_eq!(run.handle(first_addr, done(5)), Handled::Ignored);
        // This source's own answered sequence completes.
        assert_eq!(run.handle(first_addr, done(3)), Handled::PeerCompleted);
    }

    #[test]
    fn packet_roundtrip_and_validation() {
        let cookie = [5u8; COOKIE_LEN];
        for kind in [KIND_PROBE, KIND_ACK, KIND_DONE, KIND_DONE_ACK] {
            let packet = PunchPacket {
                kind,
                sender_inv: [1u8; INVOCATION_LEN],
                peer_inv: if kind == KIND_PROBE {
                    [0u8; INVOCATION_LEN]
                } else {
                    [2u8; INVOCATION_LEN]
                },
                seq: 7,
            };
            let bytes = packet.encode(&cookie);
            assert_eq!(bytes.len(), PACKET_LEN);
            assert_eq!(PunchPacket::decode(&bytes, &cookie), Some(packet));
            assert_eq!(PunchPacket::decode(&bytes, &[6u8; COOKIE_LEN]), None);
            assert_eq!(PunchPacket::decode(&bytes[..PACKET_LEN - 1], &cookie), None);
        }

        let base = PunchPacket {
            kind: KIND_ACK,
            sender_inv: [1u8; INVOCATION_LEN],
            peer_inv: [2u8; INVOCATION_LEN],
            seq: 7,
        };
        let bytes = base.encode(&cookie);

        let mut bad = bytes;
        bad[0] ^= 0xff;
        assert_eq!(PunchPacket::decode(&bad, &cookie), None, "magic");

        let mut bad = bytes;
        bad[KIND_OFFSET] = 9;
        assert_eq!(PunchPacket::decode(&bad, &cookie), None, "kind");

        let mut bad = bytes;
        bad[SENDER_INV_OFFSET..SENDER_INV_OFFSET + INVOCATION_LEN].fill(0);
        assert_eq!(PunchPacket::decode(&bad, &cookie), None, "zero sender");

        let mut bad = bytes;
        bad[SEQ_OFFSET..SEQ_OFFSET + 4].fill(0);
        assert_eq!(PunchPacket::decode(&bad, &cookie), None, "zero seq");

        let mut bad = bytes;
        bad[PEER_INV_OFFSET..PEER_INV_OFFSET + INVOCATION_LEN].fill(0);
        assert_eq!(PunchPacket::decode(&bad, &cookie), None, "missing echo");

        // Oversized input is rejected by the exact length check.
        let mut oversized = vec![0u8; PACKET_LEN + 100];
        oversized[..PACKET_LEN].copy_from_slice(&bytes);
        assert_eq!(PunchPacket::decode(&oversized, &cookie), None);
    }

    fn v3_key(seed: u8) -> DeviceKey {
        DeviceKey::from_seed(&[seed; 32])
    }

    #[test]
    fn v3_packet_roundtrip_and_signature_checks() {
        let key = v3_key(1);
        let other = v3_key(2);
        let cookie = [5u8; COOKIE_LEN];
        let bytes = PunchV3Packet::sign(
            KIND_ACK,
            [1u8; INVOCATION_LEN],
            [2u8; INVOCATION_LEN],
            7,
            &cookie,
            &key,
        )
        .unwrap();
        assert_eq!(bytes.len(), PACKET_V3_LEN);
        assert_eq!(&bytes[..8], PUNCH_V3_MAGIC);

        let packet = PunchV3Packet::parse(&bytes, &cookie).unwrap();
        assert_eq!(packet.kind, KIND_ACK);
        assert_eq!(packet.sender_inv, [1u8; INVOCATION_LEN]);
        assert_eq!(packet.peer_inv, [2u8; INVOCATION_LEN]);
        assert_eq!(packet.seq, 7);
        assert_eq!(packet.encode(&cookie), bytes);

        assert!(packet.verify(&cookie, key.public_key()));
        assert!(!packet.verify(&cookie, other.public_key()), "foreign key");
        assert!(
            !packet.verify(&[6u8; COOKIE_LEN], key.public_key()),
            "wrong cookie is part of the transcript"
        );
        assert_eq!(PunchV3Packet::parse(&bytes, &[6u8; COOKIE_LEN]), None);
    }

    #[test]
    fn v3_parse_rejects_malformed_lengths_and_fields() {
        let key = v3_key(3);
        let cookie = [9u8; COOKIE_LEN];
        let bytes = PunchV3Packet::sign(
            KIND_PROBE,
            [4u8; INVOCATION_LEN],
            [0u8; INVOCATION_LEN],
            1,
            &cookie,
            &key,
        )
        .unwrap();

        assert_eq!(PunchV3Packet::parse(&bytes[..45], &cookie), None, "v2 len");
        assert_eq!(
            PunchV3Packet::parse(&bytes[..108], &cookie),
            None,
            "short v3"
        );
        let mut long = [0u8; PACKET_V3_LEN + 1];
        long[..PACKET_V3_LEN].copy_from_slice(&bytes);
        assert_eq!(PunchV3Packet::parse(&long, &cookie), None, "long v3");

        let mut bad = bytes;
        bad[0] ^= 0xff;
        assert_eq!(PunchV3Packet::parse(&bad, &cookie), None, "magic");

        let mut bad = bytes;
        bad[KIND_OFFSET] = 9;
        assert_eq!(PunchV3Packet::parse(&bad, &cookie), None, "kind");

        let mut bad = bytes;
        bad[SENDER_INV_OFFSET..SENDER_INV_OFFSET + INVOCATION_LEN].fill(0);
        assert_eq!(PunchV3Packet::parse(&bad, &cookie), None, "zero sender");

        let mut bad = bytes;
        bad[SEQ_OFFSET..SEQ_OFFSET + 4].fill(0);
        assert_eq!(PunchV3Packet::parse(&bad, &cookie), None, "zero seq");

        // A non-probe without an echoed invocation is structurally invalid.
        let mut bad = bytes;
        bad[KIND_OFFSET] = KIND_ACK;
        assert_eq!(PunchV3Packet::parse(&bad, &cookie), None, "missing echo");
    }

    #[test]
    fn v3_signature_covers_every_body_byte() {
        let key = v3_key(5);
        let cookie = [0x21u8; COOKIE_LEN];
        let bytes = PunchV3Packet::sign(
            KIND_DONE,
            [7u8; INVOCATION_LEN],
            [8u8; INVOCATION_LEN],
            9,
            &cookie,
            &key,
        )
        .unwrap();
        for offset in 0..PACKET_LEN {
            let mut tampered = bytes;
            tampered[offset] ^= 0x01;
            let still_acceptable = PunchV3Packet::parse(&tampered, &cookie)
                .is_some_and(|packet| packet.verify(&cookie, key.public_key()));
            assert!(!still_acceptable, "body byte {offset} is not authenticated");
        }
        // The signature itself is not covered by itself.
        let mut tampered = bytes;
        tampered[PACKET_V3_LEN - 1] ^= 0x01;
        let packet = PunchV3Packet::parse(&tampered, &cookie).unwrap();
        assert!(!packet.verify(&cookie, key.public_key()));
    }

    #[test]
    fn v2_and_v3_never_parse_each_other() {
        let cookie = [0x11u8; COOKIE_LEN];
        let v2 = PunchPacket {
            kind: KIND_PROBE,
            sender_inv: [1u8; INVOCATION_LEN],
            peer_inv: [0u8; INVOCATION_LEN],
            seq: 1,
        }
        .encode(&cookie);
        assert_eq!(PunchV3Packet::parse(&v2, &cookie), None);

        let v3 = PunchV3Packet::sign(
            KIND_PROBE,
            [2u8; INVOCATION_LEN],
            [0u8; INVOCATION_LEN],
            2,
            &cookie,
            &v3_key(6),
        )
        .unwrap();
        assert_eq!(PunchPacket::decode(&v3, &cookie), None);
    }

    fn control_packet(seq: u32) -> PunchV3Packet {
        PunchV3Packet {
            kind: KIND_ACK,
            sender_inv: [0x71u8; INVOCATION_LEN],
            peer_inv: [0x72u8; INVOCATION_LEN],
            seq,
            signature: SignatureBytes::from_bytes(&[0u8; SIGNATURE_LEN]),
        }
    }

    fn source(port: u16) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, port))
    }

    #[test]
    fn verify_budget_refills_once_per_interval() {
        let now = Instant::now();
        let interval = Duration::from_millis(50);
        let mut budget = VerifyBudget::new(interval, now);
        let packet = control_packet(1);
        let peer = source(2000);
        for _ in 0..PROBE_VERIFY_ALLOWANCE {
            assert_eq!(
                budget.take(now, VerifyClass::Probe, peer, &packet),
                VerifySlot::Verify
            );
        }
        assert_eq!(
            budget.take(now, VerifyClass::Probe, peer, &packet),
            VerifySlot::Denied,
            "probe allowance is spent"
        );
        // The control reserve is independent: probes never consume it. Each
        // source has its own share, so take from a fresh one per slot.
        for offset in 0..CONTROL_VERIFY_RESERVE as u16 {
            assert_eq!(
                budget.take(now, VerifyClass::Control, source(3000 + offset), &packet),
                VerifySlot::Verify
            );
        }
        assert_eq!(
            budget.take(now, VerifyClass::Control, source(4000), &packet),
            VerifySlot::Denied,
            "control reserve is spent"
        );
        // One elapsed interval refills both allowances and forgets sources.
        assert_eq!(
            budget.take(now + interval, VerifyClass::Probe, peer, &packet),
            VerifySlot::Verify
        );
        assert_eq!(
            budget.take(now + interval, VerifyClass::Control, source(4000), &packet),
            VerifySlot::Verify
        );
        // A long jump refills once, not once per missed interval.
        let late = now + Duration::from_secs(10);
        for _ in 0..PROBE_VERIFY_ALLOWANCE {
            assert_eq!(
                budget.take(late, VerifyClass::Probe, peer, &packet),
                VerifySlot::Verify
            );
        }
        assert_eq!(
            budget.take(late, VerifyClass::Probe, peer, &packet),
            VerifySlot::Denied
        );
        for offset in 0..CONTROL_VERIFY_RESERVE as u16 {
            assert_eq!(
                budget.take(late, VerifyClass::Control, source(5000 + offset), &packet),
                VerifySlot::Verify
            );
        }
        assert_eq!(
            budget.take(late, VerifyClass::Control, source(6000), &packet),
            VerifySlot::Denied
        );
    }

    #[test]
    fn control_share_is_per_source_and_cleared_by_interval() {
        let now = Instant::now();
        let interval = Duration::from_millis(50);
        let mut budget = VerifyBudget::new(interval, now);
        let packet = control_packet(1);
        let flooder = source(7000);
        for _ in 0..CONTROL_PER_SOURCE {
            assert_eq!(
                budget.take(now, VerifyClass::Control, flooder, &packet),
                VerifySlot::Verify
            );
        }
        assert_eq!(
            budget.take(now, VerifyClass::Control, flooder, &packet),
            VerifySlot::Denied,
            "one source cannot spend more than its share"
        );
        // Another source, including a fresh NAT-mapped one, still verifies.
        assert_eq!(
            budget.take(now, VerifyClass::Control, source(7001), &packet),
            VerifySlot::Verify
        );
        // The next interval clears the share.
        assert_eq!(
            budget.take(now + interval, VerifyClass::Control, flooder, &packet),
            VerifySlot::Verify
        );
    }

    #[test]
    fn control_source_map_is_bounded_under_spoofed_sources() {
        let now = Instant::now();
        let mut budget = VerifyBudget::new(Duration::from_millis(50), now);
        let packet = control_packet(1);
        for offset in 0..(MAX_CONTROL_SOURCES as u16 * 4) {
            let _ = budget.take(now, VerifyClass::Control, source(8000 + offset), &packet);
        }
        assert_eq!(budget.control_sources.len(), MAX_CONTROL_SOURCES);
        assert!(
            budget.control_sources.iter().all(|(addr, used)| addr.port()
                >= 8000 + (MAX_CONTROL_SOURCES as u16 * 3)
                && *used <= CONTROL_PER_SOURCE),
            "old sources are evicted and each share is bounded"
        );
    }

    #[test]
    fn verified_control_duplicate_costs_one_verify_per_interval() {
        let now = Instant::now();
        let interval = Duration::from_millis(50);
        let mut budget = VerifyBudget::new(interval, now);
        let peer = source(9000);
        // Spend the source's whole share on distinct datagrams.
        for seq in 1..=CONTROL_PER_SOURCE {
            let packet = control_packet(seq);
            assert_eq!(
                budget.take(now, VerifyClass::Control, peer, &packet),
                VerifySlot::Verify
            );
            budget.remember_verified(&packet);
        }
        assert_eq!(
            budget.take(now, VerifyClass::Control, peer, &control_packet(99)),
            VerifySlot::Denied
        );
        // A remembered duplicate is still free after the share is spent.
        assert_eq!(
            budget.take(now, VerifyClass::Control, peer, &control_packet(1)),
            VerifySlot::Duplicate
        );
        // The next interval forgets it: at most one verify per window.
        assert_eq!(
            budget.take(
                now + interval,
                VerifyClass::Control,
                peer,
                &control_packet(1)
            ),
            VerifySlot::Verify
        );
    }

    #[test]
    fn timeout_class_follows_the_counters() {
        assert_eq!(
            PunchTimeoutClass::from_counters(0, 0, 0),
            PunchTimeoutClass::NoResponse
        );
        assert_eq!(
            PunchTimeoutClass::from_counters(0, 3, 0),
            PunchTimeoutClass::UnverifiedTraffic
        );
        assert_eq!(
            PunchTimeoutClass::from_counters(0, 0, 5),
            PunchTimeoutClass::UnverifiedTraffic
        );
        assert_eq!(
            PunchTimeoutClass::from_counters(2, 3, 5),
            PunchTimeoutClass::ProbesSeenNoAck
        );
    }

    #[tokio::test]
    async fn v3_garbage_signature_flood_stays_within_budget() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let attacker = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let attacker_addr = attacker.local_addr().unwrap();
        let cookie = [0x31u8; COOKIE_LEN];
        let peer_key = v3_key(7);

        let flood = tokio::spawn(async move {
            // Wait for the first probe so the punch is running.
            let mut buf = [0u8; RECV_BUF_LEN];
            let (_, from) = attacker.recv_from(&mut buf).await.unwrap();
            let stop = tokio::time::Instant::now() + Duration::from_millis(250);
            let mut seq = 1u32;
            while tokio::time::Instant::now() < stop {
                for _ in 0..32 {
                    let packet = PunchV3Packet {
                        kind: KIND_PROBE,
                        sender_inv: [0x77u8; INVOCATION_LEN],
                        peer_inv: [0u8; INVOCATION_LEN],
                        seq,
                        signature: SignatureBytes::from_bytes(&[0u8; SIGNATURE_LEN]),
                    };
                    let _ = attacker.send_to(&packet.encode(&cookie), from).await;
                    seq = seq.wrapping_add(1);
                    if seq == 0 {
                        seq = 1;
                    }
                }
                tokio::task::yield_now().await;
            }
        });

        let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 100);
        let started = Instant::now();
        let err = punch_v3(
            &punch_socket,
            &[attacker_addr],
            cookie,
            &v3_key(8),
            peer_key.public_key(),
            &cfg,
        )
        .await
        .unwrap_err();
        let elapsed = started.elapsed();
        flood.await.unwrap();

        match err {
            PunchError::V3TimedOut {
                acks_received,
                verifies,
                signature_rejections,
                verify_budget_drops,
                ..
            } => {
                assert_eq!(acks_received, 0);
                assert!(verifies > 0, "the flood must have reached verification");
                assert_eq!(signature_rejections, verifies);
                let windows = cfg.timeout.as_millis() / cfg.probe_interval.as_millis() + 2;
                assert!(
                    u128::from(verifies) <= u128::from(MAX_VERIFIES_PER_ROUND) * windows,
                    "verifies {verifies} exceeded the budget"
                );
                assert!(
                    verify_budget_drops > 0,
                    "the flood should exhaust the per-interval budget"
                );
            }
            other => panic!("expected v3 timeout, got {other:?}"),
        }
        assert!(
            elapsed < Duration::from_millis(600),
            "the flood extended the deadline: {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn two_sockets_punch_through() {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let cookie = [7u8; COOKIE_LEN];
        let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
        let a_targets = [b_addr];
        let b_targets = [a_addr];
        let (ra, rb) = tokio::join!(
            punch(&a, &a_targets, cookie, &cfg),
            punch(&b, &b_targets, cookie, &cfg)
        );
        let ra = ra.unwrap();
        let rb = rb.unwrap();
        assert_eq!(ra.peer_addr, b_addr);
        assert_eq!(rb.peer_addr, a_addr);
        assert!(ra.acks_received + ra.done_received + ra.done_acks_received >= 1);
        assert!(rb.acks_received + rb.done_received + rb.done_acks_received >= 1);
    }

    #[tokio::test]
    async fn deterministic_peer_completes_with_done_handshake() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cookie = [11u8; COOKIE_LEN];
        let peer_inv = [0x33u8; INVOCATION_LEN];
        let peer_task = tokio::spawn(async move {
            let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
            let ack = PunchPacket {
                kind: KIND_ACK,
                sender_inv: peer_inv,
                peer_inv: probe.sender_inv,
                seq: probe.seq,
            };
            peer.send_to(&ack.encode(&cookie), from).await.unwrap();
            let (done, from) = recv_kind(&peer, &cookie, KIND_DONE).await;
            assert_eq!(done.peer_inv, peer_inv);
            assert_eq!(done.seq, probe.seq);
            let done_ack = PunchPacket {
                kind: KIND_DONE_ACK,
                sender_inv: peer_inv,
                peer_inv: done.sender_inv,
                seq: done.seq,
            };
            peer.send_to(&done_ack.encode(&cookie), from).await.unwrap();
        });
        let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
        let targets = [peer_addr];
        let result = punch(&punch_socket, &targets, cookie, &cfg).await.unwrap();
        peer_task.await.unwrap();
        assert_eq!(result.peer_addr, peer_addr);
        assert!(result.acks_received >= 1);
        assert!(result.done_sent >= BURST);
        assert!(result.done_acks_received >= 1);
    }

    #[tokio::test]
    async fn done_completes_without_a_prior_ack() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let punch_addr = punch_socket.local_addr().unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cookie = [12u8; COOKIE_LEN];
        let peer_inv = [0x44u8; INVOCATION_LEN];
        let peer_task = tokio::spawn(async move {
            // Prove the outbound path with a probe, learn the punch
            // invocation from its ack, then complete with DONE alone.
            let probe = PunchPacket {
                kind: KIND_PROBE,
                sender_inv: peer_inv,
                peer_inv: [0u8; INVOCATION_LEN],
                seq: 1,
            };
            peer.send_to(&probe.encode(&cookie), punch_addr)
                .await
                .unwrap();
            let (ack, from) = recv_kind(&peer, &cookie, KIND_ACK).await;
            assert_eq!(ack.peer_inv, peer_inv);
            let done = PunchPacket {
                kind: KIND_DONE,
                sender_inv: peer_inv,
                peer_inv: ack.sender_inv,
                seq: ack.seq,
            };
            peer.send_to(&done.encode(&cookie), from).await.unwrap();
        });
        let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
        let targets = [peer_addr];
        let result = punch(&punch_socket, &targets, cookie, &cfg).await.unwrap();
        peer_task.await.unwrap();
        assert_eq!(result.peer_addr, peer_addr);
        assert_eq!(result.done_received, 1);
    }

    #[tokio::test]
    async fn duplicated_acks_do_not_end_the_drain() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cookie = [13u8; COOKIE_LEN];
        let peer_inv = [0x55u8; INVOCATION_LEN];
        let peer_task = tokio::spawn(async move {
            let (probe, from) = recv_kind(&peer, &cookie, KIND_PROBE).await;
            let ack = PunchPacket {
                kind: KIND_ACK,
                sender_inv: peer_inv,
                peer_inv: probe.sender_inv,
                seq: probe.seq,
            };
            let bytes = ack.encode(&cookie);
            // Far more copies than the old burst threshold.
            for _ in 0..8 {
                peer.send_to(&bytes, from).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        });
        let cfg = config(Duration::from_secs(2), Duration::from_millis(50), 100);
        let started = tokio::time::Instant::now();
        let targets = [peer_addr];
        let result = punch(&punch_socket, &targets, cookie, &cfg).await.unwrap();
        let elapsed = started.elapsed();
        peer_task.abort();
        assert_eq!(result.peer_addr, peer_addr);
        // The old heuristic exited immediately; V2 waits for the bounded
        // drain because no DONE_ACK ever arrives.
        assert!(
            elapsed >= Duration::from_millis(100),
            "returned after {elapsed:?}"
        );
        assert!(elapsed < Duration::from_millis(600), "{elapsed:?}");
    }

    #[tokio::test]
    async fn stale_ack_from_previous_invocation_is_rejected() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let punch_addr = punch_socket.local_addr().unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cookie = [14u8; COOKIE_LEN];
        let stale = PunchPacket {
            kind: KIND_ACK,
            sender_inv: [0x66u8; INVOCATION_LEN],
            peer_inv: [0x77u8; INVOCATION_LEN],
            seq: 1,
        };
        peer.send_to(&stale.encode(&cookie), punch_addr)
            .await
            .unwrap();
        let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 20);
        let targets = [peer_addr];
        match punch(&punch_socket, &targets, cookie, &cfg).await {
            Err(PunchError::TimedOut { acks_received, .. }) => assert_eq!(acks_received, 0),
            other => panic!("expected timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn done_without_matching_evidence_is_rejected() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let punch_addr = punch_socket.local_addr().unwrap();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let cookie = [15u8; COOKIE_LEN];
        // Wrong target invocation, and a sequence never acknowledged.
        let bogus = PunchPacket {
            kind: KIND_DONE,
            sender_inv: [0x88u8; INVOCATION_LEN],
            peer_inv: [0x99u8; INVOCATION_LEN],
            seq: 1,
        };
        peer.send_to(&bogus.encode(&cookie), punch_addr)
            .await
            .unwrap();
        let cfg = config(Duration::from_millis(300), Duration::from_millis(20), 20);
        let targets = [peer_addr];
        match punch(&punch_socket, &targets, cookie, &cfg).await {
            Err(PunchError::TimedOut { done_received, .. }) => assert_eq!(done_received, 0),
            other => panic!("expected timeout, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn dead_candidate_does_not_prevent_live_candidate() {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let dead_port = {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.local_addr().unwrap().port()
        };
        let dead = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), dead_port);
        let cookie = [8u8; COOKIE_LEN];
        let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
        let a_targets = [dead, b_addr];
        let b_targets = [a_addr];
        let (ra, rb) = tokio::join!(
            punch(&a, &a_targets, cookie, &cfg),
            punch(&b, &b_targets, cookie, &cfg)
        );
        assert_eq!(ra.unwrap().peer_addr, b_addr);
        rb.unwrap();
    }

    #[test]
    fn targets_preserve_priority_order_and_drop_duplicates() {
        let a: SocketAddr = "203.0.113.9:1000".parse().unwrap();
        let b: SocketAddr = "198.51.100.4:2000".parse().unwrap();
        let c: SocketAddr = "192.0.2.7:3000".parse().unwrap();
        assert_eq!(normalize_targets(&[a, b, a, c, b], None), vec![a, b, c]);
        // Non-unicast destinations are never probed.
        for text in [
            "127.0.0.1:0",
            "0.0.0.0:9",
            "[::]:9",
            "224.0.0.1:9",
            "[ff02::1]:9",
            "255.255.255.255:9",
            "[::ffff:0.0.0.0]:9",
        ] {
            let addr: SocketAddr = text.parse().unwrap();
            assert!(
                normalize_targets(&[addr], None).is_empty(),
                "{text} should be dropped"
            );
        }
        // Loopback stays usable for tests and link-local is the caller's
        // problem (a scope id in the socket address can make it work).
        assert_eq!(
            normalize_targets(&[SocketAddr::from((Ipv4Addr::LOCALHOST, 7))], None),
            vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 7))]
        );
    }

    #[test]
    fn targets_fit_the_local_family_and_collapse_after_fitting() {
        let plain: SocketAddr = "192.0.2.7:3000".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:3000".parse().unwrap();
        let native6: SocketAddr = "[2001:db8::1]:3000".parse().unwrap();

        // On an IPv4 socket a mapped target becomes plain IPv4, collapses
        // with the plain duplicate, and native IPv6 is dropped.
        assert_eq!(
            normalize_targets(
                &[mapped, native6, plain, mapped],
                Some(IpAddr::V4(Ipv4Addr::LOCALHOST))
            ),
            vec![plain]
        );
        // On an IPv6 socket plain IPv4 is mapped up; both forms collapse.
        assert_eq!(
            normalize_targets(&[plain, mapped], Some(IpAddr::V6(Ipv6Addr::LOCALHOST))),
            vec![mapped]
        );
        // Unknown local family keeps the caller's addresses untouched.
        assert_eq!(
            normalize_targets(&[plain, native6], None),
            vec![plain, native6]
        );
    }

    #[test]
    fn extreme_durations_are_rejected() {
        let mut cfg = PunchConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.timeout = MAX_TIMEOUT + Duration::from_secs(1);
        assert!(matches!(cfg.validate(), Err(PunchError::BadConfig)));
        cfg.timeout = MAX_TIMEOUT;
        cfg.probe_interval = MAX_TIMEOUT;
        assert!(cfg.validate().is_ok());
        cfg.probe_interval = MAX_TIMEOUT + Duration::from_secs(1);
        assert!(matches!(cfg.validate(), Err(PunchError::BadConfig)));
    }

    #[test]
    fn socket_error_classification() {
        use std::io::{Error, ErrorKind};
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionRefused,
            ErrorKind::HostUnreachable,
            ErrorKind::NetworkUnreachable,
        ] {
            assert!(is_transient_udp_error(&Error::from(kind)), "{kind:?}");
        }
        assert!(!is_transient_udp_error(&Error::from(
            ErrorKind::PermissionDenied
        )));
        assert!(crate::is_oversized_datagram_error(
            &Error::from_raw_os_error(10040)
        ));
        assert!(!crate::is_oversized_datagram_error(
            &Error::from_raw_os_error(10054)
        ));
    }

    #[tokio::test]
    async fn unreachable_candidate_does_not_abort_punch() {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        // An IPv6 target on an IPv4 socket fails to send on some platforms and
        // is silently unroutable on others. Either way the live candidate wins.
        let unreachable: SocketAddr = "[2001:db8::1]:9".parse().unwrap();
        let cookie = [4u8; COOKIE_LEN];
        let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 100);
        let a_targets = [unreachable, b_addr];
        let b_targets = [a_addr];
        let (ra, rb) = tokio::join!(
            punch(&a, &a_targets, cookie, &cfg),
            punch(&b, &b_targets, cookie, &cfg)
        );
        assert_eq!(ra.unwrap().peer_addr, b_addr);
        rb.unwrap();
    }

    #[tokio::test]
    async fn queued_datagrams_are_drained_within_one_round() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let cookie = [3u8; COOKIE_LEN];
        let sender_inv = [0x21u8; INVOCATION_LEN];
        // Once the punch probes, the peer queues ten probes and then a valid
        // ack. The ack is behind the queue, so only the bounded drain of
        // already-queued datagrams can see it in this round.
        let flood = tokio::spawn(async move {
            let (probe, from) = recv_kind(&sender, &cookie, KIND_PROBE).await;
            for seq in 1..=10 {
                let packet = PunchPacket {
                    kind: KIND_PROBE,
                    sender_inv,
                    peer_inv: [0u8; INVOCATION_LEN],
                    seq,
                };
                sender.send_to(&packet.encode(&cookie), from).await.unwrap();
            }
            let ack = PunchPacket {
                kind: KIND_ACK,
                sender_inv,
                peer_inv: probe.sender_inv,
                seq: probe.seq,
            };
            sender.send_to(&ack.encode(&cookie), from).await.unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
        });
        let cfg = config(Duration::from_secs(2), Duration::from_millis(50), 10);
        let started = tokio::time::Instant::now();
        let targets = [sender_addr];
        let result = punch(&punch_socket, &targets, cookie, &cfg).await.unwrap();
        flood.abort();
        assert_eq!(result.peer_addr, sender_addr);
        // Without draining, the ack sits behind ten probes and takes about
        // ten probe intervals.
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn oversized_datagram_does_not_abort_punch() {
        let punch_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender_addr = sender.local_addr().unwrap();
        let cookie = [6u8; COOKIE_LEN];
        let sender_inv = [0x22u8; INVOCATION_LEN];
        let task = tokio::spawn(async move {
            let (probe, from) = recv_kind(&sender, &cookie, KIND_PROBE).await;
            // Larger than the receive buffer: on Windows this used to surface
            // as WSAEMSGSIZE and abort the punch.
            sender.send_to(&vec![0u8; 4096], from).await.unwrap();
            let ack = PunchPacket {
                kind: KIND_ACK,
                sender_inv,
                peer_inv: probe.sender_inv,
                seq: probe.seq,
            };
            sender.send_to(&ack.encode(&cookie), from).await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
        });
        let cfg = config(Duration::from_secs(2), Duration::from_millis(20), 10);
        let targets = [sender_addr];
        let result = punch(&punch_socket, &targets, cookie, &cfg).await.unwrap();
        task.abort();
        assert_eq!(result.peer_addr, sender_addr);
    }

    #[tokio::test]
    async fn punch_survives_packet_loss_and_jitter() {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let cookie = [9u8; COOKIE_LEN];
        let b_inv = [0x23u8; INVOCATION_LEN];
        // The peer keeps answering probes. A second full punch could stop
        // acknowledging once it wins, which makes a relay test racy.
        let responder = tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_LEN];
            loop {
                let Ok((len, from)) = b.recv_from(&mut buf).await else {
                    break;
                };
                let Some(probe) = PunchPacket::decode(&buf[..len], &cookie) else {
                    continue;
                };
                if probe.kind == KIND_PROBE {
                    let ack = PunchPacket {
                        kind: KIND_ACK,
                        sender_inv: b_inv,
                        peer_inv: probe.sender_inv,
                        seq: probe.seq,
                    };
                    let _ = b.send_to(&ack.encode(&cookie), from).await;
                }
            }
        });
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_LEN];
            let mut seen = 0u32;
            loop {
                let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                    break;
                };
                seen = seen.wrapping_add(1);
                // Deterministic one-in-three loss plus scheduling jitter.
                if seen.is_multiple_of(3) {
                    continue;
                }
                let dest = if from == a_addr {
                    b_addr
                } else if from == b_addr {
                    a_addr
                } else {
                    continue;
                };
                sleep(Duration::from_millis(2)).await;
                if relay.send_to(&buf[..len], dest).await.is_err() {
                    break;
                }
            }
        });
        let cfg = config(Duration::from_secs(3), Duration::from_millis(20), 100);
        let targets = [relay_addr];
        let result = punch(&a, &targets, cookie, &cfg).await.unwrap();
        relay_task.abort();
        responder.abort();
        assert_eq!(result.peer_addr, relay_addr);
        assert!(result.probes_sent >= 1);
    }

    #[tokio::test]
    async fn mismatched_cookie_times_out() {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b_addr = b.local_addr().unwrap();
        let cfg = config(Duration::from_millis(200), Duration::from_millis(20), 10);
        let listener = tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_LEN];
            let _ = b.recv_from(&mut buf).await;
        });
        let targets = [b_addr];
        let err = punch(&a, &targets, [1u8; COOKIE_LEN], &cfg)
            .await
            .unwrap_err();
        assert!(matches!(err, PunchError::TimedOut { .. }));
        listener.await.unwrap();
    }

    #[tokio::test]
    async fn no_candidates_rejected() {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let err = punch(&a, &[], [0u8; COOKIE_LEN], &PunchConfig::default())
            .await
            .unwrap_err();
        assert!(matches!(err, PunchError::NoCandidates));
    }

    #[test]
    fn cookie_is_symmetric() {
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4000);
        let a = verified(addr, 1, [1u8; 16]);
        let b = verified(addr, 2, [2u8; 16]);
        assert_eq!(punch_cookie(&a, &b), punch_cookie(&b, &a));
        let c = verified(addr, 3, [3u8; 16]);
        assert_ne!(punch_cookie(&a, &b), punch_cookie(&a, &c));
    }

    fn percentile(sorted: &[Duration], p: f64) -> Duration {
        let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
        sorted[idx]
    }

    /// What the benchmark relay drops.
    #[derive(Clone, Copy, Debug)]
    enum DropRule {
        Clean,
        /// Every ack from A to B. B can only complete through A's DONE.
        AllAcksAToB,
        /// The first `n` DONE datagrams from A to B.
        FirstDone(u32),
    }

    /// One punch pair through a loopback relay with a deterministic drop rule.
    ///
    /// Returns the per-side elapsed time (each future timed on its own while
    /// both run concurrently) and whether each side completed.
    async fn relay_pair(rule: DropRule, interval: Duration) -> (Duration, Duration, bool, bool) {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let cookie = [21u8; COOKIE_LEN];
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_LEN];
            let mut dropped_done = 0u32;
            loop {
                let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                    break;
                };
                let a_to_b = from == a_addr;
                let dest = if a_to_b {
                    b_addr
                } else if from == b_addr {
                    a_addr
                } else {
                    continue;
                };
                if let Some(packet) = PunchPacket::decode(&buf[..len], &cookie) {
                    let drop = match rule {
                        DropRule::Clean => false,
                        DropRule::AllAcksAToB => a_to_b && packet.kind == KIND_ACK,
                        DropRule::FirstDone(n) => {
                            if a_to_b && packet.kind == KIND_DONE && dropped_done < n {
                                dropped_done += 1;
                                true
                            } else {
                                false
                            }
                        }
                    };
                    if drop {
                        continue;
                    }
                }
                if relay.send_to(&buf[..len], dest).await.is_err() {
                    break;
                }
            }
        });
        let cfg = config(Duration::from_millis(500), interval, 100);
        let targets = [relay_addr];
        let a_timed = async {
            let started = tokio::time::Instant::now();
            let result = punch(&a, &targets, cookie, &cfg).await;
            (started.elapsed(), result)
        };
        let b_timed = async {
            let started = tokio::time::Instant::now();
            let result = punch(&b, &targets, cookie, &cfg).await;
            (started.elapsed(), result)
        };
        let ((a_took, ra), (b_took, rb)) = tokio::join!(a_timed, b_timed);
        relay_task.abort();
        (a_took, b_took, ra.is_ok(), rb.is_ok())
    }

    /// The same relay benchmark over authenticated v3 datagrams.
    async fn relay_pair_v3(rule: DropRule, interval: Duration) -> (Duration, Duration, bool, bool) {
        let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let a_addr = a.local_addr().unwrap();
        let b_addr = b.local_addr().unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let a_key = v3_key(0xa1);
        let b_key = v3_key(0xb2);
        let a_public = a_key.public_key();
        let b_public = b_key.public_key();
        let cookie = [22u8; COOKIE_LEN];
        let relay_task = tokio::spawn(async move {
            let mut buf = [0u8; RECV_BUF_LEN];
            let mut dropped_done = 0u32;
            loop {
                let Ok((len, from)) = relay.recv_from(&mut buf).await else {
                    break;
                };
                let a_to_b = from == a_addr;
                let dest = if a_to_b {
                    b_addr
                } else if from == b_addr {
                    a_addr
                } else {
                    continue;
                };
                if let Some(packet) = PunchV3Packet::parse(&buf[..len], &cookie) {
                    let drop = match rule {
                        DropRule::Clean => false,
                        DropRule::AllAcksAToB => a_to_b && packet.kind == KIND_ACK,
                        DropRule::FirstDone(n) => {
                            if a_to_b && packet.kind == KIND_DONE && dropped_done < n {
                                dropped_done += 1;
                                true
                            } else {
                                false
                            }
                        }
                    };
                    if drop {
                        continue;
                    }
                }
                if relay.send_to(&buf[..len], dest).await.is_err() {
                    break;
                }
            }
        });
        let cfg = config(Duration::from_millis(500), interval, 100);
        let targets = [relay_addr];
        let a_timed = async {
            let started = tokio::time::Instant::now();
            let result = punch_v3(&a, &targets, cookie, &a_key, b_public, &cfg).await;
            (started.elapsed(), result)
        };
        let b_timed = async {
            let started = tokio::time::Instant::now();
            let result = punch_v3(&b, &targets, cookie, &b_key, a_public, &cfg).await;
            (started.elapsed(), result)
        };
        let ((a_took, ra), (b_took, rb)) = tokio::join!(a_timed, b_timed);
        relay_task.abort();
        (a_took, b_took, ra.is_ok(), rb.is_ok())
    }

    /// Punch completion over the same scenarios, V2 and V3, plus the measured
    /// Ed25519 cost. Release mode:
    /// `cargo test --release -p vecspear-connectivity --lib -- --ignored --nocapture`
    #[ignore = "benchmark; run with --ignored --nocapture"]
    #[tokio::test]
    async fn bench_punch_completion() {
        const SAMPLES: usize = 20;
        println!(
            "packet bytes: v2 {PACKET_LEN}, v3 {PACKET_V3_LEN} (+{}); \
             structural amplification (same size each direction): \
             probe->ack 1.0, done->done-ack {BURST}.0, first ack->done at most {} copies",
            PACKET_V3_LEN - PACKET_LEN,
            BURST * ACK_DRAIN_INTERVALS,
        );
        for interval in [Duration::from_millis(20), Duration::from_millis(100)] {
            for (label, rule) in [
                ("clean", DropRule::Clean),
                ("one-sided ack loss", DropRule::AllAcksAToB),
                ("first done burst lost", DropRule::FirstDone(BURST)),
            ] {
                let mut a_elapsed = Vec::with_capacity(SAMPLES);
                let mut b_elapsed = Vec::with_capacity(SAMPLES);
                let mut both = 0;
                for _ in 0..SAMPLES {
                    let (a_took, b_took, a, b) = relay_pair(rule, interval).await;
                    a_elapsed.push(a_took);
                    b_elapsed.push(b_took);
                    if a && b {
                        both += 1;
                    }
                }
                a_elapsed.sort();
                b_elapsed.sort();
                println!(
                    "v2 interval {interval:>5?} {label:20} both-succeed {both}/{SAMPLES} \
                     a p50 {:?} p95 {:?} b p50 {:?} p95 {:?}",
                    percentile(&a_elapsed, 0.50),
                    percentile(&a_elapsed, 0.95),
                    percentile(&b_elapsed, 0.50),
                    percentile(&b_elapsed, 0.95),
                );
            }
        }
        for interval in [Duration::from_millis(20), Duration::from_millis(100)] {
            for (label, rule) in [
                ("clean", DropRule::Clean),
                ("one-sided ack loss", DropRule::AllAcksAToB),
                ("first done burst lost", DropRule::FirstDone(BURST)),
            ] {
                let mut a_elapsed = Vec::with_capacity(SAMPLES);
                let mut b_elapsed = Vec::with_capacity(SAMPLES);
                let mut both = 0;
                for _ in 0..SAMPLES {
                    let (a_took, b_took, a, b) = relay_pair_v3(rule, interval).await;
                    a_elapsed.push(a_took);
                    b_elapsed.push(b_took);
                    if a && b {
                        both += 1;
                    }
                }
                a_elapsed.sort();
                b_elapsed.sort();
                println!(
                    "v3 interval {interval:>5?} {label:20} both-succeed {both}/{SAMPLES} \
                     a p50 {:?} p95 {:?} b p50 {:?} p95 {:?}",
                    percentile(&a_elapsed, 0.50),
                    percentile(&a_elapsed, 0.95),
                    percentile(&b_elapsed, 0.50),
                    percentile(&b_elapsed, 0.95),
                );
            }
        }

        // Per-packet Ed25519 cost on this machine, in release mode.
        const CRYPTO_SAMPLES: u32 = 1000;
        let key = v3_key(0x5a);
        let public = key.public_key();
        let cookie = [0x42u8; COOKIE_LEN];
        let started = Instant::now();
        for seq in 1..=CRYPTO_SAMPLES {
            let signed = PunchV3Packet::sign(
                KIND_PROBE,
                [1u8; INVOCATION_LEN],
                [0u8; INVOCATION_LEN],
                seq,
                &cookie,
                &key,
            )
            .unwrap();
            std::hint::black_box(&signed);
        }
        let sign = started.elapsed() / CRYPTO_SAMPLES;
        let bytes = PunchV3Packet::sign(
            KIND_PROBE,
            [1u8; INVOCATION_LEN],
            [0u8; INVOCATION_LEN],
            1,
            &cookie,
            &key,
        )
        .unwrap();
        let packet = PunchV3Packet::parse(&bytes, &cookie).unwrap();
        let started = Instant::now();
        for _ in 0..CRYPTO_SAMPLES {
            std::hint::black_box(packet.verify(&cookie, public));
        }
        let verify = started.elapsed() / CRYPTO_SAMPLES;
        println!(
            "v3 ed25519 per packet: sign {sign:?} verify {verify:?} ({CRYPTO_SAMPLES} samples each)"
        );
    }
}

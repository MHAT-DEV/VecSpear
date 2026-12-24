//! Two-process direct-connection demo and probe.
//!
//! Ticket exchange can be automatic through a shared directory (same host or
//! shared filesystem) or manual through stdin/CLI text for two physical
//! devices. Every attempt emits a JSON Lines record with candidate selection,
//! timings and a typed outcome, plus a summary with percentiles.
//!
//! No relay or server is involved. Payload text is never logged.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use serde_json::{json, Value};
use tokio::time::{sleep, timeout, Instant};
use vecspear_connectivity::candidate::{Candidate, CandidatePolicy};
use vecspear_connectivity::ticket::{Ticket, TicketReplayCache};
use vecspear_connectivity::PunchError;
use vecspear_identity::DeviceKey;
use vecspear_protocol::{ack_control, parse_ack_control, Frame, Ping, Pong};
use vecspear_runtime::{Node, NodeConfig, NodeDiagnostic, NodeError, PeerSession, SessionMetrics};
use vecspear_transport::{SessionError, TransportError};

/// Machine-readable schema version for every JSON event.
///
/// Additive fields do not change the version: existing consumers keep working
/// when they ignore fields they do not know.
const SCHEMA: &str = "vecspear.netprobe/1";
/// Punch wire protocol version, from the packet magic (`VSPUNCH2`).
const PUNCH_PROTOCOL: &str = "v2";
/// Fixed Punch V2 datagram size in bytes.
const PUNCH_PACKET_BYTES: u64 = 45;
/// Phase names, in pipeline order, used by every attempt record.
const PHASE_NAMES: [&str; 6] = ["discovery", "stun", "punch", "quic", "auth", "messages"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Role {
    Dial,
    Listen,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Dial => "dial",
            Self::Listen => "listen",
        }
    }

    fn peer(self) -> Self {
        match self {
            Self::Dial => Self::Listen,
            Self::Listen => Self::Dial,
        }
    }
}

/// Network class of the field run, recorded verbatim in the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum NetworkClass {
    Lan,
    HomeNat,
    Cgnat,
    Other,
}

impl NetworkClass {
    fn as_str(self) -> &'static str {
        match self {
            Self::Lan => "lan",
            Self::HomeNat => "home-nat",
            Self::Cgnat => "cgnat",
            Self::Other => "other",
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "two-peers",
    version,
    about = "VecSpear two-process direct QUIC demo"
)]
struct Args {
    /// Whether this process dials or listens.
    #[arg(long, value_enum)]
    role: Role,
    /// Network class under test, for example lan, home-nat or cgnat.
    #[arg(long, value_enum, default_value_t = NetworkClass::Other)]
    network_class: NetworkClass,
    /// Device label for the field report (free text, no secrets).
    #[arg(long)]
    device: Option<String>,
    /// OS label for the field report; defaults to this build's OS.
    #[arg(long)]
    os: Option<String>,
    /// Directory for automatic ticket exchange (same host/shared filesystem).
    #[arg(long, conflicts_with_all = ["peer_ticket", "peer_ticket_stdin"])]
    dir: Option<PathBuf>,
    /// Peer ticket text (for example pasted from another device).
    #[arg(long, conflicts_with = "peer_ticket_stdin")]
    peer_ticket: Option<String>,
    /// Print our ticket, then read the peer ticket from stdin.
    #[arg(long)]
    peer_ticket_stdin: bool,
    /// UDP bind address.
    #[arg(long, default_value = "127.0.0.1:0")]
    bind: SocketAddr,
    /// IP advertised in the ticket when binding a wildcard address.
    #[arg(long)]
    advertise: Option<IpAddr>,
    /// Pick the advertised IP by routing a probe socket to this address.
    ///
    /// Useful in a lab where the local interface address changes mid-run and a
    /// fixed `--advertise` value would go stale. The probe sends no packets.
    #[arg(long, conflicts_with = "advertise")]
    advertise_route: Option<IpAddr>,
    /// STUN server (host:port or ip:port); repeatable.
    #[arg(long)]
    stun: Vec<String>,
    /// Permit loopback candidates (same-host demos and tests).
    #[arg(long)]
    allow_loopback: bool,
    /// Number of attempts; more than one requires --dir.
    #[arg(long, default_value_t = 1)]
    attempts: u32,
    /// Treat attempts as recovery rounds: one stable identity, stable message
    /// ids and cross-round duplicate accounting. Requires --dir and --attempts
    /// of at least 2.
    #[arg(long)]
    recovery: bool,
    /// Delay between recovery rounds, giving an external lab time to renumber
    /// or filter the path.
    #[arg(long, default_value_t = 0)]
    attempt_delay_ms: u64,
    /// Append live attempt phases to this file (`attempt<TAB>phase` per line).
    ///
    /// The net-sim scripts use it to act during a named phase instead of
    /// guessing with sleeps. No address or secret is written.
    #[arg(long)]
    phase_log: Option<PathBuf>,
    /// Messages sent in each direction per attempt.
    #[arg(long, default_value_t = 3)]
    messages: u32,
    /// Seconds to wait for the peer ticket.
    #[arg(long, default_value_t = 30)]
    wait_secs: u64,
    /// Hole-punch deadline in seconds.
    #[arg(long, default_value_t = 15)]
    punch_secs: u64,
    /// QUIC connection deadline in seconds (dial and accept).
    #[arg(long, default_value_t = 10)]
    connect_secs: u64,
    /// VecSpear authentication deadline in seconds.
    #[arg(long, default_value_t = 10)]
    handshake_secs: u64,
    /// Emit JSON Lines events on stdout.
    #[arg(long)]
    json: bool,
    /// Also write JSON Lines events to this file.
    #[arg(long)]
    json_out: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExchangeMode {
    Directory,
    PeerTicket,
    Stdin,
}

impl ExchangeMode {
    fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::PeerTicket => "peer-ticket",
            Self::Stdin => "stdin",
        }
    }
}

impl Args {
    fn exchange_mode(&self) -> Result<ExchangeMode, String> {
        match (
            self.dir.is_some(),
            self.peer_ticket.is_some(),
            self.peer_ticket_stdin,
        ) {
            (true, false, false) => Ok(ExchangeMode::Directory),
            (false, true, false) => Ok(ExchangeMode::PeerTicket),
            (false, false, true) => Ok(ExchangeMode::Stdin),
            _ => Err(
                "select exactly one ticket exchange mode: --dir, --peer-ticket or --peer-ticket-stdin"
                    .into(),
            ),
        }
    }
}

#[derive(Debug)]
struct Failure {
    kind: String,
    detail: String,
    punch: Option<Value>,
    /// Phase trace filled in by the attempt pipeline; `None` until known.
    phases: Option<Value>,
}

impl Failure {
    fn new(kind: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            detail: detail.into(),
            punch: None,
            phases: None,
        }
    }

    fn with_phases(mut self, phases: Value) -> Self {
        self.phases = Some(phases);
        self
    }

    fn stage(&self) -> &'static str {
        failure_stage(&self.kind)
    }
}

fn failure_stage(kind: &str) -> &'static str {
    match kind {
        "ticket_encode" | "ticket_exchange" | "ticket_invalid" | "ticket_expired"
        | "replay_rejected" | "self_connection" | "config" => "ticket",
        "no_candidates" | "punch_timeout" | "punch_error" => "punch",
        "quic_connect_timeout" | "quic_connection_error" | "transport_error" => "quic",
        "auth_timeout" | "auth_error" | "peer_identity_mismatch" | "session_error" => "auth",
        "message_exchange" => "message",
        _ => "other",
    }
}

/// What the punch phase did, independent of the later QUIC/auth/message result.
///
/// `succeeded` is inferred for failures after the punch stage because the
/// pipeline is strictly punch -> QUIC -> auth -> message. `not_attempted` and
/// `unknown` are kept apart so a report cannot turn a setup error into a
/// punch failure.
fn punch_status(kind: &str) -> &'static str {
    match kind {
        "quic_connect_timeout"
        | "quic_connection_error"
        | "transport_error"
        | "auth_timeout"
        | "auth_error"
        | "peer_identity_mismatch"
        | "session_error"
        | "message_exchange" => "succeeded",
        "punch_timeout" | "punch_error" => "failed",
        "ticket_encode" | "ticket_exchange" | "ticket_invalid" | "ticket_expired"
        | "replay_rejected" | "self_connection" | "config" | "no_candidates" => "not_attempted",
        _ => "unknown",
    }
}

impl From<NodeError> for Failure {
    fn from(err: NodeError) -> Self {
        let punch = match &err {
            NodeError::Punch(PunchError::TimedOut {
                probes_sent,
                probes_received,
                acks_received,
                done_sent,
                done_received,
                done_acks_received,
                send_errors,
            }) => Some(json!({
                "protocol": PUNCH_PROTOCOL,
                "packet_bytes": PUNCH_PACKET_BYTES,
                "probes_sent": probes_sent,
                "probes_received": probes_received,
                "acks_received": acks_received,
                "done_sent": done_sent,
                "done_received": done_received,
                "done_acks_received": done_acks_received,
                "send_errors": send_errors,
                "completion_evidence": completion_evidence(*acks_received, *done_received, *done_acks_received),
            })),
            _ => None,
        };
        Self {
            kind: classify_node_error(&err).to_string(),
            detail: err.to_string(),
            punch,
            phases: None,
        }
    }
}

/// Strongest Punch V2 completion evidence present in the counters.
///
/// `done_ack` proves the peer accepted our completion, `done` proves it asked
/// us to complete, `ack` proves only that a probe/ack round trip worked, and
/// `none` means no punch packet came back.
fn completion_evidence(acks: u32, done: u32, done_acks: u32) -> &'static str {
    if done_acks > 0 {
        "done_ack"
    } else if done > 0 {
        "done"
    } else if acks > 0 {
        "ack"
    } else {
        "none"
    }
}

fn classify_node_error(err: &NodeError) -> &'static str {
    match err {
        NodeError::NoCandidates { .. } => "no_candidates",
        NodeError::Ticket(vecspear_connectivity::ticket::TicketError::Expired { .. }) => {
            "ticket_expired"
        }
        NodeError::Ticket(_) => "ticket_invalid",
        NodeError::Punch(PunchError::TimedOut { .. }) => "punch_timeout",
        NodeError::Punch(_) => "punch_error",
        NodeError::Transport(TransportError::ConnectTimeout) => "quic_connect_timeout",
        NodeError::Transport(TransportError::HandshakeTimeout) => "auth_timeout",
        NodeError::Transport(TransportError::Session(SessionError::PeerMismatch { .. })) => {
            "peer_identity_mismatch"
        }
        NodeError::Transport(TransportError::Session(_)) => "auth_error",
        NodeError::Transport(TransportError::Connection(_)) => "quic_connection_error",
        NodeError::Transport(_) => "transport_error",
        NodeError::Session(_) => "session_error",
        NodeError::Replay(_) => "replay_rejected",
        NodeError::SelfConnection => "self_connection",
        NodeError::BadConfig(_) => "config",
        _ => "other",
    }
}

/// Operator-facing explanation for one failure kind: which phase failed,
/// what it means, and whether a retry can help.
///
/// `retry.verdict` is `helps`, `may_help`, `does_not_help` or `unknown`.
fn failure_advice(kind: &str) -> Value {
    let (phase, meaning, verdict, reason) = match kind {
        "ticket_encode" => (
            "ticket",
            "the local ticket could not be encoded, so nothing was sent",
            "does_not_help",
            "this is a local error; the same input fails the same way",
        ),
        "ticket_exchange" => (
            "ticket",
            "the peer ticket did not arrive before the wait deadline",
            "helps",
            "the peer may not have started or pasted yet; retry with a longer --wait-secs",
        ),
        "ticket_invalid" => (
            "ticket",
            "the peer ticket text could not be decoded",
            "does_not_help",
            "the text is corrupt or from another protocol; copy the full ticket again",
        ),
        "ticket_expired" => (
            "ticket",
            "the peer ticket is past its expiry",
            "does_not_help",
            "tickets expire after 10 minutes; the peer must issue a fresh one",
        ),
        "replay_rejected" => (
            "ticket",
            "the peer ticket was already used",
            "does_not_help",
            "a ticket is single-use; request a new one from the peer",
        ),
        "self_connection" => (
            "ticket",
            "the peer ticket belongs to this device",
            "does_not_help",
            "run the other side as a separate process or device with its own key",
        ),
        "config" => (
            "ticket",
            "the local configuration is invalid",
            "does_not_help",
            "fix the arguments or environment; a retry repeats the error",
        ),
        "no_candidates" => (
            "discovery",
            "no usable local candidate was discovered",
            "may_help",
            "check inbound UDP permission, pass --advertise or --stun, or use --allow-loopback for a same-host demo",
        ),
        "punch_timeout" => (
            "punch",
            "no Punch V2 completion before the deadline: the peers did not open a bidirectional UDP path",
            "may_help",
            "transient loss may clear on retry; symmetric NAT or blocked UDP needs a different network",
        ),
        "punch_error" => (
            "punch",
            "the punch stopped on a local socket error",
            "helps",
            "a transient socket error often clears on retry; a persistent one points at the bind address",
        ),
        "quic_connect_timeout" => (
            "quic",
            "the punch finished but the QUIC handshake did not complete in time",
            "may_help",
            "the punched path may be one-way or the peer slow; a firewall dropping QUIC needs a rule",
        ),
        "quic_connection_error" => (
            "quic",
            "QUIC reported a connection error after the punch",
            "may_help",
            "retry once; a persistent error points at a firewall or a crashed peer",
        ),
        "transport_error" => (
            "quic",
            "a transport error ended the connection",
            "may_help",
            "retry once; persistent errors point at the network or peer",
        ),
        "auth_timeout" => (
            "auth",
            "QUIC connected but VecSpear authentication did not finish in time",
            "may_help",
            "retry; persistent failure suggests a version or identity mismatch",
        ),
        "auth_error" => (
            "auth",
            "VecSpear authentication failed",
            "does_not_help",
            "the peer identity or protocol version does not match; a retry cannot fix that",
        ),
        "peer_identity_mismatch" => (
            "auth",
            "the authenticated peer is not the device named in the ticket",
            "does_not_help",
            "the ticket and the responding device disagree; use the matching ticket",
        ),
        "session_error" => (
            "auth",
            "session setup failed after QUIC",
            "does_not_help",
            "the session state is inconsistent; restart both sides",
        ),
        "message_exchange" => (
            "messages",
            "the session was authenticated but the bidirectional message exchange did not complete",
            "may_help",
            "retry; if it repeats, check --messages and the peer's receive path",
        ),
        _ => (
            "other",
            "unclassified failure",
            "unknown",
            "inspect the failure text and the phase trace",
        ),
    };
    json!({
        "phase": phase,
        "meaning": meaning,
        "retry": { "verdict": verdict, "reason": reason },
    })
}

/// Explicit phase trace for one attempt.
///
/// Each entry is an object with at least `status`. A reader can tell a
/// punch-only result from an authenticated-but-not-messaged one without
/// inferring later phases from earlier ones.
#[derive(Debug, Clone)]
struct Phases {
    entries: BTreeMap<&'static str, Value>,
}

impl Default for Phases {
    fn default() -> Self {
        let mut entries = BTreeMap::new();
        for name in PHASE_NAMES {
            entries.insert(name, json!({ "status": "not_attempted" }));
        }
        entries.insert("discovery", json!({ "status": "unknown" }));
        entries.insert(
            "punch",
            json!({
                "status": "not_attempted",
                "protocol": PUNCH_PROTOCOL,
                "packet_bytes": PUNCH_PACKET_BYTES,
            }),
        );
        Self { entries }
    }
}

impl Phases {
    fn set(&mut self, name: &'static str, value: Value) {
        self.entries.insert(name, value);
    }

    fn status(&mut self, name: &'static str, status: &'static str) {
        self.set(name, json!({ "status": status }));
    }

    fn to_json(&self) -> Value {
        Value::Object(
            self.entries
                .iter()
                .map(|(name, value)| ((*name).to_string(), value.clone()))
                .collect(),
        )
    }

    /// Record the failing phase and mark every later phase not attempted.
    ///
    /// Upstream evidence is never overwritten: a ticket failure keeps the
    /// discovery/STUN facts already observed.
    fn apply_failure(&mut self, kind: &str, punch: Option<&Value>, args: &Args) {
        if kind == "no_candidates" {
            self.set(
                "discovery",
                json!({ "status": "failed", "reason": "no usable local candidate" }),
            );
            self.status("stun", "unknown");
            self.status("punch", "not_attempted");
            self.status("quic", "not_attempted");
            self.status("auth", "not_attempted");
            self.status("messages", "not_attempted");
            return;
        }
        match failure_stage(kind) {
            "punch" => {
                let evidence = punch
                    .and_then(|value| value.get("completion_evidence"))
                    .cloned()
                    .unwrap_or_else(|| json!("unknown"));
                self.set(
                    "punch",
                    json!({
                        "status": "failed",
                        "protocol": PUNCH_PROTOCOL,
                        "packet_bytes": PUNCH_PACKET_BYTES,
                        "deadline_secs": args.punch_secs,
                        "completion_evidence": evidence,
                        "failure_kind": kind,
                    }),
                );
                self.status("quic", "not_attempted");
                self.status("auth", "not_attempted");
                self.status("messages", "not_attempted");
            }
            "quic" => {
                self.status("punch", "succeeded");
                self.set(
                    "quic",
                    json!({
                        "status": "failed",
                        "deadline_secs": args.connect_secs,
                        "failure_kind": kind,
                    }),
                );
                self.status("auth", "not_attempted");
                self.status("messages", "not_attempted");
            }
            "auth" => {
                self.status("punch", "succeeded");
                self.status("quic", "succeeded");
                self.set(
                    "auth",
                    json!({
                        "status": "failed",
                        "deadline_secs": args.handshake_secs,
                        "failure_kind": kind,
                    }),
                );
                self.status("messages", "not_attempted");
            }
            "message" => {
                self.status("punch", "succeeded");
                self.status("quic", "succeeded");
                self.status("auth", "succeeded");
                self.set(
                    "messages",
                    json!({ "status": "failed", "failure_kind": kind }),
                );
            }
            _ => {}
        }
    }
}

struct Reporter {
    json_stdout: bool,
    file: Option<std::io::BufWriter<std::fs::File>>,
    attempt_events: u32,
}

impl Reporter {
    fn new(json_stdout: bool, file: Option<&Path>) -> Result<Self, String> {
        let file = match file {
            Some(path) => Some(std::io::BufWriter::new(
                std::fs::File::create(path)
                    .map_err(|e| format!("create {}: {e}", path.display()))?,
            )),
            None => None,
        };
        Ok(Self {
            json_stdout,
            file,
            attempt_events: 0,
        })
    }

    fn is_json(&self) -> bool {
        self.json_stdout
    }

    fn attempt_events(&self) -> u32 {
        self.attempt_events
    }

    fn emit(&mut self, event: Value) {
        if event.get("event").and_then(Value::as_str) == Some("attempt") {
            self.attempt_events += 1;
        }
        let line = serde_json::to_string(&event).expect("JSON serialization cannot fail");
        if self.json_stdout {
            println!("{line}");
        }
        if let Some(file) = &mut self.file {
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = Args::parse();
    match run(args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("two-peers failed: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(args: Args) -> Result<(), String> {
    let mode = args.exchange_mode()?;
    if args.attempts == 0 {
        return Err("--attempts must be at least 1".into());
    }
    if args.messages == 0 {
        return Err("--messages must be at least 1".into());
    }
    if args.attempts > 1 && mode != ExchangeMode::Directory {
        return Err("--attempts > 1 requires --dir (tickets must be re-exchanged)".into());
    }
    if args.recovery && (args.attempts < 2 || mode != ExchangeMode::Directory) {
        return Err("--recovery requires --attempts >= 2 and --dir".into());
    }
    if args.punch_secs == 0 || args.connect_secs == 0 || args.handshake_secs == 0 {
        return Err("--punch-secs, --connect-secs and --handshake-secs must be at least 1".into());
    }
    let os_label = args
        .os
        .clone()
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    let (stun_servers, stun_diagnostics) = resolve_stun(&args.stun).await;
    let mut reporter = Reporter::new(args.json, args.json_out.as_deref())?;

    reporter.emit(json!({
        "schema": SCHEMA,
        "event": "start",
        "ts_unix_ms": unix_ms(),
        "tool_version": env!("CARGO_PKG_VERSION"),
        "punch_protocol": PUNCH_PROTOCOL,
        "punch_packet_bytes": PUNCH_PACKET_BYTES,
        "phase_names": PHASE_NAMES,
        "role": args.role.as_str(),
        "mode": mode.as_str(),
        "network_class": args.network_class.as_str(),
        "device": args.device.as_deref(),
        "os": os_label,
        "bind": args.bind.to_string(),
        "advertise": args.advertise.map(|ip| ip.to_string()),
        "advertise_route": args.advertise_route.map(|ip| ip.to_string()),
        "stun_servers": stun_servers.iter().map(|a| a.to_string()).collect::<Vec<_>>(),
        "attempts": args.attempts,
        "recovery": args.recovery,
        "attempt_delay_ms": args.attempt_delay_ms,
        "messages_per_attempt": args.messages,
        "wait_secs": args.wait_secs,
        "deadlines_secs": {
            "ticket_wait": args.wait_secs,
            "punch": args.punch_secs,
            "connect": args.connect_secs,
            "handshake": args.handshake_secs,
            "stun_per_server": 3,
        },
    }));

    for message in stun_diagnostics {
        reporter.emit(json!({
            "schema": SCHEMA,
            "event": "diagnostic",
            "role": args.role.as_str(),
            "message": message,
        }));
    }

    let mut successes = 0u32;
    let mut totals_ms: Vec<u64> = Vec::new();
    let mut failure_kinds: BTreeMap<String, u32> = BTreeMap::new();
    let replay = std::sync::Arc::new(TicketReplayCache::with_defaults());
    // One identity for every recovery round: a retry must not look like a new
    // device. The seed is never logged and is zeroized when this scope ends.
    let identity_seed = DeviceKey::generate().export_seed();
    let mut seen_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
    let mut duplicates_suppressed = 0u32;
    let mut reconnects = 0u32;

    for attempt in 0..args.attempts {
        if attempt > 0 && args.attempt_delay_ms > 0 {
            sleep(Duration::from_millis(args.attempt_delay_ms)).await;
        }
        match run_attempt(
            &args,
            mode,
            attempt,
            &stun_servers,
            &replay,
            &identity_seed,
            &mut seen_ids,
            &mut duplicates_suppressed,
            &mut reporter,
        )
        .await
        {
            Ok(metrics) => {
                successes += 1;
                if attempt > 0 {
                    reconnects += 1;
                }
                totals_ms.push(metrics.total.as_millis() as u64);
            }
            Err(failure) => {
                if !reporter.is_json() {
                    let advice = failure_advice(&failure.kind);
                    eprintln!(
                        "attempt {attempt} failed at phase {} ({}): {} [retry: {}]",
                        failure.stage(),
                        failure.kind,
                        failure.detail,
                        advice["retry"]["verdict"].as_str().unwrap_or("unknown")
                    );
                }
                // Failures before the session (bind, ticket exchange/decode/
                // verify) returned early and would otherwise leave no attempt
                // record, making `aggregate` report `not_run` instead of
                // `failed`.
                if reporter.attempt_events() == attempt {
                    emit_attempt_failure(&mut reporter, &args, attempt, &failure);
                }
                *failure_kinds.entry(failure.kind).or_insert(0) += 1;
            }
        }
    }

    totals_ms.sort_unstable();
    let replay_metrics = replay.metrics();
    let summary = json!({
        "schema": SCHEMA,
        "event": "summary",
        "ts_unix_ms": unix_ms(),
        "role": args.role.as_str(),
        "mode": mode.as_str(),
        "network_class": args.network_class.as_str(),
        "attempts": args.attempts,
        "successes": successes,
        "failures": args.attempts - successes,
        "success_rate": (successes as f64) / (args.attempts as f64),
        "success_rate_basis": "successes / attempts (same role, this run)",
        "latency_samples": totals_ms.len(),
        "p50_total_ms": percentile(&totals_ms, 50.0),
        "p95_total_ms": percentile(&totals_ms, 95.0),
        "percentile_method": "nearest-rank over successful attempt totals",
        "percentiles_reliable": totals_ms.len() >= 5,
        "failure_kinds": failure_kinds.clone(),
        "recovery": {
            "enabled": args.recovery,
            "reconnects": reconnects,
            "duplicates_suppressed": duplicates_suppressed,
            "unique_inbound_ids": seen_ids.len(),
            "identity_stable_across_rounds": args.recovery,
            "guarantee": "at-least-once with a bounded duplicate window; not exactly once",
        },
        "replay": {
            "tracked_tickets": replay_metrics.tracked_tickets,
            "in_flight": replay_metrics.in_flight,
            "replayed": replay_metrics.replayed,
            "commits": replay_metrics.commits,
            "aborts": replay_metrics.aborts,
        },
    });
    reporter.emit(summary);
    if !reporter.is_json() {
        println!(
            "SUMMARY attempts={} successes={} failures={} p50_total_ms={:?} p95_total_ms={:?} failure_kinds={failure_kinds:?}",
            args.attempts,
            successes,
            args.attempts - successes,
            percentile(&totals_ms, 50.0),
            percentile(&totals_ms, 95.0),
        );
    }

    if successes == 0 {
        return Err("all attempts failed".into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_attempt(
    args: &Args,
    mode: ExchangeMode,
    attempt: u32,
    stun_servers: &[SocketAddr],
    replay: &std::sync::Arc<TicketReplayCache>,
    identity_seed: &[u8; 32],
    seen_ids: &mut BTreeSet<[u8; 16]>,
    duplicates_suppressed: &mut u32,
    reporter: &mut Reporter,
) -> Result<SessionMetrics, Failure> {
    let mut config = NodeConfig::new(args.bind, DeviceKey::from_seed(identity_seed));
    if let Some(route) = args.advertise_route {
        match std::net::UdpSocket::bind(("0.0.0.0", 0))
            .and_then(|probe| probe.connect((route, 9)).map(|()| probe))
            .and_then(|probe| probe.local_addr())
        {
            Ok(local) => config.advertise_ip = Some(local.ip()),
            Err(error) => {
                return Err(Failure::new(
                    "config",
                    format!("advertise-route probe failed: {error}"),
                ))
            }
        }
    }
    config.advertise_ip = config.advertise_ip.or(args.advertise);
    config.stun_servers = stun_servers.to_vec();
    config.stun_timeout = Duration::from_secs(3);
    let allow_loopback = args.allow_loopback || args.bind.ip().is_loopback();
    config.candidate_policy = CandidatePolicy {
        allow_loopback,
        ..CandidatePolicy::default()
    };
    config.punch.timeout = Duration::from_secs(args.punch_secs);
    config.transport.connect_timeout = Duration::from_secs(args.connect_secs);
    config.transport.handshake_timeout = Duration::from_secs(args.handshake_secs);
    config.replay = Some(replay.clone());
    if let Some(path) = args.phase_log.clone() {
        let (phase_tx, mut phase_rx) = tokio::sync::mpsc::channel(16);
        config.attempt_phases = Some(phase_tx);
        let attempt_no = attempt;
        tokio::spawn(async move {
            use std::io::Write as _;
            let mut file = match std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
            {
                Ok(file) => file,
                Err(_) => return,
            };
            while let Some(phase) = phase_rx.recv().await {
                let _ = writeln!(file, "{attempt_no}\t{}", phase.as_str());
                let _ = file.flush();
            }
        });
    }

    let mut phases = Phases::default();
    let node = match Node::bind(config).await {
        Ok(node) => node,
        Err(err) => {
            let failure = Failure::from(err);
            phases.apply_failure(&failure.kind, failure.punch.as_ref(), args);
            return Err(failure.with_phases(phases.to_json()));
        }
    };
    let local_addr = node.local_addr();
    let device_id = node.device_id();
    for diagnostic in node.diagnostics() {
        reporter.emit(json!({
            "schema": SCHEMA,
            "event": "diagnostic",
            "role": args.role.as_str(),
            "attempt": attempt,
            "message": diagnostic,
        }));
    }

    reporter.emit(json!({
        "schema": SCHEMA,
        "event": "nat",
        "role": args.role.as_str(),
        "attempt": attempt,
        "mapping_behavior": node.mapping_behavior().as_str(),
        "note": "mapping allocation only; not a reachability prediction",
    }));

    let own_ticket = match node.ticket().encode() {
        Ok(ticket) => ticket,
        Err(err) => {
            let failure = Failure::new("ticket_encode", err.to_string());
            phases.apply_failure(&failure.kind, failure.punch.as_ref(), args);
            return Err(failure.with_phases(phases.to_json()));
        }
    };
    let own_candidates = node
        .ticket()
        .verify(
            &CandidatePolicy {
                allow_loopback,
                ..CandidatePolicy::default()
            },
            vecspear_connectivity::ticket::unix_now(),
        )
        .map(|verified| {
            verified
                .candidates()
                .iter()
                .map(candidate_json)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    // Discovery and STUN are recorded from what bind actually produced, not
    // assumed: a missing STUN mapping is a diagnostic, not a failed run.
    let host_candidates = own_candidates
        .iter()
        .filter(|candidate| candidate["kind"] == "host")
        .count();
    let server_reflexive_candidates = own_candidates
        .iter()
        .filter(|candidate| candidate["kind"] == "server_reflexive")
        .count();
    phases.set(
        "discovery",
        json!({
            "status": if own_candidates.is_empty() { "failed" } else { "succeeded" },
            "host_candidates": host_candidates,
            "server_reflexive_candidates": server_reflexive_candidates,
        }),
    );
    let stun_failures = node
        .diagnostics_structured()
        .iter()
        .filter(|diagnostic| matches!(diagnostic, NodeDiagnostic::StunFailed { .. }))
        .count();
    let stun_observations = node.stun_observations().len();
    let stun_status = if stun_servers.is_empty() {
        "not_configured"
    } else if stun_observations == 0 {
        "failed"
    } else if stun_failures > 0 {
        "partial"
    } else {
        "succeeded"
    };
    phases.set(
        "stun",
        json!({
            "status": stun_status,
            "servers_configured": stun_servers.len(),
            "observations": stun_observations,
            "failures": stun_failures,
        }),
    );
    reporter.emit(json!({
        "schema": SCHEMA,
        "event": "ticket",
        "role": args.role.as_str(),
        "attempt": attempt,
        "device_id": device_id.to_string(),
        "local_addr": local_addr.to_string(),
        "own_candidates": own_candidates,
        "ticket": own_ticket,
    }));
    if !reporter.is_json() {
        println!(
            "LOCAL role={} id={} addr={}",
            args.role.as_str(),
            device_id,
            local_addr
        );
        println!("TICKET {own_ticket}");
    }

    let peer_text = match exchange_ticket(args, mode, attempt, &own_ticket).await {
        Ok(text) => text,
        Err(failure) => {
            phases.apply_failure(&failure.kind, failure.punch.as_ref(), args);
            return Err(failure.with_phases(phases.to_json()));
        }
    };

    let peer_ticket = match Ticket::decode(peer_text.trim()) {
        Ok(ticket) => ticket,
        Err(err) => {
            let failure = Failure::new("ticket_invalid", err.to_string());
            phases.apply_failure(&failure.kind, failure.punch.as_ref(), args);
            return Err(failure.with_phases(phases.to_json()));
        }
    };
    let verified_peer = match node.verify_ticket(&peer_ticket) {
        Ok(verified) => verified,
        Err(err) => {
            let failure = Failure::from(err);
            phases.apply_failure(&failure.kind, failure.punch.as_ref(), args);
            return Err(failure.with_phases(phases.to_json()));
        }
    };
    let peer_id = verified_peer.device_id();
    let peer_candidates = verified_peer
        .candidates()
        .iter()
        .map(candidate_json)
        .collect::<Vec<_>>();

    let started = Instant::now();
    let session = match args.role {
        Role::Dial => node.connect(&peer_ticket).await,
        Role::Listen => node.accept(&peer_ticket).await,
    };
    let elapsed_ms = started.elapsed().as_millis() as u64;
    let attempt_id = format!("{}-{attempt}", args.role.as_str());

    match session {
        Ok(mut session) => {
            let metrics = session.metrics();
            let session_id = session.session_id();
            let local_addr = session.local_addr();
            let remote_addr = session.remote_addr();
            phases.set(
                "punch",
                json!({
                    "status": "succeeded",
                    "protocol": PUNCH_PROTOCOL,
                    "packet_bytes": PUNCH_PACKET_BYTES,
                    "completion_evidence": completion_evidence(
                        metrics.punch.acks_received,
                        metrics.punch.done_received,
                        metrics.punch.done_acks_received,
                    ),
                }),
            );
            phases.set(
                "quic",
                json!({ "status": "succeeded", "elapsed_ms": metrics.quic.as_millis() as u64 }),
            );
            phases.set(
                "auth",
                json!({ "status": "succeeded", "elapsed_ms": metrics.auth.as_millis() as u64 }),
            );
            phases.set("messages", json!({ "status": "pending" }));
            if !reporter.is_json() {
                println!(
                    "CONNECTED role={} peer={} local={} remote={} session={} probes_sent={} probes_recv={} acks={} done_sent={} done_recv={} done_acks={} total_ms={}",
                    args.role.as_str(),
                    session.peer_id(),
                    session.local_addr(),
                    remote_addr,
                    hex::encode(session_id),
                    metrics.punch.probes_sent,
                    metrics.punch.probes_received,
                    metrics.punch.acks_received,
                    metrics.punch.done_sent,
                    metrics.punch.done_received,
                    metrics.punch.done_acks_received,
                    metrics.total.as_millis()
                );
            }

            let mut messages = MessageStats::default();
            let exchange_started = Instant::now();
            let exchange = exchange_messages(
                &mut session,
                args,
                attempt,
                reporter,
                &mut messages,
                seen_ids,
                duplicates_suppressed,
            )
            .await;
            messages.elapsed_ms = exchange_started.elapsed().as_millis() as u64;
            // The peer may finish its exchange first. A ping/pong barrier on the
            // ordered stream proves it consumed our last message before either
            // side closes the connection.
            if exchange.is_ok() {
                let _ = message_barrier(&mut session, Duration::from_secs(5)).await;
            }
            session.close(0, "probe complete").await;

            if let Err(err) = exchange {
                phases.set(
                    "messages",
                    json!({
                        "status": "failed",
                        "sent": messages.sent,
                        "received": messages.received,
                        "detail": err,
                    }),
                );
                reporter.emit(json!({
                    "schema": SCHEMA,
                    "event": "attempt",
                    "ts_unix_ms": unix_ms(),
                    "role": args.role.as_str(),
                    "network_class": args.network_class.as_str(),
                    "attempt": attempt,
                    "attempt_id": attempt_id,
                    "outcome": "failure",
                    "connection_status": "direct_established",
                    "stage": "message",
                    "punch_status": "succeeded",
                    "messages_status": "incomplete",
                    "peer_id": peer_id.to_string(),
                    "local_addr": local_addr.to_string(),
                    "remote_addr": remote_addr.to_string(),
                    "selected_remote": remote_addr.to_string(),
                    "peer_candidates": peer_candidates,
                    "session_id": hex::encode(session_id),
                    "phases": phases.to_json(),
                    "punch": punch_json(&metrics),
                    "timings_ms": timings_json(&metrics),
                    "messages": messages.to_json(),
                    "failure_kind": "message_exchange",
                    "failure": err,
                    "explanation": failure_advice("message_exchange"),
                }));
                return Err(Failure::new("message_exchange", err));
            }

            phases.set(
                "messages",
                json!({
                    "status": "succeeded",
                    "sent": messages.sent,
                    "received": messages.received,
                }),
            );
            reporter.emit(json!({
                "schema": SCHEMA,
                "event": "attempt",
                "ts_unix_ms": unix_ms(),
                "role": args.role.as_str(),
                "network_class": args.network_class.as_str(),
                "attempt": attempt,
                "attempt_id": attempt_id,
                "outcome": "success",
                "connection_status": "direct_established",
                "punch_status": "succeeded",
                "messages_status": "complete",
                "peer_id": peer_id.to_string(),
                "local_addr": local_addr.to_string(),
                "remote_addr": remote_addr.to_string(),
                "selected_remote": remote_addr.to_string(),
                "peer_candidates": peer_candidates,
                "session_id": hex::encode(session_id),
                "phases": phases.to_json(),
                "messages": messages.to_json(),
                "punch": punch_json(&metrics),
                "timings_ms": timings_json(&metrics),
            }));
            if !reporter.is_json() {
                println!("OK role={} attempt={attempt}", args.role.as_str());
            }
            Ok(metrics)
        }
        Err(err) => {
            let failure = Failure::from(err);
            phases.apply_failure(&failure.kind, failure.punch.as_ref(), args);
            let phases_json = phases.to_json();
            reporter.emit(json!({
                "schema": SCHEMA,
                "event": "attempt",
                "ts_unix_ms": unix_ms(),
                "role": args.role.as_str(),
                "network_class": args.network_class.as_str(),
                "attempt": attempt,
                "attempt_id": attempt_id,
                "outcome": "failure",
                "connection_status": "not_established",
                "stage": failure.stage(),
                "punch_status": punch_status(&failure.kind),
                "messages_status": "not_attempted",
                "peer_id": peer_id.to_string(),
                "peer_candidates": peer_candidates,
                "phases": phases_json,
                "punch": failure.punch,
                "failure_kind": failure.kind,
                "failure": failure.detail,
                "explanation": failure_advice(&failure.kind),
                "total_ms": elapsed_ms,
            }));
            Err(failure.with_phases(phases_json))
        }
    }
}

fn emit_attempt_failure(reporter: &mut Reporter, args: &Args, attempt: u32, failure: &Failure) {
    let phases = failure.phases.clone().unwrap_or_else(|| {
        json!({
            "status": "unknown",
            "failure_kind": failure.kind,
            "note": "the attempt failed before a phase trace was recorded",
        })
    });
    reporter.emit(json!({
        "schema": SCHEMA,
        "event": "attempt",
        "ts_unix_ms": unix_ms(),
        "role": args.role.as_str(),
        "network_class": args.network_class.as_str(),
        "attempt": attempt,
        "attempt_id": format!("{}-{attempt}", args.role.as_str()),
        "outcome": "failure",
        "connection_status": "not_established",
        "stage": failure.stage(),
        "punch_status": punch_status(&failure.kind),
        "messages_status": "not_attempted",
        "peer_id": null,
        "peer_candidates": [],
        "phases": phases,
        "punch": failure.punch,
        "failure_kind": failure.kind,
        "failure": failure.detail,
        "explanation": failure_advice(&failure.kind),
    }));
}

fn punch_json(metrics: &SessionMetrics) -> Value {
    json!({
        "protocol": PUNCH_PROTOCOL,
        "packet_bytes": PUNCH_PACKET_BYTES,
        "probes_sent": metrics.punch.probes_sent,
        "probes_received": metrics.punch.probes_received,
        "acks_received": metrics.punch.acks_received,
        "done_sent": metrics.punch.done_sent,
        "done_received": metrics.punch.done_received,
        "done_acks_received": metrics.punch.done_acks_received,
        "send_errors": metrics.punch.send_errors,
        "completion_evidence": completion_evidence(
            metrics.punch.acks_received,
            metrics.punch.done_received,
            metrics.punch.done_acks_received,
        ),
        "elapsed_ms": metrics.punch.elapsed.as_millis() as u64,
        "peer_addr": metrics.punch.peer_addr.to_string(),
    })
}

fn timings_json(metrics: &SessionMetrics) -> Value {
    json!({
        "ticket_verify": metrics.ticket_verify.as_millis() as u64,
        "punch": metrics.punch.elapsed.as_millis() as u64,
        "quic": metrics.quic.as_millis() as u64,
        "auth": metrics.auth.as_millis() as u64,
        "total": metrics.total.as_millis() as u64,
    })
}

/// Per-attempt message exchange counters. Payload text is never stored.
#[derive(Debug, Default)]
struct MessageStats {
    sent: u32,
    received: u32,
    duplicates_suppressed: u32,
    acks_sent: u32,
    acks_received: u32,
    bytes_sent: u64,
    bytes_received: u64,
    rtts_ms: Vec<u64>,
    elapsed_ms: u64,
}

impl MessageStats {
    fn to_json(&self) -> Value {
        let mut rtts = self.rtts_ms.clone();
        rtts.sort_unstable();
        json!({
            "sent": self.sent,
            "received": self.received,
            "duplicates_suppressed": self.duplicates_suppressed,
            "acks_sent": self.acks_sent,
            "acks_received": self.acks_received,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "rtt_samples": rtts.len(),
            "p50_rtt_ms": percentile(&rtts, 50.0),
            "max_rtt_ms": rtts.last().copied(),
            "elapsed_ms": self.elapsed_ms,
        })
    }
}

/// Deterministic id for a recovery round: role-tagged and sequence-tagged.
fn stable_message_id(role: Role, sequence: u32) -> [u8; 16] {
    let mut id = [0xA5u8; 16];
    id[0] = match role {
        Role::Dial => 1,
        Role::Listen => 2,
    };
    id[1..5].copy_from_slice(&sequence.to_le_bytes());
    id
}

async fn exchange_messages(
    session: &mut PeerSession,
    args: &Args,
    attempt: u32,
    reporter: &mut Reporter,
    stats: &mut MessageStats,
    seen_ids: &mut BTreeSet<[u8; 16]>,
    duplicates_suppressed: &mut u32,
) -> Result<(), String> {
    for sequence in 0..args.messages {
        // Payload text is deliberately never logged; only length and id are.
        let payload = format!(
            "vecspear-demo-payload role={} attempt={attempt} seq={sequence} pad={}",
            args.role.as_str(),
            "x".repeat(32)
        );
        let send_started = Instant::now();
        let id = if args.recovery {
            let id = stable_message_id(args.role, sequence);
            session
                .send_message_with_id(id, payload.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            id
        } else {
            session
                .send_message(payload.as_bytes())
                .await
                .map_err(|e| e.to_string())?
        };
        stats.sent += 1;
        stats.bytes_sent += payload.len() as u64;
        reporter.emit(json!({
            "schema": SCHEMA,
            "event": "sent",
            "role": args.role.as_str(),
            "attempt": attempt,
            "seq": sequence,
            "bytes": payload.len(),
            "id": hex::encode(id),
        }));
        let frame = loop {
            match session.recv_frame().await.map_err(|e| e.to_string())? {
                Frame::Ping(ping) => {
                    session
                        .send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                        .await
                        .map_err(|e| e.to_string())?;
                }
                Frame::Pong(_) => {}
                Frame::Message(message) if parse_ack_control(&message).is_some() => {
                    stats.acks_received += 1;
                }
                other => break other,
            }
        };
        let rtt_ms = send_started.elapsed().as_millis() as u64;
        match frame {
            Frame::Message(message) => {
                // Acknowledge every application message, including a duplicate:
                // the sender clears an id only after this acknowledgement.
                if session
                    .send_frame(&Frame::Message(ack_control(message.id)))
                    .await
                    .is_ok()
                {
                    stats.acks_sent += 1;
                }
                if args.recovery && !seen_ids.insert(message.id) {
                    stats.duplicates_suppressed += 1;
                    *duplicates_suppressed += 1;
                    reporter.emit(json!({
                        "schema": SCHEMA,
                        "event": "duplicate",
                        "role": args.role.as_str(),
                        "attempt": attempt,
                        "seq": sequence,
                        "id": hex::encode(message.id),
                    }));
                    continue;
                }
                stats.received += 1;
                stats.bytes_received += message.payload.len() as u64;
                stats.rtts_ms.push(rtt_ms);
                reporter.emit(json!({
                    "schema": SCHEMA,
                    "event": "received",
                    "role": args.role.as_str(),
                    "attempt": attempt,
                    "seq": sequence,
                    "bytes": message.payload.len(),
                    "id": hex::encode(message.id),
                    "rtt_ms": rtt_ms,
                }));
                if !reporter.is_json() {
                    println!(
                        "RECV bytes={} id={}",
                        message.payload.len(),
                        hex::encode(message.id)
                    );
                }
            }
            other => return Err(format!("unexpected frame {other:?}")),
        }
    }
    Ok(())
}

/// Ping/pong barrier on the ordered stream: once the peer answers, it has
/// consumed every frame sent before the ping.
async fn message_barrier(session: &mut PeerSession, bound: Duration) -> Result<(), String> {
    const NONCE: u64 = 0x5653_3a31;
    session
        .send_frame(&Frame::Ping(Ping { nonce: NONCE }))
        .await
        .map_err(|error| error.to_string())?;
    let wait = async {
        loop {
            match session.recv_frame().await {
                Ok(Frame::Pong(pong)) if pong.nonce == NONCE => return Ok(()),
                Ok(Frame::Ping(ping)) => {
                    session
                        .send_frame(&Frame::Pong(Pong { nonce: ping.nonce }))
                        .await
                        .map_err(|error| error.to_string())?;
                }
                Ok(_) => {}
                Err(error) => return Err(error.to_string()),
            }
        }
    };
    timeout(bound, wait)
        .await
        .map_err(|_| "message barrier timed out".to_string())?
}

fn candidate_json(candidate: &Candidate) -> Value {
    json!({
        "kind": match candidate.kind {
            vecspear_connectivity::CandidateKind::Host => "host",
            vecspear_connectivity::CandidateKind::ServerReflexive => "server_reflexive",
            vecspear_connectivity::CandidateKind::Relay => "relay",
        },
        "addr": candidate.addr.to_string(),
        "priority": candidate.priority,
    })
}

/// Obtain the peer ticket through the selected exchange mode.
async fn exchange_ticket(
    args: &Args,
    mode: ExchangeMode,
    attempt: u32,
    own_ticket: &str,
) -> Result<String, Failure> {
    match mode {
        ExchangeMode::Directory => {
            let dir = args.dir.as_ref().expect("mode requires dir");
            let own_path = dir.join(format!("{}-{attempt}.ticket", args.role.as_str()));
            let peer_path = dir.join(format!("{}-{attempt}.ticket", args.role.peer().as_str()));
            write_atomic(&own_path, own_ticket)
                .await
                .map_err(|e| Failure::new("ticket_exchange", e))?;
            wait_for_file(&peer_path, Duration::from_secs(args.wait_secs))
                .await
                .map_err(|e| Failure::new("ticket_exchange", e))
        }
        ExchangeMode::PeerTicket => args
            .peer_ticket
            .clone()
            .ok_or_else(|| Failure::new("config", "missing peer ticket")),
        ExchangeMode::Stdin => {
            match tokio::time::timeout(Duration::from_secs(args.wait_secs), read_stdin_line()).await
            {
                Ok(result) => result,
                Err(_) => Err(Failure::new(
                    "ticket_exchange",
                    format!(
                        "timed out after {}s waiting for the peer ticket on stdin",
                        args.wait_secs
                    ),
                )),
            }
        }
    }
}

/// Resolve STUN servers. A bad name is reported as a diagnostic and skipped:
/// STUN failure is not fatal while host candidates can still be gathered.
async fn resolve_stun(values: &[String]) -> (Vec<SocketAddr>, Vec<String>) {
    let mut out = Vec::new();
    let mut diagnostics = Vec::new();
    for value in values {
        match tokio::net::lookup_host(value.as_str()).await {
            Ok(mut addrs) => match addrs.next() {
                Some(addr) => out.push(addr),
                None => diagnostics.push(format!("STUN server {value} has no address; skipped")),
            },
            Err(err) => diagnostics.push(format!("resolve STUN server {value}: {err}; skipped")),
        }
    }
    (out, diagnostics)
}

async fn read_stdin_line() -> Result<String, Failure> {
    eprintln!("Paste the peer ticket and press Enter:");
    // Read on a plain thread and await a cancel-safe channel: a timed-out
    // stdin read must not keep the process alive through the blocking pool.
    let (sender, receiver) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let result = match std::io::stdin().read_line(&mut line) {
            Ok(_) if line.trim().is_empty() => Err("empty peer ticket".to_string()),
            Ok(_) => Ok(line),
            Err(e) => Err(e.to_string()),
        };
        let _ = sender.send(result);
    });
    receiver
        .await
        .map_err(|_| Failure::new("ticket_exchange", "stdin reader stopped"))?
        .map_err(|e| Failure::new("ticket_exchange", e))
}

async fn write_atomic(path: &Path, contents: &str) -> Result<(), String> {
    let tmp = path.with_extension(format!("tmp-{}", std::process::id()));
    tokio::fs::write(&tmp, contents)
        .await
        .map_err(|e| format!("write {}: {e}", tmp.display()))?;
    tokio::fs::rename(&tmp, path)
        .await
        .map_err(|e| format!("rename to {}: {e}", path.display()))
}

async fn wait_for_file(path: &Path, wait: Duration) -> Result<String, String> {
    let deadline = Instant::now() + wait;
    loop {
        match tokio::fs::read_to_string(path).await {
            Ok(contents) => return Ok(contents),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(format!("read {}: {err}", path.display())),
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {}", path.display()));
        }
        sleep(Duration::from_millis(50)).await;
    }
}

/// Nearest-rank percentile over sorted values, in milliseconds.
fn percentile(sorted: &[u64], p: f64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    Some(sorted[rank.clamp(1, sorted.len()) - 1])
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_nearest_rank() {
        let values = [5u64, 10, 20, 40, 100];
        assert_eq!(percentile(&values, 50.0), Some(20));
        assert_eq!(percentile(&values, 95.0), Some(100));
        assert_eq!(percentile(&values, 100.0), Some(100));
        assert_eq!(percentile(&[], 50.0), None);
        assert_eq!(percentile(&[7], 95.0), Some(7));
    }

    #[test]
    fn punch_status_separates_punch_from_later_stages() {
        assert_eq!(punch_status("punch_timeout"), "failed");
        assert_eq!(punch_status("punch_error"), "failed");
        assert_eq!(punch_status("no_candidates"), "not_attempted");
        assert_eq!(punch_status("ticket_invalid"), "not_attempted");
        assert_eq!(punch_status("quic_connect_timeout"), "succeeded");
        assert_eq!(punch_status("auth_timeout"), "succeeded");
        assert_eq!(punch_status("peer_identity_mismatch"), "succeeded");
        assert_eq!(punch_status("message_exchange"), "succeeded");
        assert_eq!(punch_status("self_connection"), "not_attempted");
        assert_eq!(punch_status("replay_rejected"), "not_attempted");
        assert_eq!(failure_stage("self_connection"), "ticket");
        assert_eq!(failure_stage("replay_rejected"), "ticket");
    }

    #[test]
    fn completion_evidence_ranks_v2_signals() {
        assert_eq!(completion_evidence(0, 0, 0), "none");
        assert_eq!(completion_evidence(1, 0, 0), "ack");
        assert_eq!(completion_evidence(1, 1, 0), "done");
        assert_eq!(completion_evidence(1, 1, 1), "done_ack");
        assert_eq!(completion_evidence(0, 0, 1), "done_ack");
    }

    #[test]
    fn failure_advice_names_the_failing_phase_and_a_retry_verdict() {
        for kind in [
            "ticket_exchange",
            "ticket_invalid",
            "punch_timeout",
            "quic_connect_timeout",
            "auth_timeout",
            "peer_identity_mismatch",
            "message_exchange",
        ] {
            let advice = failure_advice(kind);
            let expected_phase = match failure_stage(kind) {
                "message" => "messages",
                other => other,
            };
            assert_eq!(advice["phase"], expected_phase, "{kind}");
            assert!(
                advice["meaning"].as_str().unwrap_or("").len() > 10,
                "{kind} has no meaning"
            );
            assert!(
                ["helps", "may_help", "does_not_help", "unknown"]
                    .contains(&advice["retry"]["verdict"].as_str().unwrap_or("")),
                "{kind} has no retry verdict"
            );
        }
        assert_eq!(failure_advice("no_candidates")["phase"], "discovery");
    }

    fn test_args() -> Args {
        Args::parse_from(["two-peers", "--role", "dial"])
    }

    #[test]
    fn phase_trace_keeps_partial_successes_apart() {
        let args = test_args();

        let mut punch_only = Phases::default();
        punch_only.apply_failure("quic_connect_timeout", None, &args);
        assert_eq!(punch_only.entries["punch"]["status"], "succeeded");
        assert_eq!(punch_only.entries["quic"]["status"], "failed");
        assert_eq!(punch_only.entries["auth"]["status"], "not_attempted");
        assert_eq!(punch_only.entries["messages"]["status"], "not_attempted");

        let mut authenticated_only = Phases::default();
        authenticated_only.apply_failure("auth_timeout", None, &args);
        assert_eq!(authenticated_only.entries["punch"]["status"], "succeeded");
        assert_eq!(authenticated_only.entries["quic"]["status"], "succeeded");
        assert_eq!(authenticated_only.entries["auth"]["status"], "failed");
        assert_eq!(
            authenticated_only.entries["messages"]["status"],
            "not_attempted"
        );

        let mut punch_failed = Phases::default();
        punch_failed.apply_failure(
            "punch_timeout",
            Some(&json!({ "completion_evidence": "ack" })),
            &args,
        );
        assert_eq!(punch_failed.entries["punch"]["status"], "failed");
        assert_eq!(punch_failed.entries["punch"]["completion_evidence"], "ack");
        assert_eq!(punch_failed.entries["punch"]["deadline_secs"], 15);
        assert_eq!(punch_failed.entries["quic"]["status"], "not_attempted");
    }
}

//! Aggregate `two-peers` JSONL probe files into per-network-class/role reports.
//!
//! The input schema is `vecspear.netprobe/1`. Lines that are not a valid probe
//! event are counted as malformed instead of being silently skipped. Attempts
//! are grouped by `network_class` and `role`. Percentiles are gated by sample
//! size so a small run can never be mistaken for a distribution:
//! P50 needs 5 successful samples, P95 needs 20 and P99 needs 100.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use serde_json::{json, Value};

/// Probe output schema accepted by this tool.
const PROBE_SCHEMA: &str = "vecspear.netprobe/1";
/// Schema of the report emitted with `--json`.
const REPORT_SCHEMA: &str = "vecspear.netprobe.aggregate/1";
const UNSPECIFIED: &str = "unspecified";
const UNKNOWN: &str = "unknown";
const P50_MIN_SAMPLES: usize = 5;
const P95_MIN_SAMPLES: usize = 20;
const P99_MIN_SAMPLES: usize = 100;
/// Minimum attempts per class/role pair before a rate is worth quoting.
const MIN_ATTEMPTS_FOR_RATE: u64 = 10;

#[derive(Debug, Parser)]
#[command(
    name = "aggregate",
    about = "Aggregate two-peers JSONL probe output by network class and role"
)]
struct Args {
    /// JSONL files written by two-peers (--json-out).
    #[arg(required = true)]
    files: Vec<PathBuf>,
    /// Print the report as JSON instead of text.
    #[arg(long)]
    json: bool,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let mut aggregate = Aggregate::default();
    for file in &args.files {
        if let Err(err) = aggregate.ingest_file(file) {
            eprintln!("aggregate: {err}");
            return ExitCode::FAILURE;
        }
    }

    if args.json {
        let report = serde_json::to_string_pretty(&aggregate.to_json())
            .expect("JSON serialization cannot fail");
        println!("{report}");
    } else {
        print!("{}", aggregate.to_text());
    }

    if aggregate.malformed > 0 {
        eprintln!(
            "aggregate: {} malformed line(s) in input; see the report counts",
            aggregate.malformed
        );
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[derive(Debug, Default)]
struct FileStats {
    path: String,
    lines: u64,
    events: u64,
    malformed: u64,
    unknown_events: u64,
}

#[derive(Debug, Default)]
struct GroupStats {
    attempts: u64,
    successes: u64,
    failures: u64,
    failure_kinds: BTreeMap<String, u64>,
    latencies_ms: Vec<u64>,
    latency_missing: u64,
    /// Attempts where the punch phase succeeded (an ack was received).
    punch_successes: u64,
    /// Attempts where QUIC + authenticated session was established.
    connection_successes: u64,
    /// Attempts where the bidirectional message exchange completed.
    message_successes: u64,
    /// Punch succeeded but the connection did not: a punch-only success.
    punch_only_successes: u64,
    /// Attempts whose outcome was success *and* whose message exchange completed.
    complete_successes: u64,
    /// Attempts that claimed success without a complete message exchange.
    inconsistent_successes: u64,
    /// Explicit per-attempt classification: complete, authenticated_only,
    /// punch_only, punch_failed or unclassified.
    attempt_classes: BTreeMap<String, u64>,
    /// Attempts carrying Punch V2 counters, and their sums.
    punch_v2_attempts: u64,
    punch_done_sent: u64,
    punch_done_received: u64,
    punch_done_acks_received: u64,
    /// Count of the strongest completion evidence per attempt
    /// (done_ack, done, ack, none, unknown).
    punch_completion: BTreeMap<String, u64>,
    files: BTreeSet<String>,
    devices: BTreeSet<String>,
    os_labels: BTreeSet<String>,
}

impl GroupStats {
    /// `not_run` means no attempt records at all; `failed` means attempts ran
    /// but none succeeded.
    ///
    /// `partial` also covers a run whose attempts claim success without a
    /// completed message exchange: an outcome alone is never treated as a
    /// complete success.
    fn status(&self) -> &'static str {
        if self.attempts == 0 {
            "not_run"
        } else if self.successes == 0 {
            "failed"
        } else if self.failures == 0 && self.complete_successes == self.successes {
            "succeeded"
        } else {
            "partial"
        }
    }
}

#[derive(Debug, Default)]
struct Aggregate {
    files: Vec<FileStats>,
    /// Canonical paths already ingested, so one file cannot be counted twice.
    seen_files: BTreeSet<PathBuf>,
    groups: BTreeMap<(String, String), GroupStats>,
    events: u64,
    malformed: u64,
    unknown_events: u64,
}

impl Aggregate {
    fn ingest_file(&mut self, path: &std::path::Path) -> Result<(), String> {
        let canonical =
            std::fs::canonicalize(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        if !self.seen_files.insert(canonical) {
            return Err(format!(
                "duplicate input file: {} (each file must be passed once)",
                path.display()
            ));
        }
        let text =
            std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
        self.files.push(FileStats {
            path: path.display().to_string(),
            ..FileStats::default()
        });
        let index = self.files.len() - 1;
        let mut current: Option<(String, String)> = None;
        for line in text.lines() {
            self.ingest_line(index, line, &mut current);
        }
        Ok(())
    }

    /// Ingest one JSONL line. `current` carries the latest `start` metadata so
    /// attempt records from older probes without their own metadata still group
    /// correctly.
    fn ingest_line(&mut self, file: usize, line: &str, current: &mut Option<(String, String)>) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return;
        }
        self.files[file].lines += 1;

        let value: Value = match serde_json::from_str(trimmed) {
            Ok(value) => value,
            Err(_) => {
                self.malformed += 1;
                self.files[file].malformed += 1;
                return;
            }
        };
        if !value.is_object() || value.get("schema").and_then(Value::as_str) != Some(PROBE_SCHEMA) {
            self.malformed += 1;
            self.files[file].malformed += 1;
            return;
        }
        let event = match value.get("event").and_then(Value::as_str) {
            Some(event) => event,
            None => {
                self.malformed += 1;
                self.files[file].malformed += 1;
                return;
            }
        };

        self.events += 1;
        self.files[file].events += 1;

        match event {
            "start" => {
                let role = value
                    .get("role")
                    .and_then(Value::as_str)
                    .unwrap_or(UNKNOWN)
                    .to_string();
                let network_class = value
                    .get("network_class")
                    .and_then(Value::as_str)
                    .unwrap_or(UNSPECIFIED)
                    .to_string();
                let path = self.files[file].path.clone();
                let group = self
                    .groups
                    .entry((network_class.clone(), role.clone()))
                    .or_default();
                group.files.insert(path);
                if let Some(device) = value.get("device").and_then(Value::as_str) {
                    group.devices.insert(device.to_string());
                }
                if let Some(os) = value.get("os").and_then(Value::as_str) {
                    group.os_labels.insert(os.to_string());
                }
                *current = Some((network_class, role));
            }
            "attempt" => {
                let outcome = match value.get("outcome").and_then(Value::as_str) {
                    Some(outcome @ ("success" | "failure")) => outcome,
                    _ => {
                        self.malformed += 1;
                        self.files[file].malformed += 1;
                        return;
                    }
                };
                let role = value
                    .get("role")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| current.as_ref().map(|c| c.1.clone()))
                    .unwrap_or_else(|| UNKNOWN.to_string());
                let network_class = value
                    .get("network_class")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                    .or_else(|| current.as_ref().map(|c| c.0.clone()))
                    .unwrap_or_else(|| UNSPECIFIED.to_string());
                let path = self.files[file].path.clone();
                let group = self.groups.entry((network_class, role)).or_default();
                group.files.insert(path);
                group.attempts += 1;
                let connection_ok = attempt_connection_established(&value, outcome);
                let messages_complete = attempt_messages_complete(&value, outcome);
                let punch_ok = attempt_punch_succeeded(&value, outcome);
                if connection_ok {
                    group.connection_successes += 1;
                }
                if messages_complete {
                    group.message_successes += 1;
                }
                if punch_ok == Some(true) {
                    group.punch_successes += 1;
                    if !connection_ok {
                        group.punch_only_successes += 1;
                    }
                }
                let class = if connection_ok && messages_complete {
                    "complete"
                } else if connection_ok {
                    "authenticated_only"
                } else if punch_ok == Some(true) {
                    "punch_only"
                } else if punch_ok == Some(false) {
                    "punch_failed"
                } else {
                    "unclassified"
                };
                *group.attempt_classes.entry(class.to_string()).or_insert(0) += 1;
                if let Some(punch) = value.get("punch") {
                    if punch.get("protocol").and_then(Value::as_str) == Some("v2") {
                        group.punch_v2_attempts += 1;
                    }
                    for (field, target) in [
                        ("done_sent", &mut group.punch_done_sent),
                        ("done_received", &mut group.punch_done_received),
                        ("done_acks_received", &mut group.punch_done_acks_received),
                    ] {
                        if let Some(count) = punch.get(field).and_then(Value::as_u64) {
                            *target += count;
                        }
                    }
                    let evidence = punch
                        .get("completion_evidence")
                        .and_then(Value::as_str)
                        .unwrap_or("unknown");
                    *group
                        .punch_completion
                        .entry(evidence.to_string())
                        .or_insert(0) += 1;
                }
                if outcome == "success" {
                    group.successes += 1;
                    if messages_complete {
                        group.complete_successes += 1;
                    } else {
                        group.inconsistent_successes += 1;
                    }
                    if let Some(ms) = value
                        .pointer("/timings_ms/total")
                        .and_then(Value::as_u64)
                        .or_else(|| value.get("total_ms").and_then(Value::as_u64))
                    {
                        group.latencies_ms.push(ms);
                    } else {
                        group.latency_missing += 1;
                    }
                } else {
                    group.failures += 1;
                    let kind = value
                        .get("failure_kind")
                        .and_then(Value::as_str)
                        .unwrap_or("unclassified");
                    *group.failure_kinds.entry(kind.to_string()).or_insert(0) += 1;
                }
            }
            "summary" | "ticket" | "nat" | "diagnostic" | "sent" | "received" => {}
            _ => {
                self.unknown_events += 1;
                self.files[file].unknown_events += 1;
            }
        }
    }

    fn group_reports(&self) -> Vec<GroupReport> {
        self.groups
            .iter()
            .map(|((network_class, role), group)| {
                let mut latencies = group.latencies_ms.clone();
                latencies.sort_unstable();
                let (p50_ms, p50_reason) = gated_percentile(&latencies, 50.0, P50_MIN_SAMPLES);
                let (p95_ms, p95_reason) = gated_percentile(&latencies, 95.0, P95_MIN_SAMPLES);
                let (p99_ms, p99_reason) = gated_percentile(&latencies, 99.0, P99_MIN_SAMPLES);
                let wilson = wilson95(group.successes, group.attempts);
                GroupReport {
                    network_class: network_class.clone(),
                    role: role.clone(),
                    status: group.status(),
                    attempts: group.attempts,
                    successes: group.successes,
                    failures: group.failures,
                    failure_kinds: group.failure_kinds.clone(),
                    latency_samples: latencies.len(),
                    conclusion_allowed: group.complete_successes >= P50_MIN_SAMPLES as u64,
                    warnings: sample_warnings(group, latencies.len()),
                    latency_missing: group.latency_missing,
                    punch_successes: group.punch_successes,
                    connection_successes: group.connection_successes,
                    message_successes: group.message_successes,
                    messages_incomplete: group
                        .connection_successes
                        .saturating_sub(group.message_successes),
                    punch_only_successes: group.punch_only_successes,
                    complete_successes: group.complete_successes,
                    inconsistent_successes: group.inconsistent_successes,
                    attempt_classes: group.attempt_classes.clone(),
                    punch_v2_attempts: group.punch_v2_attempts,
                    punch_done_sent: group.punch_done_sent,
                    punch_done_received: group.punch_done_received,
                    punch_done_acks_received: group.punch_done_acks_received,
                    punch_completion: group.punch_completion.clone(),
                    success_rate: (group.attempts > 0)
                        .then(|| group.successes as f64 / group.attempts as f64),
                    wilson95_low: wilson.map(|(low, _)| low),
                    wilson95_high: wilson.map(|(_, high)| high),
                    files: group.files.iter().cloned().collect(),
                    devices: group.devices.iter().cloned().collect(),
                    os_labels: group.os_labels.iter().cloned().collect(),
                    p50_ms,
                    p50_reason,
                    p95_ms,
                    p95_reason,
                    p99_ms,
                    p99_reason,
                }
            })
            .collect()
    }

    fn to_json(&self) -> Value {
        let groups = self
            .group_reports()
            .iter()
            .map(GroupReport::to_json)
            .collect::<Vec<_>>();
        json!({
            "schema": REPORT_SCHEMA,
            "files": self.files.iter().map(|file| json!({
                "path": file.path,
                "lines": file.lines,
                "events": file.events,
                "malformed": file.malformed,
                "unknown_events": file.unknown_events,
            })).collect::<Vec<_>>(),
            "totals": {
                "events": self.events,
                "malformed": self.malformed,
                "unknown_events": self.unknown_events,
                "groups": self.groups.len(),
            },
            "percentile_gates": {
                "p50_min_samples": P50_MIN_SAMPLES,
                "p95_min_samples": P95_MIN_SAMPLES,
                "p99_min_samples": P99_MIN_SAMPLES,
            },
            "groups": groups,
        })
    }

    fn to_text(&self) -> String {
        let mut out = format!(
            "files={} events={} malformed={} unknown_events={}\n",
            self.files.len(),
            self.events,
            self.malformed,
            self.unknown_events
        );
        for group in self.group_reports() {
            let failures = counts_text(&group.failure_kinds);
            let warnings = if group.warnings.is_empty() {
                "{}".to_string()
            } else {
                format!("[{}]", group.warnings.join("; "))
            };
            let rate = match (group.success_rate, group.wilson95_low, group.wilson95_high) {
                (Some(rate), Some(low), Some(high)) => {
                    format!("rate={rate:.3} ci95=[{low:.3},{high:.3}]")
                }
                _ => "rate=n/a".to_string(),
            };
            let devices = if group.devices.is_empty() {
                String::new()
            } else {
                format!(" devices=[{}]", group.devices.join(","))
            };
            let os = if group.os_labels.is_empty() {
                String::new()
            } else {
                format!(" os=[{}]", group.os_labels.join(","))
            };
            out.push_str(&format!(
                "[{}/{}] status={} attempts={} successes={} failures={} samples={} missing_latency={} {} {} {} failures={} conclusion={} warnings={} {} punch_ok={} conn_ok={} msg_ok={} msg_incomplete={} punch_only={} complete_ok={} classes={} v2={} done={}/{}/{} evidence={}{}{}\n",
                group.network_class,
                group.role,
                group.status,
                group.attempts,
                group.successes,
                group.failures,
                group.latency_samples,
                group.latency_missing,
                percent_text("p50", group.p50_ms, P50_MIN_SAMPLES),
                percent_text("p95", group.p95_ms, P95_MIN_SAMPLES),
                percent_text("p99", group.p99_ms, P99_MIN_SAMPLES),
                failures,
                if group.conclusion_allowed { "yes" } else { "no" },
                warnings,
                rate,
                group.punch_successes,
                group.connection_successes,
                group.message_successes,
                group.messages_incomplete,
                group.punch_only_successes,
                group.complete_successes,
                counts_text(&group.attempt_classes),
                group.punch_v2_attempts,
                group.punch_done_sent,
                group.punch_done_received,
                group.punch_done_acks_received,
                counts_text(&group.punch_completion),
                devices,
                os,
            ));
        }
        out
    }
}

#[derive(Debug)]
struct GroupReport {
    network_class: String,
    role: String,
    status: &'static str,
    attempts: u64,
    successes: u64,
    failures: u64,
    failure_kinds: BTreeMap<String, u64>,
    latency_samples: usize,
    latency_missing: u64,
    conclusion_allowed: bool,
    warnings: Vec<String>,
    punch_successes: u64,
    connection_successes: u64,
    message_successes: u64,
    messages_incomplete: u64,
    punch_only_successes: u64,
    complete_successes: u64,
    inconsistent_successes: u64,
    attempt_classes: BTreeMap<String, u64>,
    punch_v2_attempts: u64,
    punch_done_sent: u64,
    punch_done_received: u64,
    punch_done_acks_received: u64,
    punch_completion: BTreeMap<String, u64>,
    success_rate: Option<f64>,
    wilson95_low: Option<f64>,
    wilson95_high: Option<f64>,
    files: Vec<String>,
    devices: Vec<String>,
    os_labels: Vec<String>,
    p50_ms: Option<u64>,
    p50_reason: Option<String>,
    p95_ms: Option<u64>,
    p95_reason: Option<String>,
    p99_ms: Option<u64>,
    p99_reason: Option<String>,
}

impl GroupReport {
    fn to_json(&self) -> Value {
        json!({
            "network_class": self.network_class,
            "role": self.role,
            "status": self.status,
            "attempts": self.attempts,
            "successes": self.successes,
            "failures": self.failures,
            "failure_kinds": self.failure_kinds,
            "latency_samples": self.latency_samples,
            "latency_missing": self.latency_missing,
            "conclusion_allowed": self.conclusion_allowed,
            "warnings": self.warnings,
            "punch_successes": self.punch_successes,
            "connection_successes": self.connection_successes,
            "message_successes": self.message_successes,
            "messages_incomplete": self.messages_incomplete,
            "punch_only_successes": self.punch_only_successes,
            "complete_successes": self.complete_successes,
            "inconsistent_successes": self.inconsistent_successes,
            "attempt_classes": self.attempt_classes,
            "punch_v2_attempts": self.punch_v2_attempts,
            "punch_done_sent": self.punch_done_sent,
            "punch_done_received": self.punch_done_received,
            "punch_done_acks_received": self.punch_done_acks_received,
            "punch_completion": self.punch_completion,
            "success_rate": self.success_rate,
            "wilson95_low": self.wilson95_low,
            "wilson95_high": self.wilson95_high,
            "files": self.files,
            "devices": self.devices,
            "os": self.os_labels,
            "p50_ms": self.p50_ms,
            "p50_reason": self.p50_reason,
            "p95_ms": self.p95_ms,
            "p95_reason": self.p95_reason,
            "p99_ms": self.p99_ms,
            "p99_reason": self.p99_reason,
            "percentile_method": "nearest-rank over successful attempt total_ms",
        })
    }
}

/// Explicit reasons why a group's numbers must not be read as a conclusion.
///
/// The hard rule is `conclusion_allowed`: at least [`P50_MIN_SAMPLES`]
/// successes. The remaining entries name each gated statistic or caveat so a
/// reader cannot mistake `failed`/`not_run`/`partial` for a reachability result.
fn sample_warnings(group: &GroupStats, latency_samples: usize) -> Vec<String> {
    let mut warnings = Vec::new();
    if group.attempts == 0 {
        warnings.push("not run: no attempts recorded".to_string());
        return warnings;
    }
    if group.successes == 0 {
        warnings.push(format!(
            "0 successes in {} attempt(s): failure kinds are recorded, but no reachability conclusion is possible",
            group.attempts
        ));
    } else if group.successes < P50_MIN_SAMPLES as u64 {
        warnings.push(format!(
            "small sample: {} success(es); no conclusion below {P50_MIN_SAMPLES}",
            group.successes
        ));
    }
    if group.attempts < MIN_ATTEMPTS_FOR_RATE {
        warnings.push(format!(
            "fewer than {MIN_ATTEMPTS_FOR_RATE} attempts: a rate would be anecdotal"
        ));
    }
    // The percentile gate is over latency samples, not raw successes: a
    // success without a recorded total cannot feed a percentile.
    if latency_samples < P95_MIN_SAMPLES {
        warnings.push(format!(
            "P95 gated: {latency_samples} sample(s), need {P95_MIN_SAMPLES}"
        ));
    }
    if latency_samples < P99_MIN_SAMPLES {
        warnings.push(format!(
            "P99 gated: {latency_samples} sample(s), need {P99_MIN_SAMPLES}"
        ));
    }
    if group.latency_missing > 0 {
        warnings.push(format!(
            "{} success(es) without latency: percentiles use {} of {} successes",
            group.latency_missing, latency_samples, group.successes
        ));
    }
    if group.inconsistent_successes > 0 {
        warnings.push(format!(
            "{} attempt(s) claimed success without a complete message exchange: not counted as complete",
            group.inconsistent_successes
        ));
    }
    if group.punch_only_successes > 0 {
        warnings.push(format!(
            "{} punch-only success(es): punch succeeded but no authenticated connection",
            group.punch_only_successes
        ));
    }
    if group.connection_successes > group.message_successes {
        warnings.push(format!(
            "{} authenticated session(s) without a complete message exchange",
            group.connection_successes - group.message_successes
        ));
    }
    warnings
}

fn percent_text(name: &str, value: Option<u64>, min_samples: usize) -> String {
    match value {
        Some(value) => format!("{name}={value}ms"),
        None => format!("{name}=n/a(need>={min_samples})"),
    }
}

/// Render a counter map as `{key:count,...}`; empty maps render as `{}`.
fn counts_text(counts: &BTreeMap<String, u64>) -> String {
    format!(
        "{{{}}}",
        counts
            .iter()
            .map(|(name, count)| format!("{name}:{count}"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

/// Connection success means QUIC plus an authenticated VecSpear session.
///
/// An explicit `connection_status` wins. Older records without it are inferred
/// from the outcome, or from a `message` stage: messages are only exchanged
/// after the session exists.
fn attempt_connection_established(value: &Value, outcome: &str) -> bool {
    match value.get("connection_status").and_then(Value::as_str) {
        Some("direct_established") => true,
        Some(_) => false,
        None => {
            outcome == "success" || value.get("stage").and_then(Value::as_str) == Some("message")
        }
    }
}

/// Bidirectional message success means every message was sent and received.
///
/// An explicit `messages_status` is authoritative. Equal sent/received counts
/// do not prove completion: an exchange that fails after one message each way
/// has `sent == received == 1`. Only records without the field (older probes)
/// fall back to the attempt outcome.
fn attempt_messages_complete(value: &Value, outcome: &str) -> bool {
    match value.get("messages_status").and_then(Value::as_str) {
        Some("complete") => true,
        Some(_) => false,
        None => outcome == "success",
    }
}

/// Whether the punch phase succeeded. `None` means the record does not say,
/// so it is never counted as a punch success or a punch failure.
///
/// New records carry `punch_status`. Older records are inferred from the
/// stage: a QUIC/auth/message failure is necessarily post-punch, a punch
/// timeout/error is a punch failure, and everything else stays unknown.
fn attempt_punch_succeeded(value: &Value, outcome: &str) -> Option<bool> {
    match value.get("punch_status").and_then(Value::as_str) {
        Some("succeeded") => return Some(true),
        Some("failed") => return Some(false),
        Some("not_attempted") | Some("unknown") => return None,
        _ => {}
    }
    if outcome == "success" {
        return Some(true);
    }
    let stage = value.get("stage").and_then(Value::as_str).unwrap_or("");
    let kind = value
        .get("failure_kind")
        .and_then(Value::as_str)
        .unwrap_or("");
    match stage {
        "quic" | "auth" | "message" => Some(true),
        "punch" if kind == "punch_timeout" || kind == "punch_error" => Some(false),
        _ => None,
    }
}

/// Wilson score interval for a 95% confidence level (`z = 1.96`).
///
/// `center = (p + z^2/2n) / (1 + z^2/n)` and
/// `half = z/(1 + z^2/n) * sqrt(p(1-p)/n + z^2/4n^2)`, clamped to `[0, 1]`.
fn wilson95(successes: u64, attempts: u64) -> Option<(f64, f64)> {
    if attempts == 0 {
        return None;
    }
    const Z: f64 = 1.96;
    let n = attempts as f64;
    let p = successes as f64 / n;
    let z2 = Z * Z;
    let denominator = 1.0 + z2 / n;
    let center = (p + z2 / (2.0 * n)) / denominator;
    let half_width = Z / denominator * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt();
    Some((
        (center - half_width).max(0.0),
        (center + half_width).min(1.0),
    ))
}

/// Nearest-rank percentile over sorted values, in milliseconds.
fn percentile(sorted: &[u64], p: f64) -> Option<u64> {
    if sorted.is_empty() {
        return None;
    }
    let rank = ((p / 100.0) * sorted.len() as f64).ceil() as usize;
    Some(sorted[rank.clamp(1, sorted.len()) - 1])
}

/// Percentile only when `min_samples` successful samples exist, otherwise
/// `None` plus the reason.
fn gated_percentile(sorted: &[u64], p: f64, min_samples: usize) -> (Option<u64>, Option<String>) {
    if sorted.len() < min_samples {
        (
            None,
            Some(format!(
                "requires at least {min_samples} successful samples, have {}",
                sorted.len()
            )),
        )
    } else {
        (percentile(sorted, p), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ingest(lines: &[String]) -> Aggregate {
        let mut aggregate = Aggregate::default();
        aggregate.files.push(FileStats {
            path: "test.jsonl".to_string(),
            ..FileStats::default()
        });
        let mut current = None;
        for line in lines {
            aggregate.ingest_line(0, line, &mut current);
        }
        aggregate
    }

    fn start(role: &str, network_class: &str) -> String {
        json!({
            "schema": PROBE_SCHEMA,
            "event": "start",
            "role": role,
            "network_class": network_class,
        })
        .to_string()
    }

    fn attempt(
        role: &str,
        network_class: &str,
        success: bool,
        total_ms: u64,
        failure_kind: Option<&str>,
    ) -> String {
        let mut value = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": role,
            "network_class": network_class,
            "attempt": 0,
            "outcome": if success { "success" } else { "failure" },
        });
        if success {
            value["timings_ms"] = json!({ "total": total_ms });
        } else {
            value["total_ms"] = json!(total_ms);
            value["failure_kind"] = json!(failure_kind.unwrap_or("punch_timeout"));
        }
        value.to_string()
    }

    #[test]
    fn percentile_nearest_rank() {
        let values = [5u64, 10, 20, 40, 100];
        assert_eq!(percentile(&values, 50.0), Some(20));
        assert_eq!(percentile(&values, 95.0), Some(100));
        assert_eq!(percentile(&[], 50.0), None);
        assert_eq!(percentile(&[7], 95.0), Some(7));
    }

    #[test]
    fn gating_requires_minimum_samples() {
        let four: Vec<u64> = (1..=4).collect();
        let (value, reason) = gated_percentile(&four, 50.0, P50_MIN_SAMPLES);
        assert_eq!(value, None);
        assert!(reason.expect("reason").contains("at least 5"));

        let five: Vec<u64> = (1..=5).collect();
        assert_eq!(gated_percentile(&five, 50.0, P50_MIN_SAMPLES).0, Some(3));

        let nineteen: Vec<u64> = (1..=19).collect();
        assert_eq!(gated_percentile(&nineteen, 95.0, P95_MIN_SAMPLES).0, None);
        let twenty: Vec<u64> = (1..=20).collect();
        assert_eq!(gated_percentile(&twenty, 95.0, P95_MIN_SAMPLES).0, Some(19));

        let ninety_nine: Vec<u64> = (1..=99).collect();
        assert_eq!(
            gated_percentile(&ninety_nine, 99.0, P99_MIN_SAMPLES).0,
            None
        );
        let hundred: Vec<u64> = (1..=100).collect();
        assert_eq!(
            gated_percentile(&hundred, 99.0, P99_MIN_SAMPLES).0,
            Some(99)
        );
    }

    #[test]
    fn percentile_gates_apply_per_group() {
        let mut lines = vec![start("dial", "lan")];
        for total in 1..=4 {
            lines.push(attempt("dial", "lan", true, total, None));
        }
        let report = ingest(&lines).group_reports();
        assert_eq!(report[0].p50_ms, None);
        assert!(report[0].p50_reason.is_some());
        assert_eq!(report[0].p95_ms, None);
        assert_eq!(report[0].p99_ms, None);

        lines.push(attempt("dial", "lan", true, 5, None));
        let report = ingest(&lines).group_reports();
        assert_eq!(report[0].p50_ms, Some(3));
        assert_eq!(report[0].p95_ms, None);
    }

    #[test]
    fn groups_by_network_class_and_role() {
        let aggregate = ingest(&[
            start("dial", "lan"),
            attempt("dial", "lan", true, 10, None),
            start("dial", "cgnat"),
            attempt("dial", "cgnat", false, 20, Some("punch_timeout")),
            attempt("listen", "lan", true, 30, None),
        ]);
        let reports = aggregate.group_reports();
        assert_eq!(reports.len(), 3);

        let lan_dial = reports
            .iter()
            .find(|r| r.network_class == "lan" && r.role == "dial")
            .expect("lan dial group");
        assert_eq!(lan_dial.attempts, 1);
        assert_eq!(lan_dial.successes, 1);
        assert_eq!(lan_dial.status, "succeeded");

        let cgnat_dial = reports
            .iter()
            .find(|r| r.network_class == "cgnat" && r.role == "dial")
            .expect("cgnat dial group");
        assert_eq!(cgnat_dial.failures, 1);
        assert_eq!(cgnat_dial.failure_kinds.get("punch_timeout"), Some(&1));
        assert_eq!(cgnat_dial.status, "failed");
    }

    #[test]
    fn distinguishes_not_run_from_failed() {
        let not_run = ingest(&[start("dial", "lan")]);
        let report = not_run.group_reports();
        assert_eq!(report[0].status, "not_run");
        assert_eq!(report[0].attempts, 0);

        let failed = ingest(&[
            start("dial", "lan"),
            attempt("dial", "lan", false, 10, Some("punch_timeout")),
        ]);
        let report = failed.group_reports();
        assert_eq!(report[0].status, "failed");
        assert_eq!(report[0].attempts, 1);
        assert_eq!(report[0].successes, 0);
    }

    #[test]
    fn mixed_results_are_partial() {
        let aggregate = ingest(&[
            start("dial", "lan"),
            attempt("dial", "lan", true, 10, None),
            attempt("dial", "lan", false, 20, Some("punch_timeout")),
        ]);
        assert_eq!(aggregate.group_reports()[0].status, "partial");
    }

    #[test]
    fn separates_punch_connection_and_message_successes() {
        let quic_failure = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "home-nat",
            "outcome": "failure",
            "connection_status": "not_established",
            "stage": "quic",
            "punch_status": "succeeded",
            "messages_status": "not_attempted",
            "failure_kind": "quic_connect_timeout",
            "total_ms": 20,
        })
        .to_string();
        let message_failure = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "home-nat",
            "outcome": "failure",
            "connection_status": "direct_established",
            "stage": "message",
            "punch_status": "succeeded",
            "messages_status": "incomplete",
            "failure_kind": "message_exchange",
            "timings_ms": { "total": 30 },
        })
        .to_string();
        let aggregate = ingest(&[
            start("dial", "home-nat"),
            quic_failure,
            message_failure,
            attempt("dial", "home-nat", true, 40, None),
        ]);
        let report = &aggregate.group_reports()[0];
        assert_eq!(report.status, "partial");
        assert_eq!(report.punch_successes, 3);
        assert_eq!(report.connection_successes, 2);
        assert_eq!(report.message_successes, 1);
        assert_eq!(report.messages_incomplete, 1);
        assert_eq!(report.punch_only_successes, 1);
        assert_eq!(report.failure_kinds.get("quic_connect_timeout"), Some(&1));
        assert_eq!(report.failure_kinds.get("message_exchange"), Some(&1));
    }

    #[test]
    fn partial_success_levels_classify_differently() {
        let punch_only = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "home-nat",
            "outcome": "failure",
            "connection_status": "not_established",
            "stage": "quic",
            "punch_status": "succeeded",
            "messages_status": "not_attempted",
            "failure_kind": "quic_connect_timeout",
            "punch": {
                "protocol": "v2",
                "completion_evidence": "done_ack",
                "done_sent": 2,
                "done_received": 1,
                "done_acks_received": 1,
            },
            "total_ms": 20,
        })
        .to_string();
        let authenticated_only = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "home-nat",
            "outcome": "failure",
            "connection_status": "direct_established",
            "stage": "message",
            "punch_status": "succeeded",
            "messages_status": "incomplete",
            "failure_kind": "message_exchange",
            "punch": {
                "protocol": "v2",
                "completion_evidence": "done",
                "done_sent": 1,
                "done_received": 1,
                "done_acks_received": 0,
            },
            "timings_ms": { "total": 30 },
        })
        .to_string();
        let complete = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "home-nat",
            "outcome": "success",
            "connection_status": "direct_established",
            "punch_status": "succeeded",
            "messages_status": "complete",
            "punch": {
                "protocol": "v2",
                "completion_evidence": "done_ack",
                "done_sent": 2,
                "done_received": 0,
                "done_acks_received": 1,
            },
            "timings_ms": { "total": 40 },
        })
        .to_string();
        let aggregate = ingest(&[
            start("dial", "home-nat"),
            punch_only,
            authenticated_only,
            complete,
        ]);
        let report = &aggregate.group_reports()[0];
        assert_eq!(report.status, "partial");
        assert_eq!(report.attempt_classes.get("punch_only"), Some(&1));
        assert_eq!(report.attempt_classes.get("authenticated_only"), Some(&1));
        assert_eq!(report.attempt_classes.get("complete"), Some(&1));
        assert_eq!(report.complete_successes, 1);
        assert_eq!(report.inconsistent_successes, 0);
        assert_eq!(report.punch_v2_attempts, 3);
        assert_eq!(report.punch_done_sent, 5);
        assert_eq!(report.punch_done_received, 2);
        assert_eq!(report.punch_done_acks_received, 2);
        assert_eq!(report.punch_completion.get("done_ack"), Some(&2));
        assert_eq!(report.punch_completion.get("done"), Some(&1));
    }

    #[test]
    fn punch_failure_is_not_classified_as_punch_only() {
        let punch_timeout = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "cgnat",
            "outcome": "failure",
            "connection_status": "not_established",
            "stage": "punch",
            "punch_status": "failed",
            "messages_status": "not_attempted",
            "failure_kind": "punch_timeout",
            "punch": { "protocol": "v2", "completion_evidence": "none" },
            "total_ms": 10,
        })
        .to_string();
        let aggregate = ingest(&[start("dial", "cgnat"), punch_timeout]);
        let report = &aggregate.group_reports()[0];
        assert_eq!(report.attempt_classes.get("punch_failed"), Some(&1));
        assert_eq!(report.attempt_classes.get("punch_only"), None);
        assert_eq!(report.punch_successes, 0);
        assert_eq!(report.punch_completion.get("none"), Some(&1));
    }

    #[test]
    fn claimed_success_without_messages_is_not_complete_or_conclusive() {
        let mut lines = vec![start("dial", "lan")];
        for total in 1..=5 {
            lines.push(
                json!({
                    "schema": PROBE_SCHEMA,
                    "event": "attempt",
                    "role": "dial",
                    "network_class": "lan",
                    "outcome": "success",
                    "connection_status": "direct_established",
                    "messages_status": "incomplete",
                    "timings_ms": { "total": total },
                })
                .to_string(),
            );
        }
        let aggregate = ingest(&lines);
        let report = &aggregate.group_reports()[0];
        assert_eq!(report.successes, 5);
        assert_eq!(report.complete_successes, 0);
        assert_eq!(report.inconsistent_successes, 5);
        assert_eq!(report.status, "partial");
        assert!(
            !report.conclusion_allowed,
            "incomplete attempts must not pass the conclusion gate"
        );
        assert!(has_warning(report, "without a complete message exchange"));
    }

    #[test]
    fn equal_message_counts_do_not_override_incomplete_status() {
        // One message each way, then the exchange failed: sent == received == 1
        // but `messages_status` says incomplete. The counts must not turn that
        // into a message success.
        let incomplete = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "lan",
            "outcome": "failure",
            "connection_status": "direct_established",
            "stage": "message",
            "punch_status": "succeeded",
            "messages_status": "incomplete",
            "messages": { "sent": 1, "received": 1 },
            "failure_kind": "message_exchange",
            "timings_ms": { "total": 30 },
        })
        .to_string();
        // Older record without `messages_status`: counts alone never prove
        // completion.
        let legacy_counts_only = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "lan",
            "outcome": "failure",
            "messages": { "sent": 2, "received": 2 },
            "failure_kind": "message_exchange",
        })
        .to_string();
        let aggregate = ingest(&[start("dial", "lan"), incomplete, legacy_counts_only]);
        let report = &aggregate.group_reports()[0];
        assert_eq!(report.connection_successes, 1);
        assert_eq!(report.message_successes, 0);
        assert_eq!(report.messages_incomplete, 1);
    }

    #[test]
    fn legacy_records_are_classified_conservatively() {
        let legacy_success = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "outcome": "success",
            "total_ms": 10,
        })
        .to_string();
        let legacy_punch_timeout = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "outcome": "failure",
            "stage": "punch",
            "failure_kind": "punch_timeout",
        })
        .to_string();
        let legacy_ticket_failure = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "outcome": "failure",
            "stage": "ticket",
            "failure_kind": "ticket_invalid",
        })
        .to_string();
        // A message-stage failure can only happen after the session exists.
        let legacy_message_failure = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "outcome": "failure",
            "stage": "message",
            "failure_kind": "message_exchange",
        })
        .to_string();
        let aggregate = ingest(&[
            start("dial", "lan"),
            legacy_success,
            legacy_punch_timeout,
            legacy_ticket_failure,
            legacy_message_failure,
        ]);
        let report = &aggregate.group_reports()[0];
        assert_eq!(report.punch_successes, 2);
        assert_eq!(report.connection_successes, 2);
        assert_eq!(report.message_successes, 1);
        assert_eq!(report.messages_incomplete, 1);
        assert_eq!(report.punch_only_successes, 0);
    }

    fn approx(actual: f64, expected: f64) {
        assert!((actual - expected).abs() < 1e-9, "{actual} != {expected}");
    }

    #[test]
    fn wilson_interval_matches_reference_values() {
        let (low, high) = wilson95(3, 10).expect("3/10 interval");
        approx(low, 0.107_789_287_486_211_83);
        approx(high, 0.603_226_780_020_434_7);

        let (low, high) = wilson95(30, 100).expect("30/100 interval");
        approx(low, 0.218_947_538_662_281_17);
        approx(high, 0.395_850_384_328_119_53);

        let (low, high) = wilson95(0, 10).expect("0/10 interval");
        approx(low, 0.0);
        approx(high, 0.277_540_168_766_616_6);

        let (low, high) = wilson95(10, 10).expect("10/10 interval");
        approx(low, 0.722_459_831_233_383_4);
        approx(high, 1.0);

        assert_eq!(wilson95(0, 0), None);

        let (three_low, three_high) = wilson95(3, 10).unwrap();
        let (thirty_low, thirty_high) = wilson95(30, 100).unwrap();
        assert!(
            (three_high - three_low) > (thirty_high - thirty_low),
            "3/10 must be wider than 30/100"
        );
    }

    #[test]
    fn percentile_gates_are_exposed_in_json() {
        let json = successes(3).to_json();
        assert_eq!(json["percentile_gates"]["p50_min_samples"], 5);
        assert_eq!(json["percentile_gates"]["p95_min_samples"], 20);
        assert_eq!(json["percentile_gates"]["p99_min_samples"], 100);

        let report = successes(20).group_reports();
        assert_eq!(report[0].p95_ms, Some(19));
        assert_eq!(report[0].p99_ms, None);
    }

    #[test]
    fn group_metadata_carries_devices_os_and_files() {
        let aggregate = ingest(&[
            json!({
                "schema": PROBE_SCHEMA,
                "event": "start",
                "role": "dial",
                "network_class": "lan",
                "device": "Laptop A",
                "os": "Windows 11",
            })
            .to_string(),
            attempt("dial", "lan", true, 10, None),
        ]);
        let report = &aggregate.group_reports()[0];
        assert_eq!(report.devices, vec!["Laptop A".to_string()]);
        assert_eq!(report.os_labels, vec!["Windows 11".to_string()]);
        assert_eq!(report.files, vec!["test.jsonl".to_string()]);
    }

    #[test]
    fn counts_malformed_lines_instead_of_skipping() {
        let aggregate = ingest(&[
            "not json".to_string(),
            json!({ "schema": "other/1", "event": "attempt" }).to_string(),
            json!({ "schema": PROBE_SCHEMA }).to_string(),
            json!({ "schema": PROBE_SCHEMA, "event": "attempt", "outcome": "maybe" }).to_string(),
        ]);
        assert_eq!(aggregate.malformed, 4);
        assert_eq!(aggregate.events, 1);
        assert_eq!(aggregate.groups.len(), 0);
    }

    #[test]
    fn falls_back_to_start_metadata() {
        let legacy = json!({
            "schema": PROBE_SCHEMA,
            "event": "attempt",
            "attempt": 0,
            "outcome": "success",
            "total_ms": 42,
        })
        .to_string();
        let aggregate = ingest(&[start("listen", "home-nat"), legacy]);
        let report = aggregate.group_reports();
        assert_eq!(report.len(), 1);
        assert_eq!(report[0].network_class, "home-nat");
        assert_eq!(report[0].role, "listen");
        assert_eq!(report[0].p50_ms, None);
        assert_eq!(report[0].latency_samples, 1);
    }

    #[test]
    fn missing_latency_is_counted() {
        let aggregate = ingest(&[
            start("dial", "lan"),
            json!({
                "schema": PROBE_SCHEMA,
                "event": "attempt",
                "role": "dial",
                "network_class": "lan",
                "outcome": "success",
            })
            .to_string(),
        ]);
        let report = aggregate.group_reports();
        assert_eq!(report[0].successes, 1);
        assert_eq!(report[0].latency_samples, 0);
        assert_eq!(report[0].latency_missing, 1);
    }

    fn successes(count: usize) -> Aggregate {
        let mut lines = vec![start("dial", "lan")];
        for total in 1..=count {
            lines.push(attempt("dial", "lan", true, total as u64, None));
        }
        ingest(&lines)
    }

    fn has_warning(report: &GroupReport, needle: &str) -> bool {
        report
            .warnings
            .iter()
            .any(|warning| warning.contains(needle))
    }

    #[test]
    fn no_conclusion_below_five_successes() {
        let below = successes(4);
        let report = below.group_reports();
        assert!(!report[0].conclusion_allowed);
        assert!(has_warning(&report[0], "no conclusion below 5"));

        let at_gate = successes(5);
        let report = at_gate.group_reports();
        assert!(report[0].conclusion_allowed);
        assert!(!has_warning(&report[0], "no conclusion below 5"));
    }

    #[test]
    fn p95_and_p99_gate_warnings_follow_sample_size() {
        let five = successes(5);
        let report = five.group_reports();
        assert!(has_warning(&report[0], "P95 gated"));
        assert!(has_warning(&report[0], "P99 gated"));

        let twenty = successes(20);
        let report = twenty.group_reports();
        assert!(!has_warning(&report[0], "P95 gated"));
        assert!(has_warning(&report[0], "P99 gated"));

        let hundred = successes(100);
        let report = hundred.group_reports();
        assert!(!has_warning(&report[0], "P95 gated"));
        assert!(!has_warning(&report[0], "P99 gated"));
        assert!(report[0].p99_ms.is_some());
    }

    #[test]
    fn failed_group_is_documented_but_not_a_conclusion() {
        let aggregate = ingest(&[
            start("dial", "cgnat"),
            attempt("dial", "cgnat", false, 10, Some("punch_timeout")),
        ]);
        let report = aggregate.group_reports();
        assert_eq!(report[0].status, "failed");
        assert!(!report[0].conclusion_allowed);
        assert!(has_warning(&report[0], "0 successes"));
        assert_eq!(report[0].failure_kinds.get("punch_timeout"), Some(&1));
    }

    #[test]
    fn not_run_group_warns_without_a_failure_claim() {
        let aggregate = ingest(&[start("listen", "home-nat")]);
        let report = aggregate.group_reports();
        assert_eq!(report[0].status, "not_run");
        assert!(!report[0].conclusion_allowed);
        assert!(has_warning(&report[0], "not run"));
    }

    #[test]
    fn missing_latency_and_small_attempt_count_warn() {
        let aggregate = ingest(&[
            start("dial", "lan"),
            json!({
                "schema": PROBE_SCHEMA,
                "event": "attempt",
                "role": "dial",
                "network_class": "lan",
                "outcome": "success",
            })
            .to_string(),
        ]);
        let report = aggregate.group_reports();
        assert!(has_warning(&report[0], "without latency"));
        assert!(has_warning(&report[0], "fewer than 10 attempts"));
    }

    #[test]
    fn warnings_are_in_json_output() {
        let aggregate = successes(5);
        let json = aggregate.to_json();
        let group = &json["groups"][0];
        assert_eq!(group["conclusion_allowed"], json!(true));
        let warnings = group["warnings"].as_array().expect("warnings array");
        assert!(warnings
            .iter()
            .any(|warning| warning.as_str().unwrap_or("").starts_with("P95 gated")));
    }
}

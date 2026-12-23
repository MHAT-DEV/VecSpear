//! End-to-end checks for the `aggregate` binary: JSON report, sample gates and
//! the malformed-line exit code.

use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::{json, Value};

const SCHEMA: &str = "vecspear.netprobe/1";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vecspear-aggregate-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn line(value: Value) -> String {
    value.to_string()
}

fn run(files: &[&PathBuf], json: bool) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aggregate"));
    for file in files {
        command.arg(file);
    }
    if json {
        command.arg("--json");
    }
    command.output().expect("run aggregate")
}

#[test]
fn reports_groups_and_small_sample_warnings_as_json() {
    let dir = temp_dir("json");
    let run_file = dir.join("run.jsonl");
    let mut lines = vec![line(json!({
        "schema": SCHEMA,
        "event": "start",
        "role": "dial",
        "network_class": "lan",
        "device": "cli-test",
        "os": "test-os",
    }))];
    for total in 1..=5 {
        lines.push(line(json!({
            "schema": SCHEMA,
            "event": "attempt",
            "role": "dial",
            "network_class": "lan",
            "attempt": total - 1,
            "outcome": "success",
            "timings_ms": { "total": total },
            "punch": {
                "protocol": "v2",
                "completion_evidence": "done_ack",
                "done_sent": 2,
                "done_received": 1,
                "done_acks_received": 1,
            },
        })));
    }
    lines.push(line(json!({
        "schema": SCHEMA,
        "event": "attempt",
        "role": "dial",
        "network_class": "lan",
        "attempt": 5,
        "outcome": "failure",
        "failure_kind": "punch_timeout",
        "total_ms": 40,
    })));
    std::fs::write(&run_file, lines.join("\n")).expect("write JSONL");

    let output = run(&[&run_file], true);
    assert!(
        output.status.success(),
        "aggregate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("aggregate JSON report");
    assert_eq!(report["schema"], "vecspear.netprobe.aggregate/1");
    assert_eq!(report["totals"]["malformed"], 0);
    let group = &report["groups"][0];
    assert_eq!(group["network_class"], "lan");
    assert_eq!(group["role"], "dial");
    assert_eq!(group["status"], "partial");
    assert_eq!(group["attempts"], 6);
    assert_eq!(group["successes"], 5);
    assert_eq!(group["failures"], 1);
    assert_eq!(group["failure_kinds"]["punch_timeout"], 1);
    assert_eq!(group["conclusion_allowed"], true);
    assert_eq!(group["punch_successes"], 5);
    assert_eq!(group["connection_successes"], 5);
    assert_eq!(group["message_successes"], 5);
    assert_eq!(group["punch_only_successes"], 0);
    assert_eq!(group["messages_incomplete"], 0);
    assert_eq!(group["complete_successes"], 5);
    assert_eq!(group["inconsistent_successes"], 0);
    assert_eq!(group["attempt_classes"]["complete"], 5);
    assert_eq!(group["attempt_classes"]["unclassified"], 1);
    assert_eq!(group["punch_v2_attempts"], 5);
    assert_eq!(group["punch_done_sent"], 10);
    assert_eq!(group["punch_done_received"], 5);
    assert_eq!(group["punch_done_acks_received"], 5);
    assert_eq!(group["punch_completion"]["done_ack"], 5);
    assert_eq!(group["devices"], json!(["cli-test"]));
    assert_eq!(group["os"], json!(["test-os"]));
    assert_eq!(group["files"], json!([run_file.display().to_string()]));
    assert!(group["wilson95_low"].as_f64().unwrap() > 0.0);
    assert!(group["wilson95_high"].as_f64().unwrap() <= 1.0);
    assert_eq!(group["p50_ms"], 3);
    assert_eq!(group["p95_ms"], Value::Null);
    assert!(group["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| warning.as_str().unwrap_or("").starts_with("P95 gated")));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn malformed_lines_are_counted_and_exit_one() {
    let dir = temp_dir("malformed");
    let run_file = dir.join("run.jsonl");
    std::fs::write(
        &run_file,
        [
            line(json!({
                "schema": SCHEMA,
                "event": "start",
                "role": "listen",
                "network_class": "home-nat",
            })),
            "not json".to_string(),
        ]
        .join("\n"),
    )
    .expect("write JSONL");

    let output = run(&[&run_file], false);
    assert_eq!(output.status.code(), Some(1), "malformed input must exit 1");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("malformed=1"), "report still printed: {text}");
    assert!(text.contains("[home-nat/listen] status=not_run"), "{text}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("malformed"),
        "stderr names the malformed lines"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_input_file_is_rejected() {
    let dir = temp_dir("duplicate");
    let run_file = dir.join("run.jsonl");
    std::fs::write(
        &run_file,
        line(json!({
            "schema": SCHEMA,
            "event": "start",
            "role": "dial",
            "network_class": "lan",
        })),
    )
    .expect("write JSONL");

    // Counting one file twice would silently double the denominator.
    let output = run(&[&run_file, &run_file], false);
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("duplicate input file"),
        "stderr names the duplicate"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

//! Regression tests that pre-session failures still produce an `attempt`
//! record, so `aggregate` reports `failed` instead of `not_run`.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("vecspear-failure-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn events(jsonl: &std::path::Path) -> Vec<Value> {
    std::fs::read_to_string(jsonl)
        .expect("--json-out file")
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("JSON line"))
        .collect()
}

fn attempt(events: &[Value]) -> &Value {
    events
        .iter()
        .find(|event| event["event"] == "attempt")
        .expect("attempt record")
}

fn aggregate_status(jsonl: &std::path::Path) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_aggregate"))
        .arg(jsonl)
        .output()
        .expect("run aggregate");
    assert!(
        output.status.success(),
        "aggregate failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn wait_with_timeout(mut child: Child, label: &str, wait: Duration) -> std::process::Output {
    let deadline = Instant::now() + wait;
    loop {
        match child.try_wait().expect("try_wait") {
            Some(_) => return child.wait_with_output().expect("wait_with_output"),
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let output = child.wait_with_output().expect("wait_with_output");
                panic!(
                    "{label} timed out\nstdout:\n{}\nstderr:\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

#[test]
fn invalid_ticket_is_a_recorded_attempt_and_aggregates_as_failed() {
    let dir = temp_dir("invalid-ticket");
    let jsonl = dir.join("invalid.jsonl");
    let output = Command::new(env!("CARGO_BIN_EXE_two-peers"))
        .args([
            "--role",
            "dial",
            "--bind",
            "127.0.0.1:0",
            "--peer-ticket",
            "not-a-ticket",
            "--wait-secs",
            "1",
            "--json-out",
            jsonl.to_str().unwrap(),
        ])
        .output()
        .expect("run two-peers");
    assert!(!output.status.success(), "invalid ticket must fail");
    let events = events(&jsonl);
    let attempt = attempt(&events);
    assert_eq!(attempt["outcome"], "failure");
    assert_eq!(attempt["failure_kind"], "ticket_invalid");
    assert_eq!(attempt["stage"], "ticket");
    assert_eq!(attempt["punch_status"], "not_attempted");
    assert_eq!(attempt["messages_status"], "not_attempted");
    assert_eq!(attempt["connection_status"], "not_established");

    let text = aggregate_status(&jsonl);
    assert!(text.contains("status=failed"), "{text}");
    assert!(text.contains("ticket_invalid:1"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stdin_wait_is_bounded_and_recorded_as_a_ticket_failure() {
    let dir = temp_dir("stdin-timeout");
    let jsonl = dir.join("stdin.jsonl");
    let mut child = Command::new(env!("CARGO_BIN_EXE_two-peers"))
        .args([
            "--role",
            "listen",
            "--bind",
            "127.0.0.1:0",
            "--peer-ticket-stdin",
            "--wait-secs",
            "1",
            "--json-out",
            jsonl.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn two-peers");
    // Keep the stdin pipe open: the probe must time out, not see EOF.
    let _stdin = child.stdin.take().expect("stdin pipe");
    let output = wait_with_timeout(child, "stdin timeout", Duration::from_secs(15));
    assert!(!output.status.success(), "stdin timeout must fail");
    let events = events(&jsonl);
    let attempt = attempt(&events);
    assert_eq!(attempt["outcome"], "failure");
    assert_eq!(attempt["failure_kind"], "ticket_exchange");
    assert_eq!(attempt["stage"], "ticket");
    assert!(
        attempt["failure"]
            .as_str()
            .unwrap_or("")
            .contains("timed out after 1s"),
        "failure detail names the deadline: {}",
        attempt["failure"]
    );

    let text = aggregate_status(&jsonl);
    assert!(text.contains("status=failed"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

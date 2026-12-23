//! Deterministic punch-timeout scenario: a valid peer ticket whose peer has
//! exited. The dialer must record an explicit Punch V2 phase trace, timeout
//! explanation and counters, and `aggregate` must classify it as a punch
//! failure, not a punch-only success.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "vecspear-punch-timeout-{}-{tag}",
        std::process::id()
    ));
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

/// Start a listener, read its `TICKET` line, then stop it. The ticket stays
/// valid (signed, unexpired) but its candidate port is closed.
fn ticket_from_stopped_listener() -> String {
    let mut peer = Command::new(env!("CARGO_BIN_EXE_two-peers"))
        .args([
            "--role",
            "listen",
            "--bind",
            "127.0.0.1:0",
            "--peer-ticket-stdin",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn listener");
    let stdout = peer.stdout.take().expect("listener stdout");
    let mut reader = BufReader::new(stdout);
    let mut ticket = None;
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read listener stdout") > 0 {
        if let Some(value) = line.trim().strip_prefix("TICKET ") {
            ticket = Some(value.to_string());
            break;
        }
        line.clear();
    }
    let _ = peer.kill();
    let _ = peer.wait();
    ticket.expect("listener printed a TICKET line")
}

#[test]
fn punch_timeout_is_explained_and_not_counted_as_punch_success() {
    let ticket = ticket_from_stopped_listener();
    let dir = temp_dir("record");
    let jsonl = dir.join("timeout.jsonl");

    let dial = Command::new(env!("CARGO_BIN_EXE_two-peers"))
        .args([
            "--role",
            "dial",
            "--bind",
            "127.0.0.1:0",
            "--peer-ticket",
            &ticket,
            "--punch-secs",
            "1",
            "--connect-secs",
            "1",
            "--handshake-secs",
            "1",
            "--json-out",
            jsonl.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dialer");
    let output = wait_with_timeout(dial, "punch timeout", Duration::from_secs(30));
    assert!(
        !output.status.success(),
        "a punch timeout must exit non-zero\nstderr:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let events = events(&jsonl);
    let attempt = attempt(&events);
    assert_eq!(attempt["outcome"], "failure");
    assert_eq!(attempt["failure_kind"], "punch_timeout");
    assert_eq!(attempt["stage"], "punch");
    assert_eq!(attempt["punch_status"], "failed");
    assert_eq!(attempt["messages_status"], "not_attempted");
    assert_eq!(attempt["connection_status"], "not_established");
    assert_eq!(attempt["attempt_id"], "dial-0");

    assert_eq!(attempt["punch"]["protocol"], "v2");
    assert_eq!(attempt["punch"]["packet_bytes"], 45);
    for counter in [
        "probes_sent",
        "probes_received",
        "acks_received",
        "done_sent",
        "done_received",
        "done_acks_received",
        "send_errors",
    ] {
        assert!(
            attempt["punch"][counter].is_u64(),
            "missing punch counter {counter}: {attempt}"
        );
    }
    // The listener is gone: no datagram can come back.
    assert_eq!(attempt["punch"]["acks_received"], 0);
    assert_eq!(attempt["punch"]["completion_evidence"], "none");

    assert_eq!(attempt["phases"]["discovery"]["status"], "succeeded");
    assert_eq!(attempt["phases"]["stun"]["status"], "not_configured");
    assert_eq!(attempt["phases"]["punch"]["status"], "failed");
    assert_eq!(attempt["phases"]["punch"]["deadline_secs"], 1);
    assert_eq!(attempt["phases"]["punch"]["completion_evidence"], "none");
    assert_eq!(attempt["phases"]["quic"]["status"], "not_attempted");
    assert_eq!(attempt["phases"]["auth"]["status"], "not_attempted");
    assert_eq!(attempt["phases"]["messages"]["status"], "not_attempted");

    assert_eq!(attempt["explanation"]["phase"], "punch");
    assert_eq!(attempt["explanation"]["retry"]["verdict"], "may_help");
    assert!(!attempt["explanation"]["meaning"]
        .as_str()
        .unwrap_or("")
        .is_empty());

    let aggregate = Command::new(env!("CARGO_BIN_EXE_aggregate"))
        .arg(&jsonl)
        .output()
        .expect("run aggregate");
    assert!(
        aggregate.status.success(),
        "aggregate failed: {}",
        String::from_utf8_lossy(&aggregate.stderr)
    );
    let text = String::from_utf8_lossy(&aggregate.stdout);
    assert!(text.contains("status=failed"), "{text}");
    assert!(text.contains("punch_ok=0"), "{text}");
    assert!(text.contains("punch_failed:1"), "{text}");
    assert!(text.contains("punch_only=0"), "{text}");
    assert!(!text.contains("punch_only:1"), "{text}");
    assert!(text.contains("v2=1"), "{text}");

    let _ = std::fs::remove_dir_all(&dir);
}

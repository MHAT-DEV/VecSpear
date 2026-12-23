//! End-to-end test that spawns two independent `two-peers` processes and
//! validates the machine-readable probe output.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

fn temp_dir(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("vecspear-two-peers-{}-{tag}", std::process::id()))
}

fn spawn(role: &str, dir: &Path, json_out: &Path, messages: u32, attempts: u32) -> Child {
    Command::new(env!("CARGO_BIN_EXE_two-peers"))
        .args([
            "--role",
            role,
            "--dir",
            dir.to_str().unwrap(),
            "--bind",
            "127.0.0.1:0",
            "--network-class",
            "lan",
            "--device",
            "integration-test",
            "--os",
            "test-os",
            "--messages",
            &messages.to_string(),
            "--attempts",
            &attempts.to_string(),
            "--wait-secs",
            "30",
            "--punch-secs",
            "10",
            "--connect-secs",
            "10",
            "--handshake-secs",
            "10",
            "--json",
            "--json-out",
            json_out.to_str().unwrap(),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn two-peers")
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

fn events(stdout: &[u8]) -> Vec<Value> {
    String::from_utf8_lossy(stdout)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).unwrap_or_else(|e| panic!("bad JSON line {line}: {e}"))
        })
        .collect()
}

fn attempt_session_ids(events: &[Value]) -> BTreeMap<u64, String> {
    events
        .iter()
        .filter(|e| e["event"] == "attempt" && e["outcome"] == "success")
        .map(|e| {
            let attempt = e["attempt"].as_u64().expect("attempt number");
            let session_id = e["session_id"].as_str().expect("session id").to_string();
            (attempt, session_id)
        })
        .collect()
}

#[test]
fn two_processes_exchange_bidirectionally_without_relay() {
    let dir = temp_dir("bidirectional");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create ticket dir");

    let attempts = 3u32;
    let listen_jsonl = dir.join("listen.jsonl");
    let dial_jsonl = dir.join("dial.jsonl");
    let listen = spawn("listen", &dir, &listen_jsonl, 3, attempts);
    let dial = spawn("dial", &dir, &dial_jsonl, 3, attempts);

    let listen_out = wait_with_timeout(listen, "listen", Duration::from_secs(90));
    let dial_out = wait_with_timeout(dial, "dial", Duration::from_secs(90));

    let listen_stdout = String::from_utf8_lossy(&listen_out.stdout);
    let dial_stdout = String::from_utf8_lossy(&dial_out.stdout);

    assert!(
        listen_out.status.success(),
        "listen failed\nstdout:\n{listen_stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&listen_out.stderr)
    );
    assert!(
        dial_out.status.success(),
        "dial failed\nstdout:\n{dial_stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&dial_out.stderr)
    );

    let listen_events = events(&listen_out.stdout);
    let dial_events = events(&dial_out.stdout);

    let parse_events = events;
    for (label, events, jsonl) in [
        ("listen", &listen_events, &listen_jsonl),
        ("dial", &dial_events, &dial_jsonl),
    ] {
        let file_text =
            std::fs::read_to_string(jsonl).expect("--json-out file must exist after the run");
        let file_events = parse_events(file_text.as_bytes());
        assert_eq!(
            &file_events, events,
            "{label} --json-out content differs from stdout"
        );

        for event in events {
            assert_eq!(event["schema"], "vecspear.netprobe/1", "{label} schema");
        }

        let start = events
            .iter()
            .find(|e| e["event"] == "start")
            .expect("start event");
        assert_eq!(start["network_class"], "lan", "{label} network class");
        assert_eq!(start["device"], "integration-test", "{label} device");
        assert_eq!(start["os"], "test-os", "{label} os");
        assert_eq!(
            start["deadlines_secs"]["punch"], 10,
            "{label} punch deadline"
        );
        assert_eq!(
            start["deadlines_secs"]["connect"], 10,
            "{label} connect deadline"
        );
        assert_eq!(
            start["deadlines_secs"]["handshake"], 10,
            "{label} handshake deadline"
        );

        let ticket = events
            .iter()
            .find(|e| e["event"] == "ticket")
            .expect("ticket event");
        assert!(
            !ticket["own_candidates"]
                .as_array()
                .expect("own candidates")
                .is_empty(),
            "{label} ticket has no own candidates"
        );

        let successes: Vec<&Value> = events
            .iter()
            .filter(|e| e["event"] == "attempt" && e["outcome"] == "success")
            .collect();
        assert_eq!(
            successes.len(),
            attempts as usize,
            "{label} successes: {events:?}"
        );

        for attempt in &successes {
            let remote = attempt["remote_addr"].as_str().expect("remote addr");
            let local = attempt["local_addr"].as_str().expect("local addr");
            assert!(
                remote.starts_with("127.0.0.1:"),
                "{label} not a direct loopback path: {remote}"
            );
            assert!(
                local.starts_with("127.0.0.1:"),
                "{label} local address is not the punched socket: {local}"
            );
            assert_ne!(local, remote, "{label} local and remote must differ");
            assert_eq!(attempt["selected_remote"], attempt["remote_addr"]);
            assert_eq!(attempt["network_class"], "lan", "{label} attempt class");
            assert_eq!(
                attempt["attempt_id"],
                format!(
                    "{label}-{}",
                    attempt["attempt"].as_u64().expect("attempt number")
                ),
                "{label} attempt id"
            );
            assert_eq!(
                attempt["connection_status"], "direct_established",
                "{label} connection status"
            );
            assert_eq!(attempt["punch_status"], "succeeded", "{label} punch status");
            assert_eq!(
                attempt["messages_status"], "complete",
                "{label} messages status"
            );
            assert!(!attempt["peer_candidates"]
                .as_array()
                .expect("candidates")
                .is_empty());
            assert!(!attempt["session_id"].as_str().unwrap().is_empty());
            for field in ["ticket_verify", "punch", "quic", "auth", "total"] {
                assert!(
                    attempt["timings_ms"][field].is_u64(),
                    "{label} missing timing {field}: {attempt}"
                );
            }
            assert!(attempt["punch"]["probes_sent"].as_u64().unwrap() >= 1);
            assert!(attempt["punch"]["acks_received"].as_u64().unwrap() >= 1);
            assert_eq!(attempt["punch"]["protocol"], "v2", "{label} punch protocol");
            assert_eq!(attempt["punch"]["packet_bytes"], 45, "{label} packet size");
            for counter in [
                "done_sent",
                "done_received",
                "done_acks_received",
                "send_errors",
            ] {
                assert!(
                    attempt["punch"][counter].is_u64(),
                    "{label} missing punch counter {counter}: {attempt}"
                );
            }
            let evidence = attempt["punch"]["completion_evidence"]
                .as_str()
                .expect("completion evidence");
            assert_ne!(
                evidence, "none",
                "{label} a successful punch needs evidence"
            );
            for phase in ["discovery", "stun", "punch", "quic", "auth", "messages"] {
                let status = attempt["phases"][phase]["status"].as_str();
                if phase == "stun" {
                    // No STUN server is configured in this loopback run.
                    assert_eq!(status, Some("not_configured"), "{label} stun phase");
                } else {
                    assert_eq!(status, Some("succeeded"), "{label} phase {phase}");
                }
            }
            assert_eq!(attempt["messages"]["sent"].as_u64(), Some(3));
            assert_eq!(attempt["messages"]["received"].as_u64(), Some(3));
            assert_eq!(attempt["messages"]["rtt_samples"].as_u64(), Some(3));
        }

        let summary = events
            .iter()
            .find(|e| e["event"] == "summary")
            .expect("summary event");
        assert_eq!(summary["network_class"], "lan");
        assert_eq!(summary["attempts"].as_u64(), Some(attempts as u64));
        assert_eq!(summary["successes"].as_u64(), Some(attempts as u64));
        assert_eq!(summary["failures"].as_u64(), Some(0));
        assert_eq!(summary["success_rate"].as_f64(), Some(1.0));
        assert_eq!(summary["latency_samples"].as_u64(), Some(attempts as u64));
        assert!(summary["p50_total_ms"].is_u64());
        assert!(summary["p95_total_ms"].is_u64());
        assert_eq!(summary["percentiles_reliable"], attempts >= 5);

        assert!(
            !format!("{events:?}").contains("vecspear-demo-payload"),
            "{label} leaked message plaintext"
        );
        assert!(
            !format!("{events:?}").to_lowercase().contains("relay"),
            "{label} mentions relay"
        );
    }

    // Both sides of each attempt must agree on the exporter-derived id.
    let listen_ids = attempt_session_ids(&listen_events);
    let dial_ids = attempt_session_ids(&dial_events);
    assert_eq!(listen_ids.len(), attempts as usize);
    assert_eq!(listen_ids, dial_ids);

    let _ = std::fs::remove_dir_all(&dir);
}

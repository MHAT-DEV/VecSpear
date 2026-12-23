# Field-test tooling for two-device direct connectivity

Status: **proposal** (Phase 1 tooling). No physical-device, NAT or CGNAT result
is claimed by this document. It describes how to collect and aggregate such
results reproducibly.

Scope: direct-only two-peer probe (`examples/two-peers`). No relay, no
store-and-forward, no Phase 2 work.

## 1. Goal

Phase 1 needs real-device evidence for LAN, home NAT and CGNAT. The probe
already emits JSONL with typed failures and timings. Field runs additionally
need:

- self-describing run metadata (network class, device, OS, deadlines),
- machine-checkable aggregation with sample-size gating,
- the same workflow on Windows, Linux and macOS.

## 2. Probe CLI additions

Existing flags (`--role`, `--dir`, `--peer-ticket`, `--peer-ticket-stdin`,
`--bind`, `--advertise`, `--stun`, `--allow-loopback`, `--attempts`,
`--messages`, `--wait-secs`, `--json`, `--json-out`) are unchanged. New flags:

| Flag | Values / default | Meaning |
| --- | --- | --- |
| `--network-class` | `lan`, `home-nat`, `cgnat`, `other` (default `other`) | Field category recorded in every report. |
| `--device` | free text, optional | Device label, for example `Pixel 8` or `Laptop A`. No secrets. |
| `--os` | free text, defaults to the build OS (`windows`, `linux`, `macos`) | OS label. |
| `--punch-secs` | default `15` | Hole-punch deadline. |
| `--connect-secs` | default `10` | QUIC connect/accept deadline. |
| `--handshake-secs` | default `10` | VecSpear authentication deadline. |

`--wait-secs` now covers only the peer-ticket wait (file exchange or stdin).
Zero is rejected for the three deadline flags.

`--attempts > 1` still requires `--dir`, because a ticket is single-use and
must be re-exchanged per attempt. Two physical devices normally exchange
tickets by hand, so each invocation runs one attempt and the operator repeats
the invocation.

### 2.1 `start` event

```json
{"schema":"vecspear.netprobe/1","event":"start","ts_unix_ms":1766400000000,
 "role":"dial","mode":"stdin","network_class":"home-nat","device":"Laptop B",
 "os":"Windows 11","bind":"0.0.0.0:0","advertise":null,
 "stun_servers":["142.250.0.127:19302"],"attempts":1,"messages_per_attempt":3,
 "wait_secs":120,
 "deadlines_secs":{"ticket_wait":120,"punch":15,"connect":10,"handshake":10,
                   "stun_per_server":3}}
```

### 2.2 `ticket` event

Adds `own_candidates`, the validated candidates this device put in its own
ticket (same `kind` / `addr` / `priority` shape as `peer_candidates`):

```json
{"schema":"vecspear.netprobe/1","event":"ticket","role":"dial","attempt":0,
 "device_id":"…","local_addr":"192.168.1.23:51234",
 "own_candidates":[{"kind":"host","addr":"192.168.1.23:51234","priority":200},
                   {"kind":"server_reflexive","addr":"203.0.113.7:51234","priority":100}],
 "ticket":"…"}
```

The ticket is public pairing metadata (device public key, candidates, nonce,
expiry). It contains no private key material.

### 2.3 `attempt` events

Every attempt now also carries `network_class`, and:

- success: `connection_status: "direct_established"`, `messages`, `punch`,
  `timings_ms`.
- failure before a session: `connection_status: "not_established"`,
  `stage` (`ticket` / `punch` / `quic` / `auth` / `other`), `failure_kind`,
  `failure`, and structured `punch` counters when the punch timed out.
- failure after a session was established (message exchange): same fields with
  `connection_status: "direct_established"`, `stage: "message"`, plus the
  session punch counters and timings.

`messages` summarizes the bidirectional exchange without payload text:

```json
"messages":{"sent":3,"received":3,"bytes_sent":135,"bytes_received":135,
            "rtt_samples":3,"p50_rtt_ms":1,"max_rtt_ms":2,"elapsed_ms":5}
```

Each `received` event also carries the per-message `rtt_ms`.

### 2.4 Privacy

- Payload text is never logged: only byte lengths and message ids.
- Private keys are never logged. Tickets and device ids are public metadata.
- Device/OS labels are operator-chosen; do not put personal data there.

## 3. Aggregation utility

Second binary: `aggregate` (`examples/two-peers/src/bin/aggregate.rs`).

```text
aggregate <file.jsonl>... [--json]
```

Behavior:

- Reads one or more JSONL files. Blank lines are ignored.
- Validates every record: JSON object, `schema == "vecspear.netprobe/1"`,
  string `event`; `attempt` records need `outcome` of `success` or `failure`.
  Invalid records are counted as malformed per file and in total, never
  silently dropped.
- Groups attempts by `network_class` and `role`. Metadata comes from the
  attempt itself; if absent it falls back to the latest `start` event in the
  same file (`unspecified` / `unknown` if nothing is known). `start` events
  seed groups, so a run that produced no attempt is visible as `not_run`.
- `status`: `not_run` (zero attempts), `failed` (attempts > 0, successes = 0),
  `partial` (both success and failure), `succeeded` (all succeeded).
- Reports `attempts`, `successes`, `failures`, `failure_kinds`,
  `latency_samples` (successful attempts with `timings_ms.total` or
  `total_ms`) and `latency_missing`.
- Percentiles use nearest-rank over successful attempt totals. Gating:
  - P50 only with >= 5 samples,
  - P95 only with >= 20 samples,
  - P99 only with >= 100 samples.
  Below a gate the value is `null` and a `pNN_reason` field names the minimum
  and the current sample count.
- Exit code 0 for a clean report, 1 for an unreadable file or any malformed
  line (the report is still printed).

Example text output:

```text
files=2 events=74 malformed=0 unknown_events=0
[other/dial] status=succeeded attempts=5 successes=5 failures=0 samples=5 missing_latency=0 p50=38ms p95=n/a(need>=20) p99=n/a(need>=100) failures={} conclusion=yes warnings=[fewer than 10 attempts: a rate would be anecdotal; P95 gated: 5 success(es), need 20; P99 gated: 5 success(es), need 100] rate=1.000 ci95=[0.566,1.000] punch_ok=5 conn_ok=5 msg_ok=5 msg_incomplete=0 punch_only=0 os=[windows]
[other/listen] status=succeeded attempts=5 successes=5 failures=0 samples=5 missing_latency=0 p50=39ms p95=n/a(need>=20) p99=n/a(need>=100) failures={} conclusion=yes warnings=[fewer than 10 attempts: a rate would be anecdotal; P95 gated: 5 success(es), need 20; P99 gated: 5 success(es), need 100] rate=1.000 ci95=[0.566,1.000] punch_ok=5 conn_ok=5 msg_ok=5 msg_incomplete=0 punch_only=0 os=[windows]
```

`--json` emits `vecspear.netprobe.aggregate/1` with `files`, `totals`,
`percentile_gates` and `groups`. Each group has the fields above plus
`percentile_method`, the punch/connection/message counters, Wilson `ci95`
bounds, `files`, `devices` and `os`.

## 4. Reproducible runs

### 4.0 Build and prerequisites

Both devices: same source revision, Rust stable toolchain.

```text
cargo build --release -p vecspear-example-two-peers
```

Binaries: `target/release/two-peers` and `target/release/aggregate`
(`.exe` on Windows).

- Allow the binary through the OS firewall for the active network profile.
  Do not disable the firewall.
- Tickets expire after 10 minutes by default. Exchange them promptly.
- Always write JSONL: `--json-out <file>`. Add `--json` if you also want JSON
  on stdout; without it, stdout stays human-readable and the ticket is easy to
  copy.
- Use one attempt per invocation for manual exchange (`--attempts 1`, default).
  Repeat the invocation for more samples and use a new output file each time.

### 4.1 LAN, two devices (IPv4)

Windows PowerShell, device A (listener):

```powershell
.\target\release\two-peers.exe --role listen --bind 0.0.0.0:0 `
  --advertise <A_LAN_IP> --peer-ticket-stdin `
  --network-class lan --device "Laptop A" --os "Windows 11" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out runs\a-lan-01.jsonl
```

Device B (dialer), Windows PowerShell:

```powershell
.\target\release\two-peers.exe --role dial --bind 0.0.0.0:0 `
  --advertise <B_LAN_IP> --peer-ticket-stdin `
  --network-class lan --device "Laptop B" --os "Windows 11" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out runs\b-lan-01.jsonl
```

Linux or macOS, device A:

```bash
./target/release/two-peers --role listen --bind 0.0.0.0:0 \
  --advertise "$A_LAN_IP" --peer-ticket-stdin \
  --network-class lan --device device-a --os "$(uname -s)" \
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 \
  --json-out runs/a-lan-01.jsonl
```

Linux or macOS, device B:

```bash
./target/release/two-peers --role dial --bind 0.0.0.0:0 \
  --advertise "$B_LAN_IP" --peer-ticket-stdin \
  --network-class lan --device device-b --os "$(uname -s)" \
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 \
  --json-out runs/b-lan-01.jsonl
```

Procedure: start A, copy the `TICKET` line, start B, paste A's ticket into B,
paste B's ticket into A. Both sides punch simultaneously. Expected on success:
exit 0, `attempt.outcome=success`, `connection_status=direct_established`,
`local_addr`/`remote_addr` are the two LAN addresses, session ids match across
devices, probe/ack counters >= 1, `messages.sent == messages.received == 3`.

Repeat at least 10 times per network class with distinct file names. Each run
re-pairs because the UDP port changes.

IPv6 LAN variant: `--bind [::]:0 --advertise <IPv6 address>`. Global or
unique-local IPv6 only; link-local is rejected until scope ids are supported.

### 4.2 Home NAT, two independent NATs

Both devices on different networks, each behind its own router. Do not pass
`--advertise`: the STUN-observed address becomes the server-reflexive
candidate. Keep host candidates too; they may work on a shared LAN.

Windows PowerShell:

```powershell
.\target\release\two-peers.exe --role <dial|listen> --bind 0.0.0.0:0 `
  --stun stun.l.google.com:19302 --peer-ticket-stdin `
  --network-class home-nat --device "<label>" --os "<os>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out runs\<side>-home-nat-01.jsonl
```

Linux or macOS:

```bash
./target/release/two-peers --role <dial|listen> --bind 0.0.0.0:0 \
  --stun stun.l.google.com:19302 --peer-ticket-stdin \
  --network-class home-nat --device "<label>" --os "$(uname -s)" \
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 \
  --json-out runs/<side>-home-nat-01.jsonl
```

Exchange tickets as in 4.1. Record each side's router/NAT type (cone,
restricted, symmetric, double NAT) from router documentation or a STUN
diagnostic. Expected outcomes: success with direct addresses, or a typed
failure (`punch_timeout`, `quic_connect_timeout`, `auth_timeout`). A failure is
a valid documented result; there is no relay fallback.

### 4.3 CGNAT (mobile data)

One device on mobile data or phone hotspot, the other on Wi-Fi. Same command
as 4.2 with `--network-class cgnat`; record carrier, device and OS. CGNAT is
often symmetric, so `punch_timeout` is expected often. Report the success rate
with the sample size, never a bare percentage.

### 4.4 Aggregate

Linux/macOS (shell expands the glob):

```bash
./target/release/aggregate runs/*.jsonl
./target/release/aggregate runs/*.jsonl --json > runs/report.json
```

Windows PowerShell (native commands do not expand wildcards, pass full paths):

```powershell
.\target\release\aggregate.exe (Get-ChildItem runs\*.jsonl | ForEach-Object FullName)
.\target\release\aggregate.exe (Get-ChildItem runs\*.jsonl | ForEach-Object FullName) --json |
  Set-Content runs\report.json
```

Aggregate per network class (separate directories or explicit file lists) so a
LAN sample cannot inflate a CGNAT percentile. Keep the raw JSONL files with
the report.

## 5. Record per network class

- Date, device models/OS, network class, router/carrier, firewall profile.
- Attempts, successes, failure kinds, P50/P95/P99 (or the gate reason).
- Mapping-behavior label (`nat` event) per side: diagnostic only, not a
  reachability prediction.
- Raw JSONL files and the aggregation output (text and JSON).
- Anomalies: STUN failures, firewall prompts, retries, clock skew.

## 6. Limitations

- This is tooling. It produces no connectivity evidence by itself, and none of
  the two-device runs have been executed in this repository yet.
- Percentiles describe establishment time of successful attempts only. Failed
  attempts are reported separately as failure kinds.
- A network-class label is operator-supplied; the tool cannot verify it.
- Mapping behavior does not predict reachability.
- No relay, no fallback, no Phase 2 features.

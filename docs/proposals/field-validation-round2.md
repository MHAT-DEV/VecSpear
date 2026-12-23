# Field validation round 2: LAN, home NAT and CGNAT procedures

Status: **proposal** (Phase 1 validation readiness). This document records no
physical-device result. Every network-class row in it stays "not run" until the
raw JSONL exists.

Scope: direct-only two-peer probe (`examples/two-peers`). No relay, no
store-and-forward, no Phase 2 work. This document refines the procedures in
`docs/connectivity.md` section 9; it does not replace the evidence policy in
ADR 0013.

Round 2 changes:

- LAN procedures are spelled out for IPv4 and for global/ULA IPv6, with
  copy-paste commands for Windows PowerShell, Linux and macOS.
- Home NAT and CGNAT procedures say how to label the network, what the
  firewall should do, how to record router/carrier details, and what each
  failure kind means.
- `aggregate` now carries `conclusion_allowed` and explicit `warnings` per
  group (small sample, gated P95/P99, missing latency, few attempts).
- A report template ships as `examples/two-peers/field-report-template.md`.

## 1. Rules that apply to every run

- Direct-only. A typed failure is a valid result. Never write a success that
  did not happen, and never pool a LAN sample into a NAT or CGNAT rate.
- Label every run with `--network-class <lan|home-nat|cgnat|other>`,
  `--device <label>` and `--os <label>`. Labels are operator text: no personal
  data, no secrets.
- The network class is operator-supplied and not machine-verifiable. Record
  who classified it and what evidence they used (router page, carrier
  statement, traceroute hop).
- Write JSONL with `--json-out <file>`. Add `--json` only when JSON on stdout is
  also wanted; without it, stdout stays human-readable and the `TICKET` line is
  easy to copy.
- One attempt per invocation on two physical devices (`--peer-ticket-stdin`),
  because a ticket is single-use. Repeat the invocation with a new file name.
- Tickets expire after 10 minutes by default. Exchange them promptly, and
  check clock skew if a fresh ticket reports `ticket_expired`.
- Keep the source revision identifiable: this workspace is not a git
  repository. Record the date, artifact hash and `Cargo.lock` hash (or source
  archive hash) next to the results.
- Do not disable the firewall. Allow the probe binary for the profile in use,
  and record which profile was active.
- Raw JSONL contains public metadata (device ids, tickets, addresses). Review
  it before publishing; it never contains payload text or private keys.

Build once per device:

```powershell
cargo build --release -p vecspear-example-two-peers
```

The same command works in bash on Linux and macOS. Binaries are
`target/release/two-peers.exe` / `aggregate.exe` on Windows and
`target/release/two-peers` / `aggregate` elsewhere.

## 2. Two-device LAN

Both devices on the same subnet. This class exercises direct transit,
firewall and IPv6 handling, not NAT traversal.

### 2.1 IPv4

Find the address:

```powershell
# Windows PowerShell
Get-NetIPAddress -AddressFamily IPv4 |
  Where-Object { $_.PrefixOrigin -in 'Dhcp', 'Manual' -and $_.IPAddress -ne '127.0.0.1' } |
  Select-Object InterfaceAlias, IPAddress
```

```bash
# Linux
ip -4 addr show scope global
# macOS
ifconfig | grep 'inet ' | grep -v 127.0.0.1
```

Device A, listener (replace the placeholders; keep the backticks):

```powershell
.\target\release\two-peers.exe --role listen --bind 0.0.0.0:0 `
  --advertise <A_LAN_IP> --peer-ticket-stdin `
  --network-class lan --device "<A label>" --os "<A OS>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out a-lan-ipv4-01.jsonl
```

Device B, dialer:

```powershell
.\target\release\two-peers.exe --role dial --bind 0.0.0.0:0 `
  --advertise <B_LAN_IP> --peer-ticket-stdin `
  --network-class lan --device "<B label>" --os "<B OS>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out b-lan-ipv4-01.jsonl
```

Linux/macOS, set the four variables on each device first:

```bash
# device A: ROLE=listen, LAN_IP=<A_LAN_IP>; device B: ROLE=dial, LAN_IP=<B_LAN_IP>
ROLE=listen; LAN_IP=<A_LAN_IP>; LABEL="<A label>"; OS_LABEL="<A OS>"
./target/release/two-peers --role "$ROLE" --bind 0.0.0.0:0 \
  --advertise "$LAN_IP" --peer-ticket-stdin \
  --network-class lan --device "$LABEL" --os "$OS_LABEL" \
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 \
  --json-out "$ROLE-lan-ipv4-01.jsonl"
```

With `--peer-ticket-stdin`, each side prints `TICKET <text>` and waits. Paste
A's ticket into B, then B's ticket into A, each followed by Enter.

Expected on both sides: exit 0, `attempt.outcome=success`,
`connection_status=direct_established`, `local_addr`/`remote_addr` are the two
LAN socket addresses, matching `session_id`, punch probes/acks >= 1, and
`messages.sent == messages.received == 3`.

Inspect a file without dumping payload-free noise:

```powershell
Select-String -Path a-lan-ipv4-01.jsonl -Pattern '"event":"(attempt|summary|nat)"'
```

```bash
grep -E '"event":"(attempt|summary|nat)"' a-lan-ipv4-01.jsonl
```

Repeat at least 10 runs per class pair, with new file names and a fresh
pairing each time. Swap which device dials on half the runs so role bias
shows up.

### 2.2 IPv6 (global or ULA)

Find a non-link-local address:

```powershell
Get-NetIPAddress -AddressFamily IPv6 |
  Where-Object { $_.IPAddress -notmatch '^(fe80|::1)' } |
  Select-Object InterfaceAlias, IPAddress, PrefixOrigin
```

```bash
# Linux
ip -6 addr show scope global
# macOS
ifconfig | grep 'inet6 ' | grep -v 'fe80'
```

Use `--bind "[::]:0"` and `--advertise <IPv6 address>` (no brackets in the
address itself). Same command shape as 2.1:

```powershell
.\target\release\two-peers.exe --role listen --bind "[::]:0" `
  --advertise <A_ULA_OR_GLOBAL> --peer-ticket-stdin `
  --network-class lan --device "<A label>" --os "<A OS>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out a-lan-ipv6-01.jsonl
```

Linux/macOS, one block for either device:

```bash
ROLE=listen; IPV6=<A_ULA_OR_GLOBAL>; LABEL="<A label>"; OS_LABEL="<A OS>"
./target/release/two-peers --role "$ROLE" --bind "[::]:0" \
  --advertise "$IPV6" --peer-ticket-stdin \
  --network-class lan --device "$LABEL" --os "$OS_LABEL" \
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 \
  --json-out "$ROLE-lan-ipv6-01.jsonl"
```

Link-local (`fe80::/10`) is rejected on purpose: the ticket format carries no
scope id, so the peer cannot know which interface to use. A link-local run is a
tooling error, not a connectivity result. Both devices need an address from the
same global/ULA prefix, and the IPv6 firewall must allow UDP between them
(Windows Defender Firewall and `ip6tables`/`pf` both apply).

If one side has only link-local IPv6, record the IPv6 LAN row as **blocked:
no routable IPv6 address** and keep the IPv4 result separate.

## 3. Home NAT (two independent networks)

### 3.1 Setup

1. Two devices on different networks, each behind its own router (phone
   hotspot counts as a NAT, but use section 4 for mobile data).
2. Do **not** pass `--advertise`: the STUN-observed address is the
   server-reflexive candidate. Host candidates may still appear and help on a
   shared segment.
3. Configure at least two STUN servers, for example:

   ```text
   --stun stun.l.google.com:19302 --stun stun.cloudflare.com:3478
   ```

   Any reachable RFC 5389 STUN server is fine; record which ones you used.
   Each server has a 3 second timeout. A STUN failure appears as a
   `diagnostic` event and simply leaves that candidate out; the run does not
   abort. If *every* STUN server fails and no host candidate is usable, the
   attempt fails with `no_candidates`.
4. Firewall: allow the binary on the current profile on both devices. Windows
   usually prompts on first bind; answer for Private on a home LAN and for
   Private/Public on a hotspot, whichever network is actually in use. Allow
   inbound UDP for the binary. Do not disable the firewall. On the router, no
   port forwarding is needed for punching; do not add one, because a forwarded
   port would change the scenario.

Device A (listener):

```powershell
.\target\release\two-peers.exe --role listen --bind 0.0.0.0:0 `
  --stun stun.l.google.com:19302 --stun stun.cloudflare.com:3478 `
  --peer-ticket-stdin `
  --network-class home-nat --device "<A label>" --os "<A OS>" `
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 `
  --json-out a-home-nat-01.jsonl
```

Device B (dialer) is the same with `--role dial` and its own labels/file.
Linux/macOS equivalent:

```bash
ROLE=listen; LABEL="<A label>"; OS_LABEL="<A OS>"
./target/release/two-peers --role "$ROLE" --bind 0.0.0.0:0 \
  --stun stun.l.google.com:19302 --stun stun.cloudflare.com:3478 \
  --peer-ticket-stdin \
  --network-class home-nat --device "$LABEL" --os "$OS_LABEL" \
  --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 \
  --json-out "$ROLE-home-nat-01.jsonl"
```

### 3.2 What to record about the network

Per side, from the router status page or a named tool with version:

- Router make/model/firmware, and the WAN address type: public IPv4 or a
  private address (`10/8`, `172.16/12`, `192.168/16`) that indicates double
  NAT. If double NAT, record the upstream device too.
- NAT mapping/filtering classification (full-cone, restricted, port-restricted,
  symmetric) and how it was obtained. If you did not classify it, write
  `unknown`; do not guess from the `nat` event.
- Upstream link type (fiber, DSL, cable, LTE/5G modem) and the ISP.
- Firewall profile(s) active on the device, and any security suite beyond the
  OS firewall.
- The `nat` event `mapping_behavior` per side. It describes mapping allocation
  only; it is not a NAT type and not a reachability prediction.

### 3.3 Samples and outcomes

- At least 10 complete pairs per class combination; 20 before quoting a rate.
- Expected outcomes: `success` with direct addresses, or a typed failure. See
  section 5 for the meaning of each kind.
- Report per role. `aggregate` groups by `(network_class, role)` and now prints
  `conclusion=yes/no` plus `warnings=[...]`.
- A rate is `successes/attempts` with a Wilson 95% interval (section 6), never
  a bare percentage.
- Quote P50 only with >= 5 successes, P95 with >= 20, P99 with >= 100.

## 4. Mobile CGNAT

### 4.1 Label the network honestly

Use `--network-class cgnat` only with evidence:

```powershell
tracert -d -4 1.1.1.1     # Windows
```

```bash
traceroute -n -4 1.1.1.1  # Linux/macOS (macOS ships traceroute)
```

A hop in `100.64.0.0/10` (carrier-grade NAT range), or a carrier statement that
the APN is NATed, justifies the label. Without evidence use `other` and record
what you saw. A phone hotspot creates a second NAT for clients; say whether the
probe runs on the phone itself or on a client behind it.

### 4.2 Setup

- One device on mobile data (or hotspot), the other on Wi-Fi. Both use the
  section 3 command shape with `--network-class cgnat`.
- Keep the screen awake, disable battery saver for the probe, and allow the app
  on the mobile OS firewall if one exists.
- Record: carrier, APN, radio (LTE/5G), signal strength, device model, OS
  version, and whether the device is directly on the mobile interface or
  behind a hotspot.
- Expect symmetric mapping and endpoint-dependent filtering. `punch_timeout`
  is the common, valid result; do not treat it as a bug.

CGNAT rates are usually low. Ten attempts may all fail; that is a result with
`conclusion=no` and a documented failure distribution, not a failed test.

## 5. Failure kinds

`stage` groups the kind; the meaning below is what to write in the report.

| kind | stage | meaning / action |
| --- | --- | --- |
| `ticket_encode` | ticket | The local ticket could not be encoded. Setup bug; capture stderr. |
| `ticket_exchange` | ticket | The peer ticket was not received within `--wait-secs`, or the file exchange failed. Re-run; check the paste and the expiry. |
| `ticket_invalid` | ticket | The pasted ticket is malformed or corrupt. Copy the whole `TICKET` line. |
| `ticket_expired` | ticket | Ticket is older than its TTL or clocks differ. Generate a fresh ticket. |
| `config` | ticket | Missing or conflicting arguments. Fix the command. |
| `no_candidates` | punch | No usable candidate: STUN failed and no host address was allowed. Check `--bind`, `--advertise`, STUN reachability and the `diagnostic` events. |
| `punch_timeout` | punch | No acknowledgment before the punch deadline. Causes: symmetric mapping, endpoint-dependent filtering, firewall, wrong network. Document it; no relay fallback exists. |
| `punch_error` | punch | Socket/protocol error while punching. Capture the detail and the OS. |
| `quic_connect_timeout` | quic | Punch produced a path but the QUIC handshake did not finish in `--connect-secs`. Try a longer deadline once, then treat as a blocked path. |
| `quic_connection_error` | quic | QUIC rejected or lost the connection. Keep the full error text. |
| `transport_error` | quic | Other transport-level failure. Keep the full error text. |
| `auth_timeout` | auth | QUIC connected but VecSpear authentication did not finish in `--handshake-secs`. Check CPU load and clock. |
| `auth_error` | auth | Authentication failed. Keep logs; this is not a NAT result. |
| `peer_identity_mismatch` | auth | The reached endpoint did not prove the ticket's identity. Wrong ticket or a spoofed redirect. Security-relevant: keep the JSONL. |
| `session_error` | auth | Session-layer failure after connection. Keep logs. |
| `message_exchange` | message | Session established but the payload exchange failed. The connection result is still a success for traversal; report it separately. |
| `self_connection` | other | Both sides used the same device/ticket. Operator error. |
| `other` | other | Unclassified. Include the raw failure text. |

## 6. Aggregation and the Wilson interval

```powershell
# Windows PowerShell: native commands do not expand wildcards
.\target\release\aggregate.exe (Get-ChildItem runs\*.jsonl | ForEach-Object FullName)
.\target\release\aggregate.exe (Get-ChildItem runs\*.jsonl | ForEach-Object FullName) --json |
  Set-Content runs\report.json
```

```bash
# Linux/macOS
./target/release/aggregate runs/*.jsonl
./target/release/aggregate runs/*.jsonl --json > runs/report.json
```

Keep classes in separate directories or explicit file lists. Each group now
reports `status`, `conclusion_allowed` and `warnings`. `conclusion_allowed` is
false below 5 successes. Warnings also name each gated percentile, missing
latency and samples with fewer than 10 attempts. Malformed lines make the tool
exit 1 while still printing the report.

Wilson 95% interval for `k` successes in `n` attempts (`z = 1.96`,
`p = k/n`):

```text
center    = (p + z^2/(2n)) / (1 + z^2/n)
halfwidth = z/(1 + z^2/n) * sqrt(p(1-p)/n + z^2/(4n^2))
interval  = [center - halfwidth, center + halfwidth] clamped to [0, 1]
```

Report it as `k/n = rate (95% CI low..high)`. Example: 3/10 gives a much wider
interval than 30/100, which is why the sample size is never optional.

## 7. Report template

Copy `examples/two-peers/field-report-template.md` for each network class.
One report per class and date, with both roles, the aggregate text/JSON, the raw
JSONL file names, and an explicit **not measured** list.

## 8. What round 2 does not do

- It does not run any physical-device test and does not claim a NAT or CGNAT
  result.
- It does not start Phase 2.
- It does not add a relay, a discovery service or a dependency.
- IPv6 link-local remains unsupported until tickets can carry a scope id.

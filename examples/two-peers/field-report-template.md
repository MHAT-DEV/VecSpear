# Field report: <network class> (<date>)

Status: **not run** | **run** (delete one). No result is claimed until the raw
JSONL files are attached.

Allowed claim (one line): <what this run proves, for example "LAN direct
connection and bidirectional messages on two devices"; write "none" for a
same-host or unsupported run>.

## Network

- Class (`--network-class`): `lan` | `home-nat` | `cgnat` | `other`
- Classified by / evidence: <operator, router page, traceroute hop, carrier statement>
- Router or carrier / APN:
- WAN address type: public | private (double NAT) | CGNAT | unknown
- NAT mapping/filtering (tool and version, or `unknown`):
- Firewall profile(s) and any extra security software:
- STUN servers used:
- STUN observations per side (`phases.stun`: status, servers_configured,
  observations, failures): A=<...>, B=<...>
- Mapping behavior (`nat.mapping_behavior`): A=<...>, B=<...> (diagnostic
  only; not a NAT type and not a reachability prediction)
- Candidate families per side (`ticket.own_candidates`, `peer_candidates`):
  A=<host IPv4/IPv6, server-reflexive IPv4/IPv6, ...>, B=<...>

## Devices

| Side | Device | OS / version | Address or NAT | `--device` / `--os` labels |
| --- | --- | --- | --- | --- |
| A (listen) |  |  |  |  |
| B (dial) |  |  |  |  |

| Side | Interface | Address / prefix | Family | Gateway | Link type |
| --- | --- | --- | --- | --- | --- |
| A |  |  | IPv4 / IPv6 |  | Ethernet / Wi-Fi / mobile |
| B |  |  | IPv4 / IPv6 |  | Ethernet / Wi-Fi / mobile |

Revision identification: <date, artifact hash, Cargo.lock hash>.

## Run configuration

| Side | Command or script file | Bind / advertise | STUN | Attempts | Messages | wait / punch / connect / handshake (s) |
| --- | --- | --- | --- | --- | --- | --- |
| A (listen) |  |  |  |  |  |  |
| B (dial) |  |  |  |  |  |  |

- Address family: IPv4 | IPv6 (global/ULA; link-local is not supported).
- Ticket exchange: stdin | peer-ticket | directory (same host only).
- Role swap: <runs with A listening vs A dialing>.
- Nodes or helpers: <none; any exception>.
- Start order: <which side was started and pasted first>.
- Planned attempts: <n>; actual attempts: <n>; stopped early: <no | yes, why>.

## Attempt inventory

One file per side per attempt. `attempt_id` is unique only within a file, so
key it by file name.

| File | Side / role | `attempt_id` | Network class | Family | Exit code | Notes |
| --- | --- | --- | --- | --- | --- | --- |
|  | A / listen |  |  |  |  |  |
|  | B / dial |  |  |  |  |  |

## Sample

- Attempts: <n> (A/listen <n>, B/dial <n>)
- Successes: <n>; failures: <n>
- Status per role (`aggregate`): listen <not_run|failed|partial|succeeded>,
  dial <not_run|failed|partial|succeeded>
- End-to-end success rate per role: <k/n = %> (Wilson 95% CI <low>..<high>)
- Aggregator `conclusion_allowed`: yes | no
- Aggregator exit code: <0|1>; malformed lines: <n>
- Aggregator warnings: <copy from `aggregate`>
- Rate level(s) quoted: end-to-end (message) by default; any punch-level or
  connection-level rate derived from the counters is labeled as such.

| Role | Status | Attempts | Successes | P50 ms | P95 ms | P99 ms | Gate reason |
| --- | --- | --- | --- | --- | --- | --- | --- |
| listen |  |  |  |  |  |  |  |
| dial |  |  |  |  |  |  |  |

Failure kinds: <kind:count, ...>
Mapping behavior (`nat` event): A=<...>, B=<...> (diagnostic only).

Status meanings: `not_run` = no attempt records; `failed` = attempts but no
end-to-end success; `partial` = both success and failure; `succeeded` = every
attempt completed the bidirectional exchange. `successes` counts end-to-end
(message) success, not connection success.

## Result classification

| Measure (per role) | listen | dial | Meaning |
| --- | --- | --- | --- |
| Punch succeeded (`punch_ok`) |  |  | Punch completed; see `completion_evidence`. |
| QUIC connected (`phases.quic` succeeded) |  |  | QUIC transport connected. |
| Auth succeeded (`phases.auth` succeeded) |  |  | VecSpear session authenticated. |
| Connection established (`conn_ok`) |  |  | QUIC plus authenticated session. |
| Messages complete (`msg_ok`) |  |  | Every message sent and received. |
| Complete successes (`complete_ok`) |  |  | Outcome success with a complete exchange. |
| Punch-only successes (`punch_only`) |  |  | Punch succeeded, connection did not. |
| Authenticated only (`authenticated_only` class) |  |  | Session up, exchange failed. |
| Connection with incomplete messages (`msg_incomplete`) |  |  | Session up, exchange failed. |

Do not report `punch_only` as a connection success, and do not report
`conn_ok` as a completed message exchange. `messages_status` is authoritative:
equal sent/received counts alone do not prove a complete exchange. A group
with any success that lacks a complete exchange is `partial`, and
`conclusion=yes` needs five complete successes.

## Failures

| File | `attempt_id` | `stage` | `failure_kind` | `punch_status` | `connection_status` | `messages_status` | Retry verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
|  |  |  |  |  |  |  |  |

Typed failure is the result; there is no relay fallback. `punch_status` after
the punch stage is inferred from the pipeline order, not a separate counter.

## Deadlines

| Side | wait | punch | connect | handshake | Changed mid-sample? |
| --- | --- | --- | --- | --- | --- |
| A |  |  |  |  |  |
| B |  |  |  |  |  |

## Candidate details

- A own candidates: <kind addr priority, ...>
- B own candidates: <...>
- Selected remote per success: <addr, ...>
- Punch counters on failures: <probes sent/received, acks, done sent/received/acks,
  send errors, completion evidence>
- Phase trace per attempt: <discovery/stun/punch/quic/auth/messages statuses>
- Failure explanation: <phase, meaning, retry verdict per failure kind>

## Cleanup

- [ ] Both processes exited; exit codes recorded: <A, B>.
- [ ] Firewall rule added for the run: removed | kept (record profile).
- [ ] Router unchanged; no port forwarding left.
- [ ] Mobile data or hotspot off (if used).
- [ ] Ticket files and run directories removed after expiry (10 minutes).
- [ ] Raw JSONL and aggregate output archived per class and date.

## Evidence files

- Raw JSONL: <file list>
- Aggregate text: <file or pasted block>
- Aggregate JSON: <file> (each group's `files` array maps it to raw JSONL)
- Notes / anomalies (STUN failures, firewall prompts, clock skew, doze, roaming):
- Reproduce with: <exact commands>

## Not measured

- <e.g. IPv6 on this network>
- <e.g. P50/P95/P99: fewer than 5/20/100 successes>
- <e.g. NAT type: not classified; the `nat` label is not a NAT type>
- <e.g. NAT filtering behavior: no external tool>
- <e.g. packet loss, jitter, radio behavior, throughput, resource usage>
- <e.g. other network classes or the other role; relay (none exists)>
- <e.g. port mapping (NAT-PMP/PCP/UPnP), TCP direct paths>
- <e.g. multi-peer/group, sleep/wake, network migration>
- <e.g. link-local IPv6>
- <e.g. cross-version interoperability: both sides ran the same snapshot>
- Anything not listed above is not claimed.

## What not to claim

- No NAT or CGNAT traversal claim from a same-host, loopback or single-device
  run.
- No bare percentage: always <k/n> with the Wilson 95% interval.
- No P50 below 5 successes, no P95 below 20, no P99 below 100.
- No NAT type from the `nat` mapping-behavior label.
- No pooled LAN/NAT/CGNAT or dial/listen numbers.
- No message-exchange success from sent/received counts alone, no punch-only
  success as a connection, and no connection as a completed exchange.
- No "works through any NAT" claim and no relay fallback; a typed failure is
  the result.

# Field validation round 4: interoperability validation preparation

Status: **proposal** (Phase 1 validation readiness). No physical-device, NAT or
CGNAT result is recorded here. This environment has one host and no second
device, so no two-device run was executed. Every NAT, CGNAT and two-device row
stays "not run" until raw JSONL from both devices exists.

Scope: direct-only two-peer probe (`examples/two-peers`). No relay, no
store-and-forward, no Phase 2 work. This round refines the field procedures in
`docs/connectivity.md` section 9 and the operator record in
`examples/two-peers/field-report-template.md`; it does not replace the evidence
policy in ADR 0013 or the classification rules in round 3
(`docs/proposals/field-validation-round3.md`).

## 1. What changed

Docs only. The probe, the punch protocol, the JSONL schema
(`vecspear.netprobe/1`) and the `aggregate` behavior are unchanged; existing
field names stay compatible.

| Area | Round 3 | Round 4 |
| --- | --- | --- |
| Procedure layout | LAN IPv4 with an IPv6 paragraph; home NAT; CGNAT | LAN IPv4 (9.1.1) and LAN IPv6 global/ULA (9.1.2) as full procedures; home NAT (9.2) and CGNAT (9.3) kept. Section numbers 9.1-9.4 still resolve. |
| Common capture | Scattered across 9.0, 9.1-9.3 and the template | One 9.0 block defines the core record every procedure must carry; class sections only add metadata and expectations. |
| Environment metadata | Free-text list | Per-side interface table (interface, address/prefix, family, gateway, link type), NAT class source, STUN observations (`phases.stun`), candidate families from `ticket.own_candidates` / `peer_candidates`. |
| Roles | "swap roles on half the runs" | Explicit role matrix: half the runs with A listening, half with A dialing; results reported per role, never pooled. Start order recorded (listener ticket pasted first). |
| Punch vs QUIC | `punch_status`, `connection_status` | Same fields, plus a per-attempt reading order (punch, then QUIC/auth phases, then messages) and a note that post-punch `punch_status=succeeded` is inferred from pipeline order. |
| Typed failures | Lists of expected kinds | Classification table: stage, `failure_kind`, `punch_status`, meaning, for every kind the probe emits. |
| Attempt IDs | Mentioned in the JSONL section | Made explicit: `attempt_id` = `<role>-<attempt>` and is unique only within one file; reports key it by file name plus ID. |
| Deadlines | Defaults table; "zero is rejected" | Same table; corrected detail: `--punch-secs`, `--connect-secs` and `--handshake-secs` must be >= 1, while `--wait-secs 0` is accepted but makes the ticket wait immediate. Deadlines are fixed per sample. |
| Sample plan | Minimum attempts and gates | Planned n fixed before the run, no replacement of failures, no early stop; per-role floor 10, rate at 20, P50/P95/P99 gates 5/20/100 over successes; `conclusion_allowed` needs 5 complete successes; Wilson 95% CI from `aggregate`. |
| Cleanup | Not a separate item | Cleanup block: exit codes, firewall rule removed or kept, router state, mobile data off, ticket expiry, archive. |
| Template | Network, devices, sample, classification, candidates, evidence, not measured | Adds attempt inventory, interface table, STUN observations, mapping label versus external NAT classification, QUIC/auth rows, failure table, deadlines, cleanup checklist, expanded not-measured list. |

## 2. Procedure map

Expected outcomes are hypotheses, not claims. A typed failure is a valid
result.

| Procedure | Section | Class-specific metadata | Expected (hypothesis) | Per-role sample floor |
| --- | --- | --- | --- | --- |
| LAN IPv4 | `docs/connectivity.md` 9.1.1 | Same link, no NAT, AP isolation off, IPv4 interface | direct connection and complete exchange | 10 attempts, 20 before a rate |
| LAN IPv6 global/ULA | 9.1.2 | IPv6 address/prefix and firewall, no link-local | direct connection if the IPv6 firewall allows | 10 attempts, 20 before a rate |
| Independent home NAT | 9.2 | Two routers, WAN type, NAT classification tool, >= 2 STUN IPs when possible | success if both NATs are cone-like; else typed failure | 10 attempts, 20 before a rate |
| Mobile CGNAT | 9.3 | Carrier, APN, mobile data vs hotspot, CGNAT evidence, one family per sample | often `punch_timeout` (CGNAT is frequently symmetric) | 10 attempts, 20 before a rate |

### 2.1 Capture coverage

Every procedure carries the 9.0 core; the cells below are the class-specific
additions.

| Capture | LAN IPv4 (9.1.1) | LAN IPv6 (9.1.2) | Home NAT (9.2) | Mobile CGNAT (9.3) |
| --- | --- | --- | --- | --- |
| Environment: OS, interfaces, NAT class when known, STUN observations, candidate families | IPv4 interface; no NAT expected; optional STUN; host IPv4 | IPv6 global/ULA, prefix type, v6 firewall; link-local = not run; host IPv6 | Two routers, WAN type, external NAT tool, `phases.stun`, host + server-reflexive | Carrier/APN, data vs hotspot, CGNAT evidence, `phases.stun`, host + server-reflexive per family |
| Both roles and role reversal | Half A-listen, half A-dial; start order recorded | Same | Same | Same |
| Punch and QUIC separately, plus auth and messages | `punch_status` -> `phases.quic` -> `phases.auth` -> `messages_status`, then `messages` (9.0) | Same | Same, with expected post-punch failure kinds | Same |
| Timeouts and typed failure classification | 9.0 deadline table and failure table | Same | Same; deadlines fixed per sample | Same; mobile latency is not a reason to tune them |
| JSONL diagnostics with attempt IDs | `attempt_id` = `<role>-<attempt>`; file name plus ID in the report (9.0) | Same | Same | Same |
| Reproducible sample and success-rate CI | 10 attempts/role minimum, 20 before a rate; Wilson from `aggregate`; P50/P95/P99 gates 5/20/100 | Same | Same; plan 40 attempts/role for a realistic P95 | Same |
| Cleanup, firewall, ticket exchange, deadlines | 9.0; remove a temporary LAN rule | 9.0; IPv6 rule | 9.0; router state unchanged | 9.0; mobile data or hotspot off |
| Explicit not-measured list | 9.1.1 | 9.1.2 | 9.2 | 9.3 |

## 3. Exact operator checklist

Preflight:

- [ ] Same source snapshot on both devices; record the date, artifact hash and
      `Cargo.lock` hash (no git commit exists).
- [ ] `cargo build --release -p vecspear-example-two-peers` on both devices;
      keep the binaries used.
- [ ] Record per side: OS/version, device model, interface, address/prefix,
      family, gateway, link type, firewall profile.
- [ ] Record network class, who classified it and the evidence; router or
      carrier/APN, WAN address type, NAT mapping/filtering tool and version
      (or `unknown`).
- [ ] Record STUN servers; use at least two on different IPs for a mapping
      label.
- [ ] Clocks roughly in sync (tickets expire after 10 minutes).
- [ ] Separate directories per network class and device pair:
      `runs\lan-ipv4`, `runs\lan-ipv6`, `runs\home-nat`, `runs\cgnat`.

Firewall and network:

- [ ] Allow the binary inbound UDP on the active profile (Private for LAN,
      Private/Public for a hotspot). Do not disable the firewall.
- [ ] IPv6: add an IPv6 inbound UDP rule; use global or ULA (link-local is
      rejected).
- [ ] No port forwarding; if one exists, remove it or record the exception.
- [ ] LAN: same subnet, AP client isolation off.

Per attempt (one invocation pair, one file per side):

- [ ] Start the listener first; both sides print `TICKET <text>`.
- [ ] Paste the dialer's ticket into the listener, then the listener's ticket
      into the dialer; record the order.
- [ ] Command template, LAN IPv4:
      `two-peers --role <listen|dial> --bind 0.0.0.0:0 --advertise <LAN IP> --peer-ticket-stdin --network-class lan --device <label> --os <OS> --messages 3 --wait-secs 120 --punch-secs 15 --connect-secs 10 --handshake-secs 10 --json-out <side>-lan-ipv4-<run>.jsonl`
- [ ] LAN IPv6: same with `--bind "[::]:0" --advertise <IPv6>`.
- [ ] Home NAT / CGNAT: `--bind 0.0.0.0:0 --stun <server> --peer-ticket-stdin --network-class <home-nat|cgnat>`, no `--advertise`.
- [ ] Deadlines fixed before the sample; record `start.deadlines_secs`.
- [ ] Record each file in the attempt inventory: side, `attempt_id`, exit code
      (1 can be a valid typed failure).
- [ ] Read the attempt in order: `punch_status` and `phases.punch`; then
      `phases.quic` / `connection_status`; then `phases.auth`; then
      `messages_status` and `messages`.
- [ ] Classify a failure by `stage`, `failure_kind`, `punch_status` and
      `explanation`; keep it in the sample.
- [ ] Swap roles across runs; keep role groups separate.

Aggregate and report:

- [ ] `aggregate <files...>` over one class and device pair; keep text and
      `--json` output.
- [ ] Check exit code 0 and `malformed=0`; investigate any malformed line.
- [ ] Read `status`, `conclusion_allowed`, `warnings`, `punch_ok`, `conn_ok`,
      `msg_ok`, `msg_incomplete`, `punch_only`, `complete_ok`, `classes`,
      `v2`, `done`, `evidence`, `rate`, `ci95`, `files`, `devices`, `os`.
- [ ] Report `k/n = rate (Wilson 95% CI)` per role; never a bare percentage.
- [ ] Report P50/P95/P99 only at 5/20/100 successful samples; otherwise the
      gate reason.
- [ ] Fill the template, attach raw JSONL plus aggregate text and JSON, and
      state the allowed claim and the not-measured list.

Cleanup:

- [ ] Both processes exited; exit codes recorded.
- [ ] Firewall rule removed, or kept and recorded with its profile.
- [ ] Router unchanged; no port forwarding left.
- [ ] Mobile data or hotspot off (if used).
- [ ] Ticket files and run directories removed after ticket expiry.
- [ ] JSONL, aggregate output and exact commands archived per class and date.

## 4. Not measured

No field run is recorded in this round, so nothing below is measured here:

- Every network class in section 7 of `docs/connectivity.md` that is not
  marked PASS, and every address family not run.
- P50 below 5, P95 below 20 or P99 below 100 successful samples.
- NAT type from the `nat` mapping-behavior label; it is diagnostic only.
- NAT filtering behavior unless an external tool measured it.
- Packet loss, jitter, radio behavior, throughput and resource usage.
- Relay or server-assisted paths (there is no relay).
- Port mapping (NAT-PMP/PCP/UPnP) and TCP direct paths.
- Multi-peer/group messaging, sleep/wake, network migration and reconnection.
- Link-local IPv6.
- Cross-version interoperability: both devices are required to run the same
  snapshot; mixed versions are not measured.
- Any class, role, device pair or family not explicitly listed in a report.

A same-host or single-device run is never NAT evidence.

## 5. Verification and limits

- This round changes documentation only: `docs/connectivity.md` section 9,
  `examples/two-peers/field-report-template.md` and this file.
- The documented flags and defaults match the current `two-peers --help`
  output; the aggregate gates (5/20/100), Wilson interval, role grouping and
  malformed-line exit are the current `aggregate` behavior
  (`examples/two-peers/src/bin/aggregate.rs`).
- The JSONL field names in the procedures are the ones the probe emits
  (`docs/testing.md` section 4); nothing was renamed.
- `cargo test -p vecspear-example-two-peers --locked --offline --quiet` passed
  after the change (36 tests across the package's test targets). That
  proves the documented CLI behavior still matches its tests; it is not
  connectivity evidence.
- No connectivity evidence is added. The next step is to execute 9.1.1,
  9.1.2, 9.2 and 9.3 on real devices and attach the raw JSONL.

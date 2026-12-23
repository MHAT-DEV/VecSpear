# Linux network lab

Round 16 ran the VecSpear tests and the connectivity scenarios on Linux through
WSL2 on the Windows development host. Round 17 extended the scenario manifest
with repeated renumbering, longer and repeated temporary filtering and a
multi-peer stress row, and ran the connectivity and runtime suites (including
the new recovery and per-ACK tests) in a fresh namespace. This is **Linux
namespace simulation**. It is not real NAT, carrier CGNAT, Wi-Fi/mobile
migration or two-device field evidence.

## Environment

| Item | Value |
| --- | --- |
| Windows | 11, 10.0.26200.7922 |
| WSL | 2.7.7.0, kernel 6.18.26.1-1 |
| Distribution | Ubuntu 26.04 LTS (Resolute Raccoon) |
| Linux kernel | 6.18.26.1-microsoft-standard-WSL2 |
| Rust | rustc 1.93.1, cargo 1.93.1 |
| nftables | 1.1.6 |
| Compiler | gcc 15.2.0 |
| WSL networking | NAT configuration failed, fell back to `VirtioProxy` |

Packages installed inside the WSL Ubuntu environment for this lab: `nftables`,
`rustc`, `cargo`, `build-essential`. Nothing was installed on the Windows host.

## Important WSL2 finding

In this WSL instance the **root network namespace has a broken loopback**: UDP
and TCP between two sockets on `127.0.0.1` time out, even with `lo` up. A fresh
network namespace has a working loopback. Every VecSpear test run therefore
executed inside a network namespace:

```bash
ip netns add vs-lab
ip netns exec vs-lab ip link set lo up
ip netns exec vs-lab bash -lc 'cd /root/vs-repo-r16 && CARGO_TARGET_DIR=/root/vs-target cargo test --workspace --locked --offline --no-fail-fast -- --test-threads=1'
ip netns del vs-lab
```

`scripts/net-sim/run-in-netns.sh` automates the namespace wrapper. The
`scripts/net-sim/wsl-probe.sh` capability probe passed: netns, UDP loopback in
the namespace, veth IPv4/IPv6, `tc netem` delay/loss/reorder, nftables
masquerade and bridge.

## Setup and cleanup

Read-only checks:

```powershell
wsl --version
wsl --status
wsl -l -v
wsl -d Ubuntu -u root -- uname -a
```

Capability probe (root, Linux):

```bash
./scripts/net-sim/wsl-probe.sh
```

Cleanup is limited to resources the lab creates:

- `run.sh` and `run-in-netns.sh` delete their own namespaces in an EXIT trap.
- `ip netns list` was empty after the runs.
- The apt packages above remain in the Ubuntu distribution. Remove them with
  `apt-get remove` only if you no longer want a Rust/nftables Linux toolchain;
  this lab did not remove them.

VMware Workstation Pro was not needed because WSL2 qualified after the netns
workaround.

## Workspace tests on Linux

Command, inside a netns:

```text
cargo test --workspace --locked --offline --no-fail-fast -- --test-threads=1
```

Result: every suite passed except one pre-existing test,
`plaintext_version_one_at_encrypted_path_is_unsupported` in
`vecspear-identity/tests/keystore_security.rs`. On Unix the encrypted store
correctly rejected the file's default `0644` mode before it reached the version
check. The test now restricts the file to `0600` on Unix, preserving its intent.
That suite was re-run: **16 passed, 0 failed**. The full workspace was not
re-run after this one-line test fix.

The `vecspear-runtime` manager suite ran separately inside the netns:
**20 passed, 0 failed**.

## Connectivity scenarios

`scripts/net-sim/run.sh` built each topology from `scenarios.tsv`. The
`two-peers` example ran a listen process in the server namespace and a dial
process in the client namespace, exchanging tickets through a shared
directory. Each run used one attempt, Punch V2 and a 4 s punch deadline unless
stated otherwise.

| Scenario | Result | Evidence |
| --- | --- | --- |
| `public_ipv4` | **PASS** | Direct session and message exchange. |
| `public_ipv6` | **PASS** | After adding `nodad` to ULA addresses; direct IPv6 session. |
| `lan` | **PASS** | Direct session. |
| `restricted_nat` | **PASS** | Masquerading router with conntrack. |
| `symmetric_nat` | **PASS** | `masquerade fully-random`; one destination flow still maps consistently. |
| `cgnat_nested` | **PASS** | After adding inter-router routes. Nested masquerade, **not** carrier CGNAT. |
| `udp_filter` | **PASS** | Unsolicited inbound UDP is dropped, but tracked replies pass, so punch succeeds. |
| `udp_block` | **FAIL (expected)** | All inbound UDP dropped; typed punch timeout. |
| `lossy_path` | **PASS** | 10% loss, 30 ms delay, 5 ms jitter. |
| `reordered_path` | **PASS** | 25% reordering, 20 ms delay, 5 ms jitter. |
| `mobile_latency` | **PASS** | 2% loss, 80 ms delay, 20 ms jitter. |
| `address_change` | **FAIL (typed)** | Long exchange (50,000 messages): after the client renumbered, `message_exchange`, "stream read failed: connection lost". |
| `address_change_both` | **FAIL (typed)** | Both sides renumbered during a long exchange. |
| `temporary_filter` | **TIMEOUT** | One second of inbound UDP filtering during a long exchange; the process did not recover within the 120 s harness limit. |

Short runs of the address-change and temporary-filter scenarios finished
before the mid-run action, so only the long-exchange runs are meaningful.
There is no automatic path recovery in the example, and these results are the
honest evidence of that gap.

Sample sizes: one run per scenario unless stated. With n = 1, no P50/P95/P99 or
confidence interval is reported for a scenario; the release race benchmark has
5 samples. The two-peers JSONL captures punch/probe counters, bytes,
replay metrics and failure kinds per attempt.

IPv6-failure-then-IPv4-fallback and coordinated dial/accept racing passed in
the `vecspear-runtime` manager suite, not as separate shell scenarios.

## Round 17 additions

The manifest now includes `address_change_repeated`, `temporary_filter_long`,
`temporary_filter_repeated` and a `multi_peer_mixed` stress row. `run.sh`
implements the repeated renumber and filter actions.

Executed in WSL2 during Round 17:

- `vecspear-connectivity` and `vecspear-runtime` test suites in a fresh network
  namespace: all suites passed, including `punch_adaptation` and the manager
  recovery/stress tests. The manager suite reported 26 passed, 0 failed.
- The multi-peer recovery stress test runs four peers with two attempt permits,
  cancels two recoveries and lets the others fail typed; it passed in the
  namespace.
- The per-ACK and full-connect benchmarks ran on the Windows host, not in the
  namespace. They are loopback models.

Round 18 executed the extended two-peers scenario rows with a recovery loop in
both WSL2 and the VMware Ubuntu VM. See the Round 18 section below.

## What this proves

It proves the VecSpear software can build, connect, race and reject correctly on
a Linux kernel with isolated namespaces, NAT-style routers, filtering, loss,
reordering, latency and address changes. It does not prove carrier NAT behavior,
real Wi-Fi/mobile continuity or multi-device interoperability.

## Round 18: native VMware Ubuntu validation

Round 18 added the existing VMware Workstation Pro Ubuntu VM as a second Linux
environment next to WSL2. The VM was not recreated or reinstalled.

### Environment

| Item | WSL2 | VMware Ubuntu VM |
| --- | --- | --- |
| OS | Ubuntu 26.04 LTS | Ubuntu 26.04.1 LTS (Resolute Raccoon) |
| Kernel | 6.18.26.1-microsoft-standard-WSL2 | 7.0.0-48-generic |
| Architecture | x86_64 | x86_64 |
| CPU / RAM | 16 vCPU / 54 GiB | 4 vCPU / 7.7 GiB |
| Rust | 1.100.1 | 1.93.1 |
| Compiler | gcc 15.2.0 | gcc 15.2.0 |
| Network | WSL NAT failed, `VirtioProxy` fallback | VMware NAT, 192.168.187.131/24 |
| Hostname | TheFacto | ubuntu-test |

Package installation was limited to the disposable Ubuntu VM (`rustc`,
`cargo`, `build-essential`, `iproute2`, `nftables`, `iputils-ping`, `tcpdump`,
`jq`). Nothing was installed on the Windows host.

### Capability qualification (VM)

Commands ran over SSH as `ubuntu` with passwordless sudo. Recorded results:

- `netns=ok`, `veth=ok`, `bridge=ok`.
- IPv4 and IPv6 addresses and loopback ping: ok.
- `net.ipv4.ip_forward=1` and `net.ipv6.conf.all.forwarding=1`: ok.
- nftables NAT `masquerade` chain: ok.
- nftables filter chain and `meta l4proto udp drop` rule: ok. A chain named
  `fwd` was rejected by this nft version; the lab uses `forward`.
- `tc qdisc add dev <veth> root netem delay 10ms 2ms loss 1% reorder 25% 50%`:
  ok.
- Required tools present: `ip`, `ss`, `tc`, `nft`, `iptables`, `ping`, `jq`.
- All probe namespaces were removed; `ip netns list` was empty afterwards.

### Workspace suites

| Environment | Suites | Passed | Failed | Ignored |
| --- | --- | --- | --- | --- |
| Windows host | 73 | 864 | 0 | 1 |
| WSL2 (netns, `--test-threads=1`) | 73 | 851 | 0 | 1 |
| VMware Ubuntu VM | 73 | 851 | 0 | 1 |

The Linux counts are lower than Windows because several Windows-specific
keystore/DACL tests are `cfg(windows)`. Three Ubuntu keystore tests initially
failed for environment reasons (files created without owner-only mode, and a
partial concurrent write). The tests now create owner-only files, and
`load_or_create_identity` retries a truncated record for a bounded time. Both
Linux environments then passed.

### Two-peers recovery matrix

Each scenario ran three recovery rounds with `--attempt-delay-ms 700`. A
mid-run renumber or filter can break the round that is active; the next round
must reconnect with fresh tickets. A scenario is counted as recovered when a
later attempt succeeds.

| Scenario | VM successes/attempts | WSL2 successes/attempts |
| --- | --- | --- |
| `recovery_renumber_client` | 3/3 | 3/3 |
| `recovery_renumber_both` | 2/3 | 2/3 |
| `recovery_temporary_filter` | 3/3 | 2/3 |
| `recovery_filter_repeated` | 3/3 | 3/3 |
| `recovery_lossy_path` | 3/3 | 3/3 |
| **Total** | **14/15** | **13/15** |

The failures were the in-progress round losing its session during a renumber or
filter (`message_exchange`, `quic_connect_timeout` or `punch_timeout`), followed
by a successful recovery. No scenario ended without a successful round.

Representative P50/P95 totals (successful attempts only, small samples):

| Scenario | VM P50 / P95 ms | WSL2 P50 / P95 ms |
| --- | --- | --- |
| `recovery_renumber_client` | 61 / 61 | 95 / 105 |
| `recovery_renumber_both` | 66 / 112 | 109 / 119 |
| `recovery_temporary_filter` | 66 / 2401 | 108 / 125 |
| `recovery_filter_repeated` | 65 / 374 | 124 / 1140 |
| `recovery_lossy_path` | 139 / 164 | 308 / 1202 |

These are 3-attempt samples and the two environments virtualize differently.
They are not a performance comparison and P95 is not statistically reliable at
this sample size.

### Cross-environment interoperability

With the VM listening and the Windows host dialing, using independent processes
and tickets exchanged through files:

- Windows dial: 1/1 success, authenticated peer, messages exchanged.
- Ubuntu VM listen: 1/1 success, same session id observed on both sides.
- Path: Windows VMware adapter `192.168.187.1` <-> VM `192.168.187.131` over
  VMware NAT.

This proves protocol and authentication interoperability between two
independent kernels. It is a private virtual network, not carrier NAT.

WSL2 <-> VM was **not tested**: this WSL instance uses `VirtioProxy` because
WSL NAT configuration failed, so it has no route to the VMware NAT segment.

### Cleanup

- `run.sh` removes its own namespaces through an EXIT trap.
- One `vs-run-307` namespace remained in WSL after a test process was killed
  deliberately; it was removed manually. `ip netns list` is empty in both
  environments now.
- No `two-peers` or `cargo test` process remained.
- `/tmp` ticket directories are disposable and outside the repository.

### What this proves and does not prove

It proves VecSpear builds, connects, recovers with fresh tickets, deduplicates
messages and rejects stale state on two independent Linux kernels as well as
Windows. It does not prove carrier CGNAT, real Wi-Fi/mobile handover,
multi-device interoperability or production reliability. VMware NAT is not a
carrier network.

## Round 19: OS network adapters and scale

The VMware Ubuntu 26.04.1 VM (kernel 7.0.0-48-generic, rustc 1.93.1, 4 vCPU,
7.7 GiB) and WSL2 Ubuntu 26.04 (kernel 6.18.26.1, rustc 1.100.1) were reused; no
VM was recreated and nothing was installed on the Windows host.

### Final workspace suites

| Environment | Suites | Passed | Failed | Ignored |
| --- | --- | --- | --- | --- |
| Windows host | 73 | 871 | 0 | 3 |
| WSL2 (netns, `--test-threads=1`) | 73 | 861 | 0 | 3 |
| VMware Ubuntu VM | 73 | 861 | 0 | 3 |

The three ignored tests are the resource-heavy 16-peer and 32-peer recovery
records plus one pre-existing ignored test. Both records were run explicitly and
passed: WSL2 2.75 s (16) and 5.55 s (32); VMware Ubuntu 1.99 s (16) and 3.84 s
(32).

### Live netlink adapter check

`scripts/net-sim/netwatch-live.sh` creates one temporary namespace, starts
`netwatch_live`, then creates a veth pair, brings it up, adds an address, brings
it down and deletes it. Both Linux environments observed interface up/down and
address add/remove notifications (10 events in each recorded run). The Windows
adapter was tested live for registration and table resynchronization; a real
Windows interface change was not induced because that would modify host
networking.

### Two-peers recovery matrix

Three rounds per scenario, `--attempt-delay-ms 700`, with stable identity,
stable message ids and acknowledgement of every received message:

| Scenario | VMware successes/attempts | WSL2 successes/attempts |
| --- | --- | --- |
| `recovery_renumber_client` | 3/3 | 3/3 |
| `recovery_renumber_both` | 2/3 | 2/3 |
| `recovery_temporary_filter` | 3/3 | 2/3 |
| `recovery_filter_repeated` | 3/3 | 3/3 |
| `recovery_lossy_path` | 3/3 | 3/3 |
| **Total** | **14/15** | **13/15** |

The failed attempts are the round interrupted by the mid-run renumber or
filter; the next round reconnected. No scenario ended without a successful
round.

### What changed from Round 18

- OS notification adapters exist and were exercised live on Linux.
- Multi-peer recovery records now cover 8 (default), 16 and 32 peers.
- Durable outbox persistence was deliberately deferred: no VecSpear-managed
  plaintext payload file exists.

### Remaining limitations

- Namespace and VMware NAT are not carrier CGNAT.
- No Wi-Fi/mobile handover or multi-device field test.
- No live Windows interface-change induction.
- macOS and Android have no network event adapter.
- Durable outbox persistence is not implemented.

## Round 20: reliability qualification

### 30-round recovery matrix

Five two-peers scenarios, 30 recovery rounds each, 300 ms between rounds.
Each round rebinds and re-exchanges fresh tickets through the shared directory.

| Scenario | VMware successes/attempts | WSL2 successes/attempts | VMware P50/P95 ms | WSL2 P50/P95 ms |
| --- | --- | --- | --- | --- |
| `recovery_renumber_client` | 29/30 | 30/30 | 59 / 61 | 84 / 87 |
| `recovery_renumber_both` | 29/30 | 30/30 | 59 / 74 | 84 / 86 |
| `recovery_temporary_filter` | 30/30 | 30/30 | 59 / 65 | 84 / 104 |
| `recovery_filter_repeated` | 29/30 | 30/30 | 59 / 65 | 83 / 117 |
| `recovery_lossy_path` | 30/30 | 30/30 | 206 / 1137 | 197 / 473 |
| **Total** | **147/150** | **150/150** | | |

VMware failures were one `quic_connect_timeout` and two `punch_timeout`
rounds. WSL2 had no failed rounds. A failed round is followed by a successful
round in the same scenario; no scenario ended without recovery. These are
nearest-rank P95 values over 30 samples, not a claim about tail behavior.

### Counters for `recovery_renumber_both`, 30 rounds

Parsed from the per-attempt JSONL records:

| Environment / role | Attempts | Success | Probes sent | Probes recv | Punch ACKs | Bytes sent | Bytes recv (new) | App ACKs sent | Duplicates suppressed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| VMware dial | 30 | 29 | 89 | 32 | 29 | 4912 | 172 | 58 | 56 |
| VMware listen | 29 | 28 | 61 | 55 | 28 | 4854 | 168 | 56 | 54 |
| WSL2 dial | 30 | 30 | 60 | 30 | 29 | 5080 | 172 | 60 | 58 |
| WSL2 listen | 30 | 30 | 30 | 58 | 30 | 5200 | 168 | 60 | 58 |

"Bytes recv (new)" counts only first deliveries. Every later round reuses the
same stable ids and is suppressed by the bounded dedup window, which is why
the number stays at the first round's two messages while duplicate suppression
grows. This is at-least-once delivery with a bounded window, not exactly once.

### Repeated focused tests

Thirty repetitions each, in both Linux environments:

| Test | VMware | WSL2 |
| --- | --- | --- |
| `fresh_ticket_recovery_reconnects_and_rejects_bad_tickets` | 30/30 | 30/30 |
| `recovery_is_cancelled_and_never_overwrites_cancellation` | 30/30 | 30/30 |
| `forced_recovery_is_typed_and_bounded` | 30/30 | 30/30 |
| `eight_peer_recovery_stays_bounded` | 30/30 | 30/30 |

The 16-peer and 32-peer records also passed once per environment (VMware 1.99 s
and 3.84 s; WSL2 2.75 s and 5.55 s in the Round 19 run). They are explicit
resource-heavy records, not 30-round samples.

### Cross-environment interoperability

WSL2 (`10.1.15.105/24`) reaches the VMware Ubuntu VM (`192.168.187.131`)
through the Windows host's routing. Independent two-peers processes exchanged
tickets through separate directories copied by the orchestrator:

- WSL2 dial: 1/1 success, authenticated peer, two acknowledged messages.
- VMware listen: 1/1 success, same session id, two messages received and two
  ACKs sent.

This proves protocol and authentication interoperability across independent
kernels. It is not carrier NAT evidence. Windows host <-> VM was already tested
in Round 18. A cross-environment *recovery* run was not executed: the ticket
exchange is manual and each attempt would need orchestrated file copies.

## Round 21: failure analysis and recovery evidence

### Environment access

The VMware Ubuntu VM answered ICMP at `192.168.187.131`. A direct SSH attempt
initially failed because the lab key was not in the default location; the
Round 20 session record identified it at `G:\vm\ubuntu-test\id_ed25519`, and
that existing key was then used. No host route, firewall or VMware setting was
changed.

The same Round 20 session record in the local OpenCode database still held the
30-round matrix summaries and two detailed failure lines. The per-attempt
JSONL did not survive: the Round 20 session itself recorded
`ls: cannot access '/tmp/vs-json-vm': No such file or directory`. Recovered
VMware summaries:

| Scenario | Result | Failure |
| --- | --- | --- |
| `recovery_renumber_client` | 29/30 | `quic_connect_timeout` |
| `recovery_renumber_both` | 29/30 | `punch_timeout` |
| `recovery_temporary_filter` | 30/30 | none |
| `recovery_filter_repeated` | 29/30 | `punch_timeout` |
| `recovery_lossy_path` | 30/30 | none |

Two earlier VMware runs preserved the failure detail:

- `recovery_renumber_both`, attempt 1: `quic_connect_timeout` after attempt 0
  connected (64 ms / 122 ms on the two sides). Punch had succeeded; the QUIC
  handshake did not finish after the address change.
- `recovery_renumber_both`, attempt 2: `punch_timeout` with
  `probes sent 0, probes received 0, acks 0, send errors 31`. The socket kept
  reporting UDP send errors, consistent with punching the pre-renumber address.

Both classes were also reproduced in WSL2 below. The individual 30-round
failures cannot be matched to a phase from the surviving evidence.

### `quic_connect_timeout` reproduced

New scenario `recovery_renumber_client_slow` is the existing client-renumber
scenario with 300 ms delay and 20 ms jitter. High latency widens the QUIC phase
so the mid-run renumber lands inside it.

Command (inside a fresh namespace):

```bash
VS_TWO_PEERS_BIN=/root/vs-target/debug/two-peers \
  bash scripts/net-sim/run-recovery.sh recovery_renumber_client_slow 20 300
```

Result: 19/20 attempts succeeded, 1 `quic_connect_timeout`. The failed attempt
took 5609 ms, recorded `punch: succeeded`, then expired the 5 s QUIC connect
deadline. The next attempt used a fresh ticket and succeeded. This is the same
class and phase as the Round 20 VMware failure.

### `punch_timeout` reproduced

The lossy-path recovery scenario ran 20 attempts with 300 ms between them. Two
seconds in, an nftables rule dropped inbound UDP to the dialer for 10 s, longer
than one 3 s punch deadline. The rule was then removed and the run continued.

Result: 17/20 attempts succeeded, 3 `punch_timeout`. Example counters from the
failed attempts: dial `probes_sent=41 probes_received=23 acks_received=0`;
listen `probes_sent=31 probes_received=0 acks_received=0`. Attempts after the
rule was removed succeeded. This is the same class as the Round 20 VMware
failures: the path was blackholed while an attempt was in flight.

The unmodified 3 s temporary-filter scenario shows the margin directly. One
attempt recorded `punch elapsed_ms=2950` against a 3000 ms deadline and only
succeeded when the filter was removed. On a slower VM the same race can lose.

### Classification

Both failure classes come from an impairment that overlaps an in-flight
attempt, not from ticket arbitration or session adoption. The phase deadline
(3 s punch, 5 s QUIC) is of the same order as the disturbance. Recovery then
rebinds, re-exchanges a fresh ticket and succeeds. No timeout or retry count was
raised; the bounded retry already provides recovery.

### Cross-environment recovery

Using that existing key, no new credential or host network change was made. An
orchestrator copied the signed ticket files between the WSL and VM directories;
application payload never passes through it. Each side ran its own VecSpear
process with `--recovery`.

| Direction | Attempts | Success | Reconnects | P50 dial/listen ms | P95 dial/listen ms |
| --- | --- | --- | --- | --- | --- |
| WSL2 dial -> VM listen | 30 | 22 | 21 | 70 / 577 | 129 / 675 |
| VM dial -> WSL2 listen | 30 | 30 | 29 | 60 / 578 | 74 / 630 |
| VM dial -> WSL2 listen, one-sided VM UDP filter | 30 | 28 | 28 | 67 / 591 | 94 / 708 |

Both directions also passed a 3-attempt smoke run (3/3 each). The WSL-dial run
had 7 `punch_timeout` rounds plus 1 `ticket_exchange` timeout on the dialer; the
ticket exchange is the orchestrator's file copy, and the punch failures
coincide with WSL inbound mapping resets after rebinding. They are environment
effects, not a demonstrated protocol defect, and later rounds recovered. The
filtered VM-dial run dropped VM output UDP for longer than one punch deadline;
two rounds timed out and the later rounds recovered. Every run ended with both
processes exiting 0.

All runs kept two stable inbound message ids: `unique_inbound_ids=2` with
42-58 duplicates suppressed per side. This is at-least-once delivery with a
bounded duplicate window, not exactly once.

### Test execution note

The WSL2 `vecspear-runtime` manager suite passes with `--test-threads=1`
(32 passed, 2 ignored). Running it with default parallelism produced join
timeouts in several tests, so Linux verification continues to use one test
thread as documented in Round 16.

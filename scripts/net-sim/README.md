# Network simulation foundation

This directory prepares reproducible Linux connectivity scenarios without
changing VecSpear's Direct-first architecture. Nothing here is a payload relay:
the namespaces only carry UDP probes and test traffic between the two peers.

## Honest status

- **Executed on Linux through WSL2** (Ubuntu 26.04, kernel 6.18.26.1) on
  2026-12-23. The Windows host itself is not the test platform. Full results are
  in `docs/linux-lab.md`.
- In this WSL instance the root namespace loopback was broken; every VecSpear
  test ran inside a fresh network namespace, where loopback works. Use
  `run-in-netns.sh` for that.
- The `two-peers` example connected through public IPv4, public IPv6, LAN,
  restricted NAT, symmetric-NAT-like masquerade, nested (CGNAT-like) NAT, UDP
  filtering, loss, reordering and high latency. `udp_block` failed with a typed
  punch timeout as expected. Address renumbering and one second of temporary
  filtering broke a long exchange; no recovery exists in that example.
  Round 17 added repeated renumbering, longer/repeated filtering and a
  multi-peer stress row, but did not execute them through `two-peers` because
  it still has no reconnect loop. The manager recovery stress ran in the WSL2
  namespace test suite instead.
- The portable half is `crates/vecspear-connectivity/tests/simulation_plan.rs`.
  It parses `scenarios.tsv` on every platform and checks the scenario schema,
  bounds and required inventory.
- A local namespace topology is an approximation. `symmetric_nat` uses
  nftables `masquerade fully-random`; `restricted_nat` is a masquerading router
  with conntrack. Neither is carrier CGNAT, and no result from these scenarios
  may be reported as real-world NAT traversal evidence.

## Requirements

Linux with root (or `CAP_NET_ADMIN`), `ip` (iproute2), `nft` (nftables), `tc`,
`awk` and Bash 4.4+. The scripts install nothing. `wsl-probe.sh` checks the
capabilities; `run-in-netns.sh` runs one command in a disposable namespace.

## Usage

```bash
# Check this Linux environment.
bash wsl-probe.sh

# Build and tear down one topology.
bash run.sh restricted_nat

# Run a command in a disposable network namespace.
CARGO_TARGET_DIR=/root/vs-target \
  bash run-in-netns.sh 'cargo test --workspace --locked --offline'

# Run a server in the server namespace and a client in the client namespace.
bash run.sh lossy_path \
  'cargo run -q -p vecspear-runtime --example path_migration' \
  'cargo run -q -p vecspear-runtime --example path_migration'
```

The scenario manifest has columns for family, NAT mode, loss, delay, jitter,
reordering, a mid-run action and a description. Commands receive `VS_SCENARIO`,
`VS_SERVER_IP`, `VS_SERVER_IPV6`, `VS_CLIENT_IP` and `VS_CLIENT_IPV6` in their
environment. The optional server command is started first and terminated when
the client command exits.

## Scenarios

`scenarios.tsv` is the single source of truth, shared by the shell runner and
the portable Rust test. It covers public IPv4, IPv6, LAN, restricted NAT,
symmetric NAT, nested NAT, UDP filtering, loss/latency, address change,
repeated renumbering, longer/repeated temporary filtering, multi-peer stress
and Round 18 recovery rows.

### Recovery rows

`recovery_*` rows run the two-peers example in `--recovery` mode: one stable
device identity and stable message ids across several attempts, with tickets
re-exchanged through a shared directory on every attempt. The mid-run action
renumbers one or both addresses, applies a temporary inbound UDP filter, or
leaves a lossy path. A shared ticket directory inside the two namespaces:

```bash
mkdir -p /tmp/vs-tickets
bash run.sh recovery_renumber_both \
  'target/debug/two-peers --role dial --dir /tmp/vs-tickets --attempts 4 --recovery --attempt-delay-ms 700 --messages 2 --punch-secs 3 --wait-secs 20' \
  'target/debug/two-peers --role listen --dir /tmp/vs-tickets --attempts 4 --recovery --attempt-delay-ms 700 --messages 2 --punch-secs 3 --wait-secs 20'
```

The row's action runs one second after the client starts, so the renumber or
filter lands between recovery rounds. These are namespace simulations, not
carrier or Wi-Fi/mobile evidence.

## Address plan

| Segment | IPv4 | IPv6 |
| --- | --- | --- |
| Client <-> router | 10.10.0.0/24 | fd00:a::/64 |
| Router <-> server (or second router) | 10.20.0.0/24 | fd00:b::/64 |
| Second router <-> server (nested NAT) | 10.30.0.0/24 | fd00:c::/64 |

# Network simulation foundation

This directory prepares reproducible Linux connectivity scenarios without
changing VecSpear's Direct-first architecture. Nothing here is a payload relay:
the namespaces only carry UDP probes and test traffic between the two peers.

## Honest status

- **Not executed on this development host.** The host is Windows; `run.sh`
  requires Linux network namespaces.
- Round 14 added no scenarios: the multi-peer manager and adaptive strategy are
  covered by portable Rust tests, and this matrix cannot exercise them without
  a Linux host. Round 15 likewise added no scenarios: racing and shared-endpoint
  evidence is portable or transport-level. The matrix remains **BLOCKED / NOT
  EXECUTED**.
- The portable half is `crates/vecspear-connectivity/tests/simulation_plan.rs`.
  It parses `scenarios.tsv` on every platform and checks the scenario schema,
  bounds and required inventory. It proves the plan is well-formed, not that a
  network behaves as described.
- A local namespace topology is an approximation. `symmetric_nat` uses
  nftables `masquerade fully-random`; `restricted_nat` is a masquerading router
  with conntrack. Neither is carrier CGNAT, and no result from these scenarios
  may be reported as real-world NAT traversal evidence.

## Requirements

Linux with root (or `CAP_NET_ADMIN`), `ip` (iproute2), `nft` (nftables), `tc`
and `awk`. The script installs nothing.

## Usage

```bash
# Build and tear down one topology.
bash run.sh restricted_nat

# Run a server in the server namespace and a client in the client namespace.
bash run.sh lossy_path \
  'cargo run -q -p vecspear-runtime --example path_migration' \
  'cargo run -q -p vecspear-runtime --example path_migration'
```

Commands receive `VS_SCENARIO`, `VS_SERVER_IP`, `VS_SERVER_IPV6`,
`VS_CLIENT_IP` and `VS_CLIENT_IPV6` in their environment. The optional server
command is started first and terminated when the client command exits.

## Scenarios

`scenarios.tsv` is the single source of truth, shared by the shell runner and
the portable Rust test. It covers public IPv4, IPv6, LAN, restricted NAT,
symmetric NAT, nested NAT, UDP filtering, loss/latency and address change.

## Address plan

| Segment | IPv4 | IPv6 |
| --- | --- | --- |
| Client <-> router | 10.10.0.0/24 | fd00:a::/64 |
| Router <-> server (or second router) | 10.20.0.0/24 | fd00:b::/64 |
| Second router <-> server (nested NAT) | 10.30.0.0/24 | fd00:c::/64 |

# Platform reliability: cross-OS audit, tests and procedures

Status: proposal and Phase 1 findings. This document changes no source code.

> Snapshot note (Lead, after integration): the lossy relay test was later made
> deterministic (one punch plus a responder, first probe always lost). The
> unilateral-punch stranding limitation described here remains open and is
> documented as a residual risk in `docs/connectivity.md` and `planned.md`.
Scope: Windows, Linux and macOS behavior of the direct-only path
(connectivity punch, QUIC transport, runtime session). NAT, CGNAT, relay and
physical-device results are out of scope and remain unverified.

## 1. Rules used for this document

- A platform statement is either marked **measured** (this host) or
  **expected** (documented OS behavior, not executed here).
- No success rate is reported without a sample size.
- Loopback results prove API and state-machine behavior. They do not prove
  NAT traversal, firewall traversal or cross-device behavior.
- The data plane stays direct. Nothing in this proposal introduces a relay.

## 2. Audit: where platform behavior enters

### 2.1 Conditional compilation

Measured on this revision: the workspace has no `#[cfg(target_os)]`,
`#[cfg(windows)]`, `#[cfg(unix)]` or `cfg_attr` platform branches. The only
conditional compilation is `#[cfg(test)]`.

Consequence: there is one code path on every OS. Platform differences are
absorbed at run time by the UDP stack, `std::io::ErrorKind`, address-family
rules and one Windows-specific numeric error check. Cross-OS risk therefore
lives in behavior, not in compilation.

### 2.2 Socket binding and address families

- Sockets are created with `tokio::net::UdpSocket::bind(SocketAddr)` and later
  handed to quinn as a `std::net::UdpSocket`. No socket options are set by
  VecSpear.
- Explicit loopback binds (`127.0.0.1:0`, `[::1]:0`) fix the address family.
  Tests use them, so dual-stack defaults cannot change the tested path.
- A wildcard bind (`0.0.0.0:0`, `[::]:0`) is treated as unspecified: the runtime
  omits the host candidate unless `advertise_ip` is set. A wildcard bind with no
  STUN server and no `advertise_ip` therefore returns `NoCandidates`.
- Dual-stack behavior for an IPv6 wildcard socket differs by OS and by sysctl
  (`IPV6_V6ONLY`). VecSpear does not depend on it, but any future use of
  `[::]:0` plus `advertise_ip` must be tested on each OS instead of assumed.
- IPv4-mapped IPv6 addresses are policed as the embedded IPv4 address
  (unspecified, multicast, broadcast, loopback policy).

### 2.3 IPv4 and IPv6 availability

- IPv4 loopback is treated as always available.
- IPv6 tests bind `::1` and skip with a printed reason when the bind fails.
  On this host IPv6 loopback is available and every IPv6 test passed.
- IPv6 link-local candidates are rejected because the ticket format carries no
  scope id. Only global or unique-local IPv6 can be advertised.
- A peer candidate of the other family is not fatal: a failed `send_to` is
  counted as a send error and the punch continues while any candidate is
  sendable. This is covered by a public-API test.

### 2.4 ICMP port unreachable and the Windows reset behavior

Sending a UDP datagram to a closed port commonly produces ICMP port
unreachable. The OS reports it on a later socket operation:

| OS | Typical socket result | `std::io::ErrorKind` | Punch handling |
| --- | --- | --- | --- |
| Windows | `WSAECONNRESET` (10054) on receive | `ConnectionReset` | transient, paced by `probe_interval` |
| Linux | `ECONNREFUSED` on receive | `ConnectionRefused` | transient, paced by `probe_interval` |
| macOS | expected `ECONNREFUSED` | expected `ConnectionRefused` | same code path; not executed here |

`punch` also treats `ConnectionAborted` as transient. A transient error never
ends the punch: the timed receive sleeps one probe interval and continues, so a
dead candidate cannot consume the whole round. Send-side errors are counted in
`send_errors`; the punch returns `PunchError::Io` only when no candidate is
sendable at all.

Because the error can surface on send or receive, and because it is consumed
once per socket, a punch with a single dead candidate may end as
`PunchError::TimedOut` or as `PunchError::Io`. Tests accept both typed
outcomes; they never accept success or a hang.

`discover_mapped_address` does not filter transient ICMP errors: it returns
`StunError::Io` for that STUN server. The runtime turns a STUN failure into a
diagnostic, so this is not fatal while another candidate exists.

### 2.5 Oversized datagrams

- Receive buffer in `punch` is 2048 bytes; a probe is 25 bytes; the STUN buffer
  is 1500 bytes.
- Windows reports `WSAEMSGSIZE` (10040) when a datagram is larger than the
  buffer. This is the only OS-specific numeric check in the codebase. It is
  discarded and the socket stays usable, in both the timed receive and the
  queued-datagram drain.
- Linux and macOS truncate the datagram to the buffer instead of returning an
  error. The punch parser rejects any packet whose length is not exactly 25,
  and the STUN parser rejects malformed attributes, so truncation is harmless.

### 2.6 Error kinds

| Source | Handling |
| --- | --- |
| `WouldBlock` in the drain loop | stop draining this round |
| `ConnectionReset`, `ConnectionAborted`, `ConnectionRefused` | transient; keep punching |
| Windows raw error 10040 | discard datagram; keep punching |
| Any other UDP error | `PunchError::Io` |
| Quinn errors | wrapped as `TransportError::Connect/Connection/...` |
| Session errors | wrapped as `NodeError::Session` or `NodeError::Transport` |

Error-kind matches are portable `std` kinds, not numeric codes, except for
10040. No `cfg` branch is needed.

### 2.6.1 Timeout behavior

| Layer | Bound | Composition |
| --- | --- | --- |
| `punch` | `PunchConfig::timeout` | one round and a bounded 64-datagram drain may run after the deadline; `probe_interval > timeout` is rejected |
| `QuicTransport::connect` | `connect_timeout` + `handshake_timeout` | QUIC establishment, then VecSpear auth |
| `QuicTransport::accept` | `connect_timeout` (+ `handshake_timeout` for an established connection) | accept loop has one deadline, but authentication has its own timer |
| `Node::connect` / `Node::accept` | punch + transport bounds | no single end-to-end deadline is imposed by the runtime |

Practical rule: callers that need one deadline must wrap the whole operation
in `tokio::time::timeout`. All three new test files prove that an outer
deadline cancels the operation and that punch's socket remains usable after
cancellation.

`punch`, `connect` and `accept` are plain futures with no detached worker that
owns the socket, so dropping the future is a safe cancellation. Quinn's
endpoint driver tasks live until the endpoint is closed or dropped.

### 2.7 Firewall and OS permissions

Loopback traffic is normally exempt from host firewalls. That makes loopback
tests unable to prove firewall behavior. Non-loopback inbound UDP may be
blocked or prompted:

- Windows: Defender Firewall prompt or profile-based block.
- macOS: application firewall plus the Local Network privacy permission
  (macOS 15 and later) for LAN traffic.
- Linux: nftables, ufw or firewalld rules, usually without a prompt.

Section 6 defines procedures. None were executed against a blocked interface in
this session.

### 2.8 Clock assumptions

Ticket expiry uses wall-clock Unix seconds. Punch and transport deadlines use
the monotonic Tokio clock. A wall-clock jump can expire tickets but cannot
extend a punch or handshake deadline. Sleep/wake behavior is Phase 6 and is not
tested here.

## 3. Tests added in this session

| File | Tests |
| --- | --- |
| `crates/vecspear-connectivity/tests/platform_udp.rs` | lossy/delaying relay with ticket-derived cookie; IPv4 punch; IPv6 punch with skip; cross-family candidate does not abort; punch deadline; outer cancellation leaves socket usable; closed port typed and bounded |
| `crates/vecspear-runtime/tests/reliability.rs` | IPv4 session; IPv6 session with skip; closed-port dial typed and bounded; peer close mid-exchange; peer error frame mid-exchange; four concurrent independent pairs; outer deadline cancels connect |
| `crates/vecspear-transport/tests/platform_transport.rs` | IPv4 session; IPv6 session with skip; endpoint disappearing mid-session; closed-port connect; accept deadline; outer deadline bounds connect |

The relay test derives the punch cookie with `Ticket::issue`/`verify` and
`punch_cookie`, then drops every third probe while delaying every datagram by
1-4 ms. Acknowledgements are never dropped: punch completes unilaterally, so
dropping an ack after the other side finished can strand this side by design
(see section 5). The loss pattern is deterministic and the test asserts
generous upper bounds only.

## 4. Recorded results

Environment: Windows 11 (10.0.26200), x86_64-pc-windows-msvc, Rust 1.99.1,
single host, IPv4 and IPv6 loopback available.

```text
cargo test -p vecspear-connectivity --test platform_udp
  7 passed; 0 failed

cargo test -p vecspear-runtime --test reliability
  7 passed; 0 failed

cargo test -p vecspear-transport --test platform_transport
  6 passed; 0 failed
```

Repeated runs to check flakiness:

```text
platform_udp        30 runs: 30 pass, 0 fail
reliability         10 runs: 10 pass, 0 fail
platform_transport  10 runs: 10 pass, 0 fail
```

Focused clippy (`-D warnings`) on each new test target: all three exit 0.

IPv6 was actually exercised on this host (no skip was printed). Linux and
macOS were not available; their rows above remain expected behavior, not
measurements.

## 5. Reliability finding: unilateral punch completion under bidirectional loss

Observed once during development with the first relay variant, which dropped
one in three datagrams in both directions:

```text
thread 'punch_survives_lossy_delaying_relay' panicked:
punch b: TimedOut { probes_sent: 162, probes_received: 3, acks_received: 0, send_errors: 0 }
```

Cause: the first valid ack completes that side's punch, and the completed side
stops answering probes. Under bidirectional loss the other side can then never
receive an ack and waits until its deadline. This is a property of unilateral
completion, not a NAT result. The existing unit test
`punch_survives_packet_loss_and_jitter` has the same structure; it passed 50
repeated runs here, so the failure is rare, but its both-sides-succeed
assertion is probabilistic.

The new integration test avoids the probabilistic outcome by dropping probes
only. This keeps the resilience check deterministic.

Possible follow-ups, requiring a source owner and a design decision:

1. Keep a short ack-only grace period after a side completes, before handing
   the socket to QUIC.
2. Or treat punch as complete only when the later QUIC handshake proves the
   path, and let the other side keep retrying meanwhile.
3. Or document explicitly that one-sided completion is allowed and that the
   peer may time out under asymmetric loss.

No source change is made in this proposal.

## 6. Firewall test procedures

These need two devices (or one device plus a second network namespace/VM) and
must use a non-loopback address. Loopback bypasses host firewalls. Do not
disable the firewall; add and remove scoped rules.

### 6.1 Windows

Run in an elevated PowerShell.

```powershell
Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction
$exe = (Resolve-Path .\target\release\two-peers.exe).Path

# Allow only this binary, UDP, private profile.
New-NetFirewallRule -DisplayName "VecSpear two-peers UDP" `
  -Direction Inbound -Program $exe -Protocol UDP `
  -Action Allow -Profile Private

# Run the LAN procedure from docs/connectivity.md section 9.1.

# Blocked variant: block rules win over allow rules.
New-NetFirewallRule -DisplayName "VecSpear two-peers UDP block" `
  -Direction Inbound -Program $exe -Protocol UDP `
  -Action Block -Profile Private
# Rerun; expect a typed punch/QUIC failure, never a relay fallback.

Remove-NetFirewallRule -DisplayName "VecSpear two-peers UDP"
Remove-NetFirewallRule -DisplayName "VecSpear two-peers UDP block"
```

### 6.2 Linux

Inspect before changing anything; remove only the rules you add.

```bash
sudo ufw status verbose
sudo nft list ruleset

# Temporary drop rule for the listening port (both families with inet).
sudo nft add table inet vecspear_test
sudo nft 'add chain inet vecspear_test input { type filter hook input priority 0; policy accept; }'
sudo nft add rule inet vecspear_test input udp dport <LISTEN_PORT> drop

# Rerun the probe; expect a typed punch/QUIC failure.
sudo nft delete table inet vecspear_test

# Or with ufw:
sudo ufw allow in proto udp from <PEER_IP> to any port <LISTEN_PORT>
sudo ufw delete allow in proto udp from <PEER_IP> to any port <LISTEN_PORT>
```

Useful observation commands: `ss -uapn`, `ip -br addr`, `journalctl -k` for
ICMP-related messages.

### 6.3 macOS

```bash
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate
APP="$(pwd)/target/release/two-peers"
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add "$APP"
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp "$APP"

# Blocked variant:
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --blockapp "$APP"
# Rerun; restore afterwards:
sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp "$APP"

# LAN permission (macOS 15+): System Settings > Privacy & Security >
# Local Network, enable the terminal or the app that launches two-peers.
```

### 6.4 What each firewall run records

- OS version, firewall product/profile, exact rule added.
- Attempts, successes, failure kinds, P50/P95 only with at least 5 samples.
- Whether the failure was a prompt, a silent drop, or an ICMP refusal.
- JSONL files from both roles.

## 7. Network-interface-change procedures

These are Phase 6 impairment checks. They verify that a lost interface produces
a typed outcome and no relay fallback, not that a connection survives.

### 7.1 Windows

```powershell
Get-NetAdapter
Get-NetIPAddress -AddressFamily IPv4
# While a session is running:
Disable-NetAdapter -Name "<ADAPTER>" -Confirm:$false
Enable-NetAdapter -Name "<ADAPTER>"
```

For Wi-Fi to mobile data, connect the machine to a phone hotspot between runs.
Record the adapter addresses before and after.

### 7.2 Linux

```bash
ip -br addr
nmcli device status
sudo nmcli connection down "<CONNECTION>"
sudo nmcli connection up "<CONNECTION>"
# Or, for an unmanaged interface:
sudo ip link set dev <IF> down
sudo ip link set dev <IF> up
```

### 7.3 macOS

```bash
networksetup -listallhardwareports
networksetup -setairportpower en0 off
networksetup -setairportpower en0 on
# Or:
sudo ifconfig en0 down
sudo ifconfig en0 up
scutil --nwi
```

### 7.4 Expected observations and record

Run a session, then change the interface while one side waits in `recv_frame`
inside an outer deadline. Record:

- Whether an in-flight message survives (it should not be assumed to).
- The exact typed error (`SessionError::Connection/Read`, `NodeError::Session`,
  punch timeout) and the elapsed time.
- Whether the process stays alive and whether a new pairing needs new tickets
  (UDP port and candidates change, so it normally does).
- Any relay wording or fallback: none is expected, and any occurrence is a
  defect.

Do not claim reconnection quality from one run. Interface changes are
environment-dependent and need repeats per OS and adapter class.

## 8. Proposed follow-ups

1. Add a CI matrix (`windows-latest`, `ubuntu-latest`, `macos-latest`) that runs
   the three new test targets. This is the only way to turn "expected" rows into
   measurements.
2. Add a dual-stack wildcard-bind test for `[::]:0` plus `advertise_ip`, per OS.
3. Decide the punch-completion question in section 5 before claiming strong
   loss resilience.
4. Execute the firewall and interface-change procedures on real devices and
   append the results here.
5. Keep NAT and CGNAT claims out of the documentation until two-device runs
   exist.

## 9. Limitations

- Linux and macOS were not executed; their rows are expectations.
- Loopback only. No NAT, CGNAT, firewall or interface-change result is claimed.
- One machine, one OS, one Rust toolchain.
- Test counts are not a security proof; see `docs/security-model.md`.

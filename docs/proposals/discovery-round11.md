# Peer Discovery and Peer Management (Round 11)

Status: implemented in `vecspear-connectivity` (`discovery` module).
Date: 2026-12-23. Author: Agent A.

## Scope

Discovery tells a node *where a device might be reachable*. It is deliberately
not authentication and never carries application data. The data plane stays a
direct QUIC path; there is no centralized discovery server.

## Architecture

### `DiscoveryRecord`

A bounded, cloneable metadata record:

| Field | Bound |
| --- | --- |
| `device_id: DeviceId` | must equal `DeviceId::from_public_key(key)` |
| `public_key: DevicePublicKey` | 32-byte Ed25519 key |
| `addresses: Vec<SocketAddr>` | 1..=`MAX_RECORD_ADDRESSES` (8), deduplicated |
| `service_name: Option<String>` | 1..=`MAX_SERVICE_NAME_LEN` (63) printable ASCII |
| `origin: DiscoveryOrigin` | `Manual`, `Mdns` or `Other` |
| `ttl: Duration` | 1..=`MAX_RECORD_TTL` (1 h) |

`DiscoveryRecord::from_parts` rejects a record whose `DeviceId` is not the
hash of its public key (`DiscoveryError::DeviceIdMismatch`). Addresses are
validated as dial candidates (port 0, unspecified, multicast, broadcast and
IPv6 link-local are rejected). Loopback is accepted only for `Manual` records,
where the user explicitly asked for a same-host target; a discovered record
can never point the client at a local service.

The record is serializable with `serde` and rejects unknown fields on the wire
(`#[serde(deny_unknown_fields)]`), so no extra data can ride along. Unit tests
prove that an appended `payload` field fails to deserialize and that a
zero TTL is rejected after deserialization.

### Untrusted-discovery rule

`DiscoveryRecord::verified()` always returns `false`. Discovery is a hint
engine: the peer is authenticated only by verifying its signed pairing ticket
(and the authenticated punch handshake) elsewhere. A record proves only that
some source *claims* a public key is at an address. mDNS TXT data is parsed for
exactly one key, `pk=<64 hex chars>`; every other TXT entry, including
`payload=...`, is ignored.

### `PeerDirectory`

Thread-safe (`Arc<Inner>` with `RwLock<BTreeMap<DeviceId, Entry>>` and a
`tokio::sync::broadcast` sender), cloneable and bounded:

- `new()` / `with_capacity(n)` (clamped to `1..=MAX_DIRECTORY_ENTRIES` = 128).
- `register_manual(record)` - manual entries never expire.
- `upsert_discovered(record, now)` - `expires_at = now + ttl`.
- `remove(&id)`, `get(&id)`, `list()` (ordered by device id), `len()`,
  `purge_expired(now)`.
- `subscribe() -> broadcast::Receiver<PeerEvent>` with `Added`, `Updated`,
  `Removed`, `Expired`.

Duplicate suppression is per `DeviceId`: one entry per device. Manual entries
are sticky and win: a discovered upsert for a manually registered device is
ignored (`UpsertOutcome::IgnoredManual`) and emits no event. Manual
registration replaces a discovered entry. Discovered sources replace each
other (latest announcement refreshes TTL). When the directory is full, new
devices are rejected (`DirectoryFull`), while updates and manual replacement of
an existing slot still succeed.

The event buffer is bounded (`EVENT_BUFFER` = 64 per subscriber). A slow
subscriber observes `RecvError::Lagged` / `TryRecvError::Lagged` and must
resynchronize with `list()`; the test suite covers that path.

### `DiscoverySource`

```rust
pub trait DiscoverySource: Send {
    fn name(&self) -> &'static str;
    fn drain(&mut self) -> Vec<DiscoveryRecord>;
}
```

`MemoryDiscoverySource` is the in-memory/test source, bounded by
`MAX_DIRECTORY_ENTRIES` (`push` fails with `SourceFull` when full).

### mDNS (feature `mdns`)

A dependency-free querier is implemented with tokio UDP only:

- query `_vecspear._udp.local` PTR from an ephemeral port with the
  unicast-response bit set, so no second socket has to bind port 5353;
- bounded DNS wire parser: 1500-byte packets, 256 records, 16 labels, 255-byte
  names, 32 compression-pointer jumps and strictly backwards pointers (no
  loops), 32 TXT entries;
- PTR -> SRV/TXT -> A/AAAA assembly into `DiscoveryRecord`s, TTL is the minimum
  of the contributing records and is clamped to `MAX_RECORD_TTL`; TTL 0
  (goodbye) and incomplete instances are skipped;
- `MdnsDiscoverySource::bind()` fills a bounded `mpsc` channel
  (`MAX_DIRECTORY_ENTRIES`), `drain()` is the trait implementation, and the
  background task is aborted on drop.

The `mdns` crate (3.0.0) itself remains **BLOCKED**: its source is cached but
the dependency tree is not available offline - `async-std 1.6.2`,
`async-stream 0.2`, `dns-parser 0.8`, `err-derive`, `net2`. No new dependency
was added; the feature uses only the already-declared tokio.

## Tests

`crates/vecspear-connectivity/tests/discovery.rs` (24 tests with `mdns`):

- record validation: key/device-id binding, address classes, loopback policy,
  TTL, service name, address dedupe, `verified() == false`, wire-form extra
  field rejection (unit test);
- duplicate suppression per device id;
- manual override, replacement and removal;
- TTL expiry and manual non-expiry;
- capacity limits and updates at capacity;
- event delivery for all four variants;
- broadcast lag and resync from `list()`;
- concurrent upserts and purges on a multi-thread runtime;
- `Send + Sync` assertions;
- memory source bounds and drain;
- mDNS parser: compressed names, non-`pk` TXT ignored, goodbye/incomplete
  skipped, loopback rejected, malformed packets rejected.

Live multicast/loopback mDNS traffic is **not** tested: it is
environment-dependent. No such test is claimed to run anywhere; only the
packet parser and query builder are covered.

## Verification (exact commands and results)

All run on Windows 11, Rust 1.99.1, offline:

```
cargo test -p vecspear-connectivity --locked --offline
  -> all suites pass: 77+19+2+36+7+18+8+9+8+10+27+15+18 unit/integration
     tests, 0 failed (1 ignored pre-existing)
cargo test -p vecspear-connectivity --locked --offline --features mdns --test discovery
  -> 24 passed; 0 failed
cargo clippy -p vecspear-connectivity --all-targets --locked --offline -- -D warnings
  -> clean
cargo clippy -p vecspear-connectivity --all-targets --locked --offline --features mdns -- -D warnings
  -> clean
cargo fmt --all -- --check
  -> discovery.rs and tests/discovery.rs formatted; only another agent's
     in-flight files remain unformatted:
     crates/vecspear-runtime/examples/manual_pairing.rs,
     crates/vecspear-runtime/examples/multi_session_process.rs,
     crates/vecspear-runtime/examples/reconnect_retry.rs
```

## Remaining risks

- mDNS is IPv4-only (group 224.0.0.251) and send-only multicast; unicast
  responses depend on responders honoring the QU bit.
- No live-network mDNS test, so socket behavior on real LANs is unverified.
- Expired entries stay visible until `purge_expired` is called; deployments
  need a periodic purge task.
- A lagged event subscriber can miss events and must resynchronize via
  `list()`.
- Discovered sources replace each other by recency, so a stale `Other` source
  can overwrite fresher `Mdns` metadata (both unverified; manual is sticky).
- Discovery records are hints only. A consumer that dials without verifying the
  peer's signed ticket would be trusting untrusted input.

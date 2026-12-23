# ADR 0038: OS network notifications behind a typed, bounded source

- Status: Accepted (Round 19)
- Date: 2026-12-23
- Related: ADR 0022 (path migration), ADR 0033 (typed recovery)

## Context

Round 18 added `NetworkEvent` and a manual source only. Automatic awareness
needs OS APIs: Windows IP Helper notifications and Linux netlink route
messages. Both are callback/event based, can overflow, can repeat, and live
outside the pure-Rust core.

## Decision

1. `NetworkEventSource` returns `Result<Option<NetworkEvent>, NetworkEventError>`
   and is `Send`. `NetworkEventError` keeps only a static context and an error
   kind, never an address or interface name.
2. Windows uses `NotifyIpInterfaceChange` and
   `NotifyUnicastIpAddressChange`. Callbacks only update a mutex-protected,
   bounded state; they never do I/O and never panic across FFI. Initial
   notifications seed state without emitting events. Drop cancels both
   notifications before releasing the callback context.
3. Linux uses one non-blocking `NETLINK_ROUTE` socket subscribed to link and
   IPv4/IPv6 address groups. Interface and address state is deduplicated.
   `ENOBUFS`, a local queue overflow or a netlink error sets a resync flag;
   polling then returns `LostEvents` until `resync` performs sequential
   `RTM_GETLINK`/`RTM_GETADDR` dumps and rebuilds the view.
4. Both adapters bound their queue (256 events). Overflow clears the queue and
   forces resynchronization rather than delivering a stale partial stream.
5. `Resynchronized` carries counts only. Counters carry counts only. Debug
   output for an adapter prints queue sizes and counters, not addresses.
6. `PathEventPump` maps source events onto `PathEvent` with the current local
   address, keeping signaling separate from the data plane.
7. Platforms without an adapter return `Unsupported`. They never silently
   report "no events" as if monitoring worked.
8. Unsafe FFI is denied crate-wide and allowed only inside the adapter modules,
   where each call documents its pointer/handle invariants.

## Consequences

- Linux resynchronization is explicit and testable; Windows notifications are
  reliable enough that resync rebuilds from OS tables.
- Tests are live on both current platforms plus synthetic Linux parse/dedup/
  overflow tests.
- A macOS or Android adapter still needs its own implementation and test.

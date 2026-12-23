# ADR 0041: macOS and Android network adapter readiness

- Status: Accepted (Round 20, documentation only)
- Date: 2026-12-23
- Related: ADR 0038 (OS network notifications)

## Context

Windows and Linux adapters exist. macOS and Android have no adapter, no target
toolchain in this workspace and no tested implementation. Round 20 reviews what
a future adapter must use without claiming support.

## Platform-neutral contract

An adapter must:

1. Implement `NetworkEventSource` with `Send`, returning
   `Result<Option<NetworkEvent>, NetworkEventError>`.
2. Push into a bounded queue (default 256) and deduplicate interface/address
   state. Overflow clears stale events and requires `resync`.
3. Emit only interface up/down, address added/removed, availability and
   degradation observations. No payload, no private IP in counters or Debug.
4. Own registration and cancellation in `open`/`Drop`; no callback may outlive
   the source, and no callback may do blocking I/O.
5. Populate `resync` from a native snapshot API when the platform provides one.
6. Return `Unsupported` when a required API or permission is absent.

## macOS

Native options:

- **Network framework `NWPathMonitor`**: path status (satisfied, unsatisfied,
  requires connection), interface types, expensive/constrained flags. Start on
  a `DispatchQueue`; cancel the monitor on drop. This is the best availability
  signal and needs no polling.
- **`getifaddrs`**: interface flags and addresses for the current snapshot and
  for resync; cheap but not an event source by itself.
- **SystemConfiguration dynamic store** (`SCDynamicStoreCreate` with
  `State:/Network/Global/IPv4` and interface keys): address/primary-interface
  changes. A sandboxed app may need the appropriate network-client entitlement,
  and key availability depends on the macOS version.

Lifecycle: dispatch callbacks are concurrent with the owner. The adapter must
use `Arc<Mutex<bounded state>>`, cancel before dropping the context, and never
block the dispatch queue. Recommended combination: `NWPathMonitor` for
availability plus `getifaddrs`/dynamic store for addresses. No conclusion about
which gives address-change semantics without an implementation and test.

## Android

Native options:

- **`ConnectivityManager.NetworkCallback`** (`registerDefaultNetworkCallback`
  or `registerNetworkCallback` with a `NetworkRequest`):
  `onAvailable`, `onLost`, `onCapabilitiesChanged`,
  `onLinkPropertiesChanged`. `LinkProperties` carries interface names and
  addresses.
- **`ACCESS_NETWORK_STATE`** permission is required.
- Callbacks run on a `Handler` thread or executor chosen at registration.
  `unregisterNetworkCallback` must run when the owning component stops; a
  callback after unregister is a platform bug the adapter must still tolerate
  by checking a closed flag.
- Android's network model is per-network, not one global path: the adapter must
  decide which network is "the" path or report multiple observations. That is
  an application policy question, not something the core can guess.

Lifecycle: registration is tied to a Context/lifecycle; JNI or a Kotlin
binding would own it. No Android target or SDK is installed here.

## Decision

- No macOS or Android adapter is implemented or claimed.
- Both would sit behind `NetworkEventSource`; the contract above is the
  required interface.
- No compile check is added because the targets and SDKs are unavailable.
  Interface design alone is not platform support.
- Existing `Unsupported` behavior stays.

## Consequences

Applications on macOS/Android keep supplying events manually until a
platform-specific implementation with runtime tests exists.

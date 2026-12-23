# VecSpear C ABI and SDK Boundary

Status: **foundation only**. The `vecspear-ffi` crate exports a small C ABI.
No Kotlin, C#, Swift, Python or other language SDK exists. No platform
secure-storage adapter is claimed by this crate. Rust remains the source of
truth for identity and protocol behavior.

Header: `crates/vecspear-ffi/include/vecspear.h`
Implementation: `crates/vecspear-ffi/src/lib.rs`

## 1. What exists today

| Symbol | Kind | Notes |
| --- | --- | --- |
| `vecspear_abi_version` | function | Packed ABI version. |
| `vecspear_status_name` | function | Static name for a status code. |
| `vecspear_last_error_message` | function | Owned copy of the thread's last error text. |
| `vecspear_string_free` | function | Frees an ABI-owned string exactly once. |
| `vecspear_device_id_from_public_key` | function | Creates an opaque device-id handle. |
| `vecspear_device_id_to_hex` | function | Owned lowercase hex identifier for a handle. |
| `vecspear_device_id_free` | function | Releases a device-id handle exactly once. |
| `VecSpearDeviceId` | opaque type | Public identity data only. |
| `VecSpearStatus` | `#[repr(C)]` enum | Stable integer status codes. |

Not present: event subscriptions, callbacks, cancellation tokens, async
operations, network calls, identity creation or persistence, signing, and any
private key access.

## 2. ABI versioning

`vecspear_abi_version()` returns a `uint32_t` packed as:

| Bits | Field |
| --- | --- |
| `16..=23` | major |
| `8..=15` | minor |
| `0..=7` | patch |
| all others | zero |

The header mirrors this in `VECSPEAR_ABI_VERSION_MAJOR`,
`VECSPEAR_ABI_VERSION_MINOR`, `VECSPEAR_ABI_VERSION_PATCH` and
`VECSPEAR_ABI_VERSION`. Current version: **0.1.0** (`0x000100`).

Policy:

- **Major**: incompatible change (removed or changed symbol, changed
  ownership rule, renumbered status).
- **Minor**: additive change (new function, new status appended, new opaque
  type).
- **Patch**: implementation fix with no ABI change.

Status discriminants and existing symbol names never change. A host should
compare the runtime value with the header value at startup and refuse a major
mismatch. The value `0` is reserved as the "internal panic" fallback and is
never a released version.

## 3. Error mapping

`VecSpearStatus` is `#[repr(C)]` with stable discriminants. `Ok` is `0`, so C
callers may treat the result as a boolean.

| Code | C name | Meaning |
| --- | --- | --- |
| 0 | `VECSPEAR_STATUS_OK` | Success. |
| 1 | `VECSPEAR_STATUS_NULL_POINTER` | A required pointer argument was null. |
| 2 | `VECSPEAR_STATUS_INVALID_LENGTH` | A length argument was invalid (public key must be 32 bytes). |
| 3 | `VECSPEAR_STATUS_INVALID_PUBLIC_KEY` | Bytes were not a valid Ed25519 public key. |
| 4 | `VECSPEAR_STATUS_PANIC` | An internal panic was caught at the boundary. |
| 5 | `VECSPEAR_STATUS_INTERNAL` | An internal invariant failed without panicking. |

Mapping from Rust sources:

- `IdParseError::InvalidPublicKey` becomes `InvalidPublicKey`.
- Null pointer checks become `NullPointer`; the out pointer is nulled before
  validation so a failed call never returns a stale handle or string.
- Length mismatch becomes `InvalidLength`.
- A panic caught by `catch_unwind` becomes `Panic`.
- Unreachable invariant failures (for example an interior NUL in hex output)
  become `Internal`.

`vecspear_status_name` accepts any `int32_t`; unknown values return
`"unknown status"`. The returned pointer is static and must not be freed.

### Last error message

On failure, the library stores diagnostic text in a **thread-local** slot.
`vecspear_last_error_message()` returns an independent heap copy of that text,
or null when the thread has no recorded error. The text is not a stable API:
use status codes for control flow. Free every non-null result exactly once
with `vecspear_string_free`. Because the copy is independent, the stored
message remains available for later calls on the same thread.

## 4. Ownership and memory safety

| Returned value | Owner | Release |
| --- | --- | --- |
| `VecSpearDeviceId *` from `vecspear_device_id_from_public_key` | Caller | `vecspear_device_id_free`, exactly once |
| `char *` from `vecspear_device_id_to_hex` | Caller | `vecspear_string_free`, exactly once |
| `char *` from `vecspear_last_error_message` | Caller | `vecspear_string_free`, exactly once |
| `const char *` from `vecspear_status_name` | Library (static) | Never free |
| `VecSpearStatus` | Value | Nothing to release |

Rules:

- Free functions accept null and treat it as a no-op.
- A freed handle or string is dangling. Using it again, or freeing it twice,
  is undefined behavior. The library cannot detect stale pointers, so the
  caller's ownership discipline is the only protection. Use one owner per
  value (RAII wrappers in the binding), not shared frees.
- The library never retains caller pointers after a call returns.
- Input buffers (`public_key`) are borrowed only for the duration of the call.
- No Rust reference, `String`, `Vec`, `Box`, trait object or other
  allocator-owned Rust type crosses the boundary by value.
- Private keys and seeds never cross the ABI. `VecSpearDeviceId` wraps a
  public `DeviceId` hash only.

## 5. Thread safety

- Last error messages are thread-local; one thread cannot read or free
  another thread's stored message. Copies are ordinary heap strings and may
  be used by whichever thread owns them.
- The library has no global mutable state and performs no locking.
- Handles are immutable, but the caller must synchronize: do not free a handle
  or string while another thread is still using it.
- Static status names are safe to use from any thread.

## 6. Panics and unwinding

Every entry point contains an unwind guard, so no panic crosses the ABI
boundary:

- Status-returning functions return `VecSpearStatus::Panic`.
- String-returning functions return null.
- Best-effort panic text is recorded in the thread-local last error slot.
- Free functions contain the unwind and leak on a caught panic rather than
  unwinding into C.

This requires the default `panic = "unwind"` build strategy. With
`panic = "abort"` containment is impossible and a panic aborts the process.
Allocation failure aborts and is not mapped to a status.

## 7. Callbacks and cancellation

This foundation defines no callbacks and no long-running calls, therefore no
cancellation API.

Future additions must preserve these rules:

- A callback must never unwind into the library or the host. Bindings wrap
  host callbacks and convert exceptions to a status or an error event.
- A handle must never be destroyed from inside its own callback. Destroy
  requests are deferred by the binding.
- Callback user data follows explicit ownership: registered once, released
  exactly once after unsubscribe completes.
- Cancellation is explicit, via a cancellation handle or token, never by
  destroying a running operation's handle. Shutdown is separate from
  cancellation and drains or rejects pending work deterministically.
- Event subscription handles are unsubscribed before they are freed.

None of these callback or cancellation functions exist today.

## 8. Language binding boundaries (design only, not implemented)

Rust stays the only implementation of protocol, identity and transport
behavior. Bindings marshal values over this C ABI.

### Kotlin/JNI

```
Kotlin API (AutoCloseable wrappers, coroutines)
        -> JNI bridge (generated or hand-written)
        -> C ABI (vecspear.h)
        -> Rust implementation
```

Design constraints: JNI holds handles in `long` fields wrapped by
`AutoCloseable` objects; `close()` calls the matching free exactly once; JNI
never exposes raw pointers to Kotlin; status codes map to typed Kotlin
exceptions with the last error text copied before another call; no JNI call is
made while holding a Kotlin monitor that a callback could re-enter. No JNI
code exists in this repository.

### C#/P/Invoke

```
C# API (SafeHandle, Task wrappers, CancellationToken)
        -> P/Invoke (DllImport or LibraryImport)
        -> C ABI (vecspear.h)
        -> Rust implementation
```

Design constraints: use `SafeHandle` subclasses so release happens exactly
once; map status codes to typed exceptions; copy last-error text immediately;
wrap blocking calls in `Task` only when a real async operation exists. No C#
code exists in this repository.

Swift is not designed here; no UniFFI or Swift binding is implemented or
claimed.

## 9. Secure storage boundary

Private keys stay below the identity storage abstraction in
`vecspear-identity` (`KeyStore` and `StorageKeyProvider`). The C ABI exposes
only public identity data, so an SDK cannot read a seed or signing key through
this surface.

| Provider | Platform | Status today |
| --- | --- | --- |
| Windows DPAPI (`WindowsDpapiKeyProvider`) | Windows | Implemented in `vecspear-identity`; **not exercised by `vecspear-ffi`** |
| macOS Keychain | macOS | **Blocked**: not implemented, no code or dependency |
| Linux Secret Service | Linux | **Blocked**: not implemented, no code or dependency |
| Android Keystore | Android | **Blocked**: not implemented, no code or dependency |

`vecspear-ffi` itself implements no storage provider and does not call or
exercise the DPAPI path. Any future SDK that persists identity must delegate to the
platform provider through the identity abstraction, and must never move key
material across the ABI.

## 10. Tests and gates

The FFI crate is verified with:

```
cargo test -p vecspear-ffi --locked --offline
cargo clippy -p vecspear-ffi --all-targets --locked --offline -- -D warnings
cargo fmt -p vecspear-ffi
cargo doc -p vecspear-ffi --no-deps --locked --offline   (RUSTDOCFLAGS=-D warnings)
```

Rust integration tests in `crates/vecspear-ffi/tests/abi.rs` call the extern
functions directly; no C compiler is required. They cover valid input, null
input, invalid length, invalid public key, the create/use/free ownership
pattern, null frees, status names, version packing and thread-local error
copies. Panic containment is covered by a unit test that runs a panicking
closure through the same unwind guard used by the entry points.

## 11. Non-goals

- This document does not claim that any SDK, binding or secure-storage
  provider beyond Windows DPAPI exists.
- It does not define protocol behavior or transport configuration.
- It does not promise ABI stability for diagnostics text.

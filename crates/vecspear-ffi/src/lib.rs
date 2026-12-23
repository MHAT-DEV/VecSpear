#![deny(unsafe_op_in_unsafe_fn)]
//! C ABI foundation for VecSpear language SDKs.
//!
//! This crate is the only place that may expose a C ABI. It marshals values;
//! it does not reimplement protocol, identity or transport behavior. Rust
//! remains the source of truth.
//!
//! # Status
//!
//! Foundation only. No Kotlin/JNI, C#/P/Invoke, Swift or other binding is
//! implemented or tested, and no platform secure-storage adapter is claimed.
//! The header lives at `include/vecspear.h` and the contract is described in
//! `docs/sdk-abi.md`.
//!
//! # Exported surface
//!
//! | Function | Purpose |
//! | --- | --- |
//! | [`vecspear_abi_version`] | Packed ABI version. |
//! | [`vecspear_status_name`] | Static name for a status code. |
//! | [`vecspear_last_error_message`] | Owned copy of this thread's last error text. |
//! | [`vecspear_string_free`] | Free an ABI-owned string exactly once. |
//! | [`vecspear_device_id_from_public_key`] | Create an opaque device-id handle. |
//! | [`vecspear_device_id_to_hex`] | Owned lowercase hex form of a handle. |
//! | [`vecspear_device_id_free`] | Release a device-id handle exactly once. |
//!
//! # Memory ownership
//!
//! - Strings returned by [`vecspear_last_error_message`] and
//!   [`vecspear_device_id_to_hex`] are allocated by the library. Ownership
//!   passes to the caller, who must free each string exactly once with
//!   [`vecspear_string_free`]. Null is accepted by the free function and is a
//!   no-op.
//! - [`vecspear_status_name`] returns a pointer to static data. Never free it.
//! - Device-id handles are created only by
//!   [`vecspear_device_id_from_public_key`] and released only by
//!   [`vecspear_device_id_free`], exactly once. Null is a no-op.
//! - No Rust reference, `String`, `Vec`, `Box`, trait object or other
//!   allocator-owned Rust type crosses the boundary by value. Only raw
//!   pointers, lengths and the `#[repr(C)]` status enum do.
//!
//! # Error handling
//!
//! Every fallible entry point returns [`VecSpearStatus`]. `Ok` is `0`, so a C
//! caller may test the result as a boolean. On failure, the thread-local last
//! error message is set; it is diagnostic text and not a stable API. Use the
//! status code for control flow.
//!
//! # Panics
//!
//! Every entry point catches unwinding with [`std::panic::catch_unwind`], so no
//! panic crosses the ABI boundary. A caught panic is reported as
//! [`VecSpearStatus::Panic`] (or a null string for the string-returning entry
//! point). Build the library with the default `panic = "unwind"` strategy;
//! with `panic = "abort"` containment is impossible and a panic aborts the
//! process. Allocation failure aborts and is not mapped to a status.
//!
//! # Thread safety
//!
//! The library keeps no global mutable state. Last error messages are
//! thread-local. Handles are immutable, but the library does no locking:
//! callers must not free a handle or string while another thread is using it.
//!
//! # Callbacks and cancellation
//!
//! This foundation has no callbacks and no long-running operations. Therefore
//! it has no cancellation API. Future additions must follow the rules in
//! `docs/sdk-abi.md`: callbacks never unwind, and a handle is never destroyed
//! from inside its own callback.
//!
//! # Secure storage
//!
//! Private keys and seeds never cross this ABI. The only identity data exposed
//! is a [`DeviceId`], which is a public hash of a public key. Platform secure
//! storage sits below the `vecspear-identity` storage abstraction; this crate
//! neither implements nor exercises it.

use std::cell::RefCell;
use std::ffi::{c_char, c_int, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

use vecspear_identity::{DeviceId, DevicePublicKey, PUBLIC_KEY_LEN};

/// Major component of the C ABI version.
pub const ABI_VERSION_MAJOR: u32 = 0;
/// Minor component of the C ABI version.
pub const ABI_VERSION_MINOR: u32 = 1;
/// Patch component of the C ABI version.
pub const ABI_VERSION_PATCH: u32 = 0;

const fn pack_version(major: u32, minor: u32, patch: u32) -> u32 {
    ((major & 0xff) << 16) | ((minor & 0xff) << 8) | (patch & 0xff)
}

/// Packed ABI version returned by [`vecspear_abi_version`].
///
/// Bits `16..=23` hold the major version, bits `8..=15` the minor version and
/// bits `0..=7` the patch version. All other bits are zero. For this release
/// the value is `0x000100` (0.1.0).
pub const ABI_VERSION: u32 = pack_version(ABI_VERSION_MAJOR, ABI_VERSION_MINOR, ABI_VERSION_PATCH);

/// Status code returned by every fallible C ABI entry point.
///
/// `Ok` is always `0`, so C callers may test the result as a boolean.
/// Discriminants are stable: existing variants are never renumbered or
/// removed. New variants are appended.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VecSpearStatus {
    /// The call succeeded.
    Ok = 0,
    /// A required pointer argument was null.
    NullPointer = 1,
    /// A length or size argument was invalid.
    InvalidLength = 2,
    /// Public key bytes were not a valid Ed25519 public key.
    InvalidPublicKey = 3,
    /// An internal panic was caught at the ABI boundary.
    Panic = 4,
    /// An internal invariant failed without panicking.
    Internal = 5,
}

impl VecSpearStatus {
    const ALL: [Self; 6] = [
        Self::Ok,
        Self::NullPointer,
        Self::InvalidLength,
        Self::InvalidPublicKey,
        Self::Panic,
        Self::Internal,
    ];

    fn name(self) -> &'static CStr {
        match self {
            Self::Ok => c"ok",
            Self::NullPointer => c"null pointer",
            Self::InvalidLength => c"invalid length",
            Self::InvalidPublicKey => c"invalid public key",
            Self::Panic => c"panic",
            Self::Internal => c"internal error",
        }
    }
}

thread_local! {
    /// Last error text recorded on this thread. The ABI hands out copies so a
    /// caller's free can never invalidate the stored message.
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

/// Record diagnostic text for the current thread without ever panicking.
fn set_last_error(message: &str) {
    let sanitized = message.replace('\0', " ");
    let Ok(text) = CString::new(sanitized) else {
        return;
    };
    let _ = LAST_ERROR.try_with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            *slot = Some(text);
        }
    });
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(text) = payload.downcast_ref::<&str>() {
        (*text).to_owned()
    } else if let Some(text) = payload.downcast_ref::<String>() {
        text.clone()
    } else {
        "non-string panic payload".to_owned()
    }
}

fn record_panic(payload: &(dyn std::any::Any + Send)) {
    set_last_error(&format!(
        "panic caught at the VecSpear ABI boundary: {}",
        panic_message(payload)
    ));
}

/// Run a status-returning entry point, containing any unwind.
fn guard_status<F>(body: F) -> VecSpearStatus
where
    F: FnOnce() -> VecSpearStatus,
{
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(status) => status,
        Err(payload) => {
            record_panic(payload.as_ref());
            VecSpearStatus::Panic
        }
    }
}

/// Run a string-returning entry point, containing any unwind.
fn guard_string<F>(body: F) -> *mut c_char
where
    F: FnOnce() -> *mut c_char,
{
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(text) => text,
        Err(payload) => {
            record_panic(payload.as_ref());
            ptr::null_mut()
        }
    }
}

/// Return the packed C ABI version.
///
/// Decode with [`ABI_VERSION_MAJOR`], [`ABI_VERSION_MINOR`] and
/// [`ABI_VERSION_PATCH`], or compare against the header's
/// `VECSPEAR_ABI_VERSION` macro. On an internal panic this returns `0`, which
/// no released ABI version uses.
#[no_mangle]
pub extern "C" fn vecspear_abi_version() -> u32 {
    catch_unwind(|| ABI_VERSION).unwrap_or(0)
}

/// Return the static name of a status code.
///
/// Unknown codes (including negative values) return `"unknown status"`. The
/// returned pointer refers to static, NUL-terminated data: it is valid for the
/// lifetime of the process and must never be freed.
#[no_mangle]
pub extern "C" fn vecspear_status_name(status: c_int) -> *const c_char {
    let name = catch_unwind(|| {
        VecSpearStatus::ALL
            .iter()
            .copied()
            .find(|candidate| *candidate as c_int == status)
            .map_or(c"unknown status", VecSpearStatus::name)
    })
    .unwrap_or(c"internal error");
    name.as_ptr()
}

/// Return an owned copy of this thread's last error message.
///
/// Returns null when no error has been recorded on this thread. The text is
/// UTF-8 without interior NUL bytes, is diagnostic only and may change between
/// releases. Each non-null result must be freed exactly once with
/// [`vecspear_string_free`]; the thread's stored message stays valid, so
/// calling this twice returns two independent copies.
#[no_mangle]
pub extern "C" fn vecspear_last_error_message() -> *mut c_char {
    guard_string(|| {
        LAST_ERROR.with(|slot| match slot.borrow().as_ref() {
            Some(message) => message.clone().into_raw(),
            None => ptr::null_mut(),
        })
    })
}

/// Free a string returned by this library.
///
/// Null is a no-op.
///
/// # Safety
///
/// `text` must be null, or a pointer returned by [`vecspear_last_error_message`]
/// or [`vecspear_device_id_to_hex`] that has not already been freed. Passing any
/// other pointer, or freeing the same pointer twice, is undefined behavior.
#[no_mangle]
pub unsafe extern "C" fn vecspear_string_free(text: *mut c_char) {
    if text.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the caller guarantees `text` came from this library's
        // `CString::into_raw` and has not been freed before.
        drop(unsafe { CString::from_raw(text) });
    }));
}

/// Opaque handle to a device identifier.
///
/// Created only by [`vecspear_device_id_from_public_key`] and released only by
/// [`vecspear_device_id_free`]. It contains public identity data only: a
/// [`DeviceId`] derived from a public key. No private key or seed can cross
/// this ABI. The C header declares it as an incomplete type.
pub struct VecSpearDeviceId {
    id: DeviceId,
}

/// Create a device-id handle from raw Ed25519 public key bytes.
///
/// On return `*out` is null on failure, or the new handle on success. Check the
/// returned status before using the handle.
///
/// # Safety
///
/// - `out` must be null or a valid, writable, properly aligned pointer to a
///   `*mut VecSpearDeviceId`.
/// - `public_key` must be null or point to `public_key_len` readable bytes that
///   stay valid for the duration of the call.
///
/// The library never retains either pointer.
#[no_mangle]
pub unsafe extern "C" fn vecspear_device_id_from_public_key(
    public_key: *const u8,
    public_key_len: usize,
    out: *mut *mut VecSpearDeviceId,
) -> VecSpearStatus {
    guard_status(|| {
        if out.is_null() {
            set_last_error("vecspear_device_id_from_public_key: out is null");
            return VecSpearStatus::NullPointer;
        }
        // SAFETY: `out` is non-null and the caller guarantees it is writable
        // and aligned for a `*mut VecSpearDeviceId`.
        unsafe { out.write(ptr::null_mut()) };

        if public_key.is_null() {
            set_last_error("vecspear_device_id_from_public_key: public_key is null");
            return VecSpearStatus::NullPointer;
        }
        if public_key_len != PUBLIC_KEY_LEN {
            set_last_error(&format!(
                "vecspear_device_id_from_public_key: expected {PUBLIC_KEY_LEN} public key bytes, got {public_key_len}"
            ));
            return VecSpearStatus::InvalidLength;
        }

        let mut bytes = [0u8; PUBLIC_KEY_LEN];
        // SAFETY: `public_key` is non-null and the caller guarantees
        // `public_key_len` (= PUBLIC_KEY_LEN) readable bytes.
        bytes.copy_from_slice(unsafe { std::slice::from_raw_parts(public_key, public_key_len) });
        let Ok(public_key) = DevicePublicKey::from_bytes(&bytes) else {
            set_last_error(
                "vecspear_device_id_from_public_key: public_key is not a valid Ed25519 public key",
            );
            return VecSpearStatus::InvalidPublicKey;
        };

        let handle = Box::into_raw(Box::new(VecSpearDeviceId {
            id: public_key.device_id(),
        }));
        // SAFETY: `out` is non-null and writable; the null value written above
        // is replaced with the owned handle.
        unsafe { out.write(handle) };
        VecSpearStatus::Ok
    })
}

/// Write the lowercase hexadecimal device identifier of `handle` to `*out`.
///
/// On return `*out` is null on failure, or an owned NUL-terminated string on
/// success. Free a non-null result exactly once with [`vecspear_string_free`].
///
/// # Safety
///
/// - `out` must be null or a valid, writable, properly aligned pointer to a
///   `*mut c_char`.
/// - `handle` must be null or a live handle returned by
///   [`vecspear_device_id_from_public_key`] that has not been freed.
///
/// The handle stays owned by the caller; this call does not consume it.
#[no_mangle]
pub unsafe extern "C" fn vecspear_device_id_to_hex(
    handle: *const VecSpearDeviceId,
    out: *mut *mut c_char,
) -> VecSpearStatus {
    guard_status(|| {
        if out.is_null() {
            set_last_error("vecspear_device_id_to_hex: out is null");
            return VecSpearStatus::NullPointer;
        }
        // SAFETY: `out` is non-null and the caller guarantees it is writable
        // and aligned for a `*mut c_char`.
        unsafe { out.write(ptr::null_mut()) };

        if handle.is_null() {
            set_last_error("vecspear_device_id_to_hex: handle is null");
            return VecSpearStatus::NullPointer;
        }

        // SAFETY: the caller guarantees `handle` is live and not freed; the
        // borrow ends before this call returns.
        let hex = unsafe { &(*handle).id }.to_hex();
        let Ok(text) = CString::new(hex) else {
            set_last_error("vecspear_device_id_to_hex: identifier hex contained an interior NUL");
            return VecSpearStatus::Internal;
        };
        // SAFETY: `out` is non-null and writable.
        unsafe { out.write(text.into_raw()) };
        VecSpearStatus::Ok
    })
}

/// Release a device-id handle.
///
/// Null is a no-op.
///
/// # Safety
///
/// `handle` must be null, or a handle returned by
/// [`vecspear_device_id_from_public_key`] that has not already been freed and
/// is not used by another thread. Freeing the same handle twice, or using it
/// after this call, is undefined behavior. There is no way for the library to
/// detect a stale pointer, so this rule is enforced by the caller's ownership
/// discipline.
#[no_mangle]
pub unsafe extern "C" fn vecspear_device_id_free(handle: *mut VecSpearDeviceId) {
    if handle.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: the caller guarantees `handle` came from `Box::into_raw` in
        // this library and has not been freed before.
        drop(unsafe { Box::from_raw(handle) });
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_is_contained_and_reported() {
        let status = guard_status(|| panic!("boom"));
        assert_eq!(status, VecSpearStatus::Panic);

        let message = vecspear_last_error_message();
        assert!(!message.is_null());
        // SAFETY: non-null pointer just returned by the ABI; it is freed once
        // below and not used afterwards.
        let text = unsafe { CStr::from_ptr(message) }
            .to_string_lossy()
            .into_owned();
        // SAFETY: pointer came from the ABI and is freed exactly once here.
        unsafe { vecspear_string_free(message) };

        assert!(text.contains("boom"), "unexpected message: {text}");
    }

    #[test]
    fn status_discriminants_are_stable() {
        assert_eq!(VecSpearStatus::Ok as c_int, 0);
        assert_eq!(VecSpearStatus::NullPointer as c_int, 1);
        assert_eq!(VecSpearStatus::InvalidLength as c_int, 2);
        assert_eq!(VecSpearStatus::InvalidPublicKey as c_int, 3);
        assert_eq!(VecSpearStatus::Panic as c_int, 4);
        assert_eq!(VecSpearStatus::Internal as c_int, 5);
    }
}

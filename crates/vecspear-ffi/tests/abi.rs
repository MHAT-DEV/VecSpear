//! Integration tests for the C ABI foundation.
//!
//! These tests call the exported `extern "C"` functions the same way a C
//! caller would. No C compiler is required.

use std::ffi::{c_char, CStr};
use std::ptr;

use vecspear_ffi::{
    vecspear_abi_version, vecspear_device_id_free, vecspear_device_id_from_public_key,
    vecspear_device_id_to_hex, vecspear_last_error_message, vecspear_status_name,
    vecspear_string_free, VecSpearDeviceId, VecSpearStatus, ABI_VERSION, ABI_VERSION_MAJOR,
    ABI_VERSION_MINOR, ABI_VERSION_PATCH,
};
use vecspear_identity::{DeviceId, DeviceKey, DevicePublicKey};

fn public_key_bytes() -> [u8; 32] {
    DeviceKey::generate().public_key().to_bytes()
}

fn status_name(code: i32) -> String {
    // SAFETY: vecspear_status_name always returns a static NUL-terminated
    // string, valid for the process lifetime.
    unsafe { CStr::from_ptr(vecspear_status_name(code)) }
        .to_str()
        .expect("status names are UTF-8")
        .to_owned()
}

/// Consume a string returned by the ABI and free it exactly once.
///
/// # Safety
///
/// `text` must be null or an owned string returned by the ABI that has not
/// been freed yet.
unsafe fn take_string(text: *mut c_char) -> String {
    assert!(!text.is_null(), "expected an owned string");
    // SAFETY: non-null pointer returned by the ABI; valid until freed below.
    let value = unsafe { CStr::from_ptr(text) }
        .to_str()
        .expect("ABI strings are UTF-8")
        .to_owned();
    // SAFETY: pointer came from the ABI and is freed exactly once here.
    unsafe { vecspear_string_free(text) };
    value
}

fn create_device_id(public_key: &[u8; 32]) -> *mut VecSpearDeviceId {
    let mut handle = ptr::null_mut();
    // SAFETY: `public_key` is a valid 32-byte array and `handle` is a valid
    // out pointer.
    let status = unsafe {
        vecspear_device_id_from_public_key(public_key.as_ptr(), public_key.len(), &mut handle)
    };
    assert_eq!(status, VecSpearStatus::Ok);
    assert!(!handle.is_null());
    handle
}

fn device_id_hex(handle: *const VecSpearDeviceId) -> String {
    let mut text = ptr::null_mut();
    // SAFETY: `handle` is live for this test and `text` is a valid out pointer.
    let status = unsafe { vecspear_device_id_to_hex(handle, &mut text) };
    assert_eq!(status, VecSpearStatus::Ok);
    // SAFETY: successful call returned an owned string.
    unsafe { take_string(text) }
}

#[test]
fn abi_version_is_packed() {
    let version = vecspear_abi_version();
    assert_eq!(version, ABI_VERSION);
    assert_eq!(version & 0xff, ABI_VERSION_PATCH);
    assert_eq!((version >> 8) & 0xff, ABI_VERSION_MINOR);
    assert_eq!((version >> 16) & 0xff, ABI_VERSION_MAJOR);
    assert_eq!(version >> 24, 0);
}

#[test]
fn status_names_are_stable() {
    assert_eq!(status_name(VecSpearStatus::Ok as i32), "ok");
    assert_eq!(
        status_name(VecSpearStatus::NullPointer as i32),
        "null pointer"
    );
    assert_eq!(
        status_name(VecSpearStatus::InvalidLength as i32),
        "invalid length"
    );
    assert_eq!(
        status_name(VecSpearStatus::InvalidPublicKey as i32),
        "invalid public key"
    );
    assert_eq!(status_name(VecSpearStatus::Panic as i32), "panic");
    assert_eq!(
        status_name(VecSpearStatus::Internal as i32),
        "internal error"
    );
}

#[test]
fn unknown_status_name_is_handled() {
    assert_eq!(status_name(9999), "unknown status");
    assert_eq!(status_name(-1), "unknown status");
}

#[test]
fn device_id_roundtrip_from_public_key() {
    let public_key = public_key_bytes();
    let handle = create_device_id(&public_key);
    let hex = device_id_hex(handle);
    assert_eq!(hex, DeviceId::from_public_key(&public_key).to_hex());
    assert_eq!(hex.len(), 64);
    // SAFETY: handle is live and freed exactly once here.
    unsafe { vecspear_device_id_free(handle) };
}

#[test]
fn null_public_key_is_rejected() {
    let mut handle = ptr::null_mut();
    // SAFETY: out pointer is valid; null public_key is the input under test.
    let status = unsafe { vecspear_device_id_from_public_key(ptr::null(), 32, &mut handle) };
    assert_eq!(status, VecSpearStatus::NullPointer);
    assert!(handle.is_null());
}

#[test]
fn null_out_pointer_is_rejected() {
    let public_key = public_key_bytes();
    // SAFETY: public_key is valid; null out pointer is the input under test.
    let status = unsafe {
        vecspear_device_id_from_public_key(public_key.as_ptr(), public_key.len(), ptr::null_mut())
    };
    assert_eq!(status, VecSpearStatus::NullPointer);
}

#[test]
fn invalid_length_is_rejected() {
    let public_key = public_key_bytes();
    let mut handle = ptr::null_mut();
    // SAFETY: public_key has 32 readable bytes; the passed length is smaller.
    let status =
        unsafe { vecspear_device_id_from_public_key(public_key.as_ptr(), 31, &mut handle) };
    assert_eq!(status, VecSpearStatus::InvalidLength);
    assert!(handle.is_null());
}

#[test]
fn invalid_public_key_is_rejected() {
    let invalid = (0u8..=255)
        .map(|byte| [byte; 32])
        .find(|bytes| DevicePublicKey::from_bytes(bytes).is_err())
        .expect("some byte pattern is not a valid Ed25519 point");
    let mut handle = ptr::null_mut();
    // SAFETY: `invalid` is a local 32-byte array and `handle` is a valid out
    // pointer.
    let status =
        unsafe { vecspear_device_id_from_public_key(invalid.as_ptr(), invalid.len(), &mut handle) };
    assert_eq!(status, VecSpearStatus::InvalidPublicKey);
    assert!(handle.is_null());
}

#[test]
fn to_hex_rejects_null_arguments() {
    let mut text = ptr::null_mut();
    // SAFETY: `text` is a valid out pointer; null handle is the input under
    // test.
    let status = unsafe { vecspear_device_id_to_hex(ptr::null(), &mut text) };
    assert_eq!(status, VecSpearStatus::NullPointer);
    assert!(text.is_null());

    let public_key = public_key_bytes();
    let handle = create_device_id(&public_key);
    // SAFETY: handle is live; null out pointer is the input under test.
    let status = unsafe { vecspear_device_id_to_hex(handle, ptr::null_mut()) };
    assert_eq!(status, VecSpearStatus::NullPointer);
    // SAFETY: handle is live and freed exactly once here.
    unsafe { vecspear_device_id_free(handle) };
}

#[test]
fn handle_lifecycle_is_owned() {
    for _ in 0..3 {
        let public_key = public_key_bytes();
        let handle = create_device_id(&public_key);
        let hex = device_id_hex(handle);
        assert_eq!(hex.len(), 64);
        // SAFETY: handle is live and freed exactly once here.
        unsafe { vecspear_device_id_free(handle) };
    }

    // Null releases are safe no-ops and may be repeated.
    // SAFETY: null is explicitly accepted.
    unsafe { vecspear_device_id_free(ptr::null_mut()) };
    // SAFETY: null is explicitly accepted.
    unsafe { vecspear_device_id_free(ptr::null_mut()) };
    // SAFETY: null is explicitly accepted.
    unsafe { vecspear_string_free(ptr::null_mut()) };
}

#[test]
fn last_error_is_thread_local_and_returns_independent_copies() {
    std::thread::spawn(|| {
        assert!(vecspear_last_error_message().is_null());

        let mut handle = ptr::null_mut();
        // SAFETY: out pointer is valid; null public_key triggers a typed error.
        let status = unsafe { vecspear_device_id_from_public_key(ptr::null(), 32, &mut handle) };
        assert_eq!(status, VecSpearStatus::NullPointer);

        let first = vecspear_last_error_message();
        assert!(!first.is_null());
        // SAFETY: owned string returned by the ABI.
        let first_text = unsafe { take_string(first) };
        assert!(first_text.contains("public_key"), "got: {first_text}");

        // The stored message survives the first free, so a second call yields
        // a second independent allocation.
        let second = vecspear_last_error_message();
        assert!(!second.is_null());
        // SAFETY: owned string returned by the ABI.
        let second_text = unsafe { take_string(second) };
        assert_eq!(first_text, second_text);
    })
    .join()
    .expect("thread-local error test panicked");
}

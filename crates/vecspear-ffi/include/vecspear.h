/*
 * vecspear.h - C ABI foundation for VecSpear language SDKs.
 *
 * Status: foundation only. No Kotlin/JNI, C#/P/Invoke, Swift or other binding
 * is implemented, and no platform secure-storage adapter is claimed. Rust
 * remains the source of truth.
 *
 * Ownership rules:
 *   - Strings returned by vecspear_last_error_message() and
 *     vecspear_device_id_to_hex() are allocated by the library. Free each
 *     non-null result exactly once with vecspear_string_free().
 *   - vecspear_status_name() returns static data. Never free it.
 *   - VecSpearDeviceId handles are created by
 *     vecspear_device_id_from_public_key() and released exactly once with
 *     vecspear_device_id_free(). Null is accepted by both free functions.
 *
 * No private key or seed crosses this ABI.
 */

#ifndef VECSPEAR_H
#define VECSPEAR_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * ABI version packing: major in bits 16..=23, minor in bits 8..=15, patch in
 * bits 0..=7. All other bits are zero. This header describes version 0.1.0
 * (0x000100).
 */
#define VECSPEAR_ABI_VERSION_MAJOR 0u
#define VECSPEAR_ABI_VERSION_MINOR 1u
#define VECSPEAR_ABI_VERSION_PATCH 0u
#define VECSPEAR_ABI_VERSION                                                  \
    ((uint32_t)(((VECSPEAR_ABI_VERSION_MAJOR & 0xffu) << 16) |                \
                ((VECSPEAR_ABI_VERSION_MINOR & 0xffu) << 8) |                 \
                (VECSPEAR_ABI_VERSION_PATCH & 0xffu)))

/* Returns the packed ABI version. Returns 0 only if an internal panic is
 * caught; no released ABI version packs to 0. */
uint32_t vecspear_abi_version(void);

/*
 * Status codes. VECSPEAR_STATUS_OK is 0, so the result may be tested as a
 * boolean. Discriminants are stable; new values are appended.
 */
typedef enum VecSpearStatus {
    VECSPEAR_STATUS_OK = 0,
    VECSPEAR_STATUS_NULL_POINTER = 1,
    VECSPEAR_STATUS_INVALID_LENGTH = 2,
    VECSPEAR_STATUS_INVALID_PUBLIC_KEY = 3,
    VECSPEAR_STATUS_PANIC = 4,
    VECSPEAR_STATUS_INTERNAL = 5
} VecSpearStatus;

/*
 * Returns the static name of a status code, or "unknown status" for an
 * unrecognized value. The result is valid for the process lifetime and must
 * NOT be freed.
 */
const char *vecspear_status_name(int32_t status);

/*
 * Returns an owned copy of the calling thread's last error message, or NULL
 * when no error has been recorded on this thread. The text is diagnostic only
 * and not a stable API. Free each non-null result exactly once with
 * vecspear_string_free(); the stored message survives, so repeated calls
 * return independent copies.
 */
char *vecspear_last_error_message(void);

/*
 * Frees a string returned by this library. NULL is a no-op. Passing any other
 * pointer, or freeing the same pointer twice, is undefined behavior.
 */
void vecspear_string_free(char *text);

/* Opaque device identifier handle. Contains public identity data only. */
typedef struct VecSpearDeviceId VecSpearDeviceId;

/*
 * Creates a device-id handle from 32 raw Ed25519 public key bytes.
 *
 * On return *out is NULL on failure, or the new handle on success. Check the
 * status before using the handle. `out` must be NULL or writable and aligned;
 * `public_key` must be NULL or point to `public_key_len` readable bytes.
 */
VecSpearStatus vecspear_device_id_from_public_key(const uint8_t *public_key,
                                                  size_t public_key_len,
                                                  VecSpearDeviceId **out);

/*
 * Writes the lowercase hexadecimal device identifier of `handle` to *out.
 *
 * On return *out is NULL on failure, or an owned NUL-terminated string on
 * success. Free a non-null result exactly once with vecspear_string_free().
 * `out` must be NULL or writable and aligned; `handle` must be NULL or a live
 * handle. The handle stays owned by the caller.
 */
VecSpearStatus vecspear_device_id_to_hex(const VecSpearDeviceId *handle,
                                         char **out);

/*
 * Releases a device-id handle. NULL is a no-op. Freeing the same handle twice,
 * or using it afterwards, is undefined behavior.
 */
void vecspear_device_id_free(VecSpearDeviceId *handle);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* VECSPEAR_H */

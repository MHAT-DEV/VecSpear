//! Windows DPAPI protection for storage keys.
//!
//! This module is the only place in `vecspear-identity` allowed to contain
//! `unsafe` code. It wraps `CryptProtectData`/`CryptUnprotectData` in a small
//! safe interface used by the key-store key provider. DPAPI ties the protected
//! blob to the current Windows user (and machine); a copied blob fails to
//! unprotect elsewhere, which is a fail-closed condition, never a reason to
//! regenerate an identity.
//!
//! Fixed application entropy domain-separates VecSpear blobs from other DPAPI
//! data of the same user.
//!
//! This module also owns the Windows file-permission hardening for key
//! material: an owner-only, protected DACL on every file the key stores
//! create, and a read-back check before such a file is trusted. The policy is
//! documented in `docs/proposals/storage-hardening-round10.md`.

use std::fs::File;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;

use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_SUCCESS, GENERIC_ALL, HANDLE, WIN32_ERROR,
};
use windows_sys::Win32::Security::Authorization::{
    GetSecurityInfo, SetEntriesInAclW, SetNamedSecurityInfoW, EXPLICIT_ACCESS_W, GRANT_ACCESS,
    NO_MULTIPLE_TRUSTEE, SE_FILE_OBJECT, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, GetAce, GetAclInformation, GetLengthSid, GetSecurityDescriptorControl,
    GetTokenInformation, TokenUser, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION,
    DACL_SECURITY_INFORMATION, INHERITED_ACE, INHERIT_ONLY_ACE, NO_INHERITANCE,
    PROTECTED_DACL_SECURITY_INFORMATION, PSID, SECURITY_MAX_SID_SIZE, SE_DACL_PRESENT,
    SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use zeroize::{Zeroize, Zeroizing};

/// Non-secret application entropy binding a blob to VecSpear.
const ENTROPY: &[u8] = b"VecSpear storage key v1";

fn blob(data: &mut [u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_mut_ptr(),
    }
}

/// Copy a DPAPI output blob into an owned buffer and free the original.
///
/// When `secret` is true the system buffer is zeroized before it is freed, so
/// decrypted plaintext does not linger in freed memory.
fn take_output(output: &CRYPT_INTEGER_BLOB, secret: bool) -> Vec<u8> {
    // SAFETY: on success DPAPI filled pbData with cbData initialized bytes
    // allocated by the system allocator. The copy happens before LocalFree.
    let bytes =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec() };
    if secret {
        // SAFETY: the same live allocation, writable until LocalFree below.
        unsafe {
            std::slice::from_raw_parts_mut(output.pbData, output.cbData as usize).zeroize();
        }
    }
    // SAFETY: the pointer came from DPAPI's LocalAlloc and is freed once.
    unsafe {
        LocalFree(output.pbData as _);
    }
    bytes
}

/// Encrypt `plaintext` under the current user's DPAPI key.
pub(crate) fn protect(plaintext: &[u8]) -> io::Result<Vec<u8>> {
    let mut input = Zeroizing::new(plaintext.to_vec());
    let mut entropy = ENTROPY.to_vec();
    let input_blob = blob(&mut input);
    let entropy_blob = blob(&mut entropy);
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: all blobs point at live buffers for the duration of the call;
    // optional parameters are null and the output blob is a valid out-pointer.
    let ok = unsafe {
        CryptProtectData(
            &input_blob,
            std::ptr::null(),
            &entropy_blob,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    input.zeroize();
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(take_output(&output, false))
}

/// Decrypt a blob produced by [`protect`] for the current user.
///
/// The returned plaintext zeroizes on drop.
pub(crate) fn unprotect(ciphertext: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut input = ciphertext.to_vec();
    let mut entropy = ENTROPY.to_vec();
    let input_blob = blob(&mut input);
    let entropy_blob = blob(&mut entropy);
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };

    // SAFETY: same argument as `protect`; the description out-parameter is
    // null so nothing else must be freed.
    let ok = unsafe {
        CryptUnprotectData(
            &input_blob,
            std::ptr::null_mut(),
            &entropy_blob,
            std::ptr::null(),
            std::ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
    };
    input.zeroize();
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Zeroizing::new(take_output(&output, true)))
}

// ---------------------------------------------------------------------------
// Owner-only DACL hardening
// ---------------------------------------------------------------------------

/// Windows ACE type for an allow entry.
///
/// The named constant lives in `Win32_System_SystemServices`, which this crate
/// does not enable; the value is fixed by the Windows SDK.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;

/// Owns a Windows handle returned by an API and closes it exactly once.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: this guard owns a valid handle and is dropped exactly once.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Owns a buffer allocated by the `LocalAlloc` family of Windows APIs.
struct LocalBuffer(*mut std::ffi::c_void);

impl Drop for LocalBuffer {
    fn drop(&mut self) {
        if self.0.is_null() {
            return;
        }
        // SAFETY: the pointer came from a Windows API that allocates with
        // LocalAlloc and is freed exactly once here.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Convert a Win32 error code into a typed [`io::Error`].
fn win32_error(code: WIN32_ERROR) -> io::Error {
    io::Error::from_raw_os_error(code as i32)
}

/// A typed "permissions are not owner-only" error.
///
/// The kind is [`io::ErrorKind::PermissionDenied`] so callers can classify it
/// without parsing the message; the message says what exactly was wrong.
fn insecure(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

/// NUL-terminated UTF-16 form of `path` for `...W` Windows APIs.
fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// SID of the user the current process runs as, copied into owned bytes.
fn current_user_sid() -> io::Result<Vec<u8>> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a pseudo handle that needs no cleanup;
    // `token` is a valid out-pointer.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle(token);

    let mut needed = 0u32;
    // SAFETY: a null buffer with length 0 is the documented size probe. The
    // call fails with ERROR_INSUFFICIENT_BUFFER and writes the required size.
    unsafe {
        GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }

    let mut buffer = vec![0u8; needed as usize];
    // SAFETY: `buffer` is exactly `needed` bytes, the size the probe asked for.
    let filled = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if filled == 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: on success the buffer holds one TOKEN_USER whose User.Sid points
    // inside the same live buffer.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    // SAFETY: `sid` is a valid SID owned by the token buffer.
    let sid_len = unsafe { GetLengthSid(sid) } as usize;
    if sid_len == 0 || sid_len > SECURITY_MAX_SID_SIZE as usize {
        return Err(insecure("token user SID has an unexpected length"));
    }
    let mut owned = vec![0u8; sid_len];
    // SAFETY: both buffers are valid for `sid_len` bytes and do not overlap.
    unsafe {
        ptr::copy_nonoverlapping(sid.cast::<u8>(), owned.as_mut_ptr(), sid_len);
    }
    Ok(owned)
}

/// Replace `path`'s DACL with a protected, owner-only one.
///
/// The new DACL has exactly one allow ACE for the current user SID, and
/// `PROTECTED_DACL_SECURITY_INFORMATION` stops inheritance from the parent
/// directory. Failures are typed [`io::Error`]s carrying the Win32 code; they
/// are never ignored.
pub(crate) fn restrict_to_current_user(path: &Path) -> io::Result<()> {
    let sid = current_user_sid()?;
    let access = EXPLICIT_ACCESS_W {
        // The owner needs full use of the file; the DACL only limits others.
        grfAccessPermissions: GENERIC_ALL,
        grfAccessMode: GRANT_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            // With TRUSTEE_IS_SID this field is the SID pointer, not a name.
            ptstrName: sid.as_ptr().cast_mut().cast(),
        },
    };

    let mut acl: *mut ACL = ptr::null_mut();
    // SAFETY: `access` is one initialized entry, `acl` is a valid out-pointer,
    // and a null old ACL means "build from scratch".
    let code = unsafe { SetEntriesInAclW(1, &access, ptr::null(), &mut acl) };
    if code != ERROR_SUCCESS {
        return Err(win32_error(code));
    }
    let acl = LocalBuffer(acl.cast());

    let wide = wide_path(path);
    // SAFETY: `wide` is NUL-terminated, the ACL stays live until `acl` drops,
    // and owner/group/SACL are not requested so their null arguments are
    // ignored by the API.
    let code = unsafe {
        SetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            acl.0.cast(),
            ptr::null(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(win32_error(code));
    }
    Ok(())
}

/// Check that `file` has a protected DACL with exactly one allow ACE, for the
/// current user SID.
///
/// Runs on the open handle (`GetSecurityInfo`), so the check is about the file
/// object that will actually be read, not a path that could be swapped.
/// Failures are typed [`io::Error`]s: [`io::ErrorKind::PermissionDenied`] for a
/// policy violation, the Win32 code for an API failure.
pub(crate) fn verify_owner_only(file: &File) -> io::Result<()> {
    let expected = current_user_sid()?;
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: the handle is valid for the lifetime of `file`, the out-pointers
    // are valid, and the returned descriptor is freed by the guard below.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle() as HANDLE,
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(win32_error(code));
    }
    let descriptor = LocalBuffer(descriptor);

    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: `descriptor` is valid until the guard drops.
    let ok = unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if control & SE_DACL_PRESENT == 0 {
        return Err(insecure("key file has no DACL"));
    }
    if control & SE_DACL_PROTECTED == 0 {
        return Err(insecure(
            "key file DACL is not protected; inherited entries are still allowed",
        ));
    }
    if dacl.is_null() {
        return Err(insecure(
            "key file has a null DACL, which grants every user full access",
        ));
    }

    let mut info = ACL_SIZE_INFORMATION {
        AceCount: 0,
        AclBytesInUse: 0,
        AclBytesFree: 0,
    };
    // SAFETY: `dacl` is a valid ACL and `info` has the exact requested type.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    if info.AceCount != 1 {
        return Err(insecure(format!(
            "key file DACL has {} entries; expected exactly one for the current user",
            info.AceCount
        )));
    }

    let mut raw_ace: *mut std::ffi::c_void = ptr::null_mut();
    // SAFETY: index 0 exists because AceCount is 1.
    let ok = unsafe { GetAce(dacl, 0, &mut raw_ace) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a returned ACE starts with an ACE_HEADER.
    let header = unsafe { &*raw_ace.cast::<ACE_HEADER>() };
    if header.AceType != ACCESS_ALLOWED_ACE_TYPE {
        return Err(insecure("key file DACL entry is not an allow ACE"));
    }
    if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0 {
        return Err(insecure(
            "key file DACL entry is inherit-only and grants nothing directly",
        ));
    }
    if header.AceFlags & INHERITED_ACE as u8 != 0 {
        return Err(insecure(
            "key file DACL entry is inherited; the DACL is not owner-only",
        ));
    }

    // SAFETY: the ACE is an ACCESS_ALLOWED_ACE, so the SID starts at SidStart.
    let ace_sid: PSID = unsafe {
        let ace = &*raw_ace.cast::<ACCESS_ALLOWED_ACE>();
        &ace.SidStart as *const u32 as PSID
    };
    // SAFETY: the SID inside the ACE is valid while the descriptor lives.
    let sid_len = unsafe { GetLengthSid(ace_sid) } as usize;
    // SAFETY: same SID, `sid_len` valid bytes.
    let actual = unsafe { std::slice::from_raw_parts(ace_sid.cast::<u8>(), sid_len) };
    if actual != expected.as_slice() {
        return Err(insecure(
            "key file DACL grants access to a principal other than the current user",
        ));
    }
    Ok(())
}

/// Enforce the owner-only policy on an already-open key file.
///
/// Policy (documented in the round-10 proposal): a DACL that is not
/// owner-only is **repaired** by replacing it with a protected owner-only
/// DACL, then verified again. Repair rather than reject keeps existing
/// identities readable across upgrades, and the second verification means the
/// caller only proceeds when the final state is provably owner-only. If the
/// repair fails, its typed error is returned; nothing is read.
pub(crate) fn ensure_owner_only(file: &File, path: &Path) -> io::Result<()> {
    if verify_owner_only(file).is_ok() {
        return Ok(());
    }
    restrict_to_current_user(path)?;
    verify_owner_only(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_protects_and_recovers() {
        let secret = Zeroizing::new(b"a 32-byte seed would go here".to_vec());
        let sealed = protect(&secret).expect("protect");
        assert_ne!(&sealed[..], &secret[..]);
        let opened = unprotect(&sealed).expect("unprotect");
        assert_eq!(&opened[..], &secret[..]);
    }

    #[test]
    fn corrupted_blob_fails_closed() {
        let sealed = protect(b"secret").expect("protect");
        let mut corrupted = sealed.clone();
        corrupted[0] ^= 0xFF;
        assert!(unprotect(&corrupted).is_err());
    }

    #[test]
    fn empty_plaintext_roundtrips() {
        let sealed = protect(b"").expect("protect");
        assert!(unprotect(&sealed).expect("unprotect").is_empty());
    }

    // -- DACL hardening ----------------------------------------------------

    use std::sync::atomic::{AtomicU64, Ordering};

    use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;
    use windows_sys::Win32::Security::UNPROTECTED_DACL_SECURITY_INFORMATION;

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    /// Unique temporary directory removed on drop.
    struct TestDir(std::path::PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "vecspear-dpapi-acl-{}-{}",
                std::process::id(),
                NEXT_DIR.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create test directory");
            Self(path)
        }

        fn file(&self) -> std::path::PathBuf {
            self.0.join("secret.bin")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Read the DACL back through `GetNamedSecurityInfoW`.
    ///
    /// Returns (protected, ACE count, SID of the first ACE). This is an
    /// independent read-back, not a replay of what `verify_owner_only` did.
    fn read_back(path: &Path) -> (bool, u32, Vec<u8>) {
        let wide = wide_path(path);
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated, out-pointers are valid, and the
        // returned descriptor is freed by the guard below.
        let code = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        assert_eq!(code, ERROR_SUCCESS, "GetNamedSecurityInfoW failed: {code}");
        let descriptor = LocalBuffer(descriptor);

        let mut control = 0u16;
        let mut revision = 0u32;
        // SAFETY: the descriptor is valid until the guard drops.
        let ok = unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) };
        assert_ne!(ok, 0, "GetSecurityDescriptorControl failed");
        assert!(!dacl.is_null(), "expected a non-null DACL");

        let mut info = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        // SAFETY: `dacl` is valid and `info` has the exact requested type.
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        assert_ne!(ok, 0, "GetAclInformation failed");

        let mut sid = Vec::new();
        if info.AceCount > 0 {
            let mut raw_ace: *mut std::ffi::c_void = ptr::null_mut();
            // SAFETY: index 0 exists.
            let ok = unsafe { GetAce(dacl, 0, &mut raw_ace) };
            assert_ne!(ok, 0, "GetAce failed");
            // SAFETY: the first ACE we set is an ACCESS_ALLOWED_ACE.
            let ace_sid: PSID = unsafe {
                let ace = &*raw_ace.cast::<ACCESS_ALLOWED_ACE>();
                &ace.SidStart as *const u32 as PSID
            };
            // SAFETY: `ace_sid` is a valid SID inside the ACE.
            let len = unsafe { GetLengthSid(ace_sid) } as usize;
            // SAFETY: valid for `len` bytes while the descriptor lives.
            sid = unsafe { std::slice::from_raw_parts(ace_sid.cast::<u8>(), len) }.to_vec();
        }
        (control & SE_DACL_PROTECTED != 0, info.AceCount, sid)
    }

    #[test]
    fn restricted_file_reads_back_as_owner_only_and_protected() {
        let dir = TestDir::new();
        let path = dir.file();
        std::fs::write(&path, b"data").expect("create file");
        let file = File::open(&path).expect("open file");

        restrict_to_current_user(&path).expect("restrict DACL");
        verify_owner_only(&file).expect("verify DACL");

        let (protected, aces, sid) = read_back(&path);
        assert!(
            protected,
            "the DACL must be protected (inheritance removed)"
        );
        assert_eq!(aces, 1, "exactly one ACE");
        assert_eq!(
            sid,
            current_user_sid().expect("current user SID"),
            "the only ACE must be for the current user"
        );
        assert!(!sid.is_empty());
    }

    #[test]
    fn loosened_dacl_is_repaired_and_verified() {
        let dir = TestDir::new();
        let path = dir.file();
        std::fs::write(&path, b"data").expect("create file");
        restrict_to_current_user(&path).expect("restrict DACL");

        // Loosen: remove the DACL entirely (a null DACL grants everyone full
        // access) and stop protecting it.
        let wide = wide_path(&path);
        // SAFETY: `wide` is NUL-terminated; a null DACL with
        // DACL_SECURITY_INFORMATION is the documented way to remove it.
        let code = unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
            )
        };
        assert_eq!(code, ERROR_SUCCESS, "loosen DACL failed: {code}");

        let file = File::open(&path).expect("open file");
        assert!(
            verify_owner_only(&file).is_err(),
            "a null, unprotected DACL must not verify"
        );

        ensure_owner_only(&file, &path).expect("repair and verify");
        let (protected, aces, sid) = read_back(&path);
        assert!(protected, "the repaired DACL must be protected");
        assert_eq!(aces, 1, "the repaired DACL has exactly one ACE");
        assert_eq!(
            sid,
            current_user_sid().expect("current user SID"),
            "the repaired ACE is for the current user"
        );
    }
}

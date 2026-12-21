//! Crash-safe atomic file replacement via sibling temp file + sync_all + rename.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::StorageError;
use crate::packager::{create_dir_all_tracked, OutputExclusion};
#[cfg(windows)]
use crate::wiper::long_fs_path;

/// RAII guard that removes a staging/partial file on early return OR panic unwind.
struct TempFileGuard {
    path: Option<PathBuf>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(unix)]
pub(crate) fn sync_parent_dir(parent: &Path) {
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(unix)]
pub(crate) fn create_private_stage(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(windows)]
pub(crate) fn create_private_stage(path: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{
        Security::SECURITY_ATTRIBUTES, Storage::FileSystem::CreateDirectoryW,
    };
    let mut wide: Vec<u16> = long_fs_path(path).as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    with_user_descriptor("OICI", |descriptor| {
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: the NUL-terminated path and security descriptor both outlive
        // this synchronous call. The protected ACE propagates to files and subdirs.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &attrs) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn create_private_stage(path: &Path) -> io::Result<()> {
    fs::create_dir(path)
}

/// Restrict an open Windows file handle's DACL to the current user only (`D:P(A;;FA;;;<SID>)`),
/// preventing other local accounts from reading sensitive recovery outputs (Windows analog of
/// Unix `0o600`). Gracefully ignores non-ACL filesystems (e.g. FAT32/exFAT).
#[cfg(windows)]
fn restrict_handle_to_current_user(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_SUCCESS, HANDLE,
    };
    use windows_sys::Win32::Security::Authorization::{SetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    with_user_descriptor("", |sd| {
        let mut dacl_present = 0i32;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut dacl_defaulted = 0i32;
        let ok = unsafe {
            GetSecurityDescriptorDacl(sd, &mut dacl_present, &mut dacl, &mut dacl_defaulted)
        };
        if ok == 0 || dacl_present == 0 || dacl.is_null() {
            return Err(io::Error::last_os_error());
        }

        let status = unsafe {
            SetSecurityInfo(
                file.as_raw_handle() as HANDLE,
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if status == ERROR_SUCCESS
            || status == ERROR_INVALID_FUNCTION
            || status == ERROR_NOT_SUPPORTED
        {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status as i32))
        }
    })
}

#[cfg(windows)]
fn with_user_descriptor(
    flags: &str,
    apply: impl FnOnce(windows_sys::Win32::Security::PSECURITY_DESCRIPTOR) -> io::Result<()>,
) -> io::Result<()> {
    use std::ptr;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct LocalMemGuard(*mut std::ffi::c_void);
    impl Drop for LocalMemGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    LocalFree(self.0 as HLOCAL);
                }
            }
        }
    }

    let mut token: HANDLE = ptr::null_mut();
    let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
    }
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = vec![0u8; needed as usize];
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    let token_user = unsafe { &*(buf.as_ptr().cast::<TOKEN_USER>()) };

    let mut sid_str_ptr: *mut u16 = ptr::null_mut();
    let ok = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut sid_str_ptr) };
    if ok == 0 || sid_str_ptr.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _sid_guard = LocalMemGuard(sid_str_ptr.cast());

    let mut sid_len = 0usize;
    unsafe {
        while *sid_str_ptr.add(sid_len) != 0 {
            sid_len += 1;
        }
    }
    let sid_slice = unsafe { std::slice::from_raw_parts(sid_str_ptr, sid_len) };
    let sid_string = String::from_utf16_lossy(sid_slice);

    let sddl = format!("D:P(A;{flags};FA;;;{sid_string})\0");
    let sddl_w: Vec<u16> = sddl.encode_utf16().collect();

    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            ptr::null_mut(),
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(io::Error::last_os_error());
    }
    let _sd_guard = LocalMemGuard(sd);

    apply(sd)
}

/// Atomically rename `src` to `dst` without overwriting an existing destination.
/// Returns `io::ErrorKind::AlreadyExists` if `dst` already exists.
#[cfg(windows)]
pub(crate) fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

    let src_p = long_fs_path(src);
    let dst_p = long_fs_path(dst);
    let mut src_w: Vec<u16> = src_p.as_os_str().encode_wide().collect();
    src_w.push(0);
    let mut dst_w: Vec<u16> = dst_p.as_os_str().encode_wide().collect();
    dst_w.push(0);
    // flags = 0 (omits MOVEFILE_REPLACE_EXISTING): atomic no-replace for files and dirs.
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dst_w.as_ptr(), 0) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(unix)]
fn rename_noreplace_unix_fallback(src: &Path, dst: &Path) -> io::Result<()> {
    let src_is_dir = fs::symlink_metadata(src)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if !src_is_dir {
        match fs::hard_link(src, dst) {
            Ok(()) => {
                let _ = fs::remove_file(src);
                return Ok(());
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Err(e),
            Err(e) => return Err(e),
        }
    }
    if fs::symlink_metadata(dst).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("destination already exists: {}", dst.display()),
        ));
    }
    fs::rename(src, dst)
}

#[cfg(target_os = "linux")]
pub(crate) fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const RENAME_NOREPLACE: libc::c_uint = 1;

    let src_c = CString::new(src.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in source path"))?;
    let dst_c = CString::new(dst.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in destination path"))?;

    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            src_c.as_ptr(),
            libc::AT_FDCWD,
            dst_c.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
    ) {
        return rename_noreplace_unix_fallback(src, dst);
    }
    Err(err)
}

#[cfg(all(unix, not(target_os = "linux")))]
pub(crate) fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    rename_noreplace_unix_fallback(src, dst)
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    if fs::symlink_metadata(dst).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("destination already exists: {}", dst.display()),
        ));
    }
    fs::rename(src, dst)
}

/// Write `target` via a sibling `.rpm_tmp_<hex>.part` file, flush + `sync_all`,
/// close the handle, and atomically rename into place.
pub fn atomic_write<F>(target: &Path, write_fn: F) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, None, false, false, write_fn)
}

/// Atomically write a sensitive file (e.g. recovery phrase or HTML recovery sheet).
/// On Unix, creates the staging file with `0o600` permissions before writing any bytes;
/// on Windows, applies an owner-only protected DACL (`D:P(A;;FA;;;<current-user>)`) on
/// the open file handle before writing any bytes.
pub fn atomic_write_private<F>(target: &Path, write_fn: F) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, None, true, false, write_fn)
}

/// Atomically create a sensitive file without overwriting an existing destination.
/// Fails with `StorageError::Io(ErrorKind::AlreadyExists)` if `target` already exists
/// (including under concurrent creation races via atomic no-replace rename).
pub fn atomic_write_private_new<F>(target: &Path, write_fn: F) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, None, true, true, write_fn)
}

pub(crate) fn atomic_write_tracked<F>(
    target: &Path,
    exclusion: Option<&OutputExclusion>,
    write_fn: F,
) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, exclusion, false, true, write_fn)
}

/// Replace only an explicitly authorized destination, tracking staging during packing.
pub(crate) fn atomic_replace_tracked(
    target: &Path,
    exclusion: &OutputExclusion,
    write_fn: impl FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    atomic_write_impl(target, Some(exclusion), false, false, write_fn)
}

fn atomic_write_impl<F>(
    target: &Path,
    exclusion: Option<&OutputExclusion>,
    private: bool,
    no_replace: bool,
    write_fn: F,
) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    if no_replace && fs::symlink_metadata(target).is_ok() {
        return Err(StorageError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("destination already exists: {}", target.display()),
        )));
    }
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_dir_all_tracked(parent, exclusion)?;

    let mut rand_bytes = [0u8; 6];
    OsRng.fill_bytes(&mut rand_bytes);
    let mut hex = String::with_capacity(12);
    for b in rand_bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    // Keep staging filename short (26 bytes) so long target names never breach the 255-byte
    // filesystem component limit.
    let temp_path = parent.join(format!(".rpm_tmp_{hex}.part"));
    if let Some(ex) = exclusion {
        ex.register_path(&temp_path);
    }

    // Declare guard BEFORE opening the file so on error or panic unwind, the file handle
    // closes first and the guard then removes the temp file cleanly (required on Windows).
    let mut guard = TempFileGuard::new(temp_path.clone());
    {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(windows)]
        if private {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC};
            opts.access_mode(FILE_GENERIC_WRITE | WRITE_DAC);
        }
        #[cfg(not(any(unix, windows)))]
        let _ = private;
        let file = opts.open(&temp_path)?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        #[cfg(windows)]
        if private {
            restrict_handle_to_current_user(&file)?;
        }
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        write_fn(&mut writer)?;
        writer.flush()?;
        let inner = writer.into_inner().map_err(|e| e.into_error())?;
        inner.sync_all()?;
        drop(inner); // Must drop before rename on Windows.
    }
    if no_replace {
        rename_noreplace(&temp_path, target)?;
    } else {
        fs::rename(&temp_path, target)?;
    }
    #[cfg(unix)]
    sync_parent_dir(parent);
    guard.disarm();
    Ok(())
}

/// Stealth encryption streams directly to a fresh destination. Exclusive creation
/// preserves existing files, including a destination claimed by another writer.
pub(crate) fn write_vault(
    target: &Path,
    stealth: bool,
    exclusion: Option<&OutputExclusion>,
    write_fn: impl FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    if !stealth {
        return atomic_write_tracked(target, exclusion, write_fn);
    }
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_all_tracked(parent, exclusion)?;
    }
    if let Some(ex) = exclusion {
        ex.register_path(target);
    }
    let file = File::create_new(target)?;
    // Arm guard only after `create_new` succeeds so an `AlreadyExists` error never deletes
    // an existing file, and declare guard before `writer` so the handle drops before unlink.
    let mut guard = TempFileGuard::new(target.to_path_buf());
    {
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        write_fn(&mut writer)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }
    #[cfg(unix)]
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir(parent);
    }
    guard.disarm();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_write_private_new_refuses_existing_file_and_cleans_up_on_panic() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("recovery.txt");

        atomic_write_private_new(&target, |w| {
            w.write_all(b"first-secret")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first-secret");

        // Second call without overwrite must fail with AlreadyExists and preserve original content.
        let err = atomic_write_private_new(&target, |w| {
            w.write_all(b"overwrite-attempt")?;
            Ok(())
        })
        .unwrap_err();
        assert!(
            matches!(err, StorageError::Io(ref e) if e.kind() == io::ErrorKind::AlreadyExists),
            "expected AlreadyExists, got: {err:?}"
        );
        assert_eq!(fs::read(&target).unwrap(), b"first-secret");

        // A panic inside write_fn must unwind cleanly and leave zero .rpm_tmp_* files behind.
        let panic_target = dir.path().join("panic.txt");
        let panicked = std::panic::catch_unwind(|| {
            let _ = atomic_write_private_new(&panic_target, |w| {
                w.write_all(b"partial-before-panic")?;
                panic!("simulated crash");
            });
        });
        assert!(panicked.is_err());
        assert!(!panic_target.exists());
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with(".rpm_tmp_"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp staging file leaked after panic: {leftovers:?}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn atomic_write_private_applies_owner_only_protected_dacl_on_windows() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("owner_only.txt");
        atomic_write_private_new(&target, |w| {
            w.write_all(b"top-secret-recovery")?;
            Ok(())
        })
        .unwrap();
        // Current user can read and delete the file normally.
        assert_eq!(fs::read(&target).unwrap(), b"top-secret-recovery");

        assert_private_acl(&target);
        let stage = dir.path().join(".rpm_unpack_test.part");
        super::create_private_stage(&stage).unwrap();
        assert_private_acl(&stage);
        let nested = stage.join("nested");
        fs::create_dir(&nested).unwrap();
        let file = nested.join("data");
        fs::write(&file, b"test").unwrap();
        assert_private_acl(&nested);
        assert_private_acl(&file);
    }
    #[cfg(windows)]
    fn assert_private_acl(target: &std::path::Path) {
        use std::os::windows::ffi::OsStrExt;
        use std::ptr;
        use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
        use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
        use windows_sys::Win32::Security::{
            AclSizeInformation, GetAclInformation, ACL, ACL_SIZE_INFORMATION,
            DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        };

        let mut wide: Vec<u16> = target.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut sd,
            )
        };
        assert_eq!(status, ERROR_SUCCESS);
        assert!(!dacl.is_null());
        let mut acl_info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        };
        unsafe {
            if !sd.is_null() {
                LocalFree(sd as HLOCAL);
            }
        }
        assert_ne!(ok, 0);
        assert_eq!(
            acl_info.AceCount, 1,
            "private file DACL should contain exactly 1 ACE (current user owner-only)"
        );
    }
}

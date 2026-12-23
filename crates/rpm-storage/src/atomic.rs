//! Crash-safe atomic file replacement via sibling temp file + sync_all + rename.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use rand::RngCore;

use crate::error::StorageError;
use crate::packager::{create_dir_all_tracked, OutputExclusion};
use crate::vault_lock::VaultLock;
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

/// Close a file and report a failed write. Network drives can report it only at this point,
/// and dropping a `File` ignores it.
pub(crate) fn close_checked(file: File) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::IntoRawFd;
        // SAFETY: the descriptor is owned here and not used again, whatever the result.
        if unsafe { libc::close(file.into_raw_fd()) } != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
    #[cfg(not(unix))]
    drop(file);
    Ok(())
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

/// Create a new file that only the current user can open (`D:P(A;;FA;;;<SID>)`), the Windows
/// analog of Unix `0o600`. The descriptor is part of the creation, so no other account can
/// open the file first. Filesystems without ACLs (e.g. FAT32/exFAT) ignore it.
#[cfg(windows)]
fn create_private_file(path: &Path) -> io::Result<File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Security::SECURITY_ATTRIBUTES,
        Storage::FileSystem::{CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_WRITE},
    };
    let mut wide: Vec<u16> = long_fs_path(path).as_os_str().encode_wide().collect();
    if wide.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    wide.push(0);
    let mut file = None;
    with_user_descriptor("", |descriptor| {
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        // SAFETY: the NUL-terminated path and the descriptor outlive this call. A valid
        // handle is owned by exactly one File.
        unsafe {
            let handle = CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_WRITE,
                0,
                &attrs,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            file = Some(File::from_raw_handle(handle));
        }
        Ok(())
    })?;
    file.ok_or_else(|| io::Error::other("private file was not created"))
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

/// How the disk of a folder carries out changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) enum DiskKind {
    Local,
    /// The Linux client of NFS. After a program was ended during a rename, it can show both
    /// names as they were before, for as long as nobody else changes the folder.
    Nfs,
    /// A server or another program. It can carry out a change after the program that asked for
    /// it was ended.
    Remote,
}

pub(crate) fn disk_kind(dir: &Path) -> DiskKind {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        const NFS: u32 = 0x6969;
        const SMB: u32 = 0x517b;
        const CIFS: u32 = 0xff53_4d42;
        const SMB2: u32 = 0xfe53_4d42;
        const FUSE: u32 = 0x6573_5546;
        const PLAN9: u32 = 0x0102_1997;
        const CEPH: u32 = 0x00c3_6400;
        let Ok(path) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
            return DiskKind::Local;
        };
        let mut info = std::mem::MaybeUninit::<libc::statfs>::zeroed();
        // SAFETY: `path` ends with NUL and `info` has room for the result.
        if unsafe { libc::statfs(path.as_ptr(), info.as_mut_ptr()) } != 0 {
            return DiskKind::Local;
        }
        // SAFETY: the call succeeded, and all-zero bytes were valid before.
        match unsafe { info.assume_init() }.f_type as u32 {
            NFS => DiskKind::Nfs,
            SMB | CIFS | SMB2 | FUSE | PLAN9 | CEPH => DiskKind::Remote,
            _ => DiskKind::Local,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        DiskKind::Local
    }
}

/// Make an NFS client forget what it remembers about a name that differs from the listing of
/// the folder. Only a request that uses the name reaches the server, and its answer corrects
/// the client. The requests are chosen so that nothing is lost if the listing is wrong.
pub(crate) fn forget_outdated_name(path: &Path, shown: bool) {
    if shown {
        // The answer should be that the file is not there.
        let mut name = path.file_name().unwrap_or_default().to_owned();
        name.push(format!(".rpm_check_{:08x}", OsRng.next_u32()));
        let probe = path.with_file_name(name);
        if fs::rename(path, &probe).is_ok() {
            let _ = fs::rename(&probe, path);
        }
    } else if fs::create_dir(path).is_ok() {
        // The answer should have been that the name is in use.
        let _ = fs::remove_dir(path);
    }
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
    rename_noreplace_with_link(src, dst, |src, dst| fs::hard_link(src, dst))
}

#[cfg(unix)]
fn rename_noreplace_with_link(
    src: &Path,
    dst: &Path,
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<()> {
    let src_is_dir = fs::symlink_metadata(src)
        .map(|m| m.is_dir())
        .unwrap_or(false);
    if !src_is_dir {
        match link(src, dst) {
            Ok(()) => {
                let _ = fs::remove_file(src);
                return Ok(());
            }
            // Shared folders of virtual machines and some FUSE disks have no hard links either.
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::ENOSYS | libc::EOPNOTSUPP)
                ) => {}
            Err(e) => return Err(e),
        }
    }
    // Neither way to rename without replacing exists here.
    rename_if_absent(src, dst)
}

/// Look first, then rename. A file that appears in between would be replaced.
#[cfg(unix)]
fn rename_if_absent(src: &Path, dst: &Path) -> io::Result<()> {
    if fs::symlink_metadata(dst).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("destination already exists: {}", dst.display()),
        ));
    }
    fs::rename(src, dst)
}

/// Move a previous part of a split vault to its backup name or back, in a single step.
///
/// [`rename_noreplace`] adds a name and removes the other one where the disk cannot refuse to
/// replace, such as NFS. A program that ends in between leaves both names, and the server can
/// carry out the late removal while a recovery already works with the files.
#[cfg(unix)]
pub(crate) fn move_part(src: &Path, dst: &Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    if let Some(result) = renameat2_noreplace(src, dst) {
        return result;
    }
    rename_if_absent(src, dst)
}
#[cfg(not(unix))]
pub(crate) use rename_noreplace as move_part;

#[cfg(target_os = "linux")]
pub(crate) fn rename_noreplace(src: &Path, dst: &Path) -> io::Result<()> {
    renameat2_noreplace(src, dst).unwrap_or_else(|| rename_noreplace_unix_fallback(src, dst))
}

/// `None` if the disk or the kernel cannot do it.
#[cfg(target_os = "linux")]
fn renameat2_noreplace(src: &Path, dst: &Path) -> Option<io::Result<()>> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const RENAME_NOREPLACE: libc::c_uint = 1;

    let (Ok(src_c), Ok(dst_c)) = (
        CString::new(src.as_os_str().as_bytes()),
        CString::new(dst.as_os_str().as_bytes()),
    ) else {
        return Some(Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "NUL byte in path",
        )));
    };

    // SAFETY: both paths end with NUL and outlive the call.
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
        return Some(Ok(()));
    }
    let err = io::Error::last_os_error();
    let unsupported = matches!(
        err.raw_os_error(),
        Some(libc::ENOSYS | libc::EINVAL | libc::EOPNOTSUPP)
    );
    (!unsupported).then_some(Err(err))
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

#[cfg(windows)]
struct SourceDacl {
    descriptor: windows_sys::Win32::Security::PSECURITY_DESCRIPTOR,
    acl: *mut windows_sys::Win32::Security::ACL,
    protected: bool,
}

#[cfg(windows)]
impl Drop for SourceDacl {
    fn drop(&mut self) {
        // SAFETY: GetSecurityInfo allocates one descriptor containing the DACL.
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.descriptor) };
    }
}

#[cfg(windows)]
impl SourceDacl {
    fn read(source: &Path) -> io::Result<Option<Self>> {
        use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
        use std::ptr::null_mut;
        use windows_sys::Win32::{
            Foundation::{ERROR_INVALID_FUNCTION, ERROR_NOT_SUPPORTED, ERROR_SUCCESS},
            Security::{
                Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
                GetSecurityDescriptorControl, DACL_SECURITY_INFORMATION, SE_DACL_PROTECTED,
            },
            Storage::FileSystem::{
                GetVolumeInformationByHandleW, FILE_FLAG_OPEN_REPARSE_POINT, READ_CONTROL,
            },
            System::SystemServices::FILE_PERSISTENT_ACLS,
        };
        let original = OpenOptions::new()
            .access_mode(READ_CONTROL)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(long_fs_path(source))
            .map_err(crate::vault_lock::input_error)?;
        // Some shares cannot report volume flags. In that case query the DACL directly.
        let mut flags = 0;
        // SAFETY: only the flags output is requested and the file stays open.
        let known = unsafe {
            GetVolumeInformationByHandleW(
                original.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut flags,
                null_mut(),
                0,
            )
        };
        if known != 0 && flags & FILE_PERSISTENT_ACLS == 0 {
            return Ok(None);
        }
        let mut descriptor = null_mut();
        let mut acl = null_mut();
        // SAFETY: the handle stays open and both out-pointers are valid.
        let status = unsafe {
            GetSecurityInfo(
                original.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor,
            )
        };
        match status {
            ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED => return Ok(None),
            ERROR_SUCCESS => {}
            _ => return Err(io::Error::from_raw_os_error(status as i32)),
        }
        let mut dacl = Self {
            descriptor,
            acl,
            protected: false,
        };
        let mut control = 0;
        let mut revision = 0;
        // SAFETY: dacl owns the descriptor until after this call.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        dacl.protected = control & SE_DACL_PROTECTED != 0;
        // A sibling already inherits these ACEs, even on shares without WRITE_DAC.
        if !dacl.protected && !dacl.has_explicit_ace()? {
            return Ok(None);
        }
        Ok(Some(dacl))
    }

    fn has_explicit_ace(&self) -> io::Result<bool> {
        use windows_sys::Win32::Security::{GetAce, ACE_HEADER, INHERITED_ACE};
        if self.acl.is_null() {
            return Ok(false);
        }
        // SAFETY: self owns this ACL. Each successful GetAce returns a pointer
        // into it and all ACE types start with the same header.
        unsafe {
            for i in 0..u32::from((*self.acl).AceCount) {
                let mut ace = std::ptr::null_mut();
                if GetAce(self.acl, i, &mut ace) == 0 {
                    return Err(io::Error::last_os_error());
                }
                if u32::from((*ace.cast::<ACE_HEADER>()).AceFlags) & INHERITED_ACE == 0 {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn apply(&self, stage: &File) -> io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use std::ptr::null_mut;
        use windows_sys::Win32::{
            Foundation::ERROR_SUCCESS,
            Security::{
                Authorization::{SetSecurityInfo, SE_FILE_OBJECT},
                DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
                UNPROTECTED_DACL_SECURITY_INFORMATION,
            },
        };
        let flags = if self.protected {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        // SAFETY: the stage and the descriptor backing self.acl outlive this call.
        let status = unsafe {
            SetSecurityInfo(
                stage.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | flags,
                null_mut(),
                null_mut(),
                self.acl,
                null_mut(),
            )
        };
        if status == ERROR_SUCCESS {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(status as i32))
        }
    }
}

#[cfg(windows)]
fn permission_error(err: io::Error) -> io::Error {
    io::Error::new(
        err.kind(),
        format!("File permissions could not be preserved / Dosya izinleri korunamadı: {err}"),
    )
}

#[cfg(unix)]
pub(crate) fn copy_mode(source: &Path, stage: &File) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;
    copy_mode_with(source, stage, |mode| {
        // SAFETY: the stage owns this descriptor for the entire call.
        if unsafe { libc::fchmod(stage.as_raw_fd(), mode) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })
}

#[cfg(unix)]
fn copy_mode_with(
    source: &Path,
    stage: &File,
    chmod: impl FnOnce(libc::mode_t) -> io::Result<()>,
) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(source).map_err(crate::vault_lock::input_error)?;
    if !meta.is_file() {
        return Err(crate::vault_lock::changed());
    }
    // Writes may clear set-ID bits. Restore the full mode after flushing.
    let mode = meta.mode() & 0o7777;
    if stage.metadata()?.mode() & 0o7777 == mode {
        return Ok(());
    }
    match chmod((mode as u16).into()) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => Ok(()),
        result => result,
    }
}

pub(crate) fn open_stage(path: &Path, private: bool, source: Option<&Path>) -> io::Result<File> {
    #[cfg(windows)]
    let dacl = match source {
        Some(source) if !private => SourceDacl::read(source).map_err(permission_error)?,
        _ => None,
    };
    #[cfg(windows)]
    if private {
        return create_private_file(path);
    }
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private || source.is_some() {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(windows)]
    if dacl.is_some() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC};
        opts.access_mode(FILE_GENERIC_WRITE | WRITE_DAC);
    }
    let mut cleanup = TempFileGuard { path: None };
    #[cfg(windows)]
    let file = if dacl.is_some() {
        opts.open(path).map_err(permission_error)?
    } else {
        opts.open(path)?
    };
    #[cfg(not(windows))]
    let file = opts.open(path)?;
    cleanup.path = Some(path.to_owned());
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    if let Some(dacl) = dacl {
        dacl.apply(&file).map_err(permission_error)?;
    }
    cleanup.disarm();
    Ok(file)
}

/// Write `target` via a sibling `.rpm_tmp_<hex>.part` file, flush + `sync_all`,
/// close the handle, and atomically rename into place.
pub fn atomic_write<F>(target: &Path, write_fn: F) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, None, false, false, None, write_fn)
}

/// Atomically write a sensitive file (e.g. recovery phrase or HTML recovery sheet).
/// On Unix, creates the staging file with `0o600` permissions before writing any bytes;
/// on Windows, applies an owner-only protected DACL (`D:P(A;;FA;;;<current-user>)`) on
/// the open file handle before writing any bytes.
pub fn atomic_write_private<F>(target: &Path, write_fn: F) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, None, true, false, None, write_fn)
}

/// Atomically create a sensitive file without overwriting an existing destination.
/// Fails with `StorageError::Io(ErrorKind::AlreadyExists)` if `target` already exists
/// (including under concurrent creation races via atomic no-replace rename).
pub fn atomic_write_private_new<F>(target: &Path, write_fn: F) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, None, true, true, None, write_fn)
}

pub(crate) fn atomic_write_tracked<F>(
    target: &Path,
    exclusion: Option<&OutputExclusion>,
    write_fn: F,
) -> Result<(), StorageError>
where
    F: FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
{
    atomic_write_impl(target, exclusion, false, true, None, write_fn)
}

/// Refuse an existing output before the long part of the work, and again at publication.
pub(crate) fn write_output(
    target: &Path,
    overwrite: bool,
    write_fn: impl FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    if overwrite {
        return atomic_write(target, write_fn);
    }
    if fs::symlink_metadata(target).is_ok() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "output already exists / Çıktı dosyası zaten var: {}",
                target.display()
            ),
        )
        .into());
    }
    atomic_write_tracked(target, None, write_fn)
}

/// Replace only an explicitly authorized destination, tracking staging during packing.
pub(crate) fn atomic_replace_tracked(
    target: &Path,
    exclusion: Option<&OutputExclusion>,
    lock: Option<VaultLock>,
    write_fn: impl FnOnce(&mut BufWriter<File>) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    atomic_write_impl(target, exclusion, false, false, lock, write_fn)
}

fn atomic_write_impl<F>(
    target: &Path,
    exclusion: Option<&OutputExclusion>,
    private: bool,
    no_replace: bool,
    lock: Option<VaultLock>,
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

    let source = if private || no_replace {
        None
    } else {
        match fs::symlink_metadata(target) {
            Ok(meta) => meta.is_file().then_some(target),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        }
    };
    let file = open_stage(&temp_path, private, source)?;
    let mut guard = TempFileGuard::new(temp_path.clone());
    {
        let mut writer = BufWriter::with_capacity(256 * 1024, file);
        write_fn(&mut writer)?;
        writer.flush()?;
        let inner = writer.into_inner().map_err(|e| e.into_error())?;
        #[cfg(unix)]
        if let Some(source) = source {
            copy_mode(source, &inner)?;
        }
        inner.sync_all()?;
        drop(inner); // Must drop before rename on Windows.
    }
    if no_replace {
        rename_noreplace(&temp_path, target)?;
    } else {
        if let Some(lock) = lock {
            lock.release_and_check()?;
        }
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

    #[cfg(windows)]
    #[test]
    fn inherited_only_dacl_does_not_require_write_dac() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inherited");
        fs::write(&path, b"data").unwrap();
        assert!(SourceDacl::read(&path).unwrap().is_none());
        atomic_write_private(&path, |_| Ok(())).unwrap();
        assert!(SourceDacl::read(&path).unwrap().is_some());
    }

    #[test]
    fn a_part_is_moved_without_replacing_another_file() {
        let dir = tempfile::tempdir().unwrap();
        let [src, dst] = ["src", "dst"].map(|name| dir.path().join(name));
        fs::write(&src, b"part").unwrap();
        move_part(&src, &dst).unwrap();
        assert!(!src.exists() && fs::read(&dst).unwrap() == b"part");
        fs::write(&src, b"other").unwrap();
        let err = move_part(&src, &dst).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        #[cfg(unix)]
        {
            let err = rename_if_absent(&src, &dst).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        }
        assert_eq!(fs::read(&dst).unwrap(), b"part");
    }

    #[cfg(unix)]
    #[test]
    fn rename_without_hard_links_still_never_replaces_a_file() {
        for code in [libc::EPERM, libc::ENOSYS, libc::EOPNOTSUPP, libc::EIO] {
            let dir = tempfile::tempdir().unwrap();
            let [src, dst] = ["src", "dst"].map(|name| dir.path().join(name));
            fs::write(&src, b"new").unwrap();
            let no_link = |_: &Path, _: &Path| Err(io::Error::from_raw_os_error(code));
            let result = rename_noreplace_with_link(&src, &dst, no_link);
            if code == libc::EIO {
                assert_eq!(result.unwrap_err().raw_os_error(), Some(code));
                assert!(src.exists() && !dst.exists());
                continue;
            }
            result.unwrap();
            assert_eq!(fs::read(&dst).unwrap(), b"new");
            assert!(!src.exists());
            fs::write(&src, b"other").unwrap();
            let err = rename_noreplace_with_link(&src, &dst, no_link).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert_eq!(fs::read(&dst).unwrap(), b"new");
            assert_eq!(fs::read(&src).unwrap(), b"other");
        }
    }

    #[cfg(unix)]
    #[test]
    fn mode_copy_skips_equal_modes_and_only_ignores_unsupported_chmod() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("original");
        let source = File::create(&path).unwrap();
        let stage = File::create(dir.path().join("stage")).unwrap();
        for file in [&source, &stage] {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        copy_mode_with(&path, &stage, |_| panic!("unnecessary fchmod")).unwrap();
        source
            .set_permissions(fs::Permissions::from_mode(0o640))
            .unwrap();
        for code in [libc::ENOSYS, libc::EOPNOTSUPP, libc::EACCES] {
            let result = copy_mode_with(&path, &stage, |mode| {
                assert_eq!(mode, 0o640);
                Err(io::Error::from_raw_os_error(code))
            });
            if code == libc::EACCES {
                assert_eq!(result.unwrap_err().raw_os_error(), Some(code));
            } else {
                result.unwrap();
            }
        }
    }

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
    #[test]
    fn private_file_is_restricted_before_the_first_byte() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("new.txt");
        let file = create_private_file(&path).unwrap();
        assert_private_acl(&path);
        // The open handle is exclusive as well.
        assert!(File::open(&path).is_err());
        drop(file);
        let err = create_private_file(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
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

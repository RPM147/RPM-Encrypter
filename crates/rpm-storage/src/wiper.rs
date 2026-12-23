//! Best-effort secure file and directory wiping (never follows symlinks, preserves hard links
//! and files modified or added after archive packing).

use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand::rngs::OsRng;
use rand::{rngs::StdRng, RngCore, SeedableRng};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::split::{path_dedup_key, PathDedupKey};

const WIPE_CHUNK: usize = 1024 * 1024;
const HASH_CHUNK: usize = 256 * 1024;

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// Convert long Windows paths (`>= 240` UTF-16 code units once resolved) to verbatim `\\?\` form
/// so deep 128-component archive trees work regardless of the OS `LongPathsEnabled` registry
/// setting, including when invoked via relative paths from a deep working directory.
#[cfg(windows)]
pub(crate) fn long_fs_path(path: &Path) -> Cow<'_, Path> {
    use std::os::windows::ffi::OsStrExt;

    if path.is_absolute() && path.as_os_str().len() < 240 {
        return Cow::Borrowed(path);
    }
    let s = path.as_os_str().to_string_lossy();
    if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
        return Cow::Borrowed(path);
    }
    if path.is_absolute() && path.as_os_str().encode_wide().count() < 240 {
        return Cow::Borrowed(path);
    }
    let abs = match std::path::absolute(path) {
        Ok(p) => p,
        Err(_) => return Cow::Borrowed(path),
    };
    if abs.as_os_str().encode_wide().count() < 240 {
        return Cow::Borrowed(path);
    }
    let abs_str = abs.as_os_str().to_string_lossy();
    if abs_str.starts_with(r"\\?\") || abs_str.starts_with(r"\\.\") {
        return Cow::Owned(abs);
    }
    if let Some(unc_rest) = abs_str.strip_prefix(r"\\") {
        let mut out = std::ffi::OsString::from(r"\\?\UNC\");
        out.push(unc_rest);
        Cow::Owned(PathBuf::from(out))
    } else {
        let mut out = std::ffi::OsString::from(r"\\?\");
        out.push(abs.as_os_str());
        Cow::Owned(PathBuf::from(out))
    }
}

#[cfg(not(windows))]
pub(crate) fn long_fs_path(path: &Path) -> Cow<'_, Path> {
    Cow::Borrowed(path)
}

/// Platform-native stable file identity (volume serial + 128-bit NTFS/ReFS file ID on Windows;
/// device + inode on Unix).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub volume_id: u64,
    pub file_id: u64,
    pub file_id_high: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileHandleInfo {
    pub is_file: bool,
    pub identity: FileIdentity,
    pub nlink: u64,
    pub len: u64,
}

#[cfg(windows)]
pub(crate) fn file_handle_info(file: &File) -> io::Result<FileHandleInfo> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO,
    };

    let handle = file.as_raw_handle() as HANDLE;
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }

    // Prefer 128-bit FileIdInfo (required for ReFS; supported on NTFS/Win8+) and fall back to
    // 64-bit BY_HANDLE_FILE_INFORMATION on filesystems that do not support FileIdInfo.
    let mut id_info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok_id = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            (&mut id_info as *mut FILE_ID_INFO).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    let identity = if ok_id != 0 {
        let lo = u64::from_le_bytes(id_info.FileId.Identifier[..8].try_into().unwrap_or([0; 8]));
        let hi = u64::from_le_bytes(
            id_info.FileId.Identifier[8..16]
                .try_into()
                .unwrap_or([0; 8]),
        );
        FileIdentity {
            volume_id: id_info.VolumeSerialNumber,
            file_id: lo,
            file_id_high: hi,
        }
    } else {
        FileIdentity {
            volume_id: u64::from(info.dwVolumeSerialNumber),
            file_id: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
            file_id_high: 0,
        }
    };

    Ok(FileHandleInfo {
        identity,
        is_file: info.dwFileAttributes
            & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_DIRECTORY
            == 0,
        nlink: u64::from(info.nNumberOfLinks),
        len: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
    })
}

#[cfg(unix)]
pub(crate) fn file_handle_info(file: &File) -> io::Result<FileHandleInfo> {
    use std::os::unix::fs::MetadataExt;

    let meta = file.metadata()?;
    Ok(FileHandleInfo {
        is_file: meta.is_file(),
        identity: FileIdentity {
            volume_id: meta.dev(),
            file_id: meta.ino(),
            file_id_high: 0,
        },
        nlink: meta.nlink(),
        len: meta.len(),
    })
}

#[cfg(not(any(windows, unix)))]
pub(crate) fn file_handle_info(_file: &File) -> io::Result<FileHandleInfo> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "file identity inspection is not supported on this platform",
    ))
}

pub(crate) enum OpenRegularError {
    Symlink,
    Io(io::Error),
}

/// Drop terminal separators and dot components without resolving links or "..".
/// Keeping a final slash can cause even symlink_metadata to follow a directory link.
pub(crate) fn normalized_input(path: &Path) -> &Path {
    path.components().as_path()
}

/// Inspect the entry itself. Cloud placeholders are also reparse points on Windows.
#[cfg(windows)]
pub(crate) fn is_link_or_junction(path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES,
    };
    if meta.file_type().is_symlink() {
        return Ok(true);
    }
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(false);
    }
    let file = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(long_fs_path(path))?;
    windows_is_symlink_reparse(&file)
}

#[cfg(not(windows))]
pub(crate) fn is_link_or_junction(_path: &Path, meta: &fs::Metadata) -> io::Result<bool> {
    Ok(meta.file_type().is_symlink())
}

/// Accept a directory at the requested location, excluding links and junctions.
pub fn is_real_directory(path: &Path) -> bool {
    let path = normalized_input(path);
    fs::symlink_metadata(long_fs_path(path))
        .is_ok_and(|meta| meta.is_dir() && matches!(is_link_or_junction(path, &meta), Ok(false)))
}

#[cfg(windows)]
fn windows_is_symlink_reparse(file: &File) -> io::Result<bool> {
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileAttributeTagInfo, GetFileInformationByHandleEx, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO,
    };

    const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
    const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;

    let meta = file.metadata()?;
    if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0 {
        return Ok(false);
    }

    let mut tag_info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle() as HANDLE,
            FileAttributeTagInfo,
            (&mut tag_info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(matches!(
        tag_info.ReparseTag,
        IO_REPARSE_TAG_SYMLINK | IO_REPARSE_TAG_MOUNT_POINT
    ))
}

fn open_regular_with_metadata(
    path: &Path,
    writable: bool,
    share_write: bool,
    request_delete: bool,
    allow_share_delete: bool,
) -> Result<(File, Option<fs::Metadata>), OpenRegularError> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        use windows_sys::Win32::Storage::FileSystem::{
            DELETE, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_READ,
            FILE_GENERIC_WRITE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let fs_path = long_fs_path(path);
        let mut share = FILE_SHARE_READ;
        if share_write {
            share |= FILE_SHARE_WRITE;
        }
        if allow_share_delete {
            share |= FILE_SHARE_DELETE;
        }

        let open_once = |reparse_flag: bool| -> io::Result<File> {
            let mut opts = OpenOptions::new();
            if request_delete {
                let mut access = FILE_GENERIC_READ | DELETE;
                if writable {
                    access |= FILE_GENERIC_WRITE;
                }
                opts.access_mode(access);
            } else {
                opts.read(true).write(writable);
            }
            opts.share_mode(share);
            if reparse_flag {
                opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            opts.open(&fs_path)
        };

        let file = open_once(true).map_err(OpenRegularError::Io)?;

        let meta = file.metadata().map_err(OpenRegularError::Io)?;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
            return Ok((file, Some(meta)));
        }
        if windows_is_symlink_reparse(&file).map_err(OpenRegularError::Io)? {
            return Err(OpenRegularError::Symlink);
        }
        // Benign non-symlink reparse point (e.g. cloud placeholder): reopen normally so reads hydrate.
        drop(file);
        let reopened = open_once(false).map_err(OpenRegularError::Io)?;
        if windows_is_symlink_reparse(&reopened).map_err(OpenRegularError::Io)? {
            return Err(OpenRegularError::Symlink);
        }
        Ok((reopened, None))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        let _ = (share_write, request_delete, allow_share_delete);
        match OpenOptions::new()
            .read(true)
            .write(writable)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(f) => Ok((f, None)),
            Err(err) if err.raw_os_error() == Some(libc::ELOOP) => Err(OpenRegularError::Symlink),
            Err(err) => Err(OpenRegularError::Io(err)),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (share_write, request_delete, allow_share_delete);
        OpenOptions::new()
            .read(true)
            .write(writable)
            .open(path)
            .map(|f| (f, None))
            .map_err(OpenRegularError::Io)
    }
}

fn open_regular_file_opts(
    path: &Path,
    writable: bool,
    share_write: bool,
    request_delete: bool,
    allow_share_delete: bool,
) -> Result<File, OpenRegularError> {
    open_regular_with_metadata(
        path,
        writable,
        share_write,
        request_delete,
        allow_share_delete,
    )
    .map(|(file, _)| file)
}

/// Delete an already-verified open file handle atomically on Windows via
/// `SetFileInformationByHandle` (`FileDispositionInfoEx` with POSIX unlink semantics,
/// falling back to `FileDispositionInfo`), eliminating path-based TOCTOU after overwrite.
/// On Unix, drops the handle and unlinks `fs_path` (paired with `unix_path_identity_changed`).
#[cfg(windows)]
fn delete_open_file(file: File, _fs_path: &Path) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, FileDispositionInfoEx, SetFileInformationByHandle,
        FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO,
        FILE_DISPOSITION_INFO_EX,
    };

    let handle = file.as_raw_handle() as HANDLE;
    let ex = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    let ok_ex = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfoEx,
            (&ex as *const FILE_DISPOSITION_INFO_EX).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        )
    };
    if ok_ex != 0 {
        drop(file);
        return Ok(());
    }

    let info = FILE_DISPOSITION_INFO { DeleteFile: 1 };
    let ok = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    let res = if ok != 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    };
    drop(file);
    res
}

#[cfg(not(windows))]
fn delete_open_file(file: File, fs_path: &Path) -> io::Result<()> {
    drop(file);
    fs::remove_file(fs_path)
}

/// Open a regular file read-only without following symlinks (used by packager to close
/// symlink-swap TOCTOU windows between `symlink_metadata` and `File::open`).
pub(crate) fn open_regular_nofollow_readonly(
    path: &Path,
) -> Result<(File, fs::Metadata), OpenRegularError> {
    let (file, metadata) = open_regular_with_metadata(path, false, true, false, true)?;
    let metadata = match metadata {
        Some(m) => m,
        None => file.metadata().map_err(OpenRegularError::Io)?,
    };
    Ok((file, metadata))
}

#[cfg(unix)]
fn unix_path_identity_changed(fs_path: &Path, expected: FileIdentity) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(fs_path).is_ok_and(|curr_meta| {
        curr_meta.file_type().is_symlink()
            || !curr_meta.is_file()
            || curr_meta.dev() != expected.volume_id
            || curr_meta.ino() != expected.file_id
    })
}

#[cfg(not(unix))]
fn unix_path_identity_changed(_fs_path: &Path, _expected: FileIdentity) -> bool {
    false
}

fn inspect_unwritable_change(
    hash_buf: &mut [u8],
    path: &Path,
    rec: &PackedFileRecord,
    cancel: Option<&AtomicBool>,
) -> Result<Option<WipePreservedReason>, StorageError> {
    let mut ro = match open_regular_file_opts(path, false, true, false, true) {
        Ok(f) => f,
        Err(OpenRegularError::Symlink) => return Ok(Some(WipePreservedReason::IdentityChanged)),
        Err(OpenRegularError::Io(_)) => return Ok(None),
    };
    let Ok(info) = file_handle_info(&ro) else {
        return Ok(None);
    };
    if !info.is_file || info.identity != rec.identity {
        return Ok(Some(WipePreservedReason::IdentityChanged));
    }
    if info.len != rec.size {
        return Ok(Some(WipePreservedReason::ContentChanged));
    }
    match hash_open_file(hash_buf, &mut ro, cancel) {
        Ok((actual_len, actual_sha)) => {
            if actual_len != rec.size || actual_sha != rec.sha256 {
                Ok(Some(WipePreservedReason::ContentChanged))
            } else {
                Ok(None)
            }
        }
        Err(StorageError::Cancelled) => Err(StorageError::Cancelled),
        Err(_) => Ok(None),
    }
}

fn hash_open_file(
    buf: &mut [u8],
    file: &mut File,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, [u8; 32]), StorageError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();

    let mut total = 0u64;
    loop {
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        let n = file.read(buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize().into()))
}

fn overwrite_open_file(
    buf: &mut Zeroizing<Vec<u8>>,
    file: &mut File,
    len: u64,
    passes: u8,
    cancel: Option<&AtomicBool>,
    abandon: bool,
) -> Result<(), StorageError> {
    if len == 0 {
        return Ok(());
    }
    let needed = len.min(WIPE_CHUNK as u64) as usize;
    if buf.len() < needed {
        *buf = Zeroizing::new(vec![0; needed]);
    }
    for pass in 0..passes {
        file.seek(SeekFrom::Start(0))?;
        let mut rng = {
            let mut seed = Zeroizing::new([0u8; 32]);
            OsRng.try_fill_bytes(&mut *seed).map_err(io::Error::other)?;
            StdRng::from_seed(*seed)
        };
        let mut remaining = len;
        while remaining > 0 {
            let step = remaining.min(buf.len() as u64) as usize;
            rng.fill_bytes(&mut buf[..step]);
            // Once a pass starts, finish it and let the caller unlink the file. Staging files are
            // deleted in any case, so there a pass can be abandoned.
            if (remaining == len || abandon) && is_cancelled(cancel) {
                return if pass == 0 {
                    Err(StorageError::Cancelled)
                } else {
                    Ok(())
                };
            }
            file.write_all(&buf[..step])?;
            #[cfg(test)]
            cancellation_tests::after_write(cancel);
            remaining -= step as u64;
        }
        file.sync_all()?;
        if is_cancelled(cancel) {
            break;
        }
    }
    Ok(())
}

/// Cryptographically verified snapshot of a regular file actually streamed into a vault archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedFileRecord {
    pub path: PathBuf,
    pub identity: FileIdentity,
    pub size: u64,
    pub sha256: [u8; 32],
}

/// Exact set of files and directories archived during an encryption run.
///
/// Directories are stored in pre-order (parents before children), so wiping removes
/// directories in reverse order (deepest children first) only when they are empty.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PackedWipePlan {
    pub files: Vec<PackedFileRecord>,
    pub dirs: Vec<PathBuf>,
}

impl PackedWipePlan {
    pub fn is_empty(&self) -> bool {
        self.files.is_empty() && self.dirs.is_empty()
    }

    pub fn extend(&mut self, other: PackedWipePlan) {
        self.files.extend(other.files);
        self.dirs.extend(other.dirs);
    }
}

/// Outcome of wiping a single path via [`SecureWiper::wipe_file_detailed`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileWipeOutcome {
    /// Single-link regular file was overwritten and unlinked.
    Wiped,
    /// File had multiple hard links; overwrite was skipped to protect the other link(s)
    /// and only the selected directory entry was unlinked.
    UnlinkedWithoutOverwrite { hard_links: u64 },
    /// Symlink was unlinked without touching its target.
    SymlinkUnlinked,
    /// Target was not a regular file (nothing changed).
    SkippedNonFile,
}

/// Why a source path was preserved untouched instead of deleted during [`SecureWiper::wipe_packed_plan`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WipePreservedReason {
    /// File identity (inode / volume+file index) or entry type changed after packing.
    IdentityChanged,
    /// File size or SHA-256 content changed after packing.
    ContentChanged,
    /// Entry was not part of the packed archive (e.g. created after packing or skipped symlink).
    NotArchived,
    /// Directory was kept because it still contains preserved or unarchived entries.
    DirectoryNotEmpty,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WipePreservedEntry {
    pub path: PathBuf,
    pub reason: WipePreservedReason,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WipeHardLinkNotice {
    pub path: PathBuf,
    pub hard_links: u64,
}

/// Detailed audit trail returned by [`SecureWiper::wipe_packed_plan`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WipeReport {
    /// Cancellation stops further work without discarding completed entries.
    pub cancelled: bool,
    pub wiped_files: usize,
    pub removed_dirs: usize,
    pub hard_link_notices: Vec<WipeHardLinkNotice>,
    pub preserved: Vec<WipePreservedEntry>,
    pub errors: Vec<(PathBuf, String)>,
}

impl WipeReport {
    pub fn has_notices(&self) -> bool {
        self.cancelled
            || !self.hard_link_notices.is_empty()
            || !self.preserved.is_empty()
            || !self.errors.is_empty()
    }

    pub fn merge(&mut self, other: WipeReport) {
        self.cancelled |= other.cancelled;
        self.wiped_files += other.wiped_files;
        self.removed_dirs += other.removed_dirs;
        self.hard_link_notices.extend(other.hard_link_notices);
        self.preserved.extend(other.preserved);
        self.errors.extend(other.errors);
    }
}

pub struct SecureWiper {
    pub passes: u8,
    /// Stop inside a pass when cancelled. The caller deletes the files itself.
    abandon: bool,
}

impl Default for SecureWiper {
    fn default() -> Self {
        Self::new(1)
    }
}

impl SecureWiper {
    pub fn new(passes: u8) -> Self {
        Self {
            passes: passes.max(1),
            abandon: false,
        }
    }

    pub fn wipe_file(&self, path: &Path) -> Result<(), StorageError> {
        self.wipe_file_cancellable(path, None)
    }

    pub fn wipe_file_cancellable(
        &self,
        path: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), StorageError> {
        let _ = self.wipe_file_detailed(path, cancel)?;
        Ok(())
    }

    /// Securely wipe a single file, skipping overwrite when the open handle has multiple hard
    /// links (`nlink > 1`) so sibling hard links keep their original bytes untouched.
    pub fn wipe_file_detailed(
        &self,
        path: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<FileWipeOutcome, StorageError> {
        self.wipe_file_detailed_buffered(path, cancel, &mut Zeroizing::new(Vec::new()))
    }
    fn wipe_file_detailed_buffered(
        &self,
        path: &Path,
        cancel: Option<&AtomicBool>,
        overwrite_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<FileWipeOutcome, StorageError> {
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        let fs_path = long_fs_path(path);
        let meta = fs::symlink_metadata(&fs_path)?;
        if meta.file_type().is_symlink() {
            fs::remove_file(&fs_path)?;
            return Ok(FileWipeOutcome::SymlinkUnlinked);
        }
        if !meta.is_file() {
            return Ok(FileWipeOutcome::SkippedNonFile);
        }

        // Inspect read-only FIRST (allowing concurrent readers/writers, requesting DELETE so
        // multi-link or zero-byte files can be unlinked directly via this handle on Windows).
        let ro = match open_regular_file_opts(path, false, true, true, true) {
            Ok(f) => f,
            Err(OpenRegularError::Symlink) => {
                fs::remove_file(&fs_path)?;
                return Ok(FileWipeOutcome::SymlinkUnlinked);
            }
            Err(OpenRegularError::Io(err)) => return Err(StorageError::Io(err)),
        };
        let info = file_handle_info(&ro)?;
        if !info.is_file {
            return Ok(FileWipeOutcome::SkippedNonFile);
        }

        if info.nlink > 1 {
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            delete_open_file(ro, &fs_path)?;
            return Ok(FileWipeOutcome::UnlinkedWithoutOverwrite {
                hard_links: info.nlink,
            });
        }
        if info.nlink == 0 {
            return Ok(FileWipeOutcome::SkippedNonFile);
        }
        if info.len == 0 {
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            delete_open_file(ro, &fs_path)?;
            return Ok(FileWipeOutcome::Wiped);
        }
        drop(ro);

        // Phase 2: open writable with DELETE access and WITHOUT FILE_SHARE_DELETE or
        // FILE_SHARE_WRITE on Windows so no other process can rename/unlink/modify the file
        // while we overwrite and dispose of this exact handle.
        let mut wf = match open_regular_file_opts(path, true, false, true, false) {
            Ok(f) => f,
            Err(OpenRegularError::Symlink) => {
                fs::remove_file(&fs_path)?;
                return Ok(FileWipeOutcome::SymlinkUnlinked);
            }
            Err(OpenRegularError::Io(err)) => return Err(StorageError::Io(err)),
        };
        let winfo = file_handle_info(&wf)?;
        if !winfo.is_file {
            return Ok(FileWipeOutcome::SkippedNonFile);
        }
        if winfo.nlink > 1 {
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            delete_open_file(wf, &fs_path)?;
            return Ok(FileWipeOutcome::UnlinkedWithoutOverwrite {
                hard_links: winfo.nlink,
            });
        }
        if winfo.nlink == 0 {
            drop(wf);
            return Ok(FileWipeOutcome::SkippedNonFile);
        }

        if winfo.len > 0 {
            overwrite_open_file(
                overwrite_buf,
                &mut wf,
                winfo.len,
                self.passes,
                cancel,
                self.abandon,
            )?;
        } else if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        delete_open_file(wf, &fs_path)?;
        Ok(FileWipeOutcome::Wiped)
    }

    /// Wipe ONLY the exact files verified to match the archived snapshot (`identity`, `size`,
    /// `sha256`) and prune archived directories only when completely empty.
    ///
    /// - Files whose identity or content changed after packing are preserved untouched.
    /// - Files or subdirectories added after packing are never deleted, and their parent
    ///   directories are preserved intact.
    /// - Files with multiple hard links (`nlink > 1`) skip overwriting to protect other links
    ///   and unlink only the archived path, reporting the skip in [`WipeReport::hard_link_notices`].
    pub fn wipe_packed_plan(
        &self,
        plan: &PackedWipePlan,
        cancel: Option<&AtomicBool>,
    ) -> Result<WipeReport, StorageError> {
        let mut report = WipeReport::default();
        match self.wipe_packed_plan_into(plan, cancel, &mut report) {
            Ok(()) => report.cancelled = is_cancelled(cancel),
            Err(StorageError::Cancelled) => report.cancelled = true,
            Err(err) => return Err(err),
        }
        Ok(report)
    }

    fn wipe_packed_plan_into(
        &self,
        plan: &PackedWipePlan,
        cancel: Option<&AtomicBool>,
        report: &mut WipeReport,
    ) -> Result<(), StorageError> {
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }

        let hash_buf = &mut Zeroizing::new(vec![0; HASH_CHUNK])[..];
        let overwrite_buf = &mut Zeroizing::new(Vec::new());
        let mut handled_file_keys: HashSet<PathDedupKey> = HashSet::with_capacity(plan.files.len());
        let mut reported_preserved_keys: HashSet<PathDedupKey> = HashSet::new();

        for rec in &plan.files {
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            let key = path_dedup_key(&rec.path);
            if !handled_file_keys.insert(key.clone()) {
                continue;
            }

            let fs_path = long_fs_path(&rec.path);
            let meta = match fs::symlink_metadata(&fs_path) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            if meta.file_type().is_symlink() || !meta.is_file() {
                report.preserved.push(WipePreservedEntry {
                    path: rec.path.clone(),
                    reason: WipePreservedReason::IdentityChanged,
                });
                reported_preserved_keys.insert(key);
                continue;
            }

            // Phase 1: Inspect read-only (sharing reads & writes, requesting DELETE on Windows so
            // verified hard-linked / zero-byte files can be unlinked via this exact handle).
            let mut ro = match open_regular_file_opts(&rec.path, false, true, true, true) {
                Ok(f) => f,
                Err(OpenRegularError::Symlink) => {
                    report.preserved.push(WipePreservedEntry {
                        path: rec.path.clone(),
                        reason: WipePreservedReason::IdentityChanged,
                    });
                    reported_preserved_keys.insert(key);
                    continue;
                }
                Err(OpenRegularError::Io(err)) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(OpenRegularError::Io(err)) => {
                    if let Some(reason) =
                        inspect_unwritable_change(hash_buf, &rec.path, rec, cancel)?
                    {
                        report.preserved.push(WipePreservedEntry {
                            path: rec.path.clone(),
                            reason,
                        });
                    } else {
                        report.errors.push((rec.path.clone(), err.to_string()));
                    }
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            let info = match file_handle_info(&ro) {
                Ok(info) => info,
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            if !info.is_file || info.identity != rec.identity {
                report.preserved.push(WipePreservedEntry {
                    path: rec.path.clone(),
                    reason: WipePreservedReason::IdentityChanged,
                });
                reported_preserved_keys.insert(key);
                continue;
            }

            if info.len != rec.size {
                report.preserved.push(WipePreservedEntry {
                    path: rec.path.clone(),
                    reason: WipePreservedReason::ContentChanged,
                });
                reported_preserved_keys.insert(key);
                continue;
            }

            if info.nlink == 0 {
                drop(ro);
                continue;
            }

            // Hard-linked or zero-byte files never need write access: verify digest read-only,
            // then unlink only the selected path.
            if info.nlink > 1 || info.len == 0 {
                let (actual_len, actual_sha) = match hash_open_file(hash_buf, &mut ro, cancel) {
                    Ok(res) => res,
                    Err(StorageError::Cancelled) => return Err(StorageError::Cancelled),
                    Err(err) => {
                        report.errors.push((rec.path.clone(), err.to_string()));
                        reported_preserved_keys.insert(key);
                        continue;
                    }
                };

                if actual_len != rec.size || actual_sha != rec.sha256 {
                    report.preserved.push(WipePreservedEntry {
                        path: rec.path.clone(),
                        reason: WipePreservedReason::ContentChanged,
                    });
                    reported_preserved_keys.insert(key);
                    continue;
                }

                if unix_path_identity_changed(&fs_path, rec.identity) {
                    drop(ro);
                    report.preserved.push(WipePreservedEntry {
                        path: rec.path.clone(),
                        reason: WipePreservedReason::IdentityChanged,
                    });
                    reported_preserved_keys.insert(key);
                    continue;
                }

                if is_cancelled(cancel) {
                    return Err(StorageError::Cancelled);
                }
                match delete_open_file(ro, &fs_path) {
                    Ok(()) => {
                        if info.nlink > 1 {
                            report.hard_link_notices.push(WipeHardLinkNotice {
                                path: rec.path.clone(),
                                hard_links: info.nlink,
                            });
                        } else {
                            report.wiped_files += 1;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        report.errors.push((rec.path.clone(), err.to_string()));
                        reported_preserved_keys.insert(key);
                    }
                }
                continue;
            }

            // Phase 2: Single-link non-empty file — open writable with DELETE access and WITHOUT
            // FILE_SHARE_DELETE or FILE_SHARE_WRITE on Windows so no other process can swap or
            // modify the file while we re-verify, overwrite, and dispose of this exact handle.
            drop(ro);
            let mut wf = match open_regular_file_opts(&rec.path, true, false, true, false) {
                Ok(f) => f,
                Err(OpenRegularError::Symlink) => {
                    report.preserved.push(WipePreservedEntry {
                        path: rec.path.clone(),
                        reason: WipePreservedReason::IdentityChanged,
                    });
                    reported_preserved_keys.insert(key);
                    continue;
                }
                Err(OpenRegularError::Io(err)) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(OpenRegularError::Io(err)) => {
                    if let Some(reason) =
                        inspect_unwritable_change(hash_buf, &rec.path, rec, cancel)?
                    {
                        report.preserved.push(WipePreservedEntry {
                            path: rec.path.clone(),
                            reason,
                        });
                    } else {
                        report.errors.push((rec.path.clone(), err.to_string()));
                    }
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            let winfo = match file_handle_info(&wf) {
                Ok(info) => info,
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            if !winfo.is_file || winfo.identity != rec.identity {
                report.preserved.push(WipePreservedEntry {
                    path: rec.path.clone(),
                    reason: WipePreservedReason::IdentityChanged,
                });
                reported_preserved_keys.insert(key);
                continue;
            }

            if winfo.len != rec.size {
                report.preserved.push(WipePreservedEntry {
                    path: rec.path.clone(),
                    reason: WipePreservedReason::ContentChanged,
                });
                reported_preserved_keys.insert(key);
                continue;
            }

            if winfo.nlink == 0 {
                drop(wf);
                continue;
            }

            let (actual_len, actual_sha) = match hash_open_file(hash_buf, &mut wf, cancel) {
                Ok(res) => res,
                Err(StorageError::Cancelled) => return Err(StorageError::Cancelled),
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            if actual_len != rec.size || actual_sha != rec.sha256 {
                report.preserved.push(WipePreservedEntry {
                    path: rec.path.clone(),
                    reason: WipePreservedReason::ContentChanged,
                });
                reported_preserved_keys.insert(key);
                continue;
            }

            // Re-check link count immediately before overwriting in case a hard link was added.
            let pre_overwrite_info = match file_handle_info(&wf) {
                Ok(info) => info,
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };
            if pre_overwrite_info.nlink > 1 {
                if unix_path_identity_changed(&fs_path, rec.identity) {
                    drop(wf);
                    report.preserved.push(WipePreservedEntry {
                        path: rec.path.clone(),
                        reason: WipePreservedReason::IdentityChanged,
                    });
                    reported_preserved_keys.insert(key);
                    continue;
                }
                if is_cancelled(cancel) {
                    return Err(StorageError::Cancelled);
                }
                match delete_open_file(wf, &fs_path) {
                    Ok(()) => {
                        report.hard_link_notices.push(WipeHardLinkNotice {
                            path: rec.path.clone(),
                            hard_links: pre_overwrite_info.nlink,
                        });
                    }
                    Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                    Err(err) => {
                        report.errors.push((rec.path.clone(), err.to_string()));
                        reported_preserved_keys.insert(key);
                    }
                }
                continue;
            }

            if pre_overwrite_info.nlink == 0 {
                drop(wf);
                continue;
            }

            if pre_overwrite_info.len > 0 {
                match overwrite_open_file(
                    overwrite_buf,
                    &mut wf,
                    pre_overwrite_info.len,
                    self.passes,
                    cancel,
                    self.abandon,
                ) {
                    Ok(()) => {}
                    Err(StorageError::Cancelled) => return Err(StorageError::Cancelled),
                    Err(err) => {
                        report.errors.push((rec.path.clone(), err.to_string()));
                        reported_preserved_keys.insert(key);
                        continue;
                    }
                }
            }

            if unix_path_identity_changed(&fs_path, rec.identity) {
                drop(wf);
                report.preserved.push(WipePreservedEntry {
                    path: rec.path.clone(),
                    reason: WipePreservedReason::IdentityChanged,
                });
                reported_preserved_keys.insert(key);
                continue;
            }

            if pre_overwrite_info.len == 0 && is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            match delete_open_file(wf, &fs_path) {
                Ok(()) => report.wiped_files += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                }
            }
        }

        let mut handled_dir_keys: HashSet<PathDedupKey> = HashSet::with_capacity(plan.dirs.len());
        for dir in plan.dirs.iter().rev() {
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            let dir_key = path_dedup_key(dir);
            if !handled_dir_keys.insert(dir_key.clone()) {
                continue;
            }

            let fs_dir = long_fs_path(dir);
            let meta = match fs::symlink_metadata(&fs_dir) {
                Ok(m) => m,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    report.errors.push((dir.clone(), err.to_string()));
                    reported_preserved_keys.insert(dir_key);
                    continue;
                }
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                report.preserved.push(WipePreservedEntry {
                    path: dir.clone(),
                    reason: WipePreservedReason::IdentityChanged,
                });
                reported_preserved_keys.insert(dir_key);
                continue;
            }

            let mut remaining_children = Vec::new();
            let mut dir_read_failed = false;
            match fs::read_dir(&fs_dir) {
                Ok(entries) => {
                    for entry in entries {
                        if is_cancelled(cancel) {
                            return Err(StorageError::Cancelled);
                        }
                        match entry {
                            Ok(e) => remaining_children.push(dir.join(e.file_name())),
                            Err(err) => {
                                report.errors.push((dir.clone(), err.to_string()));
                                dir_read_failed = true;
                            }
                        }
                    }
                }
                Err(err) => {
                    report.errors.push((dir.clone(), err.to_string()));
                    reported_preserved_keys.insert(dir_key);
                    continue;
                }
            }

            let has_remaining_children = !remaining_children.is_empty();
            if has_remaining_children || dir_read_failed {
                remaining_children.sort();
                for child in remaining_children {
                    let child_key = path_dedup_key(&child);
                    if reported_preserved_keys.insert(child_key) {
                        report.preserved.push(WipePreservedEntry {
                            path: child,
                            reason: WipePreservedReason::NotArchived,
                        });
                    }
                }
                if reported_preserved_keys.insert(dir_key) && has_remaining_children {
                    report.preserved.push(WipePreservedEntry {
                        path: dir.clone(),
                        reason: WipePreservedReason::DirectoryNotEmpty,
                    });
                }
                continue;
            }

            match fs::remove_dir(&fs_dir) {
                Ok(()) => report.removed_dirs += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) if err.kind() == io::ErrorKind::DirectoryNotEmpty => {
                    match fs::read_dir(&fs_dir) {
                        Ok(entries) => {
                            let mut late_children = Vec::new();
                            for entry in entries {
                                if is_cancelled(cancel) {
                                    return Err(StorageError::Cancelled);
                                }
                                match entry {
                                    Ok(e) => late_children.push(dir.join(e.file_name())),
                                    Err(read_err) => {
                                        report.errors.push((dir.clone(), read_err.to_string()));
                                    }
                                }
                            }
                            late_children.sort();
                            for child in late_children {
                                let child_key = path_dedup_key(&child);
                                if reported_preserved_keys.insert(child_key) {
                                    report.preserved.push(WipePreservedEntry {
                                        path: child,
                                        reason: WipePreservedReason::NotArchived,
                                    });
                                }
                            }
                        }
                        Err(read_err) => {
                            report.errors.push((dir.clone(), read_err.to_string()));
                        }
                    }
                    if reported_preserved_keys.insert(dir_key) {
                        report.preserved.push(WipePreservedEntry {
                            path: dir.clone(),
                            reason: WipePreservedReason::DirectoryNotEmpty,
                        });
                    }
                }
                Err(err) => {
                    report.errors.push((dir.clone(), err.to_string()));
                    reported_preserved_keys.insert(dir_key);
                }
            }
        }

        Ok(())
    }

    pub fn wipe_folder(&self, dir: &Path) -> Result<(), StorageError> {
        self.wipe_folder_cancellable(dir, None)
    }

    pub fn wipe_folder_cancellable(
        &self,
        dir: &Path,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), StorageError> {
        self.wipe_folder_cancellable_buffered(dir, cancel, &mut Zeroizing::new(Vec::new()))
    }
    fn wipe_folder_cancellable_buffered(
        &self,
        dir: &Path,
        cancel: Option<&AtomicBool>,
        overwrite_buf: &mut Zeroizing<Vec<u8>>,
    ) -> Result<(), StorageError> {
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        let fs_dir = long_fs_path(dir);
        let meta = fs::symlink_metadata(&fs_dir)?;
        if meta.file_type().is_symlink() {
            fs::remove_file(&fs_dir)?;
            return Ok(());
        }
        if !meta.is_dir() {
            return Ok(());
        }

        for entry in fs::read_dir(&fs_dir)? {
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            let entry = entry?;
            let p = entry.path();
            let cmeta = fs::symlink_metadata(long_fs_path(&p))?;
            if cmeta.file_type().is_symlink() {
                let _ = fs::remove_file(long_fs_path(&p));
            } else if cmeta.is_dir() {
                self.wipe_folder_cancellable_buffered(&p, cancel, overwrite_buf)?;
            } else if cmeta.is_file() {
                self.wipe_file_detailed_buffered(&p, cancel, overwrite_buf)?;
            }
        }
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        fs::remove_dir(&fs_dir)?;
        Ok(())
    }
}

/// The system is about to end this process and allows only a few seconds for cleaning up.
pub(crate) static CLOSING: AtomicBool = AtomicBool::new(false);

/// Delete decrypted staging files. They are overwritten first, but not when `closing`: large
/// files would not be finished in time and stay readable, while deleting them is quick.
pub(crate) fn discard_staging(dir: &Path, closing: &AtomicBool) {
    let wiper = SecureWiper {
        passes: 1,
        abandon: true,
    };
    let _ = wiper.wipe_folder_cancellable(dir, Some(closing));
    let _ = fs::remove_dir_all(long_fs_path(dir));
}

#[cfg(test)]
mod cancellation_tests {
    use super::*;
    use std::cell::Cell;

    thread_local! {
        static WRITES: Cell<Option<usize>> = const { Cell::new(None) };
    }

    pub(super) fn after_write(cancel: Option<&AtomicBool>) {
        if let Some(count) = WRITES.get() {
            WRITES.set(Some(count + 1));
            cancel.unwrap().store(true, Ordering::Relaxed);
        }
    }

    fn sources(dir: &Path) -> (PackedWipePlan, Vec<u8>) {
        let data = vec![42; WIPE_CHUNK + 1];
        let mut plan = PackedWipePlan::default();
        for name in ["first", "second"] {
            let path = dir.join(name);
            fs::write(&path, &data).unwrap();
            let info = file_handle_info(&File::open(&path).unwrap()).unwrap();
            plan.files.push(PackedFileRecord {
                path,
                identity: info.identity,
                size: info.len,
                sha256: Sha256::digest(&data).into(),
            });
        }
        (plan, data)
    }

    #[test]
    fn packed_cancel_reports_progress_and_finishes_only_the_current_pass() {
        let dir = tempfile::tempdir().unwrap();
        let (plan, data) = sources(dir.path());
        let cancel = AtomicBool::new(true);
        let wiper = SecureWiper::new(3);
        let report = wiper.wipe_packed_plan(&plan, Some(&cancel)).unwrap();
        assert!(report.cancelled && report.has_notices());
        assert_eq!(report.wiped_files, 0);
        for file in &plan.files {
            assert!(fs::read(&file.path).unwrap() == data);
        }

        cancel.store(false, Ordering::Relaxed);
        WRITES.set(Some(0));
        let report = wiper.wipe_packed_plan(&plan, Some(&cancel)).unwrap();
        assert_eq!(WRITES.take(), Some(2));
        assert!(report.cancelled && report.errors.is_empty());
        assert_eq!(report.wiped_files, 1);
        assert!(!plan.files[0].path.exists());
        assert!(fs::read(&plan.files[1].path).unwrap() == data);
    }

    #[test]
    fn file_cancel_after_first_chunk_finishes_one_pass_and_deletes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        fs::write(&path, vec![42; WIPE_CHUNK + 1]).unwrap();
        let cancel = AtomicBool::new(false);
        WRITES.set(Some(0));
        let outcome = SecureWiper::new(3)
            .wipe_file_detailed(&path, Some(&cancel))
            .unwrap();
        assert_eq!(WRITES.take(), Some(2));
        assert_eq!(outcome, FileWipeOutcome::Wiped);
        assert!(!path.exists());
    }

    #[test]
    fn staging_files_are_deleted_without_overwriting_when_the_process_must_end() {
        for (closing, writes) in [(true, 0), (false, 1)] {
            let dir = tempfile::tempdir().unwrap();
            let stage = dir.path().join("stage");
            fs::create_dir(&stage).unwrap();
            sources(&stage);
            // The first write sets the flag, so the rest of that file is not overwritten.
            WRITES.set(Some(0));
            discard_staging(&stage, &AtomicBool::new(closing));
            assert_eq!(WRITES.take(), Some(writes));
            assert!(!stage.exists());
        }
        let dir = tempfile::tempdir().unwrap();
        let stage = dir.path().join("stage");
        fs::create_dir_all(stage.join("sub")).unwrap();
        sources(&stage.join("sub"));
        discard_staging(&stage, &AtomicBool::new(false));
        assert!(!stage.exists());
    }

    #[test]
    fn folder_cancel_after_first_chunk_keeps_only_intact_files() {
        let dir = tempfile::tempdir().unwrap();
        let (plan, data) = sources(dir.path());
        let cancel = AtomicBool::new(false);
        WRITES.set(Some(0));
        assert!(matches!(
            SecureWiper::new(3).wipe_folder_cancellable(dir.path(), Some(&cancel)),
            Err(StorageError::Cancelled)
        ));
        assert_eq!(WRITES.take(), Some(2));
        let mut kept = plan.files.iter().filter(|rec| rec.path.exists());
        assert!(fs::read(&kept.next().unwrap().path).unwrap() == data);
        assert!(kept.next().is_none());
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::long_fs_path;
    use std::path::PathBuf;

    #[test]
    fn long_fs_path_prefixes_relative_paths_whose_resolved_path_is_long() {
        let cwd = std::env::current_dir().unwrap();
        let cwd_len = cwd.as_os_str().to_string_lossy().len();
        // Choose a relative path shorter than 240 chars on its own whose resolved path exceeds 240.
        let need = 250usize.saturating_sub(cwd_len).clamp(16, 220);
        let mut rel = PathBuf::new();
        let mut cur_len = 0usize;
        while cur_len < need {
            rel.push("seg123456");
            cur_len += 10;
        }
        assert!(rel.as_os_str().to_string_lossy().len() < 240);
        let converted = long_fs_path(&rel);
        assert!(
            converted.to_string_lossy().starts_with(r"\\?\"),
            "expected verbatim prefix for long resolved relative path, got: {}",
            converted.display()
        );
    }
}

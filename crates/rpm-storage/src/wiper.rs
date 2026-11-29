//! Best-effort secure file and directory wiping (never follows symlinks, preserves hard links
//! and files modified or added after archive packing).

use std::borrow::Cow;
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::error::StorageError;
use crate::split::{path_dedup_key, PathDedupKey};

const WIPE_CHUNK: usize = 256 * 1024;
const HASH_CHUNK: usize = 64 * 1024;

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

/// Convert long Windows paths (`>= 240` UTF-16 code units) to verbatim `\\?\` form so
/// deep 128-component archive trees work regardless of the OS `LongPathsEnabled` registry setting.
#[cfg(windows)]
pub(crate) fn long_fs_path(path: &Path) -> Cow<'_, Path> {
    use std::os::windows::ffi::OsStrExt;

    let wide_len = path.as_os_str().encode_wide().count();
    if wide_len < 240 {
        return Cow::Borrowed(path);
    }
    let s = path.as_os_str().to_string_lossy();
    if s.starts_with(r"\\?\") || s.starts_with(r"\\.\") {
        return Cow::Borrowed(path);
    }
    let abs = match std::path::absolute(path) {
        Ok(p) => p,
        Err(_) => return Cow::Borrowed(path),
    };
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

/// Platform-native stable file identity (volume serial + NTFS file index on Windows;
/// device + inode on Unix).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub volume_id: u64,
    pub file_id: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FileHandleInfo {
    pub identity: FileIdentity,
    pub nlink: u64,
    pub len: u64,
}

#[cfg(windows)]
pub(crate) fn file_handle_info(file: &File) -> io::Result<FileHandleInfo> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(FileHandleInfo {
        identity: FileIdentity {
            volume_id: u64::from(info.dwVolumeSerialNumber),
            file_id: (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow),
        },
        nlink: u64::from(info.nNumberOfLinks),
        len: (u64::from(info.nFileSizeHigh) << 32) | u64::from(info.nFileSizeLow),
    })
}

#[cfg(unix)]
pub(crate) fn file_handle_info(file: &File) -> io::Result<FileHandleInfo> {
    use std::os::unix::fs::MetadataExt;

    let meta = file.metadata()?;
    Ok(FileHandleInfo {
        identity: FileIdentity {
            volume_id: meta.dev(),
            file_id: meta.ino(),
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

fn open_for_wipe(path: &Path, writable: bool) -> io::Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};

        OpenOptions::new()
            .read(true)
            .write(writable)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .open(long_fs_path(path))
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;

        OpenOptions::new()
            .read(true)
            .write(writable)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
    }
    #[cfg(not(any(windows, unix)))]
    {
        OpenOptions::new().read(true).write(writable).open(path)
    }
}

fn is_symlink_open_error(err: &io::Error) -> bool {
    #[cfg(unix)]
    {
        err.raw_os_error() == Some(libc::ELOOP)
    }
    #[cfg(not(unix))]
    {
        let _ = err;
        false
    }
}

fn hash_open_file(
    file: &mut File,
    cancel: Option<&AtomicBool>,
) -> Result<(u64, [u8; 32]), StorageError> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; HASH_CHUNK];
    let mut total = 0u64;
    loop {
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total = total.saturating_add(n as u64);
    }
    Ok((total, hasher.finalize().into()))
}

fn overwrite_open_file(
    file: &mut File,
    len: u64,
    passes: u8,
    cancel: Option<&AtomicBool>,
) -> Result<(), StorageError> {
    if len == 0 {
        return Ok(());
    }
    let mut buf = vec![0u8; WIPE_CHUNK.min(len as usize)];
    for _pass in 0..passes {
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        file.seek(SeekFrom::Start(0))?;
        let mut remaining = len;
        while remaining > 0 {
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            let step = buf.len().min(remaining as usize);
            OsRng.fill_bytes(&mut buf[..step]);
            file.write_all(&buf[..step])?;
            remaining -= step as u64;
        }
        file.sync_all()?;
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
    pub wiped_files: usize,
    pub removed_dirs: usize,
    pub hard_link_notices: Vec<WipeHardLinkNotice>,
    pub preserved: Vec<WipePreservedEntry>,
    pub errors: Vec<(PathBuf, String)>,
}

impl WipeReport {
    pub fn has_notices(&self) -> bool {
        !self.hard_link_notices.is_empty() || !self.preserved.is_empty() || !self.errors.is_empty()
    }

    pub fn merge(&mut self, other: WipeReport) {
        self.wiped_files += other.wiped_files;
        self.removed_dirs += other.removed_dirs;
        self.hard_link_notices.extend(other.hard_link_notices);
        self.preserved.extend(other.preserved);
        self.errors.extend(other.errors);
    }
}

pub struct SecureWiper {
    pub passes: u8,
}

impl Default for SecureWiper {
    fn default() -> Self {
        Self { passes: 1 }
    }
}

impl SecureWiper {
    pub fn new(passes: u8) -> Self {
        Self {
            passes: passes.max(1),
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

        let mut writable = meta.len() > 0;
        let mut f = match open_for_wipe(path, writable) {
            Ok(f) => f,
            Err(err) if is_symlink_open_error(&err) => {
                fs::remove_file(&fs_path)?;
                return Ok(FileWipeOutcome::SymlinkUnlinked);
            }
            Err(err) => return Err(StorageError::Io(err)),
        };

        let mut info = file_handle_info(&f)?;
        if !writable && info.len > 0 && info.nlink == 1 {
            drop(f);
            writable = true;
            f = match open_for_wipe(path, writable) {
                Ok(f) => f,
                Err(err) if is_symlink_open_error(&err) => {
                    fs::remove_file(&fs_path)?;
                    return Ok(FileWipeOutcome::SymlinkUnlinked);
                }
                Err(err) => return Err(StorageError::Io(err)),
            };
            info = file_handle_info(&f)?;
        }

        if info.nlink > 1 {
            drop(f);
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            fs::remove_file(&fs_path)?;
            return Ok(FileWipeOutcome::UnlinkedWithoutOverwrite {
                hard_links: info.nlink,
            });
        }
        if info.nlink == 0 {
            drop(f);
            return Ok(FileWipeOutcome::SkippedNonFile);
        }

        if info.len > 0 {
            overwrite_open_file(&mut f, info.len, self.passes, cancel)?;
        }
        drop(f);

        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        fs::remove_file(&fs_path)?;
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
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }

        let mut report = WipeReport::default();
        let mut handled_file_keys: HashSet<PathDedupKey> = HashSet::new();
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

            let mut f = match open_for_wipe(&rec.path, rec.size > 0) {
                Ok(f) => f,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) if is_symlink_open_error(&err) => {
                    report.preserved.push(WipePreservedEntry {
                        path: rec.path.clone(),
                        reason: WipePreservedReason::IdentityChanged,
                    });
                    reported_preserved_keys.insert(key);
                    continue;
                }
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            let info = match file_handle_info(&f) {
                Ok(info) => info,
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                    continue;
                }
            };

            if info.identity != rec.identity {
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

            let (actual_len, actual_sha) = match hash_open_file(&mut f, cancel) {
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

            if info.nlink > 1 {
                drop(f);
                if is_cancelled(cancel) {
                    return Err(StorageError::Cancelled);
                }
                match fs::remove_file(&fs_path) {
                    Ok(()) => {
                        report.hard_link_notices.push(WipeHardLinkNotice {
                            path: rec.path.clone(),
                            hard_links: info.nlink,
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

            if info.nlink == 0 {
                drop(f);
                continue;
            }

            if info.len > 0 {
                match overwrite_open_file(&mut f, info.len, self.passes, cancel) {
                    Ok(()) => {}
                    Err(StorageError::Cancelled) => return Err(StorageError::Cancelled),
                    Err(err) => {
                        report.errors.push((rec.path.clone(), err.to_string()));
                        reported_preserved_keys.insert(key);
                        continue;
                    }
                }
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if let Ok(curr_meta) = fs::symlink_metadata(&fs_path) {
                    if curr_meta.file_type().is_symlink()
                        || !curr_meta.is_file()
                        || curr_meta.dev() != rec.identity.volume_id
                        || curr_meta.ino() != rec.identity.file_id
                    {
                        drop(f);
                        report.preserved.push(WipePreservedEntry {
                            path: rec.path.clone(),
                            reason: WipePreservedReason::IdentityChanged,
                        });
                        reported_preserved_keys.insert(key);
                        continue;
                    }
                }
            }

            drop(f);
            if is_cancelled(cancel) {
                return Err(StorageError::Cancelled);
            }
            match fs::remove_file(&fs_path) {
                Ok(()) => report.wiped_files += 1,
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => {
                    report.errors.push((rec.path.clone(), err.to_string()));
                    reported_preserved_keys.insert(key);
                }
            }
        }

        let mut handled_dir_keys: HashSet<PathDedupKey> = HashSet::new();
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
            match fs::read_dir(&fs_dir) {
                Ok(entries) => {
                    for entry in entries {
                        if is_cancelled(cancel) {
                            return Err(StorageError::Cancelled);
                        }
                        match entry {
                            Ok(e) => remaining_children.push(dir.join(e.file_name())),
                            Err(err) => report.errors.push((dir.clone(), err.to_string())),
                        }
                    }
                }
                Err(err) => {
                    report.errors.push((dir.clone(), err.to_string()));
                    reported_preserved_keys.insert(dir_key);
                    continue;
                }
            }

            if !remaining_children.is_empty() {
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
                if reported_preserved_keys.insert(dir_key) {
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
                    if let Ok(entries) = fs::read_dir(&fs_dir) {
                        let mut late_children: Vec<PathBuf> = entries
                            .filter_map(Result::ok)
                            .map(|e| dir.join(e.file_name()))
                            .collect();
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

        Ok(report)
    }

    pub fn wipe_folder(&self, dir: &Path) -> Result<(), StorageError> {
        self.wipe_folder_cancellable(dir, None)
    }

    pub fn wipe_folder_cancellable(
        &self,
        dir: &Path,
        cancel: Option<&AtomicBool>,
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
                self.wipe_folder_cancellable(&p, cancel)?;
            } else if cmeta.is_file() {
                self.wipe_file_cancellable(&p, cancel)?;
            }
        }
        if is_cancelled(cancel) {
            return Err(StorageError::Cancelled);
        }
        fs::remove_dir(&fs_dir)?;
        Ok(())
    }
}

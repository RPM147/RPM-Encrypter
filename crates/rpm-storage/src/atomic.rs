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
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS)
                ) =>
            {
                // Filesystem without hard links (e.g. FAT32/exFAT): fall through to check + rename.
            }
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
/// On Unix, creates the staging file with `0o600` permissions before writing any bytes
/// so secret content is never transiently world-readable.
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
    atomic_write_impl(target, exclusion, false, false, write_fn)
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
        #[cfg(not(unix))]
        let _ = private;
        let file = opts.open(&temp_path)?;
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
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
}

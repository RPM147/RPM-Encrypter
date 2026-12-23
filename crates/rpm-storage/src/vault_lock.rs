//! In-place writers lock the first input, then recheck every input after closing
//! the lock handle. Some filesystems do not allow replacing an open file.
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use sha2::{Digest, Sha256};

use crate::packager::OutputExclusion;
use crate::split::{part_id, PartId, SplitVolumeSet, VaultReader};
use crate::wiper::long_fs_path;
use crate::StorageError;

/// Resolve only a final symlink. Preserve relative paths and linked parent directories.
pub fn replacement_path(path: &Path) -> Result<PathBuf, StorageError> {
    let path_error = |err: io::Error| {
        if err.kind() == io::ErrorKind::NotFound {
            let missing =
                StorageError::InvalidPath(format!("vault file not found: {}", path.display()));
            match crate::find_split_journal(path) {
                Some(journal) => crate::split::with_recovery_hint(missing, &journal),
                None => missing,
            }
        } else {
            StorageError::Io(err)
        }
    };
    let fs_path = long_fs_path(path);
    if !fs::symlink_metadata(&fs_path)
        .map_err(path_error)?
        .file_type()
        .is_symlink()
    {
        return Ok(path.to_owned());
    }
    let real = fs::canonicalize(fs_path).map_err(path_error)?;
    #[cfg(windows)]
    if let Some(s) = real.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        let short = if let Some(unc) = s.strip_prefix(r"UNC\") {
            PathBuf::from(format!(r"\\{unc}"))
        } else {
            PathBuf::from(s)
        };
        if short.is_absolute() && fs::canonicalize(&short).is_ok_and(|p| p == real) {
            return Ok(short);
        }
    }
    Ok(real)
}

fn busy() -> io::Error {
    io::Error::new(
        io::ErrorKind::WouldBlock,
        "vault is being modified by another operation / Kasa başka bir işlem tarafından değiştiriliyor",
    )
}

pub(crate) fn changed() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "vault changed during operation / İşlem sırasında kasa değişti",
    )
}

/// [`changed`] with the file and what is different about it.
fn changed_file(path: &Path, what: &str) -> io::Error {
    let err = changed();
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    io::Error::new(err.kind(), format!("{err}: {name} ({what})"))
}

pub(crate) fn input_error(err: io::Error) -> io::Error {
    if err.kind() == io::ErrorKind::NotFound {
        changed()
    } else {
        err
    }
}

/// Open a file and lock it for this program. Closing the returned handle releases the lock.
pub(crate) fn open_locked(path: &Path) -> io::Result<File> {
    lock_with(path, lock)
}

fn lock_with(path: &Path, lock: impl Fn(&File) -> io::Result<()>) -> io::Result<File> {
    let file = open_input(path)?;
    let Err(err) = lock(&file) else {
        return Ok(file);
    };
    // NFS locks a file exclusively only through a handle that can write.
    #[cfg(unix)]
    if err.raw_os_error() == Some(libc::EBADF) {
        let Ok(writable) = File::options().read(true).write(true).open(path) else {
            // A read-only file cannot be locked there at all.
            return Ok(file);
        };
        return match lock(&writable) {
            Err(e) if e.raw_os_error() != Some(libc::EBADF) => Err(e),
            _ => Ok(writable),
        };
    }
    Err(err)
}

#[cfg(windows)]
fn lock(file: &File) -> io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{
        Foundation::{ERROR_INVALID_FUNCTION, ERROR_LOCK_VIOLATION, ERROR_NOT_SUPPORTED},
        Storage::FileSystem::{LockFileEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY},
        System::IO::OVERLAPPED,
    };
    // Lock one byte at 2^62, outside the data range. Closing the handle releases it.
    // SAFETY: this synchronous handle and its zero-initialized offset live through the call.
    let ok = unsafe {
        let mut offset: OVERLAPPED = std::mem::zeroed();
        offset.Anonymous.Anonymous.OffsetHigh = 1 << 30;
        LockFileEx(
            file.as_raw_handle(),
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            1,
            0,
            &mut offset,
        )
    };
    if ok != 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error().map(|c| c as u32) {
        Some(ERROR_LOCK_VIOLATION) => Err(busy()),
        Some(ERROR_INVALID_FUNCTION | ERROR_NOT_SUPPORTED) => Ok(()),
        _ => Err(e),
    }
}

#[cfg(unix)]
fn lock(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: the borrowed descriptor stays open for the call and owns the lock.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(());
    }
    let e = io::Error::last_os_error();
    if e.kind() == io::ErrorKind::WouldBlock {
        return Err(busy());
    }
    if e.kind() == io::ErrorKind::Unsupported
        || matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP))
    {
        return Ok(());
    }
    Err(e)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) id: PartId,
    pub(crate) len: u64,
    modified: SystemTime,
    /// `false` on NFS. The client first shows its own time for a file that it has written, and
    /// the server can set the time once more when it takes back control of the file.
    time_counts: bool,
}

impl Stamp {
    fn read(file: &File, time_counts: bool) -> io::Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            id: part_id(file)?,
            len: meta.len(),
            modified: meta.modified()?,
            time_counts,
        })
    }

    pub(crate) fn open(&self, path: &Path) -> io::Result<File> {
        match self.compare(path)? {
            (_, Some(shift)) if self.time_counts => Err(changed_file(path, &shift)),
            (file, _) => Ok(file),
        }
    }

    /// Open the same file again. Also tells how its time differs.
    fn compare(&self, path: &Path) -> io::Result<(File, Option<String>)> {
        let file = open_input(path).map_err(|err| match err.kind() {
            io::ErrorKind::NotFound => changed_file(path, "missing"),
            _ => err,
        })?;
        let now = Self::read(&file, self.time_counts)?;
        if now.id != self.id {
            return Err(changed_file(path, "another file"));
        }
        if now.len != self.len {
            return Err(changed_file(path, "size"));
        }
        let shift = match now.modified.duration_since(self.modified) {
            Ok(later) if later.is_zero() => None,
            Ok(later) => Some(format!("time +{later:?}")),
            Err(err) => Some(format!("time -{:?}", err.duration())),
        };
        Ok((file, shift))
    }

    /// The last check before the file is replaced. Where its time does not count, a file with
    /// another time must still have the content that the operation has read.
    fn check(&self, path: &Path, log: Option<&Mutex<ReadLog>>) -> io::Result<()> {
        let (mut file, Some(shift)) = self.compare(path)? else {
            return Ok(());
        };
        if let Some(log) = log.filter(|_| !self.time_counts) {
            let log = log.lock().unwrap_or_else(|e| e.into_inner());
            if log.matches(&mut file, self.len)? {
                return Ok(());
            }
        }
        Err(changed_file(path, &shift))
    }
}

/// A hash of what an operation has read from one input file.
#[derive(Default)]
pub(crate) struct ReadLog {
    hasher: Sha256,
    end: u64,
}

impl ReadLog {
    /// Parts of a file that are read again count once.
    pub(crate) fn add(&mut self, at: u64, data: &[u8]) {
        let end = at + data.len() as u64;
        if at <= self.end && end > self.end {
            self.hasher.update(&data[(self.end - at) as usize..]);
            self.end = end;
        }
    }

    fn matches(&self, file: &mut File, len: u64) -> io::Result<bool> {
        let mut now = Sha256::new();
        Ok(self.end == len
            && io::copy(file, &mut now)? == len
            && now.finalize() == self.hasher.clone().finalize())
    }
}

fn open_input(path: &Path) -> io::Result<File> {
    let path = long_fs_path(path);
    if !fs::symlink_metadata(&path)?.is_file() {
        return Err(changed());
    }
    // File::open requests read access and shares read, write and delete on Windows.
    File::open(path)
}

pub(crate) struct VaultLock {
    handle: File,
    first: PathBuf,
    set: Option<SplitVolumeSet>,
    pub(crate) stamps: Arc<[Stamp]>,
    /// Kept only where the time of a file does not count.
    log: Option<Arc<[Mutex<ReadLog>]>>,
}

impl VaultLock {
    pub(crate) fn acquire(path: &Path, set: Option<SplitVolumeSet>) -> io::Result<Self> {
        let first = set
            .as_ref()
            .map_or(path, SplitVolumeSet::first_part)
            .to_owned();
        let disk = crate::atomic::disk_kind(crate::split::parent_or_dot(&first));
        let time_counts = disk != crate::atomic::DiskKind::Nfs;
        #[cfg(test)]
        let time_counts = time_counts && tests::LIKE_NFS.get().is_none();
        let handle = open_locked(&first)?;
        let initial = Stamp::read(&handle, time_counts)?;
        initial.open(&first)?;
        let mut stamps = vec![initial];
        if let Some(set) = &set {
            for p in set.parts.iter().skip(1) {
                stamps.push(Stamp::read(&open_input(&p.path)?, time_counts)?);
            }
            if set.parts.iter().zip(&stamps).any(|(p, s)| p.len != s.len) {
                return Err(changed());
            }
        }
        #[cfg(test)]
        tests::like_nfs(set.as_ref(), &first);
        Ok(Self {
            handle,
            first,
            set,
            log: (!time_counts).then(|| stamps.iter().map(|_| Mutex::default()).collect()),
            stamps: stamps.into(),
        })
    }

    pub(crate) fn reader(&self) -> io::Result<VaultReader> {
        crate::split::checked_reader(
            &self.first,
            self.set.as_ref(),
            self.stamps.clone(),
            self.log.clone(),
        )
    }

    pub(crate) fn permission_source(&self, index: usize) -> &Path {
        self.set
            .as_ref()
            .and_then(|s| s.parts.get(index))
            .map_or(&self.first, |p| &p.path)
    }

    pub(crate) fn release_and_check(self) -> io::Result<()> {
        if let Some(set) = &self.set {
            let now = crate::discover_split_parts(&self.first)
                .map_err(|_| changed_file(&self.first, "parts"))?;
            if now.as_ref() != Some(set) {
                return Err(changed_file(&self.first, "parts"));
            }
        }
        drop(self.handle);
        #[cfg(test)]
        tests::before_check();
        let paths: Vec<&Path> = match &self.set {
            Some(set) => set.parts.iter().map(|p| p.path.as_path()).collect(),
            None => vec![&self.first],
        };
        // Check the first part last, immediately before its rename.
        for (i, (path, stamp)) in paths.iter().zip(self.stamps.iter()).enumerate().rev() {
            stamp.check(path, self.log.as_ref().map(|log| &log[i]))?;
        }
        Ok(())
    }

    /// Publish `write`'s output over the locked input.
    pub(crate) fn replace(
        self,
        exclusion: Option<Arc<OutputExclusion>>,
        write: impl FnOnce(&mut dyn Write) -> Result<(), StorageError>,
    ) -> Result<Vec<PathBuf>, StorageError> {
        let inputs: Vec<_> = self
            .stamps
            .iter()
            .enumerate()
            .map(|(i, stamp)| (self.permission_source(i).to_owned(), *stamp))
            .collect();
        self.replace_with(exclusion, |out| {
            write(out).map_err(|err| {
                // Reading a file that another program is changing looks like a wrong password.
                let auth = matches!(
                    err,
                    StorageError::Crypto(rpm_core::CryptoError::AuthenticationFailed)
                );
                if auth && inputs.iter().any(|(path, stamp)| stamp.open(path).is_err()) {
                    return changed().into();
                }
                err
            })
        })
    }

    fn replace_with(
        self,
        exclusion: Option<Arc<OutputExclusion>>,
        write: impl FnOnce(&mut dyn Write) -> Result<(), StorageError>,
    ) -> Result<Vec<PathBuf>, StorageError> {
        if let Some(set) = self.set.as_ref().filter(|s| s.part_count() > 1) {
            let base = set.base.clone();
            let size = set.part_size_hint();
            return crate::split::write_split_vault_replacing(
                &base,
                Some(self),
                size,
                false,
                exclusion,
                |out| write(out),
            );
        }
        let path = self.first.clone();
        let split = self.set.is_some();
        crate::atomic::atomic_replace_tracked(&path, exclusion.as_deref(), Some(self), |out| {
            write(out)
        })?;
        Ok(if split { vec![path] } else { vec![] })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    thread_local! {
        /// Imitate NFS: the times of the input change after the lock was taken. With `true`
        /// the content of the last part changes as well.
        pub(super) static LIKE_NFS: std::cell::Cell<Option<bool>> =
            const { std::cell::Cell::new(None) };
    }

    pub(super) fn like_nfs(set: Option<&SplitVolumeSet>, first: &Path) {
        let Some(content) = LIKE_NFS.get() else {
            return;
        };
        let parts = set.map(|s| s.parts.iter().map(|p| p.path.clone()).collect());
        let parts = parts.unwrap_or_else(|| vec![first.to_owned()]);
        for path in &parts {
            let file = File::options().write(true).open(path).unwrap();
            let time = file.metadata().unwrap().modified().unwrap();
            file.set_modified(time + std::time::Duration::from_secs(5))
                .unwrap();
        }
        AFTER_READ.set(content.then(|| parts.last().unwrap().clone()));
    }

    thread_local! {
        static AFTER_READ: std::cell::RefCell<Option<PathBuf>> =
            const { std::cell::RefCell::new(None) };
    }

    /// Another program changes one byte after the operation has read everything.
    pub(super) fn before_check() {
        if let Some(path) = AFTER_READ.take() {
            let mut data = fs::read(&path).unwrap();
            *data.last_mut().unwrap() ^= 1;
            use std::io::Seek;
            let mut file = File::options().write(true).open(path).unwrap();
            file.rewind().unwrap();
            file.write_all(&data).unwrap();
        }
    }

    #[test]
    fn on_nfs_only_the_content_decides_whether_a_vault_changed() {
        use rpm_core::{Auth, EncryptOptions, KdfParams};
        let pw = Auth::Password {
            password: b"pw",
            keyfile_hash: None,
        };
        for (split, changes) in [(false, false), (true, false), (false, true), (true, true)] {
            for command in ["rekey", "repair", "update"] {
                let dir = tempfile::tempdir().unwrap();
                let source = dir.path().join("a.bin");
                // Different bytes, so that every part is different.
                let data: Vec<u8> = (0..2_500_000u32)
                    .map(|i| (i / 7) as u8 ^ (i >> 9) as u8)
                    .collect();
                fs::write(&source, &data).unwrap();
                let whole = dir.path().join("a.vault");
                let opts = EncryptOptions {
                    kdf: KdfParams::fast_test(),
                    reed_solomon: command == "repair",
                    compressed: false,
                    ..Default::default()
                };
                crate::encrypt_sources_v5(
                    std::slice::from_ref(&source),
                    &whole,
                    b"pw",
                    &opts,
                    Arc::new(|_, _| {}),
                    Arc::default(),
                    |_| {},
                )
                .unwrap();
                let vault = if split {
                    let parts = crate::split_vault_file(
                        &whole,
                        None,
                        1 << 20,
                        Arc::new(|_, _| {}),
                        Arc::default(),
                    )
                    .unwrap();
                    fs::remove_file(&whole).unwrap();
                    parts[0].clone()
                } else {
                    whole
                };
                let sum = |path: &Path| {
                    let mut reader = crate::open_vault_reader(path).unwrap();
                    let mut hash = Sha256::new();
                    io::copy(&mut reader, &mut hash).unwrap();
                    hash.finalize()
                };
                let before = sum(&vault);
                LIKE_NFS.set(Some(changes));
                let result = match command {
                    "rekey" => crate::rekey_vault_v5_with_policy(
                        &vault,
                        b"pw",
                        b"pw",
                        None,
                        None,
                        Some(KdfParams::fast_test()),
                        false,
                        None,
                    ),
                    "repair" => crate::repair_vault_v5(&vault, None, Arc::default()).map(drop),
                    _ => {
                        let mut opts = crate::VaultUpdateOptions::new(&vault, pw);
                        opts.add_sources = std::slice::from_ref(&source);
                        opts.dest_prefix = Some("more");
                        crate::update_vault_v5(opts).map(drop)
                    }
                };
                LIKE_NFS.set(None);
                let what = format!("{command} split {split} changes {changes}");
                if changes {
                    let err = result.unwrap_err().to_string();
                    assert!(err.contains("(time +"), "{what}: {err}");
                } else {
                    result.unwrap_or_else(|err| panic!("{what}: {err}"));
                    // The new version is there.
                    assert_eq!(sum(&vault) == before, command == "repair", "{what}");
                }
            }
        }
    }

    #[test]
    fn a_changed_input_is_named_with_the_difference() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.vault");
        fs::write(&path, b"data").unwrap();
        let mut stamp = Stamp::read(&open_input(&path).unwrap(), true).unwrap();
        stamp.open(&path).unwrap();
        let expect = |stamp: &Stamp, what: &str| {
            let err = stamp.open(&path).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
            assert!(
                err.to_string().contains(&format!("a.vault ({what}")),
                "{err}"
            );
        };
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(stamp.modified + std::time::Duration::from_secs(2))
            .unwrap();
        expect(&stamp, "time +2s");
        // On NFS the content that was read decides.
        stamp.time_counts = false;
        stamp.open(&path).unwrap();
        let log = |parts: &[(u64, &[u8])]| {
            let mut log = ReadLog::default();
            parts.iter().for_each(|(at, data)| log.add(*at, data));
            Mutex::new(log)
        };
        let whole = log(&[(0, b"da"), (0, b"dat"), (1, b"a"), (3, b"a")]);
        stamp.check(&path, Some(&whole)).unwrap();
        for other in [
            log(&[(0, b"dat")]),
            log(&[(0, b"d"), (2, b"ta")]),
            log(&[(0, b"date")]),
        ] {
            let err = stamp.check(&path, Some(&other)).unwrap_err();
            assert!(err.to_string().contains("time +2s"), "{err}");
        }
        stamp.check(&path, None).unwrap_err();
        stamp.time_counts = true;
        stamp.check(&path, Some(&whole)).unwrap_err();
        file.set_len(9).unwrap();
        expect(&stamp, "size");
        drop(file);
        fs::write(dir.path().join("b"), b"data").unwrap();
        fs::rename(dir.path().join("b"), &path).unwrap();
        expect(&stamp, "another file");
        fs::remove_file(&path).unwrap();
        expect(&stamp, "missing");
    }

    #[test]
    fn a_second_lock_of_the_same_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.vault");
        fs::write(&path, b"data").unwrap();
        let held = open_locked(&path).unwrap();
        let err = open_locked(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(held);
        open_locked(&path).unwrap();
    }

    /// NFS answers `EBADF` to an exclusive lock through a read-only handle.
    #[cfg(unix)]
    #[test]
    fn a_file_system_that_needs_a_writable_handle_is_locked_through_one() {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::PermissionsExt;
        let writable = |file: &File| {
            // SAFETY: plain query on an open descriptor.
            let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
            flags & libc::O_ACCMODE == libc::O_RDWR
        };
        let error = |code| Err(io::Error::from_raw_os_error(code));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.vault");
        fs::write(&path, b"data").unwrap();
        let nfs = |file: &File| {
            if writable(file) {
                lock(file)
            } else {
                error(libc::EBADF)
            }
        };
        let held = lock_with(&path, nfs).unwrap();
        assert!(writable(&held));
        let err = lock_with(&path, nfs).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        drop(held);

        // No way to lock is like a file system without locks. Other errors stay errors.
        lock_with(&path, |_| error(libc::EBADF)).unwrap();
        lock_with(&path, |_| error(libc::EIO)).unwrap_err();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        lock_with(&path, nfs).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"data");
    }
}

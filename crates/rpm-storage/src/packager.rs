//! Pure-Rust streaming tar (+ optional deflate/gzip) packager with symlink & Tar-Slip guards.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pipe::PIPE_MAX_CHUNK_BYTES;
use flate2::bufread::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rpm_core::{FileManifestEntry, VaultMetadata};
use sha2::{Digest, Sha256};
use tar::{Archive, Builder, EntryType, Header};
use zeroize::Zeroizing;

use crate::error::StorageError;
use crate::filter::{ArchiveSelector, FrozenPathFilter, PathFilterBuilder, PathFilterConfig};
use crate::split::{os_name_key, path_dedup_key, OsNameKey, PathDedupKey};
use crate::wiper::{
    file_handle_info, long_fs_path, open_regular_nofollow_readonly, OpenRegularError,
    PackedFileRecord, PackedWipePlan,
};

/// Thread-safe registry of exact output/staging paths created during an encryption run.
///
/// Writers register each staging or Stealth output file (and any brand-new output directory
/// created by `create_dir_all_tracked`) BEFORE creating it on disk, ensuring concurrent directory
/// traversal skips only entries created by THIS run while never silently dropping pre-existing
/// user files.
#[derive(Default)]
pub(crate) struct OutputExclusion {
    // In a repack, a different directory entry can still alias the input vault.
    pub(crate) protected_files: HashSet<crate::FileIdentity>,
    revision: std::sync::atomic::AtomicUsize,
    entries: Mutex<HashMap<PathDedupKey, HashSet<OsNameKey>>>,
}

impl OutputExclusion {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register_path(&self, path: &Path) {
        let Some(name) = path.file_name() else {
            return;
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_key = path_dedup_key(parent);
        if let Ok(mut guard) = self.entries.lock() {
            guard
                .entry(parent_key)
                .or_default()
                .insert(os_name_key(name));
            self.revision.fetch_add(1, Ordering::Release);
        }
    }

    // A negative lookup is valid only until the next output registration.
    fn directory(&self, path: &Path) -> (PathDedupKey, Option<usize>) {
        let key = path_dedup_key(path);
        let version = self.entries.lock().ok().and_then(|entries| {
            (!entries.contains_key(&key)).then(|| self.revision.load(Ordering::Acquire))
        });
        (key, version)
    }

    fn is_excluded(
        &self,
        fs_path: &Path,
        cached_parent_key: Option<&(PathDedupKey, Option<usize>)>,
    ) -> bool {
        let Some(name) = fs_path.file_name() else {
            return false;
        };
        if let Some((_, Some(version))) = cached_parent_key {
            if *version == self.revision.load(Ordering::Acquire) {
                return false;
            }
        }
        let Ok(guard) = self.entries.lock() else {
            return false;
        };
        if guard.is_empty() {
            return false;
        }
        let owned_key;
        let parent_key = match cached_parent_key {
            Some((k, _)) => k,
            None => {
                let parent = fs_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                owned_key = path_dedup_key(parent);
                &owned_key
            }
        };
        guard
            .get(parent_key)
            .is_some_and(|names| names.contains(&os_name_key(name)))
    }
}

/// Create `parent` (and any missing ancestors), registering the highest newly created
/// directory in `exclusion` so a concurrent packer walking an ancestor source folder never
/// archives an empty output directory created by this run.
pub(crate) fn create_dir_all_tracked(
    parent: &Path,
    exclusion: Option<&OutputExclusion>,
) -> io::Result<()> {
    let first_missing = exclusion.and_then(|_| {
        if fs::symlink_metadata(parent).is_ok() {
            return None;
        }
        let mut cur = parent;
        let mut highest_missing = Some(parent.to_path_buf());
        while let Some(up) = cur.parent() {
            if up.as_os_str().is_empty() {
                break;
            }
            if fs::symlink_metadata(up).is_ok() {
                break;
            }
            highest_missing = Some(up.to_path_buf());
            cur = up;
        }
        highest_missing
    });

    if let (Some(ex), Some(missing)) = (exclusion, &first_missing) {
        ex.register_path(missing);
    }
    fs::create_dir_all(parent)
}

/// Create `dir` and any missing parent directories, returning the newly created directories
/// in deepest-first order so error/cancel rollback removes every intermediate directory we created
/// without ever removing pre-existing directories.
pub(crate) fn create_dir_all_collecting(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut created = Vec::new();
    let mut cur = dir;
    while !cur.as_os_str().is_empty() && fs::symlink_metadata(cur).is_err() {
        created.push(cur.to_path_buf());
        match cur.parent() {
            Some(up) if !up.as_os_str().is_empty() => cur = up,
            _ => break,
        }
    }
    fs::create_dir_all(dir)?;
    Ok(created)
}

pub(crate) fn check_cancelled(cancel: Option<&AtomicBool>) -> Result<(), StorageError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(StorageError::Cancelled);
    }
    Ok(())
}

/// Format Unix epoch seconds as an ISO-8601 / RFC-3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_unix_rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's proleptic Gregorian civil_from_days algorithm (epoch 1970-01-01).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

pub(crate) fn utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_rfc3339(secs)
}

/// Assign collision-free top-level archive names when packing multiple inputs
/// whose basenames might collide (e.g. `a/report.txt` + `b/report.txt`).
pub fn assign_unique_roots(paths: &[PathBuf]) -> Vec<(PathBuf, String)> {
    let mut used: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(paths.len());

    for p in paths {
        let p = crate::wiper::normalized_input(p);
        let base_name = p
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "item".to_string());

        let candidate_stem = Path::new(&base_name)
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| base_name.clone());
        let candidate_ext = Path::new(&base_name)
            .extension()
            .map(|s| format!(".{}", s.to_string_lossy()))
            .unwrap_or_default();

        let is_dir = fs::symlink_metadata(long_fs_path(p))
            .map(|m| m.is_dir())
            .unwrap_or(false);
        let mut chosen = base_name.clone();
        let mut idx = 2usize;
        while used.contains(&chosen.to_lowercase()) {
            chosen = if is_dir || candidate_ext.is_empty() {
                format!("{base_name}_{idx}")
            } else {
                format!("{candidate_stem}_{idx}{candidate_ext}")
            };
            idx += 1;
        }
        used.insert(chosen.to_lowercase());
        out.push((p.to_owned(), chosen));
    }

    out
}

/// An I/O error alone does not say which of many files it belongs to.
fn io_at(path: &Path) -> impl Fn(io::Error) -> io::Error + '_ {
    move |err| io::Error::new(err.kind(), format!("{}: {err}", path.display()))
}

fn sorted_children(
    dir: &Path,
    entries: impl Iterator<Item = io::Result<fs::DirEntry>>,
) -> io::Result<Vec<PathBuf>> {
    let mut children = entries
        .map(|entry| entry.map(|e| dir.join(e.file_name())))
        .collect::<io::Result<Vec<_>>>()?;
    children.sort_unstable();
    Ok(children)
}

fn modified_unix(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[allow(clippy::too_many_arguments)]
fn collect_recursive(
    root: &Path,
    filter: &mut PathFilterBuilder,
    fs_path: &Path,
    arc_path: &str,
    limits: UnpackLimits,
    entries_seen: &mut u64,
    entries: &mut Vec<FileManifestEntry>,
    total_bytes: &mut u64,
    cancel: Option<&AtomicBool>,
    check_names: bool,
    on_skip: &mut Option<&mut dyn FnMut(&str)>,
) -> Result<(), StorageError> {
    check_cancelled(cancel)?;
    let fs_access = long_fs_path(fs_path);
    // Query type and size together. NTFS directory entries can have stale sizes
    // after a write via another hard link. On Unix, probing file_type() first
    // can cost a second lstat when d_type is DT_UNKNOWN.
    let meta = fs::symlink_metadata(&fs_access).map_err(io_at(fs_path))?;
    let link = if on_skip.is_some() || meta.is_dir() {
        crate::wiper::is_link_or_junction(fs_path, &meta).map_err(io_at(fs_path))?
    } else {
        meta.file_type().is_symlink()
    };
    if arc_path.is_empty() && (!meta.is_dir() || link) {
        return Err(StorageError::InvalidPath(format!(
            "expected a real directory: {}",
            fs_path.display()
        )));
    }
    if link {
        if let Some(skip) = on_skip {
            skip(&format!("symlink skipped: {arc_path}"));
        }
        return Ok(());
    }
    if !meta.is_dir() && !meta.is_file() {
        if let Some(skip) = on_skip {
            skip(&format!("special non-regular entry skipped: {arc_path}"));
        }
        return Ok(());
    }
    if filter.excludes(root, fs_path, meta.is_dir()) {
        return Ok(());
    }
    // Archives use '/' only, so this name could not be found again. Comparisons may continue.
    if cfg!(not(windows)) && check_names && arc_path.contains('\\') {
        return Err(StorageError::InvalidPath(format!(
            "file names containing a backslash are not supported, rename or exclude: {}",
            fs_path.display()
        )));
    }
    // Such names exist only through special paths or other systems. Refuse them before writing,
    // so that every vault can be extracted where it was made.
    if check_names
        && !arc_path.is_empty()
        && !can_create_name(arc_path.rsplit('/').next().unwrap_or(arc_path))
    {
        return Err(StorageError::InvalidPath(format!(
            "this name could not be extracted again, rename or exclude / bu ad geri çıkarılamaz, yeniden adlandırın veya dışlayın: {}",
            fs_path.display()
        )));
    }
    // A local comparison starts at the directory contents, outside the archive.
    if !arc_path.is_empty() {
        validate_archive_path(Path::new(arc_path), limits.max_path_depth)?;
        *entries_seen = entries_seen.saturating_add(1);
        if *entries_seen > limits.max_file_count {
            return Err(StorageError::LimitExceeded(format!(
                "archive exceeds maximum entry count {}",
                limits.max_file_count
            )));
        }
    }
    if meta.is_file() {
        *total_bytes = total_bytes
            .checked_add(meta.len())
            .ok_or_else(|| StorageError::LimitExceeded("unpacked size overflow".into()))?;
        if *total_bytes > limits.max_total_bytes {
            return Err(StorageError::LimitExceeded(format!(
                "archive exceeds maximum unpacked size {} bytes",
                limits.max_total_bytes
            )));
        }
        entries.push(FileManifestEntry {
            path: arc_path.replace('\\', "/"),
            size: meta.len(),
            modified_unix: modified_unix(&meta),
        });
        return Ok(());
    }
    filter.load_directory(root, fs_path)?;
    let mut children = Vec::new();
    for entry in fs::read_dir(&fs_access).map_err(io_at(fs_path))? {
        check_cancelled(cancel)?;
        let entry = entry.map_err(io_at(fs_path))?;
        children.push(fs_path.join(entry.file_name()));
    }
    children.sort_unstable();
    let mut seen_names = children
        .iter()
        .any(|p| p.file_name().is_some_and(|n| n.to_str().is_none()))
        .then(|| HashSet::with_capacity(children.len()));
    for child in children {
        let name = child.file_name().unwrap_or_default().to_string_lossy();
        if seen_names
            .as_mut()
            .is_some_and(|set| !set.insert(name.as_ref().to_owned()))
        {
            return Err(StorageError::InvalidPath(format!(
                    "ambiguous non-UTF-8 filename collision in {}: '{}' maps to the same archive path as another entry",
                    fs_path.display(),
                    name
                )));
        }
        let next_arc = if arc_path.is_empty() {
            name.into_owned()
        } else {
            format!("{arc_path}/{name}")
        };
        collect_recursive(
            root,
            filter,
            &child,
            &next_arc,
            limits,
            entries_seen,
            entries,
            total_bytes,
            cancel,
            check_names,
            on_skip,
        )?;
    }
    Ok(())
}

/// Collect only relative paths under a real directory, without reading file contents.
pub fn collect_directory_contents_manifest(
    dir: &Path,
    cancel: Option<&AtomicBool>,
    on_skip: &mut dyn FnMut(&str),
) -> Result<VaultMetadata, StorageError> {
    collect_directory_contents_manifest_with_filter(dir, &PathFilterConfig::none(), cancel, on_skip)
}
pub fn collect_directory_contents_manifest_with_filter(
    dir: &Path,
    config: &PathFilterConfig,
    cancel: Option<&AtomicBool>,
    on_skip: &mut dyn FnMut(&str),
) -> Result<VaultMetadata, StorageError> {
    let dir = crate::wiper::normalized_input(dir);
    let mut files = Vec::new();
    let mut original_size = 0;
    let mut filter = PathFilterBuilder::new(config)?;
    collect_recursive(
        dir,
        &mut filter,
        dir,
        "",
        UnpackLimits::default(),
        &mut 0,
        &mut files,
        &mut original_size,
        cancel,
        false,
        &mut Some(on_skip),
    )?;
    config.unmatched.record(&filter.freeze());
    Ok(VaultMetadata {
        filename: dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        source_type: "folder".into(),
        original_size,
        file_count: files.len() as u64,
        created_at: utc_now_rfc3339(),
        compressed: false,
        files,
    })
}

pub(crate) fn collect_sync_files(
    dir: &Path,
    archive_root: &str,
    config: &PathFilterConfig,
    cancel: &AtomicBool,
) -> Result<(Vec<FileManifestEntry>, FrozenPathFilter, usize), StorageError> {
    let mut files = Vec::new();
    let mut filter = PathFilterBuilder::new(config)?;
    let mut skipped = 0;
    collect_recursive(
        dir,
        &mut filter,
        dir,
        archive_root,
        UnpackLimits::default(),
        &mut 0,
        &mut files,
        &mut 0,
        Some(cancel),
        true,
        &mut Some(&mut |_| skipped += 1),
    )?;
    Ok((files, filter.freeze(), skipped))
}

/// Choose the alignment matching more exact paths. A positive tie keeps the archive root.
pub fn align_vault_and_folder_manifests(
    vault_meta: &VaultMetadata,
    folder_meta: &VaultMetadata,
) -> (VaultMetadata, VaultMetadata) {
    let mut vault = vault_meta.clone();
    let Some((root, _)) = vault_meta
        .files
        .first()
        .and_then(|e| e.path.split_once('/'))
    else {
        return (vault, folder_meta.clone());
    };
    let prefix = format!("{root}/");
    if !root.is_empty()
        && vault
            .files
            .iter()
            .all(|e| e.path.len() > prefix.len() && e.path.starts_with(&prefix))
    {
        let local: HashSet<&str> = folder_meta.files.iter().map(|e| e.path.as_str()).collect();
        let mut original = 0;
        let mut stripped = 0;
        for e in &vault.files {
            original += usize::from(local.contains(e.path.as_str()));
            stripped += usize::from(local.contains(&e.path[prefix.len()..]));
        }
        if stripped > original
            || (stripped == 0
                && original == 0
                && !local.iter().any(|p| *p == root || p.starts_with(&prefix)))
        {
            for e in &mut vault.files {
                e.path.drain(..prefix.len());
            }
        }
    }
    (vault, folder_meta.clone())
}

fn is_link(source: &Path) -> bool {
    let path = crate::wiper::normalized_input(source);
    fs::symlink_metadata(long_fs_path(path))
        .and_then(|meta| crate::wiper::is_link_or_junction(path, &meta))
        .unwrap_or(false)
}

/// Inspect `sources` without following symlinks and build authenticated metadata.
pub fn collect_manifest(
    sources: &[PathBuf],
    compressed: bool,
    cancel: Option<&AtomicBool>,
) -> Result<VaultMetadata, StorageError> {
    collect_manifest_with_filter(sources, compressed, &PathFilterConfig::none(), cancel)
        .map(|(m, _)| m)
}
pub fn collect_manifest_with_filter(
    sources: &[PathBuf],
    compressed: bool,
    config: &PathFilterConfig,
    cancel: Option<&AtomicBool>,
) -> Result<(VaultMetadata, FrozenPathFilter), StorageError> {
    let mut filter = PathFilterBuilder::new(config)?;
    if sources.is_empty() {
        return Err(StorageError::InvalidPath("no sources provided".into()));
    }
    for s in sources {
        if fs::symlink_metadata(long_fs_path(s)).is_err() {
            return Err(StorageError::InvalidPath(format!(
                "source does not exist: {}",
                s.display()
            )));
        }
    }

    // Links are not followed, so nothing would be packed. Say so instead of making an empty vault.
    if sources.iter().all(|s| is_link(s)) {
        return Err(StorageError::InvalidPath(format!(
            "only a link was selected, choose the file or folder it points to / yalnızca bir bağlantı seçildi, gösterdiği dosyayı veya klasörü seçin: {}",
            sources[0].display()
        )));
    }

    let limits = UnpackLimits::default();
    let roots = assign_unique_roots(sources);
    let mut entries_seen = 0u64;
    let mut entries = Vec::new();
    let mut total_bytes = 0u64;
    for (fs_path, arc_root) in &roots {
        collect_recursive(
            fs_path,
            &mut filter,
            fs_path,
            arc_root,
            limits,
            &mut entries_seen,
            &mut entries,
            &mut total_bytes,
            cancel,
            true,
            &mut None,
        )?;
    }

    let (filename, source_type) = if sources.len() == 1 {
        let meta = fs::symlink_metadata(long_fs_path(&sources[0]))?;
        let name = sources[0]
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "VaultPayload".into());
        (
            name,
            if meta.is_dir() {
                "folder".into()
            } else {
                "file".into()
            },
        )
    } else {
        ("Archive".into(), "batch".into())
    };

    if entries.is_empty() && filter.has_rules() {
        return Err(StorageError::InvalidInput(
            "no files remain after applying exclusions".into(),
        ));
    }
    let filter = filter.freeze();
    config.unmatched.record(&filter);
    Ok((
        VaultMetadata {
            filename,
            source_type,
            original_size: total_bytes,
            file_count: entries.len() as u64,
            created_at: utc_now_rfc3339(),
            compressed,
            files: entries,
        },
        filter,
    ))
}

/// Fail if one physical file would be packed into both compartments. The outer password
/// would then reveal hidden content. Only files with several hard links can do that.
pub(crate) fn check_shared_files(
    outer: (&[PathBuf], &FrozenPathFilter),
    hidden: (&[PathBuf], &FrozenPathFilter),
    cancel: Option<&AtomicBool>,
) -> Result<(), StorageError> {
    let mut linked = HashMap::new();
    visit_linked_files(outer, cancel, &mut |id, path| {
        linked.insert(id, path);
        Ok(())
    })?;
    if linked.is_empty() {
        return Ok(());
    }
    visit_linked_files(hidden, cancel, &mut |id, path| match linked.get(&id) {
        Some(other) => Err(StorageError::InvalidPath(format!(
            "outer and hidden sources share the same file (hard link): {} and {}",
            other.display(),
            path.display()
        ))),
        None => Ok(()),
    })
}

/// Unreadable entries are left for the packer, which reports them with full context.
pub(crate) fn visit_linked_files(
    (sources, filter): (&[PathBuf], &FrozenPathFilter),
    cancel: Option<&AtomicBool>,
    visit: &mut dyn FnMut(crate::wiper::FileIdentity, PathBuf) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    for source in sources {
        let root = crate::wiper::normalized_input(source);
        let mut pending = vec![root.to_owned()];
        while let Some(path) = pending.pop() {
            check_cancelled(cancel)?;
            let Ok(meta) = fs::symlink_metadata(long_fs_path(&path)) else {
                continue;
            };
            if crate::wiper::is_link_or_junction(&path, &meta).unwrap_or(true)
                || filter.excludes(root, &path, meta.is_dir())
            {
                continue;
            }
            if meta.is_dir() {
                if let Ok(children) = fs::read_dir(long_fs_path(&path)) {
                    pending.extend(children.flatten().map(|e| path.join(e.file_name())));
                }
                continue;
            }
            #[cfg(unix)]
            if std::os::unix::fs::MetadataExt::nlink(&meta) < 2 {
                continue;
            }
            if !meta.is_file() {
                continue;
            }
            let Ok((file, _)) = open_regular_nofollow_readonly(&path) else {
                continue;
            };
            if let Ok(info) = file_handle_info(&file) {
                if info.nlink > 1 {
                    visit(info.identity, path)?;
                }
            }
        }
    }
    Ok(())
}

const SOURCE_PROGRESS_STRIDE: u64 = 64 * 1024;

// Borrow scrubbed buffers: std BufReader/BufWriter may leave plaintext in
// their private, inaccessible capacity after a refill, flush or error.
struct BufferedInput<'a, R> {
    inner: R,
    buf: &'a mut [u8],
    pos: usize,
    end: usize,
}
impl<'a, R> BufferedInput<'a, R> {
    fn new(inner: R, buf: &'a mut [u8]) -> Self {
        Self {
            inner,
            buf,
            pos: 0,
            end: 0,
        }
    }
}
impl<R: Read> io::BufRead for BufferedInput<'_, R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        if self.pos == self.end {
            self.end = self.inner.read(self.buf)?;
            self.pos = 0;
        }
        Ok(&self.buf[self.pos..self.end])
    }
    fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.end);
    }
}
impl<R: Read> Read for BufferedInput<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.pos == self.end && out.len() >= self.buf.len() {
            return self.inner.read(out);
        }
        let src = io::BufRead::fill_buf(self)?;
        let n = src.len().min(out.len());
        out[..n].copy_from_slice(&src[..n]);
        self.pos += n;
        Ok(n)
    }
}

struct BufferedOutput<W> {
    inner: W,
    buf: Zeroizing<Vec<u8>>,
}
impl<W: Write> Write for BufferedOutput<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.buf.len() + bytes.len() > PIPE_MAX_CHUNK_BYTES {
            self.inner.write_all(&self.buf)?;
            self.buf.clear();
        }
        if bytes.len() >= PIPE_MAX_CHUNK_BYTES {
            return self.inner.write(bytes);
        }
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.write_all(&self.buf)?;
        self.buf.clear();
        self.inner.flush()
    }
}

struct PackFileReader<'a> {
    path: &'a Path,
    inner: BufferedInput<'a, io::Take<File>>,
    hasher: Option<Sha256>,
    bytes_read: u64,
    pending_report: u64,
    cancel: Option<&'a AtomicBool>,
    on_bytes: &'a mut dyn FnMut(u64),
}

impl<'a> PackFileReader<'a> {
    fn new(
        path: &'a Path,
        file: File,
        buf: &'a mut [u8],
        expected_len: u64,
        hash_contents: bool,
        cancel: Option<&'a AtomicBool>,
        on_bytes: &'a mut dyn FnMut(u64),
    ) -> Self {
        Self {
            path,
            inner: BufferedInput::new(file.take(expected_len), buf),
            hasher: hash_contents.then(Sha256::new),
            bytes_read: 0,
            pending_report: 0,
            cancel,
            on_bytes,
        }
    }

    fn flush_progress(&mut self) {
        if self.pending_report > 0 {
            let delta = self.pending_report;
            self.pending_report = 0;
            (self.on_bytes)(delta);
        }
    }

    fn finish(mut self) -> (u64, Option<[u8; 32]>, File) {
        self.flush_progress();
        (
            self.bytes_read,
            self.hasher.map(|h| h.finalize().into()),
            self.inner.inner.into_inner(),
        )
    }
}

impl Read for PackFileReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(io::Error::other("operation cancelled by user"));
        }
        let n = self.inner.read(buf).map_err(io_at(self.path))?;
        if n > 0 {
            if let Some(ref mut hasher) = self.hasher {
                hasher.update(&buf[..n]);
            }
            let n64 = n as u64;
            self.bytes_read = self.bytes_read.saturating_add(n64);
            self.pending_report = self.pending_report.saturating_add(n64);
            if self.pending_report >= SOURCE_PROGRESS_STRIDE {
                self.flush_progress();
            }
        }
        Ok(n)
    }
}

struct PackState<'a, 'm> {
    emit_directory: &'a mut dyn FnMut(&str) -> Result<bool, StorageError>,
    filter: &'a FrozenPathFilter,
    read_buf: Zeroizing<Vec<u8>>,
    limits: UnpackLimits,
    entries_seen: u64,
    total_bytes: u64,
    cancel: Option<&'a AtomicBool>,
    excluded: Option<&'a OutputExclusion>,
    sync: Option<&'a crate::sync::Scan>,
    expected_files: Option<&'a mut HashMap<&'m str, &'m FileManifestEntry>>,
    wipe_plan: Option<&'a mut PackedWipePlan>,
    on_skip: &'a mut dyn FnMut(&str),
    on_source_bytes: &'a mut dyn FnMut(u64),
}

fn append_recursive<W: Write>(
    root: &Path,
    builder: &mut Builder<W>,
    fs_path: &Path,
    arc_path: &str,
    parent_key: Option<&(PathDedupKey, Option<usize>)>,
    state: &mut PackState<'_, '_>,
) -> Result<(), StorageError> {
    check_cancelled(state.cancel)?;
    let fs_access = long_fs_path(fs_path);
    let meta = match fs::symlink_metadata(&fs_access) {
        Ok(m) => m,
        Err(err) => {
            (state.on_skip)(&format!("{} ({err})", fs_path.display()));
            return Ok(());
        }
    };

    if meta.file_type().is_symlink()
        || (meta.is_dir()
            && crate::wiper::is_link_or_junction(fs_path, &meta).map_err(io_at(fs_path))?)
    {
        (state.on_skip)(&format!("symlink skipped: {arc_path}"));
        return Ok(());
    }

    if state.filter.excludes(root, fs_path, meta.is_dir()) {
        return Ok(());
    }
    if meta.is_file() {
        if state
            .sync
            .is_some_and(|scan| scan.unchanged.contains(arc_path))
        {
            return Ok(());
        }
        // Skip only exact output/staging files registered by the active writer for this run.
        if state
            .excluded
            .is_some_and(|ex| ex.is_excluded(fs_path, parent_key))
        {
            return Ok(());
        }
        validate_archive_path(Path::new(arc_path), state.limits.max_path_depth)?;
        let (f, fmeta) = match open_regular_nofollow_readonly(fs_path) {
            Ok(f) => f,
            Err(OpenRegularError::Symlink) => {
                (state.on_skip)(&format!("symlink skipped: {arc_path}"));
                return Ok(());
            }
            Err(OpenRegularError::Io(err)) => return Err(io_at(fs_path)(err).into()),
        };

        if !fmeta.is_file() {
            (state.on_skip)(&format!("non-regular file skipped: {arc_path}"));
            return Ok(());
        }
        state.entries_seen = state.entries_seen.saturating_add(1);
        if state.entries_seen > state.limits.max_file_count {
            return Err(StorageError::LimitExceeded(format!(
                "archive exceeds maximum entry count {}",
                state.limits.max_file_count
            )));
        }
        let file_len = fmeta.len();
        let mut sync_mtime = None;
        if let Some(expected) = state.expected_files.as_deref_mut() {
            match expected.remove(arc_path) {
                Some(entry) if entry.size == file_len => {
                    sync_mtime = state.sync.map(|_| entry.modified_unix);
                    if sync_mtime.is_some_and(|mtime| mtime != modified_unix(&fmeta)) {
                        return Err(crate::sync::changed(fs_path));
                    }
                }
                Some(entry) => {
                    let manifest_len = entry.size;
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "source file size changed between manifest scan and packing {arc_path}: manifest={manifest_len}, current={file_len}"
                        ),
                    )
                    .into());
                }
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("source file appeared after manifest scan: {arc_path}"),
                    )
                    .into());
                }
            }
        }
        state.total_bytes = state
            .total_bytes
            .checked_add(file_len)
            .ok_or_else(|| StorageError::LimitExceeded("unpacked size overflow".into()))?;
        if state.total_bytes > state.limits.max_total_bytes {
            return Err(StorageError::LimitExceeded(format!(
                "archive exceeds maximum unpacked size {} bytes",
                state.limits.max_total_bytes
            )));
        }

        let capture_wipe = state.wipe_plan.is_some();
        let protected = state
            .excluded
            .map(|e| &e.protected_files)
            .filter(|files| !files.is_empty());
        let identity = if capture_wipe || protected.is_some() {
            let id = file_handle_info(&f).map_err(io_at(fs_path))?.identity;
            if protected.is_some_and(|files| files.contains(&id)) {
                return Err(StorageError::InvalidPath(
                    "added file aliases a protected vault".into(),
                ));
            }
            Some(id)
        } else {
            None
        };

        let mut header = Header::new_gnu();
        header.set_metadata(&fmeta);
        header.set_entry_type(EntryType::Regular);
        header.set_size(file_len);
        header.set_cksum();

        let mut pack_reader = PackFileReader::new(
            fs_path,
            f,
            &mut state.read_buf,
            file_len,
            capture_wipe,
            state.cancel,
            state.on_source_bytes,
        );
        if let Err(err) = builder.append_data(&mut header, arc_path, &mut pack_reader) {
            check_cancelled(state.cancel)?;
            return Err(StorageError::Io(err));
        }
        let (bytes_read, sha256, mut finished_file) = pack_reader.finish();
        if bytes_read != file_len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("source file shortened while packing {arc_path}: expected {file_len} bytes, read {bytes_read}"),
            )
            .into());
        }
        // Detect concurrent file growth (#13): `file.take(file_len)` stops at `file_len`,
        // so check both final file metadata length and an explicit 1-byte EOF probe.
        let final_meta = finished_file.metadata()?;
        if sync_mtime.is_some_and(|mtime| mtime != modified_unix(&final_meta)) {
            return Err(crate::sync::changed(fs_path));
        }
        let final_len = final_meta.len();
        if final_len != file_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("source file grew/changed while packing {arc_path}: expected {file_len} bytes, now {final_len}"),
            )
            .into());
        }
        let mut eof_probe = [0u8; 1];
        if finished_file.read(&mut eof_probe)? != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("source file grew while packing {arc_path}: extra bytes observed past {file_len}"),
            )
            .into());
        }
        if let (Some(plan), Some(identity), Some(sha256)) =
            (state.wipe_plan.as_deref_mut(), identity, sha256)
        {
            plan.files.push(PackedFileRecord {
                path: fs_path.to_path_buf(),
                identity,
                size: bytes_read,
                sha256,
            });
        }
        return Ok(());
    }

    if meta.is_dir() {
        if state
            .excluded
            .is_some_and(|ex| ex.is_excluded(fs_path, parent_key))
        {
            return Ok(());
        }
        if !arc_path.is_empty() {
            validate_archive_path(Path::new(arc_path), state.limits.max_path_depth)?;
        }
        if !arc_path.is_empty() && (state.emit_directory)(arc_path)? {
            state.entries_seen = state.entries_seen.saturating_add(1);
            if state.entries_seen > state.limits.max_file_count {
                return Err(StorageError::LimitExceeded(format!(
                    "archive exceeds maximum entry count {}",
                    state.limits.max_file_count
                )));
            }
            builder.append_dir(arc_path, &fs_access)?;
        }
        if let Some(plan) = state.wipe_plan.as_deref_mut() {
            plan.dirs.push(fs_path.to_path_buf());
        }
        let dir_key = state.excluded.map(|ex| ex.directory(fs_path));
        let children = fs::read_dir(&fs_access)
            .and_then(|entries| sorted_children(fs_path, entries))
            .map_err(io_at(fs_path))?;
        let mut seen_names = children
            .iter()
            .any(|p| p.file_name().is_some_and(|n| n.to_str().is_none()))
            .then(|| HashSet::with_capacity(children.len()));
        for child in children {
            let name = child.file_name().unwrap_or_default().to_string_lossy();
            if seen_names
                .as_mut()
                .is_some_and(|set| !set.insert(name.as_ref().to_owned()))
            {
                return Err(StorageError::InvalidPath(format!(
                    "ambiguous non-UTF-8 filename collision in {}: '{}' maps to the same archive path as another entry",
                    fs_path.display(),
                    name
                )));
            }
            let next_arc = if arc_path.is_empty() {
                name.into_owned()
            } else {
                format!("{arc_path}/{name}")
            };
            append_recursive(root, builder, &child, &next_arc, dir_key.as_ref(), state)?;
        }
        return Ok(());
    }

    (state.on_skip)(&format!("special non-regular entry skipped: {arc_path}"));
    Ok(())
}

/// Stream `sources` into a tar (optionally gzip-compressed) writer. Drops `writer`
/// after finalizing so channel pipes receive EOF cleanly.
pub fn pack_sources<W: Write>(
    sources: &[PathBuf],
    writer: W,
    compress: bool,
    cancel: Option<&AtomicBool>,
    on_skip: impl FnMut(&str),
) -> Result<(), StorageError> {
    pack_sources_excluding(sources, writer, compress, cancel, None, on_skip)
}

pub(crate) fn pack_sources_excluding<W: Write>(
    sources: &[PathBuf],
    writer: W,
    compress: bool,
    cancel: Option<&AtomicBool>,
    excluded: Option<&OutputExclusion>,
    on_skip: impl FnMut(&str),
) -> Result<(), StorageError> {
    let _ = pack_sources_with_options(
        sources,
        writer,
        compress,
        UnpackLimits::default(),
        cancel,
        excluded,
        None,
        false,
        on_skip,
        |_| {},
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn pack_sources_with_options<W: Write>(
    sources: &[PathBuf],
    writer: W,
    compress: bool,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
    excluded: Option<&OutputExclusion>,
    expected_manifest: Option<&[FileManifestEntry]>,
    capture_wipe_plan: bool,
    on_skip: impl FnMut(&str),
    on_source_bytes: impl FnMut(u64),
) -> Result<PackedWipePlan, StorageError> {
    pack_sources_filtered(
        &FrozenPathFilter::default(),
        sources,
        writer,
        compress,
        limits,
        cancel,
        excluded,
        expected_manifest,
        capture_wipe_plan,
        on_skip,
        on_source_bytes,
    )
}
/// Pack using the snapshot returned by collect_manifest_with_filter.
pub fn pack_sources_with_filter<W: Write>(
    sources: &[PathBuf],
    writer: W,
    manifest: &VaultMetadata,
    filter: &FrozenPathFilter,
    cancel: Option<&AtomicBool>,
    on_skip: impl FnMut(&str),
) -> Result<(), StorageError> {
    pack_sources_filtered(
        filter,
        sources,
        writer,
        manifest.compressed,
        UnpackLimits::default(),
        cancel,
        None,
        Some(&manifest.files),
        false,
        on_skip,
        |_| {},
    )
    .map(|_| ())
}
#[allow(clippy::too_many_arguments)]
pub(crate) fn pack_sources_filtered<W: Write>(
    filter: &FrozenPathFilter,
    sources: &[PathBuf],
    writer: W,
    compress: bool,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
    excluded: Option<&OutputExclusion>,
    expected_manifest: Option<&[FileManifestEntry]>,
    capture_wipe_plan: bool,
    on_skip: impl FnMut(&str),
    on_source_bytes: impl FnMut(u64),
) -> Result<PackedWipePlan, StorageError> {
    let append = |builder: &mut Builder<&mut dyn Write>| {
        append_sources_filtered(
            filter,
            sources,
            builder,
            "",
            None,
            limits,
            cancel,
            excluded,
            expected_manifest,
            capture_wipe_plan,
            |_| Ok(true),
            on_skip,
            on_source_bytes,
        )
    };
    with_tar_builder(writer, compress, append)
}

pub(crate) fn with_tar_builder<T>(
    writer: impl Write,
    compress: bool,
    append: impl FnOnce(&mut Builder<&mut dyn Write>) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    let build = |sink: &mut dyn Write| {
        let mut builder = Builder::new(sink);
        let result = append(&mut builder)?;
        builder.finish()?;
        Ok::<_, StorageError>(result)
    };
    if compress {
        let mut enc = GzEncoder::new(writer, Compression::default());
        let result = build(&mut enc)?;
        enc.finish()?.flush()?;
        Ok(result)
    } else {
        let mut buf = BufferedOutput {
            inner: writer,
            buf: Zeroizing::new(Vec::with_capacity(PIPE_MAX_CHUNK_BYTES)),
        };
        let result = build(&mut buf)?;
        buf.flush()?;
        Ok(result)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn append_sources_filtered<W: Write>(
    filter: &FrozenPathFilter,
    sources: &[PathBuf],
    builder: &mut Builder<W>,
    prefix: &str,
    sync: Option<&crate::sync::Scan>,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
    excluded: Option<&OutputExclusion>,
    expected_manifest: Option<&[FileManifestEntry]>,
    capture_wipe_plan: bool,
    mut emit_directory: impl FnMut(&str) -> Result<bool, StorageError>,
    mut on_skip: impl FnMut(&str),
    mut on_source_bytes: impl FnMut(u64),
) -> Result<PackedWipePlan, StorageError> {
    let roots = match sync {
        Some(scan) => vec![(scan.folder.clone(), scan.archive_root().to_owned())],
        None => assign_unique_roots(sources),
    };
    let mut plan = PackedWipePlan::default();
    let mut expected_map = expected_manifest.map(|entries| {
        entries
            .iter()
            .map(|e| (e.path.as_str(), e))
            .collect::<HashMap<_, _>>()
    });
    let mut state = PackState {
        emit_directory: &mut emit_directory,
        filter,
        read_buf: Zeroizing::new(vec![0; 256 * 1024]),
        limits,
        entries_seen: 0,
        total_bytes: 0,
        cancel,
        excluded,
        sync,
        expected_files: expected_map.as_mut(),
        wipe_plan: capture_wipe_plan.then_some(&mut plan),
        on_skip: &mut on_skip,
        on_source_bytes: &mut on_source_bytes,
    };

    for (fs_path, arc_root) in roots {
        let arc_root = format!("{prefix}{arc_root}");
        append_recursive(&fs_path, builder, &fs_path, &arc_root, None, &mut state)?;
    }
    if let Some(remaining) = expected_map {
        if let Some((missing_path, _)) = remaining.into_iter().next() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "source file disappeared between manifest scan and packing: {missing_path}"
                ),
            )
            .into());
        }
    }
    Ok(plan)
}

pub(crate) fn sanitize_archive_path(
    entry_path: &Path,
    max_depth: usize,
) -> Result<PathBuf, StorageError> {
    validate_archive_path(entry_path, max_depth)?;
    Ok(entry_path
        .components()
        .filter_map(|c| {
            if let Component::Normal(part) = c {
                Some(part)
            } else {
                None
            }
        })
        .collect())
}
fn validate_archive_path(entry_path: &Path, max_depth: usize) -> Result<(), StorageError> {
    let raw = entry_path.to_string_lossy();
    // Apply portable archive path rules even when host Path::components
    // would treat a Windows prefix or backslash as ordinary filename bytes.
    if raw.starts_with('\\')
        || (raw.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            && raw.as_bytes().get(1) == Some(&b':'))
        || raw.split(['/', '\\']).any(|part| part == "..")
    {
        return Err(StorageError::InvalidPath(format!(
            "unsafe archive entry path: {raw}"
        )));
    }
    if raw.contains('\0') {
        return Err(StorageError::InvalidPath(
            "archive entry path contains NUL byte".into(),
        ));
    }

    let mut depth = 0usize;
    for comp in entry_path.components() {
        match comp {
            Component::Normal(_) => {
                depth += 1;
                if depth > max_depth {
                    return Err(StorageError::LimitExceeded(format!(
                        "archive entry exceeds maximum path depth {max_depth}"
                    )));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(StorageError::InvalidPath(format!(
                    "unsafe archive entry path: {}",
                    entry_path.display()
                )));
            }
        }
    }
    if depth == 0 {
        return Err(StorageError::InvalidPath("empty archive entry path".into()));
    }
    Ok(())
}

/// Whether this system can create a file or folder with exactly this name.
///
/// Windows itself decides, because the rules differ between versions: Windows 11 creates an
/// ordinary `aux.c`, Windows 10 opens a device. A final dot or space is dropped by all of them.
pub(crate) fn can_create_name(name: &str) -> bool {
    #[cfg(windows)]
    {
        if name.is_empty()
            || name.chars().any(|c| {
                matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*') || c < ' '
            })
        {
            return false;
        }
        let path = Path::new(r"C:\x").join(name);
        std::path::absolute(&path).is_ok_and(|p| p.as_os_str() == path.as_os_str())
    }
    #[cfg(not(windows))]
    {
        !name.is_empty() && !name.contains(['/', '\0'])
    }
}

/// Refuse a path in an archive that cannot become a file here.
pub(crate) fn check_creatable(rel: &Path) -> Result<(), StorageError> {
    for comp in rel.components() {
        if let Component::Normal(part) = comp {
            let name = part.to_string_lossy();
            if !can_create_name(&name) {
                return Err(StorageError::InvalidPath(format!(
                    "this system cannot create the name '{name}'. Read the file with cat, or extract the vault on another system / bu sistem '{name}' adını oluşturamaz. Dosyayı cat ile okuyun veya kasayı başka bir sistemde çıkarın: {}",
                    rel.display()
                )));
            }
        }
    }
    Ok(())
}

/// Hard upper bounds enforced while unpacking decrypted tar streams (tar-bomb defense).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnpackLimits {
    pub max_total_bytes: u64,
    pub max_file_count: u64,
    pub max_path_depth: usize,
}

impl Default for UnpackLimits {
    fn default() -> Self {
        Self {
            max_total_bytes: MAX_CONTENT_BYTES,
            max_file_count: 500_000,
            max_path_depth: 128,
        }
    }
}

impl UnpackLimits {
    /// The limits for a vault whose authenticated metadata declares `original_size` bytes.
    /// Above the limit of older versions, a vault gets only as much room as it declares.
    /// Everything that they could open keeps opening.
    pub fn for_contents(original_size: u64) -> Self {
        Self {
            max_total_bytes: original_size.clamp(OLD_MAX_CONTENT_BYTES, MAX_CONTENT_BYTES),
            ..Self::default()
        }
    }
}

/// Most bytes that one vault can hold.
pub const MAX_CONTENT_BYTES: u64 = 16 * 1024 * 1024 * 1024 * 1024; // 16 TiB
/// The same limit in versions before 4.12.0. They refuse to open anything larger.
const OLD_MAX_CONTENT_BYTES: u64 = 64 * 1024 * 1024 * 1024; // 64 GiB

/// Whether versions before 4.12.0 refuse a vault with this many bytes of contents.
pub fn too_large_for_old_versions(content_bytes: u64) -> bool {
    content_bytes > OLD_MAX_CONTENT_BYTES
}

/// Normalize an archive member selector path to canonical forward-slash form (`a/b/c`).
/// Spaces around a name belong to it.
pub fn normalize_archive_selector(raw: &str) -> String {
    if raw.trim().is_empty() {
        return String::new();
    }
    raw.replace('\\', "/")
        .split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect::<Vec<_>>()
        .join("/")
}

fn create_unpack_dirs(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(long_fs_path(path))
}

fn unpack_tar_stream<R: Read>(
    reader: R,
    dest_dir: &Path,
    limits: UnpackLimits,
    filter: Option<&ArchiveSelector>,
    cancel: Option<&AtomicBool>,
    mut on_bytes: Option<&mut dyn FnMut(u64)>,
) -> Result<u64, StorageError> {
    create_unpack_dirs(dest_dir)?;
    let mut file_count = 0u64;
    let mut buf = Zeroizing::new(vec![0; 64 * 1024]);
    let mut created = HashSet::<PathBuf>::new();
    let mut last = PathBuf::new();
    let mut ensure_dir = |path: &Path| -> io::Result<()> {
        if last == path {
            return Ok(());
        }
        if !created.contains(path) {
            create_unpack_dirs(path)?;
            if created.len() < 4095 {
                created.insert(path.to_owned());
            }
        }
        last.clear();
        last.push(path);
        Ok(())
    };
    visit_tar_entries(reader, limits, cancel, |rel, entry| {
        let is_dir = entry.header().entry_type() == EntryType::Directory;
        if let Some(selected) = filter {
            let rel_unix = rel.to_string_lossy().replace('\\', "/");
            if !selected.matches_entry(&rel_unix, is_dir) {
                if !is_dir && entry.size() > 0 {
                    if let Some(ref mut cb) = on_bytes {
                        cb(entry.size());
                    }
                }
                return Ok(());
            }
        }
        let out_path = dest_dir.join(rel);
        check_creatable(rel)?;

        if is_dir {
            ensure_dir(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                ensure_dir(parent)?;
            }
            let mut opts = fs::OpenOptions::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut out_file = opts
                .write(true)
                .create_new(true)
                .open(long_fs_path(&out_path))
                .map_err(|e| {
                    if e.kind() == io::ErrorKind::AlreadyExists {
                        StorageError::InvalidPath(format!(
                            "archive entry collision (duplicate or case-conflicting path): {}",
                            rel.display()
                        ))
                    } else {
                        StorageError::Io(e)
                    }
                })?;
            // Accumulate short tar reads directly in the reusable write buffer.
            let mut used = 0;
            loop {
                check_cancelled(cancel)?;
                let n = entry.read(&mut buf[used..])?;
                used += n;
                if used > 0 && (n == 0 || used == buf.len()) {
                    out_file.write_all(&buf[..used])?;
                    if let Some(cb) = on_bytes.as_mut() {
                        cb(used as u64);
                    }
                    used = 0;
                }
                if n == 0 {
                    break;
                }
            }
            out_file.flush()?;
            // Best-effort restore of original file modification timestamp (#20.9).
            // The header can hold dates that the system cannot represent.
            let modified = entry
                .header()
                .mtime()
                .ok()
                .filter(|secs| *secs > 0)
                .and_then(|secs| UNIX_EPOCH.checked_add(std::time::Duration::from_secs(secs)));
            if let Some(modified) = modified {
                let _ = out_file.set_modified(modified);
            }
            crate::atomic::close_checked(out_file)?;
            file_count += 1;
        }
        Ok(())
    })?;
    Ok(file_count)
}

// tar 0.4 consumes GNU long names/links and PAX records inside next(), before
// returning an Entry. Bound that entire read (including sparse extensions), while
// letting tar interpret checksums, padding, PAX size overrides and path precedence.
struct TarBudget<'a, R> {
    input: R,
    remaining: &'a std::cell::Cell<u64>,
    cancel: Option<&'a AtomicBool>,
}
impl<R: Read> Read for TarBudget<'_, R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err(io::Error::other("cancelled"));
        }
        let limit = self.remaining.get().min(out.len() as u64) as usize;
        if limit == 0 {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        let n = self.input.read(&mut out[..limit])?;
        self.remaining.set(self.remaining.get() - n as u64);
        Ok(n)
    }
}

pub(crate) fn visit_tar_entries<R: Read>(
    reader: R,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
    mut visit: impl FnMut(&Path, &mut tar::Entry<'_, &mut dyn Read>) -> Result<(), StorageError>,
) -> Result<(), StorageError> {
    let remaining = std::cell::Cell::new(0);
    let mut limited = TarBudget {
        input: reader,
        remaining: &remaining,
        cancel,
    };
    let mut archive = Archive::new(&mut limited as &mut dyn Read);
    let mut padding = 0;
    let mut scratch = zeroize::Zeroizing::new([0u8; 8192]);
    let mut entries_seen = 0u64;
    let mut total_bytes = 0u64;

    let mut entries = archive.entries()?;
    loop {
        check_cancelled(cancel)?;
        // 1 MiB for extension records (including their headers), plus the
        // regular header and the preceding member's alignment padding.
        remaining.set(padding + rpm_core::constants::MAX_HEADER_SIZE as u64 + 512);
        let Some(result) = entries.next() else { break };
        check_cancelled(cancel)?;
        let mut entry = result.map_err(|err| {
            if remaining.get() == 0 {
                StorageError::LimitExceeded(
                    "TAR extension data exceeds 1 MiB / TAR uzantı verisi 1 MiB sınırını aşıyor"
                        .into(),
                )
            } else {
                StorageError::Io(err)
            }
        })?;
        let etype = entry.header().entry_type();
        if etype != EntryType::Regular && etype != EntryType::Directory {
            return Err(StorageError::InvalidPath(format!(
                "unsupported/unsafe entry type {etype:?}"
            )));
        }

        entries_seen += 1;
        if entries_seen > limits.max_file_count {
            return Err(StorageError::LimitExceeded(format!(
                "archive exceeds maximum entry count {}",
                limits.max_file_count
            )));
        }

        let raw_path = entry.path()?.into_owned();
        let rel = sanitize_archive_path(&raw_path, limits.max_path_depth)?;
        // The tar reader consumes skipped entries too. Charge their effective
        // size (including PAX size overrides) before applying the selection.
        total_bytes = total_bytes
            .checked_add(entry.size())
            .ok_or_else(|| StorageError::LimitExceeded("unpacked size overflow".into()))?;
        if total_bytes > limits.max_total_bytes {
            return Err(StorageError::LimitExceeded(format!(
                "archive exceeds maximum unpacked size {} bytes",
                limits.max_total_bytes
            )));
        }
        padding = (512 - entry.size() % 512) % 512;
        remaining.set(entry.size());
        visit(&rel, &mut entry)?;
        // Drain skipped data under its own size budget, never the next header's.
        while remaining.get() != 0 {
            check_cancelled(cancel)?;
            let read = entry.read(&mut scratch[..]);
            check_cancelled(cancel)?;
            if read? == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
            }
        }
    }
    Ok(())
}

/// Tar iteration stops at its first end marker. Finish reading the gzip member
/// before publishing the result, so its CRC32 and original length are checked.
pub(crate) fn with_tar_reader<R: Read, T>(
    mut input: R,
    compressed: bool,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
    parse: impl FnOnce(&mut dyn Read) -> Result<T, StorageError>,
) -> Result<T, StorageError> {
    if !compressed {
        return parse(&mut input);
    }
    let mut input_buf = Zeroizing::new(vec![0; 64 * 1024]);
    let mut gzip = GzDecoder::new(BufferedInput::new(input, &mut input_buf));
    let result = parse(&mut gzip)?;
    let mut buf = Zeroizing::new(vec![0; 64 * 1024]);
    // Permit tar record padding even with tiny caller-supplied file limits.
    let mut remaining = limits.max_total_bytes.max(10 * 1024);
    loop {
        check_cancelled(cancel)?;
        let n = gzip.read(&mut buf[..])?;
        if n == 0 {
            break;
        }
        remaining = remaining.checked_sub(n as u64).ok_or_else(|| {
            StorageError::LimitExceeded("excessive data after tar end marker".into())
        })?;
    }
    Ok(result)
}

/// Safely unpack only the entries matching `selected_paths` (literal prefixes or globs)
/// while still validating every entry header for Tar-Slip, symlinks, and bomb limits.
pub fn unpack_vault_stream_selected<R: Read>(
    reader: R,
    dest_dir: &Path,
    compressed: bool,
    selected_paths: &[String],
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
) -> Result<u64, StorageError> {
    unpack_vault_stream_selected_with_progress(
        reader,
        dest_dir,
        compressed,
        &ArchiveSelector::patterns(selected_paths)?,
        limits,
        cancel,
        |_| {},
    )
}

pub(crate) fn unpack_vault_stream_selected_with_progress<R: Read>(
    reader: R,
    dest_dir: &Path,
    compressed: bool,
    filter: &ArchiveSelector,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
    mut on_bytes: impl FnMut(u64),
) -> Result<u64, StorageError> {
    with_tar_reader(reader, compressed, limits, cancel, |tar| {
        unpack_tar_stream(
            tar,
            dest_dir,
            limits,
            Some(filter),
            cancel,
            Some(&mut on_bytes),
        )
    })
}

/// Safely unpack a tar (or tar.gz) stream into `dest_dir` with explicit safety bounds.
pub fn unpack_vault_stream_with_limits<R: Read>(
    reader: R,
    dest_dir: &Path,
    compressed: bool,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
) -> Result<u64, StorageError> {
    unpack_vault_stream_with_limits_and_progress(
        reader,
        dest_dir,
        compressed,
        limits,
        cancel,
        |_| {},
    )
}

pub(crate) fn unpack_vault_stream_with_limits_and_progress<R: Read>(
    reader: R,
    dest_dir: &Path,
    compressed: bool,
    limits: UnpackLimits,
    cancel: Option<&AtomicBool>,
    mut on_bytes: impl FnMut(u64),
) -> Result<u64, StorageError> {
    with_tar_reader(reader, compressed, limits, cancel, |tar| {
        unpack_tar_stream(tar, dest_dir, limits, None, cancel, Some(&mut on_bytes))
    })
}

/// Safely unpack a tar (or tar.gz) stream into `dest_dir`, blocking symlinks, Tar-Slip paths, and tar bombs.
pub fn unpack_vault_stream<R: Read>(
    reader: R,
    dest_dir: &Path,
    compressed: bool,
    cancel: Option<&AtomicBool>,
) -> Result<u64, StorageError> {
    unpack_vault_stream_with_limits(
        reader,
        dest_dir,
        compressed,
        UnpackLimits::default(),
        cancel,
    )
}

#[cfg(test)]
mod tests {
    use super::format_unix_rfc3339;

    #[test]
    fn directory_iteration_error_aborts_partial_listing() {
        use std::{fs, io};
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("first"), b"data").unwrap();
        let entries = fs::read_dir(dir.path())
            .unwrap()
            .chain(std::iter::once(Err(io::ErrorKind::PermissionDenied.into())));
        let error = super::sorted_children(dir.path(), entries).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn impossible_modification_dates_do_not_stop_extraction() {
        for secs in [u64::MAX, i64::MAX as u64, 1 << 40] {
            let mut tar = tar::Builder::new(Vec::new());
            let mut header = tar::Header::new_gnu();
            header.set_size(4);
            header.set_mode(0o600);
            header.set_mtime(secs);
            tar.append_data(&mut header, "a.txt", &b"data"[..]).unwrap();
            let tar = tar.into_inner().unwrap();
            let dir = tempfile::tempdir().unwrap();
            super::unpack_vault_stream(tar.as_slice(), dir.path(), false, None).unwrap();
            assert_eq!(std::fs::read(dir.path().join("a.txt")).unwrap(), b"data");
        }
    }

    #[test]
    fn utc_rfc3339_formatting_handles_epoch_and_leap_day() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_709_251_199), "2024-02-29T23:59:59Z");
        assert_eq!(format_unix_rfc3339(1_709_251_200), "2024-03-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_767_225_600), "2026-01-01T00:00:00Z");
    }

    /// The answer must match what the system really does with the name.
    #[test]
    fn a_name_is_accepted_exactly_when_the_system_creates_it() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "CON",
            "con",
            "AUX",
            "NUL",
            "aux.c",
            "Nul.txt",
            "COM1",
            "com9.log",
            "COM1 .txt",
            "LPT1",
            "lpt9.dat",
            "CONIN$",
            "notes:ads.txt",
            "bad<name.txt",
            "bad>name.txt",
            "bad\"name.txt",
            "bad|name.txt",
            "bad?name.txt",
            "bad*name.txt",
            "trailing.",
            "trailing ",
            "ctrl\x07char.txt",
            "console.txt",
            "aux_file.c",
            "COM0.txt",
            "COM10.txt",
            "normal.tar.gz",
            "Iğdır-ölçü.txt",
            ".hidden",
        ] {
            let folder = dir.path().join("t");
            std::fs::create_dir(&folder).unwrap();
            let made = std::fs::write(folder.join(name), b"x").is_ok();
            let listed: Vec<_> = std::fs::read_dir(&folder)
                .unwrap()
                .map(|e| e.unwrap().file_name().into_string().unwrap())
                .collect();
            assert_eq!(
                super::can_create_name(name),
                made && listed == [name],
                "{name:?} {made} {listed:?}"
            );
            let rel = std::path::Path::new("sub").join(name);
            assert_eq!(
                super::check_creatable(&rel).is_ok(),
                super::can_create_name(name)
            );
            std::fs::remove_dir_all(&folder).unwrap();
        }
        for never in ["", "a/b", "a\0b"] {
            assert!(!super::can_create_name(never), "{never:?}");
        }
    }

    #[test]
    fn an_unreadable_file_or_folder_is_named_in_the_error() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("docs");
        std::fs::create_dir_all(folder.join("sub")).unwrap();
        let closed = folder.join("sub").join("open.db");
        std::fs::write(&closed, b"x").unwrap();
        // Another program has the file open for itself.
        #[cfg(windows)]
        let _lock = {
            use std::os::windows::fs::OpenOptionsExt;
            let mut open = std::fs::OpenOptions::new();
            open.read(true).share_mode(0).open(&closed).unwrap()
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let none = std::fs::Permissions::from_mode(0o0);
            std::fs::set_permissions(&closed, none).unwrap();
            if std::fs::File::open(&closed).is_ok() {
                return; // Root can read everything.
            }
        }
        let pack = || {
            super::pack_sources(
                std::slice::from_ref(&folder),
                std::io::sink(),
                false,
                None,
                |_| {},
            )
        };
        let err = pack().unwrap_err().to_string();
        assert!(err.contains("open.db"), "{err}");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sub = folder.join("sub");
            let mode = |m| std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(m));
            mode(0).unwrap();
            let errors = [
                pack().unwrap_err(),
                super::collect_manifest(std::slice::from_ref(&folder), false, None).unwrap_err(),
            ];
            mode(0o700).unwrap();
            for err in errors {
                assert!(err.to_string().contains("sub"), "{err}");
            }
        }
    }

    #[test]
    fn a_link_alone_is_refused_and_a_link_beside_a_file_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("doc.txt"), b"x").unwrap();
        let link = dir.path().join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&link, &real])
            .output()
            .unwrap()
            .status
            .success());
        for sources in [vec![link.clone()], vec![link.clone(), link.join("")]] {
            let err = super::collect_manifest(&sources, false, None).unwrap_err();
            assert!(matches!(err, crate::StorageError::InvalidPath(_)), "{err}");
            assert!(err.to_string().contains("link"), "{err}");
        }
        let both = [link.clone(), real.join("doc.txt")];
        let manifest = super::collect_manifest(&both, false, None).unwrap();
        assert_eq!(manifest.files.len(), 1);
        // The folder behind the link is an ordinary source.
        let inside = [link.join("doc.txt")];
        assert_eq!(
            super::collect_manifest(&inside, false, None)
                .unwrap()
                .files
                .len(),
            1
        );
    }

    #[test]
    fn what_is_packed_here_can_be_extracted_here() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("code");
        std::fs::create_dir(&folder).unwrap();
        let names: Vec<_> = ["main.c", "aux.c", "con.txt", "com1.log", "a:b", "x?"]
            .into_iter()
            .filter(|name| super::can_create_name(name))
            .collect();
        assert!(names.contains(&"main.c"));
        for name in &names {
            std::fs::write(folder.join(name), name).unwrap();
        }
        let mut tar = Vec::new();
        super::pack_sources(&[folder], &mut tar, false, None, |_| {}).unwrap();
        let out = dir.path().join("out");
        super::unpack_vault_stream(tar.as_slice(), &out, false, None).unwrap();
        for name in names {
            assert_eq!(
                std::fs::read(out.join("code").join(name)).unwrap(),
                name.as_bytes()
            );
        }
    }

    #[test]
    fn unpack_tar_stream_rejects_duplicate_entries_and_impossible_names() {
        use std::io::Cursor;

        fn build_raw_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
            let mut out = Vec::new();
            {
                let mut builder = tar::Builder::new(&mut out);
                for (name, data) in entries {
                    let mut hdr = tar::Header::new_ustar();
                    hdr.set_size(data.len() as u64);
                    hdr.set_mode(0o644);
                    hdr.set_entry_type(tar::EntryType::Regular);
                    // Use raw name bytes in header so reserved/colon names aren't rejected by builder
                    let mut raw_name = [0u8; 100];
                    let bytes = name.as_bytes();
                    raw_name[..bytes.len()].copy_from_slice(bytes);
                    hdr.as_ustar_mut().unwrap().name = raw_name;
                    hdr.set_cksum();
                    builder.append(&hdr, &data[..]).unwrap();
                }
                builder.finish().unwrap();
            }
            out
        }

        // Duplicate exact filename must be rejected instead of silently overwritten.
        let dup_tar = build_raw_tar(&[("dup.txt", b"first"), ("dup.txt", b"second")]);
        let dst = tempfile::tempdir().unwrap();
        let err =
            super::unpack_vault_stream(Cursor::new(&dup_tar), dst.path(), false, None).unwrap_err();
        assert!(
            matches!(err, crate::StorageError::InvalidPath(_)),
            "expected InvalidPath for duplicate tar entry, got {err:?}"
        );

        #[cfg(windows)]
        {
            // Case-insensitive collision on Windows must fail via create_new(true).
            let case_tar = build_raw_tar(&[("Case.txt", b"upper"), ("case.txt", b"lower")]);
            let dst_case = tempfile::tempdir().unwrap();
            assert!(
                super::unpack_vault_stream(Cursor::new(&case_tar), dst_case.path(), false, None)
                    .is_err(),
                "case-colliding entries on Windows must not silently overwrite each other"
            );

            // Names that Windows would change, or open as something else, must be rejected.
            for bad_name in ["nul", "dir/notes:stream.txt", "sub/trailing."] {
                let bad_tar = build_raw_tar(&[(bad_name, b"payload")]);
                let dst_bad = tempfile::tempdir().unwrap();
                let err =
                    super::unpack_vault_stream(Cursor::new(&bad_tar), dst_bad.path(), false, None)
                        .unwrap_err();
                assert!(
                    matches!(err, crate::StorageError::InvalidPath(_)),
                    "expected InvalidPath for {bad_name:?}, got {err:?}"
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_lossy_intra_directory_collision_is_rejected() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("nonutf8");
        std::fs::create_dir_all(&folder).unwrap();
        let p1 = folder.join(OsStr::from_bytes(b"file_\x80.txt"));
        let p2 = folder.join(OsStr::from_bytes(b"file_\x81.txt"));
        std::fs::write(&p1, b"one").unwrap();
        std::fs::write(&p2, b"two").unwrap();

        let err = super::collect_manifest(std::slice::from_ref(&folder), false, None).unwrap_err();
        assert!(matches!(err, crate::StorageError::InvalidPath(_)));
    }

    #[test]
    fn manifest_matches_packed_size_after_write_via_another_hard_link() {
        use std::{fs, io};
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("src");
        fs::create_dir(&folder).unwrap();
        let source = folder.join("data.bin");
        let alias = dir.path().join("alias.bin");
        fs::write(&source, b"short").unwrap();
        fs::hard_link(&source, &alias).unwrap();
        let data = b"longer content written through the other name";
        fs::write(&alias, data).unwrap();

        let sources = [folder];
        let meta = super::collect_manifest(&sources, false, None).unwrap();
        assert_eq!(meta.original_size, data.len() as u64);
        assert_eq!(meta.files.len(), 1);
        assert_eq!(meta.files[0].size, data.len() as u64);
        super::pack_sources_with_options(
            &sources,
            io::sink(),
            false,
            super::UnpackLimits::default(),
            None,
            None,
            Some(&meta.files),
            false,
            |_| {},
            |_| {},
        )
        .unwrap();
    }

    #[test]
    fn pack_sources_detects_pass1_to_pass2_size_and_file_drift() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("src");
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("growing.bin");
        std::fs::write(&file, b"initial").unwrap();

        let meta = super::collect_manifest(std::slice::from_ref(&folder), false, None).unwrap();

        // 1. File grows between Pass 1 (manifest) and Pass 2 (pack) -> rejected.
        std::fs::write(&file, b"initial_plus_appended_bytes").unwrap();
        let mut sink = Vec::new();
        let err = super::pack_sources_with_options(
            std::slice::from_ref(&folder),
            &mut sink,
            false,
            super::UnpackLimits::default(),
            None,
            None,
            Some(&meta.files),
            false,
            |_| {},
            |_| {},
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("size changed"),
            "expected size-drift error, got: {err}"
        );

        // 2. Restore original size, but add an extra file between Pass 1 and Pass 2 -> rejected.
        std::fs::write(&file, b"initial").unwrap();
        let extra = folder.join("late_file.txt");
        std::fs::write(&extra, b"surprise").unwrap();
        let mut sink2 = Vec::new();
        let err2 = super::pack_sources_with_options(
            std::slice::from_ref(&folder),
            &mut sink2,
            false,
            super::UnpackLimits::default(),
            None,
            None,
            Some(&meta.files),
            false,
            |_| {},
            |_| {},
        )
        .unwrap_err();
        assert!(
            err2.to_string().contains("appeared after manifest scan"),
            "expected appeared-file error, got: {err2}"
        );

        // 3. Remove both files so Pass 1 file disappears before Pass 2 -> rejected.
        std::fs::remove_file(&extra).unwrap();
        std::fs::remove_file(&file).unwrap();
        let mut sink3 = Vec::new();
        let err3 = super::pack_sources_with_options(
            std::slice::from_ref(&folder),
            &mut sink3,
            false,
            super::UnpackLimits::default(),
            None,
            None,
            Some(&meta.files),
            false,
            |_| {},
            |_| {},
        )
        .unwrap_err();
        assert!(
            err3.to_string().contains("disappeared"),
            "expected disappeared-file error, got: {err3}"
        );
    }

    #[test]
    fn sync_checks_mtime_after_packing() {
        use super::*;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        fs::write(&file, "data").unwrap();
        let source = crate::SyncSource {
            folder: dir.path(),
            vault_folder: Some("."),
        };
        let auth = rpm_core::Auth::Password {
            password: b"pw",
            keyfile_hash: None,
        };
        let opts = crate::VaultUpdateOptions::new(dir.path(), auth);
        let (scan, filter) = crate::sync::Scan::new(source, &opts, &HashMap::new()).unwrap();
        let time =
            UNIX_EPOCH + std::time::Duration::from_secs(scan.plan.added[0].modified_unix + 60);
        let err = append_sources_filtered(
            &filter,
            &[],
            &mut Builder::new(io::sink()),
            "",
            Some(&scan),
            UnpackLimits::default(),
            None,
            None,
            Some(&scan.plan.added),
            false,
            |_| Ok(true),
            |_| {},
            |_| {
                File::options()
                    .write(true)
                    .open(&file)
                    .unwrap()
                    .set_modified(time)
                    .unwrap();
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("folder changed after scan"),
            "{err}"
        );
    }

    #[test]
    fn pack_sources_deterministically_aborts_when_source_file_grows_mid_read() {
        use std::io::Write;

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("growing_mid_read.bin");
        // > 64 KiB so `on_source_bytes` triggers mid-read.
        std::fs::write(&file, vec![0x22u8; 160 * 1024]).unwrap();

        let grow_target = file.clone();
        let grew = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let grew_cb = std::sync::Arc::clone(&grew);
        let mut sink = Vec::new();
        let err = super::pack_sources_with_options(
            std::slice::from_ref(&file),
            &mut sink,
            false,
            super::UnpackLimits::default(),
            None,
            None,
            None,
            false,
            |_| {},
            move |_| {
                if !grew_cb.swap(true, std::sync::atomic::Ordering::Relaxed) {
                    let mut f = std::fs::OpenOptions::new()
                        .append(true)
                        .open(&grow_target)
                        .unwrap();
                    f.write_all(b"APPENDED_MID_STREAM_DATA").unwrap();
                    f.flush().unwrap();
                }
            },
        )
        .unwrap_err();
        assert!(
            grew.load(std::sync::atomic::Ordering::Relaxed),
            "on_source_bytes callback must have fired mid-read"
        );
        assert!(
            err.to_string().contains("grew"),
            "expected growing-file abort error, got: {err}"
        );
    }
}

#[test]
fn tar_extension_budget_precedes_payload_allocation() {
    for kind in *b"LKx" {
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::new(kind));
        h.set_size(128 * 1024 * 1024);
        h.set_cksum();
        let mut input = h
            .as_bytes()
            .as_slice()
            .chain(io::repeat(0).take(2 * 1024 * 1024));
        let err = visit_tar_entries(&mut input, UnpackLimits::default(), None, |_, _| Ok(()))
            .unwrap_err();
        assert!(matches!(err, StorageError::LimitExceeded(_)), "{err}");
        assert!(input.get_ref().1.limit() > 900_000);
    }
}

#[test]
fn a_vault_gets_no_more_room_than_it_declares() {
    const GIB: u64 = 1024 * 1024 * 1024;
    for (declared, allowed) in [
        (0, 64 * GIB),
        (64 * GIB, 64 * GIB),
        (64 * GIB + 1, 64 * GIB + 1),
        (MAX_CONTENT_BYTES, MAX_CONTENT_BYTES),
        (u64::MAX, 16 * 1024 * GIB),
    ] {
        let limits = UnpackLimits::for_contents(declared);
        assert_eq!(limits.max_total_bytes, allowed);
        assert_eq!(
            limits.max_file_count,
            UnpackLimits::default().max_file_count
        );
        assert_eq!(
            limits.max_path_depth,
            UnpackLimits::default().max_path_depth
        );
    }
    assert!(!too_large_for_old_versions(64 * GIB));
    assert!(too_large_for_old_versions(64 * GIB + 1));
}

#[test]
fn packager_selective_globs_extract_only_matching_tar_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let docs = tmp.path().join("docs");
    fs::create_dir_all(docs.join("sub")).unwrap();
    for file in ["sub/file.txt", "sub/note.md", "readme.md", "other.bin"] {
        fs::write(docs.join(file), file).unwrap();
    }
    let mut tar = vec![];
    pack_sources(&[docs], &mut tar, false, None, |_| {}).unwrap();
    let out = tmp.path().join("selected");
    let count = unpack_vault_stream_selected(
        tar.as_slice(),
        &out,
        false,
        &["*.txt".into(), "docs/**/*.md".into()],
        UnpackLimits::default(),
        None,
    )
    .unwrap();
    assert_eq!(count, 3);
    assert_eq!(
        fs::read(out.join("docs/sub/file.txt")).unwrap(),
        b"sub/file.txt"
    );
    assert!(!out.join("docs/other.bin").exists());
}

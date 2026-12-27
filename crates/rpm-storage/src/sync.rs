//! Compare authenticated file metadata to one filtered local directory.
#![forbid(unsafe_code)]

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use rpm_core::FileManifestEntry;

use crate::packager::{can_create_name, check_cancelled, collect_sync_files};
use crate::repack::name_key;
use crate::wiper::{is_link_or_junction, is_real_directory, long_fs_path, normalized_input};
use crate::{FrozenPathFilter, StorageError, VaultUpdateOptions};

type Result<T> = std::result::Result<T, StorageError>;

#[derive(Clone, Copy, Debug)]
pub struct SyncSource<'a> {
    pub folder: &'a Path,
    /// Default to the local folder name. "." selects the entire vault.
    pub vault_folder: Option<&'a str>,
}

#[derive(PartialEq, Eq, Clone, Debug)]
pub struct SyncPlan {
    pub needs_output: bool,
    pub vault_folder: String,
    pub added: Vec<FileManifestEntry>,
    pub changed: Vec<FileManifestEntry>,
    pub removed: Vec<FileManifestEntry>,
    pub unchanged: usize,
    pub kept: usize,
    pub skipped: usize,
}

impl SyncPlan {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }
}

pub(crate) struct Scan {
    pub folder: PathBuf,
    pub plan: SyncPlan,
    pub unchanged: HashSet<String>,
    renamed: HashSet<String>,
}

pub(crate) fn changed(path: &Path) -> StorageError {
    StorageError::InvalidInput(format!(
        "folder changed after scan / taramadan sonra klasör değişti: {}",
        path.display()
    ))
}

fn relative<'a>(root: &str, path: &'a str) -> Option<&'a str> {
    if root == "." {
        Some(path)
    } else {
        path.strip_prefix(root)?.strip_prefix('/')
    }
}

fn select(source: SyncSource<'_>, old: &HashMap<String, FileManifestEntry>) -> Result<String> {
    if source.vault_folder == Some(".") {
        return Ok(".".into());
    }
    let name = match source.vault_folder {
        Some(raw) => crate::repack::normalize(raw).map_err(|_| {
            StorageError::InvalidInput("invalid vault folder / geçersiz kasa klasörü".into())
        })?,
        None => {
            let path = normalized_input(source.folder);
            let resolved;
            let path = if path.file_name().is_none() {
                resolved = fs::canonicalize(path)?;
                &resolved
            } else {
                path
            };
            path.file_name()
                .ok_or_else(|| {
                    StorageError::InvalidInput(
                        "choose the folder of the vault / kasa klasörünü seçin".into(),
                    )
                })?
                .to_string_lossy()
                .into_owned()
        }
    };
    if old.keys().any(|p| relative(&name, p).is_some()) {
        return Ok(name);
    }
    let roots: BTreeSet<_> = old
        .keys()
        .filter_map(|p| p.split_once('/').map(|(root, _)| root))
        .collect();
    if cfg!(windows) && source.vault_folder.is_none() {
        let folded = name_key(&name);
        if let Some(root) = roots.iter().find(|r| name_key(r) == folded) {
            return Ok((*root).into());
        }
    }
    let found = roots.into_iter().take(5).collect::<Vec<_>>().join(", ");
    Err(StorageError::InvalidInput(format!(
        "the vault has no folder named '{name}' (found: {found}). Choose the folder of the vault (--vault-folder) / kasada '{name}' adlı klasör yok (bulunanlar: {found}). Kasa klasörünü seçin (--vault-folder)"
    )))
}

#[derive(PartialEq, Eq)]
enum Local {
    Gone,
    Present,
    Protected,
}

pub(crate) type DirectoryNames = HashMap<PathBuf, Option<std::ffi::OsString>>;

// Return None for links and special files, which the scan skips.
fn local_type(path: &mut PathBuf, names: &mut DirectoryNames) -> io::Result<Option<fs::FileType>> {
    let meta = fs::symlink_metadata(long_fs_path(path))?;
    if is_link_or_junction(path, &meta)? || (!meta.is_file() && !meta.is_dir()) {
        return Ok(None);
    }
    if cfg!(windows) && meta.is_dir() {
        if names.len() >= 4096 {
            names.clear();
        }
        let real = names.entry(path.clone()).or_insert_with(|| {
            fs::canonicalize(long_fs_path(path))
                .ok()?
                .file_name()
                .map(|s| s.to_owned())
        });
        if let Some(name) = real
            .as_deref()
            .filter(|&name| Some(name) != path.file_name())
        {
            path.set_file_name(name);
        }
    }
    Ok(Some(meta.file_type()))
}

// A missing parent must not hide a rule that excludes the file itself.
fn keep(
    folder: &Path,
    rel: &str,
    dir: bool,
    filter: &FrozenPathFilter,
    names: &mut DirectoryNames,
) -> Result<Local> {
    let mut path = folder.to_owned();
    let mut missing = false;
    let mut replaced_by_dir = false;
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        if !can_create_name(part) {
            return Ok(Local::Protected);
        }
        path.push(part);
        let want_dir = dir || parts.peek().is_some();
        if !missing {
            match local_type(&mut path, names) {
                Ok(None) => return Ok(Local::Protected),
                Ok(Some(kind)) => {
                    if filter.excludes(folder, &path, kind.is_dir()) {
                        return Ok(Local::Protected);
                    }
                    if kind.is_dir() == want_dir {
                        continue;
                    }
                    replaced_by_dir = kind.is_dir();
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                    ) => {}
                Err(e) => {
                    if filter.excludes(folder, &path, want_dir) {
                        return Ok(Local::Protected);
                    }
                    return Err(StorageError::Io(io::Error::new(
                        e.kind(),
                        format!(
                            "cannot check path / yol denetlenemedi: {}: {e}",
                            path.display()
                        ),
                    )));
                }
            }
            missing = true;
        }
        if filter.excludes(folder, &path, want_dir) {
            return Ok(Local::Protected);
        }
    }
    if !missing {
        return Ok(Local::Present);
    }
    if cfg!(windows) {
        let old = folder.join(rel);
        if path != old {
            if replaced_by_dir && filter.excludes_as(folder, &path, &old, true) {
                return Ok(Local::Protected);
            }
            for (current, original) in path.ancestors().zip(old.ancestors()) {
                if current == folder {
                    break;
                }
                if filter.excludes_as(folder, current, original, dir || current != path) {
                    return Ok(Local::Protected);
                }
            }
        }
    }
    Ok(Local::Gone)
}

impl Scan {
    pub fn archive_root(&self) -> &str {
        if self.plan.vault_folder == "." {
            ""
        } else {
            &self.plan.vault_folder
        }
    }

    pub fn drop_directory(
        &self,
        path: &str,
        filter: &FrozenPathFilter,
        names: &mut DirectoryNames,
    ) -> Result<bool> {
        if path == self.archive_root() {
            return Ok(true);
        }
        match relative(&self.plan.vault_folder, path) {
            Some(rel) => Ok(keep(&self.folder, rel, true, filter, names)? != Local::Protected),
            None => Ok(false),
        }
    }

    // Confirm that a proposed deletion has not become a skipped path while
    // the caller was reviewing the plan. The packer checks new regular files.
    pub fn check_removals(&self, filter: &FrozenPathFilter, cancel: &AtomicBool) -> Result<()> {
        if !is_real_directory(&self.folder) {
            return Err(changed(&self.folder));
        }
        let mut names = DirectoryNames::new();
        for entry in &self.plan.removed {
            check_cancelled(Some(cancel))?;
            if let Some(rel) = relative(&self.plan.vault_folder, &entry.path) {
                match keep(&self.folder, rel, false, filter, &mut names)? {
                    Local::Gone => {}
                    Local::Present if self.renamed.contains(&entry.path) => {}
                    _ => return Err(changed(&self.folder.join(rel))),
                }
            }
        }
        Ok(())
    }

    pub fn new(
        source: SyncSource<'_>,
        opts: &VaultUpdateOptions<'_>,
        old: &HashMap<String, FileManifestEntry>,
    ) -> Result<(Self, FrozenPathFilter)> {
        let folder = normalized_input(source.folder);
        if !is_real_directory(folder) {
            return Err(StorageError::InvalidInput(format!(
                "choose a real directory, not a link / bağlantı olmayan gerçek bir klasör seçin: {}", folder.display()
            )));
        }
        let vault_folder = select(source, old)?;
        let root = if vault_folder == "." {
            ""
        } else {
            &vault_folder
        };
        let (mut local, filter, skipped) =
            collect_sync_files(folder, root, &opts.filter, &opts.cancel)?;
        if local.is_empty() {
            return Err(StorageError::InvalidInput(
                "the folder has no files, so the vault was left unchanged / klasörde dosya yok, bu yüzden kasa değiştirilmedi".into()));
        }
        local.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let mut plan = SyncPlan {
            needs_output: false,
            vault_folder,
            added: vec![],
            changed: vec![],
            removed: vec![],
            unchanged: 0,
            kept: 0,
            skipped,
        };
        // Match exact spellings before checking for case-only renames.
        let mut renamed = HashSet::new();
        let mut unchanged = HashSet::new();
        let mut added_names = HashSet::new();
        for entry in local {
            check_cancelled(Some(&opts.cancel))?;
            match old.get(&entry.path) {
                None => {
                    if cfg!(windows) {
                        added_names.insert(name_key(&entry.path).into_owned());
                    }
                    plan.added.push(entry);
                }
                Some(previous) if previous == &entry => {
                    unchanged.insert(entry.path);
                }
                Some(_) => plan.changed.push(entry),
            }
        }
        plan.unchanged = unchanged.len();
        let mut names = DirectoryNames::new();
        for entry in old.values() {
            check_cancelled(Some(&opts.cancel))?;
            let Some(rel) = relative(&plan.vault_folder, &entry.path) else {
                continue;
            };
            if unchanged.contains(&entry.path)
                || plan
                    .changed
                    .binary_search_by(|e| e.path.cmp(&entry.path))
                    .is_ok()
            {
                continue;
            }
            let local = keep(folder, rel, false, &filter, &mut names)?;
            if local != Local::Protected
                && cfg!(windows)
                && added_names.contains(name_key(&entry.path).as_ref())
            {
                renamed.insert(entry.path.clone());
            } else if local != Local::Gone {
                plan.kept += 1;
                continue;
            }
            plan.removed.push(entry.clone());
        }
        // A pattern may match only files of the vault, so ask after both sides are checked.
        opts.filter.unmatched.record(&filter);
        plan.removed.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        Ok((
            Self {
                folder: folder.to_owned(),
                plan,
                unchanged,
                renamed,
            },
            filter,
        ))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn directory_name_cache_is_bounded() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        let mut names: DirectoryNames = (0..4096)
            .map(|i| (PathBuf::from(i.to_string()), None))
            .collect();
        keep(
            dir.path(),
            "Sub/file",
            false,
            &FrozenPathFilter::default(),
            &mut names,
        )
        .unwrap();
        assert!(names.len() <= 4096);
    }
}

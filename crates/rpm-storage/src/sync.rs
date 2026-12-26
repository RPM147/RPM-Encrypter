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

fn changed(path: &Path) -> StorageError {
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
        let folded = name.to_lowercase();
        if let Some(root) = roots.iter().find(|r| r.to_lowercase() == folded) {
            return Ok((*root).into());
        }
    }
    let found = roots.into_iter().take(5).collect::<Vec<_>>().join(", ");
    Err(StorageError::InvalidInput(format!(
        "the vault has no folder named '{name}' (found: {found}). Choose the folder of the vault (--vault-folder) / kasada '{name}' adlı klasör yok (bulunanlar: {found}). Kasa klasörünü seçin (--vault-folder)"
    )))
}

// Check each component without following a skipped parent. A missing parent
// must not hide a rule that excludes the file itself.
fn keep(folder: &Path, rel: &str, dir: bool, filter: &FrozenPathFilter) -> Result<bool> {
    let mut path = folder.to_owned();
    let mut missing = false;
    let mut parts = rel.split('/').peekable();
    while let Some(part) = parts.next() {
        if !can_create_name(part) {
            return Ok(true);
        }
        path.push(part);
        let last = parts.peek().is_none();
        if filter.excludes(folder, &path, !last || dir) {
            return Ok(true);
        }
        if missing {
            continue;
        }
        let error = |e: io::Error| {
            StorageError::Io(io::Error::new(
                e.kind(),
                format!(
                    "cannot check path / yol denetlenemedi: {}: {e}",
                    path.display()
                ),
            ))
        };
        let meta = match fs::symlink_metadata(long_fs_path(&path)) {
            Ok(m) => m,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                missing = true;
                continue;
            }
            Err(e) => return Err(error(e)),
        };
        if is_link_or_junction(&path, &meta).map_err(error)?
            || (!meta.is_file() && !meta.is_dir())
            || filter.excludes(folder, &path, meta.is_dir())
        {
            return Ok(true);
        }
        if meta.is_file() {
            if last {
                return Ok(!dir);
            }
            missing = true;
        }
    }
    Ok(false)
}

impl Scan {
    pub fn archive_root(&self) -> &str {
        if self.plan.vault_folder == "." {
            ""
        } else {
            &self.plan.vault_folder
        }
    }

    pub fn drop_directory(&self, path: &str, filter: &FrozenPathFilter) -> Result<bool> {
        if path == self.archive_root() {
            return Ok(true);
        }
        match relative(&self.plan.vault_folder, path) {
            Some(rel) => Ok(!keep(&self.folder, rel, true, filter)?),
            None => Ok(false),
        }
    }

    // Confirm that a proposed deletion has not become a skipped path while
    // the caller was reviewing the plan. The packer checks new regular files.
    pub fn check_removals(&self, filter: &FrozenPathFilter, cancel: &AtomicBool) -> Result<()> {
        if !is_real_directory(&self.folder) {
            return Err(changed(&self.folder));
        }
        for entry in &self.plan.removed {
            check_cancelled(Some(cancel))?;
            if let Some(rel) = relative(&self.plan.vault_folder, &entry.path) {
                if keep(&self.folder, rel, false, filter)? && !self.renamed.contains(&entry.path) {
                    return Err(changed(&self.folder.join(rel)));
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
            vault_folder,
            added: vec![],
            changed: vec![],
            removed: vec![],
            unchanged: 0,
            kept: 0,
            skipped,
        };
        // Match exact spellings first. Only a case-only rename should
        // bypass the local existence check on Windows.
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
            if cfg!(windows) && added_names.contains(name_key(&entry.path).as_ref()) {
                renamed.insert(entry.path.clone());
            } else if keep(folder, rel, false, &filter)? {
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

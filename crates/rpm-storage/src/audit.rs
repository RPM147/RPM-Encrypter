#![forbid(unsafe_code)]
//! Passwordless, sequential vault health checks. Only explicit repair writes to disk.
use crate::{
    check_vault_integrity_with_parts_threads_and_cancel as check, is_vault_or_split_filename,
    parse_split_part_path, path_dedup_key, repair_vault_v5_with_threads,
    wiper::{is_link_or_junction, long_fs_path, normalized_input},
    PathDedupKey, SplitDiscoveryCache, StorageError,
};
use serde::Serialize;
use std::{
    collections::HashSet,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditStatus {
    HealthyStandard,
    HealthyReedSolomon,
    DegradedRepairable,
    Repaired,
    OpaqueOrStealth,
    MissingSplitPart,
    Corrupt,
    InterruptedSplitJournal,
    LeftoverPlaintext,
    LeftoverEncrypted,
    RepairFailed,
    IoError,
}
use AuditStatus::*;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct AuditOptions {
    pub recursive: bool,
    pub include_all_files: bool,
    pub auto_repair: bool,
    pub threads: usize,
}
impl Default for AuditOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            include_all_files: false,
            auto_repair: false,
            threads: 0,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct AuditEntry {
    pub path: PathBuf,
    pub status: AuditStatus,
    pub split_parts: Option<usize>,
    pub file_size: u64,
    pub version: u8,
    pub has_reed_solomon: bool,
    pub rs_repaired_bytes: u64,
    pub header_repaired: bool,
    pub sha256_only: bool,
    pub sha256: Option<String>,
    pub message: String,
}
impl Drop for AuditEntry {
    fn drop(&mut self) {
        self.message.zeroize();
        self.sha256.zeroize();
    }
}

#[derive(Clone, Default, Debug, Serialize)]
pub struct AuditReport {
    pub scanned_count: usize,
    pub healthy_count: usize,
    pub degraded_count: usize,
    pub repaired_count: usize,
    pub opaque_count: usize,
    pub corrupt_count: usize,
    pub missing_part_count: usize,
    pub journal_count: usize,
    pub leftover_count: usize,
    /// Unfinished encrypted copies. They only take up space, so they are not an issue.
    pub leftover_encrypted_count: usize,
    pub error_count: usize,
    pub skipped_symlinks: usize,
    pub entries: Vec<AuditEntry>,
}
#[derive(Clone, Debug, Default, Serialize)]
pub struct AuditProgress {
    pub vaults_done: usize,
    pub vaults_total: usize,
    pub current_path: Option<PathBuf>,
    pub current_bytes: u64,
    pub current_total: u64,
}

impl AuditReport {
    pub fn has_issues(&self) -> bool {
        self.degraded_count
            + self.corrupt_count
            + self.missing_part_count
            + self.journal_count
            + self.leftover_count
            + self.error_count
            > 0
    }
    fn push(&mut self, entry: AuditEntry) {
        match entry.status {
            HealthyStandard | HealthyReedSolomon => self.healthy_count += 1,
            DegradedRepairable => self.degraded_count += 1,
            Repaired => self.repaired_count += 1,
            OpaqueOrStealth => self.opaque_count += 1,
            MissingSplitPart => self.missing_part_count += 1,
            Corrupt => self.corrupt_count += 1,
            InterruptedSplitJournal => self.journal_count += 1,
            LeftoverPlaintext => self.leftover_count += 1,
            LeftoverEncrypted => self.leftover_encrypted_count += 1,
            RepairFailed | IoError => self.error_count += 1,
        }
        self.entries.push(entry);
        self.scanned_count = self.entries.len();
    }
}

fn cancelled(cancel: &AtomicBool) -> Result<(), StorageError> {
    if cancel.load(Ordering::Relaxed) {
        Err(StorageError::Cancelled)
    } else {
        Ok(())
    }
}

/// What a stopped program left in a staging file, from its exact name and first bytes.
/// `None` for any other file. Recovery words, key files and reports are staged under the same
/// name as vaults, so everything that is not clearly encrypted counts as possible plaintext.
fn leftover_stage(path: &Path, name: &str, len: u64) -> Option<(AuditStatus, String)> {
    let id = name.strip_prefix(".rpm_tmp_")?.strip_suffix(".part")?;
    let (hex, part) = match id.split_once('.') {
        Some((hex, part)) => (hex, Some(part)),
        None => (id, None),
    };
    let is_hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    if hex.len() != 12
        || !hex.bytes().all(is_hex)
        || part.is_some_and(|p| p.len() < 3 || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    // A split journal lists only part names and their identities.
    let known = [
        rpm_core::VAULT_MAGIC.as_slice(),
        b"RPMR",
        crate::split::JOURNAL_START,
    ];
    let starts_as_known = || {
        let mut start = Vec::new();
        fs::File::open(long_fs_path(path))
            .and_then(|file| file.take(16).read_to_end(&mut start))
            .is_ok_and(|_| known.iter().any(|k| start.starts_with(k)))
    };
    let encrypted = part.is_some() || len == 0 || starts_as_known();
    Some(if encrypted {
        (
            LeftoverEncrypted,
            "Unfinished encrypted copy or its part list. If no operation is running, it can be deleted.".into(),
        )
    } else {
        (
            LeftoverPlaintext,
            "Unfinished file, may hold unencrypted recovery words or a key. If no operation is running, delete it permanently, not only to the Recycle Bin.".into(),
        )
    })
}

struct Target {
    // Only directory walks have an ancestor boundary. An explicit file can
    // resolve to a different first part in the same trusted parent.
    root: Option<Arc<Path>>,
    path: PathBuf,
    size: u64,
    finding: Option<(AuditStatus, String)>,
}

// Recheck the selected directory and its descendants, without inspecting
// system aliases above the explicit input (e.g. /var on macOS).
fn check_parents(root: &Path, path: &Path) -> Result<(), StorageError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| StorageError::InvalidPath("target outside audit root".into()))?;
    let mut parent = root.to_path_buf();
    for component in relative.components() {
        let meta = fs::symlink_metadata(long_fs_path(&parent))?;
        if !meta.is_dir() || is_link_or_junction(&parent, &meta)? {
            return Err(StorageError::InvalidPath(
                "audit directory replaced or linked".into(),
            ));
        }
        parent.push(component);
    }
    Ok(())
}

fn discover(
    paths: &[PathBuf],
    opts: &AuditOptions,
    cancel: &AtomicBool,
    report: &mut AuditReport,
) -> Result<Vec<Target>, StorageError> {
    if paths.is_empty() {
        return Err(StorageError::InvalidPath("no audit paths provided".into()));
    }
    let mut pending: Vec<(PathBuf, Option<Arc<Path>>)> = paths
        .iter()
        .rev()
        .map(|p| (normalized_input(p).to_owned(), None))
        .collect();
    let mut targets = Vec::new();
    let mut cache = SplitDiscoveryCache::for_audit();
    let mut seen = HashSet::<PathDedupKey>::new();
    let mut incomplete = HashSet::new();
    let mut visited = HashSet::new();
    while let Some((path, root)) = pending.pop() {
        cancelled(cancel)?;
        let explicit = root.is_none();
        let access = long_fs_path(&path);
        let inspected = fs::symlink_metadata(&access).and_then(|meta| {
            let linked = is_link_or_junction(&path, &meta)?;
            Ok((meta, linked))
        });
        let meta = match inspected {
            Ok((_, true)) => {
                report.skipped_symlinks += 1;
                continue;
            }
            Ok((meta, false)) => meta,
            Err(e) if explicit => return Err(e.into()),
            Err(e) => {
                targets.push(Target {
                    root,
                    path,
                    size: 0,
                    finding: Some((IoError, e.to_string())),
                });
                continue;
            }
        };
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        // Report the folder only. Its contents may be plaintext of any size.
        if !explicit && meta.is_dir() && name.starts_with(".rpm_unpack_") {
            targets.push(Target {
                root,
                path,
                size: 0,
                finding: Some((
                    LeftoverPlaintext,
                    "Unfinished extraction, may hold decrypted files. If no decryption is running, check and delete this folder.".into(),
                )),
            });
            continue;
        }
        if !explicit && meta.is_file() {
            if let Some(finding) = leftover_stage(&path, &name, meta.len()) {
                targets.push(Target {
                    root,
                    path,
                    size: meta.len(),
                    finding: Some(finding),
                });
                continue;
            }
        }
        if !explicit
            && (name.starts_with(".rpm_tmp_")
                || name.contains(".rpm_bak_")
                || name.starts_with(".rpm_unpack_"))
        {
            continue;
        }
        if meta.is_dir() {
            if !(explicit || opts.recursive) || !visited.insert(path_dedup_key(&path)) {
                continue;
            }
            let boundary = root.unwrap_or_else(|| Arc::from(path.as_path()));
            let mut children = Vec::new();
            let listing = (|| -> Result<(), StorageError> {
                for entry in fs::read_dir(&access)? {
                    cancelled(cancel)?;
                    children.push(path.join(entry?.file_name()));
                }
                Ok(())
            })();
            if let Err(e) = listing {
                cancelled(cancel)?;
                targets.push(Target {
                    root: Some(boundary.clone()),
                    path,
                    size: 0,
                    finding: Some((IoError, e.to_string())),
                });
            }
            children.sort_unstable();
            pending.extend(
                children
                    .into_iter()
                    .rev()
                    .map(|p| (p, Some(boundary.clone()))),
            );
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let journal = name.starts_with(".rpm_split_journal_") && name.ends_with(".json");
        if !(journal || explicit || opts.include_all_files || is_vault_or_split_filename(&path)) {
            continue;
        }
        if !seen.insert(path_dedup_key(&path)) {
            continue;
        }
        let mut target = Target {
            root,
            path,
            size: meta.len(),
            finding: None,
        };
        if journal {
            target.finding = Some((
                InterruptedSplitJournal,
                "Interrupted split publication. Restore the parts with split-recover <this journal> before further writes.".into(),
            ));
        } else {
            match cache.discover(&target.path) {
                Ok(Some(set)) => {
                    target.path = set.first_part().to_owned();
                    target.size = set.total_len;
                    seen.extend(set.parts.iter().map(|p| path_dedup_key(&p.path)));
                }
                Ok(None) => {}
                Err(err) => {
                    let status = if let (StorageError::InvalidPath(_), Some((base, _))) =
                        (&err, parse_split_part_path(&target.path))
                    {
                        if !incomplete.insert(path_dedup_key(&base)) {
                            continue;
                        }
                        MissingSplitPart
                    } else {
                        IoError
                    };
                    target.finding = Some((status, err.to_string()));
                }
            }
        }

        targets.push(target);
    }
    Ok(targets)
}

impl AuditEntry {
    // Discovery and the eventual open can be separated by a long scan.
    fn recheck_target(&self, root: Option<&Path>, repair: bool) -> Result<(), StorageError> {
        if let Some(root) = root {
            check_parents(root, &self.path)?;
        }
        let meta = fs::symlink_metadata(long_fs_path(&self.path))?;
        if !meta.is_file() || is_link_or_junction(&self.path, &meta)? {
            return Err(StorageError::InvalidPath(
                "audit target is no longer a regular file".into(),
            ));
        }
        // Atomic replacement can otherwise overwrite a read-only inode on Unix.
        if repair && meta.permissions().readonly() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "read-only vault",
            )
            .into());
        }
        if parse_split_part_path(&self.path).is_some() {
            SplitDiscoveryCache::for_audit().discover(&self.path)?;
        }
        Ok(())
    }

    fn scan(
        &mut self,
        root: Option<&Path>,
        opts: &AuditOptions,
        cancel: &Arc<AtomicBool>,
    ) -> Result<(), StorageError> {
        self.recheck_target(root, false)?;
        let (r, parts) = check(&self.path, opts.threads, Some(cancel))?;
        self.split_parts = parts;
        self.file_size = r.file_size;
        self.version = r.version;
        self.has_reed_solomon = r.has_reed_solomon;
        self.rs_repaired_bytes = r.rs_repaired_bytes;
        self.sha256_only = r.sha256_only;
        self.sha256 = Some(r.sha256_hex);
        (self.status, self.message) = if r.sha256_only {
            (
                OpaqueOrStealth,
                "Size and SHA-256 only. Possible Stealth vault, unrecognized file or damaged non-RS magic.".into(),
            )
        } else if !r.ok {
            (Corrupt, r.message)
        } else if !r.has_reed_solomon {
            (
                HealthyStandard,
                "Passwordless structural check passed. AEAD tags not verified.".into(),
            )
        } else if r.rs_repaired_bytes == 0 {
            (
                HealthyReedSolomon,
                "Structure and RS parity passed. AEAD tags not verified.".into(),
            )
        } else {
            (
                DegradedRepairable,
                format!(
                    "RS could correct {} bytes in memory. Disk unchanged.",
                    r.rs_repaired_bytes
                ),
            )
        };
        if opts.auto_repair && self.status == DegradedRepairable {
            cancelled(cancel)?;
            self.status = RepairFailed;
            self.recheck_target(root, true)?;
            // None is the atomic in-place mode, including journaled split replacement.
            let rep =
                repair_vault_v5_with_threads(&self.path, None, opts.threads, Arc::clone(cancel))?;
            self.sha256.zeroize();
            self.rs_repaired_bytes = rep.repaired_bytes;
            self.header_repaired = rep.header_repaired;
            self.recheck_target(root, false)?;
            // The repair is on disk. Finish its parity check before stopping the batch.
            let (post, parts) = check(&self.path, opts.threads, None)?;
            self.split_parts = parts;
            self.file_size = post.file_size;
            self.sha256 = Some(post.sha256_hex);
            self.sha256_only = post.sha256_only;
            self.has_reed_solomon = post.has_reed_solomon;
            self.version = post.version;
            if post.ok && post.has_reed_solomon && !post.sha256_only && post.rs_repaired_bytes == 0
            {
                self.status = Repaired;
                self.message = format!(
                    "Repaired {} bytes. RS parity rechecked. AEAD tags not verified.",
                    rep.repaired_bytes
                );
            } else {
                self.message = format!("Post-repair RS check failed: {}", post.message);
            }
        }
        if parse_split_part_path(&self.path).is_some() {
            let old = crate::leftover_split_backups(&self.path)?.len();
            if old > 0 {
                self.message.push_str(&format!(
                    " {old} parts of the previous encrypted copy remain (*.rpm_bak_*). They still open with the previous password and can be deleted."
                ));
            }
        }
        Ok(())
    }
}

/// Progress is reported at vault boundaries. Payload bytes are never retained.
/// Cancellation after a repair returns the report for the completed vaults.
pub fn audit_paths(
    paths: &[PathBuf],
    opts: &AuditOptions,
    progress: Arc<dyn Fn(AuditProgress) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<AuditReport, StorageError> {
    let mut report = AuditReport::default();
    let targets = discover(paths, opts, &cancel, &mut report)?;
    let total = targets.len();
    for target in targets {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        progress(AuditProgress {
            vaults_done: report.scanned_count,
            vaults_total: total,
            current_path: Some(target.path.clone()),
            current_bytes: 0,
            current_total: target.size,
        });
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let mut entry = AuditEntry {
            path: target.path,
            status: IoError,
            split_parts: None,
            file_size: target.size,
            version: 0,
            has_reed_solomon: false,
            rs_repaired_bytes: 0,
            header_repaired: false,
            sha256_only: false,
            sha256: None,
            message: String::new(),
        };
        if let Some(finding) = target.finding {
            (entry.status, entry.message) = finding;
        } else if let Err(err) = entry.scan(target.root.as_deref(), opts, &cancel) {
            if matches!(
                err,
                StorageError::Cancelled | StorageError::Crypto(rpm_core::CryptoError::Cancelled)
            ) {
                if report.repaired_count > 0 {
                    break;
                }
                return Err(StorageError::Cancelled);
            }
            entry.message.zeroize();
            entry.message = err.to_string();
        }
        if entry.status != Repaired && cancel.load(Ordering::Relaxed) {
            break;
        }
        progress(AuditProgress {
            vaults_done: report.scanned_count + 1,
            vaults_total: total,
            current_path: Some(entry.path.clone()),
            current_bytes: entry.file_size,
            current_total: entry.file_size,
        });
        report.push(entry);
    }
    if report.repaired_count == 0 {
        cancelled(&cancel)?;
    }
    Ok(report)
}

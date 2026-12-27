//! Streaming multi-part volume splitting, discovery, and zero-temp-merge virtual `Read + Seek`.
//!
//! Split volumes use canonical numeric part suffixes appended to the vault base name:
//! `<base>.001`, `<base>.002`, ..., `<base>.999`, `<base>.1000`, etc.
//! No Vault Format v5 changes are required: the logical byte stream of concatenated parts
//! is byte-for-byte identical to a single `.vault` file.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
#[cfg(windows)]
use std::fs::OpenOptions;
use std::fs::{self, File};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use rand::rngs::OsRng;
use rand::RngCore;
use rpm_core::IntegrityReport;
use serde::{Deserialize, Serialize};

use crate::error::StorageError;
use crate::packager::{create_dir_all_tracked, OutputExclusion};
use crate::vault_lock::{ReadLog, Stamp, VaultLock};
use crate::wiper::{is_link_or_junction, long_fs_path};
use crate::workflow::unique_path;

/// Minimum allowed split part size at the storage layer (64 KiB).
pub const MIN_SPLIT_PART_SIZE: u64 = 64 * 1024;
/// Maximum number of parts in a single split volume to prevent runaway file creation.
pub const MAX_SPLIT_PARTS: usize = 9999;

const IO_BUF_CAPACITY: usize = 256 * 1024;
const RS_HEADER_BYTES: u64 = 48;

#[cfg(windows)]
pub(crate) type OsNameKey = Vec<u16>;
#[cfg(not(windows))]
pub(crate) type OsNameKey = OsString;

#[cfg(windows)]
fn single_char(mut iter: impl Iterator<Item = char>) -> Option<char> {
    match (iter.next(), iter.next()) {
        (Some(c), None) => Some(c),
        _ => None,
    }
}

#[cfg(windows)]
pub(crate) fn fold_windows_char(c: char) -> char {
    match single_char(c.to_lowercase()) {
        Some(low) if low != c && single_char(low.to_uppercase()) == Some(c) => low,
        _ => c,
    }
}

/// Lossless platform-native filename comparison key.
///
/// On Windows, folds reflexive single-character Unicode case pairs matching NTFS `$UpCase`
/// semantics (including Turkish `Ş/ş`, `Ö/ö`, `Ü/ü`, `Ç/ç`, `Ğ/ğ`, `I/i` while keeping
/// distinct NTFS entries such as `İ` vs `i`, `I` vs `ı`, `K` vs `k`, and `Å` vs `å` separate).
/// On Unix, preserves exact `OsString` bytes.
pub(crate) fn os_name_key(name: &OsStr) -> OsNameKey {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        let mut out = Vec::new();
        let mut buf = [0u16; 2];
        for decoded in char::decode_utf16(name.encode_wide()) {
            match decoded {
                Ok(c) => out.extend_from_slice(fold_windows_char(c).encode_utf16(&mut buf)),
                Err(surrogate) => out.push(surrogate.unpaired_surrogate()),
            }
        }
        out
    }
    #[cfg(not(windows))]
    {
        name.to_os_string()
    }
}

/// Canonical, platform-appropriate deduplication key for filesystem paths
/// (Unicode case-insensitive on Windows, exact canonical path on Unix).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PathDedupKey(OsNameKey);

pub(crate) fn parent_or_dot(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn canonicalize_best_effort(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let normalized = lexical_normalize(path);
    if let Ok(canon) = fs::canonicalize(&normalized) {
        return canon;
    }
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = normalized.as_path();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        let parent = parent_or_dot(cur);
        if parent == cur {
            break;
        }
        if let Ok(canon_parent) = fs::canonicalize(parent) {
            let mut res = canon_parent;
            for part in tail.into_iter().rev() {
                res.push(part);
            }
            return res;
        }
        cur = parent;
    }
    normalized
}

/// Build a canonical deduplication key for `path`, falling back to lexical normalization
/// joined onto the deepest canonical existing ancestor when `path` does not exist yet
/// (or is a dangling symlink).
pub fn path_dedup_key(path: &Path) -> PathDedupKey {
    PathDedupKey(os_name_key(canonicalize_best_effort(path).as_os_str()))
}

fn resolve_path_best_effort(path: &Path) -> PathBuf {
    let mut current = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };

    for _hop in 0..40 {
        if let Ok(canon) = fs::canonicalize(&current) {
            return canon;
        }

        let mut resolved = PathBuf::new();
        let mut followed_link = false;
        let comps: Vec<Component<'_>> = current.components().collect();
        for (idx, comp) in comps.iter().enumerate() {
            match comp {
                Component::CurDir => {}
                Component::ParentDir => {
                    if let Ok(canon) = fs::canonicalize(&resolved) {
                        resolved = canon;
                    }
                    if matches!(
                        resolved.components().next_back(),
                        Some(Component::Normal(_))
                    ) {
                        resolved.pop();
                    } else if !matches!(
                        resolved.components().next_back(),
                        Some(Component::RootDir | Component::Prefix(_))
                    ) {
                        resolved.push(comp);
                    }
                }
                Component::Normal(part) => {
                    resolved.push(part);
                    if let Ok(meta) = fs::symlink_metadata(&resolved) {
                        if is_link_or_junction(&resolved, &meta).unwrap_or(false) {
                            if let Ok(link_target) = fs::read_link(&resolved) {
                                let base = if link_target.is_absolute() {
                                    link_target
                                } else {
                                    parent_or_dot(&resolved).join(link_target)
                                };
                                let mut rebuilt = base;
                                for rem in &comps[idx + 1..] {
                                    rebuilt.push(rem.as_os_str());
                                }
                                current = rebuilt;
                                followed_link = true;
                                break;
                            }
                        }
                    }
                }
                other => resolved.push(other),
            }
        }

        if followed_link {
            continue;
        }

        if let Ok(canon) = fs::canonicalize(&resolved) {
            return canon;
        }
        return canonicalize_best_effort(&resolved);
    }

    canonicalize_best_effort(&current)
}

fn target_path_variants(path: &Path) -> Vec<(PathBuf, PathDedupKey)> {
    let lex_path = canonicalize_best_effort(path);
    let lex_key = PathDedupKey(os_name_key(lex_path.as_os_str()));
    let res_path = resolve_path_best_effort(path);
    let res_key = PathDedupKey(os_name_key(res_path.as_os_str()));
    if res_key == lex_key {
        vec![(lex_path, lex_key)]
    } else {
        vec![(lex_path, lex_key), (res_path, res_key)]
    }
}

/// Returns `true` if `target` is equal to or nested inside `ancestor` using platform-native
/// canonical component comparison (Unicode case-insensitive on Windows, exact on Unix,
/// resolving symlinks including dangling symlink targets).
pub fn path_is_within_dir(target: &Path, ancestor: &Path) -> bool {
    let anc_resolved = resolve_path_best_effort(ancestor);
    let anc_parts: Vec<OsNameKey> = anc_resolved
        .components()
        .map(|c| os_name_key(c.as_os_str()))
        .collect();
    if anc_parts.is_empty() {
        return false;
    }

    for (cand_path, _) in target_path_variants(target) {
        let cand_parts: Vec<OsNameKey> = cand_path
            .components()
            .map(|c| os_name_key(c.as_os_str()))
            .collect();
        if cand_parts.len() >= anc_parts.len() && cand_parts[..anc_parts.len()] == anc_parts[..] {
            return true;
        }
    }
    false
}

/// Validate that recovery output targets do not collide with each other, with the vault output
/// (including any split volume part `<base>.NNN`), or with protected input paths (keyfiles or
/// direct source files).
pub fn check_encrypt_output_conflicts(
    out_vault: &Path,
    split_mode: bool,
    recovery_out: Option<&Path>,
    recovery_sheet: Option<&Path>,
    protected_paths: &[&Path],
) -> Result<(), StorageError> {
    let rec_out_variants = recovery_out.map(target_path_variants);
    let rec_sheet_variants = recovery_sheet.map(target_path_variants);

    if let (Some(out_v), Some(sheet_v)) = (&rec_out_variants, &rec_sheet_variants) {
        if out_v
            .iter()
            .any(|(_, ok)| sheet_v.iter().any(|(_, sk)| ok == sk))
        {
            return Err(StorageError::InvalidPath(
                "--recovery-out and --recovery-sheet cannot point to the same path".into(),
            ));
        }
    }

    let vault_variants = target_path_variants(out_vault);
    let protected_variants: Vec<Vec<(PathBuf, PathDedupKey)>> = protected_paths
        .iter()
        .map(|p| target_path_variants(p))
        .collect();

    for (flag, variants_opt) in [
        ("--recovery-out", rec_out_variants.as_deref()),
        ("--recovery-sheet", rec_sheet_variants.as_deref()),
    ] {
        let Some(variants) = variants_opt else {
            continue;
        };
        for (cand_path, cand_key) in variants {
            if vault_variants.iter().any(|(_, vk)| vk == cand_key) {
                return Err(StorageError::InvalidPath(format!(
                    "{flag} cannot point to the same path as the output vault"
                )));
            }
            if split_mode {
                if let Some((cand_base, idx)) = parse_split_part_path(cand_path) {
                    if idx <= MAX_SPLIT_PARTS {
                        let base_variants = target_path_variants(&cand_base);
                        if base_variants
                            .iter()
                            .any(|(_, bk)| vault_variants.iter().any(|(_, vk)| bk == vk))
                        {
                            return Err(StorageError::InvalidPath(format!(
                                "{flag} cannot overwrite or conflict with a split vault part"
                            )));
                        }
                    }
                }
            }
            if protected_variants
                .iter()
                .any(|pv| pv.iter().any(|(_, pk)| pk == cand_key))
                || protected_paths
                    .iter()
                    .any(|protected| path_is_within_dir(cand_path, protected))
            {
                return Err(StorageError::InvalidPath(format!(
                    "{flag} cannot overwrite a source or keyfile path"
                )));
            }
        }
    }

    Ok(())
}

/// Check planned share files and their directories before creating anything.
/// Repeat with actual output paths before publishing the recovery material.
pub fn check_share_targets<'a>(
    targets: impl IntoIterator<Item = &'a Path>,
    vault: &Path,
    split: bool,
    protected: &[&Path],
    outputs: &[PathBuf],
) -> Result<(), StorageError> {
    let mut seen = HashSet::new();
    let mut parents = HashSet::<PathDedupKey>::new();
    let created: HashSet<_> = outputs
        .iter()
        .flat_map(|p| target_path_variants(p))
        .map(|(_, k)| k)
        .collect();
    for target in targets {
        check_encrypt_output_conflicts(vault, split, Some(target), None, protected)?;
        for (path, key) in target_path_variants(target) {
            if parents.contains(&key) || created.contains(&key) || !seen.insert(key) {
                return Err(StorageError::InvalidPath(
                    "overlapping share or vault targets".into(),
                ));
            }
            if std::iter::once(vault)
                .chain(protected.iter().copied())
                .chain(outputs.iter().map(PathBuf::as_path))
                .any(|item| path_is_within_dir(item, &path))
            {
                return Err(StorageError::InvalidPath(
                    "share target contains a vault output, source or keyfile".into(),
                ));
            }
            // Creating directories must not reserve a vault or future split part.
            for parent in path.ancestors().skip(1) {
                let parent_key = PathDedupKey(os_name_key(parent.as_os_str()));
                if seen.contains(&parent_key) || created.contains(&parent_key) {
                    return Err(StorageError::InvalidPath(
                        "share folder overlaps a share or created vault output".into(),
                    ));
                }
                if !parents.insert(parent_key) {
                    break;
                }
                check_encrypt_output_conflicts(vault, split, Some(parent), None, protected)?;
            }
        }
    }
    Ok(())
}

/// Post-encryption guard verifying that recovery output paths do not resolve to any created
/// vault file or split part on disk before writing recovery documents.
pub fn check_recovery_targets_against_outputs(
    created_outputs: &[PathBuf],
    recovery_out: Option<&Path>,
    recovery_sheet: Option<&Path>,
) -> Result<(), StorageError> {
    let output_variants: Vec<Vec<(PathBuf, PathDedupKey)>> = created_outputs
        .iter()
        .map(|p| target_path_variants(p))
        .collect();
    for (flag, target_opt) in [
        ("--recovery-out", recovery_out),
        ("--recovery-sheet", recovery_sheet),
    ] {
        let Some(target) = target_opt else {
            continue;
        };
        for (_, cand_key) in target_path_variants(target) {
            if output_variants
                .iter()
                .any(|ov| ov.iter().any(|(_, ok)| ok == &cand_key))
            {
                return Err(StorageError::InvalidPath(format!(
                    "{flag} cannot overwrite a created vault output"
                )));
            }
        }
    }
    Ok(())
}

pub(crate) fn paths_refer_to_same_target(a: &Path, b: &Path) -> bool {
    a == b || path_dedup_key(a) == path_dedup_key(b)
}

/// Returns `true` if `target` overwrites an existing part of `set` or would create
/// another `<base>.NNN` part belonging to the same split volume set.
pub(crate) fn path_conflicts_with_split_set(target: &Path, set: &SplitVolumeSet) -> bool {
    let target_key = path_dedup_key(target);
    if set
        .parts
        .iter()
        .any(|part| path_dedup_key(&part.path) == target_key)
    {
        return true;
    }
    if let Some((target_base, _)) = parse_split_part_path(target) {
        if paths_refer_to_same_target(&target_base, &set.base) {
            return true;
        }
    }
    false
}

/// Exact Reed-Solomon wire size in bytes for an inner Vault v5 byte stream of `inner_bytes`.
pub(crate) fn rs_wire_size(inner_bytes: u64) -> u64 {
    let blocks = inner_bytes
        .max(1)
        .div_ceil(rpm_core::rs::RS_BLOCK_DATA_CAP as u64);
    RS_HEADER_BYTES.saturating_add(blocks.saturating_mul(rpm_core::rs::RS_BLOCK_WIRE_SIZE as u64))
}

/// Pre-flight validation for split part size and maximum part count bounds.
pub fn validate_split_bounds(
    part_size_bytes: u64,
    min_inner_bytes: Option<u64>,
    reed_solomon: bool,
) -> Result<(), StorageError> {
    if part_size_bytes < MIN_SPLIT_PART_SIZE {
        return Err(StorageError::InvalidPath(format!(
            "split part size must be at least {MIN_SPLIT_PART_SIZE} bytes"
        )));
    }
    if let Some(inner) = min_inner_bytes {
        let min_disk = if reed_solomon {
            rs_wire_size(inner)
        } else {
            inner
        };
        if min_disk > 0 {
            let min_parts = min_disk.div_ceil(part_size_bytes);
            if min_parts > MAX_SPLIT_PARTS as u64 {
                return Err(StorageError::LimitExceeded(format!(
                    "split would create at least {min_parts} parts (max {MAX_SPLIT_PARTS}); choose a larger part size"
                )));
            }
        }
    }
    Ok(())
}

/// Format a 1-based part path `<base>.001`, `<base>.002`, ..., `<base>.1000`.
pub fn split_part_path(base: &Path, part_index_1based: usize) -> PathBuf {
    let mut os = OsString::from(base.as_os_str());
    os.push(format!(".{part_index_1based:03}"));
    PathBuf::from(os)
}

/// Parse a trailing canonical numeric part suffix (`.001`..`.999`, `.1000`, ...).
/// Returns `(base_path, 1_based_index)` if `path` matches the canonical split suffix format.
/// Six or more digits are not a part number, but for example the date in `a.vault.20241231`.
pub fn parse_split_part_path(path: &Path) -> Option<(PathBuf, usize)> {
    let file_name = path.file_name()?.to_str()?;
    let (base_name, suffix) = file_name.rsplit_once('.')?;
    if base_name.is_empty()
        || base_name.bytes().all(|b| b == b'.')
        || !(3..=5).contains(&suffix.len())
        || !suffix.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let idx: usize = suffix.parse().ok()?;
    if idx == 0 || format!("{idx:03}") != suffix {
        return None;
    }
    let base = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(base_name),
        _ => PathBuf::from(base_name),
    };
    Some((base, idx))
}

/// Returns `true` if `path` looks like a `.vault` file or a split `.vault.NNN` part purely by name.
pub fn is_vault_or_split_filename(path: &Path) -> bool {
    if path
        .extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("vault"))
    {
        return true;
    }
    if let Some((base, _)) = parse_split_part_path(path) {
        if base
            .extension()
            .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("vault"))
        {
            return true;
        }
    }
    false
}

/// Extract a clean display/folder stem for single or split vault paths
/// (`Archive.vault` -> `Archive`, `Archive.vault.001` -> `Archive`, `opaque.bin.001` -> `opaque`).
pub fn vault_display_stem(path: &Path) -> String {
    let unwrapped = parse_split_part_path(path)
        .map(|(base, _)| base)
        .unwrap_or_else(|| path.to_path_buf());
    unwrapped
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "restored".into())
}

/// Choose a collision-free base path for a split volume so no `<candidate>.NNN` part
/// (including orphan `.002`/`.003` files, directories, or dangling symlinks) exists in the
/// destination directory.
pub fn unique_split_base(base: &Path) -> PathBuf {
    let parent = parent_or_dot(base);
    let mut occupied_bases: HashSet<OsNameKey> = HashSet::new();
    if let Ok(entries) = fs::read_dir(parent) {
        for entry in entries.flatten() {
            let entry_path = entry.path();
            if let Some((cand_base, _)) = parse_split_part_path(&entry_path) {
                if let Some(name) = cand_base.file_name() {
                    occupied_bases.insert(os_name_key(name));
                }
            }
        }
    }

    let mut candidate = base.to_path_buf();
    let mut idx = 1usize;
    let stem = base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".into());
    let ext = base
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    let has_collision = |cand: &Path| -> bool {
        if fs::symlink_metadata(split_part_path(cand, 1)).is_ok() {
            return true;
        }
        cand.file_name()
            .is_some_and(|name| occupied_bases.contains(&os_name_key(name)))
    };

    while has_collision(&candidate) {
        candidate = base.with_file_name(format!("{stem}_{idx}{ext}"));
        idx += 1;
    }
    candidate
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitVolumePart {
    pub path: PathBuf,
    pub len: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SplitVolumeSet {
    pub base: PathBuf,
    pub parts: Vec<SplitVolumePart>,
    pub total_len: u64,
}

impl SplitVolumeSet {
    pub fn first_part(&self) -> &Path {
        &self.parts[0].path
    }

    pub fn part_count(&self) -> usize {
        self.parts.len()
    }

    pub fn part_paths(&self) -> Vec<PathBuf> {
        self.parts.iter().map(|p| p.path.clone()).collect()
    }

    /// Infer the nominal split part size from the first part (bounded below by `MIN_SPLIT_PART_SIZE`).
    pub fn part_size_hint(&self) -> u64 {
        self.parts
            .first()
            .map(|p| p.len)
            .unwrap_or(MIN_SPLIT_PART_SIZE)
            .max(MIN_SPLIT_PART_SIZE)
    }
}

fn entry_is_regular_file(entry: &fs::DirEntry) -> bool {
    match entry.file_type() {
        Ok(ft) if ft.is_file() => true,
        Ok(ft) if ft.is_symlink() => entry.path().is_file(),
        Ok(_) => false,
        Err(_) => entry.path().is_file(),
    }
}

fn join_like_base(base: &Path, actual_file_name: &OsStr) -> PathBuf {
    match base.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(actual_file_name),
        _ => PathBuf::from(actual_file_name),
    }
}

fn active_non_vault_is_split(found: &BTreeMap<usize, OsString>) -> bool {
    found.len() >= 2
        && (found.contains_key(&1) || (found.contains_key(&2) && found.contains_key(&3)))
}

fn resolve_split_from_entries(
    path: &Path,
    base: PathBuf,
    clicked_idx: usize,
    found: &BTreeMap<usize, OsString>,
) -> Result<Option<SplitVolumeSet>, StorageError> {
    let base_is_vault = base
        .extension()
        .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("vault"));

    if fs::metadata(path).is_ok_and(|m| !m.is_file()) {
        return if base_is_vault {
            Err(StorageError::InvalidPath(format!(
                "split volume part is not a regular file: {}",
                path.display()
            )))
        } else {
            Ok(None)
        };
    }

    // For non-`.vault` files (Stealth split volumes vs ordinary numeric extensions such as
    // `photo.001`, `report.2025`+`report.2026`, or `report.001`+`report.002` alongside an
    // unrelated `report.2026`), only include 4+-digit suffixes (`>= 1000`) when the numbered
    // sequence reaches the `.999`/`.1000` boundary, and require either `.001` with at least one
    // companion (catching missing `.002` in `.001`+`.003`) or `.002`+`.003` (catching missing `.001`).
    let filtered: BTreeMap<usize, OsString>;
    let active: &BTreeMap<usize, OsString> = if base_is_vault {
        found
    } else {
        let reaches_1000 =
            found.contains_key(&999) || (found.contains_key(&998) && found.contains_key(&1000));
        if clicked_idx >= 1000 && !reaches_1000 {
            return Ok(None);
        }
        filtered = found
            .iter()
            .filter(|(&idx, _)| idx < 1000 || reaches_1000)
            .map(|(&idx, name)| (idx, name.clone()))
            .collect();
        if !active_non_vault_is_split(&filtered) {
            return Ok(None);
        }
        &filtered
    };

    if !active.contains_key(&1) {
        return Err(StorageError::InvalidPath(format!(
            "missing split volume part: {}",
            split_part_path(&base, 1).display()
        )));
    }

    let max_idx = *active.keys().next_back().unwrap_or(&1);
    if max_idx > MAX_SPLIT_PARTS {
        return Err(StorageError::LimitExceeded(format!(
            "split volume exceeds maximum part count ({MAX_SPLIT_PARTS})"
        )));
    }

    for expected in 1..=max_idx {
        if !active.contains_key(&expected) {
            return Err(StorageError::InvalidPath(format!(
                "missing split volume part: {}",
                split_part_path(&base, expected).display()
            )));
        }
    }

    if !active.contains_key(&clicked_idx) {
        return Err(StorageError::InvalidPath(format!(
            "missing split volume part: {}",
            split_part_path(&base, clicked_idx).display()
        )));
    }

    let mut parts = Vec::with_capacity(max_idx);
    let mut total_len = 0u64;
    for idx in 1..=max_idx {
        let actual_name = &active[&idx];
        let part_p = join_like_base(&base, actual_name);
        let meta = fs::metadata(&part_p)?;
        if !meta.is_file() {
            return Err(StorageError::InvalidPath(format!(
                "split volume part is not a regular file: {}",
                part_p.display()
            )));
        }
        let len = meta.len();
        total_len = total_len
            .checked_add(len)
            .ok_or_else(|| StorageError::LimitExceeded("split volume size overflow".into()))?;
        parts.push(SplitVolumePart { path: part_p, len });
    }

    let resolved_base = parse_split_part_path(&parts[0].path)
        .map(|(b, _)| b)
        .unwrap_or(base);

    Ok(Some(SplitVolumeSet {
        base: resolved_base,
        parts,
        total_len,
    }))
}

/// Directory-cached split volume discovery to keep batch normalization (e.g. CLI globs
/// or GUI multi-part drag-and-drop) strictly `O(D + N)` instead of `O(N^2)`.
#[derive(Default)]
pub struct SplitDiscoveryCache {
    reject_links: bool,
    linked_sets: HashSet<(PathDedupKey, OsNameKey)>,
    dirs: HashMap<PathDedupKey, HashMap<OsNameKey, BTreeMap<usize, OsString>>>,
    resolved_sets: HashMap<(PathDedupKey, OsNameKey), SplitVolumeSet>,
}

impl SplitDiscoveryCache {
    pub(crate) fn for_audit() -> Self {
        Self {
            reject_links: true,
            ..Self::default()
        }
    }

    pub fn discover(&mut self, path: &Path) -> Result<Option<SplitVolumeSet>, StorageError> {
        let Some((base, clicked_idx)) = parse_split_part_path(path) else {
            return Ok(None);
        };

        let parent = parent_or_dot(&base);
        let parent_key = path_dedup_key(parent);
        let base_name = base.file_name().unwrap_or_else(|| OsStr::new(""));
        let base_key = os_name_key(base_name);

        if let Some(set) = self
            .resolved_sets
            .get(&(parent_key.clone(), base_key.clone()))
        {
            if clicked_idx >= 1 && clicked_idx <= set.part_count() {
                return Ok(Some(set.clone()));
            }
        }

        if !self.dirs.contains_key(&parent_key) {
            let mut dir_index: HashMap<OsNameKey, BTreeMap<usize, OsString>> = HashMap::new();
            // Resolve high numeric extensions only once the whole directory is indexed.
            let mut high_links = HashSet::new();
            for entry in fs::read_dir(long_fs_path(parent))? {
                let entry = match entry {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    result => result?,
                };
                let file_name = entry.file_name();
                let Some((cand_base, idx)) = parse_split_part_path(Path::new(&file_name)) else {
                    continue;
                };
                let Some(cand_name) = cand_base.file_name() else {
                    continue;
                };
                let key = os_name_key(cand_name);
                let regular = if self.reject_links {
                    let candidate = entry.path();
                    let meta = match fs::symlink_metadata(long_fs_path(&candidate)) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        result => result?,
                    };
                    match is_link_or_junction(&candidate, &meta) {
                        Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                        Err(e) => return Err(e.into()),
                        Ok(true) => {
                            if idx >= 1000
                                && !cand_base
                                    .extension()
                                    .is_some_and(|e| e.eq_ignore_ascii_case("vault"))
                            {
                                high_links.insert(key);
                            } else {
                                self.linked_sets.insert((parent_key.clone(), key));
                            }
                            continue;
                        }
                        Ok(false) => meta.is_file(),
                    }
                } else {
                    entry_is_regular_file(&entry)
                };
                if regular {
                    dir_index
                        .entry(key)
                        .or_default()
                        .entry(idx)
                        .or_insert(file_name);
                }
            }
            for key in high_links {
                if dir_index
                    .get(&key)
                    .is_some_and(|parts| parts.contains_key(&999))
                {
                    self.linked_sets.insert((parent_key.clone(), key));
                }
            }
            self.dirs.insert(parent_key.clone(), dir_index);
        }

        if self.reject_links
            && self
                .linked_sets
                .contains(&(parent_key.clone(), base_key.clone()))
        {
            return Err(StorageError::InvalidPath(
                "split set contains a symlink; skipped".into(),
            ));
        }
        let empty = BTreeMap::new();
        let found = self
            .dirs
            .get(&parent_key)
            .and_then(|d| d.get(&base_key))
            .unwrap_or(&empty);

        let publication = publication_path(&base);
        let result = resolve_split_from_entries(path, base, clicked_idx, found)
            .map_err(|err| with_recovery_hint(err, &publication))?;
        if let Some(ref set) = result {
            self.resolved_sets
                .insert((parent_key, base_key), set.clone());
        }
        Ok(result)
    }
}

/// Discover whether `path` is part of a split volume (`<base>.001`, `.002`, ...).
///
/// - Returns `Ok(None)` when `path` is an ordinary single file (including single non-`.vault`
///   files like `photo.001` or `report.2026` without an adjacent numbered companion).
/// - Returns `Ok(Some(set))` when all contiguous parts `1..=N` exist with no gaps.
/// - Returns `Err(StorageError::InvalidPath(_))` when a split volume is incomplete (e.g. `.001`
///   or a middle part `.002` is missing while higher parts exist).
pub fn discover_split_parts(path: &Path) -> Result<Option<SplitVolumeSet>, StorageError> {
    let Some((base, clicked_idx)) = parse_split_part_path(path) else {
        return Ok(None);
    };

    let parent = parent_or_dot(&base);
    let base_name = base.file_name().unwrap_or_else(|| OsStr::new(""));
    let base_key = os_name_key(base_name);

    let mut found: BTreeMap<usize, OsString> = BTreeMap::new();
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let file_name = entry.file_name();
        if let Some((cand_base, idx)) = parse_split_part_path(Path::new(&file_name)) {
            if cand_base
                .file_name()
                .is_some_and(|n| os_name_key(n) == base_key)
                && entry_is_regular_file(&entry)
            {
                found.entry(idx).or_insert(file_name);
            }
        }
    }

    let publication = publication_path(&base);
    resolve_split_from_entries(path, base, clicked_idx, &found)
        .map_err(|err| with_recovery_hint(err, &publication))
}

/// An incomplete set next to a journal is an interrupted publication, not lost data.
pub(crate) fn with_recovery_hint(err: StorageError, journal: &Path) -> StorageError {
    match err {
        StorageError::InvalidPath(msg) if journal.is_file() => StorageError::InvalidPath(format!(
            "{msg}. An interrupted update left a recovery journal. Restore the parts with split-recover / Yarım kalan işlemin kurtarma günlüğü bulundu. Parçaları split-recover ile geri yükleyin: {}",
            journal.display()
        )),
        other => other,
    }
}

/// Virtual `Read + Seek` view over a contiguous split volume with at most 1 open file handle
/// at a time and zero temporary merged files written to disk.
pub struct SplitVolumeReader {
    set: SplitVolumeSet,
    stamps: Option<Arc<[Stamp]>>,
    log: Option<Arc<[Mutex<ReadLog>]>>,
    cum_ends: Vec<u64>,
    pos: u64,
    active_idx: Option<usize>,
    active_file: Option<BufReader<File>>,
    active_file_pos: u64,
}

impl SplitVolumeReader {
    pub fn new(mut set: SplitVolumeSet) -> Self {
        let mut cum_ends = Vec::with_capacity(set.parts.len());
        let mut acc = 0u64;
        for part in &set.parts {
            acc = acc.saturating_add(part.len);
            cum_ends.push(acc);
        }
        // Keep `set.total_len` strictly consistent with the summed part lengths.
        set.total_len = acc;
        Self {
            set,
            cum_ends,
            stamps: None,
            log: None,
            pos: 0,
            active_idx: None,
            active_file: None,
            active_file_pos: 0,
        }
    }

    pub fn volume_set(&self) -> &SplitVolumeSet {
        &self.set
    }

    pub fn total_len(&self) -> u64 {
        self.set.total_len
    }

    pub fn part_count(&self) -> usize {
        self.set.parts.len()
    }

    fn ensure_active(
        &mut self,
        idx: usize,
        offset_in_part: u64,
    ) -> io::Result<&mut BufReader<File>> {
        if self.active_idx != Some(idx) {
            self.active_file = None;
            self.active_idx = None;
            let path = &self.set.parts[idx].path;
            let file = match &self.stamps {
                Some(stamps) => stamps[idx].open(path)?,
                None => File::open(path)?,
            };
            let mut reader = BufReader::with_capacity(IO_BUF_CAPACITY, file);
            if offset_in_part > 0 {
                reader.seek(SeekFrom::Start(offset_in_part))?;
            }
            self.active_idx = Some(idx);
            self.active_file = Some(reader);
            self.active_file_pos = offset_in_part;
        } else if self.active_file_pos != offset_in_part {
            let reader = self
                .active_file
                .as_mut()
                .ok_or_else(|| io::Error::other("split volume reader missing active part file"))?;
            let delta = i128::from(offset_in_part) - i128::from(self.active_file_pos);
            if let Ok(delta) = i64::try_from(delta) {
                reader.seek_relative(delta)?;
            } else {
                reader.seek(SeekFrom::Start(offset_in_part))?;
            }
            self.active_file_pos = offset_in_part;
        }
        self.active_file
            .as_mut()
            .ok_or_else(|| io::Error::other("split volume reader missing active part file"))
    }
}

impl Read for SplitVolumeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.pos >= self.set.total_len {
            return Ok(0);
        }
        let idx = self
            .active_idx
            .filter(|&i| {
                self.pos < self.cum_ends[i] && (i == 0 || self.pos >= self.cum_ends[i - 1])
            })
            .unwrap_or_else(|| self.cum_ends.partition_point(|&end| end <= self.pos));
        if idx >= self.set.parts.len() {
            return Ok(0);
        }
        let part_start = if idx == 0 { 0 } else { self.cum_ends[idx - 1] };
        let offset_in_part = self.pos - part_start;
        let remaining_in_part = self.cum_ends[idx] - self.pos;
        let to_read = (buf.len() as u64).min(remaining_in_part) as usize;

        let reader = self.ensure_active(idx, offset_in_part)?;
        let n = reader.read(&mut buf[..to_read])?;
        if n == 0 && remaining_in_part > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!(
                    "split volume part truncated unexpectedly: {}",
                    self.set.parts[idx].path.display()
                ),
            ));
        }
        if let Some(log) = &self.log {
            let mut log = log[idx].lock().unwrap_or_else(|e| e.into_inner());
            log.add(offset_in_part, &buf[..n]);
        }
        self.pos += n as u64;
        self.active_file_pos += n as u64;
        Ok(n)
    }
}

impl Seek for SplitVolumeReader {
    fn seek(&mut self, style: SeekFrom) -> io::Result<u64> {
        let target: i128 = match style {
            SeekFrom::Start(n) => i128::from(n),
            SeekFrom::End(delta) => i128::from(self.set.total_len) + i128::from(delta),
            SeekFrom::Current(delta) => i128::from(self.pos) + i128::from(delta),
        };
        if target < 0 || target > i128::from(u64::MAX) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek to negative or overflowing position",
            ));
        }
        self.pos = target as u64;
        Ok(self.pos)
    }
}

/// Unified `Read + Seek` reader for either a single `.vault` file or a multi-part split volume.
pub enum VaultReader {
    Single(BufReader<File>),
    Split(SplitVolumeReader),
}

impl VaultReader {
    pub fn is_split(&self) -> bool {
        matches!(self, Self::Split(_))
    }

    pub fn part_count(&self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Split(s) => s.part_count(),
        }
    }
}

impl Read for VaultReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Single(f) => f.read(buf),
            Self::Split(s) => s.read(buf),
        }
    }
}

impl Seek for VaultReader {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        match self {
            Self::Single(f) => f.seek(pos),
            Self::Split(s) => s.seek(pos),
        }
    }
}

/// Open either a single vault file or a multi-part split volume as a virtual `Read + Seek` stream.
pub fn open_vault_reader(path: &Path) -> Result<VaultReader, StorageError> {
    if let Some(set) = discover_split_parts(path)? {
        return Ok(VaultReader::Split(SplitVolumeReader::new(set)));
    }
    let file = File::open(path)?;
    Ok(VaultReader::Single(BufReader::with_capacity(
        IO_BUF_CAPACITY,
        file,
    )))
}

pub(crate) fn checked_reader(
    path: &Path,
    set: Option<&SplitVolumeSet>,
    stamps: Arc<[Stamp]>,
    log: Option<Arc<[Mutex<ReadLog>]>>,
) -> io::Result<VaultReader> {
    // The reader of split volumes writes the log, so it also reads a single file if there is one.
    let single = || SplitVolumeSet {
        base: path.to_owned(),
        parts: vec![SplitVolumePart {
            path: path.to_owned(),
            len: stamps[0].len,
        }],
        total_len: stamps[0].len,
    };
    if let Some(set) = set.cloned().or_else(|| log.is_some().then(single)) {
        let mut reader = SplitVolumeReader::new(set);
        reader.stamps = Some(stamps);
        reader.log = log;
        return Ok(VaultReader::Split(reader));
    }
    Ok(VaultReader::Single(BufReader::with_capacity(
        IO_BUF_CAPACITY,
        stamps[0].open(path)?,
    )))
}

/// Passwordless structural integrity check (or Stealth SHA-256) working transparently
/// across both single files and multi-part split volumes, also returning the discovered
/// split part count without a second directory scan.
pub fn check_vault_integrity_with_parts(
    path: &Path,
) -> Result<(IntegrityReport, Option<usize>), StorageError> {
    check_vault_integrity_with_parts_and_threads(path, 0)
}

/// Passwordless structural integrity check using `threads` RS pipeline workers (`0` = auto).
pub fn check_vault_integrity_with_parts_and_threads(
    path: &Path,
    threads: usize,
) -> Result<(IntegrityReport, Option<usize>), StorageError> {
    check_vault_integrity_with_parts_threads_and_cancel(path, threads, None)
}

/// Passwordless structural integrity check using `threads` RS pipeline workers (`0` = auto)
/// and cooperative cancellation.
pub fn check_vault_integrity_with_parts_threads_and_cancel(
    path: &Path,
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(IntegrityReport, Option<usize>), StorageError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(StorageError::Cancelled);
    }
    let mut reader = open_vault_reader(path)?;
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(StorageError::Cancelled);
    }
    let split_parts = reader.is_split().then_some(reader.part_count());
    let report =
        rpm_core::check_integrity_reader_with_threads_and_cancel(&mut reader, threads, cancel)?;
    Ok((report, split_parts))
}

/// Passwordless structural integrity check (or Stealth SHA-256) working transparently
/// across both single files and multi-part split volumes.
pub fn check_vault_integrity(path: &Path) -> Result<IntegrityReport, StorageError> {
    let (report, _) = check_vault_integrity_with_parts(path)?;
    Ok(report)
}

fn random_hex_6() -> String {
    let mut rand_bytes = [0u8; 6];
    OsRng.fill_bytes(&mut rand_bytes);
    let mut hex = String::with_capacity(12);
    for b in rand_bytes {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

// A deterministic sibling journal serializes publication for one volume set.
// The actual stage names stay random so concurrent packers never share files.
fn publication_id(base: &Path) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    let name = os_name_key(base.file_name().unwrap_or_default());
    #[cfg(windows)]
    for unit in name {
        digest.update(unit.to_le_bytes());
    }
    #[cfg(not(windows))]
    digest.update(name.as_encoded_bytes());
    format!("{:x}", digest.finalize())[..12].to_owned()
}
fn publication_path(base: &Path) -> PathBuf {
    parent_or_dot(base).join(format!(".rpm_split_journal_{}.json", publication_id(base)))
}
pub(crate) type PartId = [u64; 3];
pub(crate) fn part_id(file: &File) -> io::Result<PartId> {
    let id = crate::wiper::file_handle_info(file)?.identity;
    Ok([id.volume_id, id.file_id, id.file_id_high])
}
fn current_id(path: &Path) -> io::Result<PartId> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || is_link_or_junction(path, &m)? {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    part_id(&File::open(path)?)
}
/// Size and a hash of both ends of a part. Encrypted data makes this distinctive.
fn part_print(path: &Path) -> io::Result<String> {
    use sha2::{Digest, Sha256};
    const END: u64 = 4096;
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let mut ends = Vec::new();
    (&mut file).take(END).read_to_end(&mut ends)?;
    file.seek(SeekFrom::Start(len.saturating_sub(END)))?;
    file.take(END).read_to_end(&mut ends)?;
    Ok(format!("{len}:{:x}", Sha256::digest(&ends)))
}

/// Whether `path` still is the recorded part. On FAT32, exFAT and network drives a file can get
/// a new identity from a rename or when the disk is connected again, so its content decides then.
/// Journals of older versions have no prints.
fn is_same_part(path: &Path, id: PartId, print: Option<&String>) -> io::Result<bool> {
    Ok(current_id(path)? == id
        || print.is_some_and(|p| part_print(path).is_ok_and(|now| now == *p)))
}

/// Like [`is_same_part`], for a journal that another run has written. Meanwhile the system can
/// have given the number of a deleted file to a new one, so the content decides if it is known.
fn is_recorded_part(path: &Path, id: PartId, print: Option<&String>) -> io::Result<bool> {
    let now = current_id(path)?;
    match print {
        Some(print) => Ok(part_print(path)? == *print),
        None => Ok(now == id),
    }
}

/// A network client can show a removed file for a while. Opening it asks the server.
fn is_there(path: &Path) -> io::Result<bool> {
    let shown = path.try_exists()?;
    Ok(shown && !matches!(File::open(path), Err(e) if e.kind() == io::ErrorKind::NotFound))
}

fn conflict() -> io::Error {
    io::Error::new(
        io::ErrorKind::AlreadyExists,
        "Split set changed or already exists / Parçalı kasa değişti veya zaten var",
    )
}

/// Streaming writer that splits an outgoing vault byte stream into bounded parts
/// (`<base>.001`, `.002`, ...) with atomic temp-file staging (or direct `create_new` in Stealth mode).
pub struct SplitVolumeWriter {
    base_target: PathBuf,
    parent: PathBuf,
    part_size_bytes: u64,
    stealth: bool,
    run_hex: String,
    next_part_idx: usize,
    written_in_current: u64,
    total_written: u64,
    current_writer: Option<BufWriter<File>>,
    staged_parts: Vec<(PathBuf, PathBuf)>,
    ids: Vec<PartId>,
    originals: Vec<PartId>,
    lock: Option<VaultLock>,
    exclusion: Option<Arc<OutputExclusion>>,
}

impl SplitVolumeWriter {
    fn new(
        base_target: &Path,
        part_size_bytes: u64,
        stealth: bool,
        exclusion: Option<Arc<OutputExclusion>>,
    ) -> Result<Self, StorageError> {
        if part_size_bytes < MIN_SPLIT_PART_SIZE {
            return Err(StorageError::InvalidPath(format!(
                "split part size must be at least {} bytes",
                MIN_SPLIT_PART_SIZE
            )));
        }
        let parent = parent_or_dot(base_target).to_path_buf();
        create_dir_all_tracked(&parent, exclusion.as_deref())?;

        Ok(Self {
            base_target: base_target.to_path_buf(),
            parent,
            part_size_bytes,
            stealth,
            run_hex: random_hex_6(),
            next_part_idx: 1,
            written_in_current: 0,
            total_written: 0,
            current_writer: None,
            staged_parts: Vec::new(),
            ids: Vec::new(),
            originals: Vec::new(),
            lock: None,
            exclusion,
        })
    }

    pub fn total_written(&self) -> u64 {
        self.total_written
    }

    fn close_current_part(&mut self) -> io::Result<()> {
        if let Some(mut writer) = self.current_writer.take() {
            writer.flush()?;
            let file = writer.into_inner().map_err(|e| e.into_error())?;
            #[cfg(unix)]
            if let Some(lock) = &self.lock {
                crate::atomic::copy_mode(
                    lock.permission_source(self.staged_parts.len() - 1),
                    &file,
                )?;
            }
            file.sync_all()?;
            drop(file);
        }
        self.written_in_current = 0;
        Ok(())
    }

    fn open_next_part(&mut self) -> io::Result<()> {
        if self.next_part_idx > MAX_SPLIT_PARTS {
            return Err(io::Error::other(format!(
                "split volume exceeds maximum part count ({MAX_SPLIT_PARTS})"
            )));
        }
        let idx = self.next_part_idx;
        let final_path = split_part_path(&self.base_target, idx);
        let staging_path = if self.stealth {
            final_path.clone()
        } else {
            // Short staging filename (30-31 bytes) avoids breaching 255-byte component limits.
            self.parent
                .join(format!(".rpm_tmp_{}.{idx:03}.part", self.run_hex))
        };

        if let Some(ex) = &self.exclusion {
            ex.register_path(&staging_path);
        }

        let source = self
            .lock
            .as_ref()
            .map(|lock| lock.permission_source(idx - 1));
        let file = crate::atomic::open_stage(&staging_path, false, source)?;
        let id = match part_id(&file) {
            Ok(id) => id,
            Err(e) => {
                drop(file);
                let _ = fs::remove_file(&staging_path);
                return Err(e);
            }
        };
        self.ids.push(id);
        self.staged_parts.push((staging_path, final_path));
        // Stealth reserves .001 directly, with no journal or staging artifact.
        if self.stealth && idx == 1 && publication_path(&self.base_target).try_exists()? {
            return Err(conflict());
        }
        self.current_writer = Some(BufWriter::with_capacity(IO_BUF_CAPACITY, file));
        self.written_in_current = 0;
        self.next_part_idx += 1;
        Ok(())
    }

    fn cleanup_staged(&mut self) {
        self.current_writer = None;
        for ((staging, _), id) in self.staged_parts.drain(..).zip(&self.ids) {
            if current_id(&staging).is_ok_and(|actual| actual == *id) {
                let _ = fs::remove_file(staging);
            }
        }
    }

    fn commit(self, obsolete_old_parts: &[PathBuf]) -> Result<Vec<PathBuf>, StorageError> {
        let rename = |from: &Path, to: &Path| {
            let name = from.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with(".rpm_tmp_") {
                // A network server can do this late. It must never replace a restored part.
                crate::atomic::rename_noreplace(from, to)
            } else {
                crate::atomic::move_part(from, to)
            }
        };
        self.commit_with_ops(obsolete_old_parts, rename, |p| fs::remove_file(p))
    }

    fn commit_with_ops(
        self,
        obsolete_old_parts: &[PathBuf],
        rename_fn: impl FnMut(&Path, &Path) -> io::Result<()>,
        remove_fn: impl FnMut(&Path) -> io::Result<()>,
    ) -> Result<Vec<PathBuf>, StorageError> {
        self.commit_with_wait(obsolete_old_parts, rename_fn, remove_fn, std::thread::sleep)
    }

    fn commit_with_wait<FRename, FRemove>(
        mut self,
        obsolete_old_parts: &[PathBuf],
        mut rename_fn: FRename,
        mut remove_fn: FRemove,
        mut wait: impl FnMut(std::time::Duration),
    ) -> Result<Vec<PathBuf>, StorageError>
    where
        FRename: FnMut(&Path, &Path) -> io::Result<()>,
        FRemove: FnMut(&Path) -> io::Result<()>,
    {
        self.close_current_part()?;
        if self.staged_parts.is_empty() {
            return Err(StorageError::InvalidPath(
                "split volume produced zero bytes".into(),
            ));
        }

        let mut finals = Vec::with_capacity(self.staged_parts.len());
        // Do not complete a set with an adjacent part from another writer.
        let occupied = self.staged_parts.len().max(obsolete_old_parts.len());
        if is_there(&split_part_path(&self.base_target, occupied + 1))? {
            return Err(conflict().into());
        }
        if self.stealth {
            for ((path, _), id) in self.staged_parts.iter().zip(&self.ids) {
                if current_id(path)? != *id {
                    return Err(conflict().into());
                }
            }
            return Ok(self.staged_parts.drain(..).map(|(_, path)| path).collect());
        }
        // Only an explicit replacement may move originals aside. Never infer
        // permission to replace from a file appearing during encryption.
        let to_backup = obsolete_old_parts;
        if self.originals.is_empty() {
            self.originals = to_backup
                .iter()
                .map(|p| current_id(p))
                .collect::<io::Result<_>>()?;
        }
        for target in to_backup {
            if fs::symlink_metadata(target)
                .map_err(crate::vault_lock::input_error)?
                .permissions()
                .readonly()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("Read-only part / Salt okunur parça: {}", target.display()),
                )
                .into());
            }
        }
        let staged = &self.staged_parts;

        // Step B: Move all existing parts aside to sibling backups BEFORE promoting any new part.
        // Record a minimal atomic crash-recovery journal first so a crash during Step B-C can
        // restore every original part deterministically via `recover_split_journal`.
        let planned_backups: Vec<(PathBuf, PathBuf)> = to_backup
            .iter()
            .enumerate()
            .map(|(i, orig)| {
                let bak = split_backup_path(orig, &self.run_hex, i + 1);
                (orig.clone(), bak)
            })
            .collect();

        let pairs = planned_backups.iter().flat_map(|(orig, bak)| [orig, bak]);
        refresh_names(&self.parent, pairs.chain(staged.iter().map(|(_, f)| f)))?;

        let jp = self
            .parent
            .join(format!(".rpm_split_journal_{}.json", self.run_hex));
        let publication = Publication {
            plan: SplitCommitJournal {
                pairs: planned_backups
                    .iter()
                    .map(|(a, b)| (journal_leaf(a), journal_leaf(b)))
                    .collect(),
                promoted_targets: staged.iter().map(|(_, f)| journal_leaf(f)).collect(),
            },
            ids: Some(self.ids.clone()),
            originals: self.originals.clone(),
            prints: staged
                .iter()
                .map(|(path, _)| part_print(path))
                .collect::<io::Result<_>>()?,
            original_prints: to_backup
                .iter()
                .map(|path| part_print(path).map_err(crate::vault_lock::input_error))
                .collect::<io::Result<_>>()?,
        };
        // Without a journal, backups of an earlier replacement are only the unfinished end of
        // its cleanup. They would occupy the names needed below.
        let mut obsolete_backups = if to_backup.is_empty() {
            Vec::new()
        } else {
            leftover_split_backups(&self.base_target)?
        };
        obsolete_backups.retain(|path| {
            let tag = format!(".rpm_bak_{}.", self.run_hex);
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().contains(&tag))
        });
        let bytes = serde_json::to_vec(&publication)?;
        debug_assert!(bytes.starts_with(JOURNAL_START));
        crate::atomic::atomic_write_private_new(&jp, |w| {
            w.write_all(&bytes)?;
            Ok(())
        })?;
        // Holding the journal keeps recover_split_journal away from a running publication.
        // Windows shares delete access here, so the journal can be removed while it is held.
        let journal_lock = match crate::vault_lock::open_locked(&jp) {
            Ok(file) => file,
            Err(err) => {
                fs::remove_file(&jp)?;
                return Err(err.into());
            }
        };
        // Revalidate after taking the exclusive journal, before moving any part.
        let ready = (|| -> io::Result<()> {
            for ((orig, _), id) in planned_backups.iter().zip(&self.originals) {
                if self.lock.is_none() && current_id(orig)? != *id {
                    return Err(conflict());
                }
            }
            for (_, path) in staged.iter().skip(to_backup.len()) {
                if is_there(path)? {
                    return Err(conflict());
                }
            }
            for path in &obsolete_backups {
                unlink_result(fs::remove_file(path)).map_err(|err| {
                    let path = path.display();
                    io::Error::new(
                        err.kind(),
                        format!("Old backup part could not be deleted / Eski yedek parça silinemedi: {path}: {err}"),
                    )
                })?;
            }
            for (orig, bak) in &planned_backups {
                if is_there(bak)? {
                    // A second name of the current part, see `recover_split_volume`.
                    if current_id(bak)? != current_id(orig)? {
                        return Err(conflict());
                    }
                    fs::remove_file(bak)?;
                }
            }
            if let Some(lock) = self.lock.take() {
                lock.release_and_check()?;
            }
            Ok(())
        })();
        if let Err(err) = ready {
            fs::remove_file(&jp)?;
            return Err(err.into());
        }

        let mut backed_up: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(planned_backups.len());
        for (orig, bak) in planned_backups {
            if let Err(err) = rename_fn(&orig, &bak) {
                return Err(rollback_error(
                    err,
                    &finals,
                    &backed_up,
                    &jp,
                    &publication,
                    &mut rename_fn,
                    &mut remove_fn,
                ));
            }
            backed_up.push((orig, bak));
        }

        // Step C: Promote every new staged part into its final destination; on any failure,
        // remove already-promoted new parts and restore every backed-up original part.
        for (((staging, final_path), id), print) in
            staged.iter().zip(&self.ids).zip(&publication.prints)
        {
            let promote = is_same_part(staging, *id, Some(print)).and_then(|same| {
                if same {
                    rename_fn(staging, final_path)
                } else {
                    Err(conflict())
                }
            });
            if let Err(err) = promote {
                return Err(rollback_error(
                    err,
                    &finals,
                    &backed_up,
                    &jp,
                    &publication,
                    &mut rename_fn,
                    &mut remove_fn,
                ));
            }
            finals.push(final_path.clone());
        }

        self.staged_parts.clear();
        // Until the journal is gone recovery can still restore the originals.
        if let Err(err) = retry_removal(|| unlink_result(remove_fn(&jp)), &mut wait) {
            return Err(rollback_error(
                err,
                &finals,
                &backed_up,
                &jp,
                &publication,
                &mut rename_fn,
                &mut remove_fn,
            ));
        }
        drop(journal_lock);
        #[cfg(unix)]
        crate::atomic::sync_parent_dir(parent_or_dot(&self.base_target));

        // Step D is best effort. Share one retry budget across the entire set.
        let _ = retry_removal(
            || {
                backed_up.retain(|(_, bak)| {
                    #[cfg(all(test, windows))]
                    if let Some(lock) = tests::BEFORE_UNLINK.take() {
                        lock(bak);
                    }
                    unlink_result(remove_fn(bak)).is_err()
                });
                backed_up.is_empty().then_some(()).ok_or(())
            },
            &mut wait,
        );

        Ok(finals)
    }
}

fn unlink_result(result: io::Result<()>) -> io::Result<()> {
    match result {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

fn retry_removal<E>(
    mut attempt: impl FnMut() -> Result<(), E>,
    wait: &mut impl FnMut(std::time::Duration),
) -> Result<(), E> {
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let delay = Duration::from_millis(90);
    let mut result = attempt();
    for _ in 1..10 {
        if result.is_ok() || start.elapsed() + delay > Duration::from_secs(1) {
            break;
        }
        wait(delay);
        result = attempt();
    }
    result
}

fn rollback_error(
    cause: io::Error,
    published: &[PathBuf],
    backups: &[(PathBuf, PathBuf)],
    journal: &Path,
    new_parts: &Publication,
    rename: &mut impl FnMut(&Path, &Path) -> io::Result<()>,
    remove: &mut impl FnMut(&Path) -> io::Result<()>,
) -> StorageError {
    // Stop before consuming further backups if cleanup fails. Recovery is idempotent.
    let rollback = (|| -> io::Result<()> {
        let ids = new_parts.ids.iter().flatten();
        let known: Vec<_> = published.iter().zip(ids).zip(&new_parts.prints).collect();
        for ((path, id), print) in known.into_iter().rev() {
            if !is_same_part(path, *id, Some(print))? {
                return Err(conflict());
            }
            remove(path)?;
        }
        for (orig, bak) in backups.iter().rev() {
            rename(bak, orig)?;
        }
        unlink_result(remove(journal))?;
        Ok(())
    })();
    match rollback {
        Ok(()) => cause.into(),
        Err(e) => {
            let hint = format!(
                " · Recovery journal / Kurtarma günlüğü: {}",
                journal.display()
            );
            io::Error::new(
                cause.kind(),
                format!("{cause}. Rollback incomplete / Geri alma tamamlanamadı: {e}{hint}"),
            )
            .into()
        }
    }
}

impl Drop for SplitVolumeWriter {
    fn drop(&mut self) {
        self.cleanup_staged();
    }
}

/// Build a sibling backup path that preserves the original part filename (so even without the
/// journal, a user can tell which volume & part number a backup belongs to) while staying safely
/// under the 255-byte filesystem component limit.
fn split_backup_path(orig: &Path, run_hex: &str, idx_one_based: usize) -> PathBuf {
    let bak_parent = parent_or_dot(orig);
    let suffix = format!(".rpm_bak_{run_hex}.{idx_one_based:03}.part");
    let orig_name = orig
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "part".into());
    // Reserve room for suffix so total filename <= 240 UTF-8 bytes.
    let max_prefix = 240usize.saturating_sub(suffix.len());
    let mut prefix = orig_name;
    if prefix.len() > max_prefix {
        let mut end = max_prefix;
        while end > 0 && !prefix.is_char_boundary(end) {
            end -= 1;
        }
        prefix.truncate(end);
    }
    bak_parent.join(format!("{prefix}{suffix}"))
}

/// Find retained backups without exposing files still needed by journal recovery.
pub fn leftover_split_backups(vault_path: &Path) -> Result<Vec<PathBuf>, StorageError> {
    let part = parse_split_part_path(vault_path);
    let base = part.as_ref().map_or(vault_path, |(p, _)| p.as_path());
    let journal = publication_path(base);
    if journal.try_exists()? {
        return Ok(Vec::new());
    }
    let mut backups = Vec::new();
    for entry in fs::read_dir(parent_or_dot(base))? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(text) = name.to_str() else { continue };
        let mut fields = text.rsplitn(4, '.');
        let (Some(_), Some(number), Some(tag), Some(prefix)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        let Some(id) = tag
            .get("rpm_bak_".len()..)
            .filter(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        else {
            continue;
        };
        let Ok(n) = number.parse::<usize>() else {
            continue;
        };
        if !(1..=MAX_SPLIT_PARTS).contains(&n) {
            continue;
        }
        let orig = split_part_path(base, n);
        let expected = split_backup_path(&orig, id, n);
        if os_name_key(&name) != os_name_key(expected.file_name().unwrap_or_default()) {
            continue;
        }
        // Legacy IDs were random. A truncated prefix alone cannot identify a set.
        if os_name_key(OsStr::new(prefix)) != os_name_key(orig.file_name().unwrap_or_default())
            && !id.eq_ignore_ascii_case(&publication_id(base))
        {
            continue;
        }
        if journal
            .with_file_name(format!(".rpm_split_journal_{id}.json"))
            .try_exists()?
        {
            return Ok(Vec::new());
        }
        let path = entry.path();
        let meta = entry.metadata()?;
        if !meta.is_file() || is_link_or_junction(&path, &meta)? {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.nlink() != 1 {
                continue;
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // Query link count without requiring read or delete sharing.
            let file = OpenOptions::new().access_mode(0).open(&path)?;
            if crate::wiper::file_handle_info(&file)?.nlink != 1 {
                continue;
            }
        }
        backups.push(join_like_base(base, &name));
    }
    if journal.try_exists()? {
        return Ok(Vec::new());
    }
    backups.sort();
    Ok(backups)
}

/// First bytes of every journal, also of older versions.
pub(crate) const JOURNAL_START: &[u8] = br#"{"pairs":["#;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SplitCommitJournal {
    pairs: Vec<(PathBuf, PathBuf)>,
    promoted_targets: Vec<PathBuf>,
}

#[derive(Serialize, Deserialize)]
struct Publication {
    #[serde(flatten)]
    plan: SplitCommitJournal,
    // Old journals had no identity records. They always contained backups.
    #[serde(default)]
    ids: Option<Vec<PartId>>,
    #[serde(default)]
    originals: Vec<PartId>,
    #[serde(default)]
    prints: Vec<String>,
    #[serde(default)]
    original_prints: Vec<String>,
}

fn journal_leaf(path: &Path) -> PathBuf {
    path.file_name().map(PathBuf::from).unwrap_or_default()
}

fn bad_journal() -> StorageError {
    StorageError::InvalidPath(
        "Invalid split recovery journal / Geçersiz parçalı kasa kurtarma günlüğü".into(),
    )
}

fn regular_or_missing(path: &Path) -> Result<bool, StorageError> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && !is_link_or_junction(path, &m)? => Ok(true),
        Ok(_) => Err(bad_journal()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn validate_journal(jp: &Path, j: &mut SplitCommitJournal) -> Result<(), StorageError> {
    let id = jp
        .file_name()
        .and_then(OsStr::to_str)
        .and_then(|n| n.strip_prefix(".rpm_split_journal_"))
        .and_then(|n| n.strip_suffix(".json"))
        .filter(|s| s.len() == 12 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(bad_journal)?;
    if j.pairs.len() > MAX_SPLIT_PARTS || !(1..=MAX_SPLIT_PARTS).contains(&j.promoted_targets.len())
    {
        return Err(bad_journal());
    }
    let dir = fs::canonicalize(parent_or_dot(jp))?;
    let resolve = |p: &mut PathBuf| -> Result<(), StorageError> {
        // Older writers recorded absolute paths or repeated the caller's relative parent.
        // Never resolve a recorded relative path against the recovery process's CWD.
        if p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(bad_journal());
        }
        let parent = p.parent().ok_or_else(bad_journal)?;
        if p.is_absolute() {
            if fs::canonicalize(parent)? != dir {
                return Err(bad_journal());
            }
        } else if !parent.as_os_str().is_empty()
            && !dir.ends_with(parent)
            && parent != Path::new(".")
        {
            return Err(bad_journal());
        }
        let name = p
            .file_name()
            .and_then(OsStr::to_str)
            .ok_or_else(bad_journal)?;
        if name.contains([':', '/', '\\', '\0']) {
            return Err(bad_journal());
        }
        *p = dir.join(name);
        regular_or_missing(p)?;
        Ok(())
    };
    let mut base = None;
    let mut check_part = |path: &mut PathBuf, idx: usize| -> Result<(), StorageError> {
        resolve(path)?;
        let (stem, n) = parse_split_part_path(path).ok_or_else(bad_journal)?;
        let key = os_name_key(stem.file_name().ok_or_else(bad_journal)?);
        if n != idx || *base.get_or_insert_with(|| key.clone()) != key {
            return Err(bad_journal());
        }
        Ok(())
    };
    for (i, (orig, bak)) in j.pairs.iter_mut().enumerate() {
        check_part(orig, i + 1)?;
        resolve(bak)?;
        if *bak != split_backup_path(orig, id, i + 1) {
            return Err(bad_journal());
        }
    }
    for (i, target) in j.promoted_targets.iter_mut().enumerate() {
        check_part(target, i + 1)?;
    }
    Ok(())
}

/// Find the recovery journal for a journal file, a `.rpm_bak_*` part, any numbered part or
/// the unnumbered base path. The parts themselves may be missing.
pub fn find_split_journal(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_string_lossy();
    if name.starts_with(".rpm_split_journal_") && name.ends_with(".json") {
        return path.is_file().then(|| path.to_owned());
    }
    let backup_id = name
        .rsplit_once(".rpm_bak_")
        .and_then(|(_, tail)| tail.get(..12));
    let journal = match (backup_id, parse_split_part_path(path)) {
        (Some(id), _) => parent_or_dot(path).join(format!(".rpm_split_journal_{id}.json")),
        (None, Some((base, _))) => publication_path(&base),
        (None, None) => publication_path(path),
    };
    journal.is_file().then_some(journal)
}

/// What [`recover_split_volume`] did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SplitRecovery {
    /// Parts of the previous version that were put back.
    pub restored: usize,
    /// The new version was already complete, so it was kept.
    pub kept_new: bool,
    /// First part of the vault that is there now. `None` when nothing is left, such as after an
    /// interrupted first creation.
    pub vault: Option<PathBuf>,
}

/// Finish or undo an interrupted publication and return the number of restored parts. An
/// already completed recovery is a no-op. Validate *all* records before the first mutation.
pub fn recover_split_journal(journal_path: &Path) -> Result<usize, StorageError> {
    recover_split_volume(journal_path).map(|done| done.restored)
}

/// [`recover_split_volume`] for users, which also copes with outdated names on network drives.
///
/// A network client can show a file under its old name after the program was killed during the
/// rename. It drops the old name a few seconds after the last use of the file, so the second
/// pause is long and touches nothing. Every attempt starts with a full check.
pub fn recover_split_volume_with_retry(journal_path: &Path) -> Result<SplitRecovery, StorageError> {
    for delay in [100, 5000] {
        match recover_split_volume(journal_path) {
            Err(StorageError::Io(err))
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
                ) => {}
            result => return result,
        }
        std::thread::sleep(std::time::Duration::from_millis(delay));
    }
    recover_split_volume(journal_path)
}

/// Those of `paths` that the folder lists but that cannot be found by name, or the other way
/// round. That happens while an NFS client shows outdated names, see
/// [`crate::atomic::DiskKind::Nfs`]. The flag tells whether the name is found.
fn outdated_names<'a>(
    dir: &Path,
    paths: impl Iterator<Item = &'a PathBuf>,
) -> Result<Vec<(&'a PathBuf, bool)>, StorageError> {
    let mut listed = HashSet::new();
    for entry in fs::read_dir(dir)? {
        listed.insert(os_name_key(&entry?.file_name()));
    }
    let mut outdated = Vec::new();
    for path in paths {
        let shown = regular_or_missing(path)?;
        if listed.contains(&os_name_key(path.file_name().unwrap_or_default())) != shown {
            outdated.push((path, shown));
        }
    }
    Ok(outdated)
}

/// Correct outdated names on an NFS disk. Other disks are left alone.
fn refresh_names<'a>(
    dir: &Path,
    paths: impl Iterator<Item = &'a PathBuf>,
) -> Result<(), StorageError> {
    if crate::atomic::disk_kind(dir) == crate::atomic::DiskKind::Nfs {
        for (path, shown) in outdated_names(dir, paths)? {
            crate::atomic::forget_outdated_name(path, shown);
        }
    }
    Ok(())
}

impl SplitCommitJournal {
    fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        let pairs = self.pairs.iter().flat_map(|(orig, bak)| [orig, bak]);
        pairs.chain(&self.promoted_targets)
    }
}

/// Keep the journal until the restored parts stay in place. A server can finish a change of the
/// stopped program late.
fn settle(
    remote: bool,
    mut is_restored: impl FnMut() -> Result<bool, StorageError>,
    mut wait: impl FnMut(std::time::Duration),
) -> Result<(), StorageError> {
    for round in 0..=if remote { 30 } else { 0 } {
        if round > 0 {
            wait(std::time::Duration::from_millis(100));
        }
        if !is_restored()? {
            return Err(conflict().into());
        }
    }
    Ok(())
}

/// Every new part is in place, so only the removal of the journal was missing.
fn is_complete(j: &SplitCommitJournal, ids: &[PartId], prints: &[String]) -> io::Result<bool> {
    for (i, path) in j.promoted_targets.iter().enumerate() {
        match is_recorded_part(path, ids[i], prints.get(i)) {
            Ok(true) => {}
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => return Ok(false),
        }
    }
    // A previous part behind the last new one would still belong to the set.
    for (orig, _) in j.pairs.iter().skip(j.promoted_targets.len()) {
        if orig.try_exists()? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Like [`recover_split_journal`], and also tells which version is there now.
///
/// If the new version is complete it stays, because the user may already rely on it. Parts of
/// the previous version then remain as `.rpm_bak_*` files. Otherwise the previous version is
/// restored and the new parts are removed.
pub fn recover_split_volume(journal_path: &Path) -> Result<SplitRecovery, StorageError> {
    if !regular_or_missing(journal_path)? {
        return Ok(SplitRecovery::default());
    }
    let mut file = crate::vault_lock::open_locked(journal_path)?;
    // The writer may have finished and removed its journal while we waited to open it.
    if !regular_or_missing(journal_path)? {
        return Ok(SplitRecovery::default());
    }
    if current_id(journal_path)? != part_id(&file)? {
        return Err(conflict().into());
    }
    // More than enough for 9999 triples of 255-character leaf names.
    const MAX_JOURNAL: u64 = 32 * 1024 * 1024;
    let mut bytes = Vec::new();
    (&mut file).take(MAX_JOURNAL + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_JOURNAL {
        return Err(bad_journal());
    }
    let Publication {
        plan: mut j,
        ids,
        originals,
        prints,
        original_prints,
    } = serde_json::from_slice(&bytes)?;
    if j.pairs.is_empty() && ids.is_none() {
        return Err(bad_journal());
    }
    validate_journal(journal_path, &mut j)?;
    let dir = parent_or_dot(journal_path);
    let disk = crate::atomic::disk_kind(dir);
    refresh_names(dir, j.paths())?;
    let is_outdated = |j: &SplitCommitJournal| {
        let nfs = disk == crate::atomic::DiskKind::Nfs;
        Ok::<_, StorageError>(nfs && !outdated_names(dir, j.paths())?.is_empty())
    };
    if is_outdated(&j)? {
        return Err(conflict().into());
    }
    for (orig, bak) in &j.pairs {
        if !regular_or_missing(orig)? && !regular_or_missing(bak)? {
            let name = orig.file_name().unwrap_or_default().to_string_lossy();
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("Neither this part nor its backup was found / Bu parça da yedeği de bulunamadı: {name}"),
            )
            .into());
        }
    }
    let present = j
        .pairs
        .iter()
        .map(|(_, b)| regular_or_missing(b))
        .collect::<Result<Vec<_>, _>>()?;
    let mut restored = 0;
    let mut kept_new = false;
    // Older versions moved a part on some disks by adding the new name and removing the old one.
    // If that was cut in half, a previous part is there under both names.
    let mut both_names = vec![false; j.pairs.len()];
    if let Some(ids) = &ids {
        let fits = |prints: &[String], parts: usize| prints.is_empty() || prints.len() == parts;
        if ids.len() != j.promoted_targets.len()
            || originals.len() != j.pairs.len()
            || !fits(&prints, ids.len())
            || !fits(&original_prints, originals.len())
        {
            return Err(bad_journal());
        }
        kept_new = is_complete(&j, ids, &prints)?;
    }
    if let Some(ids) = ids.as_ref().filter(|_| !kept_new) {
        for (i, (orig, bak)) in j.pairs.iter().enumerate() {
            let part = if present[i] { bak } else { orig };
            if !is_recorded_part(part, originals[i], original_prints.get(i))? {
                return Err(conflict().into());
            }
        }
        for (i, path) in j.promoted_targets.iter().enumerate() {
            if present.get(i).copied().unwrap_or(true)
                && regular_or_missing(path)?
                && !is_recorded_part(path, ids[i], prints.get(i))?
            {
                let Some((_, bak)) = j.pairs.get(i) else {
                    return Err(conflict().into());
                };
                both_names[i] = is_recorded_part(path, originals[i], original_prints.get(i))?
                    && current_id(path)? == current_id(bak)?;
                if !both_names[i] {
                    return Err(conflict().into());
                }
            }
        }
        // The new version can have fewer parts.
        for (i, (orig, bak)) in j.pairs.iter().enumerate().skip(j.promoted_targets.len()) {
            both_names[i] = present[i]
                && regular_or_missing(orig)?
                && is_recorded_part(orig, originals[i], original_prints.get(i))?
                && current_id(orig)? == current_id(bak)?;
        }
    }
    if !kept_new && (j.pairs.is_empty() || present.iter().any(|v| *v)) {
        for (i, target) in j.promoted_targets.iter().enumerate() {
            if present.get(i).copied().unwrap_or(true)
                && !both_names.get(i).copied().unwrap_or(false)
                && regular_or_missing(target)?
            {
                fs::remove_file(target)?;
            }
        }
        for (i, (orig, bak)) in j.pairs.iter().enumerate().rev() {
            if !present[i] {
                continue;
            }
            // The second name stays. Removing it could take the last one, if a network server
            // still carries out the removal that the stopped program asked for.
            if !both_names[i] {
                crate::atomic::move_part(bak, orig)?;
            }
            restored += 1;
        }
    }
    if !kept_new {
        let is_restored = || {
            if is_outdated(&j)? {
                return Ok(false);
            }
            for (orig, _) in &j.pairs {
                if !regular_or_missing(orig)? {
                    return Ok(false);
                }
            }
            for target in j.promoted_targets.iter().skip(j.pairs.len()) {
                if regular_or_missing(target)? {
                    return Ok(false);
                }
            }
            Ok(true)
        };
        let remote = disk != crate::atomic::DiskKind::Local;
        settle(remote, is_restored, std::thread::sleep)?;
    }
    drop(file);
    fs::remove_file(journal_path)?;
    #[cfg(unix)]
    crate::atomic::sync_parent_dir(parent_or_dot(journal_path));
    // Keep the caller's spelling of the folder. Validation resolves it to an absolute path.
    let vault = j.promoted_targets[0]
        .file_name()
        .map(|name| parent_or_dot(journal_path).join(name))
        .filter(|path| path.is_file());
    Ok(SplitRecovery {
        restored,
        kept_new,
        vault,
    })
}

impl Write for SplitVolumeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.current_writer.is_none() || self.written_in_current >= self.part_size_bytes {
            self.close_current_part()?;
            self.open_next_part()?;
        }
        let remaining_in_part = self.part_size_bytes - self.written_in_current;
        let chunk = (buf.len() as u64).min(remaining_in_part) as usize;
        let writer = self
            .current_writer
            .as_mut()
            .ok_or_else(|| io::Error::other("split volume writer missing active part handle"))?;
        let n = writer.write(&buf[..chunk])?;
        self.written_in_current += n as u64;
        self.total_written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(writer) = self.current_writer.as_mut() {
            writer.flush()?;
        }
        Ok(())
    }
}

/// Stream a vault directly into `<base>.001`, `.002`, ... parts with full rollback on error.
pub(crate) fn write_split_vault<F>(
    base_target: &Path,
    part_size_bytes: u64,
    stealth: bool,
    exclusion: Option<Arc<OutputExclusion>>,
    write_fn: F,
) -> Result<Vec<PathBuf>, StorageError>
where
    F: FnOnce(&mut SplitVolumeWriter) -> Result<(), StorageError>,
{
    write_split_vault_replacing(
        base_target,
        None,
        part_size_bytes,
        stealth,
        exclusion,
        write_fn,
    )
}

/// Atomically write and promote split volume parts, removing any trailing obsolete old parts
/// after all new parts succeed.
pub(crate) fn write_split_vault_replacing<F>(
    base_target: &Path,
    lock: Option<VaultLock>,
    part_size_bytes: u64,
    stealth: bool,
    exclusion: Option<Arc<OutputExclusion>>,
    write_fn: F,
) -> Result<Vec<PathBuf>, StorageError>
where
    F: FnOnce(&mut SplitVolumeWriter) -> Result<(), StorageError>,
{
    let mut writer = SplitVolumeWriter::new(base_target, part_size_bytes, stealth, exclusion)?;
    let mut old_parts = Vec::new();
    if let Some(lock) = lock {
        for (i, stamp) in lock.stamps.iter().enumerate() {
            old_parts.push(lock.permission_source(i).to_owned());
            writer.originals.push(stamp.id);
        }
        writer.lock = Some(lock);
    }
    if let Err(err) = write_fn(&mut writer) {
        writer.cleanup_staged();
        return Err(err);
    }
    writer.run_hex = publication_id(base_target);
    writer.commit(&old_parts)
}

/// Split an existing single `.vault` file into `<name>.001`, `<name>.002`, ... parts atomically.
pub fn split_vault_file(
    src_vault: &Path,
    output_dir: Option<&Path>,
    part_size_bytes: u64,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<Vec<PathBuf>, StorageError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    if !src_vault.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "vault file not found: {}",
            src_vault.display()
        )));
    }
    if discover_split_parts(src_vault)?.is_some() {
        return Err(StorageError::InvalidPath(
            "input is already part of a split volume".into(),
        ));
    }
    if part_size_bytes < MIN_SPLIT_PART_SIZE {
        return Err(StorageError::InvalidPath(format!(
            "split part size must be at least {} bytes",
            MIN_SPLIT_PART_SIZE
        )));
    }
    let total_len = fs::metadata(src_vault)?.len();
    if total_len == 0 {
        return Err(StorageError::InvalidPath(
            "cannot split an empty file".into(),
        ));
    }
    let expected_parts = total_len.div_ceil(part_size_bytes);
    if expected_parts > MAX_SPLIT_PARTS as u64 {
        return Err(StorageError::LimitExceeded(format!(
            "split would create {expected_parts} parts (max {MAX_SPLIT_PARTS}); choose a larger part size"
        )));
    }

    let out_parent = match output_dir {
        Some(dir) => {
            if !dir.is_dir() {
                return Err(StorageError::InvalidPath(format!(
                    "output directory not found: {}",
                    dir.display()
                )));
            }
            dir
        }
        None => parent_or_dot(src_vault),
    };
    let file_name = src_vault
        .file_name()
        .ok_or_else(|| StorageError::InvalidPath("invalid source vault filename".into()))?;
    let base_target = unique_split_base(&out_parent.join(file_name));

    let parts = write_split_vault(&base_target, part_size_bytes, false, None, |writer| {
        let mut src = BufReader::with_capacity(IO_BUF_CAPACITY, File::open(src_vault)?);
        let mut buf = vec![0u8; IO_BUF_CAPACITY];
        let mut done = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(StorageError::Cancelled);
            }
            let n = src.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            done += n as u64;
            progress(done.min(total_len.saturating_sub(1)), total_len);
        }
        Ok(())
    })?;
    if !cancel.load(Ordering::Relaxed) {
        progress(total_len, total_len);
    }
    Ok(parts)
}

/// Join a contiguous multi-part split volume (passing any part, typically `.001`) into a single
/// vault file atomically. An existing output file is never replaced.
pub fn join_vault_parts(
    any_part_path: &Path,
    output_path: Option<&Path>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<(PathBuf, u64), StorageError> {
    join_vault_parts_with_overwrite(any_part_path, output_path, false, progress, cancel)
}

/// Like [`join_vault_parts`]. `overwrite` allows replacing the file named by `output_path`.
pub fn join_vault_parts_with_overwrite(
    any_part_path: &Path,
    output_path: Option<&Path>,
    overwrite: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<(PathBuf, u64), StorageError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    if !any_part_path.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "split part not found: {}",
            any_part_path.display()
        )));
    }
    let set = discover_split_parts(any_part_path)?.ok_or_else(|| {
        StorageError::InvalidPath(format!(
            "not a split vault volume: {}",
            any_part_path.display()
        ))
    })?;
    if set.total_len == 0 {
        return Err(StorageError::InvalidPath(
            "cannot join an empty split volume".into(),
        ));
    }

    // Names chosen here are unused, so only an explicit file path can ever be replaced.
    let (target, overwrite) = match output_path {
        Some(p) if p.is_dir() => {
            let name = set
                .base
                .file_name()
                .unwrap_or_else(|| OsStr::new("joined.vault"));
            (unique_path(&p.join(name)), false)
        }
        Some(p) => (p.to_path_buf(), overwrite),
        None => (unique_path(&set.base), false),
    };

    if path_conflicts_with_split_set(&target, &set) {
        return Err(StorageError::InvalidPath(
            "join output path cannot overwrite or extend the input split volume set".into(),
        ));
    }

    let total_len = set.total_len;
    let mut reader = SplitVolumeReader::new(set);
    let mut written = 0u64;

    crate::atomic::write_output(&target, overwrite, |writer| {
        let mut buf = vec![0u8; IO_BUF_CAPACITY];
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(StorageError::Cancelled);
            }
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
            written += n as u64;
            progress(written.min(total_len.saturating_sub(1)), total_len);
        }
        Ok(())
    })?;
    if !cancel.load(Ordering::Relaxed) {
        progress(total_len, total_len);
    }

    Ok((target, written))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    type UnlinkHook = Box<dyn FnOnce(&Path)>;
    #[cfg(windows)]
    thread_local! {
        pub(super) static BEFORE_UNLINK: std::cell::Cell<Option<UnlinkHook>> = const { std::cell::Cell::new(None) };
    }

    #[cfg(windows)]
    #[test]
    fn split_update_returns_working_recovery_words_with_locked_backup() {
        use rpm_core::{Auth, EncryptOptions, KdfParams};
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("rotate.vault");
        let src = dir.path().join("src");
        fs::write(&src, vec![1; 80000]).unwrap();
        let opts = EncryptOptions {
            kdf: KdfParams::fast_test(),
            compressed: false,
            recovery_key: Some(rpm_core::generate_recovery_entropy()),
            ..Default::default()
        };
        let (_, _, parts) = crate::encrypt_sources_v5_split(
            &[src],
            &base,
            MIN_SPLIT_PART_SIZE,
            b"pw",
            &opts,
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let add = dir.path().join("added");
        fs::write(&add, b"after").unwrap();
        let mut update = crate::VaultUpdateOptions::new(
            &parts[1],
            Auth::Password {
                password: b"pw",
                keyfile_hash: None,
            },
        );
        update.add_sources = std::slice::from_ref(&add);
        // Synchronize with the first unlink; polling the directory can miss the rename.
        let (tx, rx) = std::sync::mpsc::channel();
        BEFORE_UNLINK.set(Some(Box::new(move |bak| {
            let lock = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .open(bak)
                .unwrap();
            tx.send(lock).unwrap();
        })));
        let result = crate::update_vault_v5(update).unwrap();
        let _lock = rx.try_recv().unwrap();
        assert_eq!(leftover_split_backups(&base).unwrap().len(), 1);
        let key = rpm_core::mnemonic_to_entropy(result.recovery_phrase.as_ref().unwrap()).unwrap();
        let mut reader = open_vault_reader(&parts[0]).unwrap();
        let unlocked = rpm_core::unlock_seekable(&mut reader, Auth::RecoveryKey(&key)).unwrap();
        assert_eq!(unlocked.vault_info().vault_id, result.vault_id);
        assert!(rpm_core::unlock_seekable(
            &mut open_vault_reader(&parts[0]).unwrap(),
            Auth::RecoveryKey(opts.recovery_key.as_ref().unwrap())
        )
        .is_err());
    }

    #[test]
    fn backups_of_a_finished_replacement_do_not_block_the_next_one() {
        use rpm_core::{EncryptOptions, KdfParams};
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("test.vault");
        let src = dir.path().join("src");
        fs::write(&src, vec![1; 80000]).unwrap();
        let fast = KdfParams::fast_test();
        let (_, _, parts) = crate::encrypt_sources_v5_split(
            &[src],
            &base,
            MIN_SPLIT_PART_SIZE,
            b"pw",
            &EncryptOptions {
                kdf: fast,
                compressed: false,
                ..Default::default()
            },
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        assert!(parts.len() > 1);
        let rekey = |old: &[u8], new: &[u8]| {
            crate::rekey_vault_v5(&parts[0], old, new, None, None, Some(fast), None)
        };
        // The program ended, or another program blocked deletion, after the new parts were in place.
        let last = split_backup_path(&parts[1], &publication_id(&base), 2);
        // A replaced vault can have had more parts than the current one.
        let extra = split_part_path(&base, parts.len() + 1);
        let extra = split_backup_path(&extra, &publication_id(&base), parts.len() + 1);
        for path in [&last, &extra] {
            fs::write(path, b"old encrypted part").unwrap();
        }
        rekey(b"pw", b"next").unwrap();
        assert!(!has_temp_or_bak(dir.path()));

        // Anything else under that name is not ours to delete.
        fs::create_dir(&last).unwrap();
        let before: Vec<_> = parts.iter().map(|p| fs::read(p).unwrap()).collect();
        rekey(b"next", b"third").unwrap_err();
        assert!(last.is_dir() && !publication_path(&base).exists());
        assert!(parts
            .iter()
            .zip(before)
            .all(|(p, b)| fs::read(p).unwrap() == b));
    }

    #[test]
    fn share_targets_reject_nested_files_in_both_orders() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("out.vault");
        let first = dir.path().join("share");
        let child = first.join("child.html");
        let sibling = first.join("second.html");
        let check = |a: &Path, b: &Path| check_share_targets([a, b], &vault, false, &[], &[]);
        assert!(check(&first, &child).is_err());
        assert!(check(&child, &first).is_err());
        assert!(check(&child, &sibling).is_ok());
        #[cfg(windows)]
        assert!(check(&child, &dir.path().join("SHARE")).is_err());
    }

    #[test]
    fn share_targets_reject_existing_vault_and_split_directories() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("out.vault");
        for folder in [&vault, &split_part_path(&vault, 1)] {
            fs::create_dir(folder).unwrap();
            let card = folder.join("share-01.html");
            assert!(check_share_targets([card.as_path()], &vault, true, &[], &[]).is_err());
        }
    }

    #[test]
    fn share_targets_reject_reverse_containment() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("out.vault");
        let target = dir.path().join("share");
        let nested = target.join("nested").join("file");
        let paths = [target.as_path()];
        assert!(check_share_targets(paths, &nested, false, &[], &[]).is_err());
        assert!(check_share_targets(paths, &vault, false, &[&nested], &[]).is_err());
        assert!(check_share_targets(paths, &vault, false, &[], &[nested]).is_err());
    }

    fn has_temp_or_bak(dir: &Path) -> bool {
        fs::read_dir(dir).unwrap().any(|entry| {
            let name = entry.unwrap().file_name().to_string_lossy().into_owned();
            name.starts_with(".rpm_tmp_")
                || name.starts_with(".rpm_bak_")
                || name.contains(".rpm_bak_")
                || name.starts_with(".rpm_split_journal_")
                || name.ends_with(".part")
        })
    }

    #[test]
    fn commit_step_b_c_d_fault_injection_rollback_and_error_propagation() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("fault.vault");
        let p1 = split_part_path(&base, 1);
        let p2 = split_part_path(&base, 2);
        let p3 = split_part_path(&base, 3);

        // 1) Step C failure during a FRESH split (part 1 promoted, part 2 rename fails)
        //    MUST delete already-promoted `.001` and all staged files.
        let mut w_fresh = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w_fresh
            .write_all(&vec![0xAA; (MIN_SPLIT_PART_SIZE as usize) + 128])
            .unwrap();
        let mut rename_calls = 0usize;
        let err = w_fresh
            .commit_with_ops(
                &[],
                |from, to| {
                    rename_calls += 1;
                    if rename_calls == 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "injected Step C part 2 failure",
                        ));
                    }
                    fs::rename(from, to)
                },
                |p| fs::remove_file(p),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::Io(_)));
        assert!(!p1.exists(), "fresh Step C rollback must remove .001");
        assert!(!p2.exists());
        assert!(!has_temp_or_bak(dir.path()));

        // Seed an existing 3-part volume on disk for overwrite fault injection.
        fs::write(&p1, b"OLD_PART_1").unwrap();
        fs::write(&p2, b"OLD_PART_2").unwrap();
        fs::write(&p3, b"OLD_PART_3").unwrap();
        let old_parts = vec![p1.clone(), p2.clone(), p3.clone()];

        // 2) Step B failure on backup #2 (after backup #1 moved `.001` aside)
        //    MUST restore `.001` and leave all 3 original parts intact.
        let mut w_b = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w_b.write_all(&vec![0xBB; (MIN_SPLIT_PART_SIZE as usize) + 64])
            .unwrap();
        let mut step_b_calls = 0usize;
        let err = w_b
            .commit_with_ops(
                &old_parts,
                |from, to| {
                    step_b_calls += 1;
                    if step_b_calls == 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "injected Step B lock on .002",
                        ));
                    }
                    fs::rename(from, to)
                },
                |p| fs::remove_file(p),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::Io(_)));
        assert_eq!(fs::read(&p1).unwrap(), b"OLD_PART_1");
        assert_eq!(fs::read(&p2).unwrap(), b"OLD_PART_2");
        assert_eq!(fs::read(&p3).unwrap(), b"OLD_PART_3");
        assert!(!has_temp_or_bak(dir.path()));

        // 3) Step C failure on promotion #2 (after all 3 old parts backed up and new `.001` promoted)
        //    MUST delete new `.001` and restore all 3 old parts from backups.
        let mut w_c = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w_c.write_all(&vec![0xCC; (MIN_SPLIT_PART_SIZE as usize) + 64])
            .unwrap();
        let mut step_c_calls = 0usize;
        let err = w_c
            .commit_with_ops(
                &old_parts,
                |from, to| {
                    step_c_calls += 1;
                    // Calls 1..=3 are Step B backups; call 4 promotes new .001; call 5 fails on new .002.
                    if step_c_calls == 5 {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "injected Step C promote failure on .002",
                        ));
                    }
                    fs::rename(from, to)
                },
                |p| fs::remove_file(p),
            )
            .unwrap_err();
        assert!(matches!(err, StorageError::Io(_)));
        assert_eq!(fs::read(&p1).unwrap(), b"OLD_PART_1");
        assert_eq!(fs::read(&p2).unwrap(), b"OLD_PART_2");
        assert_eq!(fs::read(&p3).unwrap(), b"OLD_PART_3");
        assert!(!has_temp_or_bak(dir.path()));

        // 4) A locked backup cannot invalidate an already published set.
        let mut w_d = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        let new_bytes = vec![0xDD; (MIN_SPLIT_PART_SIZE as usize) + 64];
        w_d.write_all(&new_bytes).unwrap();
        let skipped_bak = split_backup_path(&p1, &w_d.run_hex, 1);
        let mut attempts = 0;
        let mut waits = Vec::new();
        let finals = w_d
            .commit_with_wait(
                &old_parts,
                |from, to| fs::rename(from, to),
                |bak| {
                    if bak == skipped_bak {
                        attempts += 1;
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "injected Step D remove failure",
                        ));
                    }
                    fs::remove_file(bak)
                },
                |delay| waits.push(delay),
            )
            .unwrap();
        assert_eq!(finals, old_parts[..2]);
        assert_eq!(attempts, 10);
        assert_eq!(waits.len(), 9);
        assert_eq!(
            [fs::read(&p1).unwrap(), fs::read(&p2).unwrap()].concat(),
            new_bytes
        );
        assert!(!p3.exists());
        assert_eq!(
            leftover_split_backups(&p2).unwrap(),
            std::slice::from_ref(&skipped_bak)
        );
        assert_eq!(fs::read(&skipped_bak).unwrap(), b"OLD_PART_1");
        // Clean up the single intentionally retained backup and verify no others leaked.
        fs::remove_file(skipped_bak).unwrap();
        assert!(!has_temp_or_bak(dir.path()));
    }

    #[test]
    fn split_cleanup_shares_retry_budget_and_retries_only_failures() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("locks.vault");
        let parts: Vec<_> = (1..=4).map(|n| split_part_path(&base, n)).collect();
        for p in &parts {
            fs::write(p, b"old").unwrap();
        }
        let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w.write_all(b"new").unwrap();
        let backups: Vec<_> = parts
            .iter()
            .enumerate()
            .map(|(i, p)| split_backup_path(p, &w.run_hex, i + 1))
            .collect();
        let mut tries = [0; 4];
        let mut waits = Vec::new();
        w.commit_with_wait(
            &parts,
            crate::atomic::rename_noreplace,
            |path| {
                if let Some(i) = backups.iter().position(|b| b == path) {
                    tries[i] += 1;
                    if i < 2 || (i == 2 && tries[i] == 1) {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
                fs::remove_file(path)
            },
            |delay| waits.push(delay),
        )
        .unwrap();
        assert_eq!(tries, [10, 10, 2, 1]);
        assert_eq!(waits.len(), 9);
        assert!(waits.iter().sum::<std::time::Duration>() <= std::time::Duration::from_secs(1));
        assert_eq!(leftover_split_backups(&base).unwrap(), backups[..2]);
    }

    #[test]
    fn split_journal_unlink_retries_then_rolls_back_even_when_still_locked() {
        for failures in [0, 1, 10, usize::MAX] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().join("journal.vault");
            let p = split_part_path(&base, 1);
            fs::write(&p, b"old").unwrap();
            let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
            w.run_hex = publication_id(&base);
            let jp = publication_path(&base);
            w.write_all(&vec![42; MIN_SPLIT_PART_SIZE as usize + 1])
                .unwrap();
            let mut calls = 0;
            let mut waits = 0;
            let result = w.commit_with_wait(
                std::slice::from_ref(&p),
                crate::atomic::rename_noreplace,
                |path| {
                    if path == jp {
                        calls += 1;
                        if failures == 0 && calls == 1 {
                            // The journal disappeared just before unlink.
                            fs::remove_file(path)?;
                        }
                        if calls <= failures {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                    }
                    fs::remove_file(path)
                },
                |_| waits += 1,
            );
            if failures <= 1 {
                assert_eq!(result.unwrap().len(), 2);
                assert_eq!((calls, waits), (failures + 1, failures));
            } else {
                let err = result.unwrap_err();
                assert_eq!((calls, waits), (11, 9));
                assert_eq!(fs::read(&p).unwrap(), b"old");
                assert!(!split_part_path(&base, 2).exists());
                assert_eq!(jp.exists(), failures == usize::MAX);
                if jp.exists() {
                    assert!(err.to_string().contains(".rpm_split_journal_"));
                    assert_eq!(recover_split_journal(&jp).unwrap(), 0);
                    assert_eq!(fs::read(&p).unwrap(), b"old");
                }
            }
            assert!(!has_temp_or_bak(dir.path()));
        }
    }

    #[test]
    fn recovery_finds_the_journal_from_every_path_and_waits_for_a_live_publication() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("live.vault");
        let part = split_part_path(&base, 1);
        fs::write(&part, b"old").unwrap();
        assert_eq!(find_split_journal(&part), None);
        let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w.run_hex = publication_id(&base);
        w.write_all(b"new").unwrap();
        let journal = publication_path(&base);
        let backup = split_backup_path(&part, &w.run_hex, 1);
        let mut checked = false;
        w.commit_with_ops(
            std::slice::from_ref(&part),
            |from, to| {
                crate::atomic::rename_noreplace(from, to)?;
                if to == backup {
                    // Part 1 is moved aside: the state a killed process leaves behind.
                    for path in [&base, &part, &split_part_path(&base, 7), &backup, &journal] {
                        assert_eq!(find_split_journal(path).as_ref(), Some(&journal));
                    }
                    let err = recover_split_journal(&journal).unwrap_err();
                    assert!(err.to_string().contains("being modified"), "{err}");
                    let err = discover_split_parts(&part).unwrap_err();
                    assert!(err.to_string().contains("split-recover"), "{err}");
                    checked = true;
                }
                Ok(())
            },
            |path| fs::remove_file(path),
        )
        .unwrap();
        assert!(checked);
        assert_eq!(fs::read(&part).unwrap(), b"new");
        assert_eq!(find_split_journal(&part), None);
        assert_eq!(
            recover_split_volume(&journal).unwrap(),
            SplitRecovery::default()
        );
    }

    #[test]
    fn leftover_split_backups_match_only_canonical_regular_siblings() {
        let d = tempfile::tempdir().unwrap();
        let base = d.path().join("a.vault");
        let id = "deadbeef0001";
        let bak = |n| split_backup_path(&split_part_path(&base, n), id, n);
        for p in [
            bak(1000),
            bak(2),
            split_backup_path(&d.path().join("aa.vault.002"), id, 2),
        ] {
            fs::write(p, b"old").unwrap();
        }
        for name in [
            "a.vault.001.rpm_bak_deadbeef0001.002.part",
            "a.vault.001.rpm_bak_deadbeef0001.0001.part",
            "a.vault.000.rpm_bak_deadbeef0001.000.part",
            "a.vault.001.rpm_bak_deadbeef000x.001.part",
            "a.vault.001.rpm_bak_deadbeef000.001.part",
            "a.vault.001.rpm_bak_deadbeef0001.001.part.tmp",
            "a.vault.10000.rpm_bak_deadbeef0001.10000.part",
        ] {
            fs::write(d.path().join(name), b"foreign").unwrap();
        }
        fs::create_dir(bak(3)).unwrap();
        let other = d.path().join("other");
        fs::write(&other, b"other").unwrap();
        fs::hard_link(other, bak(5)).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(bak(2), bak(4)).unwrap();
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_file(bak(2), bak(4)) {
            assert_eq!(e.raw_os_error(), Some(1314));
        }
        for p in [&base, &split_part_path(&base, 7)] {
            assert_eq!(leftover_split_backups(p).unwrap(), [bak(2), bak(1000)]);
        }
        #[cfg(windows)]
        assert_eq!(
            leftover_split_backups(&d.path().join("A.VAULT.001")).unwrap(),
            [bak(2), bak(1000)]
        );
        for jp in [
            publication_path(&base),
            d.path().join(format!(".rpm_split_journal_{id}.json")),
        ] {
            fs::write(&jp, b"pending").unwrap();
            assert!(leftover_split_backups(&base).unwrap().is_empty());
            fs::remove_file(jp).unwrap();
        }
        assert_eq!(fs::read(bak(2)).unwrap(), b"old");
        let stem = "ş".repeat(110);
        let long = d.path().join(format!("{stem}a.vault"));
        let foreign = d.path().join(format!("{stem}b.vault"));
        let retained = split_backup_path(&split_part_path(&long, 1), &publication_id(&long), 1);
        fs::write(&retained, b"old").unwrap();
        assert_eq!(leftover_split_backups(&long).unwrap(), [retained]);
        assert!(leftover_split_backups(&foreign).unwrap().is_empty());
    }

    #[cfg(windows)]
    #[test]
    fn windows_os_name_key_matches_ntfs_reflexive_case_pairs() {
        assert_eq!(
            os_name_key(OsStr::new("ŞifreÖzelÜÇĞ.vault")),
            os_name_key(OsStr::new("şifreözelüçğ.vault"))
        );
        // NTFS keeps İ/i, I/ı, K/k, Å/å, ς/Σ as distinct entries.
        assert_ne!(os_name_key(OsStr::new("İ")), os_name_key(OsStr::new("i")));
        assert_ne!(os_name_key(OsStr::new("I")), os_name_key(OsStr::new("ı")));
        assert_ne!(
            os_name_key(OsStr::new("\u{212A}")),
            os_name_key(OsStr::new("k"))
        );
        assert_ne!(
            os_name_key(OsStr::new("\u{212B}")),
            os_name_key(OsStr::new("å"))
        );
        assert_ne!(
            os_name_key(OsStr::new("\u{03C2}")),
            os_name_key(OsStr::new("\u{03A3}"))
        );
        assert_eq!(
            os_name_key(OsStr::new("\u{03C3}")),
            os_name_key(OsStr::new("\u{03A3}"))
        );
    }

    #[test]
    fn split_backup_naming_preserves_original_stem_and_recover_split_journal_restores_interrupted_commit(
    ) {
        let dir = tempfile::tempdir().unwrap();

        // 1. Backup naming keeps original filename and stays <= 240 bytes even for very long UTF-8 names.
        let orig = dir.path().join("archive.vault.001");
        let bak = split_backup_path(&orig, "a1b2c3d4e5f6", 1);
        let bak_name = bak.file_name().unwrap().to_string_lossy();
        assert!(
            bak_name.starts_with("archive.vault.001.rpm_bak_a1b2c3d4e5f6.001.part"),
            "unexpected backup name: {bak_name}"
        );

        let long_utf8 = format!("{}.vault.001", "ş".repeat(150));
        let long_bak = split_backup_path(&dir.path().join(long_utf8), "a1b2c3d4e5f6", 2);
        let long_name = long_bak.file_name().unwrap().to_string_lossy();
        assert!(long_name.len() <= 240);
        assert!(long_name.ends_with(".rpm_bak_a1b2c3d4e5f6.002.part"));

        // 2. Simulated power-loss crash mid Step C:
        //    - Original .001 and .002 were backed up;
        //    - New .001 was already promoted over orig .001, and brand-new .003 was promoted;
        //    - Process crashed before promoting .002 or removing journal.
        let p1 = dir.path().join("vol.vault.001");
        let p2 = dir.path().join("vol.vault.002");
        let p3 = dir.path().join("vol.vault.003");
        let b1 = split_backup_path(&p1, "deadbeef0001", 1);
        let b2 = split_backup_path(&p2, "deadbeef0001", 2);
        fs::write(&b1, b"ORIGINAL_PART_1").unwrap();
        fs::write(&b2, b"ORIGINAL_PART_2").unwrap();
        fs::write(&p1, b"PARTIAL_NEW_1").unwrap();
        fs::write(&p3, b"PARTIAL_NEW_3").unwrap();

        let journal_path = dir.path().join(".rpm_split_journal_deadbeef0001.json");
        let journal = SplitCommitJournal {
            pairs: vec![(p1.clone(), b1.clone()), (p2.clone(), b2.clone())],
            promoted_targets: vec![p1.clone(), p2.clone(), p3.clone()],
        };
        fs::write(&journal_path, serde_json::to_vec(&journal).unwrap()).unwrap();

        let restored = recover_split_journal(&journal_path).unwrap();
        assert_eq!(restored, 2);
        assert_eq!(fs::read(&p1).unwrap(), b"ORIGINAL_PART_1");
        assert_eq!(fs::read(&p2).unwrap(), b"ORIGINAL_PART_2");
        assert!(!p3.exists(), "stray newly promoted part 3 must be removed");
        assert!(!b1.exists() && !b2.exists());
        assert!(!journal_path.exists());
    }
}

#[cfg(test)]
mod journal_guards {
    use super::*;
    #[test]
    fn reject_outside_before_touching_any_part() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("inside");
        fs::create_dir(&root).unwrap();
        let id = "123456789abc";
        let jp = root.join(format!(".rpm_split_journal_{id}.json"));
        let orig = root.join("x.vault.001");
        let bak = split_backup_path(&orig, id, 1);
        let outside = dir.path().join("x.vault.002");
        fs::write(&outside, b"keep").unwrap();
        fs::write(&orig, b"new").unwrap();
        fs::write(&bak, b"old").unwrap();
        for target in [
            &outside,
            &root.join("../x.vault.002"),
            &root.join("unrelated.002"),
            &root.join("x.vault.005"),
        ] {
            let journal = SplitCommitJournal {
                pairs: vec![(orig.clone(), bak.clone())],
                promoted_targets: vec![orig.clone(), target.to_owned()],
            };
            fs::write(&jp, serde_json::to_vec(&journal).unwrap()).unwrap();
            assert!(recover_split_journal(&jp).is_err());
            assert_eq!(fs::read(&outside).unwrap(), b"keep");
            assert_eq!(fs::read(&orig).unwrap(), b"new");
            assert_eq!(fs::read(&bak).unwrap(), b"old");
        }
        let name = PathBuf::from("x.vault.001");
        let journal = SplitCommitJournal {
            pairs: vec![(name.clone(), split_backup_path(&name, id, 1))],
            promoted_targets: vec![name],
        };
        fs::write(&jp, serde_json::to_vec(&journal).unwrap()).unwrap();
        assert_eq!(recover_split_journal(&jp).unwrap(), 1);
        assert_eq!(fs::read(orig).unwrap(), b"old");
        assert_eq!(recover_split_journal(&jp).unwrap(), 0);
    }

    /// FAT32 and network drives can give a renamed file a new identity.
    fn rename_with_new_id(from: &Path, to: &Path) -> io::Result<()> {
        fs::copy(from, to)?;
        fs::remove_file(from)
    }

    #[test]
    fn rollback_and_recovery_work_when_file_identities_change() {
        // Fail at every rename. The second value also stops the rollback, like a lost disk.
        for fail_at in 1..=5 {
            for rollback_fails in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let base = dir.path().join("a.vault");
                let parts = [split_part_path(&base, 1), split_part_path(&base, 2)];
                for (p, data) in parts.iter().zip([b"old1", b"old2"]) {
                    fs::write(p, data).unwrap();
                }
                let mut w =
                    SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
                w.run_hex = publication_id(&base);
                w.write_all(&vec![22; 2 * MIN_SPLIT_PART_SIZE as usize + 5])
                    .unwrap();
                let mut n = 0;
                w.commit_with_ops(
                    &parts,
                    |a, b| {
                        n += 1;
                        if n == fail_at || (rollback_fails && n > fail_at) {
                            Err(io::ErrorKind::PermissionDenied.into())
                        } else {
                            rename_with_new_id(a, b)
                        }
                    },
                    |p| {
                        if rollback_fails {
                            Err(io::ErrorKind::PermissionDenied.into())
                        } else {
                            fs::remove_file(p)
                        }
                    },
                )
                .unwrap_err();
                // Connecting the disk again changes every identity.
                let again = tempfile::tempdir().unwrap();
                for entry in fs::read_dir(dir.path()).unwrap() {
                    let entry = entry.unwrap();
                    fs::copy(entry.path(), again.path().join(entry.file_name())).unwrap();
                }
                let base = again.path().join("a.vault");
                let journal = publication_path(&base);
                assert_eq!(journal.exists(), rollback_fails, "{fail_at}");
                recover_split_journal(&journal).unwrap();
                let read = |n| fs::read(split_part_path(&base, n));
                assert_eq!(read(1).unwrap(), b"old1", "{fail_at} {rollback_fails}");
                assert_eq!(read(2).unwrap(), b"old2", "{fail_at} {rollback_fails}");
                assert!(read(3).is_err() && !journal.exists());
            }
        }
    }

    #[test]
    fn recovery_never_deletes_a_different_file_with_a_changed_identity() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("a.vault");
        let part = split_part_path(&base, 1);
        fs::write(&part, b"old").unwrap();
        let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w.run_hex = publication_id(&base);
        w.write_all(b"new").unwrap();
        w.commit_with_ops(
            std::slice::from_ref(&part),
            |a, b| fs::rename(a, b),
            |_| Err(io::ErrorKind::PermissionDenied.into()),
        )
        .unwrap_err();
        let journal = publication_path(&base);
        // Written in place, the other file even has the recorded identity. The same happens when
        // the system reuses the number of a deleted file.
        for in_place in [true, false] {
            if !in_place {
                fs::remove_file(&part).unwrap();
            }
            fs::write(&part, b"foreign").unwrap();
            recover_split_journal(&journal).unwrap_err();
            assert_eq!(fs::read(&part).unwrap(), b"foreign");
            assert!(journal.exists());
        }
    }

    #[test]
    fn a_complete_new_version_is_kept_and_nothing_is_deleted() {
        for old in [0, 1, 3] {
            for (reconnected, missing) in [(false, None), (true, None), (false, Some(2))] {
                let dir = tempfile::tempdir().unwrap();
                let base = dir.path().join("a.vault");
                let parts: Vec<_> = (1..=old).map(|n| split_part_path(&base, n)).collect();
                for (n, p) in parts.iter().enumerate() {
                    fs::write(p, format!("old{n}")).unwrap();
                }
                let mut w =
                    SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
                w.run_hex = publication_id(&base);
                let data = vec![7; MIN_SPLIT_PART_SIZE as usize + 5];
                w.write_all(&data).unwrap();
                // The program ends when only the journal is left to remove.
                w.commit_with_ops(
                    &parts,
                    |a, b| fs::rename(a, b),
                    |_| Err(io::ErrorKind::PermissionDenied.into()),
                )
                .unwrap_err();
                let other = tempfile::tempdir().unwrap();
                let base = if reconnected {
                    for entry in fs::read_dir(dir.path()).unwrap() {
                        let entry = entry.unwrap();
                        fs::copy(entry.path(), other.path().join(entry.file_name())).unwrap();
                    }
                    other.path().join("a.vault")
                } else {
                    base
                };
                if let Some(n) = missing {
                    fs::remove_file(split_part_path(&base, n)).unwrap();
                }
                let journal = publication_path(&base);
                let first = split_part_path(&base, 1);
                let done = recover_split_volume(&journal).unwrap();
                assert!(!journal.exists());
                let names = |text: &str| {
                    let entries = fs::read_dir(base.parent().unwrap()).unwrap();
                    entries
                        .filter(|e| {
                            let name = e.as_ref().unwrap().file_name();
                            name.to_string_lossy().contains(text)
                        })
                        .count()
                };
                if missing.is_some() {
                    // The new version is not complete, so the previous one comes back.
                    let vault = (old > 0).then_some(first);
                    let restored = old;
                    let expected = SplitRecovery {
                        restored,
                        kept_new: false,
                        vault,
                    };
                    assert_eq!(done, expected);
                    assert_eq!((names("a.vault"), names(".rpm_bak_")), (old, 0));
                    continue;
                }
                let expected = SplitRecovery {
                    restored: 0,
                    kept_new: true,
                    vault: Some(first.clone()),
                };
                assert_eq!(done, expected, "{old} {reconnected}");
                let set = discover_split_parts(&first).unwrap().unwrap();
                let mut now = Vec::new();
                SplitVolumeReader::new(set).read_to_end(&mut now).unwrap();
                assert!(now == data, "{old} {reconnected}");
                assert_eq!(names(".rpm_bak_"), old);
                assert_eq!(leftover_split_backups(&first).unwrap().len(), old);

                // The next replacement works and cleans up.
                let parts = [split_part_path(&base, 1), split_part_path(&base, 2)];
                let mut w =
                    SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
                w.run_hex = publication_id(&base);
                w.write_all(b"next").unwrap();
                w.commit(&parts).unwrap();
                assert_eq!(fs::read(&first).unwrap(), b"next");
                assert_eq!(fs::read_dir(base.parent().unwrap()).unwrap().count(), 1);
            }
        }
    }

    /// Older versions moved a part on disks like NFS by adding the new name and removing the old
    /// one. A program that ended in between left both names of one file.
    #[test]
    fn a_part_that_was_left_under_both_names_is_recovered() {
        for restoring in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().join("a.vault");
            let parts: Vec<_> = (1..=3).map(|n| split_part_path(&base, n)).collect();
            for (n, p) in parts.iter().enumerate() {
                fs::write(p, format!("old{n}")).unwrap();
            }
            let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
            w.run_hex = publication_id(&base);
            let id = w.run_hex.clone();
            w.write_all(b"new").unwrap();
            let mut moves = 0;
            w.commit_with_ops(
                &parts,
                |a, b| {
                    moves += 1;
                    match moves {
                        1 => fs::rename(a, b),
                        2 => fs::hard_link(a, b).and(Err(io::ErrorKind::Other.into())),
                        _ => Err(io::ErrorKind::Other.into()),
                    }
                },
                |p| fs::remove_file(p),
            )
            .unwrap_err();
            if restoring {
                // An earlier recovery ended in the same way while it moved the first part back.
                fs::hard_link(split_backup_path(&parts[0], &id, 1), &parts[0]).unwrap();
            }
            assert!(parts[1].exists() && split_backup_path(&parts[1], &id, 2).exists());
            let done = recover_split_volume(&publication_path(&base)).unwrap();
            assert_eq!((done.restored, done.kept_new), (2, false));
            for (n, p) in parts.iter().enumerate() {
                assert_eq!(fs::read(p).unwrap(), format!("old{n}").as_bytes());
            }
            // The other name of such a part is kept until the next change of the vault.
            let files = || fs::read_dir(dir.path()).unwrap().count();
            assert_eq!(files(), if restoring { 5 } else { 4 });
            let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
            w.run_hex = id;
            w.write_all(b"next").unwrap();
            w.commit(&parts).unwrap();
            assert_eq!(fs::read(&parts[0]).unwrap(), b"next");
            assert_eq!(files(), 1);
        }
    }

    #[test]
    fn names_are_compared_with_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name);
        let j = SplitCommitJournal {
            pairs: vec![(path("a.vault.001"), path("bak"))],
            promoted_targets: vec![path("a.vault.001"), path("a.vault.002")],
        };
        let outdated = |dir: &Path| {
            let found = outdated_names(dir, j.paths()).unwrap();
            let name = |p: &Path| p.file_name().unwrap().to_string_lossy().into_owned();
            found
                .iter()
                .map(|(p, shown)| (name(p), *shown))
                .collect::<Vec<_>>()
        };
        assert_eq!(outdated(dir.path()), []);
        fs::write(path("bak"), b"x").unwrap();
        assert_eq!(outdated(dir.path()), []);
        // Another folder stands for a client that lists something else than it finds.
        let other = tempfile::tempdir().unwrap();
        fs::write(other.path().join("a.vault.002"), b"x").unwrap();
        assert_eq!(
            outdated(other.path()),
            [
                ("bak".to_string(), true),
                ("a.vault.002".to_string(), false)
            ]
        );
        // Correcting a name that was right after all changes nothing.
        crate::atomic::forget_outdated_name(&path("bak"), true);
        crate::atomic::forget_outdated_name(&path("bak"), false);
        crate::atomic::forget_outdated_name(&path("a.vault.002"), false);
        crate::atomic::forget_outdated_name(&path("a.vault.002"), true);
        assert_eq!(fs::read(path("bak")).unwrap(), b"x");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_late_rename_on_a_network_drive_is_noticed_before_the_journal_is_removed() {
        for (remote, late, waits, ok) in [
            (false, None, 0, true),
            (false, Some(0), 0, false),
            (true, None, 30, true),
            (true, Some(12), 12, false),
        ] {
            let (mut looks, mut waited) = (0, 0);
            let result = settle(
                remote,
                || {
                    looks += 1;
                    Ok(late != Some(looks - 1))
                },
                |_| waited += 1,
            );
            assert_eq!((result.is_ok(), waited), (ok, waits));
        }
    }

    #[test]
    fn a_part_that_is_gone_is_named_and_nothing_changes() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("a.vault");
        let parts: Vec<_> = (1..=2).map(|n| split_part_path(&base, n)).collect();
        for p in &parts {
            fs::write(p, b"old").unwrap();
        }
        let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w.run_hex = publication_id(&base);
        let id = w.run_hex.clone();
        w.write_all(b"new").unwrap();
        let mut moves = 0;
        w.commit_with_ops(
            &parts,
            |a, b| {
                moves += 1;
                match moves {
                    1 | 2 => fs::rename(a, b),
                    _ => Err(io::ErrorKind::Other.into()),
                }
            },
            |p| fs::remove_file(p),
        )
        .unwrap_err();
        fs::remove_file(split_backup_path(&parts[1], &id, 2)).unwrap();
        let journal = publication_path(&base);
        // Not found is retried, because a network drive may only show an outdated folder.
        match recover_split_volume(&journal).unwrap_err() {
            StorageError::Io(err) => {
                assert_eq!(err.kind(), io::ErrorKind::NotFound);
                assert!(err.to_string().contains("a.vault.002"), "{err}");
            }
            other => panic!("{other}"),
        }
        assert!(journal.exists() && split_backup_path(&parts[0], &id, 1).exists());
    }

    #[test]
    fn a_previous_part_behind_the_new_ones_means_the_new_version_is_not_complete() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().join("a.vault");
        let parts = [split_part_path(&base, 1), split_part_path(&base, 2)];
        for p in &parts {
            fs::write(p, b"old").unwrap();
        }
        let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
        w.run_hex = publication_id(&base);
        w.write_all(b"new").unwrap();
        let id = w.run_hex.clone();
        w.commit_with_ops(
            &parts,
            |a, b| fs::rename(a, b),
            |_| Err(io::ErrorKind::PermissionDenied.into()),
        )
        .unwrap_err();
        fs::rename(split_backup_path(&parts[1], &id, 2), &parts[1]).unwrap();
        let done = recover_split_volume(&publication_path(&base)).unwrap();
        assert_eq!((done.restored, done.kept_new), (1, false));
        for p in &parts {
            assert_eq!(fs::read(p).unwrap(), b"old");
        }
    }

    #[test]
    fn failed_rollback_keeps_journal_for_retry() {
        for attempts in [[2, 3], [4, 5]] {
            let dir = tempfile::tempdir().unwrap();
            let base = dir.path().join("a.vault");
            let parts = [split_part_path(&base, 1), split_part_path(&base, 2)];
            for p in &parts {
                fs::write(p, b"old").unwrap();
            }
            let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
            let jp = dir
                .path()
                .join(format!(".rpm_split_journal_{}.json", w.run_hex));
            w.write_all(&vec![22; MIN_SPLIT_PART_SIZE as usize + 5])
                .unwrap();
            let mut n = 0;
            let err = w
                .commit_with_ops(
                    &parts,
                    |a, b| {
                        n += 1;
                        if attempts.contains(&n) {
                            Err(io::ErrorKind::PermissionDenied.into())
                        } else {
                            fs::rename(a, b)
                        }
                    },
                    |p| fs::remove_file(p),
                )
                .unwrap_err();
            assert!(jp.is_file(), "{err}");
            assert!(err.to_string().contains(".rpm_split_journal_"));
            assert!(recover_split_journal(&jp).unwrap() > 0);
            for p in parts {
                assert_eq!(fs::read(p).unwrap(), b"old")
            }
            assert_eq!(recover_split_journal(&jp).unwrap(), 0);
        }
    }
}

#[test]
fn concurrent_creation_collision_during_second_promotion() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("partial.vault");
    let mut w = SplitVolumeWriter::new(&base, MIN_SPLIT_PART_SIZE, false, None).unwrap();
    w.write_all(&vec![1; MIN_SPLIT_PART_SIZE as usize + 1])
        .unwrap();
    let p1 = split_part_path(&base, 1);
    let p2 = split_part_path(&base, 2);
    let result = w.commit_with_ops(
        &[],
        |a, b| {
            if b == p2 {
                fs::write(&p2, b"competitor")?
            }
            crate::atomic::rename_noreplace(a, b)
        },
        |p| fs::remove_file(p),
    );
    assert!(result.is_err());
    assert!(!p1.exists());
    assert_eq!(fs::read(&p2).unwrap(), b"competitor");
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 1);
    for stealth in [false, true] {
        let err = write_split_vault(&base, MIN_SPLIT_PART_SIZE, stealth, None, |w| {
            w.write_all(b"data")?;
            Err(StorageError::Cancelled)
        })
        .unwrap_err();
        assert!(matches!(err, StorageError::Cancelled));
        assert!(!p1.exists());
        assert_eq!(fs::read(&p2).unwrap(), b"competitor");
    }
}

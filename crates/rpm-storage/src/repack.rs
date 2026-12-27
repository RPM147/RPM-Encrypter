//! Rebuild a v5 vault from authenticated tar members and local additions.
//! Only ciphertext reaches the publication sink.
#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{
    AtomicBool,
    Ordering::{Relaxed, Release},
};
use std::sync::Arc;
use std::thread;

use rpm_core::{
    Auth, CryptoError, EncryptOptions, EncryptVerificationMaterial, FileManifestEntry, KdfParams,
    SecretKey, UnlockedVault, VaultInfo, VaultMetadata, STEALTH_KDF_PARAMS,
};
use sha2::{Digest, Sha256};
use tar::{EntryType, Header};
use zeroize::Zeroizing;

use crate::packager::{
    append_sources_filtered, check_creatable, sanitize_archive_path, utc_now_rfc3339,
    visit_tar_entries, with_tar_builder, with_tar_reader, OutputExclusion,
};
use crate::pipe::bounded_pipe;
use crate::split::{path_conflicts_with_split_set, paths_refer_to_same_target, write_split_vault};
use crate::sync::Scan;
pub use crate::sync::{SyncPlan, SyncSource};
use crate::{
    collect_manifest_with_filter, discover_split_parts, open_vault_reader, path_is_within_dir,
    validate_split_bounds, ArchiveSelector, FrozenPathFilter, PackedWipePlan, PathFilterConfig,
    SplitVolumeSet, StorageError, UnpackLimits, VaultReader,
};

type Result<T> = std::result::Result<T, StorageError>;

pub enum UpdateRecoveryMode {
    /// Rotate an existing slot on password unlock. Recovery unlock retains its key.
    GenerateFresh,
    /// Install this caller-generated key, even when the source had no recovery slot.
    UseExplicitFresh(SecretKey),
    /// Verify this key against the source before reusing it.
    ReuseProvided(SecretKey),
}

pub struct VaultUpdateOptions<'a> {
    pub vault_path: &'a Path,
    pub output_path: Option<&'a Path>,
    pub split_part_size: Option<u64>,
    pub force_overwrite_output: bool,
    pub auth: Auth<'a>,
    pub output_password: Option<&'a [u8]>,
    /// Defaults to the unlock keyfile for password auth.
    pub output_keyfile_hash: Option<&'a SecretKey>,
    /// Without an output keyfile, explicitly remove the old binding.
    pub allow_clear_keyfile: bool,
    /// Allow rebuilding without adding or removing files.
    pub reencrypt: bool,
    /// Ignore proposals that reduce memory or iterations, and all proposals for Stealth.
    pub new_kdf: Option<KdfParams>,
    pub sync: Option<SyncSource<'a>>,
    /// Called on the invoking thread before any writing. Return false to cancel.
    pub on_sync_plan: Option<&'a dyn Fn(&SyncPlan) -> bool>,
    pub recovery_mode: UpdateRecoveryMode,
    pub add_sources: &'a [PathBuf],
    pub dest_prefix: Option<&'a str>,
    pub remove_selectors: &'a [String],
    pub replace_existing: bool,
    pub filter: PathFilterConfig,
    /// Capture a deferred plan. No local source is deleted by update.
    pub wipe_added_sources: bool,
    pub wipe_passes: u8,
    pub threads: usize,
    pub allow_expensive_kdf: rpm_core::header::KdfPolicy<'a>,
    /// Only honored by the custom test entry point.
    pub stealth_kdf: &'a KdfParams,
    pub on_low_space: crate::OnLowSpace<'a>,
    pub progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    pub cancel: Arc<AtomicBool>,
}

impl<'a> VaultUpdateOptions<'a> {
    pub fn new(vault_path: &'a Path, auth: Auth<'a>) -> Self {
        Self {
            vault_path,
            auth,
            output_path: None,
            split_part_size: None,
            force_overwrite_output: false,
            output_password: None,
            output_keyfile_hash: None,
            allow_clear_keyfile: false,
            reencrypt: false,
            new_kdf: None,
            sync: None,
            on_sync_plan: None,
            recovery_mode: UpdateRecoveryMode::GenerateFresh,
            add_sources: &[],
            dest_prefix: None,
            remove_selectors: &[],
            replace_existing: false,
            filter: PathFilterConfig::default(),
            wipe_added_sources: false,
            wipe_passes: 1,
            threads: 0,
            allow_expensive_kdf: false.into(),
            stealth_kdf: &STEALTH_KDF_PARAMS,
            on_low_space: None,
            progress: Arc::new(|_, _| {}),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

pub struct VaultUpdateResult {
    /// False for an empty sync plan, even with an explicit destination.
    pub written: bool,
    pub sync: Option<SyncPlan>,
    /// The first part for split outputs, including when the input was a later part.
    pub output_path: PathBuf,
    pub split_parts: Vec<PathBuf>,
    pub skipped_entries: usize,
    pub kept_files: usize,
    pub removed_files: usize,
    pub replaced_files: usize,
    /// Newly introduced files, excluding replacements.
    pub added_files: usize,
    pub total_files: usize,
    /// Bytes of all files in the vault before compression and encryption.
    pub content_bytes: u64,
    pub recovery_phrase: Option<Zeroizing<String>>,
    pub recovery_rotated: bool,
    pub has_recovery: bool,
    pub repaired_rs_bytes_on_read: u64,
    pub vault_id: String,
    /// After recovery publication, call verify_for_wipe and recheck any keyfile
    /// before passing these records to SecureWiper.
    pub wipe_plan: Option<PackedWipePlan>,
    pub wipe_passes: u8,
    verification: Option<EncryptVerificationMaterial>,
}

impl std::fmt::Debug for VaultUpdateResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never format the mnemonic, verification keys, or wipe records.
        f.debug_struct("VaultUpdateResult")
            .field("vault_id", &self.vault_id)
            .field("total_files", &self.total_files)
            .field("recovery_rotated", &self.recovery_rotated)
            .finish_non_exhaustive()
    }
}

impl VaultUpdateResult {
    /// Call after saving recovery material and before invoking wipe_packed_plan.
    pub fn verify_for_wipe(&self, threads: usize, cancel: Option<&AtomicBool>) -> Result<()> {
        let material = self
            .verification
            .as_ref()
            .ok_or_else(|| StorageError::InvalidInput("wipe was not requested".into()))?;
        crate::verify_encrypted_vault_for_wipe(&self.output_path, material, threads, cancel)
    }
}

pub(crate) fn normalize(raw: &str) -> Result<String> {
    let path = sanitize_archive_path(
        Path::new(&raw.replace('\\', "/")),
        UnpackLimits::default().max_path_depth,
    )?;
    Ok(path.to_string_lossy().replace('\\', "/"))
}

/// Two names with the same key would be one file on this system.
pub(crate) fn name_key(path: &str) -> Cow<'_, str> {
    #[cfg(windows)]
    {
        Cow::Owned(path.chars().map(crate::split::fold_windows_char).collect())
    }
    #[cfg(not(windows))]
    {
        Cow::Borrowed(path)
    }
}

fn prefix(raw: Option<&str>) -> Result<String> {
    match raw {
        None => Ok(String::new()),
        Some(s) if s.trim().is_empty() => {
            Err(StorageError::InvalidPath("empty destination prefix".into()))
        }
        Some(s) => {
            let name = normalize(s)?;
            check_creatable(Path::new(&name))?;
            Ok(format!("{name}/"))
        }
    }
}

/// Non-secret checks shared with frontends before reading credentials.
pub fn validate_update_paths(
    vault: &Path,
    output: Option<&Path>,
    split: Option<u64>,
    force: bool,
    additions: &[PathBuf],
    removals: &[String],
    dest: Option<&str>,
) -> Result<Option<SplitVolumeSet>> {
    let set = validate_rebuild_paths(vault, output, split, force)?;
    if additions.is_empty() && removals.is_empty() {
        return Err(StorageError::InvalidInput(
            "specify --add or --remove".into(),
        ));
    }
    prefix(dest)?;
    // The ordinary packer assigns unique root suffixes. Update must reject
    // ambiguous names before that renaming could hide a collision.
    let mut roots = HashSet::new();
    for src in additions {
        {
            let name = crate::wiper::normalized_input(src)
                .file_name()
                .ok_or_else(|| {
                    StorageError::InvalidPath(
                        "added sources must have a file or directory name".into(),
                    )
                })?;
            if !roots.insert(name.to_string_lossy().to_lowercase()) {
                return Err(StorageError::InvalidPath(
                    "duplicate added archive root".into(),
                ));
            }
        }
        if !crate::wiper::long_fs_path(src).exists()
            || paths_refer_to_same_target(src, vault)
            || set
                .as_ref()
                .is_some_and(|s| path_conflicts_with_split_set(src, s))
            || output.is_some_and(|out| paths_refer_to_same_target(out, src))
        {
            return Err(StorageError::InvalidPath(format!(
                "missing source or vault self-inclusion: {}",
                src.display()
            )));
        }
        if let Some(out) = output.filter(|_| split.is_some()) {
            crate::check_encrypt_output_conflicts(out, true, Some(src), None, &[])?;
        }
    }
    Ok(set)
}

/// Validate the input and destination for a rebuild without explicit additions.
pub fn validate_rebuild_paths(
    vault: &Path,
    output: Option<&Path>,
    split: Option<u64>,
    force: bool,
) -> Result<Option<SplitVolumeSet>> {
    if !vault.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "vault file not found: {}",
            vault.display()
        )));
    }
    let set = discover_split_parts(vault)?;
    if let Some(size) = split {
        if output.is_none() {
            return Err(StorageError::InvalidInput(
                "changing split size requires --output".into(),
            ));
        }
        validate_split_bounds(size, None, false)?;
    }
    if let Some(out) = output {
        if out.as_os_str().is_empty()
            || out.file_name().is_none()
            || out.is_dir()
            || paths_refer_to_same_target(out, vault)
            || set.as_ref().is_some_and(|s| {
                path_conflicts_with_split_set(out, s)
                    || (split.is_some() && paths_refer_to_same_target(out, &s.base))
            })
        {
            return Err(StorageError::InvalidPath(
                "invalid output or overlap with source vault or split parts".into(),
            ));
        }
        if split.is_some() {
            crate::check_encrypt_output_conflicts(out, true, Some(vault), None, &[])?;
            let parent = out
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            if parent.is_dir() {
                for item in fs::read_dir(parent)? {
                    if crate::parse_split_part_path(&item?.path())
                        .is_some_and(|(base, _)| paths_refer_to_same_target(&base, out))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "split output set already exists",
                        )
                        .into());
                    }
                }
            }
        } else if !force && fs::symlink_metadata(out).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "output already exists (use --force to overwrite)",
            )
            .into());
        }
    }
    Ok(set)
}

fn validate_options(opts: &VaultUpdateOptions<'_>, vault: &Path) -> Result<Option<SplitVolumeSet>> {
    if opts.sync.is_some()
        && (!opts.add_sources.is_empty()
            || !opts.remove_selectors.is_empty()
            || opts.dest_prefix.is_some()
            || opts.replace_existing
            || opts.wipe_added_sources)
    {
        return Err(StorageError::InvalidInput("sync cannot be combined with add, remove, destination prefix, replace or wipe / eşitleme ile ekleme, silme, hedef ön eki, değiştirme veya güvenli silme birlikte kullanılamaz".into()));
    }
    if opts.sync.is_some()
        || (opts.reencrypt && opts.add_sources.is_empty() && opts.remove_selectors.is_empty())
    {
        validate_rebuild_paths(
            vault,
            opts.output_path,
            opts.split_part_size,
            opts.force_overwrite_output,
        )
    } else {
        validate_update_paths(
            vault,
            opts.output_path,
            opts.split_part_size,
            opts.force_overwrite_output,
            opts.add_sources,
            opts.remove_selectors,
            opts.dest_prefix,
        )
    }
}

fn protect_paths(
    opts: &VaultUpdateOptions<'_>,
    set: Option<&SplitVolumeSet>,
    filter: Option<&FrozenPathFilter>,
    exclusion: &mut OutputExclusion,
) -> Result<()> {
    let sources = || {
        opts.add_sources
            .iter()
            .map(PathBuf::as_path)
            .chain(opts.sync.map(|s| crate::wiper::normalized_input(s.folder)))
    };
    let mut linked = false;
    let inputs = set.map_or_else(
        || vec![opts.vault_path.to_owned()],
        SplitVolumeSet::part_paths,
    );
    for path in inputs.iter().map(PathBuf::as_path).chain(opts.output_path) {
        exclusion.register_path(path);
        if sources().next().is_some() && crate::wiper::long_fs_path(path).is_file() {
            let info =
                crate::wiper::file_handle_info(&File::open(crate::wiper::long_fs_path(path))?)?;
            linked |= info.nlink > 1;
            exclusion.protected_files.insert(info.identity);
        }
        for src in sources() {
            if !path_is_within_dir(path, src) {
                continue;
            }
            let excluded = filter.is_some_and(|f| {
                // Keep the spelling used by the scan for .rpmignore lookups.
                let rebased = if opts.sync.is_some() && !path.starts_with(src) {
                    std::path::absolute(src)
                        .ok()
                        .zip(std::path::absolute(path).ok())
                        .and_then(|(root, file)| {
                            file.strip_prefix(root).ok().map(|rel| src.join(rel))
                        })
                } else {
                    None
                };
                let local = rebased.as_deref().unwrap_or(path);
                local
                    .ancestors()
                    .take_while(|p| *p != src)
                    .any(|p| f.excludes(src, p, p != local))
            });
            if !excluded {
                return Err(StorageError::InvalidPath(format!(
                    "added source contains a vault path / kaynak bir kasa yolu içeriyor: {}",
                    src.display()
                )));
            }
        }
    }
    if let (true, Some(source), Some(filter)) = (linked, opts.sync, filter) {
        crate::packager::visit_linked_files(
            (&[source.folder.to_owned()], filter),
            Some(&opts.cancel),
            &mut |id, path| {
                if exclusion.protected_files.contains(&id) {
                    return Err(StorageError::InvalidPath(format!(
                        "vault hard link / kasaya sabit bağlantı: {}",
                        path.display()
                    )));
                }
                Ok(())
            },
        )?;
    }
    for src in opts.add_sources {
        if crate::wiper::long_fs_path(src).is_file()
            && exclusion.protected_files.contains(
                &crate::wiper::file_handle_info(&File::open(crate::wiper::long_fs_path(src))?)?
                    .identity,
            )
        {
            return Err(StorageError::InvalidPath(
                "vault hard link in added files".into(),
            ));
        }
    }
    Ok(())
}

struct Plan {
    source_limits: UnpackLimits,
    sync: Option<Scan>,
    target: VaultMetadata,
    expected: BTreeMap<String, u64>,
    skip: HashSet<String>,
    removed: usize,
    replaced: usize,
    additions: Vec<FileManifestEntry>,
    filter: Option<FrozenPathFilter>,
    prefix: String,
    selectors: Option<ArchiveSelector>,
    /// [`name_key`] of every file, and whether an added file has it.
    files: HashMap<String, bool>,
}

impl Plan {
    fn obsolete_directory(
        &self,
        path: &str,
        names: &mut crate::sync::DirectoryNames,
    ) -> Result<bool> {
        if let (Some(scan), Some(filter)) = (&self.sync, &self.filter) {
            return scan.drop_directory(path, filter, names);
        }
        Ok(self.removed_directory(path))
    }

    fn removed_directory(&self, path: &str) -> bool {
        if self
            .selectors
            .as_ref()
            .is_some_and(|s| s.matches_entry(path, true))
        {
            return true;
        }
        // Preserve genuinely empty directories, but prune directories whose
        // last descendant was removed. Both manifests are ordered by path.
        let prefix = format!("{path}/");
        let files = &self.target.files;
        let index = files.partition_point(|entry| entry.path < prefix);
        !files
            .get(index)
            .is_some_and(|e| e.path.starts_with(&prefix))
            && self
                .expected
                .range(prefix.clone()..)
                .next()
                .is_some_and(|(p, _)| p.starts_with(&prefix))
    }
}

/// Whether an entry would share a name with a file, or lie inside of it. Entries that were
/// together in the vault before may stay, even if they come from a system with other rules.
fn hits_file(files: &HashMap<String, bool>, key: &str, added: bool) -> bool {
    let hit = |name: &str| {
        files
            .get(name)
            .is_some_and(|file_added| added || *file_added)
    };
    hit(key) || inside_file(files, key, added)
}
fn inside_file(files: &HashMap<String, bool>, key: &str, added: bool) -> bool {
    key.match_indices('/').any(|(i, _)| {
        files
            .get(&key[..i])
            .is_some_and(|file_added| added || *file_added)
    })
}

fn plan_update(
    opts: &VaultUpdateOptions<'_>,
    info: &VaultInfo,
    set: Option<&SplitVolumeSet>,
    exclusion: &mut OutputExclusion,
) -> Result<Plan> {
    let limits = UnpackLimits::default();
    let mut expected = BTreeMap::new();
    let mut target = info.metadata.clone();
    let mut kept = HashMap::new();
    let mut skip = HashSet::new();
    let selectors = (!opts.remove_selectors.is_empty())
        .then(|| ArchiveSelector::patterns(opts.remove_selectors))
        .transpose()?;
    for mut entry in std::mem::take(&mut target.files) {
        if opts.cancel.load(Relaxed) {
            return Err(StorageError::Cancelled);
        }
        entry.path = normalize(&entry.path)?;
        if expected.insert(entry.path.clone(), entry.size).is_some() {
            return Err(StorageError::InvalidPath(format!(
                "duplicate manifest entry: {}",
                entry.path
            )));
        }
        if selectors
            .as_ref()
            .is_some_and(|s| s.matches_entry(&entry.path, false))
        {
            skip.insert(entry.path);
        } else {
            kept.insert(entry.path.clone(), entry);
        }
    }
    for raw in opts.remove_selectors {
        if opts.cancel.load(Relaxed) {
            return Err(StorageError::Cancelled);
        }
        let selector = ArchiveSelector::patterns(std::slice::from_ref(raw))?;
        if !skip.iter().any(|path| selector.matches_entry(path, false)) {
            return Err(StorageError::InvalidInput(format!(
                "remove selector matched no files: {raw}"
            )));
        }
    }
    let prefix = prefix(opts.dest_prefix)?;
    let mut sync = None;
    let (mut additions, filter) = if let Some(source) = opts.sync {
        let (scan, filter) = Scan::new(source, opts, &kept)?;
        for entry in &scan.plan.removed {
            kept.remove(&entry.path);
            skip.insert(entry.path.clone());
        }
        let additions = scan
            .plan
            .added
            .iter()
            .chain(&scan.plan.changed)
            .cloned()
            .collect();
        sync = Some(scan);
        (additions, Some(filter))
    } else if opts.add_sources.is_empty() {
        (vec![], None)
    } else {
        let (manifest, filter) = collect_manifest_with_filter(
            opts.add_sources,
            info.compressed,
            &opts.filter,
            Some(&opts.cancel),
        )?;
        (manifest.files, Some(filter))
    };
    let removed = skip.len();
    protect_paths(opts, set, filter.as_ref(), exclusion)?;
    for entry in &mut additions {
        entry.path = normalize(&format!("{prefix}{}", entry.path))?;
        if kept.remove(&entry.path).is_some() {
            if sync.is_none() && !opts.replace_existing {
                return Err(StorageError::InvalidPath(format!(
                    "archive entry already exists (use --replace to overwrite): {}",
                    entry.path
                )));
            }
            skip.insert(entry.path.clone());
        }
    }
    let replaced = skip.len() - removed;
    target.files.extend(kept.into_values());
    target.files.extend_from_slice(&additions);
    target.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    target.file_count = target.files.len() as u64;
    if target.file_count == 0
        && !(opts.reencrypt
            && expected.is_empty()
            && info.metadata.file_count == 0
            && opts.add_sources.is_empty())
    {
        return Err(StorageError::InvalidInput(
            "update would leave vault empty".into(),
        ));
    }
    target.original_size = target
        .files
        .iter()
        .fold(0u64, |n, e| n.saturating_add(e.size));
    if target.file_count > limits.max_file_count || target.original_size > limits.max_total_bytes {
        return Err(StorageError::LimitExceeded(
            "combined archive exceeds unpack limits".into(),
        ));
    }
    // Check the additions last, so that they meet every file that stays.
    let added: HashSet<&str> = additions.iter().map(|e| e.path.as_str()).collect();
    let mut files = HashMap::with_capacity(target.files.len());
    for is_added in [false, true] {
        for entry in &target.files {
            if added.contains(entry.path.as_str()) == is_added {
                let clash = files
                    .insert(name_key(&entry.path).into_owned(), is_added)
                    .is_some();
                if clash && is_added {
                    return Err(name_collision(&entry.path));
                }
            }
        }
    }
    for (key, is_added) in &files {
        if inside_file(&files, key, *is_added) {
            return Err(name_collision(key));
        }
    }
    target.compressed = info.compressed;
    target.created_at = utc_now_rfc3339();
    if target.file_count == 1 {
        let path = &target.files[0].path;
        if !path.contains('/') {
            target.filename.clone_from(path);
            target.source_type = "file".into();
        }
    }
    if target.files.iter().any(|e| {
        e.path != target.filename
            && !e
                .path
                .strip_prefix(&target.filename)
                .is_some_and(|p| p.starts_with('/'))
    }) {
        target.filename = "Archive".into();
        target.source_type = "batch".into();
    }
    if let Some(size) = opts.split_part_size {
        validate_split_bounds(
            size,
            (!info.compressed).then_some(target.original_size),
            info.has_reed_solomon,
        )?;
    }
    Ok(Plan {
        source_limits: UnpackLimits::for_contents(info.metadata.original_size),
        sync,
        target,
        expected,
        skip,
        removed,
        replaced,
        additions,
        filter,
        prefix,
        selectors,
        files,
    })
}

fn name_collision(path: &str) -> StorageError {
    StorageError::InvalidPath(format!(
        "a file or folder with the same name is already there / aynı adda bir dosya veya klasör zaten var: {path}"
    ))
}

struct Stop<'a> {
    cancel: &'a AtomicBool,
    stage_abort: Arc<AtomicBool>,
    flag: Arc<AtomicBool>,
}
impl Stop<'_> {
    fn poll(&self) -> bool {
        if self.cancel.load(Relaxed) || self.stage_abort.load(Relaxed) {
            self.flag.store(true, Release);
            true
        } else {
            false
        }
    }
    fn finish<T>(&self, result: Result<T>) -> Result<T> {
        if result.is_err() {
            self.stage_abort.store(true, Release);
            self.flag.store(true, Release);
        }
        result
    }
}

// Poll on both sides of the pipes, including during long members without progress events.
struct Checked<'a, T>(T, &'a Stop<'a>);
impl<T: Read> Read for Checked<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.1.poll() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.0.read(buf)
    }
}
impl<T: Write> Write for Checked<'_, T> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.1.poll() {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.0.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

struct Rebuild<'a> {
    plan: &'a Plan,
    sources: &'a [PathBuf],
    exclusion: &'a OutputExclusion,
    capture_wipe: bool,
    stop: &'a Stop<'a>,
}

impl Rebuild<'_> {
    fn stream(&self, mut input: impl Read, output: impl Write) -> Result<(PackedWipePlan, usize)> {
        let mut skipped = 0;
        let plan = self.plan;
        let limits = plan.source_limits;
        let cancel = Some(self.stop.flag.as_ref());
        let mut expected: HashMap<_, _> = plan
            .expected
            .iter()
            .map(|(p, n)| (p.as_str(), *n))
            .collect();
        // Tar can contain up to 500k empty directories with long extension
        // records. Bound retained state independently of their name lengths.
        let mut names = crate::sync::DirectoryNames::new();
        let mut dirs = HashSet::new();
        let mut keys = HashSet::new();
        let mut directory = |path: &str, added: bool| -> Result<bool> {
            let key = name_key(path);
            if hits_file(&plan.files, &key, added) {
                return Err(name_collision(path));
            }
            if !dirs.insert(Sha256::digest(path.as_bytes())) {
                return Ok(false);
            }
            if cfg!(windows) && !keys.insert(Sha256::digest(key.as_bytes())) && added {
                return Err(name_collision(path));
            }
            if dirs.len() + plan.files.len() > limits.max_file_count as usize {
                return Err(StorageError::LimitExceeded(
                    "too many archive entries".into(),
                ));
            }
            Ok(true)
        };

        let wipe = with_tar_builder(output, plan.target.compressed, |builder| {
            with_tar_reader(
                &mut input,
                plan.target.compressed,
                limits,
                cancel,
                |reader| {
                    visit_tar_entries(reader, limits, cancel, |rel, entry| {
                        let path = normalize(rel.to_str().ok_or_else(|| {
                            StorageError::InvalidPath("invalid UTF-8 tar path".into())
                        })?)?;
                        let kind = entry.header().entry_type();
                        let dir = kind == EntryType::Directory;
                        if dir {
                            if plan.obsolete_directory(&path, &mut names)?
                                || !directory(&path, false)?
                            {
                                return Ok(());
                            }
                        } else {
                            if expected.remove(path.as_str()) != Some(entry.size()) {
                                return Err(StorageError::InvalidPath(format!(
                                    "tar member disagrees with manifest: {path}"
                                )));
                            }
                            if plan.skip.contains(&path) {
                                return Ok(());
                            }
                        }
                        // Effective names and sizes may come from GNU or PAX extensions.
                        let mut hdr = Header::new_gnu();
                        hdr.set_mode(entry.header().mode().unwrap_or(if dir {
                            0o755
                        } else {
                            0o644
                        }));
                        if let Ok(mtime) = entry.header().mtime() {
                            hdr.set_mtime(mtime);
                        }
                        hdr.set_entry_type(kind);
                        hdr.set_size(if dir { 0 } else { entry.size() });
                        hdr.set_cksum();
                        let appended = if dir {
                            builder.append_data(&mut hdr, &path, io::empty())
                        } else {
                            builder.append_data(&mut hdr, &path, entry)
                        };
                        crate::packager::check_cancelled(cancel)?;
                        appended?;
                        Ok(())
                    })
                },
            )?;
            if !expected.is_empty() {
                return Err(StorageError::InvalidPath(
                    "missing tar member from source manifest".into(),
                ));
            }
            let Some(filter) = &plan.filter else {
                return Ok(PackedWipePlan::default());
            };
            append_sources_filtered(
                filter,
                self.sources,
                builder,
                &plan.prefix,
                plan.sync.as_ref(),
                UnpackLimits::default(),
                cancel,
                Some(self.exclusion),
                Some(&plan.additions),
                self.capture_wipe,
                |path| directory(&normalize(path)?, true),
                |_| skipped += 1,
                |_| {
                    self.stop.poll();
                },
            )
        })?;
        // The target writer has closed. Tar can stop before the final source frame.
        let mut scratch = Zeroizing::new([0u8; 16384]);
        while input.read(&mut scratch[..])? != 0 {}
        Ok((wipe, skipped))
    }
}

fn decrypt(
    mut src: VaultReader,
    unlocked: UnlockedVault,
    writer: &mut impl Write,
    threads: usize,
    stop: &Stop<'_>,
) -> Result<u64> {
    let progress = |_| {
        stop.poll();
    };
    let cancel = Some(stop.flag.as_ref());
    if let UnlockedVault::ReedSolomon { inner, .. } = unlocked {
        // Core's decrypt return value is plaintext length. Own the RS adapter here
        // to include corrections outside the header, without a verification pass.
        let (aead_threads, rs_threads) =
            rpm_core::pipeline::split_nested_threads(threads, inner.chunk_size());
        let mut rs = rpm_core::RsSeekableReader::with_threads_and_cancel(
            &mut src,
            rs_threads,
            Some(stop.flag.clone()),
        )?;
        if let UnlockedVault::Outer { hdr_len, .. } = inner.as_ref() {
            io::copy(&mut rs.by_ref().take(*hdr_len), &mut io::sink())?;
        }
        rpm_core::decrypt_unlocked_stream_with_threads(
            &mut rs,
            writer,
            &inner,
            aead_threads,
            progress,
            cancel,
        )?;
        Ok(rs.repaired_bytes())
    } else {
        rpm_core::decrypt_unlocked_stream_with_threads(
            &mut src, writer, &unlocked, threads, progress, cancel,
        )?;
        Ok(0)
    }
}

fn secondary(err: &StorageError) -> bool {
    match err {
        StorageError::Cancelled | StorageError::Crypto(CryptoError::Cancelled) => true,
        StorageError::Io(e) | StorageError::Crypto(CryptoError::Io(e)) => {
            e.kind() == io::ErrorKind::BrokenPipe
        }
        _ => false,
    }
}

fn stage_threads(requested: usize, chunk: u32) -> Result<(usize, usize)> {
    let budget = rpm_core::resolve_pipeline_threads(requested);
    let slots = 4 * 1024 * 1024 / (chunk as usize).max(1);
    if slots == 0 {
        // v5 allows chunks up to 16 MiB. Each stage needs one whole
        // authenticated frame even when it exceeds the parallel budget.
        return Ok((1, 1));
    }
    // Core reserves two in-flight slots per parallel worker (one in sequential mode).
    let cap = (slots / 2).max(1);
    let dec = (budget / 2).max(1).min(cap);
    Ok((dec, budget.saturating_sub(dec).max(1).min(cap)))
}

struct Completed {
    vault_id: String,
    verification: EncryptVerificationMaterial,
    wipe: PackedWipePlan,
    skipped: usize,
    repairs: u64,
}

#[allow(clippy::too_many_arguments)]
fn pipeline(
    src: VaultReader,
    unlocked: UnlockedVault,
    out: &mut dyn Write,
    opts: &VaultUpdateOptions<'_>,
    plan: &Plan,
    exclusion: &OutputExclusion,
    password: &[u8],
    enc: &EncryptOptions,
    (dec_threads, enc_threads): (usize, usize),
) -> Result<Completed> {
    let stop = Stop {
        cancel: &opts.cancel,
        stage_abort: Arc::new(AtomicBool::new(false)),
        flag: Arc::new(AtomicBool::new(false)),
    };
    let stop = &stop;
    let rebuild = Rebuild {
        plan,
        sources: opts.add_sources,
        exclusion,
        capture_wipe: opts.wipe_added_sources,
        stop,
    };
    thread::scope(|scope| {
        let (tx1, rx1) = bounded_pipe(4);
        let (tx2, rx2) = bounded_pipe(4);
        let a = scope.spawn(move || {
            let mut writer = Checked(tx1, stop);
            // decrypt owns the source, closing all handles before this stage returns.
            let result = stop.finish(
                decrypt(src, unlocked, &mut writer, dec_threads, stop).map_err(|err| {
                    if stop.flag.load(Relaxed)
                        && matches!(
                            err,
                            StorageError::Io(_) | StorageError::Crypto(CryptoError::Io(_))
                        )
                    {
                        StorageError::Cancelled
                    } else {
                        err
                    }
                }),
            );
            drop(writer);
            result
        });
        let b = scope.spawn(move || {
            let mut reader = Checked(rx1, stop);
            let result = stop.finish(rebuild.stream(&mut reader, Checked(tx2, stop)));
            drop(reader);
            result
        });
        let mut reader = Checked(rx2, stop);
        let total = plan.target.original_size;
        let progress = |done: u64| {
            if !stop.poll() {
                (opts.progress)(done.min(total.saturating_sub(1)), total);
            }
            stop.poll();
        };
        let encrypt = if enc.stealth && enc.kdf != STEALTH_KDF_PARAMS {
            rpm_core::encrypt_stream_with_threads_for_verify_custom_stealth_kdf
        } else {
            rpm_core::encrypt_stream_with_threads_for_verify
        };
        let c = stop.finish(
            encrypt(
                &mut reader,
                &mut Checked(out, stop),
                &plan.target,
                password,
                enc,
                enc_threads,
                progress,
                Some(&stop.flag),
            )
            .map_err(StorageError::from),
        );
        drop(reader);
        let b = b
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("tar worker panicked").into()));
        let a = a
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("decrypt worker panicked").into()));
        if opts.cancel.load(Relaxed) {
            return Err(StorageError::Cancelled);
        }
        match (a, b, c) {
            (Ok(repairs), Ok((wipe, skipped)), Ok((summary, verification))) => Ok(Completed {
                vault_id: summary.vault_id,
                verification,
                wipe,
                skipped,
                repairs,
            }),
            (a, b, c) => Err([a.err(), b.err(), c.err()]
                .into_iter()
                .flatten()
                .find(|e| !secondary(e))
                .unwrap_or(StorageError::Cancelled)),
        }
    })
}

fn check_supported(info: &VaultInfo) -> Result<()> {
    if info.container_size.is_some() || info.is_hidden_compartment {
        return Err(CryptoError::UnsupportedOperation(
            "updating padded or hidden vaults is not supported / sabit boyutlu veya gizli kasalar güncellenemez".into(),
        )
        .into());
    }
    Ok(())
}

/// Unlock and compare metadata without acquiring the replacement lock.
pub fn preview_sync(opts: &VaultUpdateOptions<'_>) -> Result<SyncPlan> {
    preview(opts, &STEALTH_KDF_PARAMS)
}

#[doc(hidden)]
pub fn preview_sync_with_stealth_kdf(opts: &VaultUpdateOptions<'_>) -> Result<SyncPlan> {
    preview(opts, opts.stealth_kdf)
}

fn preview(opts: &VaultUpdateOptions<'_>, kdf: &KdfParams) -> Result<SyncPlan> {
    let missing = || {
        StorageError::InvalidInput(
            "sync requires a folder / eşitleme için bir klasör gerekli".into(),
        )
    };
    opts.sync.ok_or_else(missing)?;
    crate::packager::check_cancelled(Some(&opts.cancel))?;
    let real;
    let vault = if opts.output_path.is_none() {
        real = crate::replacement_path(opts.vault_path)?;
        &real
    } else {
        opts.vault_path
    };
    let set = validate_options(opts, vault)?;
    let unlocked = rpm_core::unlock_seekable_with_options(
        &mut open_vault_reader(vault)?,
        opts.auth,
        kdf,
        opts.threads,
        opts.allow_expensive_kdf,
        Some(&opts.cancel),
    )?;
    let info = unlocked.vault_info();
    check_supported(&info)?;
    let plan = plan_update(opts, &info, set.as_ref(), &mut OutputExclusion::new())?;
    let mut plan = plan.sync.ok_or_else(missing)?.plan;
    plan.needs_output = info.is_stealth && opts.output_path.is_none();
    Ok(plan)
}

pub fn update_vault_v5(mut opts: VaultUpdateOptions<'_>) -> Result<VaultUpdateResult> {
    opts.stealth_kdf = &STEALTH_KDF_PARAMS;
    update_vault_v5_with_stealth_kdf(opts)
}

/// Test hook for fixtures with a custom Stealth profile. Use update_vault_v5 in production.
#[doc(hidden)]
pub fn update_vault_v5_with_stealth_kdf(opts: VaultUpdateOptions<'_>) -> Result<VaultUpdateResult> {
    if opts.cancel.load(Relaxed) {
        return Err(StorageError::Cancelled);
    }
    let real;
    let opts = if opts.output_path.is_none() {
        real = crate::replacement_path(opts.vault_path)?;
        VaultUpdateOptions {
            vault_path: &real,
            ..opts
        }
    } else {
        opts
    };
    let set = validate_options(&opts, opts.vault_path)?;
    let lock = if opts.output_path.is_none() {
        Some(crate::vault_lock::VaultLock::acquire(
            opts.vault_path,
            set.clone(),
        )?)
    } else {
        None
    };
    let open = || -> Result<VaultReader> {
        match &lock {
            Some(lock) => Ok(lock.reader()?),
            None => open_vault_reader(opts.vault_path),
        }
    };
    let mut reader = open()?;
    let unlock = |reader: &mut VaultReader, auth| {
        rpm_core::unlock_seekable_with_options(
            reader,
            auth,
            opts.stealth_kdf,
            opts.threads,
            opts.allow_expensive_kdf,
            Some(&opts.cancel),
        )
    };
    let unlocked = unlock(&mut reader, opts.auth)?;
    let info = unlocked.vault_info();
    check_supported(&info)?;
    if info.is_stealth && opts.output_path.is_none() {
        return Err(StorageError::InvalidInput(
            "stealth vaults cannot be updated in place; specify an output path (--output) / Stealth kasaları için bir çıktı yolu belirtin".into(),
        ));
    }
    let mut exclusion = OutputExclusion::new();
    let plan = plan_update(&opts, &info, set.as_ref(), &mut exclusion)?;
    let exclusion = Arc::new(exclusion);
    if opts.cancel.load(Relaxed) {
        return Err(StorageError::Cancelled);
    }
    if let Some(scan) = &plan.sync {
        if opts
            .on_sync_plan
            .is_some_and(|confirm| !confirm(&scan.plan))
            || opts.cancel.load(Relaxed)
        {
            return Err(StorageError::Cancelled);
        }
        if scan.plan.is_empty() {
            return Ok(VaultUpdateResult {
                written: false,
                output_path: set
                    .as_ref()
                    .map(SplitVolumeSet::first_part)
                    .unwrap_or(opts.vault_path)
                    .to_owned(),
                split_parts: set
                    .as_ref()
                    .map(SplitVolumeSet::part_paths)
                    .unwrap_or_default(),
                skipped_entries: scan.plan.skipped,
                kept_files: plan.expected.len(),
                removed_files: 0,
                replaced_files: 0,
                added_files: 0,
                total_files: plan.expected.len(),
                content_bytes: plan.target.original_size,
                recovery_phrase: None,
                recovery_rotated: false,
                has_recovery: info.has_recovery,
                repaired_rs_bytes_on_read: 0,
                vault_id: info.vault_id,
                wipe_plan: None,
                wipe_passes: opts.wipe_passes,
                verification: None,
                sync: plan.sync.map(|s| s.plan),
            });
        }
    }
    if let (Some(scan), Some(filter)) = (&plan.sync, &plan.filter) {
        scan.check_removals(filter, &opts.cancel)?;
    }
    let threads = stage_threads(opts.threads, info.chunk_size)?;
    let kdf = if info.is_stealth {
        *opts.stealth_kdf
    } else {
        let current = KdfParams {
            memory_kib: info.argon_memory_kib,
            iterations: info.argon_iterations,
            parallelism: info.argon_parallelism,
        };
        opts.new_kdf
            .filter(|k| k.memory_kib >= current.memory_kib && k.iterations >= current.iterations)
            .unwrap_or(current)
            .for_rekey()
    };
    let (password, keyfile_hash) = match opts.auth {
        Auth::Password {
            password,
            keyfile_hash,
        } => (
            opts.output_password.unwrap_or(password),
            opts.output_keyfile_hash
                .or(keyfile_hash.filter(|_| !opts.allow_clear_keyfile)),
        ),
        Auth::RecoveryKey(_) => {
            if info.has_keyfile && opts.output_keyfile_hash.is_none() && !opts.allow_clear_keyfile {
                return Err(StorageError::InvalidInput(
                    "vault uses a keyfile. Specify --new-keyfile <PATH> or --clear-keyfile".into(),
                ));
            }
            // Recovery unlock skips Argon2. Do not let an unconfirmed header
            // choose an expensive password KDF at encryption time.
            let source = match &unlocked {
                UnlockedVault::ReedSolomon { inner, .. } => inner.as_ref(),
                other => other,
            };
            if let UnlockedVault::Outer { header, .. } = source {
                opts.allow_expensive_kdf.check_header(header)?;
            }
            (
                opts.output_password.unwrap_or_default(),
                opts.output_keyfile_hash,
            )
        }
    };
    if password.is_empty() {
        return Err(StorageError::InvalidInput(
            "a non-empty output password is required".into(),
        ));
    }
    let (recovery_key, recovery_rotated) = match &opts.recovery_mode {
        UpdateRecoveryMode::UseExplicitFresh(key) => (Some(key.clone()), true),
        UpdateRecoveryMode::ReuseProvided(key) => {
            if !info.has_recovery {
                return Err(StorageError::InvalidInput(
                    "source vault has no recovery slot".into(),
                ));
            }
            let check = unlock(&mut open()?, Auth::RecoveryKey(key))?;
            if check.vault_info().vault_id != info.vault_id {
                return Err(CryptoError::AuthenticationFailed.into());
            }
            (Some(key.clone()), false)
        }
        UpdateRecoveryMode::GenerateFresh => match opts.auth {
            Auth::RecoveryKey(key) => (Some(key.clone()), false),
            Auth::Password { .. } => (
                info.has_recovery.then(rpm_core::generate_recovery_entropy),
                info.has_recovery,
            ),
        },
    };
    let recovery_phrase = recovery_key
        .as_ref()
        .filter(|_| recovery_rotated)
        .map(rpm_core::entropy_to_mnemonic)
        .transpose()?;
    let enc = EncryptOptions {
        reed_solomon: info.has_reed_solomon,
        stealth: info.is_stealth,
        kdf,
        chunk_size: info.chunk_size,
        recovery_key,
        keyfile_hash: keyfile_hash.cloned(),
        compressed: info.compressed,
        container_size_bytes: None,
    };
    if let Some(note) = opts.on_low_space {
        let needed = crate::space::vault_size(
            plan.target.original_size,
            plan.target.files.len() as u64,
            None,
            info.has_reed_solomon,
        );
        let output = opts.output_path.unwrap_or(opts.vault_path);
        let in_place = opts.output_path.is_none();
        if let Some(low) = crate::space::check(output, needed, info.compressed, in_place) {
            note(low);
        }
    }
    let mut completed = None;
    let run = |out: &mut dyn Write| {
        completed = Some(pipeline(
            reader, unlocked, out, &opts, &plan, &exclusion, password, &enc, threads,
        )?);
        Ok(())
    };
    let mut output_path = opts
        .output_path
        .or_else(|| set.as_ref().map(SplitVolumeSet::first_part))
        .unwrap_or(opts.vault_path)
        .to_owned();
    let split_parts = match (lock, opts.split_part_size) {
        (Some(lock), _) => lock.replace(Some(exclusion.clone()), run)?,
        (None, Some(size)) => write_split_vault(
            &output_path,
            size,
            info.is_stealth,
            Some(exclusion.clone()),
            |out| run(out),
        )?,
        (None, _) if info.is_stealth || !opts.force_overwrite_output => {
            crate::atomic::write_vault(&output_path, info.is_stealth, Some(&exclusion), |out| {
                run(out)
            })?;
            vec![]
        }
        _ => {
            crate::atomic::atomic_replace_tracked(&output_path, Some(&exclusion), None, |out| {
                run(out)
            })?;
            vec![]
        }
    };
    if let Some(first) = split_parts.first() {
        output_path.clone_from(first);
    }
    let done = completed.ok_or_else(|| io::Error::other("update sink did not run"))?;
    let total = plan.target.original_size;
    (opts.progress)(total, total);
    Ok(VaultUpdateResult {
        written: true,
        sync: plan.sync.map(|s| s.plan),
        output_path,
        split_parts,
        skipped_entries: done.skipped,
        kept_files: plan.expected.len() - plan.skip.len(),
        removed_files: plan.removed,
        replaced_files: plan.replaced,
        added_files: plan.additions.len() - plan.replaced,
        total_files: plan.target.files.len(),
        content_bytes: total,
        recovery_phrase,
        recovery_rotated,
        has_recovery: enc.recovery_key.is_some(),
        repaired_rs_bytes_on_read: done.repairs,
        vault_id: done.vault_id,
        wipe_plan: opts.wipe_added_sources.then_some(done.wipe),
        wipe_passes: opts.wipe_passes,
        verification: opts.wipe_added_sources.then_some(done.verification),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebuild_bounds_the_source_and_gzip_tail_separately_from_additions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        let file = dir.path().join("file");
        fs::write(&file, b"source").unwrap();
        crate::encrypt_sources_v5(
            &[file],
            &path,
            b"pw",
            &EncryptOptions {
                kdf: KdfParams::fast_test(),
                ..Default::default()
            },
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let auth = Auth::Password {
            password: b"pw",
            keyfile_hash: None,
        };
        let mut src = open_vault_reader(&path).unwrap();
        let unlocked = rpm_core::unlock_seekable(&mut src, auth).unwrap();
        let mut opts = VaultUpdateOptions::new(&path, auth);
        let extra = dir.path().join("extra");
        fs::write(&extra, [0; 32]).unwrap();
        opts.add_sources = std::slice::from_ref(&extra);
        let mut exclusion = OutputExclusion::new();
        let mut info = unlocked.vault_info();
        info.metadata.original_size = 65 << 30;
        let mut plan = plan_update(&opts, &info, None, &mut exclusion).unwrap();
        assert_eq!(plan.source_limits.max_total_bytes, 65 << 30);
        let stop = Stop {
            cancel: &opts.cancel,
            stage_abort: Arc::default(),
            flag: Arc::default(),
        };
        let mut tar = vec![];
        rpm_core::decrypt_unlocked_stream(&mut src, &mut tar, &unlocked, |_| {}, None).unwrap();
        let mut raw = vec![];
        flate2::read::GzDecoder::new(tar.as_slice())
            .read_to_end(&mut raw)
            .unwrap();
        for (limit, tail) in [(5, false), (6, false), (6, true)] {
            plan.source_limits.max_total_bytes = limit;
            if tail {
                raw.resize(raw.len() + 16384, 0);
                let mut gzip = flate2::write::GzEncoder::new(vec![], Default::default());
                gzip.write_all(&raw).unwrap();
                tar = gzip.finish().unwrap();
            }
            let result = Rebuild {
                plan: &plan,
                sources: opts.add_sources,
                exclusion: &exclusion,
                capture_wipe: false,
                stop: &stop,
            }
            .stream(tar.as_slice(), io::sink());
            if limit == 6 && !tail {
                result.unwrap();
            } else {
                assert!(matches!(result, Err(StorageError::LimitExceeded(_))));
            }
        }
    }

    #[test]
    fn downstream_write_error_survives_upstream_abort() {
        struct FailAfter(usize);
        impl Write for FailAfter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.0 == 0 {
                    return Err(io::Error::other("destination full"));
                }
                let n = buf.len().min(self.0);
                self.0 -= n;
                Ok(n)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.vault");
        let large = dir.path().join("large");
        let remove = dir.path().join("remove");
        fs::write(&large, vec![1; 2 * 1024 * 1024]).unwrap();
        fs::write(&remove, b"x").unwrap();
        let enc = EncryptOptions {
            compressed: false,
            reed_solomon: true,
            kdf: KdfParams::fast_test(),
            chunk_size: 65536,
            ..Default::default()
        };
        crate::encrypt_sources_v5(
            &[large, remove],
            &path,
            b"pw",
            &enc,
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let mut src = open_vault_reader(&path).unwrap();
        let auth = Auth::Password {
            password: b"pw",
            keyfile_hash: None,
        };
        let unlocked = rpm_core::unlock_seekable(&mut src, auth).unwrap();
        let mut opts = VaultUpdateOptions::new(&path, auth);
        let selectors = ["remove".to_owned()];
        opts.remove_selectors = &selectors;
        let mut exclusion = OutputExclusion::new();
        let plan = plan_update(&opts, &unlocked.vault_info(), None, &mut exclusion).unwrap();
        let result = pipeline(
            src,
            unlocked,
            &mut FailAfter(131072),
            &opts,
            &plan,
            &exclusion,
            b"pw",
            &enc,
            (4, 4),
        );
        let err = result.err().expect("injected failure");
        assert!(err.to_string().contains("destination full"), "{err}");
        assert!(!opts.cancel.load(Relaxed));
    }

    #[test]
    fn both_aead_windows_fit_the_payload_budget() {
        for chunk in [
            16 * 1024,
            64 * 1024,
            1024 * 1024,
            2 * 1024 * 1024,
            4 * 1024 * 1024,
        ] {
            for n in 0..=rpm_core::MAX_PIPELINE_THREADS {
                let (dec, enc) = stage_threads(n, chunk).unwrap();
                let slots = |workers| if workers == 1 { 1 } else { workers * 2 };
                assert!(dec >= 1 && enc >= 1);
                assert!((slots(dec) + slots(enc)) * chunk as usize <= 8 * 1024 * 1024);
            }
        }
        assert_eq!(stage_threads(64, 8 * 1024 * 1024).unwrap(), (1, 1));
    }
}

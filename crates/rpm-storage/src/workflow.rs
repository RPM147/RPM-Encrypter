//! High-level zero-temp-plaintext workflows uniting `rpm-core` v5 and `rpm-storage`.

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use rand::rngs::OsRng;
use rand::RngCore;
use rpm_core::{
    decrypt_unlocked_stream_with_threads, encrypt_hidden_stream_with_threads_for_verify,
    encrypt_hidden_stream_with_threads_for_verify_custom_stealth_kdf,
    encrypt_stream_with_threads_for_verify,
    encrypt_stream_with_threads_for_verify_custom_stealth_kdf, rekey_stream_with_policy,
    unlock_seekable_with_options, verify_encrypted_vault_reader, Auth, CryptoError, EncryptOptions,
    EncryptSummary, EncryptVerificationMaterial, HiddenEncryptOptions, HiddenEncryptSummary,
    KdfParams, RekeyOptions, SecretKey, VaultMetadata,
};
use zeroize::Zeroizing;

use crate::atomic::{atomic_write, write_vault};
use crate::packager::{
    collect_manifest_with_filter, create_dir_all_collecting, pack_sources_filtered,
    unpack_vault_stream_selected_with_progress, unpack_vault_stream_with_limits_and_progress,
    OutputExclusion, UnpackLimits,
};
use crate::pipe::bounded_pipe;
use crate::split::{
    discover_split_parts, open_vault_reader, path_conflicts_with_split_set, path_is_within_dir,
    validate_split_bounds, vault_display_stem, write_split_vault, write_split_vault_replacing,
    SplitVolumeReader,
};
use crate::wiper::{long_fs_path, PackedWipePlan, SecureWiper};
use crate::{error::StorageError, PathFilterConfig};

/// Stream the inspection report without materializing a second, JSON-valued
/// manifest. Preserve the sorted fields of the historical JSON output.
pub fn write_inspection_json(
    writer: impl Write,
    path: &Path,
    split_parts: usize,
    info: &rpm_core::VaultInfo,
) -> Result<(), StorageError> {
    use serde::{Serialize, Serializer};
    #[derive(Serialize)]
    struct Report<'a> {
        chunk_size: u32,
        cipher: &'a str,
        container_size: Option<u64>,
        has_keyfile: bool,
        has_recovery: bool,
        has_reed_solomon: bool,
        is_hidden_compartment: bool,
        is_stealth: bool,
        metadata: Metadata<'a>,
        path: &'a Path,
        rs_repaired_bytes: u64,
        split_parts: usize,
        version: u8,
    }
    #[derive(Serialize)]
    struct Metadata<'a> {
        compressed: bool,
        created_at: &'a str,
        file_count: u64,
        filename: &'a str,
        files: Files<'a>,
        original_size: u64,
        source_type: &'a str,
    }
    struct Files<'a>(&'a [rpm_core::FileManifestEntry]);
    impl Serialize for Files<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            #[derive(Serialize)]
            struct Entry<'a> {
                modified_unix: u64,
                path: &'a str,
                size: u64,
            }
            s.collect_seq(self.0.iter().map(|e| Entry {
                modified_unix: e.modified_unix,
                path: &e.path,
                size: e.size,
            }))
        }
    }
    let m = &info.metadata;
    let metadata = Metadata {
        compressed: m.compressed,
        created_at: &m.created_at,
        file_count: m.file_count,
        filename: &m.filename,
        files: Files(&m.files),
        original_size: m.original_size,
        source_type: &m.source_type,
    };
    serde_json::to_writer_pretty(
        writer,
        &Report {
            chunk_size: info.chunk_size,
            cipher: &info.cipher,
            container_size: info.container_size,
            has_keyfile: info.has_keyfile,
            has_recovery: info.has_recovery,
            has_reed_solomon: info.has_reed_solomon,
            is_hidden_compartment: info.is_hidden_compartment,
            is_stealth: info.is_stealth,
            metadata,
            path,
            rs_repaired_bytes: info.rs_repaired_bytes,
            split_parts,
            version: info.version,
        },
    )?;
    Ok(())
}

#[derive(Clone, Debug)]
pub struct DecryptSummary {
    pub metadata: VaultMetadata,
    pub files_extracted: u64,
    pub output_path: PathBuf,
}

/// Reject overlapping outer/decoy and hidden compartment source trees so hidden
/// files can never leak into the outer vault or conflict during secure wiping.
pub fn check_compartment_sources(
    outer: &[PathBuf],
    hidden: &[PathBuf],
) -> Result<(), StorageError> {
    let mut first_io_err: Option<io::Error> = None;
    let mut outer_canon = Vec::with_capacity(outer.len());
    for p in outer {
        match fs::canonicalize(p) {
            Ok(c) => outer_canon.push(c),
            Err(e) if first_io_err.is_none() => first_io_err = Some(e),
            Err(_) => {}
        }
    }
    for source in hidden {
        match fs::canonicalize(source) {
            Ok(source) => {
                if outer_canon
                    .iter()
                    .any(|path| path.starts_with(&source) || source.starts_with(path))
                {
                    return Err(StorageError::InvalidPath(
                        "outer and hidden source paths overlap; select separate files or directories"
                            .into(),
                    ));
                }
            }
            Err(e) if first_io_err.is_none() => first_io_err = Some(e),
            Err(_) => {}
        }
    }
    if let Some(err) = first_io_err {
        return Err(StorageError::Io(err));
    }
    Ok(())
}

/// Resolve aliases and compare the actual file IDs, including every volume.
pub fn check_rekey_keyfile(vault: &Path, keyfile: &Path) -> Result<(), StorageError> {
    let identity = |path: &Path| -> io::Result<_> {
        Ok(crate::wiper::file_handle_info(&File::open(long_fs_path(path))?)?.identity)
    };
    let key = identity(keyfile)?;
    let parts = discover_split_parts(vault)?
        .map(|set| set.part_paths())
        .unwrap_or_else(|| vec![vault.to_owned()]);
    for path in parts {
        if crate::split::paths_refer_to_same_target(&path, keyfile) || identity(&path)? == key {
            return Err(StorageError::InvalidPath("The new keyfile cannot be the vault or one of its parts. / Yeni anahtar dosyası kasanın kendisi veya bir parçası olamaz.".into()));
        }
    }
    Ok(())
}

/// Fail closed if a queued or freshly read keyfile no longer matches the encryption input.
pub fn keyfile_matches(path: Option<&Path>, expected: Option<&SecretKey>) -> bool {
    match (path, expected) {
        (None, None) => true,
        (Some(path), Some(expected)) => File::open(long_fs_path(path))
            .ok()
            .and_then(|mut file| rpm_core::hash_keyfile_reader(&mut file).ok())
            .is_some_and(|current| current.as_bytes() == expected.as_bytes()),
        _ => false,
    }
}

/// Reject secure-wipe configurations where any source path is an ancestor of (or identical to)
/// the vault output directory or a required keyfile.
pub fn check_wipe_targets<'a>(
    sources: impl Iterator<Item = &'a PathBuf>,
    output_dir: &Path,
    keyfiles: impl Iterator<Item = &'a PathBuf>,
) -> Result<(), StorageError> {
    let mut first_io_err: Option<io::Error> = None;
    let mut protected = Vec::new();
    match fs::canonicalize(output_dir) {
        Ok(c) => protected.push(c),
        Err(e) => first_io_err = Some(e),
    }
    for keyfile in keyfiles {
        match fs::canonicalize(keyfile) {
            Ok(c) => protected.push(c),
            Err(e) if first_io_err.is_none() => first_io_err = Some(e),
            Err(_) => {}
        }
    }
    for source in sources {
        match fs::canonicalize(source) {
            Ok(source) => {
                if protected
                    .iter()
                    .any(|path| path_is_within_dir(path, &source))
                {
                    return Err(StorageError::InvalidPath(
                        "--wipe would remove the output directory or a required keyfile".into(),
                    ));
                }
            }
            Err(e) if first_io_err.is_none() => first_io_err = Some(e),
            Err(_) => {}
        }
    }
    if let Some(err) = first_io_err {
        return Err(StorageError::Io(err));
    }
    Ok(())
}

/// Choose a collision-free output path (`name_1.ext`, `name_2.ext`, ...).
pub fn unique_path(base: &Path) -> PathBuf {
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

    while fs::symlink_metadata(&candidate).is_ok() {
        candidate = base.with_file_name(format!("{stem}_{idx}{ext}"));
        idx += 1;
    }
    candidate
}

/// Atomically rename `src` to a collision-free destination starting from `desired_base`,
/// retrying with `_1`, `_2`, ... whenever `rename_noreplace` reports `AlreadyExists` (#17).
fn rename_unique_noreplace(src: &Path, desired_base: &Path) -> io::Result<PathBuf> {
    let stem = desired_base
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "output".into());
    let ext = desired_base
        .extension()
        .map(|s| format!(".{}", s.to_string_lossy()))
        .unwrap_or_default();

    let mut candidate = desired_base.to_path_buf();
    let mut idx = 1usize;
    loop {
        if fs::symlink_metadata(&candidate).is_err() {
            match crate::atomic::rename_noreplace(src, &candidate) {
                Ok(()) => {
                    #[cfg(unix)]
                    if let Some(parent) = candidate.parent() {
                        crate::atomic::sync_parent_dir(parent);
                    }
                    return Ok(candidate);
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        candidate = desired_base.with_file_name(format!("{stem}_{idx}{ext}"));
        idx += 1;
        if idx > 100_000 {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!(
                    "exhausted unique filename candidates for {}",
                    desired_base.display()
                ),
            ));
        }
    }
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

/// Storage-only settings shared by ordinary and hidden encryption. An
/// unsplit write returns a one-element output list.
pub struct EncryptRunOptions<'a> {
    pub filter: &'a PathFilterConfig,
    pub split_part_bytes: Option<u64>,
    pub threads: usize,
    pub capture_wipe_plan: bool,
    #[doc(hidden)]
    pub allow_custom_stealth_kdf: bool,
}
impl EncryptRunOptions<'_> {
    fn write(
        &self,
        out: &Path,
        stealth: bool,
        exclusion: Arc<OutputExclusion>,
        run: &mut dyn FnMut(&mut dyn Write) -> Result<(), StorageError>,
    ) -> Result<Vec<PathBuf>, StorageError> {
        if let Some(bytes) = self.split_part_bytes {
            write_split_vault(out, bytes, stealth, Some(exclusion), |w| run(w))
        } else {
            write_vault(out, stealth, Some(&exclusion), |w| run(w))?;
            Ok(vec![out.to_owned()])
        }
    }
}
pub type FilteredEncryptOutput = (
    EncryptSummary,
    VaultMetadata,
    Vec<PathBuf>,
    PackedWipePlan,
    EncryptVerificationMaterial,
);

#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_with_filter(
    sources: &[PathBuf],
    out: &Path,
    password: &[u8],
    opts: &EncryptOptions,
    settings: &EncryptRunOptions<'_>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<FilteredEncryptOutput, StorageError> {
    let mut outputs = vec![];
    let (summary, meta, plan, verify) = encrypt_sources_v5_with_sink(
        settings.filter,
        sources,
        settings.split_part_bytes,
        password,
        opts,
        settings.allow_custom_stealth_kdf,
        settings.threads,
        settings.capture_wipe_plan,
        progress,
        cancel,
        on_skip,
        |exclusion, run| {
            outputs = settings.write(out, opts.stealth, exclusion, run)?;
            Ok(())
        },
    )?;
    Ok((summary, meta, outputs, plan, verify))
}
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_with_filter(
    decoy: &[PathBuf],
    hidden: &[PathBuf],
    out: &Path,
    password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    settings: &EncryptRunOptions<'_>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<HiddenSplitWipeEncryptOutput, StorageError> {
    let mut outputs = vec![];
    let (summary, d, h, plan, verify) = encrypt_hidden_sources_v5_with_sink(
        settings.filter,
        decoy,
        hidden,
        settings.split_part_bytes,
        password,
        hidden_password,
        opts,
        settings.allow_custom_stealth_kdf,
        settings.threads,
        settings.capture_wipe_plan,
        progress,
        cancel,
        on_skip,
        |exclusion, run| {
            outputs = settings.write(out, opts.stealth, exclusion, run)?;
            Ok(())
        },
    )?;
    Ok((summary, d, h, outputs, plan, verify))
}

#[allow(clippy::too_many_arguments)]
fn encrypt_sources_v5_with_sink<F>(
    filter: &PathFilterConfig,
    sources: &[PathBuf],
    split_part_bytes: Option<u64>,
    password: &[u8],
    opts: &EncryptOptions,
    allow_custom_stealth_kdf: bool,
    threads: usize,
    capture_wipe_plan: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
    write_sink: F,
) -> Result<
    (
        EncryptSummary,
        VaultMetadata,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
>
where
    F: FnOnce(
        Arc<OutputExclusion>,
        &mut dyn FnMut(&mut dyn Write) -> Result<(), StorageError>,
    ) -> Result<(), StorageError>,
{
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    if opts.stealth && !allow_custom_stealth_kdf && opts.kdf != rpm_core::STEALTH_KDF_PARAMS {
        return Err(StorageError::Crypto(CryptoError::InvalidFormat(
            "Stealth vaults require the fixed STEALTH_KDF_PARAMS profile (64 MiB / 3 iterations / 4 lanes)".into(),
        )));
    }
    if let Some(part_size) = split_part_bytes {
        validate_split_bounds(part_size, opts.container_size_bytes, opts.reed_solomon)?;
    }

    let (metadata, snapshot) =
        collect_manifest_with_filter(sources, opts.compressed, filter, Some(&cancel))?;
    let metadata = Arc::new(metadata);
    let metadata_filter = Arc::new(snapshot);
    if let Some(part_size) = split_part_bytes {
        if !opts.compressed {
            let min_inner = metadata
                .original_size
                .max(opts.container_size_bytes.unwrap_or(0));
            validate_split_bounds(part_size, Some(min_inner), opts.reed_solomon)?;
        }
    }

    let total_expected = metadata.original_size;
    let exclusion = Arc::new(OutputExclusion::new());
    let exclusion_pack = Arc::clone(&exclusion);
    let mut on_skip_opt = Some(on_skip);
    let mut summary_out: Option<EncryptSummary> = None;
    let mut verify_out: Option<EncryptVerificationMaterial> = None;
    let mut wipe_plan_out = PackedWipePlan::default();
    let source_bytes_read = Arc::new(AtomicU64::new(0));
    let progress_for_pack = Arc::clone(&progress);

    let mut run_enc = |mut vault_writer: &mut dyn Write| -> Result<(), StorageError> {
        let (writer, mut reader) = bounded_pipe(8);
        let sources_owned = sources.to_vec();
        let compress = opts.compressed;
        let cancel_pack = Arc::clone(&cancel);
        let exclusion_pack = Arc::clone(&exclusion_pack);
        let source_read_pack = Arc::clone(&source_bytes_read);
        let progress_pack = Arc::clone(&progress_for_pack);
        let mut on_skip = on_skip_opt
            .take()
            .ok_or_else(|| StorageError::Io(io::Error::other("encrypt sink invoked twice")))?;
        let expected_files = Arc::clone(&metadata);
        let snapshot = Arc::clone(&metadata_filter);
        let packer_handle = thread::spawn(move || -> Result<PackedWipePlan, StorageError> {
            pack_sources_filtered(
                &snapshot,
                &sources_owned,
                writer,
                compress,
                UnpackLimits::default(),
                Some(&cancel_pack),
                Some(&exclusion_pack),
                Some(&expected_files.files),
                capture_wipe_plan,
                |msg| {
                    on_skip(msg);
                },
                |delta| {
                    let read = source_read_pack
                        .fetch_add(delta, Ordering::Relaxed)
                        .saturating_add(delta);
                    if total_expected > 0 {
                        progress_pack(read.min(total_expected.saturating_sub(1)), total_expected);
                    }
                },
            )
        });

        let enc_attempt = if allow_custom_stealth_kdf {
            encrypt_stream_with_threads_for_verify_custom_stealth_kdf(
                &mut reader,
                &mut vault_writer,
                &metadata,
                password,
                opts,
                threads,
                |_| {},
                Some(&cancel),
            )
        } else {
            encrypt_stream_with_threads_for_verify(
                &mut reader,
                &mut vault_writer,
                &metadata,
                password,
                opts,
                threads,
                |_| {},
                Some(&cancel),
            )
        };
        // Drop reader BEFORE joining so early encryption/cancel errors unblock packer cleanly.
        drop(reader);
        let pack_attempt = packer_handle
            .join()
            .map_err(|_| StorageError::Io(std::io::Error::other("packer thread panicked")))?;
        if cancel.load(Ordering::Relaxed) {
            return Err(StorageError::Cancelled);
        }
        match (enc_attempt, pack_attempt) {
            (Ok((summary, verify)), Ok(plan)) => {
                summary_out = Some(summary);
                verify_out = Some(verify);
                wipe_plan_out = plan;
                Ok(())
            }
            (Err(_), Err(StorageError::LimitExceeded(msg))) => {
                Err(StorageError::LimitExceeded(msg))
            }
            (Err(err), _) => Err(StorageError::Crypto(err)),
            (Ok(_), Err(err)) => Err(err),
        }
    };

    write_sink(exclusion, &mut run_enc)?;
    if !cancel.load(Ordering::Relaxed) {
        progress(total_expected, total_expected);
    }
    let summary = summary_out.ok_or_else(|| {
        StorageError::Io(io::Error::other("encryption completed without summary"))
    })?;
    let verify = verify_out.ok_or_else(|| {
        StorageError::Io(io::Error::other(
            "encryption completed without verification material",
        ))
    })?;
    Ok((
        summary,
        Arc::unwrap_or_clone(metadata),
        wipe_plan_out,
        verify,
    ))
}

/// Stream-pack `sources` directly into a Vault v5 archive via an in-memory bounded
/// pipe — zero plaintext temporary archive is ever written to disk.
pub fn encrypt_sources_v5(
    sources: &[PathBuf],
    out_vault: &Path,
    password: &[u8],
    opts: &EncryptOptions,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(EncryptSummary, VaultMetadata), StorageError> {
    encrypt_sources_v5_with_threads(
        sources, out_vault, password, opts, 0, progress, cancel, on_skip,
    )
}

/// Stream-pack `sources` into a Vault v5 archive using `threads` pipeline workers (`0` = auto).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_with_threads(
    sources: &[PathBuf],
    out_vault: &Path,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(EncryptSummary, VaultMetadata), StorageError> {
    let (summary, meta, _, _) = encrypt_sources_v5_with_sink(
        &PathFilterConfig::none(),
        sources,
        None,
        password,
        opts,
        false,
        threads,
        false,
        progress,
        cancel,
        on_skip,
        |exclusion, run| write_vault(out_vault, opts.stealth, Some(&exclusion), |w| run(w)),
    )?;
    Ok((summary, meta))
}

/// Stream-pack `sources` into a Vault v5 archive and capture a verified [`PackedWipePlan`]
/// of the exact files and directories streamed into the vault.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_with_threads_and_wipe_plan(
    sources: &[PathBuf],
    out_vault: &Path,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(EncryptSummary, VaultMetadata, PackedWipePlan), StorageError> {
    let (summary, meta, plan, _) = encrypt_sources_v5_with_threads_for_wipe(
        sources, out_vault, password, opts, threads, progress, cancel, on_skip,
    )?;
    Ok((summary, meta, plan))
}

/// Stream-pack `sources` into a Vault v5 archive, returning both the [`PackedWipePlan`] and
/// zeroized [`EncryptVerificationMaterial`] for mandatory disk readback verification prior to wipe.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_with_threads_for_wipe(
    sources: &[PathBuf],
    out_vault: &Path,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        EncryptSummary,
        VaultMetadata,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
> {
    encrypt_sources_v5_with_sink(
        &PathFilterConfig::none(),
        sources,
        None,
        password,
        opts,
        false,
        threads,
        true,
        progress,
        cancel,
        on_skip,
        |exclusion, run| write_vault(out_vault, opts.stealth, Some(&exclusion), |w| run(w)),
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_with_threads_custom_stealth_kdf(
    sources: &[PathBuf],
    out_vault: &Path,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    capture_wipe_plan: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        EncryptSummary,
        VaultMetadata,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
> {
    encrypt_sources_v5_with_sink(
        &PathFilterConfig::none(),
        sources,
        None,
        password,
        opts,
        true,
        threads,
        capture_wipe_plan,
        progress,
        cancel,
        on_skip,
        |exclusion, run| write_vault(out_vault, opts.stealth, Some(&exclusion), |w| run(w)),
    )
}

/// Stream-pack `sources` directly into a multi-part split Vault v5 volume
/// (`<out_vault_base>.001`, `.002`, ...) with zero temporary merged files on disk.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_split(
    sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    password: &[u8],
    opts: &EncryptOptions,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(EncryptSummary, VaultMetadata, Vec<PathBuf>), StorageError> {
    encrypt_sources_v5_split_with_threads(
        sources,
        out_vault_base,
        part_size_bytes,
        password,
        opts,
        0,
        progress,
        cancel,
        on_skip,
    )
}

/// Stream-pack `sources` into a split Vault v5 volume using `threads` pipeline workers (`0` = auto).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_split_with_threads(
    sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(EncryptSummary, VaultMetadata, Vec<PathBuf>), StorageError> {
    let mut created_parts = Vec::new();
    let (summary, meta, _, _) = encrypt_sources_v5_with_sink(
        &PathFilterConfig::none(),
        sources,
        Some(part_size_bytes),
        password,
        opts,
        false,
        threads,
        false,
        progress,
        cancel,
        on_skip,
        |exclusion, run| {
            created_parts = write_split_vault(
                out_vault_base,
                part_size_bytes,
                opts.stealth,
                Some(exclusion),
                |w| run(w),
            )?;
            Ok(())
        },
    )?;
    Ok((summary, meta, created_parts))
}

/// Stream-pack `sources` into a split Vault v5 volume and capture a verified [`PackedWipePlan`].
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_split_with_threads_and_wipe_plan(
    sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(EncryptSummary, VaultMetadata, Vec<PathBuf>, PackedWipePlan), StorageError> {
    let (summary, meta, parts, plan, _) = encrypt_sources_v5_split_with_threads_for_wipe(
        sources,
        out_vault_base,
        part_size_bytes,
        password,
        opts,
        threads,
        progress,
        cancel,
        on_skip,
    )?;
    Ok((summary, meta, parts, plan))
}

/// Stream-pack `sources` into a split Vault v5 volume, returning both [`PackedWipePlan`] and
/// [`EncryptVerificationMaterial`] for mandatory disk readback verification prior to wipe.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_split_with_threads_for_wipe(
    sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        EncryptSummary,
        VaultMetadata,
        Vec<PathBuf>,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
> {
    let mut created_parts = Vec::new();
    let (summary, meta, wipe_plan, verify) = encrypt_sources_v5_with_sink(
        &PathFilterConfig::none(),
        sources,
        Some(part_size_bytes),
        password,
        opts,
        false,
        threads,
        true,
        progress,
        cancel,
        on_skip,
        |exclusion, run| {
            created_parts = write_split_vault(
                out_vault_base,
                part_size_bytes,
                opts.stealth,
                Some(exclusion),
                |w| run(w),
            )?;
            Ok(())
        },
    )?;
    Ok((summary, meta, created_parts, wipe_plan, verify))
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_sources_v5_split_with_threads_custom_stealth_kdf(
    sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    capture_wipe_plan: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        EncryptSummary,
        VaultMetadata,
        Vec<PathBuf>,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
> {
    let mut created_parts = Vec::new();
    let (summary, meta, wipe_plan, verify) = encrypt_sources_v5_with_sink(
        &PathFilterConfig::none(),
        sources,
        Some(part_size_bytes),
        password,
        opts,
        true,
        threads,
        capture_wipe_plan,
        progress,
        cancel,
        on_skip,
        |exclusion, run| {
            created_parts = write_split_vault(
                out_vault_base,
                part_size_bytes,
                opts.stealth,
                Some(exclusion),
                |w| run(w),
            )?;
            Ok(())
        },
    )?;
    Ok((summary, meta, created_parts, wipe_plan, verify))
}

#[allow(clippy::too_many_arguments)]
fn encrypt_hidden_sources_v5_with_sink<F>(
    filter: &PathFilterConfig,
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    split_part_bytes: Option<u64>,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    allow_custom_stealth_kdf: bool,
    threads: usize,
    capture_wipe_plan: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
    write_sink: F,
) -> Result<
    (
        HiddenEncryptSummary,
        VaultMetadata,
        VaultMetadata,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
>
where
    F: FnOnce(
        Arc<OutputExclusion>,
        &mut dyn FnMut(&mut dyn Write) -> Result<(), StorageError>,
    ) -> Result<(), StorageError>,
{
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    if opts.stealth && !allow_custom_stealth_kdf && opts.kdf != rpm_core::STEALTH_KDF_PARAMS {
        return Err(StorageError::Crypto(CryptoError::InvalidFormat(
            "Stealth vaults require the fixed STEALTH_KDF_PARAMS profile (64 MiB / 3 iterations / 4 lanes)".into(),
        )));
    }
    if let Some(part_size) = split_part_bytes {
        validate_split_bounds(
            part_size,
            Some(opts.container_size_bytes),
            opts.reed_solomon,
        )?;
    }

    let (decoy_meta, snapshot) =
        collect_manifest_with_filter(decoy_sources, opts.decoy_compressed, filter, Some(&cancel))?;
    let decoy_meta = Arc::new(decoy_meta);
    let decoy_meta_filter = Arc::new(snapshot);
    let (hidden_meta, snapshot) = collect_manifest_with_filter(
        hidden_sources,
        opts.hidden_compressed,
        filter,
        Some(&cancel),
    )?;
    let hidden_meta = Arc::new(hidden_meta);
    let hidden_meta_filter = Arc::new(snapshot);
    let total_expected = decoy_meta
        .original_size
        .saturating_add(hidden_meta.original_size);

    let on_skip = Arc::new(Mutex::new(on_skip));
    let exclusion = Arc::new(OutputExclusion::new());
    let exclusion_for_packers = Arc::clone(&exclusion);
    let mut summary_out: Option<HiddenEncryptSummary> = None;
    let mut verify_out: Option<EncryptVerificationMaterial> = None;
    let mut wipe_plan_out = PackedWipePlan::default();

    let source_bytes_read = Arc::new(AtomicU64::new(0));
    let progress_for_packers = Arc::clone(&progress);

    let mut run_enc = |mut vault_writer: &mut dyn Write| -> Result<(), StorageError> {
        let (decoy_writer, mut d_reader) = bounded_pipe(8);
        let (hidden_writer, mut h_reader) = bounded_pipe(8);

        let decoy_owned = decoy_sources.to_vec();
        let decoy_compress = opts.decoy_compressed;
        let cancel_decoy = Arc::clone(&cancel);
        let skip_decoy = Arc::clone(&on_skip);
        let exclusion_decoy = Arc::clone(&exclusion_for_packers);
        let read_decoy = Arc::clone(&source_bytes_read);
        let progress_decoy = Arc::clone(&progress_for_packers);
        let expected_decoy = Arc::clone(&decoy_meta);
        let snapshot = Arc::clone(&decoy_meta_filter);
        let decoy_handle = thread::spawn(move || -> Result<PackedWipePlan, StorageError> {
            pack_sources_filtered(
                &snapshot,
                &decoy_owned,
                decoy_writer,
                decoy_compress,
                UnpackLimits::default(),
                Some(&cancel_decoy),
                Some(&exclusion_decoy),
                Some(&expected_decoy.files),
                capture_wipe_plan,
                |msg| {
                    if let Ok(mut cb) = skip_decoy.lock() {
                        cb(msg);
                    }
                },
                |delta| {
                    let read = read_decoy
                        .fetch_add(delta, Ordering::Relaxed)
                        .saturating_add(delta);
                    if total_expected > 0 {
                        progress_decoy(read.min(total_expected.saturating_sub(1)), total_expected);
                    }
                },
            )
        });

        let hidden_owned = hidden_sources.to_vec();
        let hidden_compress = opts.hidden_compressed;
        let cancel_hidden = Arc::clone(&cancel);
        let skip_hidden = Arc::clone(&on_skip);
        let exclusion_hidden = Arc::clone(&exclusion_for_packers);
        let read_hidden = Arc::clone(&source_bytes_read);
        let progress_hidden = Arc::clone(&progress_for_packers);
        let expected_hidden = Arc::clone(&hidden_meta);
        let snapshot = Arc::clone(&hidden_meta_filter);
        let hidden_handle = thread::spawn(move || -> Result<PackedWipePlan, StorageError> {
            pack_sources_filtered(
                &snapshot,
                &hidden_owned,
                hidden_writer,
                hidden_compress,
                UnpackLimits::default(),
                Some(&cancel_hidden),
                Some(&exclusion_hidden),
                Some(&expected_hidden.files),
                capture_wipe_plan,
                |msg| {
                    if let Ok(mut cb) = skip_hidden.lock() {
                        cb(msg);
                    }
                },
                |delta| {
                    let read = read_hidden
                        .fetch_add(delta, Ordering::Relaxed)
                        .saturating_add(delta);
                    if total_expected > 0 {
                        progress_hidden(read.min(total_expected.saturating_sub(1)), total_expected);
                    }
                },
            )
        });

        let enc_attempt = if allow_custom_stealth_kdf {
            encrypt_hidden_stream_with_threads_for_verify_custom_stealth_kdf(
                &mut d_reader,
                &mut h_reader,
                &mut vault_writer,
                &decoy_meta,
                &hidden_meta,
                decoy_password,
                hidden_password,
                opts,
                threads,
                |_| {},
                |_| {},
                Some(&cancel),
            )
        } else {
            encrypt_hidden_stream_with_threads_for_verify(
                &mut d_reader,
                &mut h_reader,
                &mut vault_writer,
                &decoy_meta,
                &hidden_meta,
                decoy_password,
                hidden_password,
                opts,
                threads,
                |_| {},
                |_| {},
                Some(&cancel),
            )
        };
        // Drop both readers BEFORE joining so early errors unblock either packer cleanly.
        drop(d_reader);
        drop(h_reader);

        let decoy_pack = decoy_handle
            .join()
            .map_err(|_| StorageError::Io(std::io::Error::other("decoy packer panicked")))?;
        let hidden_pack = hidden_handle
            .join()
            .map_err(|_| StorageError::Io(std::io::Error::other("hidden packer panicked")))?;
        if cancel.load(Ordering::Relaxed) {
            return Err(StorageError::Cancelled);
        }

        if let Err(StorageError::LimitExceeded(msg)) = decoy_pack {
            return Err(StorageError::LimitExceeded(msg));
        }
        if let Err(StorageError::LimitExceeded(msg)) = hidden_pack {
            return Err(StorageError::LimitExceeded(msg));
        }

        let (summary, verify) = enc_attempt?;
        let mut combined_plan = decoy_pack?;
        combined_plan.extend(hidden_pack?);
        summary_out = Some(summary);
        verify_out = Some(verify);
        wipe_plan_out = combined_plan;
        Ok(())
    };

    write_sink(exclusion, &mut run_enc)?;
    if !cancel.load(Ordering::Relaxed) {
        progress(total_expected, total_expected);
    }
    let summary = summary_out.ok_or_else(|| {
        StorageError::Io(io::Error::other(
            "hidden encryption completed without summary",
        ))
    })?;
    let verify = verify_out.ok_or_else(|| {
        StorageError::Io(io::Error::other(
            "hidden encryption completed without verification material",
        ))
    })?;
    Ok((
        summary,
        Arc::unwrap_or_clone(decoy_meta),
        Arc::unwrap_or_clone(hidden_meta),
        wipe_plan_out,
        verify,
    ))
}

/// Stream-pack decoy and hidden sources directly into a single fixed-size padded
/// Vault v5 container with plausible deniability (zero temporary plaintext files).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault: &Path,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(HiddenEncryptSummary, VaultMetadata, VaultMetadata), StorageError> {
    encrypt_hidden_sources_v5_with_threads(
        decoy_sources,
        hidden_sources,
        out_vault,
        decoy_password,
        hidden_password,
        opts,
        0,
        progress,
        cancel,
        on_skip,
    )
}

/// Stream-pack decoy and hidden sources using `threads` pipeline workers (`0` = auto).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_with_threads(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault: &Path,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<(HiddenEncryptSummary, VaultMetadata, VaultMetadata), StorageError> {
    let (summary, decoy_meta, hidden_meta, _, _) = encrypt_hidden_sources_v5_with_sink(
        &PathFilterConfig::none(),
        decoy_sources,
        hidden_sources,
        None,
        decoy_password,
        hidden_password,
        opts,
        false,
        threads,
        false,
        progress,
        cancel,
        on_skip,
        |exclusion, run| write_vault(out_vault, opts.stealth, Some(&exclusion), |w| run(w)),
    )?;
    Ok((summary, decoy_meta, hidden_meta))
}

/// Stream-pack decoy and hidden sources into a hidden Vault v5 container and capture
/// a verified [`PackedWipePlan`] covering both compartments.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_with_threads_and_wipe_plan(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault: &Path,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        HiddenEncryptSummary,
        VaultMetadata,
        VaultMetadata,
        PackedWipePlan,
    ),
    StorageError,
> {
    let (summary, decoy_meta, hidden_meta, plan, _) =
        encrypt_hidden_sources_v5_with_threads_for_wipe(
            decoy_sources,
            hidden_sources,
            out_vault,
            decoy_password,
            hidden_password,
            opts,
            threads,
            progress,
            cancel,
            on_skip,
        )?;
    Ok((summary, decoy_meta, hidden_meta, plan))
}

/// Stream-pack decoy and hidden sources into a hidden Vault v5 container, returning both
/// [`PackedWipePlan`] and [`EncryptVerificationMaterial`] for mandatory pre-wipe verification.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_with_threads_for_wipe(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault: &Path,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        HiddenEncryptSummary,
        VaultMetadata,
        VaultMetadata,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
> {
    encrypt_hidden_sources_v5_with_sink(
        &PathFilterConfig::none(),
        decoy_sources,
        hidden_sources,
        None,
        decoy_password,
        hidden_password,
        opts,
        false,
        threads,
        true,
        progress,
        cancel,
        on_skip,
        |exclusion, run| write_vault(out_vault, opts.stealth, Some(&exclusion), |w| run(w)),
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_with_threads_custom_stealth_kdf(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault: &Path,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    capture_wipe_plan: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        HiddenEncryptSummary,
        VaultMetadata,
        VaultMetadata,
        PackedWipePlan,
        EncryptVerificationMaterial,
    ),
    StorageError,
> {
    encrypt_hidden_sources_v5_with_sink(
        &PathFilterConfig::none(),
        decoy_sources,
        hidden_sources,
        None,
        decoy_password,
        hidden_password,
        opts,
        true,
        threads,
        capture_wipe_plan,
        progress,
        cancel,
        on_skip,
        |exclusion, run| write_vault(out_vault, opts.stealth, Some(&exclusion), |w| run(w)),
    )
}

/// Stream-pack decoy and hidden sources directly into a multi-part split Vault v5 container.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_split(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        HiddenEncryptSummary,
        VaultMetadata,
        VaultMetadata,
        Vec<PathBuf>,
    ),
    StorageError,
> {
    encrypt_hidden_sources_v5_split_with_threads(
        decoy_sources,
        hidden_sources,
        out_vault_base,
        part_size_bytes,
        decoy_password,
        hidden_password,
        opts,
        0,
        progress,
        cancel,
        on_skip,
    )
}

/// Stream-pack decoy and hidden sources into a split Vault v5 container using `threads` workers.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_split_with_threads(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        HiddenEncryptSummary,
        VaultMetadata,
        VaultMetadata,
        Vec<PathBuf>,
    ),
    StorageError,
> {
    let mut created_parts = Vec::new();
    let (summary, decoy_meta, hidden_meta, _, _) = encrypt_hidden_sources_v5_with_sink(
        &PathFilterConfig::none(),
        decoy_sources,
        hidden_sources,
        Some(part_size_bytes),
        decoy_password,
        hidden_password,
        opts,
        false,
        threads,
        false,
        progress,
        cancel,
        on_skip,
        |exclusion, run| {
            created_parts = write_split_vault(
                out_vault_base,
                part_size_bytes,
                opts.stealth,
                Some(exclusion),
                |w| run(w),
            )?;
            Ok(())
        },
    )?;
    Ok((summary, decoy_meta, hidden_meta, created_parts))
}

/// Stream-pack decoy and hidden sources into a split hidden Vault v5 container and capture
/// a verified [`PackedWipePlan`] covering both compartments.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_split_with_threads_and_wipe_plan(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<
    (
        HiddenEncryptSummary,
        VaultMetadata,
        VaultMetadata,
        Vec<PathBuf>,
        PackedWipePlan,
    ),
    StorageError,
> {
    let (summary, decoy_meta, hidden_meta, parts, plan, _) =
        encrypt_hidden_sources_v5_split_with_threads_for_wipe(
            decoy_sources,
            hidden_sources,
            out_vault_base,
            part_size_bytes,
            decoy_password,
            hidden_password,
            opts,
            threads,
            progress,
            cancel,
            on_skip,
        )?;
    Ok((summary, decoy_meta, hidden_meta, parts, plan))
}

/// Return tuple for split hidden encryption with wipe plan and post-encryption verification material.
pub type HiddenSplitWipeEncryptOutput = (
    HiddenEncryptSummary,
    VaultMetadata,
    VaultMetadata,
    Vec<PathBuf>,
    PackedWipePlan,
    EncryptVerificationMaterial,
);

/// Stream-pack decoy and hidden sources into a split hidden Vault v5 container, returning both
/// [`PackedWipePlan`] and [`EncryptVerificationMaterial`] for mandatory pre-wipe verification.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_split_with_threads_for_wipe(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<HiddenSplitWipeEncryptOutput, StorageError> {
    let mut created_parts = Vec::new();
    let (summary, decoy_meta, hidden_meta, wipe_plan, verify) =
        encrypt_hidden_sources_v5_with_sink(
            &PathFilterConfig::none(),
            decoy_sources,
            hidden_sources,
            Some(part_size_bytes),
            decoy_password,
            hidden_password,
            opts,
            false,
            threads,
            true,
            progress,
            cancel,
            on_skip,
            |exclusion, run| {
                created_parts = write_split_vault(
                    out_vault_base,
                    part_size_bytes,
                    opts.stealth,
                    Some(exclusion),
                    |w| run(w),
                )?;
                Ok(())
            },
        )?;
    Ok((
        summary,
        decoy_meta,
        hidden_meta,
        created_parts,
        wipe_plan,
        verify,
    ))
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_sources_v5_split_with_threads_custom_stealth_kdf(
    decoy_sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    out_vault_base: &Path,
    part_size_bytes: u64,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    capture_wipe_plan: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
    on_skip: impl FnMut(&str) + Send + 'static,
) -> Result<HiddenSplitWipeEncryptOutput, StorageError> {
    let mut created_parts = Vec::new();
    let (summary, decoy_meta, hidden_meta, wipe_plan, verify) =
        encrypt_hidden_sources_v5_with_sink(
            &PathFilterConfig::none(),
            decoy_sources,
            hidden_sources,
            Some(part_size_bytes),
            decoy_password,
            hidden_password,
            opts,
            true,
            threads,
            capture_wipe_plan,
            progress,
            cancel,
            on_skip,
            |exclusion, run| {
                created_parts = write_split_vault(
                    out_vault_base,
                    part_size_bytes,
                    opts.stealth,
                    Some(exclusion),
                    |w| run(w),
                )?;
                Ok(())
            },
        )?;
    Ok((
        summary,
        decoy_meta,
        hidden_meta,
        created_parts,
        wipe_plan,
        verify,
    ))
}

/// Re-open a freshly written vault (single `.vault` or split `.001..N` volume) from disk and
/// authenticate its headers, key slots, metadata, every AEAD chunk through EOF, Reed-Solomon
/// blocks, and any hidden compartment before allowing irreversible source wiping.
pub fn verify_encrypted_vault_for_wipe(
    vault_path: &Path,
    material: &EncryptVerificationMaterial,
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(), StorageError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(StorageError::Cancelled);
    }
    let mut reader = open_vault_reader(vault_path)?;
    verify_encrypted_vault_reader(&mut reader, material, threads, cancel)?;
    Ok(())
}

/// Stream-decrypt a Vault v5 file directly through AEAD chunk verification into an
/// isolated staging directory inside `output_root`, then atomically promote the
/// verified payload only after all chunks succeed.
pub fn decrypt_vault_v5(
    vault_path: &Path,
    output_root: &Path,
    auth: Auth<'_>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<DecryptSummary, StorageError> {
    decrypt_vault_v5_with_stealth_kdf(
        vault_path,
        output_root,
        auth,
        None,
        &rpm_core::STEALTH_KDF_PARAMS,
        progress,
        cancel,
    )
}

/// Stream-decrypt an entire Vault v5 archive (authenticating every AEAD chunk through EOF)
/// while writing only entries matching `selected_paths` into `output_root`.
pub fn decrypt_vault_selected_v5(
    vault_path: &Path,
    output_root: &Path,
    auth: Auth<'_>,
    selected_paths: &[String],
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<DecryptSummary, StorageError> {
    decrypt_vault_v5_with_stealth_kdf(
        vault_path,
        output_root,
        auth,
        Some(selected_paths),
        &rpm_core::STEALTH_KDF_PARAMS,
        progress,
        cancel,
    )
}

pub fn decrypt_vault_v5_with_stealth_kdf(
    vault_path: &Path,
    output_root: &Path,
    auth: Auth<'_>,
    selected_paths: Option<&[String]>,
    stealth_kdf: &KdfParams,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<DecryptSummary, StorageError> {
    decrypt_vault_v5_with_stealth_kdf_and_threads(
        vault_path,
        output_root,
        auth,
        selected_paths,
        stealth_kdf,
        0,
        progress,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_vault_v5_with_stealth_kdf_and_threads(
    vault_path: &Path,
    output_root: &Path,
    auth: Auth<'_>,
    selected_paths: Option<&[String]>,
    stealth_kdf: &KdfParams,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<DecryptSummary, StorageError> {
    decrypt_vault_v5_with_options(
        vault_path,
        output_root,
        auth,
        selected_paths,
        stealth_kdf,
        threads,
        false,
        progress,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn decrypt_vault_v5_with_options<'a>(
    vault_path: &Path,
    output_root: &Path,
    auth: Auth<'_>,
    selected_paths: Option<&[String]>,
    stealth_kdf: &KdfParams,
    threads: usize,
    allow_expensive_kdf: impl Into<rpm_core::header::KdfPolicy<'a>>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<DecryptSummary, StorageError> {
    let selector = selected_paths
        .map(crate::ArchiveSelector::patterns)
        .transpose()?;
    decrypt_vault_v5_with_selector(
        vault_path,
        output_root,
        auth,
        selector,
        stealth_kdf,
        threads,
        allow_expensive_kdf,
        progress,
        cancel,
    )
}

/// Use an already compiled selection, including literal file names from inspection.
#[allow(clippy::too_many_arguments)]
pub fn decrypt_vault_v5_with_selector<'a>(
    vault_path: &Path,
    output_root: &Path,
    auth: Auth<'_>,
    selected_owned: Option<crate::ArchiveSelector>,
    stealth_kdf: &KdfParams,
    threads: usize,
    allow_expensive_kdf: impl Into<rpm_core::header::KdfPolicy<'a>>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<DecryptSummary, StorageError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    let mut reader = open_vault_reader(vault_path)?;
    let unlocked = unlock_seekable_with_options(
        &mut reader,
        auth,
        stealth_kdf,
        threads,
        allow_expensive_kdf,
        Some(&cancel),
    )?;
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    let metadata = unlocked.metadata().clone();

    let total_expected = metadata.original_size;
    let compressed = unlocked.is_compressed();

    struct DecryptStagingGuard {
        staging_dir: Option<PathBuf>,
        created_dirs: Vec<PathBuf>,
    }

    impl DecryptStagingGuard {
        fn disarm(&mut self) {
            self.staging_dir = None;
            self.created_dirs.clear();
        }
    }

    impl Drop for DecryptStagingGuard {
        fn drop(&mut self) {
            if let Some(dir) = self.staging_dir.take() {
                // Best-effort overwrite of decrypted staging files before unlinking (passes `None`
                // for cancel so user-cancelled decryptions still scrub staging files).
                let _ = SecureWiper::new(1).wipe_folder_cancellable(&dir, None);
                let _ = fs::remove_dir_all(long_fs_path(&dir));
            }
            for dir in &self.created_dirs {
                let _ = fs::remove_dir(dir);
            }
        }
    }

    let created_dirs = create_dir_all_collecting(output_root)?;

    let staging_dir = output_root.join(format!(".rpm_unpack_{}.part", random_hex_6()));
    let mut staging_guard = DecryptStagingGuard {
        staging_dir: None,
        created_dirs,
    };
    crate::atomic::create_private_stage(&staging_dir)?;
    staging_guard.staging_dir = Some(staging_dir.clone());

    let (mut pipe_tx, mut pipe_rx) = bounded_pipe(8);
    let staging_owned = staging_dir.clone();
    let cancel_unpack = Arc::clone(&cancel);
    let progress_unpack = Arc::clone(&progress);
    let unpacked_bytes = Arc::new(AtomicU64::new(0));
    let is_selective = selected_owned.is_some();
    let unpack_handle = thread::spawn(move || -> Result<u64, StorageError> {
        let mut on_bytes = |delta: u64| {
            let done = unpacked_bytes
                .fetch_add(delta, Ordering::Relaxed)
                .saturating_add(delta);
            if total_expected > 0 {
                progress_unpack(done.min(total_expected.saturating_sub(1)), total_expected);
            }
        };
        let count = if let Some(paths) = selected_owned {
            unpack_vault_stream_selected_with_progress(
                &mut pipe_rx,
                &staging_owned,
                compressed,
                &paths,
                UnpackLimits::default(),
                Some(&cancel_unpack),
                &mut on_bytes,
            )?
        } else {
            unpack_vault_stream_with_limits_and_progress(
                &mut pipe_rx,
                &staging_owned,
                compressed,
                UnpackLimits::default(),
                Some(&cancel_unpack),
                &mut on_bytes,
            )?
        };
        // A tar end marker can precede the final authenticated chunk frame.
        let mut scratch = Zeroizing::new([0u8; 8192]);
        loop {
            if cancel_unpack.load(Ordering::Relaxed) {
                return Err(StorageError::Cancelled);
            }
            if pipe_rx.read(&mut *scratch)? == 0 {
                break;
            }
        }
        Ok(count)
    });

    let dec_res = decrypt_unlocked_stream_with_threads(
        &mut reader,
        &mut pipe_tx,
        &unlocked,
        threads,
        |_| {},
        Some(&cancel),
    );
    drop(pipe_tx);

    let unpack_res = unpack_handle
        .join()
        .map_err(|_| StorageError::Io(io::Error::other("unpacker thread panicked")))?;

    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }

    let verified_count = match (dec_res, unpack_res) {
        // Early archive/path/limit rejection closes the pipe while the decryptor is writing.
        (Err(CryptoError::Io(io_err)), Err(unpack_err))
            if io_err.kind() == io::ErrorKind::BrokenPipe =>
        {
            return Err(unpack_err);
        }
        (Err(e), _) => {
            return Err(StorageError::Crypto(e));
        }
        (Ok(_), Err(e)) => {
            return Err(e);
        }
        (Ok(_), Ok(count)) => count,
    };

    let output_path = (|| -> Result<PathBuf, StorageError> {
        let mut top_entries = Vec::new();
        for entry in fs::read_dir(&staging_dir)? {
            top_entries.push(entry?.path());
        }
        if is_selective && verified_count == 0 && top_entries.is_empty() {
            return Err(StorageError::InvalidPath(
                "no matching files found in vault".into(),
            ));
        }
        if top_entries.len() == 1 {
            let single = &top_entries[0];
            let name = single
                .file_name()
                .map(|n| n.to_os_string())
                .unwrap_or_else(|| std::ffi::OsString::from("restored"));
            let target = rename_unique_noreplace(single, &output_root.join(name))?;
            let _ = fs::remove_dir(&staging_dir);
            Ok(target)
        } else {
            let stem = vault_display_stem(vault_path);
            let target = rename_unique_noreplace(&staging_dir, &output_root.join(stem))?;
            Ok(target)
        }
    })()?;

    staging_guard.disarm();
    if !cancel.load(Ordering::Relaxed) {
        progress(total_expected, total_expected);
    }
    Ok(DecryptSummary {
        metadata,
        files_extracted: verified_count,
        output_path,
    })
}

/// Atomically re-key `vault_path` in place using sibling temp file(s) (payload is
/// never decrypted). Works transparently on both single `.vault` files and split volumes.
pub fn rekey_vault_v5(
    vault_path: &Path,
    old_password: &[u8],
    new_password: &[u8],
    old_keyfile: Option<&SecretKey>,
    new_keyfile: Option<&SecretKey>,
    new_kdf: Option<KdfParams>,
    cancel: Option<&AtomicBool>,
) -> Result<(), StorageError> {
    rekey_vault_v5_with_policy(
        vault_path,
        old_password,
        new_password,
        old_keyfile,
        new_keyfile,
        new_kdf,
        false,
        cancel,
    )
}

/// Atomically re-key `vault_path` in place with explicit policy control over expensive header KDFs.
#[allow(clippy::too_many_arguments)]
pub fn rekey_vault_v5_with_policy<'a>(
    vault_path: &Path,
    old_password: &[u8],
    new_password: &[u8],
    old_keyfile: Option<&SecretKey>,
    new_keyfile: Option<&SecretKey>,
    new_kdf: Option<KdfParams>,
    allow_expensive_kdf: impl Into<rpm_core::header::KdfPolicy<'a>>,
    cancel: Option<&AtomicBool>,
) -> Result<(), StorageError> {
    if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
        return Err(StorageError::Cancelled);
    }
    if !vault_path.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "vault file not found: {}",
            vault_path.display()
        )));
    }
    let rekey_opts = RekeyOptions {
        old_password,
        new_password,
        old_keyfile_hash: old_keyfile,
        new_keyfile_hash: new_keyfile,
        new_kdf,
    };
    if let Some(set) = discover_split_parts(vault_path)? {
        if set.part_count() > 1 {
            let old_parts = set.part_paths();
            let part_size = set.part_size_hint();
            let base = set.base.clone();
            write_split_vault_replacing(&base, &old_parts, part_size, false, None, |out_writer| {
                let mut src_reader = SplitVolumeReader::new(set.clone());
                rekey_stream_with_policy(
                    &mut src_reader,
                    out_writer,
                    &rekey_opts,
                    allow_expensive_kdf,
                    cancel,
                )?;
                drop(src_reader); // Crucial on Windows before promoting over existing part files.
                Ok(())
            })?;
            return Ok(());
        }
        // Single-part `.vault.001` has no established split boundary; rewrite in place
        // atomically so a larger KDF header never splits it into a spurious `.002`.
        let single_part = set.first_part().to_path_buf();
        return atomic_write(&single_part, |out_writer| {
            let mut src_reader = BufReader::with_capacity(256 * 1024, File::open(&single_part)?);
            rekey_stream_with_policy(
                &mut src_reader,
                out_writer,
                &rekey_opts,
                allow_expensive_kdf,
                cancel,
            )?;
            drop(src_reader);
            Ok(())
        });
    }
    atomic_write(vault_path, |out_writer| {
        let mut src_reader = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);
        rekey_stream_with_policy(
            &mut src_reader,
            out_writer,
            &rekey_opts,
            allow_expensive_kdf,
            cancel,
        )?;
        drop(src_reader); // Crucial on Windows before `atomic_write` renames over `vault_path`.
        Ok(())
    })
}

/// Repair ciphertext into sibling staging file(s), promoting only after the entire envelope
/// succeeds. Supports single vaults and multi-part split volumes (preserving split layout in place).
pub fn repair_vault_v5(
    vault_path: &Path,
    output_path: Option<&Path>,
    cancel: Arc<AtomicBool>,
) -> Result<rpm_core::RepairReport, StorageError> {
    repair_vault_v5_with_threads(vault_path, output_path, 0, cancel)
}

/// Repair ciphertext using `threads` Reed-Solomon workers (`0` = auto).
pub fn repair_vault_v5_with_threads(
    vault_path: &Path,
    output_path: Option<&Path>,
    threads: usize,
    cancel: Arc<AtomicBool>,
) -> Result<rpm_core::RepairReport, StorageError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    if !vault_path.is_file() {
        return Err(StorageError::InvalidPath(format!(
            "vault file not found: {}",
            vault_path.display()
        )));
    }
    if let Some(out) = output_path {
        if out.is_dir() {
            return Err(StorageError::InvalidPath(format!(
                "repair output path is a directory: {}",
                out.display()
            )));
        }
    }

    let split_set = discover_split_parts(vault_path)?;
    let mut report = None;

    if let Some(out) = output_path {
        if let Some(set) = split_set {
            if path_conflicts_with_split_set(out, &set) {
                return Err(StorageError::InvalidPath(
                    "repair output path cannot overwrite or extend the input split volume set"
                        .into(),
                ));
            }
            atomic_write(out, |writer| {
                let mut input = SplitVolumeReader::new(set.clone());
                report = Some(rpm_core::repair_vault_stream_with_threads(
                    &mut input,
                    writer,
                    Some(&cancel),
                    threads,
                )?);
                drop(input);
                Ok(())
            })?;
            return report.ok_or_else(|| {
                StorageError::Io(io::Error::other("repair completed without report"))
            });
        }

        atomic_write(out, |writer| {
            let mut input = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);
            report = Some(rpm_core::repair_vault_stream_with_threads(
                &mut input,
                writer,
                Some(&cancel),
                threads,
            )?);
            drop(input);
            Ok(())
        })?;
        return report
            .ok_or_else(|| StorageError::Io(io::Error::other("repair completed without report")));
    }

    if let Some(set) = split_set {
        if set.part_count() > 1 {
            let old_parts = set.part_paths();
            let part_size = set.part_size_hint();
            let base = set.base.clone();
            write_split_vault_replacing(&base, &old_parts, part_size, false, None, |writer| {
                let mut input = SplitVolumeReader::new(set.clone());
                report = Some(rpm_core::repair_vault_stream_with_threads(
                    &mut input,
                    writer,
                    Some(&cancel),
                    threads,
                )?);
                drop(input);
                Ok(())
            })?;
            return report.ok_or_else(|| {
                StorageError::Io(io::Error::other("split repair completed without report"))
            });
        }
        let single_part = set.first_part().to_path_buf();
        atomic_write(&single_part, |writer| {
            let mut input = BufReader::with_capacity(256 * 1024, File::open(&single_part)?);
            report = Some(rpm_core::repair_vault_stream_with_threads(
                &mut input,
                writer,
                Some(&cancel),
                threads,
            )?);
            drop(input);
            Ok(())
        })?;
        return report
            .ok_or_else(|| StorageError::Io(io::Error::other("repair completed without report")));
    }

    atomic_write(vault_path, |writer| {
        let mut input = BufReader::with_capacity(256 * 1024, File::open(vault_path)?);
        report = Some(rpm_core::repair_vault_stream_with_threads(
            &mut input,
            writer,
            Some(&cancel),
            threads,
        )?);
        drop(input);
        Ok(())
    })?;
    report.ok_or_else(|| StorageError::Io(io::Error::other("repair completed without report")))
}

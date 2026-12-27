//! Background worker thread launchers bridging `rpm-core`/`rpm-storage` to `egui`.

use std::collections::HashSet;
use std::fs::File;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui;
use rpm_core::{
    diff_metadata_with_options, hash_keyfile_reader, inspect_header_seekable_with_options,
    parse_recovery_secret, Auth, CryptoError, DiffOptions, EncryptOptions, HiddenEncryptOptions,
    IntegrityReport, KdfParams, SecretKey, VaultDiff, VaultInfo, STEALTH_KDF_PARAMS,
};
use rpm_storage::config::AppLanguage;
use rpm_storage::{
    check_compartment_sources, check_vault_integrity_with_parts_threads_and_cancel,
    check_wipe_targets, decrypt_vault_v5_with_options, discover_split_parts,
    encrypt_hidden_sources_v5_with_filter, encrypt_sources_v5_with_filter,
    extract_entry_to_memory_v5_with_options, join_vault_parts_with_overwrite, low_space_for_copy,
    open_vault_reader, path_dedup_key, rekey_vault_v5_with_policy, repair_vault_v5_with_threads,
    split_vault_file, unique_path, unique_split_base, verify_encrypted_vault_for_wipe,
    EncryptRunOptions, LowSpace, PackedWipePlan, PathDedupKey, PathFilterConfig, SecureWiper,
    StorageError, WipePreservedReason, WipeReport,
};
use zeroize::Zeroizing;

use crate::estimator::{scan_sources_sync_with_filter, SourceSizeSummary};
use crate::progress::{TransferMeter, TransferSnapshot};
use crate::queue::{QueuedJob, QueuedJobKind};
use crate::state::{
    ExpensiveKdfPrompt, ExpensiveKdfRetry, SyncChanges, SyncPrompt, UpdateKind, UpdateWords,
    WorkerUpdate,
};

const PROGRESS_INTERVAL: Duration = Duration::from_millis(80);
const MAX_REPORT_ENTRIES: usize = 150;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct WorkerScope {
    pub epoch: u64,
    pub job_id: u64,
}

fn send_scoped(
    tx: &mpsc::Sender<WorkerUpdate>,
    ctx: &egui::Context,
    scope: Option<WorkerScope>,
    msg: WorkerUpdate,
) {
    let wrapped = match scope {
        Some(s) => WorkerUpdate::Scoped {
            epoch: s.epoch,
            job_id: s.job_id,
            update: Box::new(msg),
        },
        None => msg,
    };
    let _ = tx.send(wrapped);
    ctx.request_repaint();
}

/// Warns in the status bar while the job runs, so the user can still cancel it.
fn low_space_notice<'a>(
    lang: AppLanguage,
    tx: &'a mpsc::Sender<WorkerUpdate>,
    ctx: &'a egui::Context,
    scope: Option<WorkerScope>,
) -> impl Fn(LowSpace) + 'a {
    move |low| send_scoped(tx, ctx, scope, WorkerUpdate::Notice(low.message(lang)))
}

fn log_unmatched_excludes(
    filter: &PathFilterConfig,
    lang: AppLanguage,
    tx: &mpsc::Sender<WorkerUpdate>,
    ctx: &egui::Context,
    scope: Option<WorkerScope>,
) {
    let unmatched = filter.unmatched.take();
    if unmatched.is_empty() {
        return;
    }
    let list = unmatched.join(", ");
    let line = match lang {
        AppLanguage::Tr => {
            format!(
                "Uyarı: Bu dışlama desenleri taranan hiçbir dosya veya klasörle eşleşmedi: {list}"
            )
        }
        AppLanguage::En => {
            format!("Warning: These exclusions matched no scanned file or folder: {list}")
        }
    };
    send_scoped(tx, ctx, scope, WorkerUpdate::Log(line));
}

fn log_split_backups(
    vault: &Path,
    lang: AppLanguage,
    tx: &mpsc::Sender<WorkerUpdate>,
    ctx: &egui::Context,
    scope: Option<WorkerScope>,
) {
    if rpm_storage::parse_split_part_path(vault).is_none() {
        return;
    }
    let Ok(paths) = rpm_storage::leftover_split_backups(vault) else {
        return;
    };
    if paths.is_empty() {
        return;
    }
    let files = paths
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let line = match lang {
        AppLanguage::Tr => format!("Uyarı: Bu dosyalar, önceki parola veya kurtarma sözcükleriyle hâlâ açılabilen eski şifreli kopyanın parçalarıdır. Bu yedekleri silebilirsiniz: {files}"),
        AppLanguage::En => format!("Warning: These files hold parts of the previous encrypted copy, which still opens with the previous password or recovery words. These backups can be deleted: {files}"),
    };
    send_scoped(tx, ctx, scope, WorkerUpdate::Log(line));
}

pub(crate) fn spawn_kdf_benchmark_scoped(
    target_ms: u64,
    tx: mpsc::Sender<WorkerUpdate>,
    ctx: egui::Context,
    scope: WorkerScope,
    cancel: Arc<AtomicBool>,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), Some(scope), lang, move || {
        let result =
            rpm_core::autotune_kdf_params(target_ms, Some(&cancel)).map_err(|e| e.to_string());
        send_scoped(
            &tx,
            &ctx,
            Some(scope),
            WorkerUpdate::KdfBenchmarkDone { result },
        );
    });
}

pub(crate) fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "worker thread panicked".into()
    }
}

fn worker_panic_error_msg(detail: &str, lang: AppLanguage) -> String {
    match lang {
        AppLanguage::Tr => format!("Beklenmeyen arka plan hatası: {detail}"),
        AppLanguage::En => format!("Unexpected worker error: {detail}"),
    }
}

pub(crate) fn spawn_guarded_worker<F>(
    tx: mpsc::Sender<WorkerUpdate>,
    ctx: egui::Context,
    scope: Option<WorkerScope>,
    lang: AppLanguage,
    body: F,
) where
    F: FnOnce() + Send + 'static,
{
    let tx_err = tx.clone();
    let ctx_err = ctx.clone();
    if let Err(err) = thread::Builder::new().spawn(move || {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(body)) {
            let detail = panic_payload_message(&*payload);
            send_scoped(
                &tx_err,
                &ctx_err,
                scope,
                WorkerUpdate::Error(worker_panic_error_msg(&detail, lang)),
            );
        }
    }) {
        send_scoped(
            &tx,
            &ctx,
            scope,
            WorkerUpdate::Error(worker_panic_error_msg(&err.to_string(), lang)),
        );
    }
}

fn make_progress_cb(
    tx: mpsc::Sender<WorkerUpdate>,
    ctx: egui::Context,
    scope: Option<WorkerScope>,
    item_index: Option<(usize, usize)>,
) -> Arc<dyn Fn(u64, u64) + Send + Sync> {
    let meter = match item_index {
        Some((cur, tot)) => TransferMeter::with_item(Instant::now(), cur, tot),
        None => TransferMeter::new(Instant::now()),
    };
    let shared = Mutex::new((meter, Option::<Instant>::None));
    Arc::new(move |done: u64, total: u64| {
        let now = Instant::now();
        let Ok(mut guard) = shared.lock() else {
            return;
        };

        let is_final = done >= total;
        let should_send = is_final
            || match guard.1 {
                None => true,
                Some(last) => now.saturating_duration_since(last) >= PROGRESS_INTERVAL,
            };
        if should_send {
            let snap: TransferSnapshot = guard.0.update_at(now, done, total);
            guard.1 = Some(now);
            drop(guard);
            send_scoped(&tx, &ctx, scope, WorkerUpdate::Progress(snap));
        }
    })
}

fn cancelled_status_msg(lang: AppLanguage) -> String {
    crate::i18n::strings(lang).status_cancelled.to_string()
}

fn is_storage_cancelled(err: &StorageError) -> bool {
    matches!(
        err,
        StorageError::Cancelled | StorageError::Crypto(CryptoError::Cancelled)
    )
}

fn load_optional_keyfile(path: Option<&Path>) -> Result<Option<SecretKey>, StorageError> {
    let Some(p) = path else {
        return Ok(None);
    };
    let mut f = File::open(p)?;
    Ok(Some(hash_keyfile_reader(&mut f)?))
}

pub(crate) fn keyfile_error_msg(err: &StorageError, lang: AppLanguage) -> String {
    match lang {
        AppLanguage::Tr => format!("Anahtar dosyası hatası: {err}"),
        AppLanguage::En => format!("Keyfile error: {err}"),
    }
}

/// Format a re-key failure cleanly without exposing padded/hidden container structure.
pub fn format_rekey_error(err: &StorageError, lang: AppLanguage) -> String {
    rekey_failure(err, lang, false)
}

fn rekey_failure(err: &StorageError, lang: AppLanguage, full: bool) -> String {
    if matches!(
        err,
        StorageError::Crypto(CryptoError::UnsupportedOperation(_))
    ) {
        let s = crate::i18n::strings(lang);
        return if full {
            s.rek_full_unsupported
        } else {
            s.rek_unsupported
        }
        .into();
    }
    err.to_string()
}

fn yes_no(flag: bool, lang: AppLanguage) -> &'static str {
    match (lang, flag) {
        (AppLanguage::Tr, true) => "Evet",
        (AppLanguage::Tr, false) => "Hayır",
        (AppLanguage::En, true) => "Yes",
        (AppLanguage::En, false) => "No",
    }
}

/// Format a passwordless structural integrity report for localized GUI display.
pub fn format_integrity_report(rep: &IntegrityReport, lang: AppLanguage) -> String {
    format_integrity_report_with_split(rep, None, lang)
}

/// Format a passwordless structural integrity report with optional split volume part count
/// aligned inside the header summary block.
pub fn format_integrity_report_with_split(
    rep: &IntegrityReport,
    split_parts: Option<usize>,
    lang: AppLanguage,
) -> String {
    if rep.sha256_only {
        let size_label = match lang {
            AppLanguage::Tr => "Dosya boyutu",
            AppLanguage::En => "File size",
        };
        let split_line = match (split_parts, lang) {
            (Some(parts), AppLanguage::Tr) => format!("\nBölünmüş parça: {parts}"),
            (Some(parts), AppLanguage::En) => format!("\nSplit Parts: {parts}"),
            (None, _) => String::new(),
        };
        return format!(
            "{size_label}: {} B{split_line}\nSHA-256: {}\n{}",
            rep.file_size,
            rep.sha256_hex,
            crate::i18n::strings(lang).digest_computed
        );
    }
    let s = crate::i18n::strings(lang);
    let rs = yes_no(rep.has_reed_solomon, lang);
    let kf = yes_no(rep.has_keyfile, lang);
    let rec = yes_no(rep.has_recovery, lang);
    match lang {
        AppLanguage::Tr => {
            let mut extra = if rep.has_reed_solomon {
                format!("\n{:<17} : {}", s.rs_bytes, rep.rs_repaired_bytes)
            } else {
                String::new()
            };
            if let Some(parts) = split_parts {
                extra.push_str(&format!("\nBölünmüş Parça    : {parts}"));
            }
            format!(
                "YAPISAL BÜTÜNLÜK KONTROLÜ (Parolasız — AEAD bütünlüğü doğrulanmadı)\nDosya Boyutu      : {} bayt\nSürüm             : v{}\nAEAD Blok Sayısı  : {}\nAnahtar Dosyası   : {kf}\nKurtarma Slotu    : {rec}\nReed-Solomon      : {rs}{extra}\n\n{}",
                rep.file_size, rep.version, rep.chunk_count, rep.message
            )
        }
        AppLanguage::En => {
            let mut extra = if rep.has_reed_solomon {
                format!("\n{:<16} : {}", s.rs_bytes, rep.rs_repaired_bytes)
            } else {
                String::new()
            };
            if let Some(parts) = split_parts {
                extra.push_str(&format!("\nSplit Parts      : {parts}"));
            }
            format!(
                "STRUCTURAL INTEGRITY CHECK (Passwordless — AEAD ciphertext not authenticated)\nFile Size        : {} bytes\nVersion          : v{}\nChunks           : {}\nKeyfile Slot     : {kf}\nRecovery Slot    : {rec}\nReed-Solomon     : {rs}{extra}\n\n{}",
                rep.file_size, rep.version, rep.chunk_count, rep.message
            )
        }
    }
}

/// Format unlocked Vault v5 metadata for localized GUI display. The files have their own list.
pub fn format_inspect_report(info: &VaultInfo, lang: AppLanguage) -> String {
    format_inspect_report_with_split(info, None, lang)
}

/// Format unlocked Vault v5 metadata with an optional split part count.
pub fn format_inspect_report_with_split(
    info: &VaultInfo,
    split_parts: Option<usize>,
    lang: AppLanguage,
) -> String {
    let m = &info.metadata;
    let mib = (m.original_size as f64) / (1024.0 * 1024.0);
    let kf = yes_no(info.has_keyfile, lang);
    let rec = yes_no(info.has_recovery, lang);
    let mut lines = match lang {
        AppLanguage::Tr => vec![
            "KASA META VERİSİ (v5 Parçalı AEAD)".to_string(),
            format!("Özgün Ad        : {}", m.filename),
            format!("Özgün Boyut     : {} bayt ({mib:.2} MiB)", m.original_size),
            format!("Dosya Sayısı    : {}", m.file_count),
            format!("Oluşturulma     : {}", m.created_at),
            format!(
                "Şifreleme       : {} ({} KiB parça)",
                info.cipher,
                info.chunk_size / 1024
            ),
            format!(
                "Argon2id        : bellek={} KiB, tekrar={}, paralel={}",
                info.argon_memory_kib, info.argon_iterations, info.argon_parallelism
            ),
            format!("Anahtar Dosyası : {kf}"),
            format!("Kurtarma Slotu  : {rec}"),
        ],
        AppLanguage::En => vec![
            "VAULT METADATA (v5 Chunked AEAD)".to_string(),
            format!("Original Name  : {}", m.filename),
            format!("Original Size  : {} bytes ({mib:.2} MiB)", m.original_size),
            format!("File Count     : {}", m.file_count),
            format!("Created        : {}", m.created_at),
            format!(
                "Cipher         : {} ({} KiB chunks)",
                info.cipher,
                info.chunk_size / 1024
            ),
            format!(
                "Argon2id       : mem={} KiB, iters={}, par={}",
                info.argon_memory_kib, info.argon_iterations, info.argon_parallelism
            ),
            format!("Keyfile Bound  : {kf}"),
            format!("Recovery Slot  : {rec}"),
        ],
    };

    match lang {
        AppLanguage::Tr => {
            lines.push(format!(
                "Reed-Solomon    : {}",
                yes_no(info.has_reed_solomon, lang)
            ));
            if info.has_reed_solomon {
                lines.push(format!(
                    "{:<15} : {}",
                    crate::i18n::strings(lang).rs_seen,
                    info.rs_repaired_bytes
                ));
            }
        }
        AppLanguage::En => {
            lines.push(format!(
                "Reed-Solomon   : {}",
                yes_no(info.has_reed_solomon, lang)
            ));
            if info.has_reed_solomon {
                lines.push(format!(
                    "{:<14} : {}",
                    crate::i18n::strings(lang).rs_seen,
                    info.rs_repaired_bytes
                ));
            }
        }
    }
    if info.is_stealth {
        lines.push(match lang {
            AppLanguage::Tr => {
                format!(
                    "Başlık Modu     : {}",
                    crate::i18n::strings(lang).stealth_mode
                )
            }
            AppLanguage::En => {
                format!(
                    "Header Mode    : {}",
                    crate::i18n::strings(lang).stealth_mode
                )
            }
        });
    }
    if let Some(container_size) = info.container_size {
        let container_mib = (container_size as f64) / (1024.0 * 1024.0);
        lines.push(match lang {
            AppLanguage::Tr => {
                format!("Konteyner Boyutu: {container_size} bayt ({container_mib:.2} MiB)")
            }
            AppLanguage::En => {
                format!("Container Size : {container_size} bytes ({container_mib:.2} MiB)")
            }
        });
    }
    if info.is_hidden_compartment {
        lines.push(match lang {
            AppLanguage::Tr => {
                "Bölme           : Gizli Kasa (Makul İnkâr Edilebilirlik)".to_string()
            }
            AppLanguage::En => "Compartment    : Hidden Vault (Plausible Deniability)".to_string(),
        });
    }
    if let Some(parts) = split_parts {
        lines.push(match lang {
            AppLanguage::Tr => format!("Bölünmüş Parça  : {parts}"),
            AppLanguage::En => format!("Split Parts    : {parts}"),
        });
    }

    lines.join("\n")
}

fn format_signed_delta(delta: i128) -> String {
    if delta > 0 {
        format!("+{delta}")
    } else {
        delta.to_string()
    }
}

/// Format a header-only Vault Diff (A -> B) summary & categorized entries for localized GUI display.
pub fn format_diff_report(diff: &VaultDiff, lang: AppLanguage) -> String {
    format_diff_with_options(diff, lang, false)
}
fn format_diff_with_options(diff: &VaultDiff, lang: AppLanguage, ignore_mtime: bool) -> String {
    let s = crate::i18n::strings(lang);
    let criteria = if ignore_mtime {
        s.diff_size
    } else {
        s.diff_metadata
    };
    let mut lines = match lang {
        AppLanguage::Tr => vec![
            "KASA KARŞILAŞTIRMA (A -> B)".to_string(),
            format!(
                "Özet: +{} eklenen, -{} silinen, ~{} değişen, ={} değişmeyen",
                diff.added.len(),
                diff.removed.len(),
                diff.changed.len(),
                diff.unchanged.len()
            ),
        ],
        AppLanguage::En => vec![
            "VAULT DIFF (A -> B)".to_string(),
            format!(
                "Summary: +{} added, -{} removed, ~{} changed, ={} unchanged",
                diff.added.len(),
                diff.removed.len(),
                diff.changed.len(),
                diff.unchanged.len()
            ),
        ],
    };

    lines.push(criteria.to_owned());
    if diff.added.is_empty() && diff.removed.is_empty() && diff.changed.is_empty() {
        lines.push(match lang {
            AppLanguage::Tr => "Fark bulunamadı.".to_string(),
            AppLanguage::En => "No differences found for the selected metadata.".to_string(),
        });
    }

    let push_simple_section =
        |lines: &mut Vec<String>,
         heading_tr: &str,
         heading_en: &str,
         prefix: char,
         entries: &[rpm_core::FileManifestEntry]| {
            if entries.is_empty() {
                return;
            }
            lines.push(String::new());
            match lang {
                AppLanguage::Tr => {
                    lines.push(format!("{heading_tr} ({}):", entries.len()));
                    for entry in entries.iter().take(MAX_REPORT_ENTRIES) {
                        lines.push(format!("  {prefix} {} ({} bayt)", entry.path, entry.size));
                    }
                    if entries.len() > MAX_REPORT_ENTRIES {
                        lines.push(format!(
                            "  ... ve {} girdi daha",
                            entries.len() - MAX_REPORT_ENTRIES
                        ));
                    }
                }
                AppLanguage::En => {
                    lines.push(format!("{heading_en} ({}):", entries.len()));
                    for entry in entries.iter().take(MAX_REPORT_ENTRIES) {
                        lines.push(format!("  {prefix} {} ({} bytes)", entry.path, entry.size));
                    }
                    if entries.len() > MAX_REPORT_ENTRIES {
                        lines.push(format!(
                            "  ... and {} more",
                            entries.len() - MAX_REPORT_ENTRIES
                        ));
                    }
                }
            }
        };

    push_simple_section(&mut lines, "EKLENEN", "ADDED", '+', &diff.added);
    push_simple_section(&mut lines, "SİLİNEN", "REMOVED", '-', &diff.removed);

    if !diff.changed.is_empty() {
        lines.push(String::new());
        match lang {
            AppLanguage::Tr => {
                lines.push(format!("DEĞİŞEN ({}):", diff.changed.len()));
                for entry in diff.changed.iter().take(MAX_REPORT_ENTRIES) {
                    let size_delta = i128::from(entry.after.size) - i128::from(entry.before.size);
                    if ignore_mtime {
                        lines.push(format!(
                            "  ~ {} (boyut: {} -> {} bayt)",
                            entry.after.path, entry.before.size, entry.after.size
                        ));
                        continue;
                    }
                    let mtime_delta = i128::from(entry.after.modified_unix)
                        - i128::from(entry.before.modified_unix);
                    lines.push(format!(
                        "  ~ {} (boyut: {} -> {} bayt [{}], mtime: {} -> {} [{} sn])",
                        entry.after.path,
                        entry.before.size,
                        entry.after.size,
                        format_signed_delta(size_delta),
                        entry.before.modified_unix,
                        entry.after.modified_unix,
                        format_signed_delta(mtime_delta),
                    ));
                }
                if diff.changed.len() > MAX_REPORT_ENTRIES {
                    lines.push(format!(
                        "  ... ve {} girdi daha",
                        diff.changed.len() - MAX_REPORT_ENTRIES
                    ));
                }
            }
            AppLanguage::En => {
                lines.push(format!("CHANGED ({}):", diff.changed.len()));
                for entry in diff.changed.iter().take(MAX_REPORT_ENTRIES) {
                    let size_delta = i128::from(entry.after.size) - i128::from(entry.before.size);
                    if ignore_mtime {
                        lines.push(format!(
                            "  ~ {} (size: {} -> {} bytes)",
                            entry.after.path, entry.before.size, entry.after.size
                        ));
                        continue;
                    }
                    let mtime_delta = i128::from(entry.after.modified_unix)
                        - i128::from(entry.before.modified_unix);
                    lines.push(format!(
                        "  ~ {} (size: {} -> {} bytes [{}], mtime: {} -> {} [{}s])",
                        entry.after.path,
                        entry.before.size,
                        entry.after.size,
                        format_signed_delta(size_delta),
                        entry.before.modified_unix,
                        entry.after.modified_unix,
                        format_signed_delta(mtime_delta),
                    ));
                }
                if diff.changed.len() > MAX_REPORT_ENTRIES {
                    lines.push(format!(
                        "  ... and {} more",
                        diff.changed.len() - MAX_REPORT_ENTRIES
                    ));
                }
            }
        }
    }

    push_simple_section(&mut lines, "DEĞİŞMEYEN", "UNCHANGED", '=', &diff.unchanged);

    lines.join("\n")
}

fn resolve_output_dir(sources: &[PathBuf], output_dir: Option<PathBuf>) -> PathBuf {
    output_dir.unwrap_or_else(|| {
        sources
            .first()
            .and_then(|s| s.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    })
}

/// The first free name for the new vault. `taken` names are promised to other jobs.
pub(crate) fn plan_output_vault(
    sources: &[PathBuf],
    output_dir: Option<PathBuf>,
    split_mode: bool,
    taken: &HashSet<PathDedupKey>,
) -> PathBuf {
    let base_dir = resolve_output_dir(sources, output_dir);
    let base_name = if sources.len() == 1 {
        sources[0]
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "Archive".into())
    } else {
        "Archive".into()
    };
    let free = |path: &Path| is_output_free(path, split_mode, taken);
    let first = base_dir.join(format!("{base_name}.vault"));
    if free(&first) {
        return first;
    }
    (1usize..)
        .map(|n| base_dir.join(format!("{base_name}_{n}.vault")))
        .find(|path| free(path))
        .unwrap_or(first)
}

pub(crate) fn is_output_free(path: &Path, split_mode: bool, taken: &HashSet<PathDedupKey>) -> bool {
    let on_disk = if split_mode {
        unique_split_base(path) != path
    } else {
        unique_path(path) != path
    };
    !on_disk && !taken.contains(&path_dedup_key(path))
}

/// Use the promised path if it is still free. Also returns a note for the status if not.
fn choose_output(
    sources: &[PathBuf],
    output_dir: Option<PathBuf>,
    planned: Option<PathBuf>,
    split_mode: bool,
    lang: AppLanguage,
) -> (PathBuf, Option<String>) {
    let taken = HashSet::new();
    let planned = match planned {
        Some(path) if is_output_free(&path, split_mode, &taken) => return (path, None),
        other => other,
    };
    let path = plan_output_vault(sources, output_dir, split_mode, &taken);
    let Some(planned) = planned else {
        return (path, None);
    };
    let name = |path: &Path| {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        name.into_owned()
    };
    let (old, new) = (name(&planned), name(&path));
    let note = match lang {
        AppLanguage::Tr => format!(
            "Bu ad o arada kullanıldı. Kurtarma kartınızda {old} yazıyorsa {new} olarak düzeltin"
        ),
        AppLanguage::En => format!(
            "The name was taken meanwhile. If your recovery card says {old}, correct it to {new}"
        ),
    };
    (path, Some(note))
}

/// Tells in the status what a plain success message would hide.
fn append_encrypt_notes(
    status: &mut String,
    skipped: &AtomicUsize,
    renamed: Option<String>,
    content_bytes: u64,
    hidden_bytes: u64,
    lang: AppLanguage,
    mut log: impl FnMut(String),
) -> bool {
    let skipped = skipped.load(Ordering::Relaxed);
    if skipped > 0 {
        let label = crate::i18n::strings(lang).upd_skipped;
        status.push_str(&format!(". {label}: {skipped}"));
    }
    let mut warning = skipped > 0;
    if let Some(note) = renamed {
        status.push_str(&format!(". {note}"));
        // The next job in the queue replaces the status at once.
        log(note);
        warning = true;
    }
    warning |= append_large_vault_note(status, content_bytes.max(hidden_bytes), lang, log);
    warning
}

fn append_large_vault_note(
    status: &mut String,
    bytes: u64,
    lang: AppLanguage,
    log: impl FnOnce(String),
) -> bool {
    if !rpm_storage::too_large_for_old_versions(bytes) {
        return false;
    }
    let note = crate::i18n::strings(lang).large_vault_note;
    status.push('\n');
    status.push_str(note);
    log(note.into());
    true
}

fn format_safety_error(err: StorageError, overlap: bool, lang: AppLanguage) -> String {
    if matches!(err, StorageError::InvalidPath(_)) {
        let s = crate::i18n::strings(lang);
        return if overlap {
            s.err_compartment_overlap.to_string()
        } else {
            s.err_wipe_protected_target.to_string()
        };
    }
    err.to_string()
}

fn emit_wipe_report_logs(
    report: &WipeReport,
    tx: &mpsc::Sender<WorkerUpdate>,
    ctx: &egui::Context,
    scope: Option<WorkerScope>,
    lang: AppLanguage,
) {
    for notice in &report.hard_link_notices {
        let msg = match lang {
            AppLanguage::Tr => format!(
                "Üzerine yazma atlandı (sabit bağlantı, {} bağlantı; yalnızca seçilen ad kaldırıldı, diğer bağlantı korundu): {}",
                notice.hard_links,
                notice.path.display()
            ),
            AppLanguage::En => format!(
                "Skipped overwrite (hard link, {} links; unlinked selected path only, other link(s) preserved): {}",
                notice.hard_links,
                notice.path.display()
            ),
        };
        send_scoped(tx, ctx, scope, WorkerUpdate::Log(msg));
    }
    for entry in &report.preserved {
        let msg = match (lang, &entry.reason) {
            (AppLanguage::Tr, WipePreservedReason::IdentityChanged) => format!(
                "Korundu (paketlemeden sonra dosya kimliği değişti): {}",
                entry.path.display()
            ),
            (AppLanguage::Tr, WipePreservedReason::ContentChanged) => format!(
                "Korundu (paketlemeden sonra içeriği değişti): {}",
                entry.path.display()
            ),
            (AppLanguage::Tr, WipePreservedReason::NotArchived) => {
                format!("Korundu (kasaya alınmadı): {}", entry.path.display())
            }
            (AppLanguage::Tr, WipePreservedReason::DirectoryNotEmpty) => format!(
                "Klasör korundu (kasaya alınmayan veya korunan girdiler içeriyor): {}",
                entry.path.display()
            ),
            (AppLanguage::En, WipePreservedReason::IdentityChanged) => format!(
                "Preserved (file identity changed after packing): {}",
                entry.path.display()
            ),
            (AppLanguage::En, WipePreservedReason::ContentChanged) => format!(
                "Preserved (modified after packing): {}",
                entry.path.display()
            ),
            (AppLanguage::En, WipePreservedReason::NotArchived) => {
                format!(
                    "Preserved (not archived in vault): {}",
                    entry.path.display()
                )
            }
            (AppLanguage::En, WipePreservedReason::DirectoryNotEmpty) => format!(
                "Preserved folder (contains unarchived or preserved entries): {}",
                entry.path.display()
            ),
        };
        send_scoped(tx, ctx, scope, WorkerUpdate::Log(msg));
    }
    for (path, err) in &report.errors {
        let warn = match lang {
            AppLanguage::Tr => format!("Güvenli silme uyarısı ({}): {err}", path.display()),
            AppLanguage::En => format!("Wipe warning ({}): {err}", path.display()),
        };
        send_scoped(tx, ctx, scope, WorkerUpdate::Log(warn));
    }
}

fn keyfile_changed(lang: AppLanguage) -> &'static str {
    match lang {
        AppLanguage::Tr => "Anahtar dosyası değişti veya okunamadı. Kaynaklar korundu.",
        AppLanguage::En => "Keyfile changed or inaccessible. Sources preserved.",
    }
}

fn wipe_packed_plan_for_gui(
    plan: &PackedWipePlan,
    wipe_passes: u8,
    tx: &mpsc::Sender<WorkerUpdate>,
    ctx: &egui::Context,
    scope: Option<WorkerScope>,
    cancel: &AtomicBool,
    lang: AppLanguage,
) -> (bool, Option<WipeReport>) {
    let wiper = SecureWiper::new(wipe_passes);
    match wiper.wipe_packed_plan(plan, Some(cancel)) {
        Ok(report) => {
            emit_wipe_report_logs(&report, tx, ctx, scope, lang);
            (report.cancelled, Some(report))
        }
        Err(err) if is_storage_cancelled(&err) => (true, None),
        Err(err) => {
            let warn = match lang {
                AppLanguage::Tr => format!("Güvenli silme uyarısı: {err}"),
                AppLanguage::En => format!("Wipe warning: {err}"),
            };
            send_scoped(tx, ctx, scope, WorkerUpdate::Log(warn));
            (cancel.load(Ordering::Relaxed), None)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_secure_wipe(
    status: &mut String,
    plan: &PackedWipePlan,
    passes: u8,
    tx: &mpsc::Sender<WorkerUpdate>,
    ctx: &egui::Context,
    scope: Option<WorkerScope>,
    cancel: &AtomicBool,
    lang: AppLanguage,
    verify: impl FnOnce() -> Result<(), StorageError>,
    keys_match: impl FnOnce() -> bool,
) -> bool {
    let s = crate::i18n::strings(lang);
    let verification = if cancel.load(Ordering::Relaxed) {
        Err(StorageError::Cancelled)
    } else {
        let line = match lang {
            AppLanguage::Tr => "Güvenli silme öncesi kasa diskten AEAD ile doğrulanıyor...",
            AppLanguage::En => "Verifying written vault from disk (AEAD) before secure wipe...",
        };
        send_scoped(tx, ctx, scope, WorkerUpdate::Log(line.into()));
        verify()
    };
    let (cancelled, report) = match verification {
        Err(err) if is_storage_cancelled(&err) => (true, None),
        Err(err) => {
            status.push_str(&format!(". {} ({err})", s.upd_verify_failed));
            return true;
        }
        Ok(()) if cancel.load(Ordering::Relaxed) => (true, None),
        Ok(()) if !keys_match() => {
            status.push_str(&format!(". {}", keyfile_changed(lang)));
            return true;
        }
        Ok(()) => wipe_packed_plan_for_gui(plan, passes, tx, ctx, scope, cancel, lang),
    };
    if cancelled {
        let count = report.as_ref().map_or(0, |r| r.wiped_files);
        status.push_str(&format!(". {}", s.upd_wipe_cancelled));
        status.push_str(&match lang {
            AppLanguage::Tr => format!(" {count} kaynak dosya silindi."),
            AppLanguage::En => format!(" Wiped {count} source file(s)."),
        });
    }
    append_wipe_notice_suffix(status, report.as_ref(), lang);
    cancelled || report.as_ref().is_none_or(WipeReport::has_notices)
}

fn append_wipe_notice_suffix(status: &mut String, report: Option<&WipeReport>, lang: AppLanguage) {
    let Some(report) = report else {
        return;
    };
    let suffix = if !report.preserved.is_empty() {
        match lang {
            AppLanguage::Tr => " (bazı kaynaklar korundu — günlüğe bakın)",
            AppLanguage::En => " (some sources preserved — see log)",
        }
    } else if !report.hard_link_notices.is_empty() {
        match lang {
            AppLanguage::Tr => " (sabit bağlantı üzerine yazma atlandı — günlüğe bakın)",
            AppLanguage::En => " (hard-link overwrite skipped — see log)",
        }
    } else if !report.errors.is_empty() {
        match lang {
            AppLanguage::Tr => " (güvenli silme uyarıları — günlüğe bakın)",
            AppLanguage::En => " (wipe warnings — see log)",
        }
    } else {
        return;
    };
    status.push_str(suffix);
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_encrypt(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    sources: Vec<PathBuf>,
    password: Zeroizing<String>,
    recovery_entropy: SecretKey,
    keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    compress: bool,
    container_size_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    lang: AppLanguage,
) {
    spawn_encrypt_with_split(
        ctx,
        tx,
        cancel,
        sources,
        password,
        recovery_entropy,
        keyfile,
        output_dir,
        compress,
        container_size_bytes,
        None,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_encrypt_with_split(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    sources: Vec<PathBuf>,
    password: Zeroizing<String>,
    recovery_entropy: SecretKey,
    keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    compress: bool,
    container_size_bytes: Option<u64>,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    lang: AppLanguage,
) {
    spawn_encrypt_with_split_and_threads(
        ctx,
        tx,
        cancel,
        sources,
        password,
        recovery_entropy,
        keyfile,
        output_dir,
        compress,
        container_size_bytes,
        split_part_bytes,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        0,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_encrypt_with_split_and_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    sources: Vec<PathBuf>,
    password: Zeroizing<String>,
    recovery_entropy: SecretKey,
    keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    compress: bool,
    container_size_bytes: Option<u64>,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_encrypt_scoped(
        PathFilterConfig::none(),
        ctx,
        tx,
        cancel,
        None,
        sources,
        password,
        recovery_entropy,
        keyfile,
        output_dir,
        None,
        compress,
        container_size_bytes,
        split_part_bytes,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        threads,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_encrypt_scoped(
    filter: PathFilterConfig,
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    sources: Vec<PathBuf>,
    password: Zeroizing<String>,
    recovery_entropy: SecretKey,
    keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    planned: Option<PathBuf>,
    compress: bool,
    container_size_bytes: Option<u64>,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_encrypt_scoped_with_keyfile_hash(
        filter,
        ctx,
        tx,
        cancel,
        scope,
        sources,
        password,
        recovery_entropy,
        keyfile,
        None,
        output_dir,
        planned,
        compress,
        container_size_bytes,
        split_part_bytes,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        threads,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_encrypt_scoped_with_keyfile_hash(
    filter: PathFilterConfig,
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    sources: Vec<PathBuf>,
    password: Zeroizing<String>,
    recovery_entropy: SecretKey,
    keyfile: Option<PathBuf>,
    prehashed_keyfile: Option<SecretKey>,
    output_dir: Option<PathBuf>,
    planned: Option<PathBuf>,
    compress: bool,
    container_size_bytes: Option<u64>,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        let base_dir = resolve_output_dir(&sources, output_dir.clone());
        if secure_wipe {
            if let Err(e) = check_wipe_targets(sources.iter(), &base_dir, keyfile.iter()) {
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::Error(format_safety_error(e, false, lang)),
                );
                return;
            }
        }
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        let keyfile_hash = if prehashed_keyfile.is_some() {
            prehashed_keyfile
        } else {
            match load_optional_keyfile(keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(keyfile_error_msg(&e, lang)),
                    );
                    return;
                }
            }
        };
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        let opts = EncryptOptions {
            stealth,
            reed_solomon,
            kdf: if stealth {
                rpm_core::STEALTH_KDF_PARAMS
            } else {
                kdf
            },
            chunk_size: rpm_core::constants::DEFAULT_CHUNK_SIZE,
            recovery_key: Some(recovery_entropy),
            keyfile_hash,
            compressed: compress,
            container_size_bytes,
        };

        let keys_match = || {
            rpm_storage::workflow::keyfile_matches(keyfile.as_deref(), opts.keyfile_hash.as_ref())
        };
        if secure_wipe && !keys_match() {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(keyfile_changed(lang).into()),
            );
            return;
        }
        let split = split_part_bytes.is_some();
        let (out_vault, renamed) = choose_output(&sources, output_dir, planned, split, lang);
        let start_log = match (lang, split_part_bytes.is_some()) {
            (AppLanguage::Tr, true) => {
                format!("Parçalı şifreleniyor -> {}.001...", out_vault.display())
            }
            (AppLanguage::Tr, false) => format!("Şifreleniyor -> {}", out_vault.display()),
            (AppLanguage::En, true) => {
                format!("Encrypting (split) -> {}.001...", out_vault.display())
            }
            (AppLanguage::En, false) => format!("Encrypting -> {}", out_vault.display()),
        };
        send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(start_log));

        let progress = make_progress_cb(tx.clone(), ctx.clone(), scope, None);

        let tx_skip = tx.clone();
        let ctx_skip = ctx.clone();
        let skipped = Arc::new(AtomicUsize::new(0));
        let count_skip = Arc::clone(&skipped);
        let on_skip = move |msg: &str| {
            count_skip.fetch_add(1, Ordering::Relaxed);
            let line = match lang {
                AppLanguage::Tr => format!("Atlandı: {msg}"),
                AppLanguage::En => format!("Skipped: {msg}"),
            };
            send_scoped(&tx_skip, &ctx_skip, scope, WorkerUpdate::Log(line));
        };

        let on_low_space = low_space_notice(lang, &tx, &ctx, scope);
        let settings = EncryptRunOptions {
            filter: &filter,
            split_part_bytes,
            threads,
            capture_wipe_plan: secure_wipe,
            allow_custom_stealth_kdf: false,
            on_low_space: Some(&on_low_space),
        };
        let res = encrypt_sources_v5_with_filter(
            &sources,
            &out_vault,
            password.as_bytes(),
            &opts,
            &settings,
            progress,
            Arc::clone(&cancel),
            on_skip,
        )
        .map(|(_, meta, parts, plan, verify)| (meta, parts, plan, secure_wipe.then_some(verify)));
        log_unmatched_excludes(&filter, lang, &tx, &ctx, scope);
        match res {
            Ok((meta, outputs, wipe_plan, verify_material)) => {
                let primary_out = outputs.first().cloned().unwrap_or(out_vault);
                let vault_name = primary_out
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "vault".into());
                let mut status = if split_part_bytes.is_some() {
                    match lang {
                        AppLanguage::Tr => format!(
                            "{} dosya şifrelendi ({} parça) -> {vault_name}",
                            meta.file_count,
                            outputs.len()
                        ),
                        AppLanguage::En => format!(
                            "Encrypted {} file(s) ({} part(s)) -> {vault_name}",
                            meta.file_count,
                            outputs.len()
                        ),
                    }
                } else {
                    match lang {
                        AppLanguage::Tr => {
                            format!("{} dosya şifrelendi -> {vault_name}", meta.file_count)
                        }
                        AppLanguage::En => {
                            format!("Encrypted {} file(s) -> {vault_name}", meta.file_count)
                        }
                    }
                };
                let mut keep_sources = false;
                if let Some(material) = verify_material {
                    keep_sources = finish_secure_wipe(
                        &mut status,
                        &wipe_plan,
                        wipe_passes,
                        &tx,
                        &ctx,
                        scope,
                        &cancel,
                        lang,
                        || {
                            let result = verify_encrypted_vault_for_wipe(
                                &primary_out,
                                &material,
                                threads,
                                Some(&cancel),
                            );
                            drop(material);
                            result
                        },
                        keys_match,
                    );
                }
                let notes = append_encrypt_notes(
                    &mut status,
                    &skipped,
                    renamed,
                    meta.original_size,
                    0,
                    lang,
                    |note| {
                        send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(note));
                    },
                );
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::EncryptDone {
                        status,
                        output_path: primary_out,
                        warning: keep_sources || notes,
                        keep_sources,
                    },
                );
            }
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            ),
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_encrypt_hidden(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    decoy_sources: Vec<PathBuf>,
    hidden_sources: Vec<PathBuf>,
    decoy_password: Zeroizing<String>,
    hidden_password: Zeroizing<String>,
    decoy_recovery_entropy: SecretKey,
    decoy_keyfile: Option<PathBuf>,
    hidden_keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    decoy_compressed: bool,
    hidden_compressed: bool,
    container_size_bytes: u64,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    lang: AppLanguage,
) {
    spawn_encrypt_hidden_with_split(
        ctx,
        tx,
        cancel,
        decoy_sources,
        hidden_sources,
        decoy_password,
        hidden_password,
        decoy_recovery_entropy,
        decoy_keyfile,
        hidden_keyfile,
        output_dir,
        decoy_compressed,
        hidden_compressed,
        container_size_bytes,
        None,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_encrypt_hidden_with_split(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    decoy_sources: Vec<PathBuf>,
    hidden_sources: Vec<PathBuf>,
    decoy_password: Zeroizing<String>,
    hidden_password: Zeroizing<String>,
    decoy_recovery_entropy: SecretKey,
    decoy_keyfile: Option<PathBuf>,
    hidden_keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    decoy_compressed: bool,
    hidden_compressed: bool,
    container_size_bytes: u64,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    lang: AppLanguage,
) {
    spawn_encrypt_hidden_with_split_and_threads(
        ctx,
        tx,
        cancel,
        decoy_sources,
        hidden_sources,
        decoy_password,
        hidden_password,
        decoy_recovery_entropy,
        decoy_keyfile,
        hidden_keyfile,
        output_dir,
        decoy_compressed,
        hidden_compressed,
        container_size_bytes,
        split_part_bytes,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        0,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_encrypt_hidden_with_split_and_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    decoy_sources: Vec<PathBuf>,
    hidden_sources: Vec<PathBuf>,
    decoy_password: Zeroizing<String>,
    hidden_password: Zeroizing<String>,
    decoy_recovery_entropy: SecretKey,
    decoy_keyfile: Option<PathBuf>,
    hidden_keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    decoy_compressed: bool,
    hidden_compressed: bool,
    container_size_bytes: u64,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_encrypt_hidden_scoped(
        PathFilterConfig::none(),
        ctx,
        tx,
        cancel,
        None,
        decoy_sources,
        hidden_sources,
        decoy_password,
        hidden_password,
        decoy_recovery_entropy,
        decoy_keyfile,
        hidden_keyfile,
        output_dir,
        None,
        decoy_compressed,
        hidden_compressed,
        container_size_bytes,
        split_part_bytes,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        threads,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_encrypt_hidden_scoped(
    filter: PathFilterConfig,
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    decoy_sources: Vec<PathBuf>,
    hidden_sources: Vec<PathBuf>,
    decoy_password: Zeroizing<String>,
    hidden_password: Zeroizing<String>,
    decoy_recovery_entropy: SecretKey,
    decoy_keyfile: Option<PathBuf>,
    hidden_keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    planned: Option<PathBuf>,
    decoy_compressed: bool,
    hidden_compressed: bool,
    container_size_bytes: u64,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_encrypt_hidden_scoped_with_keyfile_hashes(
        filter,
        ctx,
        tx,
        cancel,
        scope,
        decoy_sources,
        hidden_sources,
        decoy_password,
        hidden_password,
        decoy_recovery_entropy,
        decoy_keyfile,
        None,
        hidden_keyfile,
        None,
        output_dir,
        planned,
        decoy_compressed,
        hidden_compressed,
        container_size_bytes,
        split_part_bytes,
        stealth,
        reed_solomon,
        secure_wipe,
        wipe_passes,
        kdf,
        threads,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_encrypt_hidden_scoped_with_keyfile_hashes(
    filter: PathFilterConfig,
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    decoy_sources: Vec<PathBuf>,
    hidden_sources: Vec<PathBuf>,
    decoy_password: Zeroizing<String>,
    hidden_password: Zeroizing<String>,
    decoy_recovery_entropy: SecretKey,
    decoy_keyfile: Option<PathBuf>,
    prehashed_decoy_keyfile: Option<SecretKey>,
    hidden_keyfile: Option<PathBuf>,
    prehashed_hidden_keyfile: Option<SecretKey>,
    output_dir: Option<PathBuf>,
    planned: Option<PathBuf>,
    decoy_compressed: bool,
    hidden_compressed: bool,
    container_size_bytes: u64,
    split_part_bytes: Option<u64>,
    stealth: bool,
    reed_solomon: bool,
    secure_wipe: bool,
    wipe_passes: u8,
    kdf: KdfParams,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        if let Err(e) = check_compartment_sources(&decoy_sources, &hidden_sources) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(format_safety_error(e, true, lang)),
            );
            return;
        }
        let base_dir = resolve_output_dir(&decoy_sources, output_dir.clone());
        if secure_wipe {
            if let Err(e) = check_wipe_targets(
                decoy_sources.iter().chain(&hidden_sources),
                &base_dir,
                decoy_keyfile.iter().chain(&hidden_keyfile),
            ) {
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::Error(format_safety_error(e, false, lang)),
                );
                return;
            }
        }
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        let decoy_keyfile_hash = if prehashed_decoy_keyfile.is_some() {
            prehashed_decoy_keyfile
        } else {
            match load_optional_keyfile(decoy_keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(keyfile_error_msg(&e, lang)),
                    );
                    return;
                }
            }
        };
        let hidden_keyfile_hash = if prehashed_hidden_keyfile.is_some() {
            prehashed_hidden_keyfile
        } else {
            match load_optional_keyfile(hidden_keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    let msg = match lang {
                        AppLanguage::Tr => format!("Gizli anahtar dosyası hatası: {e}"),
                        AppLanguage::En => format!("Hidden keyfile error: {e}"),
                    };
                    send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(msg));
                    return;
                }
            }
        };
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        let opts = HiddenEncryptOptions {
            stealth,
            reed_solomon,
            kdf: if stealth {
                rpm_core::STEALTH_KDF_PARAMS
            } else {
                kdf
            },
            chunk_size: rpm_core::constants::DEFAULT_CHUNK_SIZE,
            container_size_bytes,
            decoy_recovery_key: Some(decoy_recovery_entropy),
            decoy_keyfile_hash,
            decoy_compressed,
            hidden_keyfile_hash,
            hidden_compressed,
        };

        let keys_match = || {
            rpm_storage::workflow::keyfile_matches(
                decoy_keyfile.as_deref(),
                opts.decoy_keyfile_hash.as_ref(),
            ) && rpm_storage::workflow::keyfile_matches(
                hidden_keyfile.as_deref(),
                opts.hidden_keyfile_hash.as_ref(),
            )
        };
        if secure_wipe && !keys_match() {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(keyfile_changed(lang).into()),
            );
            return;
        }
        let split = split_part_bytes.is_some();
        let (out_vault, renamed) = choose_output(&decoy_sources, output_dir, planned, split, lang);
        let start_log = match (lang, split_part_bytes.is_some()) {
            (AppLanguage::Tr, true) => format!(
                "Parçalı gizli kasa konteyneri yazılıyor -> {}.001...",
                out_vault.display()
            ),
            (AppLanguage::Tr, false) => {
                format!("Gizli kasa konteyneri yazılıyor -> {}", out_vault.display())
            }
            (AppLanguage::En, true) => format!(
                "Writing split hidden vault container -> {}.001...",
                out_vault.display()
            ),
            (AppLanguage::En, false) => {
                format!("Writing hidden vault container -> {}", out_vault.display())
            }
        };
        send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(start_log));

        let progress = make_progress_cb(tx.clone(), ctx.clone(), scope, None);
        let tx_skip = tx.clone();
        let ctx_skip = ctx.clone();
        let skipped = Arc::new(AtomicUsize::new(0));
        let count_skip = Arc::clone(&skipped);
        let on_skip = move |msg: &str| {
            count_skip.fetch_add(1, Ordering::Relaxed);
            let line = match lang {
                AppLanguage::Tr => format!("Atlandı: {msg}"),
                AppLanguage::En => format!("Skipped: {msg}"),
            };
            send_scoped(&tx_skip, &ctx_skip, scope, WorkerUpdate::Log(line));
        };

        let on_low_space = low_space_notice(lang, &tx, &ctx, scope);
        let settings = EncryptRunOptions {
            filter: &filter,
            split_part_bytes,
            threads,
            capture_wipe_plan: secure_wipe,
            allow_custom_stealth_kdf: false,
            on_low_space: Some(&on_low_space),
        };
        let res = encrypt_hidden_sources_v5_with_filter(
            &decoy_sources,
            &hidden_sources,
            &out_vault,
            decoy_password.as_bytes(),
            hidden_password.as_bytes(),
            &opts,
            &settings,
            progress,
            Arc::clone(&cancel),
            on_skip,
        )
        .map(|(summary, d, h, parts, plan, verify)| {
            (summary, d, h, parts, plan, secure_wipe.then_some(verify))
        });
        log_unmatched_excludes(&filter, lang, &tx, &ctx, scope);
        match res {
            Ok((summary, decoy_meta, hidden_meta, outputs, wipe_plan, verify_material)) => {
                let primary_out = outputs.first().cloned().unwrap_or(out_vault);
                let vault_name = primary_out
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "vault".into());
                let container_mib = (summary.container_size as f64) / (1024.0 * 1024.0);
                let mut status = if split_part_bytes.is_some() {
                    match lang {
                        AppLanguage::Tr => format!(
                            "{} dış + {} gizli dosya şifrelendi ({container_mib:.1} MiB, {} parça) -> {vault_name}",
                            decoy_meta.file_count,
                            hidden_meta.file_count,
                            outputs.len()
                        ),
                        AppLanguage::En => format!(
                            "Encrypted {} decoy + {} hidden file(s) ({container_mib:.1} MiB, {} part(s)) -> {vault_name}",
                            decoy_meta.file_count,
                            hidden_meta.file_count,
                            outputs.len()
                        ),
                    }
                } else {
                    match lang {
                        AppLanguage::Tr => format!(
                            "{} dış + {} gizli dosya şifrelendi ({container_mib:.1} MiB) -> {vault_name}",
                            decoy_meta.file_count, hidden_meta.file_count
                        ),
                        AppLanguage::En => format!(
                            "Encrypted {} decoy + {} hidden file(s) ({container_mib:.1} MiB) -> {vault_name}",
                            decoy_meta.file_count, hidden_meta.file_count
                        ),
                    }
                };
                let mut keep_sources = false;
                if let Some(material) = verify_material {
                    keep_sources = finish_secure_wipe(
                        &mut status,
                        &wipe_plan,
                        wipe_passes,
                        &tx,
                        &ctx,
                        scope,
                        &cancel,
                        lang,
                        || {
                            let result = verify_encrypted_vault_for_wipe(
                                &primary_out,
                                &material,
                                threads,
                                Some(&cancel),
                            );
                            drop(material);
                            result
                        },
                        keys_match,
                    );
                }
                let notes = append_encrypt_notes(
                    &mut status,
                    &skipped,
                    renamed,
                    decoy_meta.original_size,
                    hidden_meta.original_size,
                    lang,
                    |note| {
                        send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(note));
                    },
                );
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::EncryptDone {
                        status,
                        output_path: primary_out,
                        warning: keep_sources || notes,
                        keep_sources,
                    },
                );
            }
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            ),
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_decrypt(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    vaults: Vec<PathBuf>,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    lang: AppLanguage,
) {
    spawn_decrypt_with_threads(
        ctx,
        tx,
        cancel,
        vaults,
        use_recovery,
        secret,
        keyfile,
        output_dir,
        0,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_decrypt_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    vaults: Vec<PathBuf>,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_decrypt_scoped(
        Default::default(),
        ctx,
        tx,
        cancel,
        None,
        vaults,
        use_recovery,
        secret,
        keyfile,
        output_dir,
        threads,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_decrypt_scoped(
    only: Zeroizing<Vec<String>>,
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vaults: Vec<PathBuf>,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    output_dir: Option<PathBuf>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_decrypt_scoped_with_options(
        only,
        ctx,
        tx,
        cancel,
        scope,
        vaults,
        0,
        use_recovery,
        secret,
        keyfile,
        None,
        output_dir,
        threads,
        Default::default(),
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_decrypt_scoped_with_options(
    only: Zeroizing<Vec<String>>,
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vaults: Vec<PathBuf>,
    completed: usize,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    prehashed_keyfile: Option<SecretKey>,
    output_dir: Option<PathBuf>,
    threads: usize,
    mut approvals: crate::state::KdfApprovals,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        let total = completed + vaults.len();
        let cancelled_batch = |completed| {
            if total > 1 {
                WorkerUpdate::BatchDecryptCancelled { completed, total }
            } else {
                WorkerUpdate::Error(cancelled_status_msg(lang))
            }
        };
        if cancel.load(Ordering::Relaxed) {
            send_scoped(&tx, &ctx, scope, cancelled_batch(completed));
            return;
        }
        if vaults.len() > 1 && !only.is_empty() {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(crate::i18n::strings(lang).err_only_multi.into()),
            );
            return;
        }
        let keyfile_hash = if use_recovery {
            None
        } else if prehashed_keyfile.is_some() {
            prehashed_keyfile
        } else {
            match load_optional_keyfile(keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(keyfile_error_msg(&e, lang)),
                    );
                    return;
                }
            }
        };

        let recovery_key = if use_recovery {
            match parse_recovery_secret(&secret) {
                Ok(k) => Some(k),
                Err(e) => {
                    send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string()));
                    return;
                }
            }
        } else {
            None
        };

        let mut ok_count = completed;
        let mut first_output: Option<PathBuf> = None;
        for (idx, vault) in vaults.iter().enumerate() {
            if idx > 0 {
                approvals[0] = Default::default();
            }
            if cancel.load(Ordering::Relaxed) {
                send_scoped(&tx, &ctx, scope, cancelled_batch(ok_count));
                return;
            }
            let root_out = output_dir.clone().unwrap_or_else(|| {
                vault
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."))
            });

            let auth = if let Some(ref rk) = recovery_key {
                Auth::RecoveryKey(rk)
            } else {
                Auth::Password {
                    password: secret.as_bytes(),
                    keyfile_hash: keyfile_hash.as_ref(),
                }
            };

            let item = (total > 1).then_some((ok_count + 1, total));
            let progress = make_progress_cb(tx.clone(), ctx.clone(), scope, item);

            let on_low_space = low_space_notice(lang, &tx, &ctx, scope);
            match decrypt_vault_v5_with_options(
                vault,
                &root_out,
                auth,
                (!only.is_empty()).then_some(only.as_slice()),
                &rpm_core::STEALTH_KDF_PARAMS,
                threads,
                rpm_core::header::KdfPolicy::Interactive(&approvals[0]),
                Some(&on_low_space),
                progress,
                Arc::clone(&cancel),
            ) {
                Ok(summary) => {
                    ok_count += 1;
                    if first_output.is_none() {
                        first_output = Some(summary.output_path.clone());
                    }
                    let line = match lang {
                        AppLanguage::Tr => format!(
                            "Çözüldü: {} ({} dosya) -> {}",
                            vault.display(),
                            summary.files_extracted,
                            summary.output_path.display()
                        ),
                        AppLanguage::En => format!(
                            "Decrypted {} ({} file(s)) -> {}",
                            vault.display(),
                            summary.files_extracted,
                            summary.output_path.display()
                        ),
                    };
                    send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(line));
                }
                Err(StorageError::Crypto(CryptoError::ExpensiveKdf {
                    memory_kib,
                    iterations,
                    parallelism,
                    is_padded,
                })) => {
                    let remaining_vaults = vaults[idx..].to_vec();
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::ExpensiveKdfRequired(ExpensiveKdfPrompt {
                            approvals,
                            memory_kib,
                            iterations,
                            parallelism,
                            is_padded,
                            retry: ExpensiveKdfRetry::Decrypt {
                                only,
                                vaults: remaining_vaults,
                                completed: ok_count,
                                use_recovery,
                                secret,
                                keyfile,
                                keyfile_hash,
                                output_dir,
                            },
                        }),
                    );
                    return;
                }
                Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => {
                    send_scoped(&tx, &ctx, scope, cancelled_batch(ok_count));
                    return;
                }
                Err(e) => {
                    send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string()));
                    return;
                }
            }
        }
        let reveal_target = if total > 1 {
            output_dir.or_else(|| {
                vaults
                    .first()
                    .and_then(|v| {
                        v.parent()
                            .filter(|p| !p.as_os_str().is_empty())
                            .map(Path::to_path_buf)
                    })
                    .or_else(|| Some(PathBuf::from(".")))
            })
        } else {
            first_output.or(output_dir)
        };
        let status = match lang {
            AppLanguage::Tr => format!("{ok_count}/{total} kasa çözüldü"),
            AppLanguage::En => format!("Decrypted {ok_count}/{total} vault(s)"),
        };
        send_scoped(
            &tx,
            &ctx,
            scope,
            WorkerUpdate::DecryptDone {
                status,
                output_path: reveal_target,
            },
        );
    });
}

pub fn spawn_integrity_check(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    vault: PathBuf,
    lang: AppLanguage,
) {
    spawn_integrity_check_with_threads(ctx, tx, vault, 0, lang);
}

pub fn spawn_integrity_check_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    vault: PathBuf,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_integrity_check_scoped(
        ctx,
        tx,
        Arc::new(AtomicBool::new(false)),
        None,
        vault,
        threads,
        lang,
    );
}

pub(crate) fn spawn_integrity_check_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        match check_vault_integrity_with_parts_threads_and_cancel(
            &vault,
            threads,
            Some(cancel.as_ref()),
        ) {
            Ok((rep, split_parts)) => {
                if cancel.load(Ordering::Relaxed) {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(cancelled_status_msg(lang)),
                    );
                    return;
                }
                let text = format_integrity_report_with_split(&rep, split_parts, lang);
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::IntegrityDone {
                        text,
                        ok: rep.ok,
                        sha256_only: rep.sha256_only,
                        vault_path: vault,
                    },
                );
            }
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            ),
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

pub fn spawn_inspect(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    lang: AppLanguage,
) {
    spawn_inspect_with_threads(ctx, tx, vault, use_recovery, secret, keyfile, 0, lang);
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_inspect_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_inspect_scoped(
        ctx,
        tx,
        Arc::new(AtomicBool::new(false)),
        None,
        vault,
        use_recovery,
        secret,
        keyfile,
        threads,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_inspect_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_inspect_scoped_with_options(
        ctx,
        tx,
        cancel,
        scope,
        vault,
        use_recovery,
        secret,
        keyfile,
        threads,
        Default::default(),
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_inspect_scoped_with_options(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    threads: usize,
    approvals: crate::state::KdfApprovals,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        let keyfile_hash = if use_recovery {
            None
        } else {
            match load_optional_keyfile(keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(keyfile_error_msg(&e, lang)),
                    );
                    return;
                }
            }
        };
        let recovery_key = if use_recovery {
            match parse_recovery_secret(&secret) {
                Ok(k) => Some(k),
                Err(e) => {
                    send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string()));
                    return;
                }
            }
        } else {
            None
        };
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        let mut reader = match open_vault_reader(&vault) {
            Ok(r) => r,
            Err(e) => {
                send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string()));
                return;
            }
        };
        let split_parts = reader.is_split().then_some(reader.part_count());
        let auth = if let Some(ref rk) = recovery_key {
            Auth::RecoveryKey(rk)
        } else {
            Auth::Password {
                password: secret.as_bytes(),
                keyfile_hash: keyfile_hash.as_ref(),
            }
        };

        match inspect_header_seekable_with_options(
            &mut reader,
            auth,
            &STEALTH_KDF_PARAMS,
            threads,
            rpm_core::header::KdfPolicy::Interactive(&approvals[0]),
            Some(cancel.as_ref()),
        ) {
            Ok(info) => {
                if cancel.load(Ordering::Relaxed) {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(cancelled_status_msg(lang)),
                    );
                    return;
                }
                let text = format_inspect_report_with_split(&info, split_parts, lang);
                let status = match (lang, info.is_hidden_compartment) {
                    (AppLanguage::Tr, true) => "Gizli kasa açıldı",
                    (AppLanguage::Tr, false) => "Kasa açıldı",
                    (AppLanguage::En, true) => "Hidden vault opened",
                    (AppLanguage::En, false) => "Vault opened",
                };
                let manifest = info.metadata.files.clone();
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::InspectDone {
                        text,
                        status: status.into(),
                        manifest,
                        vault_path: vault.clone(),
                    },
                );
            }
            Err(CryptoError::ExpensiveKdf {
                memory_kib,
                iterations,
                parallelism,
                is_padded,
            }) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::ExpensiveKdfRequired(ExpensiveKdfPrompt {
                    approvals,
                    memory_kib,
                    iterations,
                    parallelism,
                    is_padded,
                    retry: ExpensiveKdfRetry::Inspect {
                        vault,
                        use_recovery,
                        secret,
                        keyfile,
                    },
                }),
            ),
            Err(e) if matches!(e, CryptoError::Cancelled) || cancel.load(Ordering::Relaxed) => {
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::Error(cancelled_status_msg(lang)),
                )
            }
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

pub struct VaultDiffTarget {
    pub path: PathBuf,
    pub use_recovery: bool,
    pub secret: Zeroizing<String>,
    pub keyfile: Option<PathBuf>,
}

pub enum DiffTargetB {
    Vault(VaultDiffTarget),
    LocalFolder {
        path: PathBuf,
        respect_rpmignore: bool,
    },
}
impl DiffTargetB {
    pub(crate) fn path(&self) -> &Path {
        match self {
            Self::Vault(v) => &v.path,
            Self::LocalFolder { path, .. } => path,
        }
    }
}

pub(crate) fn spawn_audit_scoped(
    tx: mpsc::Sender<WorkerUpdate>,
    ctx: egui::Context,
    scope: Option<WorkerScope>,
    paths: Vec<PathBuf>,
    opts: rpm_storage::AuditOptions,
    lang: AppLanguage,
    cancel: Arc<AtomicBool>,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        let last = Mutex::new(None::<Instant>);
        let progress_tx = tx.clone();
        let progress_ctx = ctx.clone();
        let progress = Arc::new(move |p: rpm_storage::AuditProgress| {
            let now = Instant::now();
            let Ok(mut previous) = last.lock() else {
                return;
            };
            if p.vaults_done < p.vaults_total
                && previous.is_some_and(|t| now.duration_since(t) < PROGRESS_INTERVAL)
            {
                return;
            }
            *previous = Some(now);
            let snap = TransferSnapshot {
                fraction: p.vaults_done as f32 / p.vaults_total.max(1) as f32,
                bytes_done: p.current_bytes,
                bytes_total: p.current_total,
                bytes_per_sec: None,
                eta: None,
                item_index: Some(((p.vaults_done + 1).min(p.vaults_total), p.vaults_total)),
            };
            send_scoped(
                &progress_tx,
                &progress_ctx,
                scope,
                WorkerUpdate::Progress(snap),
            );
        });
        let update = match rpm_storage::audit_paths(&paths, &opts, progress, cancel) {
            Ok(r) => WorkerUpdate::AuditDone(r),
            Err(StorageError::Cancelled) => WorkerUpdate::Error(cancelled_status_msg(lang)),
            Err(e) => WorkerUpdate::Error(e.to_string()),
        };
        send_scoped(&tx, &ctx, scope, update);
    });
}

enum DiffUnlockError {
    Cancelled,
    ExpensiveKdf {
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
        is_padded: bool,
    },
    Message(String),
}

fn unlock_vault_header_for_diff(
    label: &str,
    target: &VaultDiffTarget,
    threads: usize,
    allow_expensive_kdf: rpm_core::header::KdfPolicy<'_>,
    cancel: &AtomicBool,
    lang: AppLanguage,
) -> Result<VaultInfo, DiffUnlockError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(DiffUnlockError::Cancelled);
    }
    let prefix = match lang {
        AppLanguage::Tr => format!("Kasa {label}"),
        AppLanguage::En => format!("Vault {label}"),
    };
    if !target.path.is_file() {
        return Err(DiffUnlockError::Message(match lang {
            AppLanguage::Tr => format!("{prefix}: dosya bulunamadı: {}", target.path.display()),
            AppLanguage::En => format!("{prefix}: vault not found: {}", target.path.display()),
        }));
    }
    let keyfile_hash = if target.use_recovery {
        None
    } else {
        load_optional_keyfile(target.keyfile.as_deref()).map_err(|e| {
            DiffUnlockError::Message(format!("{prefix}: {}", keyfile_error_msg(&e, lang)))
        })?
    };
    let recovery_key = if target.use_recovery {
        Some(
            parse_recovery_secret(&target.secret)
                .map_err(|e| DiffUnlockError::Message(format!("{prefix}: {e}")))?,
        )
    } else {
        None
    };
    if cancel.load(Ordering::Relaxed) {
        return Err(DiffUnlockError::Cancelled);
    }

    let mut reader = open_vault_reader(&target.path)
        .map_err(|e| DiffUnlockError::Message(format!("{prefix}: {e}")))?;
    let auth = if let Some(ref rk) = recovery_key {
        Auth::RecoveryKey(rk)
    } else {
        Auth::Password {
            password: target.secret.as_bytes(),
            keyfile_hash: keyfile_hash.as_ref(),
        }
    };
    inspect_header_seekable_with_options(
        &mut reader,
        auth,
        &STEALTH_KDF_PARAMS,
        threads,
        allow_expensive_kdf,
        Some(cancel),
    )
    .map_err(|e| match e {
        CryptoError::Cancelled => DiffUnlockError::Cancelled,
        CryptoError::ExpensiveKdf {
            memory_kib,
            iterations,
            parallelism,
            is_padded,
        } => DiffUnlockError::ExpensiveKdf {
            memory_kib,
            iterations,
            parallelism,
            is_padded,
        },
        _ if cancel.load(Ordering::Relaxed) => DiffUnlockError::Cancelled,
        other => DiffUnlockError::Message(format!("{prefix}: {other}")),
    })
}

pub fn spawn_vault_diff(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    vault_a: VaultDiffTarget,
    vault_b: VaultDiffTarget,
    lang: AppLanguage,
) {
    spawn_vault_diff_with_threads(ctx, tx, vault_a, vault_b, 0, lang);
}

pub fn spawn_vault_diff_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    vault_a: VaultDiffTarget,
    vault_b: VaultDiffTarget,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_vault_diff_with_options(
        ctx,
        tx,
        vault_a,
        DiffTargetB::Vault(vault_b),
        false,
        threads,
        lang,
    );
}

pub fn spawn_vault_diff_with_options(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    vault_a: VaultDiffTarget,
    target_b: DiffTargetB,
    ignore_mtime: bool,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_vault_diff_scoped_with_options(
        ctx,
        tx,
        Arc::default(),
        None,
        vault_a,
        target_b,
        ignore_mtime,
        threads,
        Default::default(),
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_vault_diff_scoped_with_options(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault_a: VaultDiffTarget,
    target_b: DiffTargetB,
    ignore_mtime: bool,
    threads: usize,
    approvals: crate::state::KdfApprovals,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        let mut skipped = 0usize;
        let manifests = (|| {
            // The folder may have changed while waiting for KDF consent.
            if let DiffTargetB::LocalFolder { path, .. } = &target_b {
                if !rpm_storage::is_real_directory(path) {
                    return Err(DiffUnlockError::Message(
                        crate::i18n::strings(lang).audit_invalid.into(),
                    ));
                }
            }
            let a = unlock_vault_header_for_diff(
                "A",
                &vault_a,
                threads,
                rpm_core::header::KdfPolicy::Interactive(&approvals[0]),
                &cancel,
                lang,
            )?
            .metadata;
            match &target_b {
                DiffTargetB::Vault(v) => {
                    let b = unlock_vault_header_for_diff(
                        "B",
                        v,
                        threads,
                        rpm_core::header::KdfPolicy::Interactive(&approvals[1]),
                        &cancel,
                        lang,
                    )?
                    .metadata;
                    Ok((a, b))
                }
                DiffTargetB::LocalFolder {
                    path,
                    respect_rpmignore,
                } => {
                    let filter = PathFilterConfig {
                        respect_rpmignore: *respect_rpmignore,
                        ..PathFilterConfig::none()
                    };
                    let folder = rpm_storage::collect_directory_contents_manifest_with_filter(
                        path,
                        &filter,
                        Some(&cancel),
                        &mut |_| skipped += 1,
                    )
                    .map_err(|e| match e {
                        StorageError::Cancelled => DiffUnlockError::Cancelled,
                        _ => DiffUnlockError::Message(e.to_string()),
                    })?;
                    Ok(rpm_storage::align_vault_and_folder_manifests(&a, &folder))
                }
            }
        })();
        let (a, b) = match manifests {
            Ok(pair) => pair,
            Err(err) => {
                let update = match err {
                    DiffUnlockError::Cancelled => WorkerUpdate::Error(cancelled_status_msg(lang)),
                    DiffUnlockError::Message(e) => WorkerUpdate::Error(e),
                    DiffUnlockError::ExpensiveKdf {
                        memory_kib,
                        iterations,
                        parallelism,
                        is_padded,
                    } => WorkerUpdate::ExpensiveKdfRequired(ExpensiveKdfPrompt {
                        approvals,
                        memory_kib,
                        iterations,
                        parallelism,
                        is_padded,
                        retry: ExpensiveKdfRetry::Diff {
                            vault_a,
                            target_b,
                            ignore_mtime,
                        },
                    }),
                };
                send_scoped(&tx, &ctx, scope, update);
                return;
            }
        };
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        match diff_metadata_with_options(&a, &b, DiffOptions { ignore_mtime }) {
            Ok(diff) => {
                let export = crate::state::DiffExportData {
                    diff,
                    label_a: vault_a.path.to_string_lossy().into_owned(),
                    label_b: target_b.path().to_string_lossy().into_owned(),
                    ignore_mtime,
                };
                let diff = &export.diff;
                if cancel.load(Ordering::Relaxed) {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(cancelled_status_msg(lang)),
                    );
                    return;
                }
                let mut text = format_diff_with_options(diff, lang, ignore_mtime);
                if skipped > 0 {
                    text.push_str(&format!(
                        "\n{}: {skipped}",
                        crate::i18n::strings(lang).diff_skipped
                    ));
                }
                let status = match lang {
                    AppLanguage::Tr => format!(
                        "Karşılaştırma tamamlandı: +{} -{} ~{} ={}",
                        diff.added.len(),
                        diff.removed.len(),
                        diff.changed.len(),
                        diff.unchanged.len()
                    ),
                    AppLanguage::En => format!(
                        "Comparison complete: +{} -{} ~{} ={}",
                        diff.added.len(),
                        diff.removed.len(),
                        diff.changed.len(),
                        diff.unchanged.len()
                    ),
                };
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::DiffDone {
                        text,
                        status,
                        export,
                    },
                );
            }
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_selective_extract(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    selected_paths: Vec<String>,
    output_dir: Option<PathBuf>,
    lang: AppLanguage,
) {
    spawn_selective_extract_with_threads(
        ctx,
        tx,
        cancel,
        vault,
        use_recovery,
        secret,
        keyfile,
        selected_paths,
        output_dir,
        0,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_selective_extract_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    selected_paths: Vec<String>,
    output_dir: Option<PathBuf>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_selective_extract_scoped(
        ctx,
        tx,
        cancel,
        None,
        vault,
        use_recovery,
        secret,
        keyfile,
        selected_paths,
        output_dir,
        threads,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_selective_extract_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    selected_paths: Vec<String>,
    output_dir: Option<PathBuf>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_selective_extract_scoped_with_options(
        ctx,
        tx,
        cancel,
        scope,
        vault,
        use_recovery,
        secret,
        keyfile,
        selected_paths,
        output_dir,
        threads,
        Default::default(),
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_selective_extract_scoped_with_options(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    use_recovery: bool,
    secret: Zeroizing<String>,
    keyfile: Option<PathBuf>,
    selected_paths: Vec<String>,
    output_dir: Option<PathBuf>,
    threads: usize,
    approvals: crate::state::KdfApprovals,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        let keyfile_hash = if use_recovery {
            None
        } else {
            match load_optional_keyfile(keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(keyfile_error_msg(&e, lang)),
                    );
                    return;
                }
            }
        };
        let recovery_key = if use_recovery {
            match parse_recovery_secret(&secret) {
                Ok(k) => Some(k),
                Err(e) => {
                    send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string()));
                    return;
                }
            }
        } else {
            None
        };
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        let root_out = output_dir.clone().unwrap_or_else(|| {
            vault
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("."))
        });

        let auth = if let Some(ref rk) = recovery_key {
            Auth::RecoveryKey(rk)
        } else {
            Auth::Password {
                password: secret.as_bytes(),
                keyfile_hash: keyfile_hash.as_ref(),
            }
        };

        let progress = make_progress_cb(tx.clone(), ctx.clone(), scope, None);

        let selector = match rpm_storage::ArchiveSelector::literal_paths(&selected_paths) {
            Ok(selector) => selector,
            Err(err) => {
                send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(err.to_string()));
                return;
            }
        };
        let on_low_space = low_space_notice(lang, &tx, &ctx, scope);
        match rpm_storage::workflow::decrypt_vault_v5_with_selector(
            &vault,
            &root_out,
            auth,
            Some(selector),
            &rpm_core::STEALTH_KDF_PARAMS,
            threads,
            rpm_core::header::KdfPolicy::Interactive(&approvals[0]),
            Some(&on_low_space),
            progress,
            Arc::clone(&cancel),
        ) {
            Ok(summary) => {
                let msg = match lang {
                    AppLanguage::Tr => format!(
                        "{} seçili dosya çıkarıldı -> {}",
                        summary.files_extracted,
                        summary.output_path.display()
                    ),
                    AppLanguage::En => format!(
                        "Extracted {} selected file(s) -> {}",
                        summary.files_extracted,
                        summary.output_path.display()
                    ),
                };
                send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(msg.clone()));
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::DecryptDone {
                        status: msg,
                        output_path: Some(summary.output_path),
                    },
                );
            }
            Err(StorageError::Crypto(CryptoError::ExpensiveKdf {
                memory_kib,
                iterations,
                parallelism,
                is_padded,
            })) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::ExpensiveKdfRequired(ExpensiveKdfPrompt {
                    approvals,
                    memory_kib,
                    iterations,
                    parallelism,
                    is_padded,
                    retry: ExpensiveKdfRetry::SelectiveExtract {
                        vault,
                        use_recovery,
                        secret,
                        keyfile,
                        selected_paths,
                        output_dir,
                    },
                }),
            ),
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            ),
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_rekey(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    vault: PathBuf,
    old_password: Zeroizing<String>,
    new_password: Zeroizing<String>,
    old_keyfile: Option<PathBuf>,
    new_keyfile: Option<PathBuf>,
    new_kdf: KdfParams,
    lang: AppLanguage,
) {
    spawn_rekey_scoped(
        ctx,
        tx,
        cancel,
        None,
        vault,
        old_password,
        new_password,
        old_keyfile,
        new_keyfile,
        new_kdf,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_rekey_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    old_password: Zeroizing<String>,
    new_password: Zeroizing<String>,
    old_keyfile: Option<PathBuf>,
    new_keyfile: Option<PathBuf>,
    new_kdf: KdfParams,
    lang: AppLanguage,
) {
    spawn_rekey_scoped_with_options(
        ctx,
        tx,
        cancel,
        scope,
        vault,
        old_password,
        new_password,
        old_keyfile,
        new_keyfile,
        new_kdf,
        Default::default(),
        lang,
    );
}

/// The vault's own KDF values if `new_kdf` would weaken them. The unlock proves them later.
fn stronger_vault_kdf(vault: &Path, new_kdf: &KdfParams) -> Option<KdfParams> {
    let mut reader = open_vault_reader(vault).ok()?;
    let (header, ..) = rpm_core::header::read_header_and_meta(&mut reader).ok()?;
    let old = header.kdf_params().for_rekey();
    let weaker = new_kdf.memory_kib < old.memory_kib || new_kdf.iterations < old.iterations;
    weaker.then_some(old)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_rekey_scoped_with_options(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    old_password: Zeroizing<String>,
    new_password: Zeroizing<String>,
    old_keyfile: Option<PathBuf>,
    new_keyfile: Option<PathBuf>,
    new_kdf: KdfParams,
    approvals: crate::state::KdfApprovals,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        let old_kf = match load_optional_keyfile(old_keyfile.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::Error(keyfile_error_msg(&e, lang)),
                );
                return;
            }
        };
        if let Some(path) = new_keyfile.as_deref() {
            if let Err(e) = rpm_storage::workflow::check_rekey_keyfile(&vault, path) {
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::Error(format_rekey_error(&e, lang)),
                );
                return;
            }
        }
        let new_kf = match load_optional_keyfile(new_keyfile.as_deref()) {
            Ok(k) => k,
            Err(e) => {
                let msg = match lang {
                    AppLanguage::Tr => format!("Yeni anahtar dosyası hatası: {e}"),
                    AppLanguage::En => format!("New keyfile error: {e}"),
                };
                send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(msg));
                return;
            }
        };
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }

        let primary_vault = match primary_replacement_path(&vault) {
            Ok(path) => path,
            Err(e) => {
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::Error(format_rekey_error(&e, lang)),
                );
                return;
            }
        };

        if let Some(low) = low_space_for_copy(&primary_vault, None, true) {
            low_space_notice(lang, &tx, &ctx, scope)(low);
        }
        let kept = stronger_vault_kdf(&primary_vault, &new_kdf);
        match rekey_vault_v5_with_policy(
            &primary_vault,
            old_password.as_bytes(),
            new_password.as_bytes(),
            old_kf.as_ref(),
            new_kf.as_ref(),
            Some(kept.unwrap_or(new_kdf)),
            rpm_core::header::KdfPolicy::Interactive(&approvals[0]),
            Some(&cancel),
        ) {
            Ok(()) => {
                log_split_backups(&primary_vault, lang, &tx, &ctx, scope);
                if let Some(kdf) = kept {
                    let mib = kdf.memory_kib / 1024;
                    let rounds = kdf.iterations;
                    let line = match lang {
                        AppLanguage::Tr => format!(
                            "Kasanın Argon2 değeri Ayarlar'dakinden güçlü olduğu için korundu: {mib} MiB, {rounds} tekrar"
                        ),
                        AppLanguage::En => format!(
                            "Kept the vault's Argon2 values because Settings are weaker: {mib} MiB, {rounds} iterations"
                        ),
                    };
                    send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(line));
                }
                let status = match lang {
                    AppLanguage::Tr => {
                        format!("Anahtar güncelleme tamamlandı: {}", primary_vault.display())
                    }
                    AppLanguage::En => format!("Re-key complete: {}", primary_vault.display()),
                };
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::RekeyDone {
                        status,
                        vault_path: primary_vault,
                    },
                );
            }
            Err(StorageError::Crypto(CryptoError::ExpensiveKdf {
                memory_kib,
                iterations,
                parallelism,
                is_padded,
            })) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::ExpensiveKdfRequired(ExpensiveKdfPrompt {
                    approvals,
                    memory_kib,
                    iterations,
                    parallelism,
                    is_padded,
                    retry: ExpensiveKdfRetry::Rekey {
                        vault: primary_vault,
                        old_password,
                        new_password,
                        old_keyfile,
                        new_keyfile,
                        new_kdf,
                    },
                }),
            ),
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            ),
            Err(e) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(format_rekey_error(&e, lang)),
            ),
        }
    });
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_preview(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    gen: u64,
    target: VaultDiffTarget,
    path: String,
    lang: AppLanguage,
) {
    spawn_preview_with_threads(ctx, tx, cancel, gen, target, path, 0, lang);
}

#[allow(clippy::too_many_arguments)]
pub fn spawn_preview_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    gen: u64,
    target: VaultDiffTarget,
    path: String,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_preview_scoped(ctx, tx, cancel, None, gen, target, path, threads, lang);
}

pub(crate) fn spawn_guarded_preview_worker<F>(
    tx: mpsc::Sender<WorkerUpdate>,
    ctx: egui::Context,
    scope: Option<WorkerScope>,
    gen: u64,
    lang: AppLanguage,
    body: F,
) where
    F: FnOnce() + Send + 'static,
{
    let tx_spawn_err = tx.clone();
    let ctx_spawn_err = ctx.clone();
    let tx_panic = tx.clone();
    let ctx_panic = ctx.clone();
    if let Err(err) = thread::Builder::new().spawn(move || {
        if let Err(payload) = catch_unwind(AssertUnwindSafe(body)) {
            let detail = panic_payload_message(&*payload);
            send_scoped(
                &tx_panic,
                &ctx_panic,
                scope,
                WorkerUpdate::PreviewError {
                    gen,
                    message: worker_panic_error_msg(&detail, lang),
                    cancelled: false,
                },
            );
        }
    }) {
        send_scoped(
            &tx_spawn_err,
            &ctx_spawn_err,
            scope,
            WorkerUpdate::PreviewError {
                gen,
                message: worker_panic_error_msg(&err.to_string(), lang),
                cancelled: false,
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_preview_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    gen: u64,
    target: VaultDiffTarget,
    path: String,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_preview_scoped_with_options(
        ctx,
        tx,
        cancel,
        scope,
        gen,
        target,
        path,
        threads,
        Default::default(),
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_preview_scoped_with_options(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    gen: u64,
    target: VaultDiffTarget,
    path: String,
    threads: usize,
    approvals: crate::state::KdfApprovals,
    lang: AppLanguage,
) {
    spawn_guarded_preview_worker(tx.clone(), ctx.clone(), scope, gen, lang, move || {
        let s = crate::i18n::strings(lang);
        let result = (|| {
            if cancel.load(Ordering::Relaxed) {
                return Err(StorageError::Cancelled);
            }
            let recovery = target
                .use_recovery
                .then(|| parse_recovery_secret(&target.secret))
                .transpose()
                .map_err(StorageError::from)?;
            let key = if recovery.is_none() {
                load_optional_keyfile(target.keyfile.as_deref())?
            } else {
                None
            };
            if cancel.load(Ordering::Relaxed) {
                return Err(StorageError::Cancelled);
            }
            let auth = match recovery.as_ref() {
                Some(key) => Auth::RecoveryKey(key),
                None => Auth::Password {
                    password: target.secret.as_bytes(),
                    keyfile_hash: key.as_ref(),
                },
            };
            extract_entry_to_memory_v5_with_options(
                &target.path,
                auth,
                &path,
                rpm_storage::DEFAULT_PREVIEW_MAX_BYTES,
                &rpm_core::STEALTH_KDF_PARAMS,
                threads,
                rpm_core::header::KdfPolicy::Interactive(&approvals[0]),
                make_progress_cb(tx.clone(), ctx.clone(), scope, None),
                Arc::clone(&cancel),
            )
        })();
        let msg = match result {
            Ok(_bytes) if cancel.load(Ordering::Relaxed) => WorkerUpdate::PreviewError {
                gen,
                message: s.preview_cancelled.into(),
                cancelled: true,
            },
            Ok(bytes) => WorkerUpdate::PreviewDone {
                gen,
                path,
                bytes,
                status: s.preview_ready.into(),
            },
            Err(StorageError::Crypto(CryptoError::ExpensiveKdf {
                memory_kib,
                iterations,
                parallelism,
                is_padded,
            })) => WorkerUpdate::ExpensiveKdfRequired(ExpensiveKdfPrompt {
                approvals,
                memory_kib,
                iterations,
                parallelism,
                is_padded,
                retry: ExpensiveKdfRetry::Preview {
                    vault: target.path,
                    use_recovery: target.use_recovery,
                    secret: target.secret,
                    keyfile: target.keyfile,
                    entry_path: path,
                },
            }),
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => {
                WorkerUpdate::PreviewError {
                    gen,
                    message: s.preview_cancelled.into(),
                    cancelled: true,
                }
            }
            Err(StorageError::LimitExceeded(_)) => WorkerUpdate::PreviewError {
                gen,
                message: s.preview_limit.into(),
                cancelled: false,
            },
            Err(err) => WorkerUpdate::PreviewError {
                gen,
                message: format!("{} ({err})", s.preview_failed),
                cancelled: false,
            },
        };
        send_scoped(&tx, &ctx, scope, msg);
    });
}

fn primary_replacement_path(path: &Path) -> Result<PathBuf, StorageError> {
    let real = rpm_storage::replacement_path(path)?;
    Ok(match discover_split_parts(&real)? {
        Some(set) => set.first_part().to_path_buf(),
        None => real,
    })
}

pub fn spawn_repair(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    path: PathBuf,
    cancel: Arc<AtomicBool>,
    lang: AppLanguage,
) {
    spawn_repair_with_threads(ctx, tx, path, cancel, 0, lang);
}

pub fn spawn_repair_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    path: PathBuf,
    cancel: Arc<AtomicBool>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_repair_scoped(ctx, tx, path, cancel, None, threads, lang);
}

pub(crate) fn spawn_repair_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    path: PathBuf,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    threads: usize,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        let s = crate::i18n::strings(lang);
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(s.repair_cancelled.into()),
            );
            return;
        }
        let primary_path = if path.is_file() {
            match primary_replacement_path(&path) {
                Ok(primary) => primary,
                Err(e) => {
                    send_scoped(
                        &tx,
                        &ctx,
                        scope,
                        WorkerUpdate::Error(format!("{}: {e}", s.repair_error)),
                    );
                    return;
                }
            }
        } else {
            path
        };
        if let Some(low) = low_space_for_copy(&primary_path, None, true) {
            low_space_notice(lang, &tx, &ctx, scope)(low);
        }
        let msg =
            match repair_vault_v5_with_threads(&primary_path, None, threads, Arc::clone(&cancel)) {
                Ok(r) => WorkerUpdate::RepairDone {
                    text: match lang {
                        AppLanguage::Tr => format!(
                            "{}: {} ({} blok kontrol edildi)",
                            s.repair_done, r.repaired_bytes, r.blocks_checked
                        ),
                        AppLanguage::En => format!(
                            "{}: {} ({} blocks checked)",
                            s.repair_done, r.repaired_bytes, r.blocks_checked
                        ),
                    },
                    vault_path: primary_path,
                },
                Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => {
                    WorkerUpdate::Error(s.repair_cancelled.into())
                }
                Err(StorageError::Crypto(CryptoError::UnsupportedOperation(_))) => {
                    WorkerUpdate::Error(s.repair_requires_rs.into())
                }
                Err(StorageError::Crypto(CryptoError::InvalidFormat(_))) => {
                    WorkerUpdate::Error(s.repair_invalid.into())
                }
                Err(StorageError::Crypto(CryptoError::Io(e)))
                    if e.kind() == std::io::ErrorKind::InvalidData =>
                {
                    WorkerUpdate::Error(s.repair_invalid.into())
                }
                Err(e) => WorkerUpdate::Error(format!("{}: {e}", s.repair_error)),
            };
        if let WorkerUpdate::RepairDone { vault_path, .. } = &msg {
            log_split_backups(vault_path, lang, &tx, &ctx, scope);
        }
        send_scoped(&tx, &ctx, scope, msg);
    });
}

pub fn spawn_source_scan(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    gen: u64,
    outer_sources: Vec<PathBuf>,
    hidden_sources: Vec<PathBuf>,
) {
    spawn_source_scan_scoped(
        ctx,
        tx,
        cancel,
        gen,
        outer_sources,
        hidden_sources,
        PathFilterConfig::none(),
        None,
    );
}

pub(crate) fn spawn_guarded_source_scan_worker<F>(
    tx: mpsc::Sender<WorkerUpdate>,
    ctx: egui::Context,
    cancel: Arc<AtomicBool>,
    gen: u64,
    scope: Option<WorkerScope>,
    body: F,
) where
    F: FnOnce() + Send + 'static,
{
    let tx_spawn_err = tx.clone();
    let ctx_spawn_err = ctx.clone();
    let cancel_spawn_err = Arc::clone(&cancel);
    let tx_panic = tx.clone();
    let ctx_panic = ctx.clone();
    let cancel_panic = Arc::clone(&cancel);
    if thread::Builder::new()
        .spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(body));
            if res.is_err() && !cancel_panic.load(Ordering::Relaxed) {
                send_scoped(
                    &tx_panic,
                    &ctx_panic,
                    scope,
                    WorkerUpdate::SourceScanDone {
                        gen,
                        outer: SourceSizeSummary::default(),
                        hidden: SourceSizeSummary::default(),
                    },
                );
            }
        })
        .is_err()
        && !cancel_spawn_err.load(Ordering::Relaxed)
    {
        send_scoped(
            &tx_spawn_err,
            &ctx_spawn_err,
            scope,
            WorkerUpdate::SourceScanDone {
                gen,
                outer: SourceSizeSummary::default(),
                hidden: SourceSizeSummary::default(),
            },
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_source_scan_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    gen: u64,
    outer_sources: Vec<PathBuf>,
    hidden_sources: Vec<PathBuf>,
    filter: PathFilterConfig,
    scope: Option<WorkerScope>,
) {
    let cancel_run = Arc::clone(&cancel);
    spawn_guarded_source_scan_worker(tx.clone(), ctx.clone(), cancel, gen, scope, move || {
        let Some(outer) = scan_sources_sync_with_filter(&outer_sources, &filter, &cancel_run)
        else {
            return;
        };
        let hidden = if hidden_sources.is_empty() {
            SourceSizeSummary::default()
        } else {
            let Some(h) = scan_sources_sync_with_filter(&hidden_sources, &filter, &cancel_run)
            else {
                return;
            };
            h
        };
        if !cancel_run.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::SourceScanDone { gen, outer, hidden },
            );
        }
    });
}

pub fn spawn_split_vault(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    vault: PathBuf,
    output_dir: Option<PathBuf>,
    part_size_bytes: u64,
    lang: AppLanguage,
) {
    spawn_split_vault_scoped(
        ctx,
        tx,
        cancel,
        None,
        vault,
        output_dir,
        part_size_bytes,
        lang,
    );
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_split_vault_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    vault: PathBuf,
    output_dir: Option<PathBuf>,
    part_size_bytes: u64,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        let progress = make_progress_cb(tx.clone(), ctx.clone(), scope, None);
        if let Some(low) = low_space_for_copy(&vault, output_dir.as_deref(), false) {
            low_space_notice(lang, &tx, &ctx, scope)(low);
        }
        match split_vault_file(
            &vault,
            output_dir.as_deref(),
            part_size_bytes,
            progress,
            Arc::clone(&cancel),
        ) {
            Ok(parts) => {
                let first_part = parts[0].clone();
                let first_name = first_part
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "vault.001".into());
                let status = match lang {
                    AppLanguage::Tr => {
                        format!("Kasa {} parçaya bölündü -> {first_name}", parts.len())
                    }
                    AppLanguage::En => {
                        format!("Split vault into {} part(s) -> {first_name}", parts.len())
                    }
                };
                send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(status.clone()));
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::SplitDone { status, first_part },
                );
            }
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            ),
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

pub fn spawn_join_vault(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    part: PathBuf,
    output_path: Option<PathBuf>,
    lang: AppLanguage,
) {
    spawn_join_vault_scoped(ctx, tx, cancel, None, part, output_path, false, lang);
}

pub(crate) fn spawn_split_recover_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: WorkerScope,
    journal: PathBuf,
    lang: AppLanguage,
) {
    let scope = Some(scope);
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            let update = WorkerUpdate::Error(cancelled_status_msg(lang));
            return send_scoped(&tx, &ctx, scope, update);
        }
        // Recovery only renames files. Once started it runs to the end.
        let update = match rpm_storage::recover_split_volume_with_retry(&journal) {
            Ok(done) => {
                let restored = done.restored;
                let text = match (lang, done.kept_new) {
                    (AppLanguage::Tr, true) => "Yarım kalan işlem yeni kasayı tamamlamıştı, yeni kasa korundu. O işlemde verdiğiniz parolayla açılır. Yeni kurtarma sözcüklerini görmediyseniz kasayı yeniden güncelleyin.".to_owned(),
                    (AppLanguage::En, true) => "The interrupted operation had already completed the new vault, so it was kept. It opens with the password of that operation. If you did not see new recovery words, update the vault again.".to_owned(),
                    (AppLanguage::Tr, false) => {
                        format!("Yarım kalan işlem temizlendi. Geri yüklenen parça: {restored}")
                    }
                    (AppLanguage::En, false) => {
                        format!("Interrupted operation cleaned up. Parts restored: {restored}")
                    }
                };
                if let Some(vault) = &done.vault {
                    log_split_backups(vault, lang, &tx, &ctx, scope);
                }
                match done.vault {
                    Some(vault_path) => WorkerUpdate::RepairDone { text, vault_path },
                    None => WorkerUpdate::DecryptDone {
                        status: text,
                        output_path: None,
                    },
                }
            }
            Err(err) => WorkerUpdate::Error(match lang {
                AppLanguage::Tr => format!("Parçalar kurtarılamadı, günlük korundu: {err}"),
                AppLanguage::En => format!("Parts not recovered, journal kept: {err}"),
            }),
        };
        send_scoped(&tx, &ctx, scope, update);
    });
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_join_vault_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    part: PathBuf,
    output_path: Option<PathBuf>,
    overwrite: bool,
    lang: AppLanguage,
) {
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        if cancel.load(Ordering::Relaxed) {
            send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            );
            return;
        }
        let progress = make_progress_cb(tx.clone(), ctx.clone(), scope, None);
        if let Some(low) = low_space_for_copy(&part, output_path.as_deref(), false) {
            low_space_notice(lang, &tx, &ctx, scope)(low);
        }
        match join_vault_parts_with_overwrite(
            &part,
            output_path.as_deref(),
            overwrite,
            progress,
            Arc::clone(&cancel),
        ) {
            Ok((out_path, total_bytes)) => {
                let out_name = out_path
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "vault".into());
                let status = match lang {
                    AppLanguage::Tr => format!(
                        "Parçalar birleştirildi -> {out_name} ({})",
                        crate::progress::format_bytes(total_bytes)
                    ),
                    AppLanguage::En => format!(
                        "Joined parts -> {out_name} ({})",
                        crate::progress::format_bytes(total_bytes)
                    ),
                };
                send_scoped(&tx, &ctx, scope, WorkerUpdate::Log(status.clone()));
                send_scoped(
                    &tx,
                    &ctx,
                    scope,
                    WorkerUpdate::JoinDone {
                        status,
                        output_path: out_path,
                    },
                );
            }
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => send_scoped(
                &tx,
                &ctx,
                scope,
                WorkerUpdate::Error(cancelled_status_msg(lang)),
            ),
            Err(e) => send_scoped(&tx, &ctx, scope, WorkerUpdate::Error(e.to_string())),
        }
    });
}

pub fn spawn_queued_job(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    job: QueuedJob,
    lang: AppLanguage,
) -> &'static str {
    spawn_queued_job_with_threads(ctx, tx, cancel, job, 0, lang)
}

pub fn spawn_queued_job_with_threads(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    job: QueuedJob,
    threads: usize,
    lang: AppLanguage,
) -> &'static str {
    spawn_queued_job_scoped(ctx, tx, cancel, None, job, threads, lang)
}

pub(crate) fn spawn_queued_job_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: Option<WorkerScope>,
    job: QueuedJob,
    threads: usize,
    lang: AppLanguage,
) -> &'static str {
    let s = crate::i18n::strings(lang);
    match job.kind {
        QueuedJobKind::Encrypt {
            filter,
            sources,
            password,
            recovery_entropy,
            keyfile,
            keyfile_hash,
            output_dir,
            planned_output,
            compress,
            container_size_bytes,
            split_part_bytes,
            stealth,
            reed_solomon,
            secure_wipe,
            wipe_passes,
            kdf,
        } => {
            spawn_encrypt_scoped_with_keyfile_hash(
                filter,
                ctx,
                tx,
                cancel,
                scope,
                sources,
                password,
                recovery_entropy,
                keyfile,
                keyfile_hash,
                output_dir,
                planned_output,
                compress,
                container_size_bytes,
                split_part_bytes,
                stealth,
                reed_solomon,
                secure_wipe,
                wipe_passes,
                kdf,
                threads,
                lang,
            );
            s.status_enc_running
        }
        QueuedJobKind::EncryptHidden {
            filter,
            decoy_sources,
            hidden_sources,
            decoy_password,
            hidden_password,
            decoy_recovery_entropy,
            decoy_keyfile,
            decoy_keyfile_hash,
            hidden_keyfile,
            hidden_keyfile_hash,
            output_dir,
            planned_output,
            decoy_compressed,
            hidden_compressed,
            container_size_bytes,
            split_part_bytes,
            stealth,
            reed_solomon,
            secure_wipe,
            wipe_passes,
            kdf,
        } => {
            spawn_encrypt_hidden_scoped_with_keyfile_hashes(
                filter,
                ctx,
                tx,
                cancel,
                scope,
                decoy_sources,
                hidden_sources,
                decoy_password,
                hidden_password,
                decoy_recovery_entropy,
                decoy_keyfile,
                decoy_keyfile_hash,
                hidden_keyfile,
                hidden_keyfile_hash,
                output_dir,
                planned_output,
                decoy_compressed,
                hidden_compressed,
                container_size_bytes,
                split_part_bytes,
                stealth,
                reed_solomon,
                secure_wipe,
                wipe_passes,
                kdf,
                threads,
                lang,
            );
            s.status_enc_hidden_running
        }
        QueuedJobKind::Decrypt {
            only,
            vaults,
            use_recovery,
            secret,
            keyfile,
            keyfile_hash,
            output_dir,
        } => {
            spawn_decrypt_scoped_with_options(
                only,
                ctx,
                tx,
                cancel,
                scope,
                vaults,
                0,
                use_recovery,
                secret,
                keyfile,
                keyfile_hash,
                output_dir,
                threads,
                Default::default(),
                lang,
            );
            s.status_dec_running
        }
        QueuedJobKind::Repair { path } => {
            spawn_repair_scoped(ctx, tx, path, cancel, scope, threads, lang);
            s.repair_running
        }
        QueuedJobKind::IntegrityCheck { path } => {
            spawn_integrity_check_scoped(ctx, tx, cancel, scope, path, threads, lang);
            s.status_checking_integrity
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpm_storage::encrypt_sources_v5_with_threads_and_wipe_plan;

    #[test]
    fn encryption_notes_use_final_content_size() {
        for lang in [AppLanguage::En, AppLanguage::Tr] {
            let limit = 64 << 30;
            for (outer, hidden, expected) in [
                (limit, 0, false),
                (limit + 1, 0, true),
                (limit, limit, false),
                (1, limit + 1, true),
                (limit + 1, 1, true),
            ] {
                let mut status = String::new();
                let mut logs = vec![];
                let warned = append_encrypt_notes(
                    &mut status,
                    &AtomicUsize::new(0),
                    None,
                    outer,
                    hidden,
                    lang,
                    |note| logs.push(note),
                );
                let note = crate::i18n::strings(lang).large_vault_note;
                assert_eq!(warned, expected);
                assert_eq!(status.contains(note), expected);
                assert_eq!(logs.iter().any(|line| line == note), expected);
            }
        }
    }

    #[test]
    fn split_backup_warning_precedes_rekey_done_in_both_languages() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        std::fs::write(&src, vec![1; 80000]).unwrap();
        let opts = EncryptOptions {
            kdf: KdfParams::fast_test(),
            compressed: false,
            ..Default::default()
        };
        let (_, _, parts) = rpm_storage::encrypt_sources_v5_split(
            &[src],
            &dir.path().join("a.vault"),
            65536,
            b"pw",
            &opts,
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let bak = "a.vault.003.rpm_bak_deadbeef0001.003.part";
        std::fs::write(dir.path().join(bak), b"old").unwrap();
        for (lang, expected) in [
            (AppLanguage::Tr, "önceki parola"),
            (AppLanguage::En, "previous password"),
        ] {
            let (tx, rx) = mpsc::channel();
            spawn_rekey(
                egui::Context::default(),
                tx,
                Arc::default(),
                parts[1].clone(),
                Zeroizing::new("pw".into()),
                Zeroizing::new("pw".into()),
                None,
                None,
                KdfParams::fast_test(),
                lang,
            );
            let mut warned = false;
            loop {
                match rx.recv_timeout(Duration::from_secs(10)).unwrap() {
                    WorkerUpdate::Log(line) => {
                        warned |= line.contains(bak) && line.contains(expected)
                    }
                    WorkerUpdate::RekeyDone { .. } => break,
                    WorkerUpdate::Error(_) => panic!("rekey failed"),
                    _ => {}
                }
            }
            assert!(warned);
        }
    }

    fn packed_plan_for_test(sources: &[PathBuf], vault: &Path) -> PackedWipePlan {
        encrypt_sources_v5_with_threads_and_wipe_plan(
            sources,
            vault,
            b"test password",
            &EncryptOptions {
                kdf: KdfParams::fast_test(),
                ..Default::default()
            },
            1,
            Arc::new(|_, _| {}),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .unwrap()
        .2
    }

    #[test]
    fn recovery_update_allows_the_keyfile_removal_described_in_the_gui() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("source.vault");
        let source = dir.path().join("source");
        let added = dir.path().join("added");
        std::fs::write(&source, "one").unwrap();
        std::fs::write(&added, "two").unwrap();
        let recovery = rpm_core::generate_recovery_entropy();
        rpm_storage::encrypt_sources_v5(
            &[source],
            &vault,
            b"old",
            &EncryptOptions {
                kdf: KdfParams::fast_test(),
                recovery_key: Some(recovery.clone()),
                keyfile_hash: Some(rpm_core::generate_recovery_entropy()),
                ..Default::default()
            },
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let (tx, rx) = mpsc::channel();
        spawn_update_scoped(
            Default::default(),
            tx,
            Arc::default(),
            WorkerScope {
                epoch: 1,
                job_id: 1,
            },
            crate::state::UpdateRetryRequest {
                vault: vault.clone(),
                output: None,
                password: Zeroizing::new("new".into()),
                keyfile: None,
                words: crate::state::UpdateWords::Unlock(recovery),
                kind: crate::state::UpdateKind::Edit {
                    additions: vec![added],
                    prefix: Default::default(),
                    removals: Default::default(),
                    replace: false,
                    wipe: false,
                },
                filter: Default::default(),
                passes: 1,
                approvals: Default::default(),
            },
            1,
            AppLanguage::En,
        );
        loop {
            if let WorkerUpdate::Scoped { update, .. } =
                rx.recv_timeout(Duration::from_secs(10)).unwrap()
            {
                match *update {
                    WorkerUpdate::UpdateDone { .. } => break,
                    WorkerUpdate::Progress(_) | WorkerUpdate::Log(_) => {}
                    _ => panic!("expected recovery update to finish"),
                }
            }
        }
        rpm_core::unlock_seekable(
            &mut open_vault_reader(&vault).unwrap(),
            Auth::Password {
                password: b"new",
                keyfile_hash: None,
            },
        )
        .unwrap();
    }

    #[test]
    fn split_recovery_reports_a_missing_or_invalid_journal_without_touching_files() {
        let dir = tempfile::tempdir().unwrap();
        let journal = dir.path().join(".rpm_split_journal_deadbeef0001.json");
        for (content, ok) in [(None, true), (Some("{}"), false)] {
            if let Some(text) = content {
                std::fs::write(&journal, text).unwrap();
            }
            let (tx, rx) = mpsc::channel();
            spawn_split_recover_scoped(
                Default::default(),
                tx,
                Arc::default(),
                WorkerScope {
                    epoch: 1,
                    job_id: 1,
                },
                journal.clone(),
                AppLanguage::Tr,
            );
            let WorkerUpdate::Scoped { update, .. } =
                rx.recv_timeout(Duration::from_secs(10)).unwrap()
            else {
                panic!("unscoped update")
            };
            match *update {
                WorkerUpdate::DecryptDone { .. } => assert!(ok),
                WorkerUpdate::Error(text) => assert!(!ok && text.contains("günlük korundu")),
                _ => panic!("unexpected update"),
            }
            assert_eq!(journal.exists(), content.is_some());
        }
    }

    #[test]
    fn cancelled_decrypt_retry_counts_vaults_finished_before_the_prompt() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = mpsc::channel();
        spawn_decrypt_scoped_with_options(
            Default::default(),
            Default::default(),
            tx,
            Arc::new(AtomicBool::new(true)),
            None,
            vec![dir.path().join("last.vault")],
            2,
            false,
            Zeroizing::new(String::new()),
            None,
            None,
            Some(dir.path().to_owned()),
            1,
            Default::default(),
            AppLanguage::En,
        );
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap(),
            WorkerUpdate::BatchDecryptCancelled {
                completed: 2,
                total: 3
            }
        ));
    }

    #[test]
    fn committed_wipe_status_keeps_vault_name_on_cancel_verification_or_keyfile_failure() {
        let (tx, _rx) = mpsc::channel();
        let ctx = egui::Context::default();
        for lang in [AppLanguage::En, AppLanguage::Tr] {
            for reason in ["cancel", "verify", "keyfile"] {
                let mut status = "example.vault".to_owned();
                let cancel = AtomicBool::new(reason == "cancel");
                let warning = finish_secure_wipe(
                    &mut status,
                    &PackedWipePlan::default(),
                    3,
                    &tx,
                    &ctx,
                    None,
                    &cancel,
                    lang,
                    || {
                        assert_ne!(reason, "cancel");
                        if reason == "verify" {
                            return Err(StorageError::InvalidInput("verify failed".into()));
                        }
                        Ok(())
                    },
                    || false,
                );
                assert!(warning);
                assert!(status.contains("example.vault"));
                match reason {
                    "cancel" => {
                        assert!(status.contains(crate::i18n::strings(lang).upd_wipe_cancelled));
                        assert!(status.contains('0'));
                    }
                    "verify" => assert!(status.contains("verify failed")),
                    _ => assert!(status.contains(keyfile_changed(lang))),
                }
            }
        }
    }

    #[test]
    fn packed_wipe_honors_cancel_without_deleting_files_or_logging_warning() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("first.txt");
        let sub = dir.path().join("folder");
        std::fs::create_dir(&sub).unwrap();
        let f2 = sub.join("nested.txt");
        std::fs::write(&f1, b"first").unwrap();
        std::fs::write(&f2, b"nested").unwrap();

        let (tx, rx) = mpsc::channel();
        let ctx = egui::Context::default();
        let cancel = AtomicBool::new(true);

        let plan = packed_plan_for_test(&[f1.clone(), sub.clone()], &dir.path().join("test.vault"));
        let (cancelled, report) =
            wipe_packed_plan_for_gui(&plan, 3, &tx, &ctx, None, &cancel, AppLanguage::En);
        let report = report.unwrap();
        assert!(cancelled && report.cancelled);
        assert_eq!(report.wiped_files, 0);
        assert_eq!(std::fs::read(&f1).unwrap(), b"first");
        assert_eq!(std::fs::read(&f2).unwrap(), b"nested");
        assert!(
            rx.try_recv().is_err(),
            "cancelled packed wipe must not emit misleading wipe warnings"
        );
    }

    #[test]
    fn packed_wipe_stops_mid_batch_when_cancelled_concurrently() {
        let dir = tempfile::tempdir().unwrap();
        let mut files = Vec::new();
        let data = vec![0x5Au8; 2 * 1024 * 1024];
        for i in 0..8usize {
            let p = dir.path().join(format!("wipe_{i}.bin"));
            std::fs::write(&p, &data).unwrap();
            files.push(p);
        }
        let sub = dir.path().join("tail_folder");
        std::fs::create_dir(&sub).unwrap();
        let tail_file = sub.join("untouched.txt");
        std::fs::write(&tail_file, b"untouched tail").unwrap();
        files.push(sub.clone());

        let (tx, rx) = mpsc::channel();
        let ctx = egui::Context::default();
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = Arc::clone(&cancel);
        let plan = packed_plan_for_test(&files, &dir.path().join("test.vault"));
        let first_file = files[0].clone();
        let stopper = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(5);
            while first_file.exists() && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(2));
            }
            cancel_bg.store(true, Ordering::Relaxed);
        });

        let (cancelled, report) =
            wipe_packed_plan_for_gui(&plan, 3, &tx, &ctx, None, &cancel, AppLanguage::En);
        stopper.join().unwrap();
        let report = report.unwrap();
        assert!(report.cancelled);
        assert_eq!(
            report.wiped_files,
            files.iter().filter(|p| !p.exists()).count()
        );
        for file in files.iter().filter(|p| p.is_file()) {
            assert!(std::fs::read(file).unwrap() == data);
        }
        assert!(
            !files[0].exists(),
            "expected first file to be wiped before cancellation"
        );

        assert!(
            cancelled,
            "expected concurrent cancel to halt wipe_packed_plan_for_gui"
        );
        assert_eq!(
            std::fs::read(&tail_file).unwrap(),
            b"untouched tail",
            "tail folder should remain untouched after mid-batch cancel"
        );
        assert!(
            rx.try_recv().is_err(),
            "concurrently cancelled packed wipe must not emit wipe warnings"
        );
    }

    #[test]
    fn gui_wipe_packed_plan_preserves_modified_added_and_hard_linked_files_and_logs_notices() {
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            let dir = tempfile::tempdir().unwrap();
            let folder = dir.path().join("workspace");
            let external = dir.path().join("external");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::create_dir_all(&external).unwrap();

            let unchanged = folder.join("clean.txt");
            let modified = folder.join("edited.txt");
            let linked = folder.join("linked.bin");
            let peer = external.join("peer.bin");

            std::fs::write(&unchanged, b"clean").unwrap();
            std::fs::write(&modified, b"OLD_DATA").unwrap();
            let shared_bytes = vec![0x77u8; 4096];
            std::fs::write(&linked, &shared_bytes).unwrap();
            std::fs::hard_link(&linked, &peer).unwrap();

            let vault = dir.path().join("workspace.vault");
            let opts = EncryptOptions {
                kdf: KdfParams::fast_test(),
                compressed: true,
                ..Default::default()
            };
            let cancel = Arc::new(AtomicBool::new(false));
            let (_, _, plan) = encrypt_sources_v5_with_threads_and_wipe_plan(
                std::slice::from_ref(&folder),
                &vault,
                b"GuiWipe!1",
                &opts,
                1,
                Arc::new(|_, _| {}),
                Arc::clone(&cancel),
                |_| {},
            )
            .unwrap();

            // Deterministically mutate between packing and GUI wipe:
            let added = folder.join("late.txt");
            std::fs::write(&added, b"late addition").unwrap();
            std::fs::write(&modified, b"NEW_DATA").unwrap();

            let (tx, rx) = mpsc::channel();
            let ctx = egui::Context::default();
            let (cancelled, report) =
                wipe_packed_plan_for_gui(&plan, 1, &tx, &ctx, None, &cancel, lang);
            assert!(!cancelled);
            let report = report.expect("wipe report");

            assert!(!unchanged.exists());
            assert!(!linked.exists());
            assert_eq!(std::fs::read(&peer).unwrap(), shared_bytes);
            assert_eq!(std::fs::read(&modified).unwrap(), b"NEW_DATA");
            assert_eq!(std::fs::read(&added).unwrap(), b"late addition");
            assert!(folder.is_dir());

            let logs: Vec<String> = rx
                .try_iter()
                .filter_map(|u| match u {
                    WorkerUpdate::Log(line) => Some(line),
                    _ => None,
                })
                .collect();
            let joined = logs.join("\n");
            assert!(
                joined.contains("edited.txt"),
                "logs missing edited.txt: {joined}"
            );
            assert!(
                joined.contains("late.txt"),
                "logs missing late.txt: {joined}"
            );
            assert!(
                joined.contains("linked.bin"),
                "logs missing linked.bin: {joined}"
            );

            let mut status = "Done".to_string();
            append_wipe_notice_suffix(&mut status, Some(&report), lang);
            match lang {
                AppLanguage::Tr => assert!(status.contains("korundu")),
                AppLanguage::En => assert!(status.contains("preserved")),
            }

            let hl_only = WipeReport {
                hard_link_notices: vec![rpm_storage::WipeHardLinkNotice {
                    path: linked.clone(),
                    hard_links: 2,
                }],
                ..Default::default()
            };
            let mut hl_status = "Done".to_string();
            append_wipe_notice_suffix(&mut hl_status, Some(&hl_only), lang);
            match lang {
                AppLanguage::Tr => assert!(hl_status.contains("sabit bağlantı")),
                AppLanguage::En => assert!(hl_status.contains("hard-link")),
            }

            let err_only = WipeReport {
                errors: vec![(modified.clone(), "busy".into())],
                ..Default::default()
            };
            let mut err_status = "Done".to_string();
            append_wipe_notice_suffix(&mut err_status, Some(&err_only), lang);
            match lang {
                AppLanguage::Tr => assert!(err_status.contains("uyarıları")),
                AppLanguage::En => assert!(err_status.contains("warnings")),
            }
        }
    }

    #[test]
    fn gui_transfer_meter_caps_incomplete_below_100_and_omits_eta_on_completion() {
        let t0 = Instant::now();
        let total = 8 * 1024 * 1024u64;
        let mut meter = TransferMeter::new(t0);
        let near = meter.update_at(t0 + Duration::from_secs(1), total - 1, total);
        assert!(near.fraction < 1.0, "incomplete transfer must stay < 1.0");
        let done = meter.update_at(t0 + Duration::from_secs(2), total, total);
        assert_eq!(done.fraction, 1.0);
        assert_eq!(done.eta, Some(Duration::ZERO));
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            let summary = crate::progress::format_transfer_summary(&done, lang).unwrap();
            assert!(!summary.contains("ETA"));
            assert!(!summary.contains("Kalan"));
        }
    }
}

#[cfg(test)]
mod key_policy_tests {
    use super::*;
    use crate::state::KdfApprovals;
    use std::fs;
    fn next(rx: mpsc::Receiver<WorkerUpdate>) -> WorkerUpdate {
        loop {
            match rx.recv_timeout(Duration::from_secs(12)).unwrap() {
                WorkerUpdate::ExpensiveKdfRequired(prompt) => {
                    return WorkerUpdate::ExpensiveKdfRequired(prompt)
                }
                done @ (WorkerUpdate::DecryptDone { .. } | WorkerUpdate::DiffDone { .. }) => {
                    return done
                }
                WorkerUpdate::Error(msg) => panic!("{msg}"),
                _ => (),
            }
        }
    }
    fn consent(update: WorkerUpdate, name: &str) -> KdfApprovals {
        let WorkerUpdate::ExpensiveKdfRequired(mut prompt) = update else {
            panic!("expected prompt for {name}")
        };
        assert!(prompt.target().ends_with(name));
        assert_eq!(prompt.iterations, 17);
        for approval in prompt.approvals.iter_mut() {
            approval.confirm()
        }
        prompt.approvals
    }
    #[test]
    fn separate_approvals_for_batch_diff_and_replaced_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let src = root.join("source");
        fs::write(&src, b"data").unwrap();
        let make = |name: &str, iterations| {
            let path = root.join(name);
            rpm_storage::encrypt_sources_v5(
                std::slice::from_ref(&src),
                &path,
                b"pw",
                &EncryptOptions {
                    kdf: KdfParams {
                        iterations,
                        ..KdfParams::fast_test()
                    },
                    ..Default::default()
                },
                Arc::new(|_, _| {}),
                Arc::default(),
                |_| {},
            )
            .unwrap();
            path
        };
        let a = make("a.vault", 17);
        let b = make("b.vault", 17);
        let normal = make("normal.vault", 1);
        let run = |approvals| {
            let (tx, rx) = mpsc::channel();
            let input = |p: &Path| VaultDiffTarget {
                path: p.to_owned(),
                use_recovery: false,
                secret: Zeroizing::new("pw".into()),
                keyfile: None,
            };
            spawn_vault_diff_scoped_with_options(
                Default::default(),
                tx,
                Arc::default(),
                None,
                input(&a),
                DiffTargetB::Vault(input(&b)),
                false,
                1,
                approvals,
                AppLanguage::En,
            );
            next(rx)
        };
        drop(run(Default::default())); // dismiss without granting
        let grant = consent(run(Default::default()), "a.vault");
        fs::copy(make("replacement.vault", 17), &a).unwrap();
        let grant = consent(run(grant), "a.vault");
        let grants = consent(run(grant), "b.vault");
        assert!(matches!(run(grants), WorkerUpdate::DiffDone { .. }));
        let batch = |vaults, approvals| {
            let (tx, rx) = mpsc::channel();
            spawn_decrypt_scoped_with_options(
                Default::default(),
                Default::default(),
                tx,
                Arc::default(),
                None,
                vaults,
                0,
                false,
                Zeroizing::new("pw".into()),
                None,
                None,
                Some(root.to_owned()),
                1,
                approvals,
                AppLanguage::En,
            );
            next(rx)
        };
        let first = consent(
            batch(
                vec![a.clone(), normal.clone(), b.clone()],
                Default::default(),
            ),
            "a.vault",
        );
        let second = consent(batch(vec![a, normal, b.clone()], first), "b.vault");
        assert!(matches!(
            batch(vec![b], second),
            WorkerUpdate::DecryptDone { .. }
        ));
    }
    #[test]
    fn a_promised_name_is_used_unless_something_took_it() {
        let dir = tempfile::tempdir().unwrap();
        let folder = Some(dir.path().to_owned());
        let sources = [dir.path().join("Docs")];
        let first = dir.path().join("Docs.vault");
        let second = dir.path().join("Docs_1.vault");
        for split in [false, true] {
            let plan = |taken: &[&Path]| {
                let taken = taken.iter().map(|p| path_dedup_key(p)).collect();
                plan_output_vault(&sources, folder.clone(), split, &taken)
            };
            assert_eq!(plan(&[]), first);
            assert_eq!(plan(&[&first]), second);
            assert_eq!(plan(&[&second]), first);
            let choose = |planned: Option<&PathBuf>| {
                let planned = planned.cloned();
                choose_output(&sources, folder.clone(), planned, split, AppLanguage::En)
            };
            assert_eq!(choose(None), (first.clone(), None));
            // An earlier job failed. The card still names the second path.
            assert_eq!(choose(Some(&second)), (second.clone(), None));

            let on_disk = dir
                .path()
                .join(["Docs.vault", "Docs.vault.001"][usize::from(split)]);
            fs::write(&on_disk, b"other").unwrap();
            assert_eq!(plan(&[]), second);
            let (path, note) = choose(Some(&first));
            assert_eq!(path, second);
            let note = note.unwrap();
            assert!(note.contains("Docs.vault") && note.contains("Docs_1.vault"));
            fs::remove_file(on_disk).unwrap();
        }
    }

    #[test]
    fn a_link_that_is_left_out_is_part_of_the_result() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("Docs");
        let real = dir.path().join("Real");
        fs::create_dir(&docs).unwrap();
        fs::create_dir(&real).unwrap();
        fs::write(docs.join("a.txt"), b"a").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, docs.join("link")).unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&docs.join("link"), &real])
            .output()
            .unwrap()
            .status
            .success());
        let logged = std::cell::Cell::new(false);
        let run = |wipe| {
            let (tx, rx) = mpsc::channel();
            spawn_encrypt_scoped(
                Default::default(),
                Default::default(),
                tx,
                Arc::default(),
                None,
                vec![docs.clone()],
                Zeroizing::new("pw".into()),
                rpm_core::generate_recovery_entropy(),
                None,
                None,
                Some(dir.path().join("promised.vault")),
                false,
                None,
                None,
                false,
                false,
                wipe,
                1,
                KdfParams::fast_test(),
                1,
                AppLanguage::En,
            );
            loop {
                match rx.recv_timeout(Duration::from_secs(60)).unwrap() {
                    WorkerUpdate::EncryptDone {
                        status,
                        output_path,
                        warning,
                        keep_sources,
                    } => return (status, output_path, warning, keep_sources),
                    WorkerUpdate::Error(e) => panic!("{e}"),
                    WorkerUpdate::Log(line) if line.contains("correct it to") => logged.set(true),
                    _ => {}
                }
            }
        };
        let (status, output, warning, keep) = run(false);
        assert!(
            status.contains(&format!("{}: 1", crate::i18n::EN.upd_skipped)),
            "{status}"
        );
        assert_eq!(output, dir.path().join("promised.vault"));
        assert!(warning && !keep && !logged.get());
        fs::remove_dir(docs.join("link"))
            .or_else(|_| fs::remove_file(docs.join("link")))
            .unwrap();
        let (status, output, warning, _) = run(false);
        assert!(!status.contains(crate::i18n::EN.upd_skipped));
        // The promised name is taken by the first vault now.
        assert_eq!(output, dir.path().join("Docs.vault"));
        assert!(warning && status.contains("promised.vault"), "{status}");
        assert!(logged.get());
    }

    #[test]
    fn rekey_never_lowers_the_key_cost_of_a_vault() {
        let dir = tempfile::tempdir().unwrap();
        let kdf = |memory_kib, iterations| KdfParams {
            memory_kib,
            iterations,
            parallelism: 1,
        };
        for (old, settings, expected) in [
            (kdf(65536, 3), kdf(19456, 2), kdf(65536, 3)),
            (kdf(19456, 5), kdf(65536, 2), kdf(19456, 5)),
            (kdf(19456, 2), kdf(65536, 3), kdf(65536, 3)),
            (kdf(8192, 1), kdf(19456, 2), kdf(19456, 2)),
        ] {
            let vault = dir.path().join("a.vault");
            let _ = fs::remove_file(&vault);
            let source = dir.path().join("a.txt");
            fs::write(&source, b"data").unwrap();
            rpm_storage::encrypt_sources_v5(
                &[source],
                &vault,
                b"old",
                &EncryptOptions {
                    kdf: old,
                    ..Default::default()
                },
                Arc::new(|_, _| {}),
                Arc::default(),
                |_| {},
            )
            .unwrap();
            let (tx, rx) = mpsc::channel();
            spawn_rekey(
                Default::default(),
                tx,
                Arc::default(),
                vault.clone(),
                Zeroizing::new("old".into()),
                Zeroizing::new("new".into()),
                None,
                None,
                settings,
                AppLanguage::En,
            );
            let mut logs = Vec::new();
            loop {
                match rx.recv_timeout(Duration::from_secs(60)).unwrap() {
                    WorkerUpdate::RekeyDone { .. } => break,
                    WorkerUpdate::Error(e) => panic!("{e}"),
                    WorkerUpdate::Log(line) => logs.push(line),
                    _ => {}
                }
            }
            let mut file = File::open(&vault).unwrap();
            let (header, ..) = rpm_core::header::read_header_and_meta(&mut file).unwrap();
            assert_eq!(header.kdf_params(), expected);
            let kept = logs.iter().any(|line| line.contains("Settings are weaker"));
            assert_eq!(kept, expected != settings, "{logs:?}");
        }
    }

    #[test]
    fn queued_wipe_refuses_stale_keyfile_before_publication() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let key = root.join("key");
        let src = root.join("source");
        fs::write(&src, b"original").unwrap();
        fs::write(&key, b"first").unwrap();
        let cached = load_optional_keyfile(Some(&key)).unwrap();
        fs::write(&key, b"other").unwrap();
        let (tx, rx) = mpsc::channel();
        spawn_encrypt_scoped_with_keyfile_hash(
            PathFilterConfig::none(),
            Default::default(),
            tx,
            Arc::default(),
            None,
            vec![src.clone()],
            Zeroizing::new("pw".into()),
            SecretKey::new([0; 32]),
            Some(key),
            cached,
            Some(root.to_owned()),
            None,
            true,
            None,
            None,
            false,
            false,
            true,
            1,
            KdfParams::fast_test(),
            1,
            AppLanguage::En,
        );
        assert!(
            matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(),WorkerUpdate::Error(s) if s.contains("preserved"))
        );
        assert_eq!(fs::read(src).unwrap(), b"original");
        assert_eq!(fs::read_dir(root).unwrap().count(), 2);
    }
}

pub(crate) fn spawn_update_scoped(
    ctx: egui::Context,
    tx: mpsc::Sender<WorkerUpdate>,
    cancel: Arc<AtomicBool>,
    scope: WorkerScope,
    mut request: crate::state::UpdateRetryRequest,
    threads: usize,
    lang: AppLanguage,
) {
    let job_id = scope.job_id;
    let scope = Some(scope);
    spawn_guarded_worker(tx.clone(), ctx.clone(), scope, lang, move || {
        let send = |msg| send_scoped(&tx, &ctx, scope, msg);
        let s = crate::i18n::strings(lang);
        let fresh = matches!(request.words, UpdateWords::Fresh(_));
        let failure = |mut message: String| {
            if fresh {
                message.push('\n');
                message.push_str(s.upd_invalid_words);
                WorkerUpdate::FreshWordsError(message)
            } else {
                WorkerUpdate::Error(message)
            }
        };
        let keyfile = match load_optional_keyfile(request.keyfile.as_deref()) {
            Ok(key) => key,
            Err(e) => return send(failure(keyfile_error_msg(&e, lang))),
        };
        let auth = match &request.words {
            UpdateWords::Unlock(key) => Auth::RecoveryKey(key),
            _ => Auth::Password {
                password: request.password.as_bytes(),
                keyfile_hash: keyfile.as_ref(),
            },
        };
        let mut opts = rpm_storage::VaultUpdateOptions::new(&request.vault, auth);
        opts.output_path = request.output.as_deref();
        opts.output_password = Some(request.password.as_bytes());
        opts.recovery_mode = match &request.words {
            UpdateWords::Fresh(key) => {
                rpm_storage::UpdateRecoveryMode::UseExplicitFresh(key.clone())
            }
            UpdateWords::Keep(key) => rpm_storage::UpdateRecoveryMode::ReuseProvided(key.clone()),
            UpdateWords::Unlock(_) => {
                opts.allow_clear_keyfile = true;
                // Recovery unlock keeps the authenticated key by default.
                rpm_storage::UpdateRecoveryMode::GenerateFresh
            }
            UpdateWords::Generate if request.previewing() => {
                rpm_storage::UpdateRecoveryMode::GenerateFresh
            }
            UpdateWords::Generate => return send(failure(s.status_cancelled.into())),
        };
        let changed = std::cell::Cell::new(false);
        let confirm;
        let new_hash;
        let full = matches!(request.kind, UpdateKind::Rekey { .. });
        match &request.kind {
            UpdateKind::Rekey {
                password,
                keyfile: new_keyfile,
                kdf,
            } => {
                opts.reencrypt = true;
                opts.new_kdf = Some(*kdf);
                opts.output_password = Some(password.as_bytes());
                opts.allow_clear_keyfile = new_keyfile.is_none();
                if let Some(path) = new_keyfile {
                    if let Err(e) = rpm_storage::workflow::check_rekey_keyfile(&request.vault, path)
                    {
                        return send(failure(rekey_failure(&e, lang, true)));
                    }
                    if new_keyfile == &request.keyfile {
                        opts.output_keyfile_hash = keyfile.as_ref();
                    } else {
                        new_hash = match load_optional_keyfile(Some(path)) {
                            Ok(key) => key,
                            Err(e) => return send(failure(keyfile_error_msg(&e, lang))),
                        };
                        opts.output_keyfile_hash = new_hash.as_ref();
                    }
                }
            }
            UpdateKind::Sync {
                folder,
                vault_folder,
                approved,
            } => {
                if let Some(path) = &request.keyfile {
                    if let Err(e) = rpm_storage::workflow::check_rekey_keyfile(&request.vault, path)
                    {
                        return send(failure(e.to_string()));
                    }
                }
                opts.sync = Some(rpm_storage::SyncSource {
                    folder,
                    vault_folder: (!vault_folder.is_empty()).then_some(vault_folder.as_str()),
                });
                if let Some(plan) = approved {
                    confirm = |actual: &rpm_storage::SyncPlan| {
                        changed.set(actual != &plan.0);
                        !changed.get()
                    };
                    opts.on_sync_plan = Some(&confirm);
                }
            }
            UpdateKind::Edit {
                additions,
                removals,
                prefix,
                replace,
                wipe,
            } => {
                opts.add_sources = additions;
                opts.remove_selectors = removals;
                opts.dest_prefix = (!prefix.is_empty()).then_some(prefix.as_str());
                opts.replace_existing = *replace;
                opts.wipe_added_sources = *wipe;
            }
        }
        opts.filter = request.filter.clone();
        opts.wipe_passes = request.passes;
        opts.allow_expensive_kdf = rpm_core::header::KdfPolicy::Interactive(&request.approvals[0]);
        opts.threads = threads;
        opts.progress = make_progress_cb(tx.clone(), ctx.clone(), scope, None);
        opts.cancel = cancel.clone();
        let on_low_space = low_space_notice(lang, &tx, &ctx, scope);
        opts.on_low_space = Some(&on_low_space);
        let outcome = if request.previewing() {
            match rpm_storage::preview_sync(&opts) {
                Ok(plan) if plan.needs_output => return send(failure(s.sync_needs_output.into())),
                Ok(plan) => {
                    let prompt = (!plan.is_empty()).then(|| {
                        Box::new(SyncPrompt {
                            request,
                            plan: SyncChanges(plan),
                            job_id,
                        })
                    });
                    return send(WorkerUpdate::SyncPreview(prompt));
                }
                Err(e) => Err(e),
            }
        } else {
            rpm_storage::update_vault_v5(opts)
        };
        let result = match outcome {
            Ok(result) if !result.written => return send(WorkerUpdate::SyncPreview(None)),
            Ok(result) => result,
            Err(_) if changed.get() => return send(failure(s.sync_changed.into())),
            Err(e) if is_storage_cancelled(&e) || cancel.load(Ordering::Relaxed) => {
                return send(failure(cancelled_status_msg(lang)))
            }
            Err(StorageError::Crypto(CryptoError::ExpensiveKdf {
                memory_kib,
                iterations,
                parallelism,
                is_padded,
            })) => {
                return send(WorkerUpdate::ExpensiveKdfRequired(ExpensiveKdfPrompt {
                    approvals: std::mem::take(&mut request.approvals),
                    memory_kib,
                    iterations,
                    parallelism,
                    is_padded,
                    retry: ExpensiveKdfRetry::Update(Box::new(request)),
                }))
            }
            Err(err) if full => return send(failure(rekey_failure(&err, lang, true))),
            Err(err) => return send(failure(err.to_string())),
        };
        log_unmatched_excludes(&request.filter, lang, &tx, &ctx, scope);
        // The vault is committed. Even a failed readback or cancelled wipe must
        // invalidate the old Explorer manifest and identify the new output.
        if request.output.is_none() && !result.split_parts.is_empty() {
            log_split_backups(&result.output_path, lang, &tx, &ctx, scope);
        }
        let mut status = if full { s.rek_full_done } else { s.upd_done }.to_owned();
        let mut warning = false;
        if let Some(plan) = &result.wipe_plan {
            warning = finish_secure_wipe(
                &mut status,
                plan,
                result.wipe_passes,
                &tx,
                &ctx,
                scope,
                &cancel,
                lang,
                || result.verify_for_wipe(threads, Some(&cancel)),
                || {
                    rpm_storage::workflow::keyfile_matches(
                        request.keyfile.as_deref(),
                        keyfile.as_ref(),
                    )
                },
            );
        }
        if result.skipped_entries > 0 {
            warning = true;
            status.push_str(&format!(". {}: {}", s.upd_skipped, result.skipped_entries));
        }
        let counts = match lang {
            AppLanguage::En => format!(
                "{} kept, {} added, {} replaced, {} removed, {} total",
                result.kept_files,
                result.added_files,
                result.replaced_files,
                result.removed_files,
                result.total_files
            ),
            AppLanguage::Tr => format!(
                "{} korundu, {} eklendi, {} değiştirildi, {} kaldırıldı, toplam {}",
                result.kept_files,
                result.added_files,
                result.replaced_files,
                result.removed_files,
                result.total_files
            ),
        };
        append_large_vault_note(&mut status, result.content_bytes, lang, |note| {
            send(WorkerUpdate::Log(note))
        });
        let summary = format!("{status}\n{counts}\n{}", result.output_path.display());
        send(WorkerUpdate::UpdateDone {
            sync: result.sync.is_some(),
            summary,
            last_action: crate::state::LastCompletedAction {
                tab: if full {
                    crate::state::Tab::Rekey
                } else {
                    crate::state::Tab::Inspect
                },
                summary: status.clone(),
                reveal_path: result.output_path.clone(),
                verify_vault: Some(result.output_path),
            },
            in_place: request.output.is_none().then(|| request.vault.clone()),
            status,
            warning,
            skipped_entries: result.skipped_entries,
        });
    });
}

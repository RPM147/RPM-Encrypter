//! Streaming archive packaging, atomic I/O, wiping, config, and Windows shell integration.

pub mod atomic;
pub mod audit;
pub use audit::*;
pub mod config;
pub mod filter;
pub use filter::{
    ArchiveSelector, FrozenPathFilter, PathFilterBuilder, PathFilterConfig, UnmatchedExcludes,
    DEV_OS_EXCLUDE_PRESET, MAX_RPMIGNORE_BYTES, MAX_RPMIGNORE_RULES,
};
pub mod error;
pub mod keyfile;
pub use keyfile::{
    generate_keyfile, GeneratedKeyfile, DEFAULT_KEYFILE_BYTES, MAX_KEYFILE_BYTES, MIN_KEYFILE_BYTES,
};
pub mod launch;
pub mod packager;
pub mod pipe;
pub mod repack;
mod sync;
pub use repack::{
    preview_sync, preview_sync_with_stealth_kdf, update_vault_v5, update_vault_v5_with_stealth_kdf,
    SyncPlan, SyncSource, UpdateRecoveryMode, VaultUpdateOptions, VaultUpdateResult,
};
mod preview;
pub use preview::{
    extract_entry_chunks_to_memory_v5_with_options, extract_entry_to_memory_v5,
    extract_entry_to_memory_v5_with_options, extract_entry_to_memory_v5_with_stealth_kdf,
    extract_entry_to_memory_v5_with_stealth_kdf_and_threads, validate_entry_path,
    VerifiedEntryStream, DEFAULT_PREVIEW_MAX_BYTES, MAX_CAT_BYTES,
};
pub mod qr;
pub use qr::render_qr_svg;
pub mod recovery_sheet;
pub mod report_export;
pub use report_export::{
    render_audit_report, render_diff_report, write_audit_report, write_diff_report,
    DiffExportContext, ReportFormat,
};
#[cfg(windows)]
mod console;
pub mod shell_integration;
pub mod space;
pub use space::{format_bytes, low_space_for_copy, LowSpace, OnLowSpace};
pub mod split;
mod vault_lock;
#[cfg(windows)]
pub use console::on_console_close;
pub use vault_lock::replacement_path;
pub mod wiper;
pub mod workflow;

pub use atomic::{atomic_write, atomic_write_private, atomic_write_private_new};
pub use config::{
    load_config_from, load_config_with_status, save_config_to, AppConfig, EncryptProfile, ThemeMode,
};
pub use error::StorageError;
pub use launch::{parse_gui_launch_args, GuiLaunchIntent, LaunchTab};
pub use packager::{
    align_vault_and_folder_manifests, collect_directory_contents_manifest,
    collect_directory_contents_manifest_with_filter, collect_manifest_with_filter,
    pack_sources_with_filter, too_large_for_old_versions, UnpackLimits, MAX_CONTENT_BYTES,
};
pub use recovery_sheet::{
    render_recovery_share_card_html, render_recovery_sheet_html, suggested_recovery_share_filename,
    suggested_recovery_sheet_filename, write_recovery_share_card_html,
    write_recovery_share_card_html_new, write_recovery_sheet_html, write_recovery_sheet_html_new,
    RecoveryShareCardInfo, RecoverySheetInfo,
};
pub use split::{
    check_encrypt_output_conflicts, check_recovery_targets_against_outputs, check_share_targets,
    check_vault_integrity, check_vault_integrity_with_parts,
    check_vault_integrity_with_parts_and_threads,
    check_vault_integrity_with_parts_threads_and_cancel, discover_split_parts, find_split_journal,
    is_vault_or_split_filename, join_vault_parts, join_vault_parts_with_overwrite,
    leftover_split_backups, open_vault_reader, parse_split_part_path, path_dedup_key,
    path_is_within_dir, recover_split_journal, recover_split_volume,
    recover_split_volume_with_retry, split_part_path, split_vault_file, unique_split_base,
    validate_split_bounds, vault_display_stem, PathDedupKey, SplitDiscoveryCache, SplitRecovery,
    SplitVolumePart, SplitVolumeReader, SplitVolumeSet, VaultReader, MAX_SPLIT_PARTS,
    MIN_SPLIT_PART_SIZE,
};
pub use wiper::{
    is_real_directory, FileIdentity, FileWipeOutcome, PackedFileRecord, PackedWipePlan,
    SecureWiper, WipeHardLinkNotice, WipePreservedEntry, WipePreservedReason, WipeReport,
};
pub use workflow::{
    check_compartment_sources, check_wipe_targets, decrypt_vault_selected_v5, decrypt_vault_v5,
    decrypt_vault_v5_with_options, decrypt_vault_v5_with_stealth_kdf,
    decrypt_vault_v5_with_stealth_kdf_and_threads, encrypt_hidden_sources_v5,
    encrypt_hidden_sources_v5_split, encrypt_hidden_sources_v5_split_with_threads,
    encrypt_hidden_sources_v5_split_with_threads_and_wipe_plan,
    encrypt_hidden_sources_v5_split_with_threads_custom_stealth_kdf,
    encrypt_hidden_sources_v5_split_with_threads_for_wipe, encrypt_hidden_sources_v5_with_filter,
    encrypt_hidden_sources_v5_with_threads, encrypt_hidden_sources_v5_with_threads_and_wipe_plan,
    encrypt_hidden_sources_v5_with_threads_custom_stealth_kdf,
    encrypt_hidden_sources_v5_with_threads_for_wipe, encrypt_sources_v5, encrypt_sources_v5_split,
    encrypt_sources_v5_split_with_threads, encrypt_sources_v5_split_with_threads_and_wipe_plan,
    encrypt_sources_v5_split_with_threads_custom_stealth_kdf,
    encrypt_sources_v5_split_with_threads_for_wipe, encrypt_sources_v5_with_filter,
    encrypt_sources_v5_with_threads, encrypt_sources_v5_with_threads_and_wipe_plan,
    encrypt_sources_v5_with_threads_custom_stealth_kdf, encrypt_sources_v5_with_threads_for_wipe,
    rekey_vault_v5, rekey_vault_v5_with_policy, repair_vault_v5, repair_vault_v5_with_overwrite,
    repair_vault_v5_with_threads, unique_path, verify_encrypted_vault_for_wipe, DecryptSummary,
    EncryptRunOptions,
};

//! Headless Pure-Rust CLI for RPM Encrypter v5 (zero GUI dependencies).

mod audit;
mod diff;
mod password;
mod shares;
mod update;
use password::VaultPassword;
pub use shares::RecoveryShares;
pub mod progress;

use std::cell::RefCell;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use clap::{Parser, Subcommand, ValueEnum};
use rand::rngs::OsRng;
use rand::Rng;
use rpm_core::{
    entropy_to_mnemonic, generate_recovery_entropy, hash_keyfile_reader,
    inspect_header_seekable_with_options, mnemonic_to_entropy, Auth, CryptoError, EncryptOptions,
    EncryptVerificationMaterial, HiddenEncryptOptions, KdfParams, SecretKey, VaultMetadata,
};
use rpm_storage::config::AppLanguage;
use rpm_storage::shell_integration;
use rpm_storage::{
    atomic_write_private, atomic_write_private_new, check_compartment_sources,
    check_encrypt_output_conflicts, check_recovery_targets_against_outputs,
    check_vault_integrity_with_parts_and_threads, check_wipe_targets,
    decrypt_vault_v5_with_options, discover_split_parts, encrypt_hidden_sources_v5_with_filter,
    encrypt_sources_v5_with_filter, join_vault_parts_with_overwrite, low_space_for_copy,
    open_vault_reader, path_dedup_key, path_is_within_dir, rekey_vault_v5_with_policy,
    repair_vault_v5_with_overwrite, split_vault_file, unique_path, unique_split_base,
    validate_split_bounds, verify_encrypted_vault_for_wipe, write_recovery_sheet_html,
    write_recovery_sheet_html_new, EncryptRunOptions, PackedWipePlan, PathDedupKey,
    PathFilterConfig, RecoverySheetInfo, SecureWiper, SplitDiscoveryCache, StorageError,
    WipePreservedReason, WipeReport,
};
use zeroize::{Zeroize, Zeroizing};

use progress::CliProgressReporter;
pub use progress::ProgressMode;
mod interrupt;
pub use interrupt::{Interrupt, InterruptAction, INTERRUPTED};

impl Commands {
    /// Whether stopping halfway could leave staging files or an unfinished replacement behind.
    fn cleans_up(&self) -> bool {
        match self {
            Self::Audit(args) => args.auto_repair,
            Self::Diff(_)
            | Self::Cat { .. }
            | Self::Inspect { .. }
            | Self::BenchKdf { .. }
            | Self::Password { .. }
            | Self::ShellIntegration { .. } => false,
            _ => true,
        }
    }
}

/// A mistyped exclusion means the file was packed, and with --wipe also deleted.
fn warn_unmatched(stderr: &mut impl Write, filter: &PathFilterConfig) {
    for pattern in filter.unmatched.take() {
        let _ = writeln!(
            stderr,
            "Warning: --exclude {pattern:?} matched no scanned file or folder."
        );
    }
}

fn vault_not_found(stderr: &mut impl Write, vault: &Path) {
    let _ = writeln!(stderr, "Error: vault not found: {}", vault.display());
    if let Some(journal) = rpm_storage::find_split_journal(vault) {
        let _ = writeln!(
            stderr,
            "An interrupted update left a recovery journal. Run: rpm-encrypter-cli split-recover \"{}\"",
            journal.display()
        );
    }
}

fn warn_low_space(stderr: &mut impl Write, low: Option<rpm_storage::LowSpace>) {
    if let Some(low) = low {
        let _ = writeln!(stderr, "Warning: {}", low.message(AppLanguage::En));
    }
}

fn warn_large_contents(stderr: &mut impl Write, content_bytes: u64) {
    if rpm_storage::too_large_for_old_versions(content_bytes) {
        let _ = writeln!(
            stderr,
            "Note: this vault holds more than 64 GiB, so versions before 4.12.0 cannot open it."
        );
    }
}

fn hint_force(stderr: &mut impl Write, err: &StorageError) {
    if matches!(err, StorageError::Io(e) if e.kind() == std::io::ErrorKind::AlreadyExists) {
        let _ = writeln!(stderr, "Use --force to overwrite the output file.");
    }
}

fn warn_split_backups(vault: &Path, stderr: &mut impl Write) {
    if rpm_storage::parse_split_part_path(vault).is_none() {
        return;
    }
    if let Ok(paths) = rpm_storage::leftover_split_backups(vault) {
        for path in paths {
            let _ = writeln!(stderr, "Warning: {} holds part of the previous encrypted copy, which still opens with the previous password or recovery words. This backup can be deleted.", path.display());
        }
    }
}

// BufWriter::flush clears the logical length but may retain plaintext
// manifest paths in spare capacity. Recover and scrub it even on early exit.
struct ReportBuffer<W: Write>(Option<std::io::BufWriter<W>>);
impl<W: Write> ReportBuffer<W> {
    fn new(writer: W) -> Self {
        Self(Some(std::io::BufWriter::with_capacity(64 * 1024, writer)))
    }
    fn writer(&mut self) -> &mut std::io::BufWriter<W> {
        self.0.as_mut().expect("buffer exists until drop")
    }
}
impl<W: Write> Drop for ReportBuffer<W> {
    fn drop(&mut self) {
        if let Some(writer) = self.0.take() {
            let (_, buf) = writer.into_parts();
            buf.unwrap_or_else(|err| err.into_inner()).zeroize();
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "rpm-encrypter-cli",
    version,
    about = "RPM Encrypter v5 CLI (Chunked AES-256-GCM + Argon2id, Zero-Temp-Plaintext)."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(clap::Args, Debug)]
pub struct ExclusionArgs {
    /// Exclude a glob (repeatable). Use / for paths relative to each source root.
    #[arg(long = "exclude", value_name = "PATTERN")]
    exclude: Vec<String>,
    /// Skip build trees, VCS and OS junk.
    #[arg(long)]
    exclude_dev_junk: bool,
    /// Ignore .rpmignore files in source directories.
    #[arg(long)]
    no_rpmignore: bool,
}
impl ExclusionArgs {
    fn config(&self) -> PathFilterConfig {
        PathFilterConfig {
            exclude_patterns: self.exclude.clone(),
            use_dev_preset: self.exclude_dev_junk,
            respect_rpmignore: !self.no_rpmignore,
            ..Default::default()
        }
    }
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Add, replace, remove or sync entries without extracting plaintext to disk.
    Update(update::UpdateArgs),
    /// Check vault health without a password (read-only unless --auto-repair).
    Audit(audit::AuditArgs),
    /// Compare metadata of two vaults or a vault and a local folder (A to B).
    Diff(diff::DiffArgs),
    /// Encrypt files or directories into a Vault Format v5 (.vault) archive.
    #[command(group(clap::ArgGroup::new("printable").multiple(true)))]
    Encrypt {
        #[command(flatten)]
        exclusions: ExclusionArgs,
        #[arg(required = true)]
        sources: Vec<PathBuf>,
        /// Encrypt the header as well as the payload, using the fixed Stealth KDF profile.
        #[arg(long)]
        stealth: bool,
        /// Protect the encrypted vault against bit rot with interleaved Reed-Solomon parity.
        #[arg(long, conflicts_with = "stealth")]
        reed_solomon: bool,
        /// Pad the output container to this exact size in MiB.
        #[arg(long, value_name = "MiB", value_parser = clap::value_parser!(u64).range(1..=MAX_CONTAINER_MIB))]
        container_mb: Option<u64>,
        /// Split the encrypted output into numbered parts (.001, .002, ...) of at most this size in MiB (e.g. 4000 for FAT32).
        #[arg(long, value_name = "MiB", value_parser = clap::value_parser!(u64).range(1..=MAX_CONTAINER_MIB))]
        split_mb: Option<u64>,
        /// Store these sources in a separately password-protected compartment.
        #[arg(long, value_name = "PATH", num_args = 1.., requires = "container_mb")]
        hidden: Vec<PathBuf>,
        #[arg(long, requires = "hidden")]
        hidden_keyfile: Option<PathBuf>,
        #[arg(long, requires = "hidden")]
        hidden_no_compress: bool,
        #[arg(short, long)]
        output_dir: Option<PathBuf>,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        no_compress: bool,
        #[arg(long)]
        wipe: bool,
        #[arg(long)]
        recovery_out: Option<PathBuf>,
        /// Write an offline printable HTML recovery sheet (24-word card) to this path.
        #[arg(long, value_name = "PATH", group = "printable")]
        recovery_sheet: Option<PathBuf>,
        /// Split recovery into M of N shares. Prints shares unless a directory is specified.
        #[arg(long, value_name = "M/N", value_parser = shares::ratio)]
        recovery_shares: Option<(u8, u8)>,
        #[arg(long, value_name = "DIR", requires = "recovery_shares")]
        recovery_shares_dir: Option<PathBuf>,
        #[arg(
            long,
            value_name = "DIR",
            requires = "recovery_shares",
            group = "printable"
        )]
        recovery_shares_sheets_dir: Option<PathBuf>,
        /// Language for printable recovery sheets and share cards.
        #[arg(
            long,
            value_enum,
            default_value_t = RecoverySheetLang::En,
            requires = "printable"
        )]
        recovery_sheet_lang: RecoverySheetLang,
        /// Allow replacing existing recovery files, shares and printable cards.
        #[arg(long)]
        force: bool,
        /// Abort encryption if any source entry is skipped (e.g. symlinks or special files).
        #[arg(long)]
        strict: bool,
        /// Allow weak passwords (zxcvbn score < 2) without blocking encryption.
        #[arg(long)]
        allow_weak_password: bool,
        /// Read the outer password on line one and, with --hidden, the hidden password on line two.
        #[arg(long)]
        password_stdin: bool,
        /// Progress display on stderr: auto (TTY only), always, or never.
        #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
        progress: ProgressMode,
        /// Worker threads for parallel AEAD/RS pipeline (0 = auto-detect CPU cores, 1 = single-threaded).
        #[arg(long, value_name = "N", default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
        threads: u16,
    },
    /// Decrypt one or more .vault files using streaming Chunked AEAD authentication.
    Decrypt {
        #[arg(required = true)]
        vaults: Vec<PathBuf>,
        #[arg(short, long)]
        output_dir: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["recovery", "recovery_stdin"])]
        keyfile: Option<PathBuf>,
        /// Extract paths, folder prefixes or globs (repeatable). *.pdf matches any depth,
        /// docs/** starts at the vault root. End a glob with / to select directory trees.
        #[arg(long = "only", value_name = "PATTERN")]
        only: Vec<String>,
        #[arg(long, conflicts_with_all = ["recovery", "recovery_stdin"])]
        password_stdin: bool,
        /// Prompt for 24 words or individual Shamir shares.
        #[arg(long, conflicts_with_all = ["password_stdin", "recovery_stdin"])]
        recovery: bool,
        /// Read 24 words or one Shamir share per line until EOF.
        #[arg(long, conflicts_with_all = ["password_stdin", "recovery"])]
        recovery_stdin: bool,
        /// Progress display on stderr: auto (TTY only), always, or never.
        #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
        progress: ProgressMode,
        /// Worker threads for parallel AEAD/RS pipeline (0 = auto-detect CPU cores, 1 = single-threaded).
        #[arg(long, value_name = "N", default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
        threads: u16,
        /// Allow unlocking vault headers requesting expensive Argon2id KDF parameters (> 1 GiB RAM, > 16 iterations, or > 16 lanes).
        #[arg(long)]
        allow_expensive_kdf: bool,
    },
    /// Write one file to stdout after verifying the entire compartment in RAM.
    Cat {
        vault: PathBuf,
        entry_path: String,
        /// Maximum entry size in MiB.
        #[arg(long, default_value_t = 16, value_parser = clap::value_parser!(u64).range(1..=rpm_storage::MAX_CAT_BYTES as u64 / MIB))]
        max_mb: u64,
        #[arg(long, conflicts_with_all = ["recovery", "recovery_stdin"])]
        keyfile: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["recovery", "recovery_stdin"])]
        password_stdin: bool,
        /// Prompt for 24 words or individual Shamir shares.
        #[arg(long, conflicts_with_all = ["password_stdin", "recovery_stdin"])]
        recovery: bool,
        /// Read 24 words or one Shamir share per line until EOF.
        #[arg(long, conflicts_with_all = ["password_stdin", "recovery"])]
        recovery_stdin: bool,
        /// Worker threads for parallel AEAD/RS pipeline (0 = auto-detect CPU cores, 1 = single-threaded).
        #[arg(long, value_name = "N", default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
        threads: u16,
        /// Allow unlocking vault headers requesting expensive Argon2id KDF parameters (> 1 GiB RAM, > 16 iterations, or > 16 lanes).
        #[arg(long)]
        allow_expensive_kdf: bool,
    },
    /// Inspect vault structure (passwordless, unauthenticated) or encrypted metadata (header-only).
    Inspect {
        vault: PathBuf,
        /// Passwordless structural framing + SHA-256 check only (does NOT authenticate AEAD ciphertext).
        #[arg(long)]
        integrity_only: bool,
        #[arg(long)]
        json: bool,
        #[arg(long, conflicts_with_all = ["recovery", "recovery_stdin"])]
        keyfile: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["recovery", "recovery_stdin"])]
        password_stdin: bool,
        /// Prompt for 24 words or individual Shamir shares.
        #[arg(long, conflicts_with_all = ["password_stdin", "recovery_stdin"])]
        recovery: bool,
        /// Read 24 words or one Shamir share per line until EOF.
        #[arg(long, conflicts_with_all = ["password_stdin", "recovery"])]
        recovery_stdin: bool,
        /// Worker threads for parallel Reed-Solomon scanning/header decoding (0 = auto-detect CPU cores, 1 = single-threaded).
        #[arg(long, value_name = "N", default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
        threads: u16,
        /// Allow unlocking vault headers requesting expensive Argon2id KDF parameters (> 1 GiB RAM, > 16 iterations, or > 16 lanes).
        #[arg(long)]
        allow_expensive_kdf: bool,
    },
    /// Repair a Reed-Solomon envelope without a password (in place by default).
    Repair {
        vault: PathBuf,
        /// Write the repaired vault here instead of replacing the input. Must not exist.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Allow --output to overwrite an existing file.
        #[arg(long, requires = "output")]
        force: bool,
        #[arg(long)]
        json: bool,
        /// Worker threads for parallel Reed-Solomon block repair (0 = auto-detect CPU cores, 1 = single-threaded).
        #[arg(long, value_name = "N", default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
        threads: u16,
    },
    /// Rotate a vault password and optionally its keyfile.
    ///
    /// Plain rekey re-wraps the same DEK and keeps the recovery words. Someone
    /// with the old password and an old copy can still recover that DEK.
    /// After a compromise use rekey --full to replace the DEK and recovery words.
    /// Old copies still open with the old password or words.
    #[command(group(clap::ArgGroup::new("full_options").multiple(true)
        .args(["output","split_mb","force","recovery_out","recovery_sheet","recovery_shares",
               "recovery_shares_dir","recovery_shares_sheets_dir","recovery_sheet_lang","threads","progress","json"])
        .requires("full")))]
    Rekey {
        /// Re-encrypt the payload with a fresh key. Stealth needs --output.
        #[arg(long)]
        full: bool,
        #[command(flatten)]
        rebuild: update::RebuildArgs,
        vault: PathBuf,
        #[arg(long)]
        keyfile: Option<PathBuf>,
        #[arg(long)]
        new_keyfile: Option<PathBuf>,
        #[arg(long, conflicts_with = "new_keyfile")]
        clear_keyfile: bool,
        #[arg(long)]
        password_stdin: bool,
        /// Allow unlocking vault headers requesting expensive Argon2id KDF parameters (> 1 GiB RAM, > 16 iterations, or > 16 lanes).
        #[arg(long)]
        allow_expensive_kdf: bool,
        /// Allow setting a weak new password (zxcvbn score < 2) without blocking rekey.
        #[arg(long)]
        allow_weak_password: bool,
    },
    /// Split an existing .vault file into numbered multi-part volumes (.001, .002, ...).
    Split {
        vault: PathBuf,
        /// Maximum size of each part in MiB (e.g. 4000 for FAT32).
        #[arg(long, value_name = "MiB", value_parser = clap::value_parser!(u64).range(1..=MAX_CONTAINER_MIB))]
        part_mb: u64,
        #[arg(short, long)]
        output_dir: Option<PathBuf>,
        /// Progress display on stderr: auto (TTY only), always, or never.
        #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
        progress: ProgressMode,
    },
    /// Join a numbered split volume (.001, .002, ...) back into a single .vault file.
    Join {
        /// Path to any part of the split volume (typically the .001 file).
        part: PathBuf,
        /// Output file or folder. An existing file is kept unless --force is given.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Allow --output to overwrite an existing file.
        #[arg(long, requires = "output")]
        force: bool,
        /// Progress display on stderr: auto (TTY only), always, or never.
        #[arg(long, value_enum, default_value_t = ProgressMode::Auto)]
        progress: ProgressMode,
    },
    /// Finish or undo a rekey, repair, update or creation of a split volume that was interrupted.
    ///
    /// A complete new version is kept. Otherwise the previous parts are restored.
    SplitRecover {
        /// Any part, the path without .001, a .rpm_bak_* file or the .rpm_split_journal_*.json file.
        path: PathBuf,
    },
    /// Split or combine Shamir recovery shares offline.
    #[command(subcommand)]
    RecoveryShares(RecoveryShares),
    /// Generate an offline printable HTML recovery sheet from an existing 24-word recovery phrase.
    RecoverySheet {
        /// Output path for the self-contained HTML recovery sheet.
        #[arg(short, long, value_name = "PATH")]
        output: PathBuf,
        /// Optional vault filename or label printed on the sheet.
        #[arg(long, value_name = "NAME")]
        vault_name: Option<String>,
        /// Note on the sheet that a keyfile is bound to password unlock (not required for recovery).
        #[arg(long)]
        has_keyfile: bool,
        /// Sheet language (en or tr).
        #[arg(long, value_enum, default_value_t = RecoverySheetLang::En)]
        lang: RecoverySheetLang,
        /// Read the 24-word recovery phrase from stdin instead of an interactive hidden prompt.
        #[arg(long)]
        recovery_stdin: bool,
        /// Overwrite the output file if it already exists.
        #[arg(long)]
        force: bool,
    },
    /// Measure Argon2id on this device and recommend standard vault settings.
    BenchKdf {
        #[arg(long, default_value_t = rpm_core::DEFAULT_KDF_BENCHMARK_TARGET_MS)]
        target_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Generate a random binary keyfile. Keep a secure backup.
    Keyfile {
        #[arg(short, long)]
        output: PathBuf,
        #[arg(long, default_value_t = rpm_storage::DEFAULT_KEYFILE_BYTES)]
        bytes: usize,
        /// Replace an existing file. Losing the original keyfile can lock you out.
        #[arg(long)]
        force: bool,
    },
    /// Generate a random password or a Diceware passphrase.
    Password {
        /// Random password length (default 24).
        #[arg(long)]
        length: Option<usize>,
        #[arg(long)]
        no_symbols: bool,
        #[arg(long, conflicts_with_all = ["length", "no_symbols"])]
        diceware: bool,
        #[arg(long, default_value_t = rpm_core::DEFAULT_DICEWARE_WORDS, requires = "diceware")]
        words: usize,
        #[arg(long, default_value = "-", requires = "diceware")]
        separator: String,
    },
    /// Manage Windows Explorer right-click menu and .vault association (HKCU).
    ShellIntegration {
        #[arg(value_enum)]
        action: ShellAction,
    },
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum RecoverySheetLang {
    En,
    Tr,
}

impl From<RecoverySheetLang> for AppLanguage {
    fn from(value: RecoverySheetLang) -> Self {
        match value {
            RecoverySheetLang::En => AppLanguage::En,
            RecoverySheetLang::Tr => AppLanguage::Tr,
        }
    }
}

#[derive(Copy, Clone, Debug, ValueEnum)]
pub enum ShellAction {
    Status,
    Install,
    Uninstall,
}

const MIB: u64 = 1024 * 1024;
const MAX_CONTAINER_MIB: u64 = rpm_core::constants::MAX_CONTAINER_SIZE / MIB;
const MAX_PIPELINE_THREADS_I64: i64 = rpm_core::MAX_PIPELINE_THREADS as i64;

fn check_wipe_nonexistent_targets<'a>(
    sources: impl Iterator<Item = &'a PathBuf>,
    targets: impl Iterator<Item = &'a PathBuf>,
) -> Result<(), String> {
    let target_list: Vec<&PathBuf> = targets.collect();
    if target_list.is_empty() {
        return Ok(());
    }
    for source in sources {
        let src_canon = fs::canonicalize(source)
            .map_err(|e| format!("cannot canonicalize source {}: {e}", source.display()))?;
        if target_list
            .iter()
            .any(|t| path_is_within_dir(t, &src_canon))
        {
            return Err(
                "--wipe would remove a recovery output or recovery sheet target path".into(),
            );
        }
    }
    Ok(())
}

fn check_weak_password_policy(
    label: &str,
    password: &str,
    allow_weak_password: bool,
) -> Result<(), String> {
    if allow_weak_password || password.is_empty() {
        return Ok(());
    }
    let score = zxcvbn::zxcvbn(password, &[]).score();
    if score < zxcvbn::Score::Two {
        return Err(format!(
            "{label} is too weak (zxcvbn score {score}/4; minimum recommended is 2/4). Choose a stronger passphrase or pass --allow-weak-password to proceed intentionally."
        ));
    }
    Ok(())
}

fn write_recovery_text_file(path: &Path, phrase: &str, force: bool) -> Result<(), StorageError> {
    if path.is_dir() {
        return Err(StorageError::InvalidPath(format!(
            "recovery output path is a directory: {}",
            path.display()
        )));
    }
    let write_fn = |writer: &mut std::io::BufWriter<File>| -> Result<(), StorageError> {
        writeln!(writer, "{phrase}")?;
        Ok(())
    };
    if force {
        atomic_write_private(path, write_fn)?;
    } else {
        atomic_write_private_new(path, write_fn)?;
    }
    Ok(())
}

fn validate_recovery_target(flag: &str, path: &Path, force: bool) -> Result<(), String> {
    validate_recovery_target_once(flag, path, force, &mut HashSet::new())
}

fn validate_recovery_target_once(
    flag: &str,
    path: &Path,
    force: bool,
    probed: &mut HashSet<PathDedupKey>,
) -> Result<(), String> {
    if path.as_os_str().is_empty() {
        return Err(format!("{flag} path cannot be empty"));
    }
    if path.is_dir() {
        return Err(format!("{flag} path is a directory: {}", path.display()));
    }
    if !force && fs::symlink_metadata(path).is_ok() {
        return Err(format!(
            "{flag} already exists: {} (use --force to overwrite)",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut existing_ancestor: Option<&Path> = None;
    for anc in parent.ancestors() {
        let check = if anc.as_os_str().is_empty() {
            Path::new(".")
        } else {
            anc
        };
        match fs::symlink_metadata(check) {
            Ok(_) => {
                existing_ancestor = Some(check);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("{flag} cannot check {}: {e}", check.display())),
        }
    }
    if let Some(anc) = existing_ancestor {
        if !anc.is_dir() {
            return Err(format!(
                "{flag} parent path is not a directory: {}",
                anc.display()
            ));
        }
        if !probed.insert(path_dedup_key(anc)) {
            return Ok(());
        }
        let mut suffix = [0u8; 6];
        rand::RngCore::fill_bytes(&mut OsRng, &mut suffix);
        let mut hex = String::with_capacity(12);
        for b in suffix {
            hex.push_str(&format!("{b:02x}"));
        }
        let probe = anc.join(format!(".rpm_probe_{hex}.tmp"));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(f) => {
                drop(f);
                fs::remove_file(&probe)
                    .map_err(|e| format!("{flag} cannot remove destination probe: {e}"))?;
            }
            Err(e) => {
                return Err(format!(
                    "{flag} destination directory is not writable ({}): {e}",
                    anc.display()
                ));
            }
        }
    }
    Ok(())
}

fn print_created_vault_summary<W: Write>(
    stdout: &mut W,
    split_mode: bool,
    out_vault: &Path,
    created_outputs: &[PathBuf],
) -> std::io::Result<()> {
    if split_mode {
        if created_outputs.len() == 1 {
            writeln!(
                stdout,
                "Encrypted (1 part): {}",
                created_outputs[0].display()
            )?;
        } else if let (Some(first), Some(last)) = (created_outputs.first(), created_outputs.last())
        {
            writeln!(
                stdout,
                "Encrypted ({} parts): {} .. {}",
                created_outputs.len(),
                first.display(),
                last.display()
            )?;
        }
    } else {
        writeln!(stdout, "Encrypted: {}", out_vault.display())?;
    }
    Ok(())
}

#[test]
fn wipe_failures_are_distinct_from_deliberately_preserved_sources() {
    let mut stderr = Vec::new();
    let mut report = WipeReport::default();
    report.preserved.push(rpm_storage::WipePreservedEntry {
        path: "modified".into(),
        reason: WipePreservedReason::ContentChanged,
    });
    assert_eq!(emit_wipe_report(&mut stderr, &report, "created"), 0);
    report
        .errors
        .push(("locked".into(), "access denied".into()));
    assert_eq!(emit_wipe_report(&mut stderr, &report, "created"), 1);
    assert!(std::str::from_utf8(&stderr)
        .unwrap()
        .contains("Vault created"));
    assert_eq!(
        emit_wipe_result(
            &mut stderr,
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied).into()),
            "updated"
        ),
        1
    );
    assert!(std::str::from_utf8(&stderr)
        .unwrap()
        .contains("Vault updated"));
}

#[test]
fn cancelled_wipe_reports_committed_vault_and_kept_sources() {
    for action in ["created", "updated"] {
        let report = WipeReport {
            cancelled: true,
            wiped_files: 2,
            ..Default::default()
        };
        let mut stderr = Vec::new();
        assert_eq!(emit_wipe_report(&mut stderr, &report, action), 1);
        let text = String::from_utf8(stderr).unwrap();
        assert!(text.contains(&format!("Vault {action}")));
        assert!(
            text.contains("cancelled")
                && text.contains("2 source file(s)")
                && text.contains("kept")
        );
    }
}

fn report_wipe_cancelled(stderr: &mut impl Write, action: &str, wiped: usize) {
    let _ = writeln!(stderr, "Vault {action}. Secure wipe cancelled after wiping {wiped} source file(s). Remaining source files were kept.");
}

fn emit_wipe_result(
    stderr: &mut impl Write,
    result: Result<WipeReport, StorageError>,
    action: &str,
) -> i32 {
    match result {
        Ok(report) => emit_wipe_report(stderr, &report, action),
        Err(err) => {
            let _ = writeln!(stderr, "Vault {action}. Wiping sources failed: {err}");
            1
        }
    }
}

fn emit_wipe_report<W: Write>(stderr: &mut W, report: &WipeReport, action: &str) -> i32 {
    for notice in &report.hard_link_notices {
        let _ = writeln!(
            stderr,
            "Warning: skipped overwrite for hard-linked file {} ({} links; unlinked selected path only, other link(s) preserved)",
            notice.path.display(),
            notice.hard_links
        );
    }
    for entry in &report.preserved {
        let reason = match entry.reason {
            WipePreservedReason::IdentityChanged => "identity changed after packing",
            WipePreservedReason::ContentChanged => "modified after packing",
            WipePreservedReason::NotArchived => "not archived in vault",
            WipePreservedReason::DirectoryNotEmpty => {
                "directory contains unarchived or preserved entries"
            }
        };
        let _ = writeln!(stderr, "Preserved ({reason}): {}", entry.path.display());
    }
    for (path, err) in &report.errors {
        let _ = writeln!(stderr, "Warning wiping {}: {err}", path.display());
    }
    if report.cancelled {
        report_wipe_cancelled(stderr, action, report.wiped_files);
    } else if !report.errors.is_empty() {
        let _ = writeln!(stderr, "Vault {action}. Some sources could not be wiped.");
    }
    i32::from(report.cancelled || !report.errors.is_empty())
}

/// One line from stdin without the invisible mark that PowerShell can put in front of it, and
/// whether the mark was there.
fn read_piped_secret(stdin: &mut impl BufRead) -> Result<(Zeroizing<String>, bool), String> {
    let _waiting = interrupt::SecretInput::begin();
    let mut line = Zeroizing::new(String::new());
    stdin
        .read_line(&mut line)
        .map_err(|e| format!("failed reading stdin: {e}"))?;
    let len = line.trim_end_matches(&['\r', '\n'][..]).len();
    line.truncate(len);
    let had_mark = line.starts_with(password::MARK);
    if had_mark {
        line.remove(0);
    }
    if line.is_empty() {
        return Err("empty secret input from stdin".into());
    }
    Ok((line, had_mark))
}

fn read_secret_line<R: BufRead>(
    prompt: &str,
    from_stdin: bool,
    confirm: bool,
    stdin: &mut R,
) -> Result<Zeroizing<String>, String> {
    let _waiting = interrupt::SecretInput::begin();
    if from_stdin {
        return read_piped_secret(stdin).map(|(line, _)| line);
    }

    let first = Zeroizing::new(
        rpassword::prompt_password_with_config(
            prompt,
            rpassword::ConfigBuilder::new()
                .output_writer(std::io::stderr())
                .build(),
        )
        .map_err(|e| format!("failed reading secret: {e}"))?,
    );
    if first.is_empty() {
        return Err("secret input cannot be empty".into());
    }
    if confirm {
        let second = Zeroizing::new(
            rpassword::prompt_password_with_config(
                format!("Confirm {prompt}"),
                rpassword::ConfigBuilder::new()
                    .output_writer(std::io::stderr())
                    .build(),
            )
            .map_err(|e| format!("failed reading confirmation: {e}"))?,
        );
        if *first != *second {
            return Err("entries do not match".into());
        }
    }
    Ok(first)
}

fn load_keyfile(path: Option<&Path>) -> Result<Option<SecretKey>, String> {
    match path {
        None => Ok(None),
        Some(p) => {
            let mut f =
                File::open(p).map_err(|e| format!("cannot open keyfile {}: {e}", p.display()))?;
            let key = hash_keyfile_reader(&mut f).map_err(|e| e.to_string())?;
            Ok(Some(key))
        }
    }
}

fn format_metadata_plain(meta: &VaultMetadata) -> String {
    let mib = (meta.original_size as f64) / (1024.0 * 1024.0);
    let mut lines = vec![
        format!("Original Name : {}", meta.filename),
        format!(
            "Original Size : {} bytes ({mib:.2} MiB)",
            meta.original_size
        ),
        format!("File Count    : {}", meta.file_count),
        format!("Created       : {}", meta.created_at),
        format!("Source Type   : {}", meta.source_type),
        format!("Compressed    : {}", meta.compressed),
    ];
    if !meta.files.is_empty() {
        lines.push(format!("Manifest ({} entries):", meta.files.len()));
        for f in meta.files.iter().take(100) {
            lines.push(format!("  - {} ({} bytes)", f.path, f.size));
        }
        if meta.files.len() > 100 {
            lines.push(format!("  ... and {} more", meta.files.len() - 100));
        }
    }
    lines.join("\n")
}

fn exit_code_for_storage_error(err: &StorageError) -> i32 {
    match err {
        StorageError::Crypto(CryptoError::AuthenticationFailed | CryptoError::KeyfileRequired) => 2,
        _ => 1,
    }
}

pub fn generate_random_password(length: usize, symbols: bool) -> Zeroizing<String> {
    let mut alphabet: Vec<u8> =
        b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789".to_vec();
    if symbols {
        alphabet.extend_from_slice(b"!@#$%^&*()-_=+[]{}");
    }
    let len = length.clamp(8, 128);
    let mut out = String::with_capacity(len);
    let mut rng = OsRng;
    for _ in 0..len {
        let idx = rng.gen_range(0..alphabet.len());
        out.push(alphabet[idx] as char);
    }
    Zeroizing::new(out)
}

pub fn run_cli_args<I, S, R, W1, W2>(
    args: I,
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
    kdf_override: Option<KdfParams>,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
    R: BufRead,
    W1: Write,
    W2: Write,
{
    run_cli_args_with_tty(args, stdin, stdout, stderr, kdf_override, false)
}

pub fn run_cli_args_with_tty<I, S, R, W1, W2>(
    args: I,
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
    kdf_override: Option<KdfParams>,
    stderr_is_tty: bool,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
    R: BufRead,
    W1: Write,
    W2: Write,
{
    run_cli_args_with_pre_wipe_hook(
        args,
        stdin,
        stdout,
        stderr,
        kdf_override,
        stderr_is_tty,
        None::<fn()>,
    )
}

#[doc(hidden)]
pub fn run_cli_args_with_pre_wipe_hook<I, S, R, W1, W2, F>(
    args: I,
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
    kdf_override: Option<KdfParams>,
    stderr_is_tty: bool,
    pre_wipe_hook: Option<F>,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
    R: BufRead,
    W1: Write,
    W2: Write,
    F: FnOnce(),
{
    run_cli_args_with_hooks(
        args,
        stdin,
        stdout,
        stderr,
        kdf_override,
        stderr_is_tty,
        None::<fn()>,
        pre_wipe_hook,
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn run_cli_args_with_hooks<I, S, R, W1, W2, F1, F2>(
    args: I,
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
    kdf_override: Option<KdfParams>,
    stderr_is_tty: bool,
    pre_recovery_hook: Option<F1>,
    pre_wipe_hook: Option<F2>,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
    R: BufRead,
    W1: Write,
    W2: Write,
    F1: FnOnce(),
    F2: FnOnce(),
{
    run_cli_args_with_interrupt(
        args,
        stdin,
        stdout,
        stderr,
        kdf_override,
        stderr_is_tty,
        pre_recovery_hook,
        pre_wipe_hook,
        &Interrupt::default(),
    )
}

/// Entry point of the binary. `interrupt` connects the command to a signal handler.
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn run_cli_args_with_interrupt<I, S, R, W1, W2, F1, F2>(
    args: I,
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
    kdf_override: Option<KdfParams>,
    stderr_is_tty: bool,
    pre_recovery_hook: Option<F1>,
    pre_wipe_hook: Option<F2>,
    interrupt: &Interrupt,
) -> i32
where
    I: IntoIterator<Item = S>,
    S: Into<std::ffi::OsString> + Clone,
    R: BufRead,
    W1: Write,
    W2: Write,
    F1: FnOnce(),
    F2: FnOnce(),
{
    let parsed = match Cli::try_parse_from(args) {
        Ok(c) => c,
        Err(err) => {
            let is_help = err.kind() == clap::error::ErrorKind::DisplayHelp
                || err.kind() == clap::error::ErrorKind::DisplayVersion;
            if is_help {
                let _ = write!(stdout, "{err}");
            } else {
                let _ = write!(stderr, "{err}");
            }
            return if is_help { 0 } else { 2 };
        }
    };
    interrupt.start(parsed.command.cleans_up());
    let code = run_command(
        parsed.command,
        stdin,
        stdout,
        stderr,
        kdf_override,
        stderr_is_tty,
        pre_recovery_hook,
        pre_wipe_hook,
        Arc::clone(&interrupt.cancel),
    );
    interrupt.exit_code(code)
}

#[allow(clippy::too_many_arguments)]
fn run_command<R, W1, W2, F1, F2>(
    command: Commands,
    stdin: &mut R,
    stdout: &mut W1,
    stderr: &mut W2,
    kdf_override: Option<KdfParams>,
    stderr_is_tty: bool,
    mut pre_recovery_hook: Option<F1>,
    mut pre_wipe_hook: Option<F2>,
    cancel: Arc<AtomicBool>,
) -> i32
where
    R: BufRead,
    W1: Write,
    W2: Write,
    F1: FnOnce(),
    F2: FnOnce(),
{
    let kdf = kdf_override.unwrap_or(rpm_core::STEALTH_KDF_PARAMS);

    match command {
        Commands::Update(args) => match args.run(
            stdin,
            stdout,
            stderr,
            kdf_override,
            false,
            stderr_is_tty,
            pre_recovery_hook,
            pre_wipe_hook,
            cancel,
        ) {
            Ok(code) => code,
            Err(err) => {
                let _ = writeln!(stderr, "Error: {err}");
                exit_code_for_storage_error(&err)
            }
        },
        Commands::RecoveryShares(args) => match args.run(stdin, stdout) {
            Ok(()) => 0,
            Err(err) => {
                let _ = writeln!(stderr, "Error: {err}");
                1
            }
        },
        Commands::Audit(args) => match args.run(stdout, stderr, stderr_is_tty, cancel) {
            Ok(code) => code,
            Err(err) => {
                let _ = writeln!(stderr, "Audit error: {err}");
                1
            }
        },
        Commands::Diff(args) => match args.run(stdin, stdout, stderr, &kdf) {
            Ok(()) => 0,
            Err(err) => {
                let _ = writeln!(stderr, "Error comparing vaults: {err}");
                exit_code_for_storage_error(&err)
            }
        },
        Commands::Encrypt {
            exclusions,
            sources,
            container_mb,
            split_mb,
            stealth,
            reed_solomon,
            hidden,
            hidden_keyfile,
            hidden_no_compress,
            output_dir,
            keyfile,
            no_compress,
            wipe,
            recovery_out,
            recovery_sheet,
            recovery_shares,
            recovery_shares_dir,
            recovery_shares_sheets_dir,
            recovery_sheet_lang,
            force,
            strict,
            allow_weak_password,
            password_stdin,
            progress,
            threads,
        } => {
            for s in sources.iter().chain(&hidden) {
                if !s.exists() {
                    let _ = writeln!(stderr, "Error: source not found: {}", s.display());
                    return 1;
                }
            }
            if let Some(dir) = output_dir.as_deref() {
                if !dir.is_dir() {
                    let _ = writeln!(stderr, "Error: output directory missing: {}", dir.display());
                    return 1;
                }
            }
            if let Some(s_mb) = split_mb {
                if let Err(err) =
                    validate_split_bounds(s_mb * MIB, container_mb.map(|c| c * MIB), reed_solomon)
                {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
            }

            if !hidden.is_empty() {
                if let Err(err) = check_compartment_sources(&sources, &hidden) {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
            }

            let base_dir = output_dir.as_deref().unwrap_or_else(|| {
                sources[0]
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
            });
            let base_name = if sources.len() == 1 {
                sources[0]
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "Archive".into())
            } else {
                "Archive".into()
            };
            let out_vault = if split_mb.is_some() {
                unique_split_base(&base_dir.join(format!("{base_name}.vault")))
            } else {
                unique_path(&base_dir.join(format!("{base_name}.vault")))
            };

            let share_label = out_vault.file_name().map(|s| s.to_string_lossy());
            let plan = shares::Plan::new(
                share_label.as_deref(),
                recovery_shares.map_or(0, |(_, n)| n),
                recovery_shares_dir.as_deref(),
                recovery_shares_sheets_dir.as_deref(),
            );
            if wipe {
                if let Err(err) = check_wipe_targets(
                    sources.iter().chain(&hidden),
                    base_dir,
                    keyfile.iter().chain(&hidden_keyfile),
                ) {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
                if let Err(err) = check_wipe_nonexistent_targets(
                    sources.iter().chain(&hidden),
                    recovery_out
                        .iter()
                        .chain(&recovery_sheet)
                        .chain(plan.paths()),
                ) {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
            }

            let mut protected_paths: Vec<&Path> = Vec::new();
            for p in keyfile.iter().chain(&hidden_keyfile) {
                protected_paths.push(p.as_path());
            }
            for s in sources.iter().chain(&hidden) {
                protected_paths.push(s.as_path());
            }
            if let Err(err) = check_encrypt_output_conflicts(
                &out_vault,
                split_mb.is_some(),
                recovery_out.as_deref(),
                recovery_sheet.as_deref(),
                &protected_paths,
            ) {
                let _ = writeln!(stderr, "Error: {err}");
                return 1;
            }
            let check_shares = |outputs: &[PathBuf]| {
                for other in recovery_out.iter().chain(&recovery_sheet) {
                    if plan
                        .paths()
                        .any(|p| path_is_within_dir(p, other) || path_is_within_dir(other, p))
                    {
                        return Err(StorageError::InvalidPath(
                            "share path overlaps another recovery output".into(),
                        ));
                    }
                }
                rpm_storage::check_share_targets(
                    plan.paths().map(PathBuf::as_path),
                    &out_vault,
                    split_mb.is_some(),
                    &protected_paths,
                    outputs,
                )
            };
            if let Err(err) = check_shares(&[])
                .map_err(|e| e.to_string())
                .and_then(|_| plan.prepare(force))
            {
                let _ = writeln!(stderr, "Error planning recovery shares: {err}");
                return 1;
            }
            if let Some(rec_path) = recovery_out.as_deref() {
                if let Err(err) = validate_recovery_target("--recovery-out", rec_path, force) {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
            }
            if let Some(sheet_path) = recovery_sheet.as_deref() {
                if let Err(err) = validate_recovery_target("--recovery-sheet", sheet_path, force) {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
            }

            let keyfile_hash = match load_keyfile(keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    return 1;
                }
            };

            let password = match read_secret_line(
                "Vault password: ",
                password_stdin,
                !password_stdin,
                stdin,
            ) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    return 1;
                }
            };
            if let Err(msg) =
                check_weak_password_policy("Vault password", &password, allow_weak_password)
            {
                let _ = writeln!(stderr, "Error: {msg}");
                return 1;
            }

            let hidden_creds = if hidden.is_empty() {
                None
            } else {
                let hidden_password = match read_secret_line(
                    "Hidden password: ",
                    password_stdin,
                    !password_stdin,
                    stdin,
                ) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                };
                if let Err(msg) = check_weak_password_policy(
                    "Hidden password",
                    &hidden_password,
                    allow_weak_password,
                ) {
                    let _ = writeln!(stderr, "Error: {msg}");
                    return 1;
                }
                let hidden_keyfile_hash = match load_keyfile(hidden_keyfile.as_deref()) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                };
                Some((hidden_password, hidden_keyfile_hash))
            };

            let wipe_keys = wipe.then(|| {
                (
                    keyfile_hash.clone(),
                    hidden_creds.as_ref().and_then(|(_, hash)| hash.clone()),
                )
            });
            let rec_entropy = generate_recovery_entropy();
            let generated = match recovery_shares
                .map(|(m, n)| rpm_core::split_recovery_entropy(&rec_entropy, m, n))
                .transpose()
            {
                Ok(s) => s,
                Err(err) => {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
            };
            let phrase = match entropy_to_mnemonic(&rec_entropy) {
                Ok(p) => p,
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    return 1;
                }
            };

            let reporter = CliProgressReporter::new(progress, stderr_is_tty, "Encrypting");
            let skipped_items: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
            let on_skip = {
                let skipped = Arc::clone(&skipped_items);
                let strict_cancel = Arc::clone(&cancel);
                move |msg: &str| {
                    if let Ok(mut list) = skipped.lock() {
                        list.push(msg.to_string());
                    }
                    if strict {
                        strict_cancel.store(true, Ordering::Relaxed);
                    }
                }
            };
            let allow_custom_stealth_kdf = kdf_override.is_some();

            let container_size_bytes = container_mb.map(|mb| mb * MIB);
            let split_part_bytes = split_mb.map(|mb| mb * MIB);
            let filter = exclusions.config();
            let warnings = RefCell::new(&mut *stderr);
            let on_low_space = |low| warn_low_space(&mut **warnings.borrow_mut(), Some(low));
            let settings = EncryptRunOptions {
                filter: &filter,
                split_part_bytes,
                threads: usize::from(threads),
                capture_wipe_plan: wipe,
                allow_custom_stealth_kdf,
                on_low_space: Some(&on_low_space),
            };
            let enc_res: Result<
                (
                    Vec<PathBuf>,
                    PackedWipePlan,
                    Option<EncryptVerificationMaterial>,
                    u64,
                ),
                StorageError,
            > = if let Some((hidden_password, hidden_keyfile_hash)) = hidden_creds {
                let opts = HiddenEncryptOptions {
                    stealth,
                    reed_solomon,
                    kdf,
                    container_size_bytes: container_size_bytes
                        .expect("--hidden requires --container-mb"),
                    decoy_recovery_key: Some(rec_entropy),
                    decoy_keyfile_hash: keyfile_hash,
                    decoy_compressed: !no_compress,
                    hidden_keyfile_hash,
                    hidden_compressed: !hidden_no_compress,
                    ..Default::default()
                };
                encrypt_hidden_sources_v5_with_filter(
                    &sources,
                    &hidden,
                    &out_vault,
                    password.as_bytes(),
                    hidden_password.as_bytes(),
                    &opts,
                    &settings,
                    reporter.callback(),
                    Arc::clone(&cancel),
                    on_skip,
                )
                .map(|(_, outer, inner, parts, plan, verify)| {
                    let largest = outer.original_size.max(inner.original_size);
                    (parts, plan, wipe.then_some(verify), largest)
                })
            } else {
                let opts = EncryptOptions {
                    stealth,
                    reed_solomon,
                    kdf,
                    recovery_key: Some(rec_entropy),
                    keyfile_hash,
                    compressed: !no_compress,
                    container_size_bytes,
                    ..Default::default()
                };
                encrypt_sources_v5_with_filter(
                    &sources,
                    &out_vault,
                    password.as_bytes(),
                    &opts,
                    &settings,
                    reporter.callback(),
                    Arc::clone(&cancel),
                    on_skip,
                )
                .map(|(_, meta, parts, plan, verify)| {
                    (parts, plan, wipe.then_some(verify), meta.original_size)
                })
            };
            reporter.finish(stderr);

            let skipped_list = skipped_items.lock().map(|g| g.clone()).unwrap_or_default();
            if strict && !skipped_list.is_empty() {
                for item in skipped_list.iter().take(100) {
                    let _ = writeln!(stderr, "Error (--strict): {item}");
                }
                if skipped_list.len() > 100 {
                    let _ = writeln!(
                        stderr,
                        "Error (--strict): ... and {} more skipped item(s)",
                        skipped_list.len() - 100
                    );
                }
                let _ = writeln!(
                    stderr,
                    "Error: encryption aborted because --strict was set and {} item(s) were skipped.",
                    skipped_list.len()
                );
                return 1;
            }
            if !skipped_list.is_empty() {
                for item in skipped_list.iter().take(100) {
                    let _ = writeln!(stderr, "Warning: {item}");
                }
                if skipped_list.len() > 100 {
                    let _ = writeln!(
                        stderr,
                        "Warning: ... and {} more skipped item(s)",
                        skipped_list.len() - 100
                    );
                }
                let _ = writeln!(
                    stderr,
                    "Warning: {} item(s) skipped during packaging.",
                    skipped_list.len()
                );
            }
            warn_unmatched(stderr, &filter);
            let (created_outputs, wipe_plan, verify_material, content_bytes) = match enc_res {
                Ok(outputs) => outputs,
                Err(err) => {
                    let _ = writeln!(stderr, "Error encrypting: {err}");
                    return exit_code_for_storage_error(&err);
                }
            };
            warn_large_contents(stderr, content_bytes);

            if let Some(hook) = pre_recovery_hook.take() {
                hook();
            }

            let recovery_label = if hidden.is_empty() {
                "Recovery phrase"
            } else {
                "Outer vault recovery phrase"
            };
            let mut wrote_recovery_out: Option<&Path> = None;
            let mut wrote_recovery_sheet: Option<&Path> = None;
            let mut first_recovery_err: Option<StorageError> = None;

            if let Err(err) = check_recovery_targets_against_outputs(
                &created_outputs,
                recovery_out.as_deref(),
                recovery_sheet.as_deref(),
            )
            .and_then(|_| check_shares(&created_outputs))
            {
                let _ = writeln!(stderr, "Error: {err}");
                first_recovery_err = Some(err);
            } else {
                if let Some(rec_path) = recovery_out.as_deref() {
                    match write_recovery_text_file(rec_path, phrase.as_str(), force) {
                        Ok(()) => wrote_recovery_out = Some(rec_path),
                        Err(err) => {
                            let _ = writeln!(stderr, "Error writing recovery file: {err}");
                            if first_recovery_err.is_none() {
                                first_recovery_err = Some(err);
                            }
                        }
                    }
                }
                if let Some(sheet_path) = recovery_sheet.as_deref() {
                    let vault_label = created_outputs
                        .first()
                        .and_then(|p| p.file_name())
                        .map(|n| n.to_string_lossy().into_owned());
                    let info = RecoverySheetInfo {
                        phrase: phrase.as_str(),
                        vault_label: vault_label.as_deref(),
                        created_at_utc: None,
                        has_keyfile: keyfile.is_some(),
                        language: recovery_sheet_lang.into(),
                    };
                    let sheet_res = if force {
                        write_recovery_sheet_html(sheet_path, &info)
                    } else {
                        write_recovery_sheet_html_new(sheet_path, &info)
                    };
                    match sheet_res {
                        Ok(()) => wrote_recovery_sheet = Some(sheet_path),
                        Err(err) => {
                            let _ = writeln!(stderr, "Error writing recovery sheet: {err}");
                            if first_recovery_err.is_none() {
                                first_recovery_err = Some(err);
                            }
                        }
                    }
                }
            }

            if first_recovery_err.is_none() {
                if let Some(shares) = generated.as_deref() {
                    if let Err(err) = plan.publish(
                        shares,
                        keyfile.is_some(),
                        recovery_sheet_lang.into(),
                        force,
                        stdout,
                    ) {
                        let _ = writeln!(stderr, "Error writing recovery shares: {err}");
                        first_recovery_err = Some(err);
                    }
                }
            }
            // A share stream must stay directly usable by recovery-shares combine.
            let print_shares = recovery_shares.is_some() && plan.paths().next().is_none();
            let print_words =
                recovery_out.is_none() && recovery_sheet.is_none() && recovery_shares.is_none();
            let write_words = |stream: &mut dyn Write| -> std::io::Result<()> {
                writeln!(
                    stream,
                    "\nIMPORTANT - {recovery_label} (save these 24 words):"
                )?;
                writeln!(stream, "  {}", phrase.as_str())?;
                stream.flush()
            };
            let output = (|| -> std::io::Result<()> {
                let mut report: &mut dyn Write = if print_shares { stderr } else { stdout };
                print_created_vault_summary(
                    &mut report,
                    split_part_bytes.is_some(),
                    &out_vault,
                    &created_outputs,
                )?;
                if let Some(rec_path) = wrote_recovery_out {
                    writeln!(
                        report,
                        "{recovery_label} written to: {}",
                        rec_path.display()
                    )?;
                }
                if let Some(sheet_path) = wrote_recovery_sheet {
                    writeln!(
                        report,
                        "Recovery sheet (HTML) written to: {} (print offline and delete the HTML file)",
                        sheet_path.display()
                    )?;
                }
                if first_recovery_err.is_some() || print_words {
                    return write_words(report);
                }
                if let Some((m, n)) = recovery_shares {
                    if let Some(dir) = &recovery_shares_dir {
                        writeln!(
                            report,
                            "Recovery shares ({m} of {n}) written to {}",
                            dir.display()
                        )?;
                    }
                    if let Some(dir) = &recovery_shares_sheets_dir {
                        writeln!(report, "Recovery share cards ({m} of {n}) written to {} (print offline and delete the HTML files)", dir.display())?;
                    }
                    if print_shares {
                        writeln!(report, "Recovery shares ({m} of {n}) written to stdout.")?;
                    }
                }
                report.flush()
            })();
            if first_recovery_err.is_some() || output.is_err() {
                let _ = writeln!(
                    stderr,
                    "WARNING: Vault was created, but writing output failed."
                );
                if wipe {
                    let _ = writeln!(stderr, "Warning: skipping --wipe because writing output failed. Source files were preserved.");
                }
                if output.is_err() && !print_shares && (print_words || first_recovery_err.is_some())
                {
                    let _ = write_words(stderr);
                }
                return 1;
            }

            if let Some(hook) = pre_wipe_hook.take() {
                hook();
            }

            let mut wipe_exit = 0;
            if let Some((outer, inner)) = wipe_keys {
                if let Some(material) = verify_material.as_ref() {
                    let primary_vault = created_outputs.first().unwrap_or(&out_vault);
                    if let Err(err) = verify_encrypted_vault_for_wipe(
                        primary_vault,
                        material,
                        usize::from(threads),
                        Some(&cancel),
                    ) {
                        if !matches!(
                            err,
                            StorageError::Cancelled | StorageError::Crypto(CryptoError::Cancelled)
                        ) {
                            let _ = writeln!(
                                stderr,
                                "Error: post-encryption vault verification failed; aborting --wipe to preserve source files: {err}"
                            );
                            return exit_code_for_storage_error(&err);
                        }
                        wipe_exit = 1;
                    }
                }
                drop(verify_material);
                if wipe_exit != 0 {
                    report_wipe_cancelled(stderr, "created", 0);
                } else if !rpm_storage::workflow::keyfile_matches(
                    keyfile.as_deref(),
                    outer.as_ref(),
                ) || !rpm_storage::workflow::keyfile_matches(
                    hidden_keyfile.as_deref(),
                    inner.as_ref(),
                ) {
                    wipe_exit = 1;
                    let _=writeln!(stderr,"Error: vault created, keyfile changed or inaccessible. Sources preserved. / Kasa oluşturuldu, anahtar dosyası değişti veya okunamadı. Kaynaklar korundu.");
                } else {
                    let wiper = SecureWiper::new(1);
                    wipe_exit = emit_wipe_result(
                        stderr,
                        wiper.wipe_packed_plan(&wipe_plan, Some(&cancel)),
                        "created",
                    );
                }
            }
            wipe_exit
        }

        Commands::Cat {
            vault,
            entry_path,
            max_mb,
            keyfile,
            password_stdin,
            recovery,
            recovery_stdin,
            threads,
            allow_expensive_kdf,
        } => {
            let result = (|| -> Result<(), StorageError> {
                // Clap has already checked the byte limit. Reject invalid targets
                // and gaps in split sets before accessing any credentials.
                rpm_storage::validate_entry_path(&entry_path)?;
                if !vault.is_file() {
                    return Err(StorageError::InvalidPath(format!(
                        "vault not found or not a file: {}",
                        vault.display()
                    )));
                }
                discover_split_parts(&vault)?;
                let key = load_keyfile(keyfile.as_deref()).map_err(StorageError::InvalidInput)?;
                let pw;
                let rec;
                let auth = if recovery || recovery_stdin {
                    rec = shares::read_recovery_key(recovery_stdin, stdin)
                        .map_err(|e| StorageError::InvalidInput(e.to_string()))?;
                    Auth::RecoveryKey(&rec)
                } else {
                    pw = VaultPassword::read("Vault password: ", password_stdin, stdin)
                        .map_err(StorageError::InvalidInput)?
                        .for_vault(&vault, key.as_ref(), &kdf, allow_expensive_kdf, stderr);
                    Auth::Password {
                        password: pw.as_bytes(),
                        keyfile_hash: key.as_ref(),
                    }
                };
                let entry = rpm_storage::extract_entry_chunks_to_memory_v5_with_options(
                    &vault,
                    auth,
                    &entry_path,
                    (max_mb * MIB) as usize,
                    &kdf,
                    usize::from(threads),
                    allow_expensive_kdf,
                    Arc::new(|_, _| {}),
                    cancel,
                )?;
                entry.write_all_to(stdout)?;
                stdout.flush()?;
                Ok(())
            })();
            match result {
                Ok(()) => 0,
                Err(err) => {
                    let _ = writeln!(stderr, "Error reading vault entry: {err}");
                    exit_code_for_storage_error(&err)
                }
            }
        }
        Commands::Decrypt {
            vaults,
            output_dir,
            keyfile,
            only,
            password_stdin,
            recovery,
            recovery_stdin,
            progress,
            threads,
            allow_expensive_kdf,
        } => {
            for v in &vaults {
                if !v.is_file() {
                    vault_not_found(stderr, v);
                    return 1;
                }
            }
            // Collapse multiple parts of the same split volume (e.g. shell glob `archive.vault.*`)
            // to a single canonical `.001` target in O(D + N) with platform-aware canonical dedup.
            let mut split_cache = SplitDiscoveryCache::default();
            let mut seen_splits: HashSet<PathDedupKey> = HashSet::new();
            let mut normalized_vaults = Vec::with_capacity(vaults.len());
            for v in vaults {
                match split_cache.discover(&v) {
                    Ok(Some(set)) => {
                        let first = set.first_part().to_path_buf();
                        if seen_splits.insert(path_dedup_key(&first)) {
                            normalized_vaults.push(first);
                        }
                    }
                    Ok(None) => {
                        normalized_vaults.push(v);
                    }
                    Err(err) => {
                        let _ = writeln!(stderr, "Error decrypting {}: {err}", v.display());
                        return exit_code_for_storage_error(&err);
                    }
                }
            }
            let vaults = normalized_vaults;
            if !only.is_empty() && vaults.len() > 1 {
                let _ = writeln!(
                    stderr,
                    "Error: --only can only be used with a single .vault file"
                );
                return 1;
            }
            if let Some(dir) = output_dir.as_deref() {
                if !dir.is_dir() {
                    let _ = writeln!(stderr, "Error: output directory missing: {}", dir.display());
                    return 1;
                }
            }

            let keyfile_hash = if recovery || recovery_stdin {
                None
            } else {
                match load_keyfile(keyfile.as_deref()) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                }
            };

            let rec_key: Option<SecretKey>;
            let pw: Option<VaultPassword>;
            if recovery || recovery_stdin {
                rec_key = Some(match shares::read_recovery_key(recovery_stdin, stdin) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                });
                pw = None;
            } else {
                pw = Some(
                    match VaultPassword::read("Vault password: ", password_stdin, stdin) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = writeln!(stderr, "Error: {e}");
                            return 1;
                        }
                    },
                );
                rec_key = None;
            }

            let total_vaults = vaults.len();
            for (idx, v) in vaults.iter().enumerate() {
                let target_root = output_dir.as_deref().unwrap_or_else(|| {
                    v.parent()
                        .filter(|p| !p.as_os_str().is_empty())
                        .unwrap_or_else(|| Path::new("."))
                });
                let password = pw.as_ref().map(|pw| {
                    let key = keyfile_hash.as_ref();
                    pw.for_vault(v, key, &kdf, allow_expensive_kdf, stderr)
                });
                let auth = match (&rec_key, &password) {
                    (Some(key), _) => Auth::RecoveryKey(key),
                    (None, password) => Auth::Password {
                        password: password.as_ref().map_or(&[][..], |p| p.as_bytes()),
                        keyfile_hash: keyfile_hash.as_ref(),
                    },
                };
                let label = if total_vaults > 1 {
                    format!("[{}/{}] Decrypting", idx + 1, total_vaults)
                } else {
                    "Decrypting".to_string()
                };
                let reporter = CliProgressReporter::new(progress, stderr_is_tty, label);
                let warnings = RefCell::new(&mut *stderr);
                let on_low_space = |low| warn_low_space(&mut **warnings.borrow_mut(), Some(low));
                let dec_res = decrypt_vault_v5_with_options(
                    v,
                    target_root,
                    auth,
                    (!only.is_empty()).then_some(only.as_slice()),
                    &kdf,
                    usize::from(threads),
                    allow_expensive_kdf,
                    Some(&on_low_space),
                    reporter.callback(),
                    Arc::clone(&cancel),
                );
                reporter.finish(stderr);
                match dec_res {
                    Ok(summary) => {
                        let _ = writeln!(
                            stdout,
                            "Decrypted: {} -> {} ({} file(s))",
                            v.display(),
                            summary.output_path.display(),
                            summary.files_extracted
                        );
                    }
                    Err(err) => {
                        let _ = writeln!(stderr, "Error decrypting {}: {err}", v.display());
                        return exit_code_for_storage_error(&err);
                    }
                }
            }
            0
        }

        Commands::Inspect {
            vault,
            integrity_only,
            json,
            keyfile,
            password_stdin,
            recovery,
            recovery_stdin,
            threads,
            allow_expensive_kdf,
        } => {
            if !vault.is_file() {
                vault_not_found(stderr, &vault);
                return 1;
            }
            if integrity_only {
                match check_vault_integrity_with_parts_and_threads(&vault, usize::from(threads)) {
                    Ok((rep, split_parts)) => {
                        if json {
                            let val = serde_json::json!({
                                "path": vault,
                                "ok": rep.ok,
                                "version": rep.version,
                                "file_size": rep.file_size,
                                "sha256": rep.sha256_hex,
                                "sha256_only": rep.sha256_only,
                                "has_reed_solomon": rep.has_reed_solomon,
                                "rs_repaired_bytes": rep.rs_repaired_bytes,
                                "has_keyfile": rep.has_keyfile,
                                "has_recovery": rep.has_recovery,
                                "chunk_count": rep.chunk_count,
                                "split_parts": split_parts.unwrap_or(1),
                                "message": rep.message,
                            });
                            let _ =
                                writeln!(stdout, "{}", serde_json::to_string_pretty(&val).unwrap());
                        } else if rep.sha256_only {
                            let _ = writeln!(stdout, "{}", rep.message);
                            if let Some(n) = split_parts {
                                let _ = writeln!(stdout, "split_parts: {n}");
                            }
                        } else if rep.has_reed_solomon {
                            let _ = writeln!(
                                stdout,
                                "{}\nhas_reed_solomon: {}\nrs_repaired_bytes: {}",
                                rep.message, rep.has_reed_solomon, rep.rs_repaired_bytes
                            );
                            if let Some(n) = split_parts {
                                let _ = writeln!(stdout, "split_parts: {n}");
                            }
                        } else {
                            let _ = writeln!(
                                stdout,
                                "{}\nhas_reed_solomon: {}",
                                rep.message, rep.has_reed_solomon
                            );
                            if let Some(n) = split_parts {
                                let _ = writeln!(stdout, "split_parts: {n}");
                            }
                        }
                        return if rep.ok { 0 } else { 1 };
                    }
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                }
            }

            // Validate split volume completeness before prompting for credentials.
            let mut reader = match open_vault_reader(&vault) {
                Ok(r) => r,
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    return 1;
                }
            };
            let split_parts = reader.is_split().then_some(reader.part_count());

            let keyfile_hash = if recovery || recovery_stdin {
                None
            } else {
                match load_keyfile(keyfile.as_deref()) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                }
            };

            let rec_key: Option<SecretKey>;
            let pw: Option<VaultPassword>;
            if recovery || recovery_stdin {
                rec_key = Some(match shares::read_recovery_key(recovery_stdin, stdin) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                });
                pw = None;
            } else {
                pw = Some(
                    match VaultPassword::read("Vault password: ", password_stdin, stdin) {
                        Ok(s) => s,
                        Err(e) => {
                            let _ = writeln!(stderr, "Error: {e}");
                            return 1;
                        }
                    },
                );
                rec_key = None;
            }

            let password = pw.map(|pw| {
                let key = keyfile_hash.as_ref();
                pw.for_vault(&vault, key, &kdf, allow_expensive_kdf, stderr)
            });
            let auth = match (&rec_key, &password) {
                (Some(key), _) => Auth::RecoveryKey(key),
                (None, password) => Auth::Password {
                    password: password.as_ref().map_or(&[][..], |p| p.as_bytes()),
                    keyfile_hash: keyfile_hash.as_ref(),
                },
            };

            match inspect_header_seekable_with_options(
                &mut reader,
                auth,
                &kdf,
                usize::from(threads),
                allow_expensive_kdf,
                None,
            ) {
                Ok(info) => {
                    if json {
                        let mut buf = ReportBuffer::new(stdout);
                        let out = buf.writer();
                        if let Err(err) = rpm_storage::workflow::write_inspection_json(
                            &mut *out,
                            &vault,
                            split_parts.unwrap_or(1),
                            &info,
                        )
                        .and_then(|()| writeln!(out).and_then(|()| out.flush()).map_err(Into::into))
                        {
                            let _ = writeln!(stderr, "Error: {err}");
                            return exit_code_for_storage_error(&err);
                        }
                    } else {
                        let rs_line = if info.has_reed_solomon {
                            format!(
                                "has_reed_solomon: true\nrs_repaired_bytes: {}\n",
                                info.rs_repaired_bytes
                            )
                        } else {
                            "has_reed_solomon: false\n".into()
                        };
                        let split_line = match split_parts {
                            Some(n) => format!("split_parts: {n}\n"),
                            None => String::new(),
                        };
                        let _ = writeln!(
                            stdout,
                            "Version: v{}  Cipher: {}  Chunk: {} KiB\ncontainer_size: {}\nis_hidden_compartment: {}\nis_stealth: {}\n{}{}{}",
                            info.version,
                            info.cipher,
                            info.chunk_size / 1024,
                            info.container_size.map_or_else(|| "none".into(), |n| format!("{n} bytes")),
                            info.is_hidden_compartment,
                            info.is_stealth,
                            rs_line,
                            split_line,
                            format_metadata_plain(&info.metadata)
                        );
                    }
                    0
                }
                Err(err) => {
                    let _ = writeln!(stderr, "Error inspecting {}: {err}", vault.display());
                    match err {
                        CryptoError::AuthenticationFailed | CryptoError::KeyfileRequired => 2,
                        _ => 1,
                    }
                }
            }
        }

        Commands::Repair {
            vault,
            output,
            force,
            json,
            threads,
        } => {
            if !vault.is_file() {
                vault_not_found(stderr, &vault);
                return 1;
            }
            let vault = if output.is_none() {
                match rpm_storage::replacement_path(&vault) {
                    Ok(path) => path,
                    Err(e) => {
                        let _ = writeln!(stderr, "Repair failed: {e}");
                        return 1;
                    }
                }
            } else {
                vault
            };
            let low = low_space_for_copy(&vault, output.as_deref(), output.is_none());
            warn_low_space(stderr, low);
            match repair_vault_v5_with_overwrite(
                &vault,
                output.as_deref(),
                force,
                usize::from(threads),
                cancel,
            ) {
                Ok(report) => {
                    if output.is_none() {
                        warn_split_backups(&vault, stderr);
                    }
                    if json {
                        let _ =
                            writeln!(stdout, "{}", serde_json::to_string_pretty(&report).unwrap());
                    } else {
                        let _ = writeln!(
                            stdout,
                            "Checked {} blocks, repaired {} bytes (header repaired: {}).",
                            report.blocks_checked, report.repaired_bytes, report.header_repaired
                        );
                    }
                    0
                }
                Err(e) => {
                    let _ = writeln!(stderr, "Repair failed: {e}");
                    if output.is_some() {
                        hint_force(stderr, &e);
                    }
                    1
                }
            }
        }
        Commands::Rekey {
            full,
            rebuild,
            vault,
            keyfile,
            new_keyfile,
            clear_keyfile,
            password_stdin,
            allow_expensive_kdf,
            allow_weak_password,
        } => {
            if full {
                let args = update::UpdateArgs::full(
                    vault,
                    keyfile,
                    new_keyfile,
                    clear_keyfile,
                    password_stdin,
                    allow_expensive_kdf,
                    allow_weak_password,
                    rebuild,
                );
                return match args.run(
                    stdin,
                    stdout,
                    stderr,
                    kdf_override,
                    true,
                    stderr_is_tty,
                    pre_recovery_hook,
                    pre_wipe_hook,
                    cancel,
                ) {
                    Ok(code) => code,
                    Err(err) => {
                        let _ = writeln!(stderr, "Error re-keying: {err}");
                        exit_code_for_storage_error(&err)
                    }
                };
            }
            if !vault.is_file() {
                vault_not_found(stderr, &vault);
                return 1;
            }
            // Validate split volume completeness before prompting for passwords.
            let vault = match rpm_storage::replacement_path(&vault) {
                Ok(path) => path,
                Err(err) => {
                    let _ = writeln!(stderr, "Error re-keying: {err}");
                    return 1;
                }
            };
            if let Err(err) = discover_split_parts(&vault) {
                let _ = writeln!(stderr, "Error re-keying: {err}");
                return exit_code_for_storage_error(&err);
            }
            if let Some(path) = new_keyfile
                .as_deref()
                .or_else(|| keyfile.as_deref().filter(|_| !clear_keyfile))
            {
                if let Err(err) = rpm_storage::workflow::check_rekey_keyfile(&vault, path) {
                    let _ = writeln!(stderr, "Error: {err}");
                    return 1;
                }
            }
            let old_kf = match load_keyfile(keyfile.as_deref()) {
                Ok(k) => k,
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    return 1;
                }
            };
            let new_kf = if clear_keyfile {
                None
            } else if let Some(nk) = new_keyfile.as_deref() {
                match load_keyfile(Some(nk)) {
                    Ok(k) => k,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                }
            } else {
                old_kf.clone()
            };

            let old_pw = match VaultPassword::read("Current password: ", password_stdin, stdin) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(stderr, "Error: {e}");
                    return 1;
                }
            };
            let new_pw =
                match read_secret_line("New password: ", password_stdin, !password_stdin, stdin) {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                };
            if let Err(msg) =
                check_weak_password_policy("New password", &new_pw, allow_weak_password)
            {
                let _ = writeln!(stderr, "Error: {msg}");
                return 1;
            }

            // The new password is stored without the mark, so there is nothing to explain.
            let old_pw = old_pw.for_vault(
                &vault,
                old_kf.as_ref(),
                &kdf,
                allow_expensive_kdf,
                &mut std::io::sink(),
            );
            warn_low_space(stderr, low_space_for_copy(&vault, None, true));
            match rekey_vault_v5_with_policy(
                &vault,
                old_pw.as_bytes(),
                new_pw.as_bytes(),
                old_kf.as_ref(),
                new_kf.as_ref(),
                kdf_override,
                allow_expensive_kdf,
                Some(&cancel),
            ) {
                Ok(()) => {
                    warn_split_backups(&vault, stderr);
                    let _ = writeln!(stdout, "Re-keyed: {}", vault.display());
                    let _ = writeln!(
                        stderr,
                        "Note: rekey kept the existing DEK and recovery words. After a compromise use rekey --full to replace both. Old vault copies still open with the old password or words."
                    );
                    0
                }
                Err(err) => {
                    let _ = writeln!(stderr, "Error re-keying: {err}");
                    if matches!(
                        err,
                        StorageError::Crypto(CryptoError::UnsupportedOperation(_))
                    ) {
                        let _ = writeln!(stderr, "Hint: rekey --full works for Reed-Solomon vaults and, with --output, for Stealth vaults.");
                    }
                    exit_code_for_storage_error(&err)
                }
            }
        }

        Commands::Split {
            vault,
            part_mb,
            output_dir,
            progress,
        } => {
            let low = low_space_for_copy(&vault, output_dir.as_deref(), false);
            warn_low_space(stderr, low);
            let reporter = CliProgressReporter::new(progress, stderr_is_tty, "Splitting");
            let res = split_vault_file(
                &vault,
                output_dir.as_deref(),
                part_mb * MIB,
                reporter.callback(),
                Arc::clone(&cancel),
            );
            reporter.finish(stderr);
            match res {
                Ok(parts) => {
                    if parts.len() == 1 {
                        let _ = writeln!(stdout, "Split (1 part): {}", parts[0].display());
                    } else {
                        let _ = writeln!(
                            stdout,
                            "Split ({} parts): {} .. {}",
                            parts.len(),
                            parts[0].display(),
                            parts.last().unwrap().display()
                        );
                    }
                    0
                }
                Err(err) => {
                    let _ = writeln!(stderr, "Error splitting vault: {err}");
                    exit_code_for_storage_error(&err)
                }
            }
        }

        Commands::Join {
            part,
            output,
            force,
            progress,
        } => {
            let low = low_space_for_copy(&part, output.as_deref(), false);
            warn_low_space(stderr, low);
            let reporter = CliProgressReporter::new(progress, stderr_is_tty, "Joining");
            let res = join_vault_parts_with_overwrite(
                &part,
                output.as_deref(),
                force,
                reporter.callback(),
                Arc::clone(&cancel),
            );
            reporter.finish(stderr);
            match res {
                Ok((out_path, total_bytes)) => {
                    let _ = writeln!(
                        stdout,
                        "Joined: {} ({total_bytes} bytes)",
                        out_path.display()
                    );
                    0
                }
                Err(err) => {
                    let _ = writeln!(stderr, "Error joining vault: {err}");
                    hint_force(stderr, &err);
                    exit_code_for_storage_error(&err)
                }
            }
        }

        Commands::SplitRecover { path } => {
            let Some(journal) = rpm_storage::find_split_journal(&path) else {
                let _ = writeln!(
                    stderr,
                    "Error: no interrupted split operation found for {}. If its folder contains a .rpm_split_journal_*.json file, pass that file.",
                    path.display()
                );
                return 1;
            };
            match rpm_storage::recover_split_volume_with_retry(&journal) {
                Ok(done) => {
                    let _ = writeln!(
                        stdout,
                        "Recovery finished. Parts restored: {}. Journal removed: {}",
                        done.restored,
                        journal.display()
                    );
                    if done.kept_new {
                        let _ = writeln!(stdout, "The interrupted command had already completed the new version, so it was kept. It opens with the password of that command. If you did not see its new recovery words, run update to issue new ones.");
                    }
                    if let Some(first) = done.vault {
                        let _ = writeln!(stdout, "Vault: {}", first.display());
                        warn_split_backups(&first, stderr);
                    }
                    0
                }
                Err(err) => {
                    let _ = writeln!(
                        stderr,
                        "Error recovering split volume: {err}. The journal was kept: {}",
                        journal.display()
                    );
                    exit_code_for_storage_error(&err)
                }
            }
        }

        Commands::RecoverySheet {
            output,
            vault_name,
            has_keyfile,
            lang,
            recovery_stdin,
            force,
        } => {
            if let Err(err) = validate_recovery_target("--output", &output, force) {
                let _ = writeln!(stderr, "Error: {err}");
                return 1;
            }
            let phrase =
                match read_secret_line("24-word recovery phrase: ", recovery_stdin, false, stdin) {
                    Ok(p) => p,
                    Err(e) => {
                        let _ = writeln!(stderr, "Error: {e}");
                        return 1;
                    }
                };
            let info = RecoverySheetInfo {
                phrase: phrase.as_str(),
                vault_label: vault_name.as_deref(),
                created_at_utc: None,
                has_keyfile,
                language: lang.into(),
            };
            let res = if force {
                write_recovery_sheet_html(&output, &info)
            } else {
                write_recovery_sheet_html_new(&output, &info)
            };
            match res {
                Ok(()) => {
                    let _ = writeln!(
                        stdout,
                        "Recovery sheet (HTML) written to: {} (print offline and delete the HTML file)",
                        output.display()
                    );
                    0
                }
                Err(err) => {
                    let _ = writeln!(stderr, "Error writing recovery sheet: {err}");
                    exit_code_for_storage_error(&err)
                }
            }
        }

        Commands::BenchKdf { target_ms, json } => {
            let result = match rpm_core::autotune_kdf_params(target_ms, None) {
                Ok(value) => value,
                Err(err) => {
                    let _ = writeln!(stderr, "KDF benchmark failed: {err}");
                    return 1;
                }
            };
            let p = result.recommended;
            let output = if json {
                serde_json::to_string_pretty(&result).expect("numeric KDF result")
            } else {
                format!(
                    "Recommended Argon2id: {} MiB / {} iterations / {} lanes\n\
                     Measured: {} ms (target {} ms)\n\
                     Stealth always uses fixed 64 MiB / 3 iterations / 4 lanes.",
                    p.memory_kib / 1024,
                    p.iterations,
                    p.parallelism,
                    result.measured_ms,
                    result.target_ms
                )
            };
            i32::from(writeln!(stdout, "{output}").is_err())
        }
        Commands::Keyfile {
            output,
            bytes,
            force,
        } => match rpm_storage::generate_keyfile(&output, bytes, force) {
            Ok(file) => {
                let _ = writeln!(
                    stdout,
                    "Keyfile saved: {} ({} bytes)",
                    file.path.display(),
                    file.bytes_written
                );
                0
            }
            Err(err) => {
                let _ = writeln!(stderr, "Keyfile error: {err}");
                exit_code_for_storage_error(&err)
            }
        },
        Commands::Password {
            length,
            no_symbols,
            diceware,
            words,
            separator,
        } => {
            if diceware {
                return match rpm_core::generate_diceware_passphrase(words, &separator) {
                    Ok(phrase) => i32::from(writeln!(stdout, "{}", phrase.as_str()).is_err()),
                    Err(err) => {
                        let _ = writeln!(stderr, "Diceware error: {err}");
                        1
                    }
                };
            }
            let pw = generate_random_password(length.unwrap_or(24), !no_symbols);
            let est = zxcvbn::zxcvbn(pw.as_str(), &[]);
            let _ = writeln!(stdout, "{}", pw.as_str());
            let _ = writeln!(stdout, "Strength score: {}/4", u8::from(est.score()));
            0
        }

        Commands::ShellIntegration { action } => {
            let res = match action {
                ShellAction::Status => Ok(shell_integration::get_status()),
                ShellAction::Install => shell_integration::install_shell_integration(),
                ShellAction::Uninstall => shell_integration::uninstall_shell_integration(),
            };
            match res {
                Ok(st) => {
                    let _ = writeln!(
                        stdout,
                        "supported={} installed={} context_menu={} vault_association={}",
                        st.supported,
                        st.installed,
                        st.context_menu_installed,
                        st.vault_association_installed
                    );
                    0
                }
                Err(err) => {
                    let _ = writeln!(stderr, "Error: {err}");
                    1
                }
            }
        }
    }
}

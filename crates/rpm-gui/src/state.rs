//! GUI state, launch routing, drag-and-drop triage, and zeroizing field management.

use std::collections::{HashSet, VecDeque};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use eframe::egui;
use rand::rngs::OsRng;
use rand::Rng;
use rpm_core::constants::{MAX_CONTAINER_SIZE, MIN_CONTAINER_SIZE};
use rpm_core::{CryptoError, FileManifestEntry, KdfParams, SecretKey};
use rpm_storage::config::{
    default_config_path, load_config_with_status, normalize_profile_name_key, save_config_to,
    AppConfig, AppLanguage, EncryptProfile, MAX_ENCRYPT_PROFILES, MAX_IDLE_CLEAR_MINUTES,
};
use rpm_storage::shell_integration::{self, ShellIntegrationStatus};
use rpm_storage::{
    is_vault_or_split_filename, path_dedup_key, GuiLaunchIntent, LaunchTab, PathDedupKey,
    SplitDiscoveryCache, MAX_SPLIT_PARTS,
};
use zeroize::{Zeroize, Zeroizing};

use crate::clipboard::{
    clear_os_clipboard_if_matches, copy_secret_to_os_clipboard, secret_digest,
    ClearClipboardOutcome,
};
use crate::estimator::{
    estimate_encrypt_preflight_with_split, rs_wire_size, EncryptPreflightEstimate,
    SourceSizeSummary,
};
use crate::explorer::{
    fold_case_for_filter, matches_filters, FileCategoryFilter, ManifestViewMode, SizeFilter,
};
use crate::i18n::{self, Strings};
use crate::progress::TransferSnapshot;
use crate::queue::{check_cross_job_wipe_conflicts, format_job_label, QueuedJob, QueuedJobKind};

pub const CONTAINER_MIB: u64 = 1024 * 1024;
pub const CONTAINER_MAX_MIB: u64 = MAX_CONTAINER_SIZE / CONTAINER_MIB;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContainerSizePreset {
    Auto,
    MiB10,
    MiB50,
    MiB100,
    MiB500,
    Custom,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ContainerSizeError {
    InvalidCustomValue,
    OutOfRange,
    RequiredForHidden,
}

impl ContainerSizePreset {
    pub const ALL: [ContainerSizePreset; 6] = [
        ContainerSizePreset::Auto,
        ContainerSizePreset::MiB10,
        ContainerSizePreset::MiB50,
        ContainerSizePreset::MiB100,
        ContainerSizePreset::MiB500,
        ContainerSizePreset::Custom,
    ];

    pub fn localized_label(self, s: &'static Strings) -> &'static str {
        match self {
            Self::Auto => s.container_auto,
            Self::MiB10 => s.container_10_mib,
            Self::MiB50 => s.container_50_mib,
            Self::MiB100 => s.container_100_mib,
            Self::MiB500 => s.container_500_mib,
            Self::Custom => s.container_custom,
        }
    }

    pub fn resolve_bytes(self, custom_mb: &str) -> Result<Option<u64>, ContainerSizeError> {
        let bytes = match self {
            Self::Auto => return Ok(None),
            Self::MiB10 => 10 * CONTAINER_MIB,
            Self::MiB50 => 50 * CONTAINER_MIB,
            Self::MiB100 => 100 * CONTAINER_MIB,
            Self::MiB500 => 500 * CONTAINER_MIB,
            Self::Custom => {
                let parsed: u64 = custom_mb
                    .trim()
                    .parse()
                    .map_err(|_| ContainerSizeError::InvalidCustomValue)?;
                if parsed == 0 {
                    return Err(ContainerSizeError::InvalidCustomValue);
                }
                parsed
                    .checked_mul(CONTAINER_MIB)
                    .ok_or(ContainerSizeError::OutOfRange)?
            }
        };
        if !(MIN_CONTAINER_SIZE..=MAX_CONTAINER_SIZE).contains(&bytes) {
            return Err(ContainerSizeError::OutOfRange);
        }
        Ok(Some(bytes))
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SplitSizePreset {
    None,
    MiB25,
    MiB100,
    MiB500,
    MiB2000,
    MiB4000Fat32,
    Custom,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SplitSizeError {
    InvalidCustomValue,
    OutOfRange,
    TooManyParts,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ProfileSnapshotError {
    Container(ContainerSizeError),
    Split(SplitSizeError),
}

impl SplitSizePreset {
    pub const ALL: [SplitSizePreset; 7] = [
        SplitSizePreset::None,
        SplitSizePreset::MiB25,
        SplitSizePreset::MiB100,
        SplitSizePreset::MiB500,
        SplitSizePreset::MiB2000,
        SplitSizePreset::MiB4000Fat32,
        SplitSizePreset::Custom,
    ];

    pub const STANDALONE_ALL: [SplitSizePreset; 6] = [
        SplitSizePreset::MiB25,
        SplitSizePreset::MiB100,
        SplitSizePreset::MiB500,
        SplitSizePreset::MiB2000,
        SplitSizePreset::MiB4000Fat32,
        SplitSizePreset::Custom,
    ];

    pub fn localized_label(self, s: &'static Strings) -> &'static str {
        match self {
            Self::None => s.split_none,
            Self::MiB25 => s.split_25_mib,
            Self::MiB100 => s.split_100_mib,
            Self::MiB500 => s.split_500_mib,
            Self::MiB2000 => s.split_2000_mib,
            Self::MiB4000Fat32 => s.split_4000_fat32,
            Self::Custom => s.split_custom,
        }
    }

    pub fn from_mib(mib: Option<u64>) -> (Self, Option<String>) {
        match mib {
            None => (Self::None, None),
            Some(25) => (Self::MiB25, None),
            Some(100) => (Self::MiB100, None),
            Some(500) => (Self::MiB500, None),
            Some(2000) => (Self::MiB2000, None),
            Some(4000) => (Self::MiB4000Fat32, None),
            Some(other) => (Self::Custom, Some(other.to_string())),
        }
    }

    pub fn resolve_bytes(self, custom_mb: &str) -> Result<Option<u64>, SplitSizeError> {
        let bytes = match self {
            Self::None => return Ok(None),
            Self::MiB25 => 25 * CONTAINER_MIB,
            Self::MiB100 => 100 * CONTAINER_MIB,
            Self::MiB500 => 500 * CONTAINER_MIB,
            Self::MiB2000 => 2000 * CONTAINER_MIB,
            Self::MiB4000Fat32 => 4000 * CONTAINER_MIB,
            Self::Custom => {
                let parsed: u64 = custom_mb
                    .trim()
                    .parse()
                    .map_err(|_| SplitSizeError::InvalidCustomValue)?;
                if parsed == 0 {
                    return Err(SplitSizeError::InvalidCustomValue);
                }
                parsed
                    .checked_mul(CONTAINER_MIB)
                    .ok_or(SplitSizeError::OutOfRange)?
            }
        };
        if !(MIN_CONTAINER_SIZE..=MAX_CONTAINER_SIZE).contains(&bytes) {
            return Err(SplitSizeError::OutOfRange);
        }
        Ok(Some(bytes))
    }
}

pub const UI_SCALE_PRESETS: [u16; 7] = [80, 90, 100, 110, 120, 130, 150];
pub const UI_SCALE_MIN: u16 = 80;
pub const UI_SCALE_MAX: u16 = 150;
pub const UI_SCALE_DEFAULT: u16 = 100;

pub const IDLE_CLEAR_PRESET_MINUTES: [u16; 5] = [0, 1, 5, 15, 30];

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SessionClearReason {
    ManualPanic,
    IdleTimeout,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastCompletedAction {
    /// Tab that the job belongs to. Its opening view shows the result too.
    pub tab: Tab,
    pub summary: String,
    pub reveal_path: PathBuf,
    pub verify_vault: Option<PathBuf>,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BuiltinEncryptPreset {
    DailyBackup,
    LongTermArchiveRs,
    MaximumPrivacyStealth,
}

impl BuiltinEncryptPreset {
    pub const ALL: [BuiltinEncryptPreset; 3] = [
        Self::DailyBackup,
        Self::LongTermArchiveRs,
        Self::MaximumPrivacyStealth,
    ];

    pub fn localized_label(self, s: &'static Strings) -> &'static str {
        match self {
            Self::DailyBackup => s.profile_builtin_daily,
            Self::LongTermArchiveRs => s.profile_builtin_archive_rs,
            Self::MaximumPrivacyStealth => s.profile_builtin_stealth,
        }
    }

    pub fn to_profile(self, s: &'static Strings) -> EncryptProfile {
        match self {
            Self::DailyBackup => EncryptProfile {
                name: self.localized_label(s).to_owned(),
                compress: true,
                stealth: false,
                reed_solomon: false,
                secure_wipe: false,
                container_size_mib: None,
                split_part_mib: None,
                save_next_to_source: true,
                output_dir: String::new(),
                keyfile_path: None,
                ..EncryptProfile::default()
            },
            Self::LongTermArchiveRs => EncryptProfile {
                name: self.localized_label(s).to_owned(),
                compress: true,
                stealth: false,
                reed_solomon: true,
                secure_wipe: false,
                container_size_mib: None,
                split_part_mib: None,
                save_next_to_source: true,
                output_dir: String::new(),
                keyfile_path: None,
                ..EncryptProfile::default()
            },
            Self::MaximumPrivacyStealth => EncryptProfile {
                name: self.localized_label(s).to_owned(),
                compress: true,
                stealth: true,
                reed_solomon: false,
                secure_wipe: false,
                container_size_mib: Some(100),
                split_part_mib: None,
                save_next_to_source: true,
                output_dir: String::new(),
                keyfile_path: None,
                ..EncryptProfile::default()
            },
        }
    }
}

pub const ARGON_ITERATIONS_RANGE: RangeInclusive<u32> = 2..=12;
pub const ARGON_PARALLELISM_RANGE: RangeInclusive<u32> = 1..=16;

/// Pre-allocated capacity for password buffers to minimize heap reallocations
/// that could leave transient plaintext copies in freed allocator slabs (#20.13).
pub const SECRET_STRING_CAPACITY: usize = 256;

/// Room for 16 encoded shares with CRLF separators.
pub const RECOVERY_STRING_CAPACITY: usize = 16 * 100;

fn new_recovery_string() -> String {
    String::with_capacity(RECOVERY_STRING_CAPACITY)
}

fn scrub_recovery_string(buf: &mut String) {
    buf.zeroize();
    if buf.capacity() < RECOVERY_STRING_CAPACITY {
        *buf = new_recovery_string();
    }
}

fn new_secret_string() -> String {
    String::with_capacity(SECRET_STRING_CAPACITY)
}

fn scrub_secret_string(buf: &mut String) {
    buf.zeroize();
    if buf.capacity() < SECRET_STRING_CAPACITY {
        *buf = new_secret_string();
    }
}

/// SHA-256 keyed cache for `zxcvbn` password strength evaluation so idle/progress repaints
/// never re-run `zxcvbn` on unchanged passwords and never retain plaintext (#20.1).
#[derive(Default)]
pub struct PasswordStrengthCache {
    cached: Option<([u8; 32], usize, zxcvbn::Score)>,
}

impl PasswordStrengthCache {
    pub fn score(&mut self, password: &str) -> Option<zxcvbn::Score> {
        if password.is_empty() {
            self.clear();
            return None;
        }
        let digest = *secret_digest(password);
        let len = password.len();
        if let Some((prev_digest, prev_len, prev_score)) = self.cached {
            if prev_digest == digest && prev_len == len {
                return Some(prev_score);
            }
        }
        let score = zxcvbn::zxcvbn(password, &[]).score();
        self.cached = Some((digest, len, score));
        Some(score)
    }

    pub fn is_weak(&mut self, password: &str) -> bool {
        self.score(password)
            .is_some_and(|score| score < zxcvbn::Score::Two)
    }

    pub fn clear(&mut self) {
        if let Some((digest, len, _)) = &mut self.cached {
            digest.zeroize();
            len.zeroize();
        }
        self.cached = None;
    }
}
pub const PIPELINE_THREADS_PRESETS: [u16; 8] = [0, 1, 2, 4, 8, 16, 32, 64];

pub const PWGEN_UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
pub const PWGEN_LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
pub const PWGEN_DIGITS: &[u8] = b"0123456789";
pub const PWGEN_SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}";
pub const PWGEN_AMBIGUOUS: &[u8] = b"0O1lI";

pub fn clamp_ui_scale_percent(percent: u16) -> u16 {
    percent.clamp(UI_SCALE_MIN, UI_SCALE_MAX)
}

pub fn ui_scale_zoom_factor(percent: u16) -> f32 {
    f32::from(clamp_ui_scale_percent(percent)) / 100.0
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Tab {
    Encrypt,
    Decrypt,
    Inspect,
    Rekey,
    Password,
    Settings,
}

impl Tab {
    pub const ALL: [Tab; 6] = [
        Tab::Encrypt,
        Tab::Decrypt,
        Tab::Inspect,
        Tab::Rekey,
        Tab::Password,
        Tab::Settings,
    ];

    pub fn label(self) -> &'static str {
        self.localized_label(&i18n::EN)
    }

    pub fn localized_label(self, s: &'static Strings) -> &'static str {
        match self {
            Tab::Encrypt => s.tab_encrypt,
            Tab::Decrypt => s.tab_decrypt,
            Tab::Inspect => s.tab_inspect,
            Tab::Rekey => s.tab_rekey,
            Tab::Password => s.sec_tools,
            Tab::Settings => s.tab_settings,
        }
    }
}

/// Entries of the navigation rail. The vault section holds the three tabs that open a vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Encrypt,
    Vault,
    Tools,
    Settings,
}

impl Section {
    pub const ALL: [Section; 4] = [
        Section::Encrypt,
        Section::Vault,
        Section::Tools,
        Section::Settings,
    ];

    pub fn tabs(self) -> &'static [Tab] {
        match self {
            Section::Encrypt => &[Tab::Encrypt],
            Section::Vault => &[Tab::Decrypt, Tab::Inspect, Tab::Rekey],
            Section::Tools => &[Tab::Password],
            Section::Settings => &[Tab::Settings],
        }
    }

    pub fn label(self, s: &'static Strings) -> &'static str {
        match self {
            Section::Encrypt => s.tab_encrypt,
            Section::Vault => s.sec_vault,
            Section::Tools => s.sec_tools,
            Section::Settings => s.tab_settings,
        }
    }
}

impl Tab {
    pub fn section(self) -> Section {
        match self {
            Tab::Encrypt => Section::Encrypt,
            Tab::Decrypt | Tab::Inspect | Tab::Rekey => Section::Vault,
            Tab::Password => Section::Tools,
            Tab::Settings => Section::Settings,
        }
    }
}

#[derive(Debug)]
pub enum WorkerUpdate {
    PreviewDone {
        gen: u64,
        path: String,
        bytes: zeroize::Zeroizing<Vec<u8>>,
        status: String,
    },
    PreviewError {
        gen: u64,
        message: String,
        cancelled: bool,
    },
    Progress(TransferSnapshot),
    Log(String),
    /// Shown in the status bar of the running job and kept in the log.
    Notice(String),
    SyncPreview(Option<Box<SyncPrompt>>),
    UpdateDone {
        sync: bool,
        summary: String,
        status: String,
        last_action: LastCompletedAction,
        skipped_entries: usize,
        warning: bool,
        in_place: Option<PathBuf>,
    },
    EncryptDone {
        status: String,
        output_path: PathBuf,
        /// The vault exists, but the user should read the status.
        warning: bool,
        /// The wipe did not finish, so the sources that are left stay in the list.
        keep_sources: bool,
    },
    DecryptDone {
        status: String,
        output_path: Option<PathBuf>,
    },
    BatchDecryptCancelled {
        completed: usize,
        total: usize,
    },
    InspectDone {
        text: String,
        status: String,
        manifest: Vec<FileManifestEntry>,
        vault_path: PathBuf,
    },
    RepairDone {
        text: String,
        vault_path: PathBuf,
    },
    IntegrityDone {
        sha256_only: bool,
        text: String,
        ok: bool,
        vault_path: PathBuf,
    },
    AuditDone(rpm_storage::AuditReport),
    KdfBenchmarkDone {
        result: Result<rpm_core::KdfBenchmarkResult, String>,
    },
    DiffDone {
        export: DiffExportData,
        text: String,
        status: String,
    },
    RekeyDone {
        status: String,
        vault_path: PathBuf,
    },
    SplitDone {
        status: String,
        first_part: PathBuf,
    },
    JoinDone {
        status: String,
        output_path: PathBuf,
    },
    SourceScanDone {
        gen: u64,
        outer: SourceSizeSummary,
        hidden: SourceSizeSummary,
    },
    ExpensiveKdfRequired(ExpensiveKdfPrompt),
    Error(String),
    FreshWordsError(String),
    /// Epoch- and job-fenced wrapper emitted by GUI-owned background workers so
    /// stale updates from cancelled/abandoned workers or cleared sessions are
    /// discarded deterministically in `RpmApp::drain_updates`.
    Scoped {
        epoch: u64,
        job_id: u64,
        update: Box<WorkerUpdate>,
    },
}

pub enum ExpensiveKdfRetry {
    Update(Box<UpdateRetryRequest>),
    Decrypt {
        only: Zeroizing<Vec<String>>,
        vaults: Vec<PathBuf>,
        completed: usize,
        use_recovery: bool,
        secret: Zeroizing<String>,
        keyfile: Option<PathBuf>,
        keyfile_hash: Option<SecretKey>,
        output_dir: Option<PathBuf>,
    },
    SelectiveExtract {
        vault: PathBuf,
        use_recovery: bool,
        secret: Zeroizing<String>,
        keyfile: Option<PathBuf>,
        selected_paths: Vec<String>,
        output_dir: Option<PathBuf>,
    },
    Inspect {
        vault: PathBuf,
        use_recovery: bool,
        secret: Zeroizing<String>,
        keyfile: Option<PathBuf>,
    },
    Preview {
        vault: PathBuf,
        use_recovery: bool,
        secret: Zeroizing<String>,
        keyfile: Option<PathBuf>,
        entry_path: String,
    },
    Diff {
        vault_a: crate::worker::VaultDiffTarget,
        target_b: crate::worker::DiffTargetB,
        ignore_mtime: bool,
    },
    Rekey {
        vault: PathBuf,
        old_password: Zeroizing<String>,
        new_password: Zeroizing<String>,
        old_keyfile: Option<PathBuf>,
        new_keyfile: Option<PathBuf>,
        new_kdf: KdfParams,
    },
}

impl ExpensiveKdfRetry {
    pub(crate) fn fresh_words(&self) -> bool {
        matches!(self, Self::Update(request) if matches!(request.words, UpdateWords::Fresh(_)))
    }
}

impl std::fmt::Debug for ExpensiveKdfRetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Update(request) => request.fmt(f),
            Self::Decrypt { vaults, .. } => f
                .debug_struct("Decrypt")
                .field("vaults", vaults)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::SelectiveExtract {
                vault,
                selected_paths,
                ..
            } => f
                .debug_struct("SelectiveExtract")
                .field("vault", vault)
                .field("selected_paths", selected_paths)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::Inspect { vault, .. } => f
                .debug_struct("Inspect")
                .field("vault", vault)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::Preview {
                vault, entry_path, ..
            } => f
                .debug_struct("Preview")
                .field("vault", vault)
                .field("entry_path", entry_path)
                .field("secret", &"[REDACTED]")
                .finish(),
            Self::Diff {
                vault_a, target_b, ..
            } => f
                .debug_struct("Diff")
                .field("vault_a", &vault_a.path)
                .field("target_b", &target_b.path())
                .field("secrets", &"[REDACTED]")
                .finish(),
            Self::Rekey { vault, new_kdf, .. } => f
                .debug_struct("Rekey")
                .field("vault", vault)
                .field("new_kdf", new_kdf)
                .field("passwords", &"[REDACTED]")
                .finish(),
        }
    }
}

pub(crate) type KdfApprovals = Box<[rpm_core::header::KdfConsent; 2]>;

impl ExpensiveKdfPrompt {
    pub fn target(&self) -> String {
        match &self.retry {
            ExpensiveKdfRetry::Update(request) => request.vault.display().to_string(),
            ExpensiveKdfRetry::Decrypt { vaults, .. } => vaults
                .first()
                .map(|v| v.display().to_string())
                .unwrap_or_default(),
            ExpensiveKdfRetry::Diff {
                vault_a, target_b, ..
            } => {
                if self.approvals[1].pending() {
                    format!("B · {}", target_b.path().display())
                } else {
                    format!("A · {}", vault_a.path.display())
                }
            }
            ExpensiveKdfRetry::Inspect { vault, .. }
            | ExpensiveKdfRetry::Preview { vault, .. }
            | ExpensiveKdfRetry::SelectiveExtract { vault, .. }
            | ExpensiveKdfRetry::Rekey { vault, .. } => vault.display().to_string(),
        }
    }
}

#[derive(Debug)]
pub struct ExpensiveKdfPrompt {
    pub(crate) approvals: KdfApprovals,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub is_padded: bool,
    pub retry: ExpensiveKdfRetry,
}

pub struct ShamirToolFields {
    pub split_phrase: String,
    pub split_shares: Vec<rpm_core::RecoveryShare>,
    pub split_threshold: u8,
    pub split_total: u8,
    pub vault_label: String,
    pub has_keyfile: bool,
    pub combine_input: String,
    pub combine_result: Zeroizing<String>,
    /// Combine shares instead of making them.
    pub combining: bool,
    pub status: Option<String>,
    pub status_error: bool,
    /// The card of this tool is open.
    pub open: bool,
}
impl Default for ShamirToolFields {
    fn default() -> Self {
        Self {
            split_phrase: new_secret_string(),
            split_shares: Vec::new(),
            split_threshold: 2,
            split_total: 3,
            vault_label: String::new(),
            has_keyfile: false,
            combine_input: new_recovery_string(),
            combine_result: Zeroizing::new(String::new()),
            combining: false,
            status: None,
            status_error: false,
            open: false,
        }
    }
}
impl ShamirToolFields {
    pub fn generate(&mut self) -> Result<(), rpm_core::CryptoError> {
        self.split_shares.clear();
        let key = rpm_core::mnemonic_to_entropy(&self.split_phrase)?;
        self.split_shares =
            rpm_core::split_recovery_entropy(&key, self.split_threshold, self.split_total)?;
        Ok(())
    }
    pub fn combine(&mut self) -> Result<(), rpm_core::CryptoError> {
        self.combine_result.zeroize();
        if !self
            .combine_input
            .lines()
            .any(rpm_core::looks_like_recovery_share)
        {
            return Err(rpm_core::CryptoError::InvalidFormat(
                "expected RPM-S1 shares".into(),
            ));
        }
        self.combine_result =
            rpm_core::entropy_to_mnemonic(&rpm_core::parse_recovery_secret(&self.combine_input)?)?;
        Ok(())
    }
    fn sensitive(&self) -> bool {
        !self.split_phrase.is_empty()
            || !self.split_shares.is_empty()
            || !self.combine_input.is_empty()
            || !self.combine_result.is_empty()
            || !self.vault_label.is_empty()
            || self.status.is_some()
    }
}
impl Drop for ShamirToolFields {
    fn drop(&mut self) {
        self.split_phrase.zeroize();
        self.split_shares.zeroize();
        self.combine_input.zeroize();
        self.combine_result.zeroize();
        self.vault_label.zeroize();
        self.status.zeroize();
    }
}

pub struct RecoveryPrompt {
    pub share_threshold: u8,
    pub share_total: u8,
    pub share_status: Option<String>,
    pub share_status_error: bool,
    pub phrase: String,
    pub entropy: SecretKey,
    pub confirmed: bool,
    pub queue_after_confirm: bool,
    /// The vault path that the recovery cards name. Only for a new vault.
    pub planned_output: Option<PathBuf>,
}

/// What the running encryption started with. The lists on screen can change meanwhile.
#[derive(Default)]
pub struct LaunchedEncrypt {
    pub sources: Vec<PathBuf>,
    pub hidden_sources: Vec<PathBuf>,
    pub output: PathBuf,
}

impl Drop for RecoveryPrompt {
    fn drop(&mut self) {
        self.phrase.zeroize();
        self.share_status.zeroize();
    }
}

pub(crate) enum UpdateKind {
    Edit {
        additions: Vec<PathBuf>,
        prefix: Zeroizing<String>,
        removals: Zeroizing<Vec<String>>,
        replace: bool,
        wipe: bool,
    },
    Sync {
        folder: PathBuf,
        vault_folder: Zeroizing<String>,
        approved: Option<Box<SyncChanges>>,
    },
    Rekey {
        password: Zeroizing<String>,
        keyfile: Option<PathBuf>,
        kdf: KdfParams,
    },
}

pub(crate) enum UpdateWords {
    Generate,
    Fresh(SecretKey),
    Keep(SecretKey),
    Unlock(SecretKey),
}

/// Shared by preview, recovery confirmation and header-bound KDF retry.
pub struct UpdateRetryRequest {
    pub(crate) vault: PathBuf,
    pub(crate) output: Option<PathBuf>,
    pub(crate) password: Zeroizing<String>,
    pub(crate) keyfile: Option<PathBuf>,
    pub(crate) words: UpdateWords,
    pub(crate) kind: UpdateKind,
    pub(crate) filter: rpm_storage::PathFilterConfig,
    pub(crate) passes: u8,
    pub(crate) approvals: KdfApprovals,
}

impl UpdateRetryRequest {
    pub(crate) fn output_keyfile(&self) -> Option<&Path> {
        match &self.kind {
            UpdateKind::Rekey { keyfile, .. } => keyfile.as_deref(),
            _ => self.keyfile.as_deref(),
        }
    }

    pub(crate) fn previewing(&self) -> bool {
        matches!(self.kind, UpdateKind::Sync { approved: None, .. })
    }
}

/// Treat the paths like those of the loaded manifest, including on cancellation.
pub(crate) struct SyncChanges(pub(crate) rpm_storage::SyncPlan);

impl Drop for SyncChanges {
    fn drop(&mut self) {
        let plan = &mut self.0;
        plan.vault_folder.zeroize();
        for entry in plan
            .removed
            .iter_mut()
            .chain(&mut plan.changed)
            .chain(&mut plan.added)
        {
            entry.path.zeroize();
        }
    }
}

pub struct SyncPrompt {
    pub(crate) request: UpdateRetryRequest,
    pub(crate) plan: SyncChanges,
    pub(crate) job_id: u64,
}

impl std::fmt::Debug for SyncPrompt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncPrompt([REDACTED])")
    }
}

impl Drop for UpdateRetryRequest {
    fn drop(&mut self) {
        self.filter.exclude_patterns.zeroize();
    }
}

impl std::fmt::Debug for UpdateRetryRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UpdateRetryRequest([REDACTED])")
    }
}

pub struct UpdateRecoveryPrompt {
    pub prompt: RecoveryPrompt,
    pub(crate) request: UpdateRetryRequest,
}

/// Changes to the vault that is open for inspection. It is unlocked with the fields of
/// [`InspectFields`].
pub struct UpdateFields {
    pub sync: bool,
    pub sync_folder: String,
    pub sync_vault_folder: String,
    pub sync_prompt: Option<Box<SyncPrompt>>,
    pub output_path: String,
    pub new_password: String,
    pub confirm_new_password: String,
    pub show_new_password: bool,
    pub allow_weak_password: bool,
    pub pw_strength_cache: PasswordStrengthCache,
    pub keep_existing_recovery: bool,
    pub keep_recovery_phrase: String,
    pub add_sources: Vec<PathBuf>,
    pub dest_prefix: String,
    pub replace_existing: bool,
    pub respect_rpmignore: bool,
    pub use_dev_exclude_preset: bool,
    pub exclude_patterns_text: String,
    pub remove_paths_text: String,
    pub wipe_added_sources: bool,
    pub last_summary: String,
    pub recovery_prompt: Option<UpdateRecoveryPrompt>,
    /// The card is open.
    pub open: bool,
    /// Bring the card into view once.
    pub(crate) scroll_to: bool,
}

impl Default for UpdateFields {
    fn default() -> Self {
        Self {
            sync: false,
            sync_folder: String::new(),
            sync_vault_folder: String::new(),
            sync_prompt: None,
            output_path: String::new(),
            new_password: new_secret_string(),
            confirm_new_password: new_secret_string(),
            show_new_password: false,
            allow_weak_password: false,
            pw_strength_cache: Default::default(),
            keep_existing_recovery: false,
            keep_recovery_phrase: new_recovery_string(),
            add_sources: vec![],
            dest_prefix: String::new(),
            replace_existing: false,
            respect_rpmignore: true,
            use_dev_exclude_preset: false,
            exclude_patterns_text: String::new(),
            remove_paths_text: String::new(),
            wipe_added_sources: false,
            last_summary: String::new(),
            recovery_prompt: None,
            open: false,
            scroll_to: false,
        }
    }
}

impl UpdateFields {
    pub(crate) fn confirming(&self) -> bool {
        self.recovery_prompt.is_some() || self.sync_prompt.is_some()
    }

    pub(crate) fn scrub_credentials(&mut self) {
        scrub_secret_string(&mut self.new_password);
        scrub_secret_string(&mut self.confirm_new_password);
        scrub_recovery_string(&mut self.keep_recovery_phrase);
        self.show_new_password = false;
        self.allow_weak_password = false;
        self.pw_strength_cache.clear();
        self.recovery_prompt = None;
    }

    fn sensitive(&self) -> bool {
        self.confirming()
            || self.pw_strength_cache.cached.is_some()
            || !self.add_sources.is_empty()
            || [
                &self.new_password,
                &self.confirm_new_password,
                &self.keep_recovery_phrase,
                &self.sync_folder,
                &self.sync_vault_folder,
                &self.remove_paths_text,
                &self.last_summary,
                &self.dest_prefix,
                &self.exclude_patterns_text,
                &self.output_path,
            ]
            .iter()
            .any(|v| !v.is_empty())
    }
}

impl Drop for UpdateFields {
    fn drop(&mut self) {
        self.scrub_credentials();
        self.sync_folder.zeroize();
        self.sync_vault_folder.zeroize();
        self.remove_paths_text.zeroize();
        self.last_summary.zeroize();
        self.dest_prefix.zeroize();
        self.exclude_patterns_text.zeroize();
        self.output_path.zeroize();
    }
}

pub struct EncryptFields {
    pub respect_rpmignore: bool,
    pub use_dev_exclude_preset: bool,
    pub exclude_patterns_text: String,
    pub reed_solomon: bool,
    pub stealth: bool,
    pub sources: Vec<PathBuf>,
    pub keyfile: Option<PathBuf>,
    pub password: String,
    pub confirm_password: String,
    pub show_password: bool,
    pub allow_weak_password: bool,
    pub pw_strength_cache: PasswordStrengthCache,
    pub compress: bool,
    pub secure_wipe: bool,
    pub save_next_to_source: bool,
    pub output_dir: String,
    pub recovery_prompt: Option<RecoveryPrompt>,
    pub launched: Option<LaunchedEncrypt>,
    pub container_preset: ContainerSizePreset,
    pub container_custom_mb: String,
    pub split_preset: SplitSizePreset,
    pub split_custom_mb: String,
    pub enable_hidden: bool,
    pub hidden_sources: Vec<PathBuf>,
    pub hidden_keyfile: Option<PathBuf>,
    pub hidden_password: String,
    pub hidden_confirm_password: String,
    pub show_hidden_password: bool,
    pub hidden_pw_strength_cache: PasswordStrengthCache,
    pub hidden_compress: bool,
    /// The options of the form are open.
    pub show_options: bool,
    pub profile_name_input: String,
    pub selected_profile_name: Option<String>,
    pub preflight_outer: SourceSizeSummary,
    pub preflight_hidden: SourceSizeSummary,
    pub preflight_scanning: bool,
    pub(crate) preflight_scan_gen: u64,
    pub(crate) preflight_scan_cancel: Option<Arc<AtomicBool>>,
    pub(crate) preflight_scanned_key: (Vec<PathBuf>, Vec<PathBuf>, rpm_storage::PathFilterConfig),
}

impl EncryptFields {
    pub fn exclude_filter_config(&self) -> rpm_storage::PathFilterConfig {
        rpm_storage::PathFilterConfig {
            exclude_patterns: self
                .exclude_patterns_text
                .split(['\n', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            respect_rpmignore: self.respect_rpmignore,
            use_dev_preset: self.use_dev_exclude_preset,
            ..Default::default()
        }
    }

    pub fn set_stealth(&mut self, on: bool) {
        self.stealth = on;
        if on {
            self.reed_solomon = false;
        }
    }
    pub fn set_reed_solomon(&mut self, on: bool) {
        self.reed_solomon = on;
        if on {
            self.stealth = false;
        }
    }

    pub fn resolve_container_size(&self) -> Result<Option<u64>, ContainerSizeError> {
        let resolved = self
            .container_preset
            .resolve_bytes(&self.container_custom_mb)?;
        if self.enable_hidden && resolved.is_none() {
            return Err(ContainerSizeError::RequiredForHidden);
        }
        Ok(resolved)
    }

    pub fn resolve_split_size(&self) -> Result<Option<u64>, SplitSizeError> {
        self.split_preset.resolve_bytes(&self.split_custom_mb)
    }

    pub fn set_hidden_enabled(&mut self, enabled: bool) {
        self.enable_hidden = enabled;
        if enabled && self.container_preset == ContainerSizePreset::Auto {
            self.container_preset = ContainerSizePreset::MiB50;
        }
    }

    pub fn add_hidden_sources(&mut self, paths: Vec<PathBuf>) -> usize {
        let mut seen: HashSet<PathDedupKey> = self
            .hidden_sources
            .iter()
            .map(|p| path_dedup_key(p))
            .collect();
        let mut added = 0usize;
        for p in paths {
            if seen.insert(path_dedup_key(&p)) {
                self.hidden_sources.push(p);
                added += 1;
            }
        }
        added
    }

    pub fn current_profile_snapshot(
        &self,
        name: String,
    ) -> Result<EncryptProfile, ProfileSnapshotError> {
        let container_bytes = self
            .container_preset
            .resolve_bytes(&self.container_custom_mb)
            .map_err(ProfileSnapshotError::Container)?;
        let split_bytes = self
            .split_preset
            .resolve_bytes(&self.split_custom_mb)
            .map_err(ProfileSnapshotError::Split)?;
        if let (Some(c_bytes), Some(s_bytes)) = (container_bytes, split_bytes) {
            let disk_bytes = if self.reed_solomon {
                rs_wire_size(c_bytes)
            } else {
                c_bytes
            };
            if disk_bytes.div_ceil(s_bytes) > MAX_SPLIT_PARTS as u64 {
                return Err(ProfileSnapshotError::Split(SplitSizeError::TooManyParts));
            }
        }
        let container_size_mib = container_bytes.map(|bytes| bytes / CONTAINER_MIB);
        let split_part_mib = split_bytes.map(|bytes| bytes / CONTAINER_MIB);
        Ok(EncryptProfile {
            exclude_patterns: self.exclude_filter_config().exclude_patterns,
            respect_rpmignore: self.respect_rpmignore,
            use_dev_exclude_preset: self.use_dev_exclude_preset,
            name,
            compress: self.compress,
            stealth: self.stealth,
            reed_solomon: self.reed_solomon,
            secure_wipe: self.secure_wipe,
            container_size_mib,
            split_part_mib,
            save_next_to_source: self.save_next_to_source,
            output_dir: self.output_dir.clone(),
            keyfile_path: self.keyfile.clone(),
        })
    }

    /// Whether the form still has the settings of this profile.
    pub(crate) fn uses_profile(&self, profile: &EncryptProfile) -> bool {
        self.current_profile_snapshot(profile.name.clone())
            .is_ok_and(|mut now| {
                if profile.save_next_to_source {
                    // The folder has no meaning then.
                    now.output_dir.clone_from(&profile.output_dir);
                }
                now == *profile
            })
    }

    /// Folder of the new vault. Empty means next to the first file.
    pub fn set_output_dir(&mut self, dir: String) {
        self.save_next_to_source = dir.trim().is_empty();
        self.output_dir = dir;
    }

    pub fn preflight_estimate(&self) -> EncryptPreflightEstimate {
        estimate_encrypt_preflight_with_split(
            &self.preflight_outer,
            &self.preflight_hidden,
            self.enable_hidden,
            self.compress,
            self.hidden_compress,
            self.reed_solomon,
            self.container_preset,
            &self.container_custom_mb,
            self.split_preset,
            &self.split_custom_mb,
        )
    }

    pub fn cancel_preflight_scan(&mut self) {
        if let Some(flag) = self.preflight_scan_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.preflight_scanning = false;
    }
}

impl Drop for EncryptFields {
    fn drop(&mut self) {
        self.cancel_preflight_scan();
        self.password.zeroize();
        self.confirm_password.zeroize();
        self.hidden_password.zeroize();
        self.hidden_confirm_password.zeroize();
    }
}

pub struct DecryptFields {
    pub only_filter_text: String,
    /// The options of the form are open.
    pub show_options: bool,
    pub vaults: Vec<PathBuf>,
    pub keyfile: Option<PathBuf>,
    pub use_recovery: bool,
    pub password: String,
    pub show_password: bool,
    pub recovery_phrase: String,
    pub output_dir: String,
}

impl DecryptFields {
    pub(crate) fn only_selector_lines(&self) -> impl Iterator<Item = &str> {
        self.only_filter_text
            .lines()
            .map(str::trim)
            .filter(|p| !p.is_empty())
    }

    pub fn only_selectors(&self) -> Vec<String> {
        self.only_selector_lines().map(str::to_owned).collect()
    }
}
impl Drop for DecryptFields {
    fn drop(&mut self) {
        self.only_filter_text.zeroize();
        self.password.zeroize();
        self.recovery_phrase.zeroize();
    }
}

pub struct InspectFields {
    pub(crate) explorer: crate::explorer::ExplorerCache,
    pub preview: Option<crate::preview::PreviewState>,
    pub(crate) preview_gen: u64,
    pub(crate) preview_pending: Option<(u64, std::sync::Arc<std::sync::atomic::AtomicBool>)>,
    pub vault_path: String,
    pub keyfile: Option<PathBuf>,
    pub use_recovery: bool,
    pub password: String,
    pub show_password: bool,
    pub recovery_phrase: String,
    /// Details or the result of a check, and the vault they are about.
    pub results: String,
    pub results_vault: Option<PathBuf>,
    pub show_results: bool,
    /// Bring the result into view once.
    pub(crate) scroll_to_results: bool,
    pub manifest: Vec<FileManifestEntry>,
    pub manifest_vault: Option<PathBuf>,
    pub selected_paths: HashSet<String>,
    pub filter_query: String,
    pub view_mode: ManifestViewMode,
    pub category_filter: FileCategoryFilter,
    pub size_filter: SizeFilter,
    pub tree_default_open: bool,
    pub tree_id_epoch: u64,
    pub extract_output_dir: String,
}

impl Default for InspectFields {
    fn default() -> Self {
        Self {
            explorer: Default::default(),
            preview: None,
            preview_gen: 0,
            preview_pending: None,
            vault_path: String::new(),
            keyfile: None,
            use_recovery: false,
            password: new_secret_string(),
            show_password: false,
            recovery_phrase: new_recovery_string(),
            results: String::new(),
            results_vault: None,
            show_results: false,
            scroll_to_results: false,
            manifest: Vec::new(),
            manifest_vault: None,
            selected_paths: HashSet::new(),
            filter_query: String::new(),
            view_mode: ManifestViewMode::default(),
            category_filter: FileCategoryFilter::default(),
            size_filter: SizeFilter::default(),
            tree_default_open: true,
            tree_id_epoch: 0,
            extract_output_dir: String::new(),
        }
    }
}

impl InspectFields {
    /// The vault whose files are listed, or else the chosen one.
    pub fn vault(&self) -> PathBuf {
        self.manifest_vault
            .clone()
            .unwrap_or_else(|| PathBuf::from(self.vault_path.trim()))
    }

    pub fn secret_missing(&self) -> bool {
        if self.use_recovery {
            self.recovery_phrase.trim().is_empty()
        } else {
            self.password.is_empty()
        }
    }

    pub fn set_results(&mut self, vault: PathBuf, text: String, show: bool) {
        self.clear_results();
        self.results = text;
        self.results_vault = Some(vault);
        self.show_results = show;
    }

    pub fn clear_results(&mut self) {
        self.results.zeroize();
        self.results_vault = None;
        self.show_results = false;
        self.scroll_to_results = false;
    }

    pub fn clear_preview(&mut self) {
        self.preview = None;
        if let Some((_, cancel)) = self.preview_pending.take() {
            cancel.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }

    pub(crate) fn begin_preview(&mut self) -> (u64, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        self.clear_preview();
        self.preview_gen = self.preview_gen.wrapping_add(1);
        let gen = self.preview_gen;
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        self.preview_pending = Some((gen, std::sync::Arc::clone(&cancel)));
        (gen, cancel)
    }
    pub fn set_manifest(&mut self, vault: PathBuf, entries: Vec<FileManifestEntry>) {
        self.reset_manifest();
        self.tree_default_open = entries.len() <= 200;
        self.explorer = crate::explorer::ExplorerCache::new(&entries, self.tree_default_open);
        self.manifest = entries;
        self.manifest_vault = Some(vault);
        self.clear_selection();
        self.reset_filters();
    }

    pub fn reset_manifest(&mut self) {
        self.clear_preview();
        self.explorer = Default::default();
        for e in &mut self.manifest {
            e.path.zeroize();
        }
        self.manifest.clear();
        self.manifest_vault = None;
        self.clear_selection();
        self.tree_default_open = true;
        self.tree_id_epoch = self.tree_id_epoch.wrapping_add(1);
        self.reset_filters();
    }

    pub fn expand_all_tree(&mut self) {
        self.explorer.expand_all(true);
        self.tree_default_open = true;
        self.tree_id_epoch = self.tree_id_epoch.wrapping_add(1);
    }

    pub fn collapse_all_tree(&mut self) {
        self.explorer.expand_all(false);
        self.tree_default_open = false;
        self.tree_id_epoch = self.tree_id_epoch.wrapping_add(1);
    }

    pub fn has_active_filters(&self) -> bool {
        !self.filter_query.trim().is_empty()
            || self.category_filter != FileCategoryFilter::All
            || self.size_filter != SizeFilter::All
    }

    pub fn reset_filters(&mut self) {
        self.filter_query.zeroize();
        self.category_filter = FileCategoryFilter::All;
        self.size_filter = SizeFilter::All;
    }

    pub fn filtered_indices(&self) -> Vec<usize> {
        let q = fold_case_for_filter(self.filter_query.trim());
        if q.is_empty()
            && self.category_filter == FileCategoryFilter::All
            && self.size_filter == SizeFilter::All
        {
            return (0..self.manifest.len()).collect();
        }
        self.manifest
            .iter()
            .enumerate()
            .filter(|(_, e)| matches_filters(e, &q, self.category_filter, self.size_filter))
            .map(|(i, _)| i)
            .collect()
    }

    pub fn selected_total_bytes(&self) -> u64 {
        self.manifest
            .iter()
            .filter(|e| self.selected_paths.contains(&e.path))
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add)
    }

    pub(crate) fn refresh_explorer(&mut self) {
        self.explorer.refresh(
            &self.manifest,
            &self.selected_paths,
            &self.filter_query,
            (self.category_filter, self.size_filter),
            self.view_mode,
        );
    }
    pub fn select_all_filtered(&mut self) {
        self.refresh_explorer();
        self.explorer.selection_dirty = true;
        for &idx in &self.explorer.indices {
            if let Some(entry) = self.manifest.get(idx) {
                self.selected_paths.insert(entry.path.clone());
            }
        }
    }

    pub fn clear_selection(&mut self) {
        for mut path in self.selected_paths.drain() {
            path.zeroize();
        }
        self.explorer.selection_dirty = true;
    }
}

impl Drop for InspectFields {
    fn drop(&mut self) {
        self.reset_manifest();
        self.clear_results();
        self.password.zeroize();
        self.recovery_phrase.zeroize();
    }
}

pub struct AuditFields {
    pub target_dir: String,
    pub recursive: bool,
    pub include_all_files: bool,
    pub report: Option<rpm_storage::AuditReport>,
    pub status: Option<String>,
    pub status_is_error: bool,
    /// The card of this tool is open.
    pub open: bool,
}
impl Default for AuditFields {
    fn default() -> Self {
        Self {
            target_dir: String::new(),
            recursive: true,
            include_all_files: false,
            report: None,
            status: None,
            status_is_error: false,
            open: false,
        }
    }
}
impl Drop for AuditFields {
    fn drop(&mut self) {
        self.target_dir.zeroize();
        self.status.zeroize();
        self.report = None;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DiffTargetKind {
    #[default]
    Vault,
    LocalFolder,
}

#[derive(Debug, Default)]
pub struct DiffExportData {
    pub diff: rpm_core::VaultDiff,
    pub label_a: String,
    pub label_b: String,
    pub ignore_mtime: bool,
}

impl Drop for DiffExportData {
    fn drop(&mut self) {
        self.label_a.zeroize();
        self.label_b.zeroize();
        let d = &mut self.diff;
        for e in d
            .added
            .iter_mut()
            .chain(&mut d.removed)
            .chain(&mut d.unchanged)
        {
            e.path.zeroize();
        }
        for e in &mut d.changed {
            e.before.path.zeroize();
            e.after.path.zeroize();
        }
    }
}

pub struct DiffFields {
    pub last_diff: Option<DiffExportData>,
    pub target_b_kind: DiffTargetKind,
    pub folder_b: String,
    pub respect_rpmignore: bool,
    pub ignore_mtime: bool,
    pub vault_a_path: String,
    pub keyfile_a: Option<PathBuf>,
    pub use_recovery_a: bool,
    pub password_a: String,
    pub show_password_a: bool,
    pub recovery_phrase_a: String,
    pub vault_b_path: String,
    pub keyfile_b: Option<PathBuf>,
    pub use_recovery_b: bool,
    pub password_b: String,
    pub show_password_b: bool,
    pub recovery_phrase_b: String,
    pub results: String,
    /// Put the cursor into the password field of a side once.
    pub focus_a: bool,
    pub focus_b: bool,
    /// The card of this tool is open.
    pub open: bool,
}

impl DiffFields {
    pub fn clear(&mut self) {
        self.last_diff = None;
        self.results.zeroize();
    }

    pub fn set_target_b_kind(&mut self, kind: DiffTargetKind) {
        if kind == DiffTargetKind::LocalFolder {
            scrub_secret_string(&mut self.password_b);
            scrub_recovery_string(&mut self.recovery_phrase_b);
            self.keyfile_b = None;
            self.show_password_b = false;
            self.use_recovery_b = false;
        }
        self.target_b_kind = kind;
    }
}

impl Drop for DiffFields {
    fn drop(&mut self) {
        self.folder_b.zeroize();
        self.clear();
        self.password_a.zeroize();
        self.recovery_phrase_a.zeroize();
        self.password_b.zeroize();
        self.recovery_phrase_b.zeroize();
    }
}

pub struct RekeyFields {
    pub full: bool,
    pub output_path: String,
    pub vault_path: String,
    pub current_keyfile: Option<PathBuf>,
    pub new_keyfile: Option<PathBuf>,
    pub keep_same_keyfile: bool,
    pub current_password: String,
    pub new_password: String,
    pub confirm_password: String,
    pub show_password: bool,
    pub show_new_password: bool,
    pub allow_weak_new_password: bool,
    pub new_pw_strength_cache: PasswordStrengthCache,
}

impl Drop for RekeyFields {
    fn drop(&mut self) {
        self.current_password.zeroize();
        self.new_password.zeroize();
        self.confirm_password.zeroize();
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub enum PasswordGenMode {
    #[default]
    Random,
    Diceware,
}

pub struct KdfBenchmarkFields {
    pub target_ms: u64,
    pub running: bool,
    pub result: Option<rpm_core::KdfBenchmarkResult>,
}

impl Default for KdfBenchmarkFields {
    fn default() -> Self {
        Self {
            target_ms: rpm_core::DEFAULT_KDF_BENCHMARK_TARGET_MS,
            running: false,
            result: None,
        }
    }
}

pub struct PasswordGenFields {
    pub mode: PasswordGenMode,
    pub diceware_words: usize,
    pub diceware_separator: String,
    pub keyfile_size_bytes: usize,
    pub last_keyfile_path: Option<PathBuf>,
    pub length: usize,
    pub include_uppercase: bool,
    pub include_lowercase: bool,
    pub include_digits: bool,
    pub include_symbols: bool,
    pub exclude_ambiguous: bool,
    pub generated: String,
    /// The text was generated and not typed by the user.
    pub from_generator: bool,
    pub pw_strength_cache: PasswordStrengthCache,
    /// The card of the keyfile generator is open.
    pub keyfile_open: bool,
}

impl Default for PasswordGenFields {
    fn default() -> Self {
        Self {
            mode: PasswordGenMode::default(),
            diceware_words: rpm_core::DEFAULT_DICEWARE_WORDS,
            diceware_separator: "-".into(),
            keyfile_size_bytes: rpm_storage::DEFAULT_KEYFILE_BYTES,
            last_keyfile_path: None,
            length: 24,
            include_uppercase: true,
            include_lowercase: true,
            include_digits: true,
            include_symbols: true,
            exclude_ambiguous: true,
            generated: new_secret_string(),
            from_generator: false,
            pw_strength_cache: PasswordStrengthCache::default(),
            keyfile_open: false,
        }
    }
}

impl PasswordGenFields {
    pub fn clear_keyfile_path(&mut self) {
        if let Some(path) = self.last_keyfile_path.take() {
            path.into_os_string().into_encoded_bytes().zeroize();
        }
    }

    pub fn enabled_class_count(&self) -> usize {
        usize::from(self.include_uppercase)
            + usize::from(self.include_lowercase)
            + usize::from(self.include_digits)
            + usize::from(self.include_symbols)
    }

    pub fn has_any_class(&self) -> bool {
        self.enabled_class_count() > 0
    }

    /// How hard the generated text is to guess. None for a text of the user.
    pub fn entropy_bits(&self) -> Option<f64> {
        if !self.from_generator || self.generated.is_empty() {
            return None;
        }
        Some(match self.mode {
            PasswordGenMode::Diceware => rpm_core::diceware_entropy_bits(self.diceware_words),
            PasswordGenMode::Random => {
                self.generated.chars().count() as f64 * (self.build_alphabet().len() as f64).log2()
            }
        })
    }

    /// Build the active ASCII character pool from selected classes and ambiguity filter.
    pub fn build_alphabet(&self) -> Vec<u8> {
        let mut alphabet = Vec::with_capacity(80);
        if self.include_lowercase {
            alphabet.extend_from_slice(PWGEN_LOWERCASE);
        }
        if self.include_uppercase {
            alphabet.extend_from_slice(PWGEN_UPPERCASE);
        }
        if self.include_digits {
            alphabet.extend_from_slice(PWGEN_DIGITS);
        }
        if self.include_symbols {
            alphabet.extend_from_slice(PWGEN_SYMBOLS);
        }
        if self.exclude_ambiguous {
            alphabet.retain(|b| !PWGEN_AMBIGUOUS.contains(b));
        }
        alphabet
    }
}

impl Drop for PasswordGenFields {
    fn drop(&mut self) {
        self.clear_keyfile_path();
        self.generated.zeroize();
    }
}

pub struct SplitJoinFields {
    pub split_source_path: String,
    pub split_preset: SplitSizePreset,
    pub split_custom_mb: String,
    pub split_output_dir: String,
    pub join_part_path: String,
    pub join_output_path: String,
    /// The exact path whose replacement was confirmed in the save dialog.
    pub join_overwrite: Option<PathBuf>,
    /// Join parts instead of splitting a vault.
    pub joining: bool,
    /// The card of this tool is open.
    pub open: bool,
}

impl Default for SplitJoinFields {
    fn default() -> Self {
        Self {
            split_source_path: String::new(),
            split_preset: SplitSizePreset::MiB100,
            split_custom_mb: "100".into(),
            split_output_dir: String::new(),
            join_part_path: String::new(),
            join_output_path: String::new(),
            join_overwrite: None,
            joining: false,
            open: false,
        }
    }
}

pub struct AppState {
    pub active_tab: Tab,
    pub busy: bool,
    pub progress: f32,
    pub transfer: Option<TransferSnapshot>,
    pub status: String,
    pub is_error: bool,
    pub logs: Vec<String>,
    /// Count every message and log line, so the window also notices a repeated text.
    pub(crate) status_seq: u64,
    pub(crate) log_seq: u64,
    pub config: AppConfig,
    pub config_path: Option<PathBuf>,
    /// The settings file could not be read, so this session must not replace it.
    pub config_unreadable: bool,
    pub shell_status: ShellIntegrationStatus,
    pub show_shell_install_modal: bool,
    /// Put the cursor into the password field of the page once.
    pub(crate) focus_secret: bool,
    /// The Argon2id values of the Settings page are open.
    pub settings_argon_open: bool,
    pub expensive_kdf_prompt: Option<ExpensiveKdfPrompt>,
    pub clipboard_deadline: Option<Instant>,
    /// Attempts left when another program keeps the clipboard locked.
    pub(crate) clipboard_retries: u8,
    pub clipboard_secret_hash: Option<Zeroizing<[u8; 32]>>,
    pub last_activity: Instant,
    pub last_action: Option<LastCompletedAction>,
    pub job_queue: VecDeque<QueuedJob>,
    pub queue_paused: bool,
    pub active_queue_job: Option<String>,
    pub active_queue_job_kind: Option<QueuedJobKind>,
    pub queue_completed: usize,
    pub queue_failed: usize,
    next_queue_id: u64,
    session_epoch: u64,
    active_job_id: u64,
    next_job_id: u64,
    active_job_cancel: Option<Arc<AtomicBool>>,
    /// Cancel tokens of every started job. A worker owns its token until it has cleaned up,
    /// also after the session was cleared and `busy` was reset.
    job_tokens: Vec<std::sync::Weak<AtomicBool>>,
    pub encrypt: EncryptFields,
    pub decrypt: DecryptFields,
    pub inspect: InspectFields,
    pub update: UpdateFields,
    pub audit: AuditFields,
    pub diff: DiffFields,
    pub shamir: ShamirToolFields,
    pub split_join: SplitJoinFields,
    pub rekey: RekeyFields,
    pub kdf_benchmark: KdfBenchmarkFields,
    pub pwgen: PasswordGenFields,
}

impl Default for AppState {
    fn default() -> Self {
        let cfg_path = default_config_path();
        let mut state = match cfg_path {
            Some(path) => Self::from_config_path(path),
            None => Self::from_config(AppConfig::default(), None),
        };
        state.shell_status = shell_integration::get_status();
        state
    }
}

impl AppState {
    /// Load `config.json` from `config_path`, preserving corrupt files aside as
    /// `config.json.corrupt-<timestamp>` and surfacing a visible warning in the status bar (#18).
    pub fn from_config_path(config_path: PathBuf) -> Self {
        let load = load_config_with_status(&config_path);
        let mut state = Self::from_config(load.config, Some(config_path));
        if let Some(err) = load.unreadable {
            state.config_unreadable = true;
            let msg = format!("{} ({err})", state.strings().warn_config_unreadable);
            state.push_log(msg.clone());
            state.set_status(msg, true);
        }
        if let Some(backup) = load.corrupt_backup {
            let msg = format!(
                "{}: {}",
                state.strings().warn_corrupt_config_backed_up,
                backup.display()
            );
            state.push_log(msg.clone());
            state.set_status(msg, true);
        }
        state
    }

    /// Construct an `AppState` directly from an in-memory `AppConfig` and optional
    /// config path without reading host `%APPDATA%` preferences or querying the OS registry.
    pub fn from_config(mut config: AppConfig, config_path: Option<PathBuf>) -> Self {
        config.ui_scale_percent = clamp_ui_scale_percent(config.ui_scale_percent);
        config.idle_clear_minutes = config.idle_clear_minutes.min(MAX_IDLE_CLEAR_MINUTES);
        if config.kdf_params().validate().is_err() {
            let defaults = KdfParams::owasp_default();
            config.argon_memory_kib = defaults.memory_kib;
            config.argon_iterations = defaults.iterations;
            config.argon_parallelism = defaults.parallelism;
        }
        let compress = config.compress_by_default;
        let s = i18n::strings(config.language);

        Self {
            active_tab: Tab::Encrypt,
            busy: false,
            progress: 0.0,
            transfer: None,
            status: s.status_ready.into(),
            is_error: false,
            logs: Vec::new(),
            status_seq: 0,
            log_seq: 0,
            config,
            config_path,
            config_unreadable: false,
            shell_status: ShellIntegrationStatus {
                supported: cfg!(windows),
                installed: false,
                context_menu_installed: false,
                vault_association_installed: false,
                command_preview: String::new(),
            },
            show_shell_install_modal: false,
            focus_secret: false,
            settings_argon_open: false,
            expensive_kdf_prompt: None,
            clipboard_deadline: None,
            clipboard_retries: 0,
            clipboard_secret_hash: None,
            last_activity: Instant::now(),
            last_action: None,
            job_queue: VecDeque::new(),
            queue_paused: false,
            active_queue_job: None,
            active_queue_job_kind: None,
            queue_completed: 0,
            queue_failed: 0,
            next_queue_id: 1,
            session_epoch: 0,
            active_job_id: 0,
            next_job_id: 1,
            active_job_cancel: None,
            job_tokens: Vec::new(),
            encrypt: EncryptFields {
                respect_rpmignore: true,
                use_dev_exclude_preset: false,
                exclude_patterns_text: String::new(),
                reed_solomon: false,
                stealth: false,
                sources: Vec::new(),
                keyfile: None,
                password: new_secret_string(),
                confirm_password: new_secret_string(),
                show_password: false,
                allow_weak_password: false,
                pw_strength_cache: PasswordStrengthCache::default(),
                compress,
                secure_wipe: false,
                save_next_to_source: true,
                output_dir: String::new(),
                recovery_prompt: None,
                launched: None,
                container_preset: ContainerSizePreset::Auto,
                container_custom_mb: "100".into(),
                split_preset: SplitSizePreset::None,
                split_custom_mb: "100".into(),
                enable_hidden: false,
                hidden_sources: Vec::new(),
                hidden_keyfile: None,
                hidden_password: new_secret_string(),
                hidden_confirm_password: new_secret_string(),
                show_hidden_password: false,
                hidden_pw_strength_cache: PasswordStrengthCache::default(),
                hidden_compress: compress,
                show_options: false,
                profile_name_input: String::new(),
                selected_profile_name: None,
                preflight_outer: SourceSizeSummary::default(),
                preflight_hidden: SourceSizeSummary::default(),
                preflight_scanning: false,
                preflight_scan_gen: 0,
                preflight_scan_cancel: None,
                preflight_scanned_key: Default::default(),
            },
            decrypt: DecryptFields {
                only_filter_text: String::new(),
                show_options: false,
                vaults: Vec::new(),
                keyfile: None,
                use_recovery: false,
                password: new_secret_string(),
                show_password: false,
                recovery_phrase: new_recovery_string(),
                output_dir: String::new(),
            },
            inspect: InspectFields::default(),
            update: UpdateFields::default(),
            audit: AuditFields::default(),
            diff: DiffFields {
                respect_rpmignore: true,
                last_diff: None,
                target_b_kind: DiffTargetKind::Vault,
                folder_b: String::new(),
                ignore_mtime: false,
                vault_a_path: String::new(),
                keyfile_a: None,
                use_recovery_a: false,
                password_a: new_secret_string(),
                show_password_a: false,
                recovery_phrase_a: new_recovery_string(),
                vault_b_path: String::new(),
                keyfile_b: None,
                use_recovery_b: false,
                password_b: new_secret_string(),
                show_password_b: false,
                recovery_phrase_b: new_recovery_string(),
                results: String::new(),
                focus_a: false,
                focus_b: false,
                open: false,
            },
            shamir: ShamirToolFields::default(),
            split_join: SplitJoinFields::default(),
            rekey: RekeyFields {
                full: false,
                output_path: String::new(),
                vault_path: String::new(),
                current_keyfile: None,
                new_keyfile: None,
                keep_same_keyfile: true,
                current_password: new_secret_string(),
                new_password: new_secret_string(),
                confirm_password: new_secret_string(),
                show_password: false,
                show_new_password: false,
                allow_weak_new_password: false,
                new_pw_strength_cache: PasswordStrengthCache::default(),
            },
            kdf_benchmark: KdfBenchmarkFields::default(),
            pwgen: PasswordGenFields::default(),
        }
    }

    pub fn strings(&self) -> &'static Strings {
        i18n::strings(self.config.language)
    }

    pub fn set_status(&mut self, msg: impl Into<String>, error: bool) {
        self.status = msg.into();
        self.is_error = error;
        self.status_seq += 1;
    }

    pub fn begin_transfer(&mut self, status: impl Into<String>) {
        self.busy = true;
        self.progress = 0.0;
        self.transfer = None;
        self.set_status(status, false);
    }

    pub fn session_epoch(&self) -> u64 {
        self.session_epoch
    }

    pub fn active_job_id(&self) -> u64 {
        self.active_job_id
    }

    fn alloc_job_id(&mut self) -> u64 {
        let id = self.next_job_id;
        self.next_job_id = self.next_job_id.wrapping_add(1).max(1);
        id
    }

    /// Where a new vault of the current sources will be written: `promised` while it is free.
    /// Names that running or waiting jobs will use are not free either.
    pub(crate) fn plan_encrypt_output(&self, promised: Option<&Path>) -> PathBuf {
        let e = &self.encrypt;
        let folder = (!e.save_next_to_source).then(|| PathBuf::from(e.output_dir.trim()));
        let split = !matches!(e.split_preset, SplitSizePreset::None);
        let running = e.launched.as_ref().filter(|_| self.busy);
        let taken: HashSet<_> = self
            .job_queue
            .iter()
            .map(|job| &job.kind)
            .chain(&self.active_queue_job_kind)
            .filter_map(QueuedJobKind::planned_output)
            .chain(running.map(|job| job.output.as_path()))
            .map(path_dedup_key)
            .collect();
        match promised.filter(|path| crate::worker::is_output_free(path, split, &taken)) {
            Some(path) => path.to_path_buf(),
            None => crate::worker::plan_output_vault(&e.sources, folder, split, &taken),
        }
    }

    pub(crate) fn begin_job(
        &mut self,
        legacy_cancel: &Arc<AtomicBool>,
    ) -> (crate::worker::WorkerScope, Arc<AtomicBool>) {
        if let Some(prev) = self.active_job_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        legacy_cancel.store(false, Ordering::Relaxed);
        self.encrypt.launched = None;
        let job_id = self.alloc_job_id();
        let job_cancel = Arc::new(AtomicBool::new(false));
        self.job_tokens.retain(|token| token.strong_count() > 0);
        self.job_tokens.push(Arc::downgrade(&job_cancel));
        self.active_job_id = job_id;
        self.active_job_cancel = Some(Arc::clone(&job_cancel));
        (
            crate::worker::WorkerScope {
                epoch: self.session_epoch,
                job_id,
            },
            job_cancel,
        )
    }

    pub(crate) fn begin_transfer_job(
        &mut self,
        status: impl Into<String>,
        legacy_cancel: &Arc<AtomicBool>,
    ) -> (crate::worker::WorkerScope, Arc<AtomicBool>) {
        self.begin_transfer(status);
        self.begin_job(legacy_cancel)
    }

    pub(crate) fn begin_busy_job(
        &mut self,
        status: impl Into<String>,
        legacy_cancel: &Arc<AtomicBool>,
    ) -> (crate::worker::WorkerScope, Arc<AtomicBool>) {
        self.busy = true;
        self.transfer = None;
        self.set_status(status, false);
        self.begin_job(legacy_cancel)
    }

    pub(crate) fn begin_preview_job(
        &mut self,
        status: impl Into<String>,
        legacy_cancel: &Arc<AtomicBool>,
    ) -> (u64, crate::worker::WorkerScope, Arc<AtomicBool>) {
        if let Some(prev) = self.active_job_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        legacy_cancel.store(false, Ordering::Relaxed);
        let (gen, preview_cancel) = self.inspect.begin_preview();
        let job_id = self.alloc_job_id();
        self.active_job_id = job_id;
        self.active_job_cancel = Some(Arc::clone(&preview_cancel));
        self.begin_transfer(status);
        (
            gen,
            crate::worker::WorkerScope {
                epoch: self.session_epoch,
                job_id,
            },
            preview_cancel,
        )
    }

    pub fn cancel_active_job(&mut self) {
        if let Some(ref cancel) = self.active_job_cancel {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some((_, ref preview_cancel)) = self.inspect.preview_pending {
            preview_cancel.store(true, Ordering::Relaxed);
        }
    }

    /// Whether a worker thread is still running, including cancelled ones.
    pub(crate) fn has_live_workers(&self) -> bool {
        self.job_tokens.iter().any(|token| {
            token.upgrade().is_some_and(|token| {
                let own = self
                    .active_job_cancel
                    .as_ref()
                    .is_some_and(|active| Arc::ptr_eq(active, &token));
                // One count for the upgrade above, one for the copy kept in this state.
                Arc::strong_count(&token) > 1 + usize::from(own)
            })
        })
    }

    pub fn is_active_job_cancelled(&self) -> bool {
        self.active_job_cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    pub fn finish_active_job(&mut self) {
        self.kdf_benchmark.running = false;
        self.busy = false;
        self.transfer = None;
        self.active_job_id = 0;
        self.active_job_cancel = None;
    }

    pub fn push_log(&mut self, line: impl Into<String>) {
        self.logs.push(line.into());
        self.log_seq += 1;
        if self.logs.len() > 200 {
            let overflow = self.logs.len() - 200;
            self.logs.drain(0..overflow);
        }
    }

    pub fn copy_secret_with_autoclear(
        &mut self,
        ctx: &egui::Context,
        secret: String,
        status_msg: &str,
    ) {
        let secret = Zeroizing::new(secret);
        let digest = secret_digest(&secret);
        if copy_secret_to_os_clipboard(&secret).is_err() {
            ctx.copy_text((*secret).clone());
        }
        self.clipboard_secret_hash = Some(digest);
        self.clipboard_deadline = Some(Instant::now() + Duration::from_secs(30));
        self.clipboard_retries = 5;
        self.set_status(status_msg, false);
    }

    /// Clear the OS clipboard ONLY if its current contents still match the copied secret's
    /// SHA-256 digest, then disarm the auto-clear timer. A locked clipboard is tried again
    /// shortly, a limited number of times.
    pub fn clear_clipboard_if_matches(&mut self) -> ClearClipboardOutcome {
        self.clipboard_deadline = None;
        let Some(expected_hash) = self.clipboard_secret_hash.take() else {
            return ClearClipboardOutcome::ChangedByUser;
        };
        let outcome = clear_os_clipboard_if_matches(&expected_hash);
        self.after_clipboard_clear(outcome, expected_hash);
        outcome
    }

    fn after_clipboard_clear(
        &mut self,
        outcome: ClearClipboardOutcome,
        expected_hash: Zeroizing<[u8; 32]>,
    ) {
        if outcome == ClearClipboardOutcome::Unavailable && self.clipboard_retries > 0 {
            self.clipboard_retries -= 1;
            self.clipboard_secret_hash = Some(expected_hash);
            self.clipboard_deadline = Some(Instant::now() + Duration::from_secs(2));
        }
    }

    pub fn persist_config_best_effort(&self) {
        if self.config_unreadable || self.validate_kdf_params().is_err() {
            return;
        }
        if let Some(ref path) = self.config_path {
            let mut cfg = self.config.clone();
            cfg.ui_scale_percent = clamp_ui_scale_percent(cfg.ui_scale_percent);
            let _ = save_config_to(path, &cfg);
        }
    }

    pub fn validate_kdf_params(&self) -> Result<KdfParams, CryptoError> {
        let params = self.config.kdf_params();
        params.validate_for_encrypt()?;
        Ok(params)
    }

    pub fn set_argon_params(
        &mut self,
        memory_kib: u32,
        iterations: u32,
        parallelism: u32,
    ) -> Result<KdfParams, CryptoError> {
        let candidate = KdfParams {
            memory_kib,
            iterations,
            parallelism,
        };
        candidate.validate_for_encrypt()?;
        self.config.argon_memory_kib = candidate.memory_kib;
        self.config.argon_iterations = candidate.iterations;
        self.config.argon_parallelism = candidate.parallelism;
        Ok(candidate)
    }

    pub fn save_preferences(&mut self) -> Result<(), String> {
        let s = self.strings();
        if let Err(e) = self.validate_kdf_params() {
            let msg = format!("{}: {e}", s.err_invalid_kdf);
            self.set_status(msg.clone(), true);
            return Err(msg);
        }
        self.config.ui_scale_percent = clamp_ui_scale_percent(self.config.ui_scale_percent);
        self.config.idle_clear_minutes = self.config.idle_clear_minutes.min(MAX_IDLE_CLEAR_MINUTES);
        if self.config_unreadable {
            self.set_status(s.warn_config_unreadable, true);
            return Err(s.warn_config_unreadable.into());
        }
        if let Some(ref p) = self.config_path {
            if let Err(e) = save_config_to(p, &self.config) {
                let msg = format!("{}: {e}", s.err_save_prefs);
                self.set_status(msg.clone(), true);
                return Err(msg);
            }
        }
        // The message about an earlier try is not true any more.
        if self.is_error && self.status.starts_with(s.err_save_prefs) {
            self.set_status(s.status_ready, false);
        }
        Ok(())
    }

    pub fn clear_encrypt_secrets(&mut self) {
        self.encrypt.show_password = false;
        self.encrypt.show_hidden_password = false;
        scrub_secret_string(&mut self.encrypt.password);
        scrub_secret_string(&mut self.encrypt.confirm_password);
        scrub_secret_string(&mut self.encrypt.hidden_password);
        scrub_secret_string(&mut self.encrypt.hidden_confirm_password);
        self.encrypt.allow_weak_password = false;
        self.encrypt.pw_strength_cache.clear();
        self.encrypt.hidden_pw_strength_cache.clear();
        self.encrypt.recovery_prompt = None;
    }

    pub fn clear_decrypt_secrets(&mut self) {
        self.decrypt.show_password = false;
        scrub_secret_string(&mut self.decrypt.password);
        scrub_recovery_string(&mut self.decrypt.recovery_phrase);
    }

    pub fn clear_diff_secrets(&mut self) {
        self.diff.show_password_a = false;
        self.diff.show_password_b = false;
        scrub_secret_string(&mut self.diff.password_a);
        scrub_recovery_string(&mut self.diff.recovery_phrase_a);
        scrub_secret_string(&mut self.diff.password_b);
        scrub_recovery_string(&mut self.diff.recovery_phrase_b);
    }

    pub fn clear_rekey_secrets(&mut self) {
        self.rekey.show_password = false;
        self.rekey.show_new_password = false;
        scrub_secret_string(&mut self.rekey.current_password);
        scrub_secret_string(&mut self.rekey.new_password);
        scrub_secret_string(&mut self.rekey.confirm_password);
        self.rekey.allow_weak_new_password = false;
        self.rekey.new_pw_strength_cache.clear();
    }

    pub fn clear_inspect_secrets(&mut self) {
        self.inspect.show_password = false;
        scrub_secret_string(&mut self.inspect.password);
        scrub_recovery_string(&mut self.inspect.recovery_phrase);
    }

    pub fn has_sensitive_session_data(&self) -> bool {
        !self.encrypt.password.is_empty()
            || !self.encrypt.confirm_password.is_empty()
            || !self.encrypt.hidden_password.is_empty()
            || !self.encrypt.hidden_confirm_password.is_empty()
            || self.update.sensitive()
            || self.shamir.sensitive()
            || self.encrypt.recovery_prompt.is_some()
            || self.expensive_kdf_prompt.is_some()
            || !self.decrypt.only_filter_text.trim().is_empty()
            || !self.decrypt.password.is_empty()
            || !self.decrypt.recovery_phrase.is_empty()
            || !self.inspect.password.is_empty()
            || !self.inspect.recovery_phrase.is_empty()
            || self.inspect.preview.is_some()
            || self.inspect.preview_pending.is_some()
            || !self.inspect.manifest.is_empty()
            || self.inspect.manifest_vault.is_some()
            || !self.inspect.results.is_empty()
            || !self.diff.password_a.is_empty()
            || !self.diff.recovery_phrase_a.is_empty()
            || !self.diff.password_b.is_empty()
            || !self.diff.recovery_phrase_b.is_empty()
            || !self.audit.target_dir.is_empty()
            || self.audit.report.is_some()
            || self.audit.status.is_some()
            || !self.diff.folder_b.is_empty()
            || self.diff.last_diff.is_some()
            || self.pwgen.last_keyfile_path.is_some()
            || !self.diff.results.is_empty()
            || !self.rekey.output_path.is_empty()
            || !self.rekey.current_password.is_empty()
            || !self.rekey.new_password.is_empty()
            || !self.rekey.confirm_password.is_empty()
            || !self.pwgen.generated.is_empty()
            || !self.logs.is_empty()
            || !self.job_queue.is_empty()
            || self.active_queue_job.is_some()
            || self.busy
            || self.last_action.is_some()
    }

    /// Clear all in-app secrets, previews, loaded manifests, logs, pending queue, and quick action
    /// banners, and fence any in-flight workers behind a new `session_epoch`. Never alters
    /// `clipboard_deadline` or overwrites the OS clipboard.
    pub fn clear_sensitive_session(&mut self, reason: SessionClearReason) {
        self.audit = AuditFields::default();
        self.diff.folder_b.zeroize();
        self.diff.clear();
        self.kdf_benchmark = KdfBenchmarkFields::default();
        self.pwgen.clear_keyfile_path();
        self.shamir = ShamirToolFields::default();
        self.update = UpdateFields::default();
        if let Some(active_cancel) = self.active_job_cancel.take() {
            active_cancel.store(true, Ordering::Relaxed);
        }
        self.session_epoch = self.session_epoch.wrapping_add(1);
        self.active_job_id = 0;
        self.active_queue_job = None;
        self.active_queue_job_kind = None;
        self.busy = false;
        self.progress = 0.0;
        self.transfer = None;
        self.encrypt.cancel_preflight_scan();
        self.encrypt.preflight_scanned_key = Default::default();
        self.encrypt.launched = None;
        self.decrypt.only_filter_text.zeroize();
        self.encrypt.preflight_outer = SourceSizeSummary::default();
        self.encrypt.preflight_hidden = SourceSizeSummary::default();
        self.clear_encrypt_secrets();
        self.clear_decrypt_secrets();
        self.clear_inspect_secrets();
        self.clear_diff_secrets();
        self.clear_rekey_secrets();
        self.rekey.full = false;
        self.rekey.output_path.zeroize();
        scrub_secret_string(&mut self.pwgen.generated);
        self.pwgen.pw_strength_cache.clear();
        self.clear_preview_and_busy();
        self.show_shell_install_modal = false;
        self.expensive_kdf_prompt = None;
        self.inspect.reset_manifest();
        self.inspect.clear_results();
        self.logs.clear();
        self.job_queue.clear();
        self.queue_paused = false;
        self.queue_completed = 0;
        self.queue_failed = 0;
        self.last_action = None;
        self.last_activity = Instant::now();
        let s = self.strings();
        let msg = match reason {
            SessionClearReason::ManualPanic => s.status_session_cleared_panic,
            SessionClearReason::IdleTimeout => s.status_session_cleared_idle,
        };
        self.set_status(msg, false);
    }

    pub fn note_activity(&mut self, now: Instant) {
        self.last_activity = now;
    }

    pub fn check_idle_timeout(&mut self, now: Instant) -> bool {
        if self.config.idle_clear_minutes == 0 {
            return false;
        }
        if self.busy && self.inspect.preview_pending.is_none() {
            self.last_activity = now;
            return false;
        }
        if !self.has_sensitive_session_data() {
            return false;
        }
        let limit = Duration::from_secs(u64::from(self.config.idle_clear_minutes) * 60);
        if now.saturating_duration_since(self.last_activity) >= limit {
            self.clear_sensitive_session(SessionClearReason::IdleTimeout);
            return true;
        }
        false
    }

    pub fn apply_encrypt_profile(&mut self, profile: &EncryptProfile) {
        self.encrypt.exclude_patterns_text = profile.exclude_patterns.join("\n");
        self.encrypt.respect_rpmignore = profile.respect_rpmignore;
        self.encrypt.use_dev_exclude_preset = profile.use_dev_exclude_preset;
        self.encrypt.compress = profile.compress;
        if profile.stealth {
            self.encrypt.set_stealth(true);
        } else if profile.reed_solomon {
            self.encrypt.set_reed_solomon(true);
        } else {
            self.encrypt.stealth = false;
            self.encrypt.reed_solomon = false;
        }
        self.encrypt.secure_wipe = profile.secure_wipe;
        self.encrypt.set_output_dir(if profile.save_next_to_source {
            String::new()
        } else {
            profile.output_dir.clone()
        });
        self.encrypt.keyfile = profile.keyfile_path.clone();

        match profile.container_size_mib {
            None => {
                if self.encrypt.enable_hidden {
                    self.encrypt.container_preset = ContainerSizePreset::MiB50;
                } else {
                    self.encrypt.container_preset = ContainerSizePreset::Auto;
                }
            }
            Some(10) => self.encrypt.container_preset = ContainerSizePreset::MiB10,
            Some(50) => self.encrypt.container_preset = ContainerSizePreset::MiB50,
            Some(100) => self.encrypt.container_preset = ContainerSizePreset::MiB100,
            Some(500) => self.encrypt.container_preset = ContainerSizePreset::MiB500,
            Some(mib) => {
                self.encrypt.container_preset = ContainerSizePreset::Custom;
                self.encrypt.container_custom_mb = mib.to_string();
            }
        }

        let (split_preset, split_custom) = SplitSizePreset::from_mib(profile.split_part_mib);
        self.encrypt.split_preset = split_preset;
        if let Some(custom) = split_custom {
            self.encrypt.split_custom_mb = custom;
        }

        self.encrypt.selected_profile_name = Some(profile.name.clone());
        let msg = self.strings().status_profile_applied;
        self.set_status(msg, false);
    }

    pub fn save_current_encrypt_profile(&mut self, name: &str) -> Result<(), &'static str> {
        let s = self.strings();
        let trimmed = name.trim();
        if trimmed.is_empty() {
            self.set_status(s.err_profile_empty_name, true);
            return Err(s.err_profile_empty_name);
        }
        let mut profile = self
            .encrypt
            .current_profile_snapshot(trimmed.to_owned())
            .map_err(|err| {
                let msg = match err {
                    ProfileSnapshotError::Container(ContainerSizeError::InvalidCustomValue) => {
                        s.err_container_invalid_mb
                    }
                    ProfileSnapshotError::Container(ContainerSizeError::OutOfRange) => {
                        s.err_container_out_of_range
                    }
                    ProfileSnapshotError::Container(ContainerSizeError::RequiredForHidden) => {
                        s.err_hidden_requires_container
                    }
                    ProfileSnapshotError::Split(SplitSizeError::InvalidCustomValue) => {
                        s.err_split_invalid_mb
                    }
                    ProfileSnapshotError::Split(SplitSizeError::OutOfRange) => {
                        s.err_split_out_of_range
                    }
                    ProfileSnapshotError::Split(SplitSizeError::TooManyParts) => {
                        s.err_split_too_many_parts
                    }
                };
                self.set_status(msg, true);
                msg
            })?;
        profile.sanitize();

        let trimmed_key = normalize_profile_name_key(trimmed);
        if let Some(pos) = self
            .config
            .encrypt_profiles
            .iter()
            .position(|p| normalize_profile_name_key(&p.name) == trimmed_key)
        {
            self.config.encrypt_profiles[pos] = profile;
        } else if self.config.encrypt_profiles.len() >= MAX_ENCRYPT_PROFILES {
            self.set_status(s.err_profile_limit, true);
            return Err(s.err_profile_limit);
        } else {
            self.config.encrypt_profiles.push(profile);
        }

        self.encrypt.selected_profile_name = Some(trimmed.to_owned());
        self.encrypt.profile_name_input.clear();
        if self.config_unreadable {
            self.set_status(s.warn_config_unreadable, true);
            return Err(s.warn_config_unreadable);
        }
        self.persist_config_best_effort();
        self.set_status(s.status_profile_saved, false);
        Ok(())
    }

    pub fn delete_encrypt_profile(&mut self, name: &str) -> bool {
        let target_key = normalize_profile_name_key(name);
        let before = self.config.encrypt_profiles.len();
        self.config
            .encrypt_profiles
            .retain(|p| normalize_profile_name_key(&p.name) != target_key);
        if self.config.encrypt_profiles.len() == before {
            return false;
        }
        if self
            .encrypt
            .selected_profile_name
            .as_deref()
            .is_some_and(|n| normalize_profile_name_key(n) == target_key)
        {
            self.encrypt.selected_profile_name = None;
        }
        self.persist_config_best_effort();
        let s = self.strings();
        if self.config_unreadable {
            self.set_status(s.warn_config_unreadable, true);
        } else {
            self.set_status(s.status_profile_deleted, false);
        }
        true
    }

    /// Validate keyfile pre-hashing and cross-job wipe safety before enqueuing a batch job.
    pub fn try_enqueue_job(&mut self, mut kind: QueuedJobKind) -> Result<u64, String> {
        let s = self.strings();
        if let Err(err) = kind.resolve_keyfile_hashes() {
            let msg = format!("{}: {err}", s.err_queue_keyfile_hash);
            self.set_status(msg.clone(), true);
            return Err(msg);
        }
        let mut all_jobs: Vec<&QueuedJobKind> = Vec::with_capacity(self.job_queue.len() + 2);
        if let Some(ref active) = self.active_queue_job_kind {
            all_jobs.push(active);
        }
        for existing in &self.job_queue {
            all_jobs.push(&existing.kind);
        }
        all_jobs.push(&kind);
        if let Err((wipe_root, dep)) = check_cross_job_wipe_conflicts(&all_jobs) {
            let msg = format!(
                "{}: {} <-> {}",
                s.err_queue_wipe_conflict,
                wipe_root.display(),
                dep.display()
            );
            self.set_status(msg.clone(), true);
            return Err(msg);
        }
        Ok(self.push_validated_job(kind))
    }

    pub fn enqueue_job(&mut self, mut kind: QueuedJobKind) -> u64 {
        let _ = kind.resolve_keyfile_hashes();
        self.push_validated_job(kind)
    }

    fn push_validated_job(&mut self, kind: QueuedJobKind) -> u64 {
        if self.job_queue.is_empty() && self.active_queue_job.is_none() {
            self.queue_completed = 0;
            self.queue_failed = 0;
        }
        let id = self.next_queue_id;
        self.next_queue_id = self.next_queue_id.wrapping_add(1).max(1);
        let label = format_job_label(&kind, self.config.language);
        self.job_queue.push_back(QueuedJob {
            id,
            label: label.clone(),
            kind,
        });
        let s = self.strings();
        self.push_log(format!("{}: {label}", s.status_job_enqueued));
        self.set_status(s.status_job_enqueued, false);
        id
    }

    pub fn pop_next_queued_job(&mut self) -> Option<QueuedJob> {
        self.job_queue.pop_front()
    }

    pub fn remove_queued_job(&mut self, id: u64) -> bool {
        let Some(pos) = self.job_queue.iter().position(|j| j.id == id) else {
            return false;
        };
        self.job_queue.remove(pos);
        true
    }

    pub fn move_queued_job_up(&mut self, idx: usize) -> bool {
        if idx == 0 || idx >= self.job_queue.len() {
            return false;
        }
        self.job_queue.swap(idx - 1, idx);
        if !self.verify_queue_wipe_safety() {
            self.job_queue.swap(idx - 1, idx);
            return false;
        }
        true
    }

    pub fn move_queued_job_down(&mut self, idx: usize) -> bool {
        if idx + 1 >= self.job_queue.len() {
            return false;
        }
        self.job_queue.swap(idx, idx + 1);
        if !self.verify_queue_wipe_safety() {
            self.job_queue.swap(idx, idx + 1);
            return false;
        }
        true
    }

    fn verify_queue_wipe_safety(&mut self) -> bool {
        let mut all_jobs: Vec<&QueuedJobKind> = Vec::with_capacity(self.job_queue.len() + 1);
        if let Some(ref active) = self.active_queue_job_kind {
            all_jobs.push(active);
        }
        for job in &self.job_queue {
            all_jobs.push(&job.kind);
        }
        if let Err((wipe_root, dep)) = check_cross_job_wipe_conflicts(&all_jobs) {
            let msg = format!(
                "{}: {} <-> {}",
                self.strings().err_queue_wipe_conflict,
                wipe_root.display(),
                dep.display()
            );
            self.set_status(msg, true);
            return false;
        }
        true
    }

    pub fn clear_pending_queue(&mut self) -> usize {
        let n = self.job_queue.len();
        self.job_queue.clear();
        if self.active_queue_job.is_none() {
            self.queue_paused = false;
        }
        n
    }

    pub fn trigger_preflight_scan_if_needed(
        &mut self,
        ctx: &egui::Context,
        tx: &mpsc::Sender<WorkerUpdate>,
    ) {
        let filter = self.encrypt.exclude_filter_config();
        if filter == self.encrypt.preflight_scanned_key.2
            && self.encrypt.sources == self.encrypt.preflight_scanned_key.0
            && self.encrypt.hidden_sources == self.encrypt.preflight_scanned_key.1
        {
            return;
        }
        let current_key = (
            self.encrypt.sources.clone(),
            self.encrypt.hidden_sources.clone(),
            filter,
        );

        self.encrypt.preflight_scanned_key = current_key.clone();
        self.encrypt.cancel_preflight_scan();
        self.encrypt.preflight_scan_gen = self.encrypt.preflight_scan_gen.wrapping_add(1);

        if current_key.0.is_empty() && current_key.1.is_empty() {
            self.encrypt.preflight_outer = SourceSizeSummary::default();
            self.encrypt.preflight_hidden = SourceSizeSummary::default();
            self.encrypt.preflight_scanning = false;
            return;
        }

        let gen = self.encrypt.preflight_scan_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        self.encrypt.preflight_scan_cancel = Some(Arc::clone(&cancel));
        self.encrypt.preflight_scanning = true;
        crate::worker::spawn_source_scan_scoped(
            ctx.clone(),
            tx.clone(),
            cancel,
            gen,
            current_key.0,
            current_key.1,
            current_key.2,
            Some(crate::worker::WorkerScope {
                epoch: self.session_epoch,
                job_id: 0,
            }),
        );
    }

    pub fn clear_preview_and_busy(&mut self) -> bool {
        let had_pending = self.inspect.preview_pending.is_some();
        let had_any = had_pending || self.inspect.preview.is_some();
        self.inspect.clear_preview();
        if had_pending {
            self.busy = false;
            self.transfer = None;
            self.progress = 0.0;
            self.active_job_id = 0;
            self.active_job_cancel = None;
        }
        had_any
    }

    /// Take another vault for inspection. Nothing that belongs to the last one stays, above all
    /// not its list of files to delete.
    pub fn set_inspect_vault(&mut self, vault: &Path) {
        self.clear_preview_and_busy();
        self.inspect.reset_manifest();
        let path = vault.display().to_string();
        if self.inspect.vault_path == path {
            return;
        }
        self.inspect.vault_path = path;
        self.inspect.clear_results();
        // An update that waits for its confirmation has its own copy of everything.
        let prompt = self.update.recovery_prompt.take();
        let sync = self.update.sync_prompt.take();
        self.update = UpdateFields::default();
        self.update.recovery_prompt = prompt;
        self.update.sync_prompt = sync;
    }

    pub fn select_tab(&mut self, tab: Tab) {
        if tab != Tab::Inspect {
            self.clear_preview_and_busy();
        }
        self.focus_secret = false;
        self.active_tab = tab;
    }

    pub fn handle_shortcut_tab(&mut self, digit: u8) -> bool {
        if let Some(&tab) = digit
            .checked_sub(1)
            .and_then(|idx| Tab::ALL.get(idx as usize))
        {
            self.select_tab(tab);
            true
        } else {
            false
        }
    }

    pub(crate) fn cancel_kdf_prompt(&mut self) -> bool {
        let Some(prompt) = self.expensive_kdf_prompt.take() else {
            return false;
        };
        self.set_status(self.strings().cancelled(prompt.retry.fresh_words()), false);
        true
    }

    pub fn dismiss_modals(&mut self) -> bool {
        let had_pending = self.inspect.preview_pending.is_some();
        let mut closed = self.clear_preview_and_busy();
        if had_pending {
            let msg = self.strings().preview_cancelled;
            self.set_status(msg, false);
        }
        if self.show_shell_install_modal {
            self.show_shell_install_modal = false;
            closed = true;
        }
        if self.encrypt.recovery_prompt.take().is_some() {
            let msg = self.strings().status_enc_cancelled;
            self.set_status(msg, false);
            closed = true;
        }
        closed |= self.cancel_kdf_prompt();
        let fresh = self.update.recovery_prompt.take().is_some();
        if fresh || self.update.sync_prompt.take().is_some() {
            self.set_status(self.strings().cancelled(fresh), false);
            closed = true;
        }
        closed
    }

    /// Vaults are opened, everything else is encrypted.
    fn tab_for_paths(paths: &[PathBuf]) -> Tab {
        let mut split_cache = SplitDiscoveryCache::default();
        let all_vaults = paths.iter().all(|p| {
            if p.is_dir() {
                return false;
            }
            is_vault_or_split_filename(p)
                || (p.is_file() && matches!(split_cache.discover(p), Ok(Some(_)) | Err(_)))
        });
        if all_vaults {
            Tab::Decrypt
        } else {
            Tab::Encrypt
        }
    }

    /// Tab that receives files dropped onto the window while the current tab is open.
    pub fn drop_target(&self, paths: &[PathBuf]) -> Tab {
        match self.active_tab {
            Tab::Decrypt if paths.iter().all(|p| !p.is_dir()) => Tab::Decrypt,
            tab @ (Tab::Inspect | Tab::Rekey) => tab,
            _ => Self::tab_for_paths(paths),
        }
    }

    /// Add external paths (from OS drag-and-drop or Explorer/CLI args), switching tabs smartly.
    pub fn add_dropped_paths(&mut self, paths: Vec<PathBuf>, forced_tab: Option<Tab>) {
        if paths.is_empty() {
            return;
        }
        let target = forced_tab.unwrap_or_else(|| Self::tab_for_paths(&paths));
        let mut split_cache = SplitDiscoveryCache::default();
        let lang = self.config.language;

        match target {
            Tab::Decrypt => {
                self.select_tab(Tab::Decrypt);
                let mut seen: HashSet<PathDedupKey> = self
                    .decrypt
                    .vaults
                    .iter()
                    .map(|v| path_dedup_key(v))
                    .collect();
                let mut added = 0usize;
                let mut skipped = 0usize;
                let mut first_split_err: Option<String> = None;
                for p in paths {
                    if p.is_dir() {
                        skipped += 1;
                        continue;
                    }
                    let is_vault = is_vault_or_split_filename(&p);
                    if !is_vault && !p.is_file() {
                        skipped += 1;
                        continue;
                    }
                    // Deduplicate multiple dropped parts of the same split volume to its `.001` part
                    // in O(D + N) without swallowing incomplete split volume errors.
                    let canonical = if p.is_file() {
                        match split_cache.discover(&p) {
                            Ok(Some(set)) => set.first_part().to_path_buf(),
                            Ok(None) => p,
                            Err(err) => {
                                if first_split_err.is_none() {
                                    first_split_err = Some(err.to_string());
                                }
                                skipped += 1;
                                continue;
                            }
                        }
                    } else {
                        p
                    };
                    if seen.insert(path_dedup_key(&canonical)) {
                        self.decrypt.vaults.push(canonical);
                        added += 1;
                    }
                }
                if let Some(err_msg) = first_split_err {
                    let msg = if added > 0 {
                        match lang {
                            AppLanguage::Tr => {
                                format!("Çözme için {added} dosya eklendi; hata: {err_msg}")
                            }
                            AppLanguage::En => {
                                format!("Loaded {added} vault(s); error: {err_msg}")
                            }
                        }
                    } else {
                        err_msg
                    };
                    self.set_status(msg, true);
                } else if added > 0 {
                    let msg = match lang {
                        AppLanguage::Tr => format!("Çözme için {added} dosya eklendi"),
                        AppLanguage::En => format!("Loaded {added} vault(s) for decryption"),
                    };
                    self.set_status(msg, false);
                } else if skipped > 0 {
                    let msg = match lang {
                        AppLanguage::Tr => "Çözmek için mevcut bir dosya seçin",
                        AppLanguage::En => "Select an existing file to decrypt",
                    };
                    self.set_status(msg, true);
                }
            }
            Tab::Inspect => {
                if let Some(first) = paths.into_iter().next() {
                    self.select_tab(Tab::Inspect);
                    if self.update.open && self.update.sync && first.is_dir() {
                        self.update.sync_folder = first.display().to_string();
                        return;
                    }
                    self.set_inspect_vault(&first);
                }
            }
            Tab::Rekey => {
                if let Some(first) = paths.into_iter().next() {
                    self.select_tab(Tab::Rekey);
                    self.rekey.vault_path = first.display().to_string();
                }
            }
            _ => {
                self.select_tab(Tab::Encrypt);
                let mut seen: HashSet<PathDedupKey> = self
                    .encrypt
                    .sources
                    .iter()
                    .map(|v| path_dedup_key(v))
                    .collect();
                let mut added = 0usize;
                for p in paths {
                    if seen.insert(path_dedup_key(&p)) {
                        self.encrypt.sources.push(p);
                        added += 1;
                    }
                }
                if added > 0 {
                    let msg = match lang {
                        AppLanguage::Tr => format!("Şifreleme listesine {added} öğe eklendi"),
                        AppLanguage::En => format!("Added {added} item(s) to Encrypt"),
                    };
                    self.set_status(msg, false);
                }
            }
        }
    }

    pub fn apply_launch_intent(&mut self, intent: GuiLaunchIntent) {
        let paths: Vec<PathBuf> = intent.paths.into_iter().map(PathBuf::from).collect();
        let tab = intent.tab.map(|t| match t {
            LaunchTab::Encrypt => Tab::Encrypt,
            LaunchTab::Decrypt => Tab::Decrypt,
        });
        if !paths.is_empty() {
            self.add_dropped_paths(paths, tab);
        } else if let Some(t) = tab {
            self.select_tab(t);
        }
    }

    pub fn generate_password(&mut self) {
        if self.pwgen.mode == PasswordGenMode::Diceware {
            self.pwgen.generated.zeroize();
            match rpm_core::generate_diceware_passphrase(
                self.pwgen.diceware_words,
                &self.pwgen.diceware_separator,
            ) {
                Ok(mut phrase) => {
                    self.pwgen.generated = std::mem::take(&mut *phrase);
                    self.pwgen.from_generator = true;
                }
                Err(err) => self.set_status(err.to_string(), true),
            }
            return;
        }
        let alphabet = self.pwgen.build_alphabet();
        if alphabet.is_empty() {
            self.pwgen.generated.zeroize();
            let msg = self.strings().err_pw_no_class;
            self.set_status(msg, true);
            return;
        }
        let len = self.pwgen.length.clamp(12, 64);
        self.pwgen.generated.zeroize();
        let mut out = String::with_capacity(len);
        let mut rng = OsRng;
        for _ in 0..len {
            let idx = rng.gen_range(0..alphabet.len());
            out.push(alphabet[idx] as char);
        }
        self.pwgen.generated = out;
        self.pwgen.from_generator = true;
    }

    pub fn set_language(&mut self, lang: AppLanguage) {
        self.config.language = lang;
        let s = i18n::strings(lang);
        self.set_status(s.status_ready, false);
    }

    pub fn toggle_language(&mut self) {
        let next = match self.config.language {
            AppLanguage::Tr => AppLanguage::En,
            AppLanguage::En => AppLanguage::Tr,
        };
        self.set_language(next);
    }

    pub fn apply_theme_visuals(&self, ctx: &egui::Context) {
        crate::theme::apply_theme(ctx, self.config.theme);
    }

    pub fn ui_scale_zoom_factor(&self) -> f32 {
        ui_scale_zoom_factor(self.config.ui_scale_percent)
    }

    pub fn set_ui_scale_percent(&mut self, percent: u16, ctx: &egui::Context) {
        self.config.ui_scale_percent = clamp_ui_scale_percent(percent);
        self.apply_ui_scale(ctx);
    }

    pub fn apply_ui_scale(&self, ctx: &egui::Context) {
        ctx.set_zoom_factor(self.ui_scale_zoom_factor());
    }
}

pub fn strength_from_score(score: Option<zxcvbn::Score>, lang: AppLanguage) -> (&'static str, f32) {
    let s = i18n::strings(lang);
    let Some(score) = score else {
        return (s.str_empty, 0.0);
    };
    match u8::from(score) {
        0 => (s.str_very_weak, 0.15),
        1 => (s.str_weak, 0.35),
        2 => (s.str_fair, 0.58),
        3 => (s.str_good, 0.80),
        _ => (s.str_strong, 1.0),
    }
}

pub fn strength_of(pw: &str, lang: AppLanguage) -> (&'static str, f32) {
    let score = (!pw.is_empty()).then(|| zxcvbn::zxcvbn(pw, &[]).score());
    strength_from_score(score, lang)
}

#[test]
fn session_scrubs_private_selectors_and_keeps_exclusions() {
    let mut st = AppState::from_config(Default::default(), None);
    st.decrypt.only_filter_text = "  a,b.txt\n *.md  \n".into();
    st.encrypt.exclude_patterns_text = "*.log, tmp/\n *.db".into();
    assert!(st.has_sensitive_session_data());
    assert_eq!(st.decrypt.only_selectors(), ["a,b.txt", "*.md"]);
    st.clear_sensitive_session(SessionClearReason::ManualPanic);
    assert!(st.decrypt.only_filter_text.is_empty());
    assert_eq!(
        st.encrypt.exclude_filter_config().exclude_patterns,
        ["*.log", "tmp/", "*.db"]
    );
}

#[test]
fn exclusion_profile_round_trip_and_preflight_invalidation() {
    let mut st = AppState::from_config(Default::default(), None);
    assert_eq!(
        st.encrypt.exclude_filter_config(),
        rpm_storage::PathFilterConfig::default()
    );
    st.encrypt.exclude_patterns_text = " *.swp , build/\n~*".into();
    st.encrypt.respect_rpmignore = false;
    st.encrypt.use_dev_exclude_preset = true;
    let expected = st.encrypt.exclude_filter_config();
    st.save_current_encrypt_profile("filters").unwrap();
    let profile = st.config.encrypt_profiles[0].clone();
    st.apply_encrypt_profile(&BuiltinEncryptPreset::DailyBackup.to_profile(st.strings()));
    assert_eq!(st.encrypt.exclude_filter_config(), Default::default());
    st.apply_encrypt_profile(&profile);
    assert_eq!(st.encrypt.exclude_filter_config(), expected);
    let ctx = egui::Context::default();
    let (tx, _rx) = std::sync::mpsc::channel();
    st.trigger_preflight_scan_if_needed(&ctx, &tx);
    let gen = st.encrypt.preflight_scan_gen;
    st.trigger_preflight_scan_if_needed(&ctx, &tx);
    assert_eq!(st.encrypt.preflight_scan_gen, gen);
    st.encrypt.respect_rpmignore = true;
    st.trigger_preflight_scan_if_needed(&ctx, &tx);
    assert_eq!(st.encrypt.preflight_scan_gen, gen + 1);
}

#[test]
fn a_locked_clipboard_is_retried_a_limited_number_of_times() {
    let mut st = AppState::from_config(AppConfig::default(), None);
    st.clipboard_retries = 2;
    for left in [1, 0] {
        st.after_clipboard_clear(
            ClearClipboardOutcome::Unavailable,
            Zeroizing::new([0xAA; 32]),
        );
        assert_eq!(st.clipboard_retries, left);
        assert_eq!(*st.clipboard_secret_hash.take().unwrap(), [0xAA; 32]);
        assert!(st.clipboard_deadline.take().is_some());
    }
    for outcome in [
        ClearClipboardOutcome::Unavailable,
        ClearClipboardOutcome::Cleared,
        ClearClipboardOutcome::ChangedByUser,
    ] {
        st.after_clipboard_clear(outcome, Zeroizing::new([0xAA; 32]));
        assert!(st.clipboard_secret_hash.is_none() && st.clipboard_deadline.is_none());
    }
}

#[test]
fn an_unreadable_settings_file_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    let mut first = AppState::from_config_path(path.clone());
    first.config.language = AppLanguage::En;
    first.save_current_encrypt_profile("work").unwrap();
    let saved = std::fs::read(&path).unwrap();

    // Another program holds the file while the app starts.
    let mut state = {
        #[cfg(windows)]
        let _held = {
            use std::os::windows::fs::OpenOptionsExt;
            let mut open = std::fs::OpenOptions::new();
            open.read(true).share_mode(0).open(&path).unwrap()
        };
        #[cfg(unix)]
        let mode = |m| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        };
        #[cfg(unix)]
        mode(0);
        if std::fs::read(&path).is_ok() {
            return; // Root can read everything.
        }
        let state = AppState::from_config_path(path.clone());
        #[cfg(unix)]
        mode(0o600);
        state
    };
    assert!(state.config_unreadable && state.is_error);
    assert_eq!(state.logs.len(), 1);
    state.config.theme = rpm_storage::config::ThemeMode::Light;
    state.persist_config_best_effort();
    state.save_preferences().unwrap_err();
    state.save_current_encrypt_profile("other").unwrap_err();
    assert!(state.is_error);
    state.delete_encrypt_profile("other");
    assert!(state.is_error);
    assert_eq!(std::fs::read(&path).unwrap(), saved);

    let mut again = AppState::from_config_path(path.clone());
    assert_eq!(again.config.encrypt_profiles.len(), 1);
    again.save_preferences().unwrap();
}

#[test]
fn an_empty_output_folder_stays_empty_for_every_vault() {
    let dir = tempfile::tempdir().unwrap();
    let mut st = AppState::from_config(AppConfig::default(), None);
    for name in ["one", "two"] {
        let folder = dir.path().join(name);
        std::fs::create_dir(&folder).unwrap();
        let vault = folder.join("a.vault");
        std::fs::write(&vault, b"x").unwrap();
        st.add_dropped_paths(vec![vault], Some(Tab::Decrypt));
    }
    assert_eq!(st.decrypt.vaults.len(), 2);
    assert!(st.decrypt.output_dir.is_empty());
}

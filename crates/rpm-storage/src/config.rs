//! User-local JSON application preferences (no secrets persisted).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use directories::ProjectDirs;
use rpm_core::constants::MAX_CONTAINER_SIZE;
use rpm_core::{KdfParams, MAX_PIPELINE_THREADS};
use serde::{Deserialize, Serialize};

use crate::error::StorageError;

pub const MAX_IDLE_CLEAR_MINUTES: u16 = 120;
pub const DEFAULT_IDLE_CLEAR_MINUTES: u16 = 5;
pub const MAX_ENCRYPT_PROFILES: usize = 32;
const CONTAINER_MIB: u64 = 1024 * 1024;
const MAX_CONTAINER_MIB: u64 = MAX_CONTAINER_SIZE / CONTAINER_MIB;

const fn default_idle_clear_minutes() -> u16 {
    DEFAULT_IDLE_CLEAR_MINUTES
}

const fn default_notify_on_complete() -> bool {
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThemeMode {
    Dark,
    Light,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum AppLanguage {
    #[default]
    Tr,
    En,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EncryptProfile {
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    #[serde(default)]
    pub use_dev_exclude_preset: bool,
    #[serde(default = "default_true")]
    pub respect_rpmignore: bool,
    pub name: String,
    pub compress: bool,
    pub stealth: bool,
    pub reed_solomon: bool,
    pub secure_wipe: bool,
    pub container_size_mib: Option<u64>,
    pub split_part_mib: Option<u64>,
    pub save_next_to_source: bool,
    pub output_dir: String,
    pub keyfile_path: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}
impl Default for EncryptProfile {
    fn default() -> Self {
        Self {
            exclude_patterns: vec![],
            use_dev_exclude_preset: false,
            respect_rpmignore: true,
            name: String::new(),
            compress: true,
            stealth: false,
            reed_solomon: false,
            secure_wipe: false,
            container_size_mib: None,
            split_part_mib: None,
            save_next_to_source: true,
            output_dir: String::new(),
            keyfile_path: None,
        }
    }
}

impl EncryptProfile {
    /// Normalize profile settings, returning `false` if the profile has no valid name.
    pub fn sanitize(&mut self) -> bool {
        self.exclude_patterns = self
            .exclude_patterns
            .iter()
            .flat_map(|p| p.lines())
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .take(256)
            .map(str::to_owned)
            .collect();
        let trimmed = self.name.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed.len() != self.name.len() {
            self.name = trimmed.to_owned();
        }
        if self.stealth && self.reed_solomon {
            self.reed_solomon = false;
        }
        if let Some(mib) = self.container_size_mib {
            if mib == 0 || mib > MAX_CONTAINER_MIB {
                self.container_size_mib = None;
            }
        }
        if let Some(mib) = self.split_part_mib {
            let part_bytes = mib.saturating_mul(CONTAINER_MIB);
            if mib == 0 || mib > MAX_CONTAINER_MIB || part_bytes < crate::split::MIN_SPLIT_PART_SIZE
            {
                self.split_part_mib = None;
            }
        }
        if let (Some(container_mib), Some(split_mib)) =
            (self.container_size_mib, self.split_part_mib)
        {
            let container_bytes = container_mib.saturating_mul(CONTAINER_MIB);
            let split_bytes = split_mib.saturating_mul(CONTAINER_MIB);
            if crate::split::validate_split_bounds(
                split_bytes,
                Some(container_bytes),
                self.reed_solomon,
            )
            .is_err()
            {
                self.split_part_mib = None;
            }
        }
        true
    }
}

/// Canonical case-insensitive lookup key for saved encryption profile names.
///
/// Folds Unicode lowercase plus Turkish `İ` (`U+0130`), dotless `ı` (`U+0131`), and NFD
/// combining dot above (`U+0307`) so variants such as `"İş Yedek"` / `"iş yedek"` and
/// `"Iğdır"` / `"ığdır"` deduplicate consistently in memory and after `config.json` reload.
pub fn normalize_profile_name_key(name: &str) -> String {
    let trimmed = name.trim();
    let mut out = String::with_capacity(trimmed.len());
    for ch in trimmed.chars() {
        match ch {
            'İ' | 'ı' => out.push('i'),
            '\u{0307}' => {}
            other => {
                for lc in other.to_lowercase() {
                    if lc != '\u{0307}' {
                        out.push(lc);
                    }
                }
            }
        }
    }
    out
}

fn sanitize_profiles(profiles: &mut Vec<EncryptProfile>) {
    let mut seen = HashSet::new();
    let mut cleaned = Vec::with_capacity(profiles.len().min(MAX_ENCRYPT_PROFILES));
    for mut profile in profiles.drain(..) {
        if !profile.sanitize() {
            continue;
        }
        let key = normalize_profile_name_key(&profile.name);
        if seen.insert(key) {
            cleaned.push(profile);
            if cleaned.len() >= MAX_ENCRYPT_PROFILES {
                break;
            }
        }
    }
    *profiles = cleaned;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub ui_scale_percent: u16,
    pub theme: ThemeMode,
    #[serde(default)]
    pub language: AppLanguage,
    pub wipe_passes: u8,
    pub argon_memory_kib: u32,
    pub argon_iterations: u32,
    pub argon_parallelism: u32,
    pub compress_by_default: bool,
    /// Multi-core AEAD & Reed-Solomon pipeline worker count (`0` = auto-detect logical CPUs).
    #[serde(default)]
    pub pipeline_threads: u16,
    #[serde(default = "default_idle_clear_minutes")]
    pub idle_clear_minutes: u16,
    #[serde(default = "default_notify_on_complete")]
    pub notify_on_complete: bool,
    #[serde(default)]
    pub encrypt_profiles: Vec<EncryptProfile>,
}

impl Default for AppConfig {
    fn default() -> Self {
        let kdf = KdfParams::owasp_default();
        Self {
            ui_scale_percent: 100,
            theme: ThemeMode::Dark,
            language: AppLanguage::Tr,
            wipe_passes: 1,
            argon_memory_kib: kdf.memory_kib,
            argon_iterations: kdf.iterations,
            argon_parallelism: kdf.parallelism,
            compress_by_default: true,
            pipeline_threads: 0,
            idle_clear_minutes: default_idle_clear_minutes(),
            notify_on_complete: default_notify_on_complete(),
            encrypt_profiles: Vec::new(),
        }
    }
}

impl AppConfig {
    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.argon_memory_kib,
            iterations: self.argon_iterations,
            parallelism: self.argon_parallelism,
        }
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    ProjectDirs::from("com", "RPMEncrypter", "RPMEncrypter")
        .map(|dirs| dirs.config_dir().join("config.json"))
}

fn backup_corrupt_config(path: &Path) -> Option<PathBuf> {
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config.json".into());
    for attempt in 0usize..1000 {
        let candidate_name = if attempt == 0 {
            format!("{fname}.corrupt-{ts}")
        } else {
            format!("{fname}.corrupt-{ts}_{attempt}")
        };
        let backup = path.with_file_name(candidate_name);
        if fs::symlink_metadata(&backup).is_ok() {
            continue;
        }
        match crate::atomic::rename_noreplace(path, &backup) {
            Ok(()) => return Some(backup),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => {
                // Fallback to copy if rename fails (e.g. permissions / open handle).
                if let Ok(bytes) = fs::read(path) {
                    if crate::atomic::atomic_write_private_new(&backup, |w| {
                        std::io::Write::write_all(w, &bytes)?;
                        Ok(())
                    })
                    .is_ok()
                    {
                        return Some(backup);
                    }
                }
                return None;
            }
        }
    }
    None
}

/// Settings read at startup. They are the defaults if the file is missing or unusable.
#[derive(Debug, Default)]
pub struct ConfigLoad {
    pub config: AppConfig,
    /// Where a file with corrupt JSON was moved.
    pub corrupt_backup: Option<PathBuf>,
    /// The file is there but could not be read or set aside. Saving now would destroy it.
    pub unreadable: Option<std::io::Error>,
}

/// Another program can hold the file for a moment, such as a backup or a virus scanner.
fn read_patiently(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut tries = 0;
    loop {
        match fs::read(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound && tries < 5 => tries += 1,
            result => return result,
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Load `AppConfig` from `path` and tell what happened to an unusable file.
pub fn load_config_with_status(path: &Path) -> ConfigLoad {
    match read_patiently(path) {
        Ok(bytes) => {
            let mut cfg: AppConfig = match serde_json::from_slice(&bytes) {
                Ok(parsed) => parsed,
                Err(err) => {
                    let corrupt_backup = backup_corrupt_config(path);
                    let unreadable = corrupt_backup.is_none().then(|| err.into());
                    return ConfigLoad {
                        corrupt_backup,
                        unreadable,
                        ..Default::default()
                    };
                }
            };
            cfg.ui_scale_percent = cfg.ui_scale_percent.clamp(80, 150);
            cfg.wipe_passes = cfg.wipe_passes.clamp(1, 5);
            cfg.pipeline_threads = cfg.pipeline_threads.min(MAX_PIPELINE_THREADS as u16);
            cfg.idle_clear_minutes = cfg.idle_clear_minutes.min(MAX_IDLE_CLEAR_MINUTES);
            sanitize_profiles(&mut cfg.encrypt_profiles);
            if cfg.kdf_params().validate_for_encrypt().is_err() {
                let defaults = KdfParams::owasp_default();
                cfg.argon_memory_kib = defaults.memory_kib;
                cfg.argon_iterations = defaults.iterations;
                cfg.argon_parallelism = defaults.parallelism;
            }
            ConfigLoad {
                config: cfg,
                ..Default::default()
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => ConfigLoad::default(),
        Err(e) => ConfigLoad {
            unreadable: Some(e),
            ..Default::default()
        },
    }
}

pub fn load_config_from(path: &Path) -> AppConfig {
    load_config_with_status(path).config
}

fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

pub fn save_config_to(path: &Path, cfg: &AppConfig) -> Result<(), StorageError> {
    ensure_parent_dir(path)?;
    let data = serde_json::to_vec_pretty(cfg)?;
    crate::atomic::atomic_write(path, |w| {
        std::io::Write::write_all(w, &data)?;
        Ok(())
    })
}

#[cfg(test)]
mod config_loading_tests {
    use super::*;

    #[test]
    fn ensure_parent_dir_accepts_bare_relative_filename() {
        ensure_parent_dir(Path::new("config.json")).unwrap();
    }

    #[test]
    fn legacy_preferences_and_invalid_numeric_values() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, r#"{"theme":"Light","compress_by_default":false}"#).unwrap();
        let legacy = load_config_from(&path);
        assert_eq!(legacy.ui_scale_percent, 100);
        assert_eq!(legacy.theme, ThemeMode::Light);
        assert!(!legacy.compress_by_default);
        assert_eq!(legacy.idle_clear_minutes, DEFAULT_IDLE_CLEAR_MINUTES);
        assert!(legacy.notify_on_complete);
        assert!(legacy.encrypt_profiles.is_empty());
        for (scale, expected) in [(0, 80), (80, 80), (125, 125), (150, 150), (151, 150)] {
            let config = AppConfig {
                ui_scale_percent: scale,
                wipe_passes: 250,
                argon_iterations: 0,
                ..legacy.clone()
            };
            save_config_to(&path, &config).unwrap();
            let loaded = load_config_from(&path);
            assert_eq!(loaded.ui_scale_percent, expected);
            assert_eq!(loaded.wipe_passes, 5);
            assert_eq!(loaded.kdf_params(), KdfParams::owasp_default());
            assert_eq!(loaded.theme, ThemeMode::Light);
        }
    }

    #[test]
    fn sanitize_idle_clear_and_encrypt_profiles_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");

        let mut profiles = vec![
            EncryptProfile {
                name: "   ".into(),
                ..EncryptProfile::default()
            },
            EncryptProfile {
                name: " Work Backup ".into(),
                stealth: true,
                reed_solomon: true,
                container_size_mib: Some(0),
                ..EncryptProfile::default()
            },
            EncryptProfile {
                name: "work backup".into(),
                compress: false,
                ..EncryptProfile::default()
            },
            EncryptProfile {
                name: "TooLarge".into(),
                container_size_mib: Some(999_999),
                ..EncryptProfile::default()
            },
        ];
        for i in 0..40 {
            profiles.push(EncryptProfile {
                name: format!("Extra-{i}"),
                ..EncryptProfile::default()
            });
        }

        let cfg = AppConfig {
            idle_clear_minutes: 999,
            notify_on_complete: false,
            encrypt_profiles: profiles,
            ..AppConfig::default()
        };
        save_config_to(&path, &cfg).unwrap();

        let loaded = load_config_from(&path);
        assert_eq!(loaded.idle_clear_minutes, MAX_IDLE_CLEAR_MINUTES);
        assert!(!loaded.notify_on_complete);
        assert_eq!(loaded.encrypt_profiles.len(), MAX_ENCRYPT_PROFILES);
        assert_eq!(loaded.encrypt_profiles[0].name, "Work Backup");
        assert!(loaded.encrypt_profiles[0].stealth);
        assert!(!loaded.encrypt_profiles[0].reed_solomon);
        assert_eq!(loaded.encrypt_profiles[0].container_size_mib, None);
        assert_eq!(loaded.encrypt_profiles[1].name, "TooLarge");
        assert_eq!(loaded.encrypt_profiles[1].container_size_mib, None);
    }

    #[test]
    fn pipeline_threads_defaults_to_auto_and_clamps_upper_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        fs::write(&path, r#"{"theme":"Dark"}"#).unwrap();
        assert_eq!(load_config_from(&path).pipeline_threads, 0);

        let cfg = AppConfig {
            pipeline_threads: 999,
            ..AppConfig::default()
        };
        save_config_to(&path, &cfg).unwrap();
        assert_eq!(
            load_config_from(&path).pipeline_threads,
            MAX_PIPELINE_THREADS as u16
        );

        let explicit = AppConfig {
            pipeline_threads: 4,
            ..AppConfig::default()
        };
        save_config_to(&path, &explicit).unwrap();
        assert_eq!(load_config_from(&path).pipeline_threads, 4);
    }

    #[test]
    fn normalize_profile_name_key_deduplicates_turkish_dotted_and_dotless_i() {
        assert_eq!(
            normalize_profile_name_key("İş Yedek"),
            normalize_profile_name_key("iş yedek")
        );
        assert_eq!(
            normalize_profile_name_key("İŞ YEDEK"),
            normalize_profile_name_key("iş yedek")
        );
        assert_eq!(
            normalize_profile_name_key("Iğdır"),
            normalize_profile_name_key("ığdır")
        );
        assert_eq!(
            normalize_profile_name_key("i\u{0307}ş"),
            normalize_profile_name_key("iş")
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tr_profiles.json");
        let cfg = AppConfig {
            encrypt_profiles: vec![
                EncryptProfile {
                    name: "İş Yedek".into(),
                    ..EncryptProfile::default()
                },
                EncryptProfile {
                    name: "iş yedek".into(),
                    compress: false,
                    ..EncryptProfile::default()
                },
                EncryptProfile {
                    name: "Iğdır".into(),
                    ..EncryptProfile::default()
                },
                EncryptProfile {
                    name: "ığdır".into(),
                    ..EncryptProfile::default()
                },
            ],
            ..AppConfig::default()
        };
        save_config_to(&path, &cfg).unwrap();
        let loaded = load_config_from(&path);
        assert_eq!(loaded.encrypt_profiles.len(), 2);
        assert_eq!(loaded.encrypt_profiles[0].name, "İş Yedek");
        assert_eq!(loaded.encrypt_profiles[1].name, "Iğdır");
    }

    #[test]
    fn corrupt_config_json_is_backed_up_and_below_owasp_kdf_resets_to_default() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");

        // 1. Corrupt JSON is preserved aside as `config.json.corrupt-*` rather than silently lost.
        fs::write(&path, b"{corrupt json!!!").unwrap();
        let load = load_config_with_status(&path);
        assert_eq!(load.config, AppConfig::default());
        assert!(load.unreadable.is_none());
        let backup_path = load
            .corrupt_backup
            .expect("corrupt config must produce a backup path");
        assert!(
            backup_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("config.json.corrupt-"),
            "unexpected backup filename: {}",
            backup_path.display()
        );
        assert_eq!(fs::read(&backup_path).unwrap(), b"{corrupt json!!!");

        // 2. Valid JSON with sub-OWASP KDF (< 19 MiB or < 2 iter) resets KDF to OWASP default.
        fs::write(
            &path,
            r#"{"theme":"Light","argon_memory_kib":16384,"argon_iterations":1,"argon_parallelism":4}"#,
        )
        .unwrap();
        let load = load_config_with_status(&path);
        assert!(load.corrupt_backup.is_none() && load.unreadable.is_none());
        let loaded = load.config;
        assert_eq!(loaded.theme, ThemeMode::Light);
        assert_eq!(loaded.kdf_params(), KdfParams::owasp_default());
    }
}

#[test]
fn a_file_that_cannot_be_read_is_not_treated_as_missing() {
    let dir = tempfile::tempdir().unwrap();
    let load = load_config_with_status(&dir.path().join("missing.json"));
    assert!(load.unreadable.is_none() && load.corrupt_backup.is_none());
    // A folder cannot be read like a file on any system.
    let load = load_config_with_status(dir.path());
    assert_eq!(load.config, AppConfig::default());
    assert!(load.unreadable.is_some() && load.corrupt_backup.is_none());
}

#[test]
fn config_legacy_filter_defaults() {
    let mut p: EncryptProfile = serde_json::from_str(r#"{"name":"legacy"}"#).unwrap();
    assert!(p.respect_rpmignore && !p.use_dev_exclude_preset && p.exclude_patterns.is_empty());
    p.exclude_patterns = vec!["  *.log  \n ".into(); 300];
    assert!(p.sanitize());
    assert_eq!(p.exclude_patterns, vec!["*.log"; 256]);
}

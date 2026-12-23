//! Zeroizing sequential batch job queue for background vault operations.

use std::fmt;
use std::fs::File;
use std::path::{Path, PathBuf};

use rpm_core::{hash_keyfile_reader, KdfParams, SecretKey};
use rpm_storage::config::AppLanguage;
use rpm_storage::path_is_within_dir;
use zeroize::Zeroizing;

#[derive(Clone)]
pub enum QueuedJobKind {
    Encrypt {
        filter: rpm_storage::PathFilterConfig,
        sources: Vec<PathBuf>,
        password: Zeroizing<String>,
        recovery_entropy: SecretKey,
        keyfile: Option<PathBuf>,
        keyfile_hash: Option<SecretKey>,
        output_dir: Option<PathBuf>,
        /// The vault path that was promised when the recovery words were shown.
        planned_output: Option<PathBuf>,
        compress: bool,
        container_size_bytes: Option<u64>,
        split_part_bytes: Option<u64>,
        stealth: bool,
        reed_solomon: bool,
        secure_wipe: bool,
        wipe_passes: u8,
        kdf: KdfParams,
    },
    EncryptHidden {
        filter: rpm_storage::PathFilterConfig,
        decoy_sources: Vec<PathBuf>,
        hidden_sources: Vec<PathBuf>,
        decoy_password: Zeroizing<String>,
        hidden_password: Zeroizing<String>,
        decoy_recovery_entropy: SecretKey,
        decoy_keyfile: Option<PathBuf>,
        decoy_keyfile_hash: Option<SecretKey>,
        hidden_keyfile: Option<PathBuf>,
        hidden_keyfile_hash: Option<SecretKey>,
        output_dir: Option<PathBuf>,
        /// The vault path that was promised when the recovery words were shown.
        planned_output: Option<PathBuf>,
        decoy_compressed: bool,
        hidden_compressed: bool,
        container_size_bytes: u64,
        split_part_bytes: Option<u64>,
        stealth: bool,
        reed_solomon: bool,
        secure_wipe: bool,
        wipe_passes: u8,
        kdf: KdfParams,
    },
    Decrypt {
        only: Zeroizing<Vec<String>>,
        vaults: Vec<PathBuf>,
        use_recovery: bool,
        secret: Zeroizing<String>,
        keyfile: Option<PathBuf>,
        keyfile_hash: Option<SecretKey>,
        output_dir: Option<PathBuf>,
    },
    Repair {
        path: PathBuf,
    },
    IntegrityCheck {
        path: PathBuf,
    },
}

/// Stream-hash an optional keyfile at enqueue time so later modifications or deletion
/// on disk cannot silently alter or break a queued job's cryptographic key.
pub fn hash_optional_keyfile(path: Option<&Path>) -> Result<Option<SecretKey>, String> {
    match path {
        None => Ok(None),
        Some(p) => {
            let mut file = File::open(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let hash =
                hash_keyfile_reader(&mut file).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok(Some(hash))
        }
    }
}

impl QueuedJobKind {
    /// Pre-hash any referenced keyfiles that have not been hashed yet.
    pub fn resolve_keyfile_hashes(&mut self) -> Result<(), String> {
        match self {
            Self::Encrypt {
                keyfile,
                keyfile_hash,
                ..
            } => {
                if keyfile.is_some() && keyfile_hash.is_none() {
                    *keyfile_hash = hash_optional_keyfile(keyfile.as_deref())?;
                }
            }
            Self::EncryptHidden {
                decoy_keyfile,
                decoy_keyfile_hash,
                hidden_keyfile,
                hidden_keyfile_hash,
                ..
            } => {
                if decoy_keyfile.is_some() && decoy_keyfile_hash.is_none() {
                    *decoy_keyfile_hash = hash_optional_keyfile(decoy_keyfile.as_deref())?;
                }
                if hidden_keyfile.is_some() && hidden_keyfile_hash.is_none() {
                    *hidden_keyfile_hash = hash_optional_keyfile(hidden_keyfile.as_deref())?;
                }
            }
            Self::Decrypt {
                use_recovery,
                keyfile,
                keyfile_hash,
                ..
            } => {
                if *use_recovery {
                    *keyfile = None;
                    *keyfile_hash = None;
                } else if keyfile.is_some() && keyfile_hash.is_none() {
                    *keyfile_hash = hash_optional_keyfile(keyfile.as_deref())?;
                }
            }
            Self::Repair { .. } | Self::IntegrityCheck { .. } => {}
        }
        Ok(())
    }

    pub(crate) fn planned_output(&self) -> Option<&Path> {
        match self {
            Self::Encrypt { planned_output, .. } | Self::EncryptHidden { planned_output, .. } => {
                planned_output.as_deref()
            }
            _ => None,
        }
    }

    fn wipe_roots(&self) -> Vec<&Path> {
        match self {
            Self::Encrypt {
                sources,
                secure_wipe: true,
                ..
            } => sources.iter().map(PathBuf::as_path).collect(),
            Self::EncryptHidden {
                decoy_sources,
                hidden_sources,
                secure_wipe: true,
                ..
            } => decoy_sources
                .iter()
                .chain(hidden_sources.iter())
                .map(PathBuf::as_path)
                .collect(),
            _ => Vec::new(),
        }
    }

    fn source_trees(&self) -> Vec<&PathBuf> {
        match self {
            Self::Encrypt { sources, .. } => sources.iter().collect(),
            Self::EncryptHidden {
                decoy_sources,
                hidden_sources,
                ..
            } => decoy_sources.iter().chain(hidden_sources).collect(),
            _ => Vec::new(),
        }
    }

    fn dependent_paths(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        match self {
            Self::Encrypt {
                sources,
                keyfile,
                output_dir,
                ..
            } => {
                out.extend(sources.iter().cloned());
                if let Some(kf) = keyfile {
                    out.push(kf.clone());
                }
                if let Some(dir) = output_dir {
                    out.push(dir.clone());
                } else if let Some(parent) = sources
                    .first()
                    .and_then(|s| s.parent())
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    out.push(parent.to_path_buf());
                }
            }
            Self::EncryptHidden {
                decoy_sources,
                hidden_sources,
                decoy_keyfile,
                hidden_keyfile,
                output_dir,
                ..
            } => {
                out.extend(decoy_sources.iter().cloned());
                out.extend(hidden_sources.iter().cloned());
                if let Some(kf) = decoy_keyfile {
                    out.push(kf.clone());
                }
                if let Some(kf) = hidden_keyfile {
                    out.push(kf.clone());
                }
                if let Some(dir) = output_dir {
                    out.push(dir.clone());
                } else if let Some(parent) = decoy_sources
                    .first()
                    .and_then(|s| s.parent())
                    .filter(|p| !p.as_os_str().is_empty())
                {
                    out.push(parent.to_path_buf());
                }
            }
            Self::Decrypt {
                vaults,
                keyfile,
                output_dir,
                ..
            } => {
                out.extend(vaults.iter().cloned());
                if let Some(kf) = keyfile {
                    out.push(kf.clone());
                }
                if let Some(dir) = output_dir {
                    out.push(dir.clone());
                }
            }
            Self::Repair { path } | Self::IntegrityCheck { path } => {
                out.push(path.clone());
            }
        }
        out
    }
}

/// Reject batch queue configurations where any job's `secure_wipe` source tree overlaps
/// or contains another queued/active job's sources, keyfiles, vault inputs, or output directory.
/// Wiping a folder inside another job's source tree is a conflict too. An output directory that
/// merely contains the wiped folder is normal.
pub fn check_cross_job_wipe_conflicts(jobs: &[&QueuedJobKind]) -> Result<(), (PathBuf, PathBuf)> {
    for (i, job_a) in jobs.iter().enumerate() {
        let wipe_roots = job_a.wipe_roots();
        if wipe_roots.is_empty() {
            continue;
        }
        for (j, job_b) in jobs.iter().enumerate() {
            if i == j {
                continue;
            }
            let dep_paths = job_b.dependent_paths();
            for wipe_root in &wipe_roots {
                for dep in &dep_paths {
                    if path_is_within_dir(dep, wipe_root) {
                        return Err((wipe_root.to_path_buf(), dep.clone()));
                    }
                }
                for source in job_b.source_trees() {
                    if path_is_within_dir(wipe_root, source) {
                        return Err((wipe_root.to_path_buf(), source.clone()));
                    }
                }
            }
        }
    }
    Ok(())
}

impl fmt::Debug for QueuedJobKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encrypt {
                sources,
                keyfile,
                keyfile_hash,
                output_dir,
                compress,
                container_size_bytes,
                split_part_bytes,
                stealth,
                reed_solomon,
                secure_wipe,
                wipe_passes,
                kdf,
                ..
            } => f
                .debug_struct("Encrypt")
                .field("sources", sources)
                .field("password", &"[REDACTED]")
                .field("recovery_entropy", &"[REDACTED]")
                .field("keyfile", keyfile)
                .field("keyfile_hash", &keyfile_hash.as_ref().map(|_| "[REDACTED]"))
                .field("output_dir", output_dir)
                .field("compress", compress)
                .field("container_size_bytes", container_size_bytes)
                .field("split_part_bytes", split_part_bytes)
                .field("stealth", stealth)
                .field("reed_solomon", reed_solomon)
                .field("secure_wipe", secure_wipe)
                .field("wipe_passes", wipe_passes)
                .field("kdf", kdf)
                .finish(),
            Self::EncryptHidden {
                decoy_sources,
                hidden_sources,
                decoy_keyfile,
                decoy_keyfile_hash,
                hidden_keyfile,
                hidden_keyfile_hash,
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
                ..
            } => f
                .debug_struct("EncryptHidden")
                .field("decoy_sources", decoy_sources)
                .field("hidden_sources", hidden_sources)
                .field("decoy_password", &"[REDACTED]")
                .field("hidden_password", &"[REDACTED]")
                .field("decoy_recovery_entropy", &"[REDACTED]")
                .field("decoy_keyfile", decoy_keyfile)
                .field(
                    "decoy_keyfile_hash",
                    &decoy_keyfile_hash.as_ref().map(|_| "[REDACTED]"),
                )
                .field("hidden_keyfile", hidden_keyfile)
                .field(
                    "hidden_keyfile_hash",
                    &hidden_keyfile_hash.as_ref().map(|_| "[REDACTED]"),
                )
                .field("output_dir", output_dir)
                .field("decoy_compressed", decoy_compressed)
                .field("hidden_compressed", hidden_compressed)
                .field("container_size_bytes", container_size_bytes)
                .field("split_part_bytes", split_part_bytes)
                .field("stealth", stealth)
                .field("reed_solomon", reed_solomon)
                .field("secure_wipe", secure_wipe)
                .field("wipe_passes", wipe_passes)
                .field("kdf", kdf)
                .finish(),
            Self::Decrypt {
                vaults,
                use_recovery,
                keyfile,
                keyfile_hash,
                output_dir,
                ..
            } => f
                .debug_struct("Decrypt")
                .field("vaults", vaults)
                .field("use_recovery", use_recovery)
                .field("secret", &"[REDACTED]")
                .field("keyfile", keyfile)
                .field("keyfile_hash", &keyfile_hash.as_ref().map(|_| "[REDACTED]"))
                .field("output_dir", output_dir)
                .finish(),
            Self::Repair { path } => f.debug_struct("Repair").field("path", path).finish(),
            Self::IntegrityCheck { path } => f
                .debug_struct("IntegrityCheck")
                .field("path", path)
                .finish(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct QueuedJob {
    pub id: u64,
    pub label: String,
    pub kind: QueuedJobKind,
}

fn short_name(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.display().to_string())
}

fn summarize_paths(paths: &[PathBuf]) -> String {
    match paths.first() {
        None => "?".into(),
        Some(first) if paths.len() == 1 => short_name(first),
        Some(first) => format!("{} (+{})", short_name(first), paths.len() - 1),
    }
}

pub fn format_job_label(kind: &QueuedJobKind, lang: AppLanguage) -> String {
    match (kind, lang) {
        (QueuedJobKind::Encrypt { sources, .. }, AppLanguage::Tr) => {
            format!("Şifrele: {}", summarize_paths(sources))
        }
        (QueuedJobKind::Encrypt { sources, .. }, AppLanguage::En) => {
            format!("Encrypt: {}", summarize_paths(sources))
        }
        (QueuedJobKind::EncryptHidden { decoy_sources, .. }, AppLanguage::Tr) => {
            format!("Gizli Kasa: {}", summarize_paths(decoy_sources))
        }
        (QueuedJobKind::EncryptHidden { decoy_sources, .. }, AppLanguage::En) => {
            format!("Hidden Vault: {}", summarize_paths(decoy_sources))
        }
        (QueuedJobKind::Decrypt { vaults, .. }, AppLanguage::Tr) => {
            format!("Çöz: {}", summarize_paths(vaults))
        }
        (QueuedJobKind::Decrypt { vaults, .. }, AppLanguage::En) => {
            format!("Decrypt: {}", summarize_paths(vaults))
        }
        (QueuedJobKind::Repair { path }, AppLanguage::Tr) => {
            format!("Onar (RS): {}", short_name(path))
        }
        (QueuedJobKind::Repair { path }, AppLanguage::En) => {
            format!("Repair (RS): {}", short_name(path))
        }
        (QueuedJobKind::IntegrityCheck { path }, AppLanguage::Tr) => {
            format!("Doğrula: {}", short_name(path))
        }
        (QueuedJobKind::IntegrityCheck { path }, AppLanguage::En) => {
            format!("Verify: {}", short_name(path))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt(source: &Path, output: &Path, wipe: bool) -> QueuedJobKind {
        QueuedJobKind::Encrypt {
            filter: Default::default(),
            sources: vec![source.to_owned()],
            password: Default::default(),
            recovery_entropy: rpm_core::generate_recovery_entropy(),
            keyfile: None,
            keyfile_hash: None,
            output_dir: Some(output.to_owned()),
            planned_output: None,
            compress: false,
            container_size_bytes: None,
            split_part_bytes: None,
            stealth: false,
            reed_solomon: false,
            secure_wipe: wipe,
            wipe_passes: 1,
            kdf: rpm_core::KdfParams::fast_test(),
        }
    }

    #[test]
    fn wiping_inside_another_source_tree_conflicts_but_a_parent_output_folder_does_not() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("Docs");
        let private = docs.join("Private");
        let other = dir.path().join("Other");
        std::fs::create_dir_all(&private).unwrap();
        std::fs::create_dir(&other).unwrap();
        let wipe = encrypt(&private, &other, true);
        let parent = encrypt(&docs, &other, false);
        for jobs in [[&wipe, &parent], [&parent, &wipe]] {
            assert_eq!(
                check_cross_job_wipe_conflicts(&jobs),
                Err((private.clone(), docs.clone()))
            );
        }
        let unrelated = encrypt(&other, &docs, false);
        assert_eq!(check_cross_job_wipe_conflicts(&[&wipe, &unrelated]), Ok(()));
        // The same trees are fine when nothing is wiped.
        let keep = encrypt(&private, &other, false);
        assert_eq!(check_cross_job_wipe_conflicts(&[&keep, &parent]), Ok(()));
    }
}

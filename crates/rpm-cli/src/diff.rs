use super::{load_keyfile, password::VaultPassword, MAX_PIPELINE_THREADS_I64};
use clap::Args;
use rpm_core::{
    diff_metadata_with_options, inspect_header_seekable_with_options, Auth, DiffOptions, KdfParams,
    VaultMetadata,
};
use rpm_storage::{open_vault_reader, StorageError};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

#[derive(Args, Debug)]
pub struct DiffArgs {
    #[command(flatten)]
    exclusions: super::ExclusionArgs,
    vault_a: PathBuf,
    vault_b: PathBuf,
    #[arg(long, conflicts_with = "recovery_a")]
    keyfile_a: Option<PathBuf>,
    #[arg(long, conflicts_with = "recovery_b")]
    keyfile_b: Option<PathBuf>,
    /// Compare by path and size only.
    #[arg(long)]
    ignore_mtime: bool,
    /// Read one secret per vault from stdin, A then B (separate shares with commas or semicolons).
    #[arg(long)]
    password_stdin: bool,
    /// Unlock A with its 24-word recovery phrase or Shamir shares.
    #[arg(long)]
    recovery_a: bool,
    /// Unlock B with its 24-word recovery phrase or Shamir shares.
    #[arg(long)]
    recovery_b: bool,
    #[arg(long)]
    json: bool,
    /// Worker threads for parallel Reed-Solomon header decoding (0 = auto-detect CPU cores, 1 = single-threaded).
    #[arg(long, value_name = "N", default_value_t = 0, value_parser = clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
    threads: u16,
    /// Allow unlocking headers that request expensive Argon2id KDF parameters (> 1 GiB RAM, > 16 iterations, or > 16 lanes).
    #[arg(long)]
    allow_expensive_kdf: bool,
}

impl DiffArgs {
    #[allow(clippy::too_many_arguments)]
    fn unlock_vault_side(
        &self,
        label: &str,
        path: &Path,
        keyfile: Option<&Path>,
        recovery: bool,
        kdf: &KdfParams,
        stdin: &mut impl BufRead,
        stderr: &mut impl Write,
    ) -> Result<VaultMetadata, StorageError> {
        if !path.is_file() {
            return Err(StorageError::InvalidPath(format!(
                "vault not found: {}",
                path.display()
            )));
        }
        let mut reader = open_vault_reader(path)?;
        let keyfile = load_keyfile(keyfile).map_err(StorageError::InvalidPath)?;
        let kind = if recovery {
            "24-word recovery phrase or Share 1"
        } else {
            "password"
        };
        let typed = VaultPassword::read(
            &format!("Vault {label} {kind}: "),
            self.password_stdin,
            stdin,
        )
        .map_err(|message| std::io::Error::new(std::io::ErrorKind::InvalidInput, message))?;
        let entropy;
        let secret;
        let auth = if recovery {
            entropy = super::shares::unlock(typed.text(), self.password_stdin, Some(label), stdin)?;
            Auth::RecoveryKey(&entropy)
        } else {
            let expensive = self.allow_expensive_kdf;
            secret = typed.for_vault(path, keyfile.as_ref(), kdf, expensive, stderr);
            Auth::Password {
                password: secret.as_bytes(),
                keyfile_hash: keyfile.as_ref(),
            }
        };
        Ok(inspect_header_seekable_with_options(
            &mut reader,
            auth,
            kdf,
            usize::from(self.threads),
            self.allow_expensive_kdf,
            None,
        )?
        .metadata)
    }

    pub fn run(
        &self,
        stdin: &mut impl BufRead,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        kdf: &KdfParams,
    ) -> Result<(), StorageError> {
        type Messages<'a> = &'a mut dyn Write;
        let mut stderr: Messages = stderr;
        let stderr = &mut stderr;
        let a_is_dir = rpm_storage::is_real_directory(&self.vault_a);
        let b_is_dir = rpm_storage::is_real_directory(&self.vault_b);
        for (path, real) in [(&self.vault_a, a_is_dir), (&self.vault_b, b_is_dir)] {
            if !real && path.is_dir() {
                return Err(StorageError::InvalidPath(format!(
                    "folder must be a real directory, not a symlink or junction: {}",
                    path.display()
                )));
            }
        }
        let filter = self.exclusions.config();
        if !a_is_dir && !b_is_dir && filter != rpm_storage::PathFilterConfig::default() {
            return Err(StorageError::InvalidInput(
                "--exclude, --exclude-dev-junk and --no-rpmignore require a local folder".into(),
            ));
        }
        if a_is_dir && b_is_dir {
            return Err(StorageError::InvalidPath(
                "cannot compare two directories, at least one vault is required".into(),
            ));
        }
        if a_is_dir && (self.keyfile_a.is_some() || self.recovery_a) {
            return Err(StorageError::InvalidPath(
                "--keyfile-a and --recovery-a cannot be used for a folder".into(),
            ));
        }
        if b_is_dir && (self.keyfile_b.is_some() || self.recovery_b) {
            return Err(StorageError::InvalidPath(
                "--keyfile-b and --recovery-b cannot be used for a folder".into(),
            ));
        }
        let unlock_a = |stdin: &mut _, stderr: &mut Messages| {
            self.unlock_vault_side(
                "A",
                &self.vault_a,
                self.keyfile_a.as_deref(),
                self.recovery_a,
                kdf,
                stdin,
                stderr,
            )
        };
        let unlock_b = |stdin: &mut _, stderr: &mut Messages| {
            self.unlock_vault_side(
                "B",
                &self.vault_b,
                self.keyfile_b.as_deref(),
                self.recovery_b,
                kdf,
                stdin,
                stderr,
            )
        };
        let local = |path: &Path, stderr: &mut Messages| {
            const WARNING_LIMIT: usize = 100;
            let mut skipped = 0;
            let result = rpm_storage::collect_directory_contents_manifest_with_filter(
                path,
                &filter,
                None,
                &mut |msg| {
                    skipped += 1;
                    if skipped <= WARNING_LIMIT {
                        let _ = writeln!(stderr, "{}", msg.replace(['\r', '\n'], " "));
                    }
                },
            );
            if skipped > WARNING_LIMIT {
                let _ = writeln!(
                    stderr,
                    "Skipped {skipped} links or special files ({} additional warnings suppressed).",
                    skipped - WARNING_LIMIT
                );
            }
            super::warn_unmatched(stderr, &filter);
            result
        };
        let (a, b) = if a_is_dir {
            let vault = unlock_b(stdin, stderr)?;
            let folder = local(&self.vault_a, stderr)?;
            let (b, a) = rpm_storage::align_vault_and_folder_manifests(&vault, &folder);
            (a, b)
        } else if b_is_dir {
            let vault = unlock_a(stdin, stderr)?;
            let folder = local(&self.vault_b, stderr)?;
            rpm_storage::align_vault_and_folder_manifests(&vault, &folder)
        } else {
            (unlock_a(stdin, stderr)?, unlock_b(stdin, stderr)?)
        };
        let diff = diff_metadata_with_options(
            &a,
            &b,
            DiffOptions {
                ignore_mtime: self.ignore_mtime,
            },
        )?;
        let mut buf = crate::ReportBuffer::new(stdout);
        let stdout = buf.writer();
        if self.json {
            serde_json::to_writer_pretty(&mut *stdout, &diff)?;
            writeln!(stdout)?;
        } else {
            writeln!(
                stdout,
                "Metadata comparison (A -> B): {}",
                if self.ignore_mtime {
                    "path, size only (mtime ignored)"
                } else {
                    "path, size, mtime"
                }
            )?;
            for (label, entries) in [
                ("Added", diff.added),
                ("Removed", diff.removed),
                ("Unchanged", diff.unchanged),
            ] {
                writeln!(stdout, "{label} ({})", entries.len())?;
                for entry in entries {
                    writeln!(stdout, "  {}", entry.path)?;
                }
            }
            writeln!(stdout, "Changed ({})", diff.changed.len())?;
            for entry in diff.changed {
                if self.ignore_mtime {
                    writeln!(
                        stdout,
                        "  {} (bytes {} -> {})",
                        entry.after.path, entry.before.size, entry.after.size
                    )?;
                    continue;
                }
                writeln!(
                    stdout,
                    "  {} (bytes {} -> {}, mtime {} -> {})",
                    entry.after.path,
                    entry.before.size,
                    entry.after.size,
                    entry.before.modified_unix,
                    entry.after.modified_unix
                )?;
            }
        }
        stdout.flush()?;
        Ok(())
    }
}

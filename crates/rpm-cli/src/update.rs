//! CLI orchestration for streaming updates. Recovery publication precedes any wipe.
use super::*;
use rpm_storage::{UpdateRecoveryMode, VaultUpdateOptions, VaultUpdateResult};

#[derive(clap::Args, Debug)]
#[command(group(clap::ArgGroup::new("unlock_recovery").args(["recovery","recovery_stdin"]).conflicts_with_all(["keep","export","keyfile"])))]
#[command(group(clap::ArgGroup::new("keep").args(["keep_recovery","keep_recovery_stdin"]).conflicts_with("export")))]
#[command(group(clap::ArgGroup::new("export").multiple(true).args(["recovery_out","recovery_sheet","recovery_shares"])))]
pub struct UpdateArgs {
    #[command(flatten)]
    files: FilesArgs,
    #[command(flatten)]
    credentials: CredentialsArgs,
    #[command(flatten)]
    export: ExportArgs,
    #[command(flatten)]
    runtime: RuntimeArgs,
}

#[derive(clap::Args, Debug)]
struct FilesArgs {
    vault: PathBuf,
    /// Append local files or directories.
    #[arg(long, num_args=1..,value_name="PATH")]
    add: Vec<PathBuf>,
    #[arg(long, requires = "add", value_name = "DIR")]
    dest_prefix: Option<String>,
    /// Remove exact paths, directory prefixes or globs. Every selector must match.
    #[arg(long,num_args=1..,value_name="SELECTOR")]
    remove: Vec<String>,
    /// Replace exact path matches from --add.
    #[arg(long, requires = "add")]
    replace: bool,
    /// Exclude globs relative to each added source root.
    #[arg(long,num_args=1..,value_name="PATTERN",requires="add")]
    exclude: Vec<String>,
    #[arg(long, requires = "add")]
    exclude_dev_junk: bool,
    #[arg(long, requires = "add")]
    no_rpmignore: bool,
    /// Write another vault. Required for Stealth. Otherwise update in place.
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
    #[arg(long,requires="output",value_name="MiB",value_parser=clap::value_parser!(u64).range(1..=MAX_CONTAINER_MIB))]
    split_mb: Option<u64>,
    /// Allow replacing an explicit single non-Stealth output or recovery documents.
    #[arg(long)]
    force: bool,
}

#[derive(clap::Args, Debug)]
struct CredentialsArgs {
    #[arg(long, value_name = "PATH")]
    keyfile: Option<PathBuf>,
    /// Bind the new password to this keyfile after recovery unlock.
    #[arg(
        long,
        value_name = "PATH",
        requires = "unlock_recovery",
        conflicts_with = "clear_keyfile"
    )]
    new_keyfile: Option<PathBuf>,
    /// Remove any keyfile binding after recovery unlock.
    #[arg(long, requires = "unlock_recovery")]
    clear_keyfile: bool,
    /// Line 1 is the unlock password, or the NEW password with recovery unlock.
    /// With --recovery-stdin or --keep-recovery-stdin, follow with the phrase
    /// or one Shamir share per line until EOF.
    #[arg(long)]
    password_stdin: bool,
    /// Prompt for recovery to unlock. Requires a new password and retains recovery.
    #[arg(long)]
    recovery: bool,
    /// Read recovery to unlock from stdin after the optional new password line.
    #[arg(long)]
    recovery_stdin: bool,
    /// Prompt for and verify existing recovery to retain it. Password unlock
    /// otherwise rotates an existing recovery key.
    #[arg(long)]
    keep_recovery: bool,
    /// Verify existing recovery from stdin after the optional password line.
    #[arg(long)]
    keep_recovery_stdin: bool,
}

impl CredentialsArgs {
    fn output_keyfile(&self) -> Option<&Path> {
        self.new_keyfile.as_deref().or(self.keyfile.as_deref())
    }
}

#[derive(clap::Args, Debug)]
struct ExportArgs {
    /// Save fresh recovery words. Export requests add recovery if absent.
    #[arg(long, value_name = "PATH")]
    recovery_out: Option<PathBuf>,
    #[arg(long, value_name = "PATH")]
    recovery_sheet: Option<PathBuf>,
    #[arg(long,value_name="M/N",value_parser=shares::ratio)]
    recovery_shares: Option<(u8, u8)>,
    #[arg(long, value_name = "DIR", requires = "recovery_shares")]
    recovery_shares_dir: Option<PathBuf>,
    #[arg(long, value_name = "DIR", requires = "recovery_shares")]
    recovery_shares_sheets_dir: Option<PathBuf>,
    #[arg(long,value_enum,default_value_t=RecoverySheetLang::En)]
    recovery_sheet_lang: RecoverySheetLang,
}

#[derive(clap::Args, Debug)]
struct RuntimeArgs {
    #[arg(long)]
    allow_weak_password: bool,
    /// Wipe only packed additions after recovery output and vault readback.
    #[arg(long, requires = "add")]
    wipe: bool,
    #[arg(long)]
    allow_expensive_kdf: bool,
    #[arg(long,default_value_t=0,value_parser=clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
    threads: u16,
    #[arg(long,value_enum,default_value_t=ProgressMode::Auto)]
    progress: ProgressMode,
    /// Emit a JSON summary. Unsaved fresh words or shares go to stderr.
    #[arg(long)]
    json: bool,
}

impl UpdateArgs {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run(
        mut self,
        stdin: &mut impl BufRead,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        kdf: &KdfParams,
        tty: bool,
        pre_recovery: Option<impl FnOnce()>,
        pre_wipe: Option<impl FnOnce()>,
        cancel: Arc<AtomicBool>,
    ) -> Result<i32, StorageError> {
        let split = self.files.split_mb.map(|n| n * MIB);
        if self.files.output.is_none() {
            self.files.vault = rpm_storage::replacement_path(&self.files.vault)?;
        }
        let set = rpm_storage::repack::validate_update_paths(
            &self.files.vault,
            self.files.output.as_deref(),
            split,
            self.files.force,
            &self.files.add,
            &self.files.remove,
            self.files.dest_prefix.as_deref(),
        )?;
        let source = set
            .as_ref()
            .map_or(self.files.vault.as_path(), |s| s.base.as_path());
        let out = self.files.output.as_deref().unwrap_or(source);
        let split_output = split.is_some() || (self.files.output.is_none() && set.is_some());
        let keyfile_path = self.credentials.output_keyfile();
        if let Some(key) = keyfile_path {
            rpm_storage::workflow::check_rekey_keyfile(&self.files.vault, key)?;
            check_encrypt_output_conflicts(out, split_output, Some(key), None, &[])?;
            if self.runtime.wipe && self.files.add.iter().any(|p| path_is_within_dir(key, p)) {
                return Err(StorageError::InvalidPath(
                    "--wipe would remove a required keyfile".into(),
                ));
            }
        }
        let label = out.file_name().map(|s| s.to_string_lossy());
        let shares = shares::Plan::new(
            label.as_deref(),
            self.export.recovery_shares.map_or(0, |(_, n)| n),
            self.export.recovery_shares_dir.as_deref(),
            self.export.recovery_shares_sheets_dir.as_deref(),
        );
        let protected: Vec<_> = self
            .files
            .add
            .iter()
            .map(PathBuf::as_path)
            .chain(keyfile_path)
            .collect();
        let check_targets = |actual: &[PathBuf]| {
            let targets = || {
                self.export
                    .recovery_out
                    .iter()
                    .chain(&self.export.recovery_sheet)
                    .chain(shares.paths())
                    .map(PathBuf::as_path)
            };
            rpm_storage::check_share_targets(targets(), out, split_output, &protected, actual)?;
            if self.files.output.is_some() {
                rpm_storage::check_share_targets(targets(), source, set.is_some(), &[], &[])?;
            }
            Ok::<_, StorageError>(())
        };
        check_targets(&[])?;
        for (flag, target) in [
            ("--recovery-out", &self.export.recovery_out),
            ("--recovery-sheet", &self.export.recovery_sheet),
        ] {
            if let Some(path) = target {
                validate_recovery_target(flag, path, self.files.force)
                    .map_err(StorageError::InvalidInput)?;
            }
        }
        shares
            .prepare(self.files.force)
            .map_err(StorageError::InvalidInput)?;

        let keyfile = load_keyfile(keyfile_path).map_err(StorageError::InvalidInput)?;
        let recovery = self.credentials.recovery || self.credentials.recovery_stdin;
        let piped = self.credentials.password_stdin;
        let password = if recovery {
            let new = read_secret_line("New password: ", piped, true, stdin)
                .map_err(StorageError::InvalidInput)?;
            check_weak_password_policy("New password", &new, self.runtime.allow_weak_password)
                .map_err(StorageError::InvalidInput)?;
            new
        } else {
            VaultPassword::read("Password: ", piped, stdin)
                .map_err(StorageError::InvalidInput)?
                .for_vault(
                    &self.files.vault,
                    keyfile.as_ref(),
                    kdf,
                    self.runtime.allow_expensive_kdf,
                    stderr,
                )
        };
        let unlock_key = recovery
            .then(|| shares::read_recovery_key(self.credentials.recovery_stdin, stdin))
            .transpose()?;
        let auth = match unlock_key.as_ref() {
            Some(key) => Auth::RecoveryKey(key),
            None => Auth::Password {
                password: password.as_bytes(),
                keyfile_hash: keyfile.as_ref(),
            },
        };
        let mut opts = VaultUpdateOptions::new(&self.files.vault, auth);
        opts.output_path = self.files.output.as_deref();
        opts.force_overwrite_output = self.files.force;
        opts.split_part_size = split;
        opts.output_password = Some(password.as_bytes());
        opts.output_keyfile_hash = keyfile.as_ref();
        opts.allow_clear_keyfile = self.credentials.clear_keyfile;
        opts.recovery_mode =
            if self.credentials.keep_recovery || self.credentials.keep_recovery_stdin {
                UpdateRecoveryMode::ReuseProvided(shares::read_recovery_key(
                    self.credentials.keep_recovery_stdin,
                    stdin,
                )?)
            } else if self.export.recovery_out.is_some()
                || self.export.recovery_sheet.is_some()
                || self.export.recovery_shares.is_some()
            {
                UpdateRecoveryMode::UseExplicitFresh(generate_recovery_entropy())
            } else {
                UpdateRecoveryMode::GenerateFresh
            };
        opts.add_sources = &self.files.add;
        opts.dest_prefix = self.files.dest_prefix.as_deref();
        opts.remove_selectors = &self.files.remove;
        opts.replace_existing = self.files.replace;
        opts.filter = PathFilterConfig {
            exclude_patterns: self.files.exclude.clone(),
            use_dev_preset: self.files.exclude_dev_junk,
            respect_rpmignore: !self.files.no_rpmignore,
            ..Default::default()
        };
        let filter = opts.filter.clone();
        opts.wipe_added_sources = self.runtime.wipe;
        let threads = usize::from(self.runtime.threads);
        opts.threads = threads;
        opts.allow_expensive_kdf = self.runtime.allow_expensive_kdf.into();
        opts.cancel = Arc::clone(&cancel);
        let reporter = CliProgressReporter::new(self.runtime.progress, tty, "Updating");
        opts.progress = reporter.callback();
        let warnings = std::cell::RefCell::new(&mut *stderr);
        let on_low_space = |low| super::warn_low_space(&mut **warnings.borrow_mut(), Some(low));
        opts.on_low_space = Some(&on_low_space);
        let result = if *kdf == rpm_core::STEALTH_KDF_PARAMS {
            rpm_storage::update_vault_v5(opts)
        } else {
            opts.stealth_kdf = kdf;
            rpm_storage::update_vault_v5_with_stealth_kdf(opts)
        };
        let result = result.inspect_err(|_| reporter.finish(stderr))?;
        let mut recovery_error = None;
        let outputs = if result.split_parts.is_empty() {
            std::slice::from_ref(&result.output_path)
        } else {
            &result.split_parts
        };
        let print_shares = self.export.recovery_shares.is_some() && shares.paths().next().is_none();
        if let Some(phrase) = &result.recovery_phrase {
            let save = || -> Result<(), StorageError> {
                if let Some(hook) = pre_recovery {
                    hook();
                }
                if self.export.recovery_out.is_some()
                    || self.export.recovery_sheet.is_some()
                    || shares.paths().next().is_some()
                {
                    check_targets(outputs)?;
                }
                let mut stream: &mut dyn Write = if self.runtime.json { stderr } else { stdout };
                self.publish(&result, phrase, &shares, &mut stream)?;
                stream.flush()?;
                Ok(())
            };
            if let Err(err) = save() {
                if self.runtime.json
                    || writeln!(
                        stdout,
                        "IMPORTANT - Recovery phrase (save these 24 words):\n  {}",
                        phrase.as_str()
                    )
                    .and_then(|_| stdout.flush())
                    .is_err()
                {
                    let _ = writeln!(stderr, "{}", phrase.as_str());
                }
                let _ = writeln!(stderr,"WARNING: Vault updated, but writing recovery output failed. Save the 24-word recovery phrase now. Skipping --wipe.");
                recovery_error = Some(err);
            }
        }
        reporter.finish(stderr);
        warn_unmatched(stderr, &filter);
        if self.files.output.is_none() && !result.split_parts.is_empty() {
            warn_split_backups(&result.output_path, stderr);
        }
        if result.skipped_entries > 0 {
            let _ = writeln!(
                stderr,
                "Warning: {} added entries skipped (links, special or inaccessible files).",
                result.skipped_entries
            );
        }
        if let Some(err) = recovery_error {
            return Err(err);
        }
        if let Some(hook) = pre_wipe {
            hook();
        }
        let mut wipe_exit = 0;
        if let Some(plan) = &result.wipe_plan {
            if let Err(err) = result.verify_for_wipe(threads, Some(&cancel)) {
                if matches!(
                    err,
                    StorageError::Cancelled | StorageError::Crypto(CryptoError::Cancelled)
                ) {
                    report_wipe_cancelled(stderr, "updated", 0);
                    return Ok(1);
                }
                let _ = writeln!(
                    stderr,
                    "Vault updated. Post-update verification failed, skipping --wipe."
                );
                return Err(err);
            }
            if !rpm_storage::workflow::keyfile_matches(keyfile_path, keyfile.as_ref()) {
                return Err(StorageError::InvalidInput(
                    "vault updated, keyfile changed or inaccessible, skipping --wipe".into(),
                ));
            }
            let report = SecureWiper::new(result.wipe_passes).wipe_packed_plan(plan, Some(&cancel));
            wipe_exit = emit_wipe_result(stderr, report, "updated");
        }
        if self.runtime.json {
            writeln!(
                stdout,
                "{}",
                serde_json::json!({
                    "output_path":result.output_path.to_string_lossy(),"split_parts":result.split_parts.iter().map(|p|p.to_string_lossy()).collect::<Vec<_>>(),
                    "skipped_entries":result.skipped_entries,"vault_id":result.vault_id,"kept_files":result.kept_files,"added_files":result.added_files,
                    "removed_files":result.removed_files,"replaced_files":result.replaced_files,"total_files":result.total_files,
                    "has_recovery":result.has_recovery,"recovery_rotated":result.recovery_rotated,
                    "repaired_rs_bytes_on_read":result.repaired_rs_bytes_on_read,
                })
            )?;
        } else {
            let report: &mut dyn Write = if print_shares { stderr } else { stdout };
            writeln!(
                report,
                "Updated {} ({} kept, {} added, {} replaced, {} removed, {} total)",
                result.output_path.display(),
                result.kept_files,
                result.added_files,
                result.replaced_files,
                result.removed_files,
                result.total_files
            )?;
            if result.recovery_rotated {
                writeln!(
                    report,
                    "Fresh recovery key issued. Use only the new words or shares for this vault."
                )?;
            }
        }
        Ok(wipe_exit)
    }

    fn publish(
        &self,
        result: &VaultUpdateResult,
        phrase: &str,
        shares: &shares::Plan<'_>,
        stream: &mut impl Write,
    ) -> Result<(), StorageError> {
        if let Some(path) = &self.export.recovery_out {
            write_recovery_text_file(path, phrase, self.files.force)?;
        }
        if let Some(path) = &self.export.recovery_sheet {
            let label = result.output_path.file_name().map(|s| s.to_string_lossy());
            let info = RecoverySheetInfo {
                phrase,
                vault_label: label.as_deref(),
                created_at_utc: None,
                has_keyfile: self.credentials.output_keyfile().is_some(),
                language: self.export.recovery_sheet_lang.into(),
            };
            if self.files.force {
                write_recovery_sheet_html(path, &info)?;
            } else {
                write_recovery_sheet_html_new(path, &info)?;
            }
        }
        if let Some((m, n)) = self.export.recovery_shares {
            let generated = rpm_core::split_recovery_entropy(&mnemonic_to_entropy(phrase)?, m, n)?;
            shares.publish(
                &generated,
                self.credentials.output_keyfile().is_some(),
                self.export.recovery_sheet_lang.into(),
                self.files.force,
                stream,
            )?;
        } else if self.export.recovery_out.is_none() && self.export.recovery_sheet.is_none() {
            writeln!(
                stream,
                "IMPORTANT - Recovery phrase (save these 24 words):\n  {phrase}"
            )?;
        }
        Ok(())
    }
}

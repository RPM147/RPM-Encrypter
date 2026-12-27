//! CLI orchestration for streaming updates. Recovery publication precedes any wipe.
use super::*;
use rpm_storage::{
    SyncPlan, SyncSource, UpdateRecoveryMode, VaultUpdateOptions, VaultUpdateResult,
};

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
    rebuild: RebuildArgs,
    #[command(flatten)]
    runtime: RuntimeArgs,
}

#[derive(clap::Args, Debug, Default)]
#[command(group(clap::ArgGroup::new("local").args(["add","sync"])))]
struct FilesArgs {
    vault: PathBuf,
    /// Mirror a local folder, including deletions, using sizes and modification times.
    #[arg(long, value_name="DIR", conflicts_with_all=["add","remove"])]
    sync: Option<PathBuf>,
    /// Folder in the vault (default: local folder name). Use . for the whole vault.
    #[arg(long, requires = "sync", value_name = "PATH")]
    vault_folder: Option<String>,
    /// Show the sync plan without writing anything.
    #[arg(long, requires = "sync", conflicts_with = "yes")]
    dry_run: bool,
    /// Apply the sync plan without prompting.
    #[arg(long, requires = "sync")]
    yes: bool,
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
    /// Exclude globs relative to each added source or the synced folder.
    #[arg(long,num_args=1..,value_name="PATTERN",requires="local")]
    exclude: Vec<String>,
    #[arg(long, requires = "local")]
    exclude_dev_junk: bool,
    #[arg(long, requires = "local")]
    no_rpmignore: bool,
}

#[derive(clap::Args, Debug, Default)]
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
        self.new_keyfile
            .as_deref()
            .or(self.keyfile.as_deref().filter(|_| !self.clear_keyfile))
    }
}

#[derive(clap::Args, Debug)]
pub struct RebuildArgs {
    /// Write another vault. Required for Stealth. Otherwise update in place.
    #[arg(short, long, value_name = "PATH")]
    output: Option<PathBuf>,
    #[arg(long,requires="output",value_name="MiB",value_parser=clap::value_parser!(u64).range(1..=MAX_CONTAINER_MIB))]
    split_mb: Option<u64>,
    /// Allow replacing an explicit single non-Stealth output or recovery documents.
    #[arg(long)]
    force: bool,
    #[arg(long,default_value_t=0,value_parser=clap::value_parser!(u16).range(0..=MAX_PIPELINE_THREADS_I64))]
    threads: u16,
    #[arg(long,value_enum,default_value_t=ProgressMode::Auto)]
    progress: ProgressMode,
    /// Emit a JSON summary. Unsaved fresh words or shares go to stderr.
    #[arg(long)]
    json: bool,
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
}

impl UpdateArgs {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn full(
        vault: PathBuf,
        keyfile: Option<PathBuf>,
        new_keyfile: Option<PathBuf>,
        clear_keyfile: bool,
        password_stdin: bool,
        allow_expensive_kdf: bool,
        allow_weak_password: bool,
        rebuild: RebuildArgs,
    ) -> Self {
        Self {
            files: FilesArgs {
                vault,
                ..Default::default()
            },
            credentials: CredentialsArgs {
                keyfile,
                new_keyfile,
                clear_keyfile,
                password_stdin,
                ..Default::default()
            },
            runtime: RuntimeArgs {
                allow_expensive_kdf,
                allow_weak_password,
                wipe: false,
            },
            rebuild,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run(
        mut self,
        stdin: &mut impl BufRead,
        stdout: &mut impl Write,
        stderr: &mut impl Write,
        kdf_override: Option<KdfParams>,
        full: bool,
        tty: bool,
        pre_recovery: Option<impl FnOnce()>,
        pre_wipe: Option<impl FnOnce()>,
        cancel: Arc<AtomicBool>,
    ) -> Result<i32, StorageError> {
        let kdf = &kdf_override.unwrap_or(rpm_core::STEALTH_KDF_PARAMS);
        let sync = self.files.sync.as_deref().map(|folder| SyncSource {
            folder,
            vault_folder: self.files.vault_folder.as_deref(),
        });
        let ask = sync.is_some() && !self.files.yes && !self.files.dry_run;
        if ask
            && (self.credentials.password_stdin
                || self.credentials.recovery_stdin
                || self.credentials.keep_recovery_stdin)
        {
            return Err(StorageError::InvalidInput(
                "--sync with secrets from stdin needs --yes or --dry-run".into(),
            ));
        }
        let split = self.rebuild.split_mb.map(|n| n * MIB);
        if self.rebuild.output.is_none() {
            self.files.vault = rpm_storage::replacement_path(&self.files.vault)?;
        }
        let set = if full || sync.is_some() {
            rpm_storage::repack::validate_rebuild_paths(
                &self.files.vault,
                self.rebuild.output.as_deref(),
                split,
                self.rebuild.force,
            )?
        } else {
            rpm_storage::repack::validate_update_paths(
                &self.files.vault,
                self.rebuild.output.as_deref(),
                split,
                self.rebuild.force,
                &self.files.add,
                &self.files.remove,
                self.files.dest_prefix.as_deref(),
            )?
        };
        let source = set
            .as_ref()
            .map_or(self.files.vault.as_path(), |s| s.base.as_path());
        let out = self.rebuild.output.as_deref().unwrap_or(source);
        let split_output = split.is_some() || (self.rebuild.output.is_none() && set.is_some());
        let keyfile_path = self.credentials.output_keyfile();
        for key in keyfile_path.into_iter().chain(
            self.credentials
                .keyfile
                .as_deref()
                .filter(|p| Some(*p) != keyfile_path),
        ) {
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
            self.rebuild.recovery_shares.map_or(0, |(_, n)| n),
            self.rebuild.recovery_shares_dir.as_deref(),
            self.rebuild.recovery_shares_sheets_dir.as_deref(),
        );
        let protected: Vec<_> = self
            .files
            .add
            .iter()
            .map(PathBuf::as_path)
            .chain(self.files.sync.as_deref())
            .chain(self.credentials.keyfile.as_deref())
            .chain(keyfile_path)
            .collect();
        let check_targets = |actual: &[PathBuf]| {
            let targets = || {
                self.rebuild
                    .recovery_out
                    .iter()
                    .chain(&self.rebuild.recovery_sheet)
                    .chain(shares.paths())
                    .map(PathBuf::as_path)
            };
            rpm_storage::check_share_targets(targets(), out, split_output, &protected, actual)?;
            if self.rebuild.output.is_some() {
                rpm_storage::check_share_targets(targets(), source, set.is_some(), &[], &[])?;
            }
            Ok::<_, StorageError>(())
        };
        let prepare = || -> Result<(), StorageError> {
            check_targets(&[])?;
            for (flag, target) in [
                ("--recovery-out", &self.rebuild.recovery_out),
                ("--recovery-sheet", &self.rebuild.recovery_sheet),
            ] {
                if let Some(path) = target {
                    validate_recovery_target(flag, path, self.rebuild.force)
                        .map_err(StorageError::InvalidInput)?;
                }
            }
            shares
                .prepare(self.rebuild.force)
                .map_err(StorageError::InvalidInput)?;

            Ok(())
        };
        if sync.is_none() {
            prepare()?;
        }
        let old_keyfile = load_keyfile(self.credentials.keyfile.as_deref())
            .map_err(StorageError::InvalidInput)?;
        let keyfile = if keyfile_path == self.credentials.keyfile.as_deref() {
            old_keyfile.clone()
        } else {
            load_keyfile(keyfile_path).map_err(StorageError::InvalidInput)?
        };
        let recovery = self.credentials.recovery || self.credentials.recovery_stdin;
        let piped = self.credentials.password_stdin;
        let password = if recovery && self.files.dry_run && !piped {
            Zeroizing::new(String::new())
        } else if recovery {
            let new = read_secret_line("New password: ", piped, true, stdin)
                .map_err(StorageError::InvalidInput)?;
            if !self.files.dry_run {
                check_weak_password_policy("New password", &new, self.runtime.allow_weak_password)
                    .map_err(StorageError::InvalidInput)?;
            }
            new
        } else {
            VaultPassword::read(
                if full {
                    "Current password: "
                } else {
                    "Password: "
                },
                piped,
                stdin,
            )
            .map_err(StorageError::InvalidInput)?
            .for_vault(
                &self.files.vault,
                old_keyfile.as_ref(),
                kdf,
                self.runtime.allow_expensive_kdf,
                stderr,
            )
        };
        let new_password = if full {
            let new = read_secret_line("New password: ", piped, true, stdin)
                .map_err(StorageError::InvalidInput)?;
            check_weak_password_policy("New password", &new, self.runtime.allow_weak_password)
                .map_err(StorageError::InvalidInput)?;
            Some(new)
        } else {
            None
        };
        let unlock_key = recovery
            .then(|| shares::read_recovery_key(self.credentials.recovery_stdin, stdin))
            .transpose()?;
        let auth = match unlock_key.as_ref() {
            Some(key) => Auth::RecoveryKey(key),
            None => Auth::Password {
                password: password.as_bytes(),
                keyfile_hash: old_keyfile.as_ref(),
            },
        };
        let mut opts = VaultUpdateOptions::new(&self.files.vault, auth);
        opts.output_path = self.rebuild.output.as_deref();
        opts.force_overwrite_output = self.rebuild.force;
        opts.split_part_size = split;
        opts.reencrypt = full;
        if full {
            opts.new_kdf = kdf_override;
        }
        opts.sync = sync;
        opts.output_password = Some(new_password.as_ref().unwrap_or(&password).as_bytes());
        opts.output_keyfile_hash = keyfile.as_ref();
        opts.allow_clear_keyfile = self.credentials.clear_keyfile;
        opts.recovery_mode = if self.files.dry_run {
            UpdateRecoveryMode::GenerateFresh
        } else if self.credentials.keep_recovery || self.credentials.keep_recovery_stdin {
            UpdateRecoveryMode::ReuseProvided(shares::read_recovery_key(
                self.credentials.keep_recovery_stdin,
                stdin,
            )?)
        } else if self.rebuild.recovery_out.is_some()
            || self.rebuild.recovery_sheet.is_some()
            || self.rebuild.recovery_shares.is_some()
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
        let threads = usize::from(self.rebuild.threads);
        opts.threads = threads;
        opts.allow_expensive_kdf = self.runtime.allow_expensive_kdf.into();
        opts.cancel = Arc::clone(&cancel);
        opts.stealth_kdf = kdf;
        let print_shares =
            self.rebuild.recovery_shares.is_some() && shares.paths().next().is_none();
        if self.files.dry_run {
            let plan = if *kdf == rpm_core::STEALTH_KDF_PARAMS {
                rpm_storage::preview_sync(&opts)?
            } else {
                rpm_storage::preview_sync_with_stealth_kdf(&opts)?
            };
            if self.rebuild.json {
                let mut json = plan_json(&plan);
                json["dry_run"] = true.into();
                writeln!(stdout, "{json}")?;
            } else {
                let report: &mut dyn Write = if print_shares { stderr } else { stdout };
                print_plan(report, &plan)?;
                writeln!(report, "Dry run, vault not changed.")?;
            }
            if plan.needs_output {
                writeln!(stderr, "Writing a Stealth vault requires --output. / Stealth kasa yazmak için --output gerekli.")?;
            }
            warn_unmatched(stderr, &filter);
            return Ok(0);
        }
        let reporter = CliProgressReporter::new(
            self.rebuild.progress,
            tty,
            if full { "Re-encrypting" } else { "Updating" },
        );
        opts.progress = reporter.callback();
        let warnings = std::cell::RefCell::new(&mut *stderr);
        let on_low_space = |low| super::warn_low_space(&mut **warnings.borrow_mut(), Some(low));
        opts.on_low_space = Some(&on_low_space);
        let io = RefCell::new((&mut *stdin, &mut *stdout));
        let failure = RefCell::new(None);
        let declined = std::cell::Cell::new(false);
        let confirm = |plan: &SyncPlan| {
            let run = || -> Result<bool, StorageError> {
                let mut err = warnings.borrow_mut();
                let (input, output) = &mut *io.borrow_mut();
                if !self.rebuild.json {
                    print_plan(if print_shares { &mut **err } else { *output }, plan)?;
                } else if ask && !plan.is_empty() {
                    print_plan(&mut **err, plan)?;
                }
                if !plan.is_empty() {
                    if ask && !approve(input, &mut **err)? {
                        declined.set(true);
                        return Ok(false);
                    }
                    prepare()?;
                }
                Ok(true)
            };
            match run() {
                Ok(ok) => ok,
                Err(e) => {
                    *failure.borrow_mut() = Some(e);
                    false
                }
            }
        };
        opts.on_sync_plan = Some(&confirm);
        let result = if *kdf == rpm_core::STEALTH_KDF_PARAMS {
            rpm_storage::update_vault_v5(opts)
        } else {
            rpm_storage::update_vault_v5_with_stealth_kdf(opts)
        };
        if declined.get() {
            return Ok(1);
        }
        if let Some(err) = failure.into_inner() {
            return Err(err);
        }
        let result = result.inspect_err(|_| reporter.finish(stderr))?;
        let mut recovery_error = None;
        let outputs = if result.split_parts.is_empty() {
            std::slice::from_ref(&result.output_path)
        } else {
            &result.split_parts
        };
        if let Some(phrase) = &result.recovery_phrase {
            let save = || -> Result<(), StorageError> {
                if let Some(hook) = pre_recovery {
                    hook();
                }
                if self.rebuild.recovery_out.is_some()
                    || self.rebuild.recovery_sheet.is_some()
                    || shares.paths().next().is_some()
                {
                    check_targets(outputs)?;
                }
                let mut stream: &mut dyn Write = if self.rebuild.json { stderr } else { stdout };
                self.publish(&result, phrase, &shares, &mut stream)?;
                stream.flush()?;
                Ok(())
            };
            if let Err(err) = save() {
                if self.rebuild.json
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
        if result.written && self.rebuild.output.is_none() && !result.split_parts.is_empty() {
            warn_split_backups(&result.output_path, stderr);
        }
        if result.written {
            super::warn_large_contents(stderr, result.content_bytes);
        }
        if full {
            let _ = writeln!(
                stderr,
                "Note: copies of the vault made earlier still open with the old password or words. Delete them."
            );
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
        if self.rebuild.json {
            let mut json = serde_json::json!({
                "written":result.written,
                "output_path":result.output_path.to_string_lossy(),"split_parts":result.split_parts.iter().map(|p|p.to_string_lossy()).collect::<Vec<_>>(),
                "skipped_entries":result.skipped_entries,"vault_id":result.vault_id,"kept_files":result.kept_files,"added_files":result.added_files,
                "removed_files":result.removed_files,"replaced_files":result.replaced_files,"total_files":result.total_files,
                "has_recovery":result.has_recovery,"recovery_rotated":result.recovery_rotated,
                "repaired_rs_bytes_on_read":result.repaired_rs_bytes_on_read,
            });
            if let Some(plan) = &result.sync {
                json["sync"] = plan_json(plan);
            }
            writeln!(stdout, "{json}")?;
        } else {
            let report: &mut dyn Write = if print_shares { stderr } else { stdout };
            if !result.written {
                writeln!(
                    report,
                    "Already up to date: {}",
                    result.output_path.display()
                )?;
            } else if full {
                writeln!(
                    report,
                    "Re-encrypted with a new key: {}",
                    result.output_path.display()
                )?;
            } else {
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
            }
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
        if let Some(path) = &self.rebuild.recovery_out {
            write_recovery_text_file(path, phrase, self.rebuild.force)?;
        }
        if let Some(path) = &self.rebuild.recovery_sheet {
            let label = result.output_path.file_name().map(|s| s.to_string_lossy());
            let info = RecoverySheetInfo {
                phrase,
                vault_label: label.as_deref(),
                created_at_utc: None,
                has_keyfile: self.credentials.output_keyfile().is_some(),
                language: self.rebuild.recovery_sheet_lang.into(),
            };
            if self.rebuild.force {
                write_recovery_sheet_html(path, &info)?;
            } else {
                write_recovery_sheet_html_new(path, &info)?;
            }
        }
        if let Some((m, n)) = self.rebuild.recovery_shares {
            let generated = rpm_core::split_recovery_entropy(&mnemonic_to_entropy(phrase)?, m, n)?;
            shares.publish(
                &generated,
                self.credentials.output_keyfile().is_some(),
                self.rebuild.recovery_sheet_lang.into(),
                self.rebuild.force,
                stream,
            )?;
        } else if self.rebuild.recovery_out.is_none() && self.rebuild.recovery_sheet.is_none() {
            writeln!(
                stream,
                "IMPORTANT - Recovery phrase (save these 24 words):\n  {phrase}"
            )?;
        }
        Ok(())
    }
}

fn plan_json(plan: &SyncPlan) -> serde_json::Value {
    fn paths(entries: &[rpm_core::FileManifestEntry]) -> Vec<&str> {
        entries.iter().map(|e| e.path.as_str()).collect()
    }
    serde_json::json!({
        "vault_folder":plan.vault_folder, "added":paths(&plan.added),
        "changed":paths(&plan.changed), "removed":paths(&plan.removed),
        "unchanged":plan.unchanged, "kept":plan.kept, "skipped":plan.skipped
    })
}

fn print_plan(out: &mut dyn Write, plan: &SyncPlan) -> std::io::Result<()> {
    for (mark, entries) in [
        ('+', &plan.added),
        ('~', &plan.changed),
        ('-', &plan.removed),
    ] {
        for entry in entries {
            writeln!(out, "{mark} {}", entry.path.escape_debug())?;
        }
    }
    writeln!(
        out,
        "{} to add, {} to replace, {} to remove, {} unchanged, {} kept (excluded or skipped here)",
        plan.added.len(),
        plan.changed.len(),
        plan.removed.len(),
        plan.unchanged,
        plan.kept
    )?;
    out.flush()
}

fn approve(stdin: &mut impl BufRead, stderr: &mut impl Write) -> std::io::Result<bool> {
    write!(stderr, "Apply these changes? [y/N]: ")?;
    stderr.flush()?;
    let mut answer = Vec::new();
    stdin.read_until(b'\n', &mut answer)?;
    let answer = answer.trim_ascii();
    let yes = answer.eq_ignore_ascii_case(b"y") || answer.eq_ignore_ascii_case(b"yes");
    if !yes {
        writeln!(stderr, "Vault not changed.")?;
    }
    Ok(yes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_defaults_to_no_and_consumes_only_one_line() {
        for (line, expected) in [
            ("", false),
            ("\n", false),
            ("no\n", false),
            ("yes!\n", false),
            ("Y\n", true),
            ("YeS\nno\n", true),
        ] {
            let mut err = vec![];
            let mut input = line.as_bytes();
            assert_eq!(approve(&mut input, &mut err).unwrap(), expected);
            assert!(err.starts_with(b"Apply these changes? [y/N]: "));
            assert_eq!(err.ends_with(b"Vault not changed.\n"), !expected);
            if line.contains("no\n") && expected {
                assert_eq!(input, b"no\n");
            }
        }
    }

    #[test]
    fn plan_escapes_terminal_controls() {
        let plan = SyncPlan {
            needs_output: false,
            vault_folder: ".".into(),
            added: vec![rpm_core::FileManifestEntry {
                path: "a\n\t\u{1b}[2J".into(),
                size: 0,
                modified_unix: 0,
            }],
            changed: vec![],
            removed: vec![],
            unchanged: 0,
            kept: 0,
            skipped: 0,
        };
        let mut out = vec![];
        print_plan(&mut out, &plan).unwrap();
        let s = String::from_utf8(out).unwrap();
        assert_eq!(s.lines().count(), 2);
        assert!(!s.contains(['\t', '\u{1b}']));
    }
}

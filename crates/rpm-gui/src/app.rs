//! Main `eframe::App`: worker updates, shortcuts, OS drag-and-drop and the page of the current tab.
//! The parts around the page are in [`shell`].

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use eframe::egui;
use rpm_storage::config::AppLanguage;
use rpm_storage::GuiLaunchIntent;

use crate::clipboard::ClearClipboardOutcome;
use crate::state::{
    AppState, ExpensiveKdfRetry, LastCompletedAction, Section, SessionClearReason, Tab,
    WorkerUpdate,
};
use crate::{tabs, theme, worker};

mod shell;
#[cfg(test)]
mod update_tests;

pub struct RpmApp {
    pub state: AppState,
    pub(crate) tx: mpsc::Sender<WorkerUpdate>,
    rx: mpsc::Receiver<WorkerUpdate>,
    pub(crate) cancel: Arc<AtomicBool>,
    /// The window was closed while a worker still had files to clean up.
    closing: bool,
    theme_initialized: bool,
    logic_ran_this_frame: bool,
    shell: shell::Shell,
    #[cfg(test)]
    last_sidebar_width: f32,
    #[cfg(test)]
    last_central_width: f32,
    #[cfg(test)]
    last_content_width: f32,
    #[cfg(test)]
    last_status_bar_width: f32,
    #[cfg(test)]
    pub(crate) last_status_bar_height: f32,
}

impl RpmApp {
    pub fn new(intent: GuiLaunchIntent) -> Self {
        let (tx, rx) = mpsc::channel();
        let mut state = AppState::default();
        state.apply_launch_intent(intent);
        Self {
            state,
            tx,
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
            closing: false,
            theme_initialized: false,
            logic_ran_this_frame: false,
            shell: Default::default(),
            #[cfg(test)]
            last_sidebar_width: 0.0,
            #[cfg(test)]
            last_central_width: 0.0,
            #[cfg(test)]
            last_content_width: 0.0,
            #[cfg(test)]
            last_status_bar_width: 0.0,
            #[cfg(test)]
            last_status_bar_height: 0.0,
        }
    }

    pub fn clear_sensitive_session(&mut self, reason: SessionClearReason) {
        self.cancel.store(true, Ordering::Relaxed);
        self.state.clear_sensitive_session(reason);
        self.shell.forget_session();
    }

    pub fn request_cancel(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        self.state.cancel_active_job();
        if self.state.active_queue_job.is_some() || !self.state.job_queue.is_empty() {
            self.state.queue_paused = true;
        }
        let msg = self.state.strings().status_cancelling;
        self.state.set_status(msg, false);
    }

    fn select_tab_synced(&mut self, tab: Tab) {
        let had_pending = tab != Tab::Inspect && self.state.inspect.preview_pending.is_some();
        self.state.select_tab(tab);
        if had_pending {
            self.cancel.store(false, Ordering::Relaxed);
        }
    }

    /// Show the result of a check on the Inspect page. The vault can be another one than the
    /// chosen one, because checks also run from the queue.
    fn show_check_result(&mut self, vault: PathBuf, text: String) {
        if self.state.inspect.vault_path.trim().is_empty() {
            self.state.set_inspect_vault(&vault);
        }
        self.state.inspect.set_results(vault, text, true);
        self.state.inspect.scroll_to_results = true;
    }

    fn is_active_job_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed) || self.state.is_active_job_cancelled()
    }

    fn finish_committed_job(&mut self) -> bool {
        let was_queued = self.state.active_queue_job.take().is_some();
        self.state.active_queue_job_kind = None;
        if self.is_active_job_cancelled() && (was_queued || !self.state.job_queue.is_empty()) {
            self.state.queue_paused = true;
        }
        self.state.finish_active_job();
        self.cancel.store(false, Ordering::Relaxed);
        if was_queued {
            self.state.queue_completed += 1;
        }
        was_queued
    }

    fn finish_cancelled_done(&mut self, was_queued: bool) {
        self.state.finish_active_job();
        self.state.progress = 0.0;
        self.cancel.store(false, Ordering::Relaxed);
        if was_queued {
            self.state.queue_paused = true;
            self.state.queue_failed += 1;
        }
        let msg = self.state.strings().status_cancelled;
        self.state.set_status(msg, false);
    }

    pub fn drain_updates(&mut self, ctx: &egui::Context) {
        let mut completed_transfer = false;
        while let Ok(raw_msg) = self.rx.try_recv() {
            let msg = match raw_msg {
                WorkerUpdate::Scoped {
                    epoch,
                    job_id,
                    update,
                } => {
                    if epoch != self.state.session_epoch() {
                        continue;
                    }
                    let inner = *update;
                    if !matches!(inner, WorkerUpdate::SourceScanDone { .. })
                        && (job_id == 0 || job_id != self.state.active_job_id())
                    {
                        continue;
                    }
                    inner
                }
                other => other,
            };
            let fresh_words_failed = matches!(msg, WorkerUpdate::FreshWordsError(_));
            match msg {
                WorkerUpdate::Scoped { .. } => unreachable!("unwrapped above"),
                WorkerUpdate::SourceScanDone { gen, outer, hidden } => {
                    if gen == self.state.encrypt.preflight_scan_gen {
                        self.state.encrypt.preflight_outer = outer;
                        self.state.encrypt.preflight_hidden = hidden;
                        self.state.encrypt.preflight_scanning = false;
                        self.state.encrypt.preflight_scan_cancel = None;
                    }
                }
                WorkerUpdate::PreviewDone {
                    gen,
                    path,
                    bytes,
                    status,
                } => {
                    if let Some((g, c)) = self.state.inspect.preview_pending.as_ref() {
                        if *g == gen {
                            let cancelled =
                                c.load(Ordering::Relaxed) || self.is_active_job_cancelled();
                            self.state.inspect.preview_pending = None;
                            self.state.finish_active_job();
                            self.cancel.store(false, Ordering::Relaxed);
                            if cancelled {
                                self.state.progress = 0.0;
                                let msg = self.state.strings().preview_cancelled;
                                self.state.set_status(msg, false);
                            } else {
                                self.state.inspect.preview =
                                    Some(crate::preview::PreviewState::new(ctx, path, bytes));
                                self.state.set_status(status, false);
                            }
                        }
                    }
                }
                WorkerUpdate::PreviewError {
                    gen,
                    message,
                    cancelled,
                } => {
                    if self
                        .state
                        .inspect
                        .preview_pending
                        .as_ref()
                        .is_some_and(|(g, _)| *g == gen)
                    {
                        self.state.inspect.preview_pending = None;
                        self.state.finish_active_job();
                        self.state.progress = 0.0;
                        self.cancel.store(false, Ordering::Relaxed);
                        self.state.set_status(message.clone(), !cancelled);
                        if !cancelled {
                            self.state.push_log(format!("ERROR: {message}"));
                        }
                    }
                }
                WorkerUpdate::Progress(snap) => {
                    if self.state.busy && !self.is_active_job_cancelled() {
                        self.state.progress = snap.fraction;
                        self.state.transfer = Some(snap);
                    }
                }
                WorkerUpdate::Log(line) => self.state.push_log(line),
                WorkerUpdate::Notice(line) => {
                    if self.state.busy && !self.is_active_job_cancelled() {
                        self.state.set_status(line.clone(), false);
                    }
                    self.state.push_log(line);
                }
                WorkerUpdate::SyncPreview(prompt) => {
                    let cancelled = self.is_active_job_cancelled();
                    self.state.finish_active_job();
                    self.cancel.store(false, Ordering::Relaxed);
                    let s = self.state.strings();
                    let status = if cancelled {
                        s.status_cancelled
                    } else if prompt.is_none() {
                        s.sync_up_to_date
                    } else {
                        self.state.update.sync_prompt = prompt;
                        s.sync_title
                    };
                    self.state.set_status(status, false);
                }
                WorkerUpdate::UpdateDone {
                    sync,
                    summary,
                    status,
                    last_action,
                    warning,
                    in_place,
                    ..
                } => {
                    let was_cancelled = self.is_active_job_cancelled();
                    self.state.finish_active_job();
                    if !was_cancelled {
                        self.state.progress = 1.0;
                        completed_transfer = true;
                    }
                    self.cancel.store(false, Ordering::Relaxed);
                    if let Some(source) = in_place {
                        // The selected part may no longer exist after a split set shrinks.
                        let same_vault = |path: &Path| {
                            rpm_storage::path_dedup_key(&source)
                                == rpm_storage::path_dedup_key(path)
                                || rpm_storage::parse_split_part_path(&source)
                                    .zip(rpm_storage::parse_split_part_path(path))
                                    .is_some_and(|((a, _), (b, _))| {
                                        rpm_storage::path_dedup_key(&a)
                                            == rpm_storage::path_dedup_key(&b)
                                    })
                        };
                        let inspect = &mut self.state.inspect;
                        if same_vault(&inspect.vault()) {
                            inspect.reset_manifest();
                            inspect.clear_results();
                            inspect.vault_path = last_action.reveal_path.display().to_string();
                        }
                    }
                    if last_action.tab == Tab::Inspect {
                        zeroize::Zeroize::zeroize(&mut self.state.update.last_summary);
                        self.state.update.last_summary = summary;
                        if !sync {
                            self.state.update.add_sources.clear();
                            self.state.update.wipe_added_sources = false;
                            self.state.update.replace_existing = false;
                            zeroize::Zeroize::zeroize(&mut self.state.update.remove_paths_text);
                        }
                    }
                    self.state.last_action = Some(last_action);
                    self.state.set_status(status, warning);
                }
                WorkerUpdate::EncryptDone {
                    status,
                    output_path,
                    warning,
                    keep_sources,
                } => {
                    let was_queued = self.finish_committed_job();
                    self.state.progress = 1.0;
                    if !was_queued {
                        // Sources that were added during the job are not in the vault. After an
                        // unfinished wipe, keep what is still on disk for a retry.
                        let e = &mut self.state.encrypt;
                        let job = e.launched.take();
                        let job = job.as_ref();
                        let lists = [
                            (&mut e.sources, job.map(|j| &j.sources)),
                            (&mut e.hidden_sources, job.map(|j| &j.hidden_sources)),
                        ];
                        for (list, packed) in lists {
                            list.retain(|p| {
                                packed.is_some_and(|packed| !packed.contains(p))
                                    || (keep_sources && p.exists())
                            });
                        }
                    }
                    self.state.last_action = Some(LastCompletedAction {
                        tab: Tab::Encrypt,
                        summary: status.clone(),
                        reveal_path: output_path.clone(),
                        verify_vault: Some(output_path),
                    });
                    self.state.set_status(status, warning);
                    completed_transfer = true;
                }
                WorkerUpdate::DecryptDone {
                    status,
                    output_path,
                } => {
                    self.finish_committed_job();
                    self.state.progress = 1.0;
                    if let Some(reveal_path) = output_path {
                        self.state.last_action = Some(LastCompletedAction {
                            tab: Tab::Decrypt,
                            summary: status.clone(),
                            reveal_path,
                            verify_vault: None,
                        });
                    }
                    self.state.set_status(status, false);
                    completed_transfer = true;
                }
                WorkerUpdate::InspectDone {
                    text,
                    status,
                    manifest,
                    vault_path,
                } => {
                    let was_queued = self.state.active_queue_job.take().is_some();
                    self.state.active_queue_job_kind = None;
                    if self.is_active_job_cancelled() {
                        self.finish_cancelled_done(was_queued);
                        continue;
                    }
                    self.state.finish_active_job();
                    self.cancel.store(false, Ordering::Relaxed);
                    if was_queued {
                        self.state.queue_completed += 1;
                    }
                    if vault_path != std::path::Path::new(self.state.inspect.vault_path.trim()) {
                        let msg = self.state.strings().status_ready;
                        self.state.set_status(msg, false);
                        continue;
                    }
                    let inspect = &mut self.state.inspect;
                    // The list of files says more, so the details stay closed.
                    let show = manifest.is_empty();
                    inspect.set_results(vault_path.clone(), text, show);
                    inspect.set_manifest(vault_path, manifest);
                    self.state.set_status(status, false);
                    completed_transfer = true;
                }
                WorkerUpdate::RepairDone { text, vault_path } => {
                    self.finish_committed_job();
                    self.state.inspect.reset_manifest();
                    // The listed health and journals describe the files before this change.
                    self.state.audit.report = None;
                    self.state.audit.status = None;
                    self.show_check_result(vault_path.clone(), text.clone());
                    self.state.last_action = Some(LastCompletedAction {
                        tab: Tab::Inspect,
                        summary: text.clone(),
                        reveal_path: vault_path.clone(),
                        verify_vault: Some(vault_path),
                    });
                    self.state.set_status(text, false);
                    completed_transfer = true;
                }
                WorkerUpdate::IntegrityDone {
                    text,
                    ok,
                    sha256_only,
                    vault_path,
                } => {
                    let was_queued = self.state.active_queue_job.take().is_some();
                    self.state.active_queue_job_kind = None;
                    if self.is_active_job_cancelled() {
                        self.finish_cancelled_done(was_queued);
                        continue;
                    }
                    self.state.finish_active_job();
                    self.cancel.store(false, Ordering::Relaxed);
                    self.show_check_result(vault_path, text);
                    if was_queued {
                        if !sha256_only && !ok {
                            self.state.queue_failed += 1;
                        } else {
                            self.state.queue_completed += 1;
                        }
                    }
                    let label = match (sha256_only, self.state.config.language, ok) {
                        (true, ..) => self.state.strings().digest_computed,
                        (false, AppLanguage::Tr, true) => {
                            "Yapısal kontrol başarılı (parolasız — AEAD doğrulanmadı)"
                        }
                        (false, AppLanguage::Tr, false) => "Yapısal bütünlük kontrolü başarısız",
                        (false, AppLanguage::En, true) => {
                            "Structural check passed (passwordless — AEAD not authenticated)"
                        }
                        (false, AppLanguage::En, false) => "Structural integrity check failed",
                    };
                    self.state.set_status(label, !sha256_only && !ok);
                    completed_transfer = true;
                }
                WorkerUpdate::AuditDone(report) => {
                    let cancelled = self.is_active_job_cancelled();
                    if cancelled && report.repaired_count == 0 {
                        let was_queued = self.state.active_queue_job.take().is_some();
                        self.state.active_queue_job_kind = None;
                        self.finish_cancelled_done(was_queued);
                        continue;
                    }
                    self.finish_committed_job();
                    let skipped_only = report.scanned_count == 0 && report.skipped_symlinks > 0;
                    let issues = report.has_issues() || skipped_only;
                    let s = self.state.strings();
                    let label = if cancelled {
                        s.audit_stopped_after_repair
                    } else if skipped_only {
                        s.audit_skipped_only
                    } else if issues {
                        s.audit_issues
                    } else {
                        s.audit_done
                    };
                    self.state.audit.status = Some(label.to_owned());
                    self.state.audit.status_is_error = issues;
                    self.state.audit.report = Some(report);
                    self.state.set_status(label, issues);
                    completed_transfer = true;
                }
                WorkerUpdate::KdfBenchmarkDone { result } => {
                    if !self.state.kdf_benchmark.running {
                        continue;
                    }
                    if self.is_active_job_cancelled() {
                        self.finish_cancelled_done(false);
                        continue;
                    }
                    self.state.finish_active_job();
                    match result {
                        Ok(value) => {
                            self.state.kdf_benchmark.result = Some(value);
                            self.state.set_status(self.state.strings().kdf_done, false);
                        }
                        Err(err) => self.state.set_status(
                            format!("{}: {err}", self.state.strings().err_invalid_kdf),
                            true,
                        ),
                    }
                }
                WorkerUpdate::DiffDone {
                    text,
                    status,
                    export,
                } => {
                    let was_queued = self.state.active_queue_job.take().is_some();
                    self.state.active_queue_job_kind = None;
                    if self.is_active_job_cancelled() {
                        self.finish_cancelled_done(was_queued);
                        continue;
                    }
                    self.state.finish_active_job();
                    self.cancel.store(false, Ordering::Relaxed);
                    self.state.diff.clear();
                    self.state.diff.last_diff = Some(export);
                    self.state.diff.results = text;
                    if was_queued {
                        self.state.queue_completed += 1;
                    }
                    self.state.set_status(status, false);
                    completed_transfer = true;
                }
                WorkerUpdate::RekeyDone { status, vault_path } => {
                    self.finish_committed_job();
                    self.state.last_action = Some(LastCompletedAction {
                        tab: Tab::Rekey,
                        summary: status.clone(),
                        reveal_path: vault_path.clone(),
                        verify_vault: Some(vault_path),
                    });
                    self.state.set_status(status, false);
                    completed_transfer = true;
                }
                WorkerUpdate::SplitDone { status, first_part } => {
                    self.finish_committed_job();
                    self.state.progress = 1.0;
                    self.state.last_action = Some(LastCompletedAction {
                        tab: Tab::Inspect,
                        summary: status.clone(),
                        reveal_path: first_part.clone(),
                        verify_vault: Some(first_part),
                    });
                    self.state.set_status(status, false);
                    completed_transfer = true;
                }
                WorkerUpdate::JoinDone {
                    status,
                    output_path,
                } => {
                    self.finish_committed_job();
                    self.state.progress = 1.0;
                    self.state.last_action = Some(LastCompletedAction {
                        tab: Tab::Inspect,
                        summary: status.clone(),
                        reveal_path: output_path.clone(),
                        verify_vault: Some(output_path),
                    });
                    self.state.set_status(status, false);
                    completed_transfer = true;
                }
                WorkerUpdate::ExpensiveKdfRequired(prompt) => {
                    // A late request for consent must not revive a cancelled preview.
                    if matches!(prompt.retry, ExpensiveKdfRetry::Update(_))
                        && self.is_active_job_cancelled()
                    {
                        self.finish_cancelled_done(false);
                        if prompt.retry.fresh_words() {
                            self.state
                                .set_status(self.state.strings().cancelled(true), false);
                        }
                        continue;
                    }
                    let was_queued = self.state.active_queue_job.take().is_some();
                    self.state.active_queue_job_kind = None;
                    self.state.inspect.preview_pending = None;
                    self.state.finish_active_job();
                    self.state.progress = 0.0;
                    self.cancel.store(false, Ordering::Relaxed);
                    if was_queued {
                        self.state.queue_paused = true;
                    }
                    self.state.expensive_kdf_prompt = Some(prompt);
                    let msg = self.state.strings().status_expensive_kdf_prompt;
                    self.state.set_status(msg, true);
                }
                WorkerUpdate::BatchDecryptCancelled { completed, total } => {
                    let was_queued = self.state.active_queue_job.take().is_some();
                    self.state.active_queue_job_kind = None;
                    self.finish_cancelled_done(was_queued);
                    let cancelled = self.state.strings().status_cancelled;
                    let status = match self.state.config.language {
                        AppLanguage::Tr => {
                            format!("{cancelled}. {completed}/{total} kasa çözüldü.")
                        }
                        AppLanguage::En => {
                            format!("{cancelled}. Decrypted {completed}/{total} vault(s).")
                        }
                    };
                    self.state.set_status(status, false);
                }
                WorkerUpdate::Error(err) | WorkerUpdate::FreshWordsError(err) => {
                    let was_queued = self.state.active_queue_job.take().is_some();
                    self.state.active_queue_job_kind = None;
                    let was_cancelled = self.is_active_job_cancelled();
                    self.state.finish_active_job();
                    self.state.progress = 0.0;
                    self.cancel.store(false, Ordering::Relaxed);
                    if was_queued {
                        self.state.queue_failed += 1;
                        if was_cancelled {
                            self.state.queue_paused = true;
                        }
                    }
                    if was_cancelled {
                        let s = self.state.strings();
                        let msg = if err == s.repair_cancelled {
                            err
                        } else {
                            s.cancelled(fresh_words_failed)
                        };
                        self.state.set_status(msg, false);
                    } else {
                        self.state.set_status(err.clone(), true);
                        self.state.push_log(format!("ERROR: {err}"));
                        completed_transfer = true;
                    }
                }
            }
        }

        if completed_transfer
            && self.state.config.notify_on_complete
            && (self.state.job_queue.is_empty() || self.state.queue_paused)
            && !ctx.input(|i| i.viewport().focused.unwrap_or(true))
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
        }
    }

    pub fn maybe_start_next_queued_job(&mut self, ctx: &egui::Context) -> bool {
        if self.closing
            || self.state.busy
            || self.state.queue_paused
            || self.state.update.confirming()
            || self.state.expensive_kdf_prompt.is_some()
        {
            return false;
        }
        let Some(job) = self.state.pop_next_queued_job() else {
            return false;
        };
        let label = job.label.clone();
        let active_kind = job.kind.clone();
        let (scope, job_cancel) = self.state.begin_job(&self.cancel);
        let status = worker::spawn_queued_job_scoped(
            ctx.clone(),
            self.tx.clone(),
            job_cancel,
            Some(scope),
            job,
            usize::from(self.state.config.pipeline_threads),
            self.state.config.language,
        );
        self.state.active_queue_job = Some(label);
        self.state.active_queue_job_kind = Some(active_kind);
        self.state.begin_transfer(status);
        true
    }

    /// Background non-UI tick invoked from `eframe::App::logic` so worker updates,
    /// clipboard auto-clear, idle auto-lock, and batch queue progression keep running
    /// even when the native window is minimized (`!is_visible`).
    /// Exiting would kill a worker before it removes decrypted staging files. Stop it first.
    /// A second close request exits immediately.
    fn handle_close(&mut self, ctx: &egui::Context) {
        let requested = ctx.input(|i| i.viewport().close_requested());
        if !self.closing {
            if !requested || !self.state.has_live_workers() {
                return;
            }
            self.closing = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.request_cancel();
        } else if requested {
            return;
        }
        if !self.state.has_live_workers() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        let msg = self.state.strings().status_closing;
        self.state.set_status(msg, false);
        ctx.request_repaint_after(Duration::from_millis(50));
    }

    pub fn run_logic(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        self.drain_updates(ctx);
        self.handle_close(ctx);

        // Unified clipboard auto-clear timer check (Password Gen + Recovery Modal).
        // Verifies SHA-256 digest before clearing so anything the user copied since is preserved.
        if let Some(deadline) = self.state.clipboard_deadline {
            if now >= deadline {
                let outcome = self.state.clear_clipboard_if_matches();
                let s = self.state.strings();
                if outcome == ClearClipboardOutcome::Cleared {
                    self.state.set_status(s.status_clipboard_cleared, false);
                } else if outcome == ClearClipboardOutcome::Unavailable {
                    if let Some(retry) = self.state.clipboard_deadline {
                        ctx.request_repaint_after(retry.saturating_duration_since(now));
                    } else {
                        self.state.set_status(s.status_clipboard_failed, true);
                    }
                }
            } else {
                let remaining = deadline.saturating_duration_since(now);
                ctx.request_repaint_after(if self.state.active_tab == Tab::Password {
                    remaining.min(Duration::from_millis(500))
                } else {
                    remaining
                });
            }
        }

        if self.state.check_idle_timeout(now) {
            self.cancel.store(true, Ordering::Relaxed);
            self.shell.forget_session();
        }
        if self.state.config.idle_clear_minutes > 0
            && (self.state.has_sensitive_session_data() || self.shell.has_messages())
            && !(self.state.busy && self.state.inspect.preview_pending.is_none())
        {
            let limit = Duration::from_secs(u64::from(self.state.config.idle_clear_minutes) * 60);
            let left =
                limit.saturating_sub(now.saturating_duration_since(self.state.last_activity));
            if left.is_zero() {
                // Only messages were left, and they can name files too.
                self.shell.forget_session();
            } else {
                ctx.request_repaint_after(left);
            }
        }

        self.maybe_start_next_queued_job(ctx);
    }

    fn launch_expensive_kdf_retry(
        &mut self,
        ctx: &egui::Context,
        retry: ExpensiveKdfRetry,
        approvals: crate::state::KdfApprovals,
    ) {
        let s = self.state.strings();
        let threads = usize::from(self.state.config.pipeline_threads);
        let lang = self.state.config.language;
        match retry {
            ExpensiveKdfRetry::Update(mut request) => {
                request.approvals = approvals;
                tabs::update::launch(ctx, &mut self.state, &self.tx, &self.cancel, *request);
            }
            ExpensiveKdfRetry::Decrypt {
                only,
                vaults,
                completed,
                use_recovery,
                secret,
                keyfile,
                keyfile_hash,
                output_dir,
            } => {
                let (scope, job_cancel) = self
                    .state
                    .begin_transfer_job(s.status_dec_running, &self.cancel);
                worker::spawn_decrypt_scoped_with_options(
                    only,
                    ctx.clone(),
                    self.tx.clone(),
                    job_cancel,
                    Some(scope),
                    vaults,
                    completed,
                    use_recovery,
                    secret,
                    keyfile,
                    keyfile_hash,
                    output_dir,
                    threads,
                    approvals,
                    lang,
                );
            }
            ExpensiveKdfRetry::SelectiveExtract {
                vault,
                use_recovery,
                secret,
                keyfile,
                selected_paths,
                output_dir,
            } => {
                let (scope, job_cancel) = self
                    .state
                    .begin_transfer_job(s.status_extracting_selected, &self.cancel);
                worker::spawn_selective_extract_scoped_with_options(
                    ctx.clone(),
                    self.tx.clone(),
                    job_cancel,
                    Some(scope),
                    vault,
                    use_recovery,
                    secret,
                    keyfile,
                    selected_paths,
                    output_dir,
                    threads,
                    approvals,
                    lang,
                );
            }
            ExpensiveKdfRetry::Inspect {
                vault,
                use_recovery,
                secret,
                keyfile,
            } => {
                let (scope, job_cancel) =
                    self.state.begin_busy_job(s.status_inspecting, &self.cancel);
                worker::spawn_inspect_scoped_with_options(
                    ctx.clone(),
                    self.tx.clone(),
                    job_cancel,
                    Some(scope),
                    vault,
                    use_recovery,
                    secret,
                    keyfile,
                    threads,
                    approvals,
                    lang,
                );
            }
            ExpensiveKdfRetry::Preview {
                vault,
                use_recovery,
                secret,
                keyfile,
                entry_path,
            } => {
                let (gen, scope, job_cancel) = self
                    .state
                    .begin_preview_job(s.preview_loading, &self.cancel);
                worker::spawn_preview_scoped_with_options(
                    ctx.clone(),
                    self.tx.clone(),
                    job_cancel,
                    Some(scope),
                    gen,
                    worker::VaultDiffTarget {
                        path: vault,
                        use_recovery,
                        secret,
                        keyfile,
                    },
                    entry_path,
                    threads,
                    approvals,
                    lang,
                );
            }
            ExpensiveKdfRetry::Diff {
                vault_a,
                target_b,
                ignore_mtime,
            } => {
                let (scope, job_cancel) = self
                    .state
                    .begin_busy_job(s.status_comparing_vaults, &self.cancel);
                worker::spawn_vault_diff_scoped_with_options(
                    ctx.clone(),
                    self.tx.clone(),
                    job_cancel,
                    Some(scope),
                    vault_a,
                    target_b,
                    ignore_mtime,
                    threads,
                    approvals,
                    lang,
                );
            }
            ExpensiveKdfRetry::Rekey {
                vault,
                old_password,
                new_password,
                old_keyfile,
                new_keyfile,
                new_kdf,
            } => {
                let (scope, job_cancel) =
                    self.state.begin_busy_job(s.status_rekeying, &self.cancel);
                worker::spawn_rekey_scoped_with_options(
                    ctx.clone(),
                    self.tx.clone(),
                    job_cancel,
                    Some(scope),
                    vault,
                    old_password,
                    new_password,
                    old_keyfile,
                    new_keyfile,
                    new_kdf,
                    approvals,
                    lang,
                );
            }
        }
    }

    fn handle_keyboard_shortcuts(&mut self, ctx: &egui::Context) {
        let mut digit_pressed: Option<u8> = None;
        let mut lock_pressed = false;
        let mut esc_pressed = false;
        ctx.input(|i| {
            let frame_ctrl = i.modifiers.ctrl || i.modifiers.command;
            for ev in &i.events {
                if let egui::Event::Key {
                    key,
                    pressed: true,
                    modifiers,
                    ..
                } = ev
                {
                    let ctrl = frame_ctrl || modifiers.ctrl || modifiers.command;
                    if ctrl {
                        if digit_pressed.is_none() {
                            digit_pressed = match key {
                                egui::Key::Num1 => Some(1),
                                egui::Key::Num2 => Some(2),
                                egui::Key::Num3 => Some(3),
                                egui::Key::Num4 => Some(4),
                                egui::Key::Num5 => Some(5),
                                egui::Key::Num6 => Some(6),
                                _ => None,
                            };
                        }
                        if *key == egui::Key::L {
                            lock_pressed = true;
                        }
                    }
                    if *key == egui::Key::Escape {
                        esc_pressed = true;
                    }
                }
            }
        });

        if lock_pressed {
            self.clear_sensitive_session(SessionClearReason::ManualPanic);
            return;
        }
        if self.state.update.confirming() {
            if esc_pressed {
                self.state.dismiss_modals();
            }
            return;
        }
        if let Some(d) = digit_pressed {
            let had_pending = self.state.inspect.preview_pending.is_some();
            if self.state.handle_shortcut_tab(d) && had_pending && !self.state.busy {
                self.cancel.store(false, Ordering::Relaxed);
            }
        }
        if esc_pressed && egui::Popup::is_any_open(ctx) {
            // The key closes the open menu. The job behind it goes on.
        } else if esc_pressed && self.shell.activity_open {
            self.shell.activity_open = false;
        } else if esc_pressed {
            let had_pending = self.state.inspect.preview_pending.is_some();
            if self.state.dismiss_modals() {
                if had_pending {
                    self.cancel.store(false, Ordering::Relaxed);
                }
            } else if self.state.busy {
                self.request_cancel();
            }
        }
    }

    pub(crate) fn render_ui(&mut self, ui: &mut egui::Ui) {
        let ctx = &ui.ctx().clone();
        if !self.theme_initialized {
            self.state.apply_theme_visuals(ctx);
            self.state.apply_ui_scale(ctx);
            self.theme_initialized = true;
        }

        let now = Instant::now();
        let had_user_input = ctx.input(|i| {
            i.raw.events.iter().any(|ev| {
                matches!(
                    ev,
                    egui::Event::Key { .. }
                        | egui::Event::Text(_)
                        | egui::Event::PointerButton { .. }
                        | egui::Event::PointerMoved(_)
                        | egui::Event::MouseWheel { .. }
                        | egui::Event::Touch { .. }
                        | egui::Event::Paste(_)
                        | egui::Event::MiddleClickPaste { .. }
                        | egui::Event::Zoom(_)
                        | egui::Event::Rotate(_)
                )
            })
        });
        if had_user_input {
            self.state.note_activity(now);
        }

        if !self.logic_ran_this_frame {
            self.run_logic(ctx);
        }
        self.logic_ran_this_frame = false;
        self.handle_keyboard_shortcuts(ctx);

        // Native OS file drag-and-drop
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|df| df.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        if !dropped.is_empty() && !self.state.update.confirming() {
            self.state.note_activity(now);
            let target = self.state.drop_target(&dropped);
            self.state.add_dropped_paths(dropped, Some(target));
        }

        ui.reset_style();
        self.show_rail(ui, ctx);
        self.show_card(ui, ctx, now);
        self.show_page(ui, ctx);
        self.show_activity(ctx);

        // Confirmation dialog when an untrusted vault header requests > 1 GiB / > 16 iter / > 16 lanes.
        let mut proceed_expensive_kdf = false;
        if self.state.update.sync_prompt.is_some() {
            tabs::update::sync_modal(ctx, &mut self.state, &self.tx, &self.cancel);
        } else {
            tabs::update::recovery_modal(ctx, &mut self.state, &self.tx, &self.cancel);
        }
        let mut cancel_expensive_kdf = false;
        if let Some(prompt) = self.state.expensive_kdf_prompt.as_ref() {
            let s = self.state.strings();
            let ram_mib = (prompt.memory_kib as f64) / 1024.0;
            let params_line = match self.state.config.language {
                AppLanguage::Tr => format!(
                    "{ram_mib:.0} MiB  ·  {} tekrar  ·  {} şerit",
                    prompt.iterations, prompt.parallelism
                ),
                AppLanguage::En => format!(
                    "{ram_mib:.0} MiB  ·  {} iterations  ·  {} lanes",
                    prompt.iterations, prompt.parallelism
                ),
            };
            let is_padded = prompt.is_padded;
            let target = prompt.target();
            let mut clicks = (false, false);
            theme::dialog(
                ctx,
                "expensive_kdf",
                s.modal_expensive_kdf_title,
                &mut clicks,
                |ui, _| {
                    ui.label(s.modal_expensive_kdf_body);
                    ui.add_space(4.0);
                    ui.label(target);
                    ui.label(theme::semibold(ctx, params_line, 14.0));
                    if is_padded {
                        ui.add_space(4.0);
                        ui.colored_label(
                            theme::semantic_warn(ui.visuals()),
                            s.modal_expensive_kdf_padded_warn,
                        );
                    }
                },
                |ui, clicks| {
                    *clicks =
                        theme::dialog_buttons(ui, s.btn_expensive_kdf_proceed, true, s.btn_cancel);
                },
            );
            (proceed_expensive_kdf, cancel_expensive_kdf) = clicks;
        }
        if cancel_expensive_kdf {
            self.state.cancel_kdf_prompt();
        } else if proceed_expensive_kdf {
            if let Some(mut prompt) = self.state.expensive_kdf_prompt.take() {
                for consent in prompt.approvals.iter_mut() {
                    consent.confirm()
                }
                self.launch_expensive_kdf_retry(ctx, prompt.retry, prompt.approvals);
            }
        }

        self.show_drop_overlay(ctx);
        self.maybe_start_next_queued_job(ctx);
    }

    fn show_page(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let central_resp = egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(ui.visuals().panel_fill)
                    .inner_margin(egui::Margin {
                        left: 28,
                        right: 20,
                        top: 22,
                        bottom: 16,
                    }),
            )
            .show(ui, |ui| {
                let scroll_out = egui::ScrollArea::vertical()
                    // Every tab keeps its own scroll position.
                    .id_salt(self.state.active_tab as u8)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // The right side leaves room for the scroll bar.
                        let avail = (ui.available_width() - 8.0).floor().max(0.0);
                        let width = avail.min(theme::CONTENT_MAX_WIDTH);
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = 0.0;
                            ui.add_space(((avail - width) * 0.5).floor());
                            ui.spacing_mut().item_spacing.x = 8.0;
                            ui.vertical(|ui| {
                                ui.set_width(width);
                                self.show_tab(ui, ctx);
                            });
                        });
                    });
                #[cfg(test)]
                {
                    self.last_content_width = scroll_out.content_size.x;
                }
                let _ = scroll_out;
            });
        #[cfg(test)]
        {
            self.last_central_width = central_resp.response.rect.width();
        }
        let _ = central_resp;
    }

    fn show_tab(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        if self.state.active_tab.section() == Section::Vault {
            self.show_vault_header(ui);
        }
        match self.state.active_tab {
            Tab::Encrypt => tabs::encrypt::ui(ui, ctx, &mut self.state, &self.tx, &self.cancel),
            Tab::Decrypt => tabs::decrypt::ui(ui, ctx, &mut self.state, &self.tx, &self.cancel),
            Tab::Inspect => tabs::inspect::ui(ui, ctx, &mut self.state, &self.tx, &self.cancel),
            Tab::Rekey => tabs::rekey::ui(ui, ctx, &mut self.state, &self.tx, &self.cancel),
            Tab::Password => tabs::tools::ui(ui, ctx, &mut self.state, &self.tx, &self.cancel),
            Tab::Settings => tabs::settings::ui_with_worker(
                ui,
                ctx,
                &mut self.state,
                Some((&self.tx, &self.cancel)),
            ),
        }
    }
}

impl Drop for RpmApp {
    fn drop(&mut self) {
        self.state.clear_clipboard_if_matches();
    }
}

impl eframe::App for RpmApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.run_logic(ctx);
        self.logic_ran_this_frame = true;
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.render_ui(ui);
    }

    fn on_exit(&mut self) {
        self.state.clear_clipboard_if_matches();
    }
}

#[cfg(test)]
pub(crate) mod preview_tests {
    use super::*;
    use rpm_storage::config::{AppConfig, ThemeMode};
    use zeroize::Zeroizing;

    pub(crate) fn isolated_app() -> RpmApp {
        let (tx, rx) = mpsc::channel();
        RpmApp {
            state: AppState::from_config(AppConfig::default(), None),
            tx,
            rx,
            cancel: Arc::new(AtomicBool::new(false)),
            closing: false,
            theme_initialized: false,
            logic_ran_this_frame: false,
            shell: Default::default(),
            last_sidebar_width: 0.0,
            last_central_width: 0.0,
            last_content_width: 0.0,
            last_status_bar_width: 0.0,
            #[cfg(test)]
            last_status_bar_height: 0.0,
        }
    }

    #[test]
    fn status_bar_keeps_its_height_after_a_finished_job() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.last_action = Some(LastCompletedAction {
            tab: Tab::Inspect,
            summary: "Parts restored: 5".into(),
            reveal_path: "s.vault.001".into(),
            verify_vault: Some("s.vault.001".into()),
        });
        let mut heights = Vec::new();
        for _ in 0..30 {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1080.0, 760.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
            out.textures_delta.clear();
            heights.push(app.last_status_bar_height);
        }
        assert!(heights.iter().all(|h| *h < 100.0), "{heights:?}");
        assert_eq!(heights[5], heights[29]);
    }

    #[test]
    fn low_space_notice_stays_in_the_status_bar_of_the_running_job() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        let (scope, _) = app.state.begin_transfer_job("working", &app.cancel.clone());
        let notice = |text: &str| WorkerUpdate::Scoped {
            epoch: scope.epoch,
            job_id: scope.job_id,
            update: Box::new(WorkerUpdate::Notice(text.into())),
        };
        app.tx.send(notice("low space")).unwrap();
        app.drain_updates(&ctx);
        assert!(app.state.busy && !app.state.is_error);
        assert_eq!(app.state.status, "low space");
        assert_eq!(app.state.logs, ["low space"]);

        app.request_cancel();
        let cancelling = app.state.status.clone();
        app.tx.send(notice("late")).unwrap();
        app.drain_updates(&ctx);
        assert_eq!(app.state.status, cancelling);
    }

    #[test]
    fn explorer_update_selection_is_sorted_and_glob_safe() {
        let mut app = isolated_app();
        app.state.inspect.vault_path = "unrelated.vault".into();
        app.state.inspect.manifest_vault = Some("selected.vault".into());
        app.state
            .inspect
            .selected_paths
            .extend(["z.txt".into(), "a.txt".into()]);
        tabs::update::send_selected(&mut app.state);
        assert!(app.state.update.open && app.state.update.scroll_to);
        assert_eq!(app.state.inspect.vault(), Path::new("selected.vault"));
        assert_eq!(app.state.update.remove_paths_text, "a.txt\nz.txt");
        app.state.inspect.selected_paths.insert(" a.txt".into());
        tabs::update::send_selected(&mut app.state);
        assert_eq!(app.state.update.remove_paths_text, "/ a.txt\na.txt\nz.txt");
        // The leading slash protects the space when the text field is trimmed.
        let selector = rpm_storage::ArchiveSelector::new("/ a.txt");
        assert!(selector.matches(" a.txt") && !selector.matches("a.txt"));
        app.state.inspect.selected_paths.clear();
        app.state
            .inspect
            .selected_paths
            .insert("[draft]*?.txt".into());
        tabs::update::send_selected(&mut app.state);
        let selector = rpm_storage::ArchiveSelector::new(&app.state.update.remove_paths_text);
        assert!(selector.matches("[draft]*?.txt"));
        assert!(!selector.matches("d-other.txt"));
        assert!(!selector.matches("other/[draft]*?.txt"));
    }

    #[test]
    fn cancelled_update_refreshes_committed_split_paths_without_completing_progress() {
        let ctx = egui::Context::default();
        for loaded in [false, true] {
            let mut app = isolated_app();
            let first = PathBuf::from("backup.vault.001");
            app.state.inspect.vault_path = "backup.vault.002".into();
            if loaded {
                app.state.inspect.manifest_vault = Some(first.clone());
            }
            let (scope, cancel) = app.state.begin_transfer_job("update", &app.cancel);
            app.state.progress = 0.75;
            cancel.store(true, Ordering::Relaxed);
            app.tx
                .send(WorkerUpdate::Scoped {
                    epoch: scope.epoch,
                    job_id: scope.job_id,
                    update: Box::new(WorkerUpdate::UpdateDone {
                        sync: false,
                        summary: "updated".into(),
                        status: app.state.strings().upd_wipe_cancelled.into(),
                        last_action: LastCompletedAction {
                            tab: Tab::Inspect,
                            summary: "updated".into(),
                            reveal_path: first.clone(),
                            verify_vault: Some(first.clone()),
                        },
                        skipped_entries: 0,
                        warning: false,
                        in_place: Some("backup.vault.002".into()),
                    }),
                })
                .unwrap();
            app.drain_updates(&ctx);
            assert!(!app.state.busy);
            assert_eq!(app.state.progress, 0.75);
            assert_eq!(Path::new(&app.state.inspect.vault_path), first);
            assert!(app.state.inspect.manifest_vault.is_none());
            assert_eq!(app.state.last_action.as_ref().unwrap().reveal_path, first);
        }
    }

    #[test]
    fn scoped_update_fresh_keep_and_recovery_retry() {
        let ctx = egui::Context::default();
        for mode in ["fresh", "keep", "recovery"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let vault = root.join("test.vault");
            let a = root.join("a");
            let b = root.join("b");
            std::fs::write(&a, "old").unwrap();
            std::fs::write(&b, "added").unwrap();
            let old = rpm_core::generate_recovery_entropy();
            let phrase = rpm_core::entropy_to_mnemonic(&old).unwrap();
            let mut kdf = rpm_core::KdfParams::fast_test();
            if mode == "recovery" {
                kdf.parallelism = rpm_core::UNCONFIRMED_MAX_KDF_PARALLELISM + 1;
            }
            let (_, meta) = rpm_storage::encrypt_sources_v5(
                &[a],
                &vault,
                b"unlock",
                &rpm_core::EncryptOptions {
                    kdf,
                    recovery_key: (mode != "fresh").then(|| old.clone()),
                    ..Default::default()
                },
                Arc::new(|_, _| {}),
                Arc::default(),
                |_| {},
            )
            .unwrap();
            let mut app = isolated_app();
            app.state.config.notify_on_complete = false;
            app.state.inspect.set_manifest(vault.clone(), meta.files);
            let fill = |app: &mut RpmApp| {
                let (u, key) = (&mut app.state.update, &mut app.state.inspect);
                key.vault_path = vault.display().to_string();
                u.add_sources = vec![b.clone()];
                u.remove_paths_text = "a".into();
                if mode == "recovery" {
                    key.use_recovery = true;
                    key.recovery_phrase.push_str(&phrase);
                    u.new_password.push_str("new");
                    u.confirm_new_password.push_str("new");
                    u.allow_weak_password = true;
                    u.wipe_added_sources = true;
                } else {
                    key.password.push_str("unlock");
                    if mode == "keep" {
                        u.keep_existing_recovery = true;
                        u.keep_recovery_phrase.push_str(&phrase);
                    }
                }
            };
            if mode == "fresh" {
                fill(&mut app);
                assert!(tabs::update::prepare(&mut app.state).unwrap().is_none());
                app.state.select_tab(Tab::Inspect);
                run_frame(&ctx, &mut app, vec![]);
                assert!(app.state.update.recovery_prompt.is_some());
                run_frame(
                    &ctx,
                    &mut app,
                    vec![egui::Event::Key {
                        key: egui::Key::Escape,
                        physical_key: None,
                        pressed: true,
                        repeat: false,
                        modifiers: egui::Modifiers::NONE,
                    }],
                );
                assert!(app.state.update.recovery_prompt.is_none() && !app.state.busy);
                fill(&mut app);
                assert!(tabs::update::prepare(&mut app.state).unwrap().is_none());
                let pending = app.state.update.recovery_prompt.take();
                app.clear_sensitive_session(SessionClearReason::ManualPanic);
                app.state.update.recovery_prompt = pending;
                assert!(app.state.has_sensitive_session_data());
                app.clear_sensitive_session(SessionClearReason::ManualPanic);
                assert!(app.state.update.recovery_prompt.is_none());
                assert!(!app.state.has_sensitive_session_data());
                app.state.inspect.manifest_vault = Some(vault.clone());
            }
            fill(&mut app);
            let mut expected = old;
            let job = match tabs::update::prepare(&mut app.state).unwrap() {
                Some(req) => req,
                None => {
                    assert_eq!(mode, "fresh");
                    assert!(tabs::update::take_confirmed(&mut app.state).is_none());
                    assert!(!app.state.busy);
                    let prompt = &mut app.state.update.recovery_prompt.as_mut().unwrap().prompt;
                    expected = rpm_core::mnemonic_to_entropy(&prompt.phrase).unwrap();
                    prompt.confirmed = true;
                    tabs::update::take_confirmed(&mut app.state).unwrap()
                }
            };
            assert!(app.state.update.recovery_prompt.is_none());
            assert!(
                app.state.inspect.secret_missing()
                    && app.state.update.keep_recovery_phrase.is_empty()
                    && app.state.update.new_password.is_empty()
            );
            let wait = |app: &mut RpmApp| {
                let deadline = Instant::now() + Duration::from_secs(20);
                while app.state.busy {
                    assert!(Instant::now() < deadline);
                    std::thread::sleep(Duration::from_millis(5));
                    app.drain_updates(&ctx);
                }
            };
            tabs::update::launch(&ctx, &mut app.state, &app.tx, &app.cancel, job);
            wait(&mut app);
            if mode == "recovery" {
                let mut prompt = app.state.expensive_kdf_prompt.take().unwrap();
                assert!(matches!(&prompt.retry, ExpensiveKdfRetry::Update(_)));
                assert!(format!("{:?}", prompt.retry).contains("[REDACTED]"));
                assert!(prompt.approvals[0].pending());
                assert!(b.exists());
                prompt.approvals[0].confirm();
                app.launch_expensive_kdf_retry(&ctx, prompt.retry, prompt.approvals);
                wait(&mut app);
            }
            assert!(!app.state.is_error, "{mode}: {}", app.state.status);
            assert!(
                app.state.inspect.manifest_vault.is_none() && app.state.inspect.manifest.is_empty()
            );
            assert!(!app.state.update.last_summary.is_empty());
            assert_eq!(
                app.state
                    .last_action
                    .as_ref()
                    .unwrap()
                    .verify_vault
                    .as_ref(),
                Some(&vault)
            );
            assert_eq!(b.exists(), mode != "recovery");
            let bytes = rpm_storage::extract_entry_to_memory_v5(
                &vault,
                rpm_core::Auth::RecoveryKey(&expected),
                "b",
                100,
                Arc::new(|_, _| {}),
                Arc::default(),
            )
            .unwrap();
            assert_eq!(bytes.as_slice(), b"added");
        }
    }

    #[test]
    fn empty_audit_with_skipped_links_warns_in_both_languages() {
        for language in [AppLanguage::En, AppLanguage::Tr] {
            let mut app = isolated_app();
            app.state.config.language = language;
            let (scope, _cancel) = app.state.begin_transfer_job("scan", &app.cancel);
            app.tx
                .send(WorkerUpdate::Scoped {
                    epoch: scope.epoch,
                    job_id: scope.job_id,
                    update: Box::new(WorkerUpdate::AuditDone(rpm_storage::AuditReport {
                        skipped_symlinks: 1,
                        ..Default::default()
                    })),
                })
                .unwrap();
            app.drain_updates(&egui::Context::default());
            assert!(app.state.audit.status_is_error && app.state.is_error);
            assert_eq!(app.state.status, app.state.strings().audit_skipped_only);
            assert_eq!(
                app.state.audit.status.as_deref(),
                Some(app.state.strings().audit_skipped_only)
            );
        }
    }

    #[test]
    fn multi_vault_filter_rejection_keeps_the_request_editable() {
        let mut app = isolated_app();
        let state = &mut app.state;
        state.decrypt.vaults = vec!["a.vault".into(), "b.vault".into()];
        state.decrypt.password = "pw".into();
        state.decrypt.only_filter_text = "*.pdf".into();
        tabs::decrypt::enqueue_decrypt(state);
        assert_eq!(state.status, state.strings().err_only_multi);
        assert!(state.job_queue.is_empty());
        assert_eq!(state.decrypt.only_filter_text, "*.pdf");
        assert_eq!(state.decrypt.password, "pw");
    }

    #[test]
    fn queued_decrypt_scrubs_filter_and_keeps_selection_through_kdf_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let source = root.join("docs");
        let output = root.join("out");
        let vault = root.join("test.vault");
        std::fs::create_dir(&source).unwrap();
        std::fs::create_dir(&output).unwrap();
        std::fs::write(source.join("a,b.txt"), b"keep").unwrap();
        std::fs::write(source.join("other.txt"), b"omit").unwrap();
        rpm_storage::encrypt_sources_v5(
            &[source],
            &vault,
            b"pw",
            &rpm_core::EncryptOptions {
                kdf: rpm_core::KdfParams {
                    iterations: 17,
                    ..rpm_core::KdfParams::fast_test()
                },
                ..Default::default()
            },
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let mut app = isolated_app();
        app.state.config.notify_on_complete = false;
        app.state.decrypt.vaults.push(vault);
        app.state.decrypt.password = "pw".into();
        app.state.decrypt.output_dir = output.display().to_string();
        app.state.decrypt.only_filter_text = " docs/a,b.txt\n\n*.pdf ".into();
        tabs::decrypt::enqueue_decrypt(&mut app.state);
        assert!(app.state.decrypt.vaults.is_empty());
        assert!(app.state.decrypt.only_filter_text.is_empty());

        let ctx = egui::Context::default();
        let wait = |app: &mut RpmApp| {
            let deadline = Instant::now() + Duration::from_secs(20);
            while app.state.busy {
                assert!(Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(5));
                app.drain_updates(&ctx);
            }
        };
        assert!(app.maybe_start_next_queued_job(&ctx));
        wait(&mut app);
        let mut prompt = app.state.expensive_kdf_prompt.take().unwrap();
        let ExpensiveKdfRetry::Decrypt { only, .. } = &prompt.retry else {
            panic!("expected decrypt retry");
        };
        assert_eq!(only.as_slice(), ["docs/a,b.txt", "*.pdf"]);
        prompt.approvals[0].confirm();
        app.launch_expensive_kdf_retry(&ctx, prompt.retry, prompt.approvals);
        wait(&mut app);
        assert!(!app.state.is_error, "{}", app.state.status);
        assert_eq!(std::fs::read(output.join("docs/a,b.txt")).unwrap(), b"keep");
        assert!(!output.join("docs/other.txt").exists());
    }

    #[test]
    fn audit_and_folder_diff_survive_scoped_delivery_and_kdf_retry() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let folder = root.join("folder");
        std::fs::create_dir(&folder).unwrap();
        let src = folder.join("note");
        std::fs::write(&src, b"text").unwrap();
        let path = root.join("test.vault");
        rpm_storage::encrypt_sources_v5(
            &[src],
            &path,
            b"pw",
            &rpm_core::EncryptOptions {
                kdf: rpm_core::KdfParams {
                    iterations: 17,
                    ..rpm_core::KdfParams::fast_test()
                },
                ..Default::default()
            },
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let mut app = isolated_app();
        app.state.config.language = AppLanguage::En;
        let ctx = egui::Context::default();
        let wait = |app: &mut RpmApp| {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            while app.state.busy {
                assert!(std::time::Instant::now() < deadline);
                std::thread::sleep(Duration::from_millis(5));
                app.drain_updates(&ctx);
            }
        };
        let (scope, cancel) = app.state.begin_transfer_job("scan", &app.cancel);
        worker::spawn_audit_scoped(
            app.tx.clone(),
            ctx.clone(),
            Some(scope),
            vec![root.to_owned()],
            Default::default(),
            AppLanguage::En,
            cancel,
        );
        wait(&mut app);
        assert_eq!(app.state.audit.report.as_ref().unwrap().healthy_count, 1);
        let (scope, cancel) = app.state.begin_busy_job("diff", &app.cancel);
        worker::spawn_vault_diff_scoped_with_options(
            ctx.clone(),
            app.tx.clone(),
            cancel,
            Some(scope),
            worker::VaultDiffTarget {
                path,
                use_recovery: false,
                secret: zeroize::Zeroizing::new("pw".into()),
                keyfile: None,
            },
            worker::DiffTargetB::LocalFolder {
                path: folder,
                respect_rpmignore: true,
            },
            true,
            1,
            Default::default(),
            AppLanguage::En,
        );
        wait(&mut app);
        let mut prompt = app.state.expensive_kdf_prompt.take().unwrap();
        assert!(prompt.target().ends_with("test.vault"));
        prompt.approvals[0].confirm();
        app.launch_expensive_kdf_retry(&ctx, prompt.retry, prompt.approvals);
        wait(&mut app);
        let data = app.state.diff.last_diff.as_ref().unwrap();
        assert!(data.label_a.ends_with("test.vault") && data.label_b.ends_with("folder"));
        assert!(data.ignore_mtime);
        assert_eq!(data.diff.unchanged.len(), 1);
        assert!(
            app.state.diff.results.contains("mtime ignored")
                && app.state.diff.results.contains("UNCHANGED (1)"),
            "{}",
            app.state.status
        );
    }

    #[test]
    fn benchmark_scope_and_cancel_fence_results() {
        let mut app = isolated_app();
        let ctx = egui::Context::default();
        let (scope, _) = app.state.begin_busy_job("benchmark", &app.cancel);
        app.state.kdf_benchmark.running = true;
        let send = |app: &mut RpmApp, epoch, job_id| {
            app.tx
                .send(WorkerUpdate::Scoped {
                    epoch,
                    job_id,
                    update: Box::new(WorkerUpdate::KdfBenchmarkDone {
                        result: Ok(rpm_core::KdfBenchmarkResult {
                            recommended: Default::default(),
                            target_ms: 500,
                            measured_ms: 460,
                            probe_ms: 100,
                            stealth_fixed: true,
                        }),
                    }),
                })
                .unwrap();
            app.drain_updates(&ctx);
        };
        send(&mut app, scope.epoch + 1, scope.job_id);
        send(&mut app, scope.epoch, scope.job_id + 1);
        assert!(app.state.busy && app.state.kdf_benchmark.result.is_none());
        app.request_cancel();
        send(&mut app, scope.epoch, scope.job_id);
        assert!(!app.state.busy && !app.state.kdf_benchmark.running);
        assert!(app.state.kdf_benchmark.result.is_none());
        let (scope, cancel) = app.state.begin_busy_job("benchmark", &app.cancel);
        app.state.kdf_benchmark.running = true;
        worker::spawn_kdf_benchmark_scoped(
            200,
            app.tx.clone(),
            ctx.clone(),
            scope,
            cancel,
            AppLanguage::En,
        );
        let deadline = Instant::now() + Duration::from_secs(20);
        while app.state.busy {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(5));
            app.drain_updates(&ctx);
        }
        assert_eq!(app.state.kdf_benchmark.result.unwrap().target_ms, 200);
        assert!(!app.state.busy && !app.state.kdf_benchmark.running);
    }

    #[test]
    fn late_preview_after_escape_is_discarded() {
        let mut app = isolated_app();
        app.state.select_tab(Tab::Inspect);
        app.state.busy = true;
        let (gen, cancel) = app.state.inspect.begin_preview();
        assert!(app.state.dismiss_modals());
        assert!(cancel.load(Ordering::Relaxed));
        assert!(!app.state.busy, "Esc during preview must release busy lock");
        app.tx
            .send(WorkerUpdate::PreviewDone {
                gen,
                path: "note".into(),
                bytes: Zeroizing::new(b"private".to_vec()),
                status: "ready".into(),
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(app.state.inspect.preview.is_none());
        assert!(!app.state.busy);
        assert!(app.state.transfer.is_none());
    }

    #[test]
    fn cancel_button_and_tab_switch_during_pending_preview_release_busy_lock() {
        // 1. Cancel button sets preview_cancel while worker finishes with PreviewDone.
        let mut app = isolated_app();
        app.state.select_tab(Tab::Inspect);
        app.state.begin_transfer("loading");
        let (gen, cancel) = app.state.inspect.begin_preview();
        cancel.store(true, Ordering::Relaxed);
        app.tx
            .send(WorkerUpdate::PreviewDone {
                gen,
                path: "note".into(),
                bytes: Zeroizing::new(b"private".to_vec()),
                status: "ready".into(),
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(app.state.inspect.preview.is_none());
        assert!(app.state.inspect.preview_pending.is_none());
        assert!(!app.state.busy);

        // 2. Switching away from Inspect during pending preview cancels & releases busy lock,
        //    and stale late Progress/PreviewDone updates do not re-pollute transfer/preview.
        app.state.select_tab(Tab::Inspect);
        app.state.begin_transfer("loading");
        let (gen2, cancel2) = app.state.inspect.begin_preview();
        app.state.select_tab(Tab::Encrypt);
        assert!(cancel2.load(Ordering::Relaxed));
        assert!(!app.state.busy);
        app.tx
            .send(WorkerUpdate::Progress(crate::progress::TransferSnapshot {
                fraction: 0.5,
                bytes_done: 50,
                bytes_total: 100,
                bytes_per_sec: None,
                eta: None,
                item_index: None,
            }))
            .unwrap();
        app.tx
            .send(WorkerUpdate::PreviewDone {
                gen: gen2,
                path: "note".into(),
                bytes: Zeroizing::new(b"private".to_vec()),
                status: "ready".into(),
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(app.state.inspect.preview.is_none());
        assert!(app.state.transfer.is_none());
        assert!(!app.state.busy);
    }

    #[test]
    fn stale_preview_generation_does_not_overwrite_newer_request() {
        let mut app = isolated_app();
        app.state.select_tab(Tab::Inspect);
        let (gen1, cancel1) = app.state.inspect.begin_preview();
        let (gen2, cancel2) = app.state.inspect.begin_preview();
        assert!(cancel1.load(Ordering::Relaxed));
        assert!(!cancel2.load(Ordering::Relaxed));
        app.state.busy = true;

        app.tx
            .send(WorkerUpdate::PreviewDone {
                gen: gen1,
                path: "old".into(),
                bytes: Zeroizing::new(b"stale".to_vec()),
                status: "stale".into(),
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(app.state.busy);
        assert!(app.state.inspect.preview.is_none());

        app.tx
            .send(WorkerUpdate::PreviewDone {
                gen: gen2,
                path: "new".into(),
                bytes: Zeroizing::new(b"fresh".to_vec()),
                status: "fresh".into(),
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(!app.state.busy);
        assert!(app.state.inspect.preview.is_some());
    }

    #[test]
    fn drain_updates_discards_stale_source_scan_generation() {
        let mut app = isolated_app();
        app.state.encrypt.preflight_scan_gen = 5;
        app.state.encrypt.preflight_scanning = true;

        let stale = crate::estimator::SourceSizeSummary {
            file_count: 99,
            raw_bytes: 9999,
            ..Default::default()
        };
        app.tx
            .send(WorkerUpdate::SourceScanDone {
                gen: 4,
                outer: stale,
                hidden: crate::estimator::SourceSizeSummary::default(),
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(app.state.encrypt.preflight_scanning);
        assert_eq!(app.state.encrypt.preflight_outer.file_count, 0);

        let fresh = crate::estimator::SourceSizeSummary {
            file_count: 3,
            raw_bytes: 2048,
            ..Default::default()
        };
        app.tx
            .send(WorkerUpdate::SourceScanDone {
                gen: 5,
                outer: fresh.clone(),
                hidden: crate::estimator::SourceSizeSummary::default(),
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(!app.state.encrypt.preflight_scanning);
        assert_eq!(app.state.encrypt.preflight_outer, fresh);
    }

    #[test]
    fn drain_updates_populates_last_action_and_preserves_queued_sources() {
        let mut app = isolated_app();
        let ctx = egui::Context::default();

        // Direct encrypt clears sources and enables Verify + Reveal
        app.state.encrypt.sources = vec![PathBuf::from("draft.txt")];
        app.state.busy = true;
        app.tx
            .send(WorkerUpdate::EncryptDone {
                status: "ok".into(),
                output_path: PathBuf::from("out.vault"),
                warning: false,
                keep_sources: false,
            })
            .unwrap();
        app.drain_updates(&ctx);
        assert!(app.state.encrypt.sources.is_empty());
        let last = app.state.last_action.as_ref().unwrap();
        assert_eq!(last.reveal_path, PathBuf::from("out.vault"));
        assert_eq!(last.verify_vault, Some(PathBuf::from("out.vault")));

        // Queued encrypt preserves newly drafted sources, increments queue_completed
        app.state.encrypt.sources = vec![PathBuf::from("next_draft.txt")];
        app.state.active_queue_job = Some("Queued".into());
        app.state.busy = true;
        app.tx
            .send(WorkerUpdate::EncryptDone {
                status: "queued ok".into(),
                output_path: PathBuf::from("queued.vault"),
                warning: false,
                keep_sources: false,
            })
            .unwrap();
        app.drain_updates(&ctx);
        assert_eq!(
            app.state.encrypt.sources,
            vec![PathBuf::from("next_draft.txt")]
        );
        assert_eq!(app.state.queue_completed, 1);

        // Decrypt sets reveal_path with verify_vault == None
        app.state.busy = true;
        app.tx
            .send(WorkerUpdate::DecryptDone {
                status: "dec ok".into(),
                output_path: Some(PathBuf::from("extracted_dir")),
            })
            .unwrap();
        app.drain_updates(&ctx);
        let last_dec = app.state.last_action.as_ref().unwrap();
        assert_eq!(last_dec.reveal_path, PathBuf::from("extracted_dir"));
        assert_eq!(last_dec.verify_vault, None);
    }

    #[test]
    fn queue_auto_advances_end_to_end_and_pauses_on_cancel() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("doc.txt");
        let out_dir = dir.path().join("out");
        std::fs::create_dir(&out_dir).unwrap();
        std::fs::write(&src, b"queued payload bytes").unwrap();
        let expected_vault = out_dir.join("doc.txt.vault");

        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.enqueue_test_encrypt_then_verify(
            &ctx,
            src.clone(),
            out_dir.clone(),
            expected_vault.clone(),
        );
        assert!(!expected_vault.exists());

        // Start job 1 (Encrypt)
        assert!(app.maybe_start_next_queued_job(&ctx));
        assert!(app.state.busy);
        assert_eq!(app.state.job_queue.len(), 1);

        let deadline = Instant::now() + Duration::from_secs(30);
        while app.state.busy && Instant::now() < deadline {
            app.drain_updates(&ctx);
            std::thread::sleep(Duration::from_millis(15));
        }
        app.drain_updates(&ctx);
        assert!(!app.state.busy);
        assert!(expected_vault.is_file());
        assert_eq!(app.state.queue_completed, 1);

        // Start job 2 (IntegrityCheck)
        assert!(app.maybe_start_next_queued_job(&ctx));
        let deadline = Instant::now() + Duration::from_secs(30);
        while app.state.busy && Instant::now() < deadline {
            app.drain_updates(&ctx);
            std::thread::sleep(Duration::from_millis(15));
        }
        app.drain_updates(&ctx);
        assert!(!app.state.busy);
        assert_eq!(app.state.queue_completed, 2);
        assert_eq!(app.state.queue_failed, 0);
        assert!(!app.state.is_error);

        // Cancel during a queued job pauses remaining queue
        app.state
            .enqueue_job(crate::queue::QueuedJobKind::IntegrityCheck {
                path: expected_vault,
            });
        app.state.active_queue_job = Some("active".into());
        app.state.busy = true;
        app.cancel.store(true, Ordering::Relaxed);
        app.tx
            .send(WorkerUpdate::Error("cancelled".into()))
            .unwrap();
        app.drain_updates(&ctx);
        assert!(app.state.queue_paused);
        assert_eq!(app.state.queue_failed, 1);
        assert!(!app.maybe_start_next_queued_job(&ctx));
    }

    impl RpmApp {
        fn enqueue_test_encrypt_then_verify(
            &mut self,
            _ctx: &egui::Context,
            src: PathBuf,
            out_dir: PathBuf,
            expected_vault: PathBuf,
        ) {
            self.state
                .enqueue_job(crate::queue::QueuedJobKind::Encrypt {
                    filter: Default::default(),
                    sources: vec![src],
                    password: Zeroizing::new("QueuePass!1".into()),
                    recovery_entropy: rpm_core::generate_recovery_entropy(),
                    keyfile: None,
                    keyfile_hash: None,
                    output_dir: Some(out_dir),
                    planned_output: None,
                    compress: true,
                    container_size_bytes: None,
                    split_part_bytes: None,
                    stealth: false,
                    reed_solomon: false,
                    secure_wipe: false,
                    wipe_passes: 1,
                    kdf: rpm_core::KdfParams::fast_test(),
                });
            self.state
                .enqueue_job(crate::queue::QueuedJobKind::IntegrityCheck {
                    path: expected_vault,
                });
        }
    }

    #[test]
    fn batch_decrypt_cancel_shows_completed_count_without_finishing_the_queue_job() {
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            let mut app = isolated_app();
            app.state.config.language = lang;
            let (scope, _) = app.state.begin_transfer_job("decrypt", &app.cancel);
            app.state.active_queue_job = Some("batch".into());
            app.request_cancel();
            app.tx
                .send(WorkerUpdate::Scoped {
                    epoch: scope.epoch,
                    job_id: scope.job_id,
                    update: Box::new(WorkerUpdate::BatchDecryptCancelled {
                        completed: 2,
                        total: 3,
                    }),
                })
                .unwrap();
            app.drain_updates(&egui::Context::default());
            assert!(app.state.status.contains("2/3"));
            assert!(app
                .state
                .status
                .contains(app.state.strings().status_cancelled));
            assert!(app.state.queue_paused);
            assert_eq!(app.state.queue_completed, 0);
            assert!(!app.state.busy && !app.is_active_job_cancelled());
        }
    }

    #[test]
    fn closing_waits_for_workers_even_after_the_session_was_cleared() {
        let ctx = egui::Context::default();
        let frame = |app: &mut RpmApp, close: bool| -> Vec<egui::ViewportCommand> {
            let mut input = egui::RawInput::default();
            if close {
                input
                    .viewports
                    .entry(egui::ViewportId::ROOT)
                    .or_default()
                    .events
                    .push(egui::ViewportEvent::Close);
            }
            let mut output = ctx.run_ui(input, |ui| app.run_logic(ui.ctx()));
            output.textures_delta.clear();
            output
                .viewport_output
                .into_values()
                .flat_map(|v| v.commands)
                .filter(|c| {
                    matches!(
                        c,
                        egui::ViewportCommand::CancelClose | egui::ViewportCommand::Close
                    )
                })
                .collect()
        };

        // Idle: the window closes as usual.
        let mut app = isolated_app();
        assert!(frame(&mut app, true).is_empty() && !app.closing);

        for clear_session in [false, true] {
            let mut app = isolated_app();
            let (_, worker_token) = app.state.begin_transfer_job("decrypt", &app.cancel);
            if clear_session {
                app.state
                    .clear_sensitive_session(crate::state::SessionClearReason::ManualPanic);
                assert!(!app.state.busy);
            }
            assert_eq!(frame(&mut app, false), []);
            assert_eq!(frame(&mut app, true), [egui::ViewportCommand::CancelClose]);
            assert!(worker_token.load(Ordering::Relaxed));
            assert_eq!(app.state.status, app.state.strings().status_closing);
            assert_eq!(frame(&mut app, false), []);
            assert!(!app.maybe_start_next_queued_job(&ctx));
            // A second request is not held back.
            assert_eq!(frame(&mut app, true), []);
            // The worker thread has cleaned up and ended.
            drop(worker_token);
            assert_eq!(frame(&mut app, false), [egui::ViewportCommand::Close]);
        }
    }

    #[test]
    fn clearing_the_session_hides_every_password_field_again() {
        let mut app = isolated_app();
        let s = &mut app.state;
        s.encrypt.show_password = true;
        s.encrypt.show_hidden_password = true;
        s.decrypt.show_password = true;
        s.inspect.show_password = true;
        s.rekey.show_password = true;
        s.diff.show_password_a = true;
        s.diff.show_password_b = true;
        s.rekey.show_new_password = true;
        s.update.show_new_password = true;
        s.clear_sensitive_session(crate::state::SessionClearReason::ManualPanic);
        assert!(![
            s.encrypt.show_password,
            s.encrypt.show_hidden_password,
            s.decrypt.show_password,
            s.inspect.show_password,
            s.rekey.show_password,
            s.diff.show_password_a,
            s.diff.show_password_b,
            s.rekey.show_new_password,
            s.update.show_new_password,
        ]
        .contains(&true));
    }

    #[test]
    fn unfinished_wipe_is_a_warning_and_keeps_only_remaining_sources() {
        let dir = tempfile::tempdir().unwrap();
        let kept = dir.path().join("kept.txt");
        std::fs::write(&kept, b"data").unwrap();
        let mut app = isolated_app();
        let added = dir.path().join("added-meanwhile.txt");
        app.state.encrypt.sources = vec![dir.path().join("wiped.txt"), kept.clone()];
        app.state.encrypt.launched = Some(crate::state::LaunchedEncrypt {
            sources: app.state.encrypt.sources.clone(),
            ..Default::default()
        });
        app.state.encrypt.sources.push(added.clone());
        app.state.encrypt.hidden_sources.push(added.clone());
        app.tx
            .send(WorkerUpdate::EncryptDone {
                status: "a.vault. Verification failed".into(),
                output_path: dir.path().join("a.vault"),
                warning: true,
                keep_sources: true,
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(app.state.is_error);
        assert_eq!(app.state.encrypt.sources, [kept.clone(), added.clone()]);
        assert_eq!(
            app.state.encrypt.hidden_sources,
            std::slice::from_ref(&added)
        );
        assert!(app.state.last_action.is_some());

        // A note about skipped files is a warning too, but the job is done with its sources.
        app.state.encrypt.launched = Some(crate::state::LaunchedEncrypt {
            sources: vec![kept],
            ..Default::default()
        });
        app.tx
            .send(WorkerUpdate::EncryptDone {
                status: "a.vault. Skipped: 1".into(),
                output_path: dir.path().join("a.vault"),
                warning: true,
                keep_sources: false,
            })
            .unwrap();
        app.drain_updates(&egui::Context::default());
        assert!(app.state.is_error);
        assert_eq!(app.state.encrypt.sources, [added]);
    }

    #[test]
    fn read_only_done_arms_honor_cancel() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let precious = dir.path().join("precious.txt");
        std::fs::write(&precious, b"do not wipe").unwrap();

        let make_done_cases = || -> Vec<WorkerUpdate> {
            vec![
                WorkerUpdate::InspectDone {
                    text: "SECRET MANIFEST".into(),
                    status: "ins".into(),
                    manifest: vec![rpm_core::FileManifestEntry {
                        path: "secret.txt".into(),
                        size: 42,
                        modified_unix: 1,
                    }],
                    vault_path: dir.path().join("a.vault"),
                },
                WorkerUpdate::IntegrityDone {
                    text: "INTEGRITY OK".into(),
                    ok: true,
                    sha256_only: false,
                    vault_path: "a.vault".into(),
                },
                WorkerUpdate::AuditDone(Default::default()),
                WorkerUpdate::DiffDone {
                    export: Default::default(),
                    text: "DIFF SECRET".into(),
                    status: "diff".into(),
                },
            ]
        };

        for done in make_done_cases() {
            let mut app = isolated_app();
            app.state.encrypt.sources = vec![precious.clone()];
            app.state.inspect.vault_path = dir.path().join("a.vault").display().to_string();
            let default_ins = app.state.inspect.results.clone();
            let default_diff = app.state.diff.results.clone();

            let (scope, _job_cancel) = app.state.begin_transfer_job("working", &app.cancel);
            app.state.progress = 0.7;
            app.request_cancel();

            app.tx
                .send(WorkerUpdate::Scoped {
                    epoch: scope.epoch,
                    job_id: scope.job_id,
                    update: Box::new(done),
                })
                .unwrap();
            app.drain_updates(&ctx);

            assert!(!app.state.busy);
            assert_eq!(app.state.progress, 0.0);
            assert!(!app.state.is_error);
            assert_eq!(app.state.status, app.state.strings().status_cancelled);
            assert_eq!(app.state.encrypt.sources, vec![precious.clone()]);
            assert!(app.state.last_action.is_none());
            assert_eq!(app.state.inspect.results, default_ins);
            assert!(app.state.inspect.manifest.is_empty());
            assert_eq!(app.state.diff.results, default_diff);
            assert!(app.state.audit.report.is_none());
        }
    }

    #[test]
    fn mutating_done_arms_complete_and_pause_the_queue_on_late_cancel() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let precious = dir.path().join("precious.txt");
        std::fs::write(&precious, b"do not wipe").unwrap();
        for done in [
            WorkerUpdate::EncryptDone {
                status: "enc".into(),
                output_path: dir.path().join("a.vault"),
                warning: false,
                keep_sources: false,
            },
            WorkerUpdate::DecryptDone {
                status: "dec".into(),
                output_path: Some(dir.path().join("out")),
            },
            WorkerUpdate::RepairDone {
                text: "repaired".into(),
                vault_path: dir.path().join("a.vault"),
            },
            WorkerUpdate::RekeyDone {
                status: "rekey".into(),
                vault_path: dir.path().join("a.vault"),
            },
            WorkerUpdate::SplitDone {
                status: "split".into(),
                first_part: dir.path().join("a.vault.001"),
            },
            WorkerUpdate::JoinDone {
                status: "join".into(),
                output_path: dir.path().join("a.vault"),
            },
            WorkerUpdate::AuditDone(rpm_storage::AuditReport {
                repaired_count: 1,
                ..Default::default()
            }),
        ] {
            let mut app = isolated_app();
            let audit = matches!(done, WorkerUpdate::AuditDone(_));
            let repair = matches!(done, WorkerUpdate::RepairDone { .. });
            let encrypt = matches!(done, WorkerUpdate::EncryptDone { .. });
            app.state.inspect.manifest_vault = Some(dir.path().join("a.vault"));
            app.state.encrypt.sources.push(precious.clone());
            let (scope, _) = app.state.begin_transfer_job("working", &app.cancel);
            app.state.encrypt.launched = Some(crate::state::LaunchedEncrypt {
                sources: vec![precious.clone()],
                ..Default::default()
            });
            app.request_cancel();
            app.tx
                .send(WorkerUpdate::Scoped {
                    epoch: scope.epoch,
                    job_id: scope.job_id,
                    update: Box::new(done),
                })
                .unwrap();
            app.drain_updates(&ctx);
            assert!(!app.state.busy && !app.is_active_job_cancelled());
            assert_ne!(app.state.status, app.state.strings().status_cancelled);
            if audit {
                assert_eq!(app.state.audit.report.as_ref().unwrap().repaired_count, 1);
            } else {
                assert_eq!(
                    app.state.last_action.as_ref().unwrap().summary,
                    app.state.status
                );
            }
            if repair {
                assert!(app.state.inspect.manifest_vault.is_none());
                assert_eq!(app.state.inspect.results, "repaired");
            }
            if encrypt {
                assert!(app.state.encrypt.sources.is_empty());
            }
        }

        // Active queued job + waiting secure_wipe job: request_cancel immediately pauses queue
        // so even a racing EncryptDone cannot auto-start the next queued job.
        let mut app = isolated_app();
        app.state.enqueue_job(crate::queue::QueuedJobKind::Encrypt {
            filter: Default::default(),
            sources: vec![precious.clone()],
            password: Zeroizing::new("WipePass!1".into()),
            recovery_entropy: rpm_core::generate_recovery_entropy(),
            keyfile: None,
            keyfile_hash: None,
            output_dir: Some(dir.path().to_path_buf()),
            planned_output: None,
            compress: false,
            container_size_bytes: None,
            split_part_bytes: None,
            stealth: false,
            reed_solomon: false,
            secure_wipe: true,
            wipe_passes: 1,
            kdf: rpm_core::KdfParams::fast_test(),
        });
        let (scope, _job_cancel) = app.state.begin_transfer_job("active queued", &app.cancel);
        app.state.active_queue_job = Some("active job".into());
        assert!(!app.state.queue_paused);

        app.request_cancel();
        assert!(
            app.state.queue_paused,
            "Cancel/Esc during an active queued job must immediately pause the queue"
        );

        app.tx
            .send(WorkerUpdate::Scoped {
                epoch: scope.epoch,
                job_id: scope.job_id,
                update: Box::new(WorkerUpdate::EncryptDone {
                    status: "raced done".into(),
                    output_path: dir.path().join("raced.vault"),
                    warning: false,
                    keep_sources: false,
                }),
            })
            .unwrap();
        app.drain_updates(&ctx);

        assert!(!app.state.busy);
        assert!(app.state.queue_paused);
        assert_eq!(app.state.queue_failed, 0);
        assert_eq!(app.state.queue_completed, 1);
        assert_eq!(
            app.state.last_action.as_ref().unwrap().summary,
            "raced done"
        );
        assert!(!app.is_active_job_cancelled());
        assert!(!app.maybe_start_next_queued_job(&ctx));
        assert_eq!(std::fs::read(&precious).unwrap(), b"do not wipe");
    }

    #[test]
    fn scoped_workers_honor_cancel_for_integrity_inspect_diff_and_wipe_sources() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("keep_unwiped.txt");
        std::fs::write(&src, b"keep this payload").unwrap();
        let vault_a = dir.path().join("a.vault");
        let vault_b = dir.path().join("b.vault");

        let no_cancel = Arc::new(AtomicBool::new(false));
        let opts = rpm_core::EncryptOptions {
            kdf: rpm_core::KdfParams::fast_test(),
            compressed: false,
            ..Default::default()
        };
        rpm_storage::encrypt_sources_v5(
            std::slice::from_ref(&src),
            &vault_a,
            b"TestPass!1",
            &opts,
            Arc::new(|_, _| {}),
            Arc::clone(&no_cancel),
            |_| {},
        )
        .unwrap();
        rpm_storage::encrypt_sources_v5(
            std::slice::from_ref(&src),
            &vault_b,
            b"TestPass!1",
            &opts,
            Arc::new(|_, _| {}),
            Arc::clone(&no_cancel),
            |_| {},
        )
        .unwrap();

        let ctx = egui::Context::default();
        let scope = worker::WorkerScope {
            epoch: 7,
            job_id: 99,
        };
        let pre_cancel = Arc::new(AtomicBool::new(true));
        let expect_cancelled = |rx: &mpsc::Receiver<WorkerUpdate>| {
            let msg = rx.recv_timeout(Duration::from_secs(10)).unwrap();
            match msg {
                WorkerUpdate::Scoped {
                    epoch,
                    job_id,
                    update,
                } => {
                    assert_eq!(epoch, scope.epoch);
                    assert_eq!(job_id, scope.job_id);
                    match *update {
                        WorkerUpdate::Error(err) => {
                            assert_eq!(err, crate::i18n::EN.status_cancelled);
                        }
                        other => panic!("expected cancelled Error, got {other:?}"),
                    }
                }
                other => panic!("expected Scoped update, got {other:?}"),
            }
        };

        // 1. QueuedJobKind::IntegrityCheck propagates cancel
        let (tx, rx) = mpsc::channel();
        worker::spawn_queued_job_scoped(
            ctx.clone(),
            tx,
            Arc::clone(&pre_cancel),
            Some(scope),
            crate::queue::QueuedJob {
                id: 1,
                label: "verify".into(),
                kind: crate::queue::QueuedJobKind::IntegrityCheck {
                    path: vault_a.clone(),
                },
            },
            2,
            AppLanguage::En,
        );
        expect_cancelled(&rx);

        // 2. Inspect propagates cancel
        let (tx, rx) = mpsc::channel();
        worker::spawn_inspect_scoped(
            ctx.clone(),
            tx,
            Arc::clone(&pre_cancel),
            Some(scope),
            vault_a.clone(),
            false,
            Zeroizing::new("TestPass!1".into()),
            None,
            2,
            AppLanguage::En,
        );
        expect_cancelled(&rx);

        // 3. Vault Diff propagates cancel
        let (tx, rx) = mpsc::channel();
        worker::spawn_vault_diff_scoped_with_options(
            ctx.clone(),
            tx,
            Arc::clone(&pre_cancel),
            Some(scope),
            worker::VaultDiffTarget {
                path: vault_a,
                use_recovery: false,
                secret: Zeroizing::new("TestPass!1".into()),
                keyfile: None,
            },
            worker::DiffTargetB::Vault(worker::VaultDiffTarget {
                path: vault_b,
                use_recovery: false,
                secret: Zeroizing::new("TestPass!1".into()),
                keyfile: None,
            }),
            false,
            2,
            Default::default(),
            AppLanguage::En,
        );
        expect_cancelled(&rx);

        // 4. Encrypt with secure_wipe=true honors cancel without wiping source
        let (tx, rx) = mpsc::channel();
        worker::spawn_encrypt_scoped(
            Default::default(),
            ctx,
            tx,
            Arc::clone(&pre_cancel),
            Some(scope),
            vec![src.clone()],
            Zeroizing::new("TestPass!1".into()),
            rpm_core::generate_recovery_entropy(),
            None,
            Some(dir.path().to_path_buf()),
            None,
            false,
            None,
            None,
            false,
            false,
            true,
            1,
            rpm_core::KdfParams::fast_test(),
            2,
            AppLanguage::En,
        );
        expect_cancelled(&rx);
        assert_eq!(std::fs::read(&src).unwrap(), b"keep this payload");
    }

    #[test]
    fn clear_sensitive_session_fences_stale_updates_cancels_workers_and_preserves_clipboard() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        let clip_deadline = Instant::now() + Duration::from_secs(20);
        app.state.clipboard_deadline = Some(clip_deadline);
        app.state.inspect.vault_path = "secret.vault".into();
        app.state.encrypt.preflight_scanning = true;
        let preflight_cancel = Arc::new(AtomicBool::new(false));
        app.state.encrypt.preflight_scan_cancel = Some(Arc::clone(&preflight_cancel));

        let (old_scope, old_job_cancel) = app.state.begin_busy_job("inspecting", &app.cancel);
        app.state.active_queue_job = Some("queued secret".into());
        app.state
            .enqueue_job(crate::queue::QueuedJobKind::IntegrityCheck {
                path: PathBuf::from("secret.vault"),
            });

        let old_epoch = app.state.session_epoch();
        app.clear_sensitive_session(SessionClearReason::ManualPanic);

        assert!(app.cancel.load(Ordering::Relaxed));
        assert!(old_job_cancel.load(Ordering::Relaxed));
        assert!(preflight_cancel.load(Ordering::Relaxed));
        assert!(!app.state.encrypt.preflight_scanning);
        assert_eq!(app.state.session_epoch(), old_epoch + 1);
        assert_eq!(app.state.active_job_id(), 0);
        assert!(app.state.active_queue_job.is_none());
        assert!(app.state.job_queue.is_empty());
        assert!(!app.state.busy);
        assert!(!app.state.has_sensitive_session_data());
        assert_eq!(
            app.state.clipboard_deadline,
            Some(clip_deadline),
            "clipboard-safe clear must never alter clipboard_deadline"
        );

        let default_ins = app.state.inspect.results.clone();
        let default_diff = app.state.diff.results.clone();
        let panic_status = app.state.status.clone();

        let stale_updates = vec![
            WorkerUpdate::Log("LEAKED PATH /secret/file".into()),
            WorkerUpdate::Progress(crate::progress::TransferSnapshot {
                fraction: 0.88,
                bytes_done: 88,
                bytes_total: 100,
                bytes_per_sec: None,
                eta: None,
                item_index: None,
            }),
            WorkerUpdate::InspectDone {
                text: "LEAKED MANIFEST".into(),
                status: "unlocked".into(),
                manifest: vec![rpm_core::FileManifestEntry {
                    path: "top_secret.pdf".into(),
                    size: 123,
                    modified_unix: 0,
                }],
                vault_path: PathBuf::from("secret.vault"),
            },
            WorkerUpdate::AuditDone(Default::default()),
            WorkerUpdate::DiffDone {
                export: Default::default(),
                text: "LEAKED DIFF".into(),
                status: "diffed".into(),
            },
            WorkerUpdate::IntegrityDone {
                text: "LEAKED INTEGRITY".into(),
                ok: true,
                sha256_only: false,
                vault_path: "a.vault".into(),
            },
            WorkerUpdate::EncryptDone {
                status: "LEAKED ENC".into(),
                output_path: PathBuf::from("leaked.vault"),
                warning: false,
                keep_sources: false,
            },
            WorkerUpdate::DecryptDone {
                status: "LEAKED DEC".into(),
                output_path: Some(PathBuf::from("leaked_dir")),
            },
            WorkerUpdate::RepairDone {
                text: "LEAKED REPAIR".into(),
                vault_path: PathBuf::from("leaked.vault"),
            },
            WorkerUpdate::RekeyDone {
                status: "LEAKED REKEY".into(),
                vault_path: PathBuf::from("leaked.vault"),
            },
            WorkerUpdate::SplitDone {
                status: "LEAKED SPLIT".into(),
                first_part: PathBuf::from("leaked.vault.001"),
            },
            WorkerUpdate::JoinDone {
                status: "LEAKED JOIN".into(),
                output_path: PathBuf::from("leaked.vault"),
            },
            WorkerUpdate::PreviewDone {
                gen: 1,
                path: "leaked.txt".into(),
                bytes: Zeroizing::new(b"leaked".to_vec()),
                status: "ready".into(),
            },
            WorkerUpdate::PreviewError {
                gen: 1,
                message: "leaked err".into(),
                cancelled: false,
            },
            WorkerUpdate::Error("LEAKED ERROR".into()),
            WorkerUpdate::SourceScanDone {
                gen: app.state.encrypt.preflight_scan_gen,
                outer: crate::estimator::SourceSizeSummary {
                    file_count: 7,
                    raw_bytes: 777,
                    ..Default::default()
                },
                hidden: crate::estimator::SourceSizeSummary::default(),
            },
        ];
        for stale in stale_updates {
            app.tx
                .send(WorkerUpdate::Scoped {
                    epoch: old_scope.epoch,
                    job_id: old_scope.job_id,
                    update: Box::new(stale),
                })
                .unwrap();
        }
        app.drain_updates(&ctx);

        assert!(app.state.logs.is_empty());
        assert_eq!(app.state.inspect.results, default_ins);
        assert!(app.state.inspect.manifest.is_empty());
        assert_eq!(app.state.diff.results, default_diff);
        assert!(app.state.audit.report.is_none());
        assert!(app.state.last_action.is_none());
        assert!(app.state.inspect.preview.is_none());
        assert!(app.state.transfer.is_none());
        assert_eq!(app.state.progress, 0.0);
        assert_eq!(app.state.status, panic_status);
        assert_eq!(app.state.encrypt.preflight_outer.file_count, 0);

        // Starting a fresh job in the new epoch must NEVER un-cancel the old worker's token.
        let (new_scope, new_job_cancel) = app.state.begin_transfer_job("fresh job", &app.cancel);
        assert!(old_job_cancel.load(Ordering::Relaxed));
        assert!(!new_job_cancel.load(Ordering::Relaxed));
        assert_ne!(new_scope.epoch, old_scope.epoch);
    }

    #[test]
    fn abandoned_preview_progress_does_not_overwrite_new_job_progress() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.select_tab(Tab::Inspect);

        let (gen1, scope1, cancel1) = app.state.begin_preview_job("loading preview", &app.cancel);
        assert!(app.state.busy);

        // User abandons preview via Esc / tab switch
        assert!(app.state.clear_preview_and_busy());
        assert!(cancel1.load(Ordering::Relaxed));
        assert!(!app.state.busy);

        // User starts a new Encrypt transfer job
        let (scope2, _cancel2) = app.state.begin_transfer_job("encrypting", &app.cancel);
        assert_ne!(scope1.job_id, scope2.job_id);

        // Job 2 reports 25% progress
        app.tx
            .send(WorkerUpdate::Scoped {
                epoch: scope2.epoch,
                job_id: scope2.job_id,
                update: Box::new(WorkerUpdate::Progress(crate::progress::TransferSnapshot {
                    fraction: 0.25,
                    bytes_done: 25,
                    bytes_total: 100,
                    bytes_per_sec: None,
                    eta: None,
                    item_index: None,
                })),
            })
            .unwrap();
        app.drain_updates(&ctx);
        assert!((app.state.progress - 0.25).abs() < 1e-6);

        // Abandoned preview thread emits late 99% Progress + PreviewError
        app.tx
            .send(WorkerUpdate::Scoped {
                epoch: scope1.epoch,
                job_id: scope1.job_id,
                update: Box::new(WorkerUpdate::Progress(crate::progress::TransferSnapshot {
                    fraction: 0.99,
                    bytes_done: 99,
                    bytes_total: 100,
                    bytes_per_sec: None,
                    eta: None,
                    item_index: None,
                })),
            })
            .unwrap();
        app.tx
            .send(WorkerUpdate::Scoped {
                epoch: scope1.epoch,
                job_id: scope1.job_id,
                update: Box::new(WorkerUpdate::PreviewError {
                    gen: gen1,
                    message: "cancelled".into(),
                    cancelled: true,
                }),
            })
            .unwrap();
        app.drain_updates(&ctx);

        assert!(
            app.state.busy,
            "abandoned preview must not clear new job's busy flag"
        );
        assert!(
            (app.state.progress - 0.25).abs() < 1e-6,
            "abandoned preview overwrote new job's progress: {}",
            app.state.progress
        );
        assert_eq!(app.state.transfer.unwrap().bytes_done, 25);
    }

    #[test]
    fn guarded_worker_panic_emits_error_and_releases_busy_state() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.config.language = AppLanguage::En;
        let (scope, _job_cancel) = app.state.begin_busy_job("running", &app.cancel);
        assert!(app.state.busy);

        worker::spawn_guarded_worker(
            app.tx.clone(),
            ctx.clone(),
            Some(scope),
            AppLanguage::En,
            || {
                panic!("simulated worker panic");
            },
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        while app.state.busy && Instant::now() < deadline {
            app.drain_updates(&ctx);
            std::thread::sleep(Duration::from_millis(10));
        }
        app.drain_updates(&ctx);

        assert!(!app.state.busy, "worker panic left state.busy stuck true");
        assert!(app.state.is_error);
        assert!(
            app.state.status.contains("simulated worker panic"),
            "unexpected status: {}",
            app.state.status
        );
        assert!(app
            .state
            .logs
            .iter()
            .any(|l| l.contains("simulated worker panic")));
    }

    pub(crate) fn run_frame(ctx: &egui::Context, app: &mut RpmApp, events: Vec<egui::Event>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                egui::vec2(1280.0, 800.0),
            )),
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| app.render_ui(ui));
        out.textures_delta.clear();
    }

    #[test]
    fn raw_input_ctrl_l_esc_and_idle_timeout_during_pending_preview_end_to_end() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let precious = dir.path().join("precious_raw.txt");
        std::fs::write(&precious, b"never auto-wipe").unwrap();

        // 1. Real Ctrl+L RawInput clears sensitive session, cancels active job, preserves clipboard,
        //    and fences stale updates on the next full frame.
        let mut app = isolated_app();
        let clip_deadline = Instant::now() + Duration::from_secs(25);
        app.state.clipboard_deadline = Some(clip_deadline);
        app.state.encrypt.password = "TopSecret!99".into();
        let (old_scope, old_cancel) = app.state.begin_busy_job("inspecting", &app.cancel);
        app.state.active_queue_job = Some("active secret job".into());

        run_frame(
            &ctx,
            &mut app,
            vec![egui::Event::Key {
                key: egui::Key::L,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::CTRL,
            }],
        );
        assert!(app.cancel.load(Ordering::Relaxed));
        assert!(old_cancel.load(Ordering::Relaxed));
        assert!(app.state.encrypt.password.is_empty());
        assert!(app.state.active_queue_job.is_none());
        assert!(!app.state.busy);
        assert_eq!(app.state.clipboard_deadline, Some(clip_deadline));

        app.tx
            .send(WorkerUpdate::Scoped {
                epoch: old_scope.epoch,
                job_id: old_scope.job_id,
                update: Box::new(WorkerUpdate::InspectDone {
                    text: "LEAKED".into(),
                    status: "unlocked".into(),
                    manifest: vec![],
                    vault_path: PathBuf::from("secret.vault"),
                }),
            })
            .unwrap();
        run_frame(&ctx, &mut app, vec![]);
        assert!(!app.state.inspect.results.contains("LEAKED"));

        // 2. Real Esc RawInput during an active queued job immediately pauses queue so
        //    maybe_start_next_queued_job at frame end never starts waiting secure_wipe job.
        let mut app2 = isolated_app();
        app2.state
            .enqueue_job(crate::queue::QueuedJobKind::Encrypt {
                filter: Default::default(),
                sources: vec![precious.clone()],
                password: Zeroizing::new("WipePass!1".into()),
                recovery_entropy: rpm_core::generate_recovery_entropy(),
                keyfile: None,
                keyfile_hash: None,
                output_dir: Some(dir.path().to_path_buf()),
                planned_output: None,
                compress: false,
                container_size_bytes: None,
                split_part_bytes: None,
                stealth: false,
                reed_solomon: false,
                secure_wipe: true,
                wipe_passes: 1,
                kdf: rpm_core::KdfParams::fast_test(),
            });
        let (q_scope, q_cancel) = app2
            .state
            .begin_transfer_job("queued running", &app2.cancel);
        app2.state.active_queue_job = Some("job 1".into());
        run_frame(
            &ctx,
            &mut app2,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(q_cancel.load(Ordering::Relaxed));
        assert!(app2.state.queue_paused);

        // Even when the cancelled queued job races with EncryptDone on the next frame,
        // `render_ui` (including `maybe_start_next_queued_job`) must NOT start the waiting wipe job.
        app2.tx
            .send(WorkerUpdate::Scoped {
                epoch: q_scope.epoch,
                job_id: q_scope.job_id,
                update: Box::new(WorkerUpdate::EncryptDone {
                    status: "raced".into(),
                    output_path: dir.path().join("raced.vault"),
                    warning: false,
                    keep_sources: false,
                }),
            })
            .unwrap();
        run_frame(&ctx, &mut app2, vec![]);
        assert!(!app2.state.busy);
        assert!(app2.state.queue_paused);
        assert_eq!(app2.state.job_queue.len(), 1);
        assert_eq!(std::fs::read(&precious).unwrap(), b"never auto-wipe");

        // 3. Idle timeout firing during a pending preview inside `render_ui` cancels and
        //    epoch-fences the abandoned preview without touching `clipboard_deadline`.
        let mut app3 = isolated_app();
        app3.state.config.idle_clear_minutes = 1;
        let clip3 = Instant::now() + Duration::from_secs(20);
        app3.state.clipboard_deadline = Some(clip3);
        app3.state.select_tab(Tab::Inspect);
        let (prev_gen, prev_scope, prev_cancel) = app3
            .state
            .begin_preview_job("loading preview", &app3.cancel);
        app3.state.last_activity = Instant::now() - Duration::from_secs(120);

        run_frame(&ctx, &mut app3, vec![]);
        assert!(prev_cancel.load(Ordering::Relaxed));
        assert!(app3.cancel.load(Ordering::Relaxed));
        assert!(!app3.state.busy);
        assert!(app3.state.inspect.preview_pending.is_none());
        assert_eq!(app3.state.clipboard_deadline, Some(clip3));

        app3.tx
            .send(WorkerUpdate::Scoped {
                epoch: prev_scope.epoch,
                job_id: prev_scope.job_id,
                update: Box::new(WorkerUpdate::PreviewDone {
                    gen: prev_gen,
                    path: "secret.txt".into(),
                    bytes: Zeroizing::new(b"secret preview".to_vec()),
                    status: "ready".into(),
                }),
            })
            .unwrap();
        run_frame(&ctx, &mut app3, vec![]);
        assert!(app3.state.inspect.preview.is_none());
        assert_eq!(app3.state.clipboard_deadline, Some(clip3));
    }

    #[test]
    fn cancel_error_and_progress_fencing_and_waiting_queue_pause_and_modal_click_guard() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("queued_wipe.txt");
        std::fs::write(&src, b"keep safe").unwrap();

        // 1. Direct job running while a `secure_wipe: true` job waits in `job_queue`:
        //    `request_cancel` pauses queue, ignores subsequent `Progress`, and treats
        //    the worker's `Error(cancelled)` as clean non-error cancellation without
        //    auto-starting the waiting `secure_wipe` job.
        let mut app = isolated_app();
        app.state.config.language = AppLanguage::En;
        app.state.enqueue_job(crate::queue::QueuedJobKind::Encrypt {
            filter: Default::default(),
            sources: vec![src.clone()],
            password: Zeroizing::new("WaitWipe!1".into()),
            recovery_entropy: rpm_core::generate_recovery_entropy(),
            keyfile: None,
            keyfile_hash: None,
            output_dir: Some(dir.path().to_path_buf()),
            planned_output: None,
            compress: false,
            container_size_bytes: None,
            split_part_bytes: None,
            stealth: false,
            reed_solomon: false,
            secure_wipe: true,
            wipe_passes: 1,
            kdf: rpm_core::KdfParams::fast_test(),
        });
        let (scope, job_cancel) = app.state.begin_transfer_job("direct running", &app.cancel);
        app.state.progress = 0.30;
        app.request_cancel();
        assert!(job_cancel.load(Ordering::Relaxed));
        assert!(app.state.queue_paused);

        app.tx
            .send(WorkerUpdate::Scoped {
                epoch: scope.epoch,
                job_id: scope.job_id,
                update: Box::new(WorkerUpdate::Progress(crate::progress::TransferSnapshot {
                    fraction: 0.99,
                    bytes_done: 99,
                    bytes_total: 100,
                    bytes_per_sec: None,
                    eta: None,
                    item_index: None,
                })),
            })
            .unwrap();
        app.drain_updates(&ctx);
        assert!(
            (app.state.progress - 0.30).abs() < 1e-6,
            "progress advanced after request_cancel: {}",
            app.state.progress
        );

        app.tx
            .send(WorkerUpdate::Scoped {
                epoch: scope.epoch,
                job_id: scope.job_id,
                update: Box::new(WorkerUpdate::Error(crate::i18n::EN.status_cancelled.into())),
            })
            .unwrap();
        let logs_before = app.state.logs.len();
        run_frame(&ctx, &mut app, vec![]);
        assert!(!app.state.busy);
        assert!(
            !app.state.is_error,
            "user cancel must not show error banner"
        );
        assert_eq!(app.state.status, crate::i18n::EN.status_cancelled);
        assert_eq!(
            app.state.logs.len(),
            logs_before,
            "user cancel must not log ERROR line"
        );
        assert!(app.state.queue_paused);
        assert_eq!(app.state.job_queue.len(), 1);
        assert_eq!(std::fs::read(&src).unwrap(), b"keep safe");

        // 2. Clicking btn_cancel during a pending preview then pressing Esc clears legacy `cancel`.
        let mut app2 = isolated_app();
        app2.state.select_tab(Tab::Inspect);
        let (_g, _s, _c) = app2.state.begin_preview_job("loading", &app2.cancel);
        app2.request_cancel();
        assert!(app2.cancel.load(Ordering::Relaxed));
        run_frame(
            &ctx,
            &mut app2,
            vec![egui::Event::Key {
                key: egui::Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }],
        );
        assert!(!app2.state.busy);
        assert!(!app2.cancel.load(Ordering::Relaxed));

        // 3. Recovery confirmation modal rendered in full `render_ui` while `busy == true`:
        //    synthetic pointer click across the modal cannot launch a second worker or clear `cancel`.
        let mut app3 = isolated_app();
        app3.state.encrypt.sources = vec![src.clone()];
        app3.state.encrypt.password = "ModalPass!1".into();
        app3.state.encrypt.confirm_password = "ModalPass!1".into();
        let (busy_scope, busy_cancel) = app3.state.begin_transfer_job("active work", &app3.cancel);
        app3.cancel.store(true, Ordering::Relaxed);
        app3.state.encrypt.recovery_prompt = Some(crate::state::RecoveryPrompt {
            share_threshold: 2,
            share_total: 3,
            share_status: None,
            share_status_error: false,
            phrase: "abandon ".repeat(24),
            entropy: rpm_core::SecretKey::new([0x33; 32]),
            confirmed: true,
            queue_after_confirm: false,
            planned_output: None,
        });
        // Prime layout then click the start button of the modal.
        run_frame(&ctx, &mut app3, vec![]);
        let (_, metrics) = theme::capture_form_metrics(|| run_frame(&ctx, &mut app3, vec![]));
        let button = metrics.iter().rfind(|m| m.group == "dialog_main").unwrap();
        let (left, center) = (button.rect.left(), button.rect.center());
        for x in [left + 8.0, center.x, button.rect.right() - 8.0] {
            run_frame(
                &ctx,
                &mut app3,
                vec![
                    egui::Event::PointerMoved(egui::pos2(x, center.y)),
                    egui::Event::PointerButton {
                        pos: egui::pos2(x, center.y),
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: egui::Modifiers::NONE,
                    },
                    egui::Event::PointerButton {
                        pos: egui::pos2(x, center.y),
                        button: egui::PointerButton::Primary,
                        pressed: false,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert_eq!(app3.state.active_job_id(), busy_scope.job_id);
        assert!(app3.state.busy);
        assert!(app3.state.encrypt.recovery_prompt.is_some());
        assert!(app3.cancel.load(Ordering::Relaxed));
        assert!(!busy_cancel.load(Ordering::Relaxed));
    }

    #[test]
    fn preview_and_source_scan_worker_panics_recover_cleanly_without_stalling_ui() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();
        app.state.config.language = AppLanguage::En;
        app.state.select_tab(Tab::Inspect);

        // 1. Panicking preview worker emits PreviewError and clears busy + preview_pending.
        let (gen, scope, _cancel) = app.state.begin_preview_job("loading", &app.cancel);
        assert!(app.state.busy);
        assert!(app.state.inspect.preview_pending.is_some());
        worker::spawn_guarded_preview_worker(
            app.tx.clone(),
            ctx.clone(),
            Some(scope),
            gen,
            AppLanguage::En,
            || panic!("injected preview panic"),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.state.busy && Instant::now() < deadline {
            app.drain_updates(&ctx);
            std::thread::sleep(Duration::from_millis(10));
        }
        app.drain_updates(&ctx);
        assert!(!app.state.busy);
        assert!(app.state.inspect.preview_pending.is_none());
        assert!(app.state.is_error);
        assert!(app.state.status.contains("injected preview panic"));

        // 2. Panicking preflight source-scan worker emits SourceScanDone and clears preflight_scanning.
        app.state.encrypt.preflight_scan_gen = 11;
        app.state.encrypt.preflight_scanning = true;
        let scan_cancel = Arc::new(AtomicBool::new(false));
        app.state.encrypt.preflight_scan_cancel = Some(Arc::clone(&scan_cancel));
        worker::spawn_guarded_source_scan_worker(
            app.tx.clone(),
            ctx.clone(),
            scan_cancel,
            11,
            Some(worker::WorkerScope {
                epoch: app.state.session_epoch(),
                job_id: 0,
            }),
            || panic!("injected source scan panic"),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while app.state.encrypt.preflight_scanning && Instant::now() < deadline {
            app.drain_updates(&ctx);
            std::thread::sleep(Duration::from_millis(10));
        }
        app.drain_updates(&ctx);
        assert!(
            !app.state.encrypt.preflight_scanning,
            "panicking source scan left preflight_scanning stuck true"
        );
    }

    #[test]
    fn live_encrypt_with_secure_wipe_honors_mid_flight_cancel_without_encrypt_done() {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let out_dir = dir.path().join("vault_out");
        std::fs::create_dir(&out_dir).unwrap();
        let sub = dir.path().join("nested_folder");
        std::fs::create_dir(&sub).unwrap();

        // Create multi-file + subfolder sources (~10 MiB of incompressible data) so encryption
        // spans multiple AEAD chunks even in optimized --release builds and deterministically
        // yields mid-flight progress ticks before completion.
        let mut sources = Vec::new();
        let mut chunk_data = vec![0u8; 2 * 1024 * 1024];
        let mut prng: u64 = 0x9E37_79B9_7F4A_7C15;
        for byte in &mut chunk_data {
            prng ^= prng << 13;
            prng ^= prng >> 7;
            prng ^= prng << 17;
            *byte = (prng & 0xFF) as u8;
        }
        for i in 0..4usize {
            let p = dir.path().join(format!("file_{i}.bin"));
            std::fs::write(&p, &chunk_data).unwrap();
            sources.push(p);
        }
        let nested_file = sub.join("deep.bin");
        std::fs::write(&nested_file, &chunk_data).unwrap();
        sources.push(sub.clone());

        let mut app = isolated_app();
        app.state.config.language = AppLanguage::En;
        let (scope, job_cancel) = app.state.begin_transfer_job("encrypting", &app.cancel);
        worker::spawn_encrypt_scoped(
            Default::default(),
            ctx.clone(),
            app.tx.clone(),
            job_cancel,
            Some(scope),
            sources.clone(),
            Zeroizing::new("LiveWipe!1".into()),
            rpm_core::generate_recovery_entropy(),
            None,
            Some(out_dir.clone()),
            None,
            true,
            None,
            None,
            false,
            false,
            true,
            3,
            rpm_core::KdfParams::fast_test(),
            2,
            AppLanguage::En,
        );

        let mut cancelled_sent = false;
        let deadline = Instant::now() + Duration::from_secs(30);
        while app.state.busy && Instant::now() < deadline {
            app.drain_updates(&ctx);
            if !cancelled_sent && app.state.progress > 0.0 {
                app.request_cancel();
                cancelled_sent = true;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        if !cancelled_sent {
            app.request_cancel();
            app.drain_updates(&ctx);
        }
        assert!(!app.state.busy);
        assert!(
            cancelled_sent,
            "expected live encrypt progress tick before completion"
        );
        assert!(!app.state.is_error);
        assert_eq!(app.state.status, crate::i18n::EN.status_cancelled);
        assert!(
            app.state.last_action.is_none(),
            "cancelled encrypt must never publish EncryptDone / last_action"
        );
        // Because encryption was cancelled mid-stream before commit, every source file must remain intact.
        for p in &sources {
            assert!(
                p.exists(),
                "source {} was unexpectedly deleted on cancelled encrypt",
                p.display()
            );
        }
    }

    #[test]
    fn sidebar_and_central_panel_widths_stay_stable_across_frames_and_tabs() {
        let mut failures = Vec::new();
        for (lang, theme_mode, viewport_w) in [
            (AppLanguage::Tr, ThemeMode::Dark, 1080.0_f32),
            (AppLanguage::Tr, ThemeMode::Dark, 1280.0_f32),
            (AppLanguage::En, ThemeMode::Light, 1280.0_f32),
            (AppLanguage::En, ThemeMode::Dark, 1920.0_f32),
            (AppLanguage::Tr, ThemeMode::Dark, 860.0_f32),
        ] {
            let ctx = egui::Context::default();
            let mut app = isolated_app();
            app.state.config.language = lang;
            app.state.config.theme = theme_mode;
            app.state.encrypt.set_hidden_enabled(true);

            for tab in Tab::ALL {
                app.state.select_tab(tab);
                for frame in 0..15 {
                    let raw = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(viewport_w, 800.0),
                        )),
                        ..Default::default()
                    };
                    let mut out = ctx.run_ui(raw, |ui| {
                        app.render_ui(ui);
                    });
                    out.textures_delta.clear();
                    let expected_central = viewport_w - theme::RAIL_WIDTH;
                    if (app.last_sidebar_width - theme::RAIL_WIDTH).abs() > 2.0 {
                        failures.push(format!(
                            "sidebar drifted on {tab:?} ({lang:?}/{theme_mode:?} @{viewport_w}) frame {frame}: width={}",
                            app.last_sidebar_width
                        ));
                    }
                    if (app.last_central_width - expected_central).abs() > 4.0 {
                        failures.push(format!(
                            "central panel overflowed/squeezed on {tab:?} ({lang:?}/{theme_mode:?} @{viewport_w}) frame {frame}: width={} expected={expected_central}",
                            app.last_central_width
                        ));
                    }
                    if app.last_content_width > app.last_central_width - 30.0 {
                        failures.push(format!(
                            "content overflowed central panel on {tab:?} ({lang:?}/{theme_mode:?} @{viewport_w}) frame {frame}: content={} central={}",
                            app.last_content_width, app.last_central_width
                        ));
                    }
                }
            }
        }
        assert!(
            failures.is_empty(),
            "layout regressions ({}):\n{}",
            failures.len(),
            failures.into_iter().take(20).collect::<Vec<_>>().join("\n")
        );
    }

    /// Fields that belong together have one size and stand in one row or one column, and every
    /// button stays next to its field.
    fn encrypt_form_failures(
        grouped: &std::collections::BTreeMap<&'static str, Vec<theme::FormWidgetMetric>>,
        options_open: bool,
        what: &str,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let near = |a: f32, b: f32| (a - b).abs() <= 0.5;
        let get = |group: &str| grouped.get(group).map(Vec::as_slice).unwrap_or(&[]);
        for group in ["encrypt_creds", "encrypt_hidden_creds"] {
            let [password, eye, confirm] = get(group) else {
                out.push(format!("{group} is incomplete ({what})"));
                continue;
            };
            let (a, b) = (password.rect, confirm.rect);
            let same_size = near(a.width(), b.width()) && near(a.height(), b.height());
            if !same_size || !(near(a.min.y, b.min.y) || near(a.min.x, b.min.x)) {
                out.push(format!("{group} is uneven ({what}): {a:?} vs {b:?}"));
            }
            if !a.contains_rect(eye.rect) {
                out.push(format!("{group}: the eye left its field ({what})"));
            }
        }
        let headers = get("files_header");
        if headers.len() != 4 {
            out.push(format!("{} file headers ({what})", headers.len()));
        }
        for [title, button] in headers.as_chunks().0 {
            let (title, button) = (title.rect, button.rect);
            if title.max.x + 8.0 > button.min.x {
                out.push(format!(
                    "a title touches its buttons ({what}): {title:?} {button:?}"
                ));
            }
        }
        if options_open {
            let paths = get("encrypt_paths");
            if paths.len() != 6 {
                out.push(format!("{} path widgets ({what})", paths.len()));
            }
            for [field, button] in paths.as_chunks().0 {
                let (field, button) = (field.rect, button.rect);
                let base = paths[0].rect;
                if !near(field.width(), base.width())
                    || !near(field.height(), button.height())
                    || !near(field.center().y, button.center().y)
                    || button.min.x <= field.max.x
                {
                    out.push(format!("a path is uneven ({what}): {field:?} {button:?}"));
                }
            }
            match get("encrypt_opt_controls") {
                [a, b] if near(a.rect.max.x, b.rect.max.x) => {}
                other => out.push(format!("the two sizes are not aligned ({what}): {other:?}")),
            }
        }
        if get("encrypt_main").len() != 1 {
            out.push(format!("no main button ({what})"));
        }
        out
    }

    /// The password and the keyfile stand in two equal columns, or one below the other, and the
    /// buttons of the vault card share one row.
    fn vault_form_failures(
        tab: Tab,
        grouped: &std::collections::BTreeMap<&'static str, Vec<theme::FormWidgetMetric>>,
        words: bool,
        what: &str,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let near = |a: f32, b: f32| (a - b).abs() <= 0.5;
        let get = |group: &str| grouped.get(group).map(Vec::as_slice).unwrap_or(&[]);
        let (group, card) = match tab {
            Tab::Decrypt => ("decrypt_creds", 0),
            Tab::Inspect => ("inspect_top", 3),
            Tab::Rekey => ("rekey_old", 1),
            _ => return out,
        };
        let has_words = words && tab != Tab::Rekey;
        if has_words && get("words").len() != 1 {
            out.push(format!("no field for the words ({what})"));
        }
        out.extend(unlock_failures(get(group), group, has_words, what));
        let buttons = get("vault_card");
        let same_row = |m: &theme::FormWidgetMetric| {
            near(m.rect.center().y, buttons[0].rect.center().y)
                && near(m.rect.height(), buttons[0].rect.height())
        };
        if buttons.len() != card || !buttons.iter().all(same_row) {
            out.push(format!("the vault card is uneven ({what}): {buttons:?}"));
        }
        if get("page_main").len() + get("update_main").len() != 1 {
            out.push(format!("not one main button ({what})"));
        }
        out
    }

    /// Password with its eye, and the keyfile with its button: two fields of the same size that
    /// stand next to each other or below each other. With the words there are none of them.
    fn unlock_failures(
        items: &[theme::FormWidgetMetric],
        group: &str,
        words: bool,
        what: &str,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let near = |a: f32, b: f32| (a - b).abs() <= 0.5;
        if words {
            if !items.is_empty() {
                out.push(format!("{group}: a password next to the words ({what})"));
            }
        } else if let [password, eye, keyfile, button] = items {
            let (a, b, button) = (password.rect, keyfile.rect, button.rect);
            if !near(a.width(), button.max.x - b.min.x)
                || !near(a.height(), b.height())
                || !(near(a.min.y, b.min.y) || near(a.min.x, b.min.x))
            {
                out.push(format!("{group} is uneven ({what}): {a:?} vs {b:?}"));
            }
            if !a.contains_rect(eye.rect) {
                out.push(format!("{group}: the eye left its field ({what})"));
            }
            if button.min.x <= b.max.x
                || !near(button.height(), b.height())
                || !near(button.center().y, b.center().y)
            {
                out.push(format!("{group}: the keyfile button is off ({what})"));
            }
        } else {
            out.push(format!("{group} is incomplete ({what})"));
        }
        out
    }

    /// Both sides of the comparison, the generator and the main button of every tool.
    fn tool_failures(
        grouped: &std::collections::BTreeMap<&'static str, Vec<theme::FormWidgetMetric>>,
        words: [bool; 2],
        folder: bool,
        what: &str,
    ) -> Vec<String> {
        let near = |a: f32, b: f32| (a - b).abs() <= 0.5;
        let get = |group: &str| grouped.get(group).map(Vec::as_slice).unwrap_or(&[]);
        let mut out = unlock_failures(get("diff_vault_a"), "diff_vault_a", words[0], what);
        let no_secret_b = words[1] || folder;
        let b = get("diff_vault_b");
        out.extend(unlock_failures(b, "diff_vault_b", no_secret_b, what));
        for (path, unlock) in [
            ("diff_path_a", "diff_vault_a"),
            ("diff_path_b", "diff_vault_b"),
        ] {
            let right = |group| get(group).iter().map(|m| m.rect.right()).reduce(f32::max);
            if right(unlock).is_some_and(|unlock| !near(unlock, right(path).unwrap_or(0.0))) {
                out.push(format!("{unlock} is not in line with its path ({what})"));
            }
        }
        match (get("diff_path_a"), get("diff_path_b")) {
            (a @ [_, _], b @ [_, _]) => {
                for (a, b) in a.iter().zip(b) {
                    if !near(a.rect.width(), b.rect.width()) {
                        out.push(format!("uneven sides ({what}): {a:?} vs {b:?}"));
                    }
                }
            }
            (a, b) => out.push(format!("incomplete sides ({what}): {a:?} {b:?}")),
        }
        if !matches!(get("pwgen"), [field, copy] if field.rect.contains_rect(copy.rect)) {
            out.push(format!("the copy button left its field ({what})"));
        }
        let mains = get("tool_main");
        let right = get("page_main").first().map_or(0.0, |m| m.rect.right());
        if mains.len() != 5 || mains.iter().any(|m| !near(m.rect.right(), right)) {
            out.push(format!(
                "the main buttons are not in line ({what}): {mains:?}"
            ));
        }
        out
    }

    fn settings_failures(
        grouped: &std::collections::BTreeMap<&'static str, Vec<theme::FormWidgetMetric>>,
        what: &str,
    ) -> Vec<String> {
        let controls = grouped.get("settings_controls").map(Vec::as_slice);
        let controls = controls.unwrap_or(&[]);
        let right = controls.first().map_or(0.0, |m| m.rect.right());
        if controls.len() == 9
            && controls
                .iter()
                .all(|m| (m.rect.right() - right).abs() <= 0.5)
        {
            return Vec::new();
        }
        vec![format!("uneven settings ({what}): {controls:?}")]
    }

    fn open_every_tool(state: &mut AppState) {
        state.pwgen.keyfile_open = true;
        state.shamir.open = true;
        state.diff.open = true;
        state.audit.open = true;
        state.split_join.open = true;
        state.settings_argon_open = true;
    }

    #[test]
    fn input_boxes_and_action_buttons_stay_symmetric_and_contained_across_tabs() {
        use std::collections::BTreeMap;

        let mut failures = Vec::new();
        let long_path = PathBuf::from(
            r"C:\Users\furak\Desktop\VeryLongNestedFolder\Turkish_Ölçü_Şifre_İstatistik\archive_2026_final_v2.vault",
        );

        let configs: &[(AppLanguage, ThemeMode, f32, u16)] = &[
            (AppLanguage::En, ThemeMode::Dark, 1080.0, 100),
            (AppLanguage::Tr, ThemeMode::Dark, 1080.0, 100),
            (AppLanguage::En, ThemeMode::Light, 1280.0, 100),
            (AppLanguage::Tr, ThemeMode::Dark, 860.0, 100),
            (AppLanguage::En, ThemeMode::Dark, 860.0, 100),
            (AppLanguage::Tr, ThemeMode::Light, 986.0, 100),
            (AppLanguage::En, ThemeMode::Dark, 1920.0, 100),
            (AppLanguage::Tr, ThemeMode::Dark, 1280.0, 80),
            (AppLanguage::En, ThemeMode::Dark, 1280.0, 120),
            (AppLanguage::Tr, ThemeMode::Dark, 1440.0, 150),
        ];

        let configs = [false, true]
            .into_iter()
            .flat_map(|wide| configs.iter().map(move |config| (wide, *config)));
        for (cfg_idx, (wide, (lang, theme_mode, viewport_w, scale_pct))) in configs.enumerate() {
            let ctx = egui::Context::default();
            crate::fonts::configure_test_fonts(&ctx, wide);
            let mut app = isolated_app();
            app.state.set_language(lang);
            app.state.config.theme = theme_mode;
            app.state.config.ui_scale_percent = scale_pct;

            // Alternate Show/Hide labels and Tree/Flat modes across configurations so both button
            // states ("Show"/"Hide", "Göster"/"Gizle") and manifest views are strictly verified.
            let show_pw = cfg_idx % 2 == 1;
            app.state.encrypt.show_password = show_pw;
            app.state.encrypt.show_hidden_password = !show_pw;
            app.state.decrypt.show_password = show_pw;
            app.state.inspect.show_password = show_pw;
            app.state.diff.show_password_a = show_pw;
            app.state.diff.show_password_b = !show_pw;
            app.state.rekey.show_password = show_pw;

            // Populate realistic & adversarial UI states across all tabs
            app.state.encrypt.show_options = true;
            app.state.encrypt.save_next_to_source = false;
            app.state.encrypt.output_dir = long_path.parent().unwrap().display().to_string();
            app.state.encrypt.sources = vec![long_path.clone()];
            app.state.encrypt.set_hidden_enabled(true);
            app.state.encrypt.hidden_sources = vec![long_path.clone()];
            app.state.encrypt.container_preset = crate::state::ContainerSizePreset::Custom;
            app.state.encrypt.split_preset = crate::state::SplitSizePreset::Custom;
            app.state.encrypt.keyfile = Some(long_path.clone());

            app.state.decrypt.vaults = vec![long_path.clone()];
            app.state.decrypt.output_dir = long_path.parent().unwrap().display().to_string();
            app.state.decrypt.keyfile = Some(long_path.clone());

            app.state.inspect.vault_path = long_path.display().to_string();
            app.state.inspect.keyfile = Some(long_path.clone());
            app.state.inspect.set_manifest(
                long_path.clone(),
                vec![
                    rpm_core::FileManifestEntry {
                        path: "docs/Ölçü_İstatistik.txt".into(),
                        size: 2048,
                        modified_unix: 1_700_000_000,
                    },
                    rpm_core::FileManifestEntry {
                        path: "photos/sample.png".into(),
                        size: 4096,
                        modified_unix: 1_700_000_100,
                    },
                ],
            );
            if show_pw {
                app.state.inspect.view_mode = crate::explorer::ManifestViewMode::Flat;
            }
            open_every_tool(&mut app.state);
            app.state.update.open = true;
            app.state.decrypt.show_options = true;
            app.state.rekey.vault_path = long_path.display().to_string();
            app.state.rekey.current_keyfile = Some(long_path.clone());
            app.state.rekey.keep_same_keyfile = false;
            app.state.rekey.new_keyfile = Some(long_path.clone());

            app.state.pwgen.generated = "AbcDef!23456#XyZ".into();
            app.state.last_action = Some(LastCompletedAction {
                tab: Tab::Encrypt,
                summary: format!("Encrypted: {}", long_path.display()),
                reveal_path: long_path.clone(),
                verify_vault: Some(long_path.clone()),
            });
            app.state.queue_paused = true;
            app.state
                .enqueue_job(crate::queue::QueuedJobKind::IntegrityCheck {
                    path: long_path.clone(),
                });

            let zoom = crate::state::ui_scale_zoom_factor(scale_pct);
            let logical_w = viewport_w / zoom;

            for tab in Tab::ALL {
                app.state.select_tab(tab);
                let mut final_metrics = Vec::new();
                for frame in 0..4 {
                    let raw = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(logical_w, 900.0),
                        )),
                        ..Default::default()
                    };
                    let (mut out, metrics) = theme::capture_form_metrics(|| {
                        ctx.run_ui(raw, |ui| {
                            app.render_ui(ui);
                        })
                    });
                    out.textures_delta.clear();
                    if frame == 3 {
                        final_metrics = metrics;
                    }
                }

                // Panel & content containment check against true viewport budget (even with populated/expanded states)
                let expected_central = logical_w - theme::RAIL_WIDTH;
                if app.last_central_width > expected_central + 4.0 {
                    failures.push(format!(
                        "central panel expanded on {tab:?} ({lang:?}/{theme_mode:?} @{viewport_w} scale={scale_pct}%): central={:.1} > expected={expected_central:.1}",
                        app.last_central_width
                    ));
                }
                if app.last_content_width > expected_central - 24.0 {
                    failures.push(format!(
                        "content overflow on {tab:?} ({lang:?}/{theme_mode:?} @{viewport_w} scale={scale_pct}%): content={:.1} expected_central={expected_central:.1}",
                        app.last_content_width
                    ));
                }
                if app.last_status_bar_width > logical_w + 2.0 {
                    failures.push(format!(
                        "status bar overflow on {tab:?} ({lang:?}/{theme_mode:?} @{viewport_w} scale={scale_pct}%): status_w={:.1} logical_w={logical_w:.1}",
                        app.last_status_bar_width
                    ));
                }

                // Group captured form widgets by group tag and assert pixel-exact symmetry
                let mut grouped: BTreeMap<&'static str, Vec<theme::FormWidgetMetric>> =
                    BTreeMap::new();
                for m in final_metrics {
                    grouped.entry(m.group).or_default().push(m);
                }

                // Verify expected groups & widget counts per tab
                let expected_counts: &[(&'static str, usize, usize)] = match tab {
                    Tab::Decrypt => &[("decrypt_out", 1, 1)],
                    Tab::Inspect => &[("inspect_extract", 1, 1), ("inspect_update", 1, 1)],
                    Tab::Rekey => &[("rekey_new_kf", 1, 1)],
                    Tab::Password => &[
                        ("diff_path_a", 1, 1),
                        ("diff_path_b", 1, 1),
                        ("tool_audit", 1, 1),
                        ("tool_split", 1, 1),
                        ("tool_split_to", 1, 1),
                    ],
                    Tab::Encrypt | Tab::Settings => &[],
                };

                for &(group, exp_inputs, exp_buttons) in expected_counts {
                    let items = grouped.get(group).map(Vec::as_slice).unwrap_or(&[]);
                    let inputs: Vec<egui::Rect> = items
                        .iter()
                        .filter(|m| !m.is_button)
                        .map(|m| m.rect)
                        .collect();
                    let buttons: Vec<egui::Rect> = items
                        .iter()
                        .filter(|m| m.is_button)
                        .map(|m| m.rect)
                        .collect();
                    if inputs.len() != exp_inputs || buttons.len() != exp_buttons {
                        failures.push(format!(
                            "{tab:?}/{group} ({lang:?} @{viewport_w} scale={scale_pct}%): expected {exp_inputs} inputs / {exp_buttons} buttons, got {}/{}",
                            inputs.len(),
                            buttons.len()
                        ));
                        continue;
                    }

                    // All TextEdits in the same form group must match left edge, width, right edge, and height.
                    let base_in = inputs[0];
                    for (idx, r) in inputs.iter().enumerate() {
                        if (r.min.x - base_in.min.x).abs() > 0.5
                            || (r.width() - base_in.width()).abs() > 0.5
                            || (r.max.x - base_in.max.x).abs() > 0.5
                            || (r.height() - base_in.height()).abs() > 0.5
                        {
                            failures.push(format!(
                                "{tab:?}/{group} input[{idx}] asymmetric ({lang:?} @{viewport_w} scale={scale_pct}%): {r:?} vs base {base_in:?}"
                            ));
                        }
                        if r.max.x > logical_w - 8.0 {
                            failures.push(format!(
                                "{tab:?}/{group} input[{idx}] overflows viewport ({lang:?} @{viewport_w} scale={scale_pct}%): max_x={:.1} > logical_w={:.1}",
                                r.max.x, logical_w
                            ));
                        }
                    }

                    // All trailing action Buttons in the same form group must match each other AND their paired TextEdit height.
                    let base_btn = buttons[0];
                    for (idx, b) in buttons.iter().enumerate() {
                        if (b.min.x - base_btn.min.x).abs() > 0.5
                            || (b.width() - base_btn.width()).abs() > 0.5
                            || (b.max.x - base_btn.max.x).abs() > 0.5
                            || (b.height() - base_btn.height()).abs() > 0.5
                        {
                            failures.push(format!(
                                "{tab:?}/{group} button[{idx}] asymmetric ({lang:?} @{viewport_w} scale={scale_pct}%): {b:?} vs base {base_btn:?}"
                            ));
                        }
                        if (b.height() - base_in.height()).abs() > 0.5 {
                            failures.push(format!(
                                "{tab:?}/{group} button[{idx}] height {:.1} != input height {:.1} ({lang:?} @{viewport_w} scale={scale_pct}%)",
                                b.height(),
                                base_in.height()
                            ));
                        }
                        if b.min.x <= base_in.max.x + 1.0 {
                            failures.push(format!(
                                "{tab:?}/{group} button[{idx}] overlaps input ({lang:?} @{viewport_w} scale={scale_pct}%): btn_min_x={:.1} <= in_max_x={:.1}",
                                b.min.x, base_in.max.x
                            ));
                        }
                        if b.max.x > logical_w - 8.0 {
                            failures.push(format!(
                                "{tab:?}/{group} button[{idx}] overflows viewport ({lang:?} @{viewport_w} scale={scale_pct}%): max_x={:.1} > logical_w={:.1}",
                                b.max.x, logical_w
                            ));
                        }
                        // Button vertical center must match one of the inputs on the same row.
                        let row_aligned = inputs
                            .iter()
                            .any(|in_r| (in_r.center().y - b.center().y).abs() <= 0.5);
                        if !row_aligned {
                            failures.push(format!(
                                "{tab:?}/{group} button[{idx}] vertical center {:.1} not aligned with any input ({lang:?} @{viewport_w} scale={scale_pct}%)",
                                b.center().y
                            ));
                        }
                    }
                }

                let what = format!("{tab:?} {lang:?} @{viewport_w} scale={scale_pct}%");
                failures.extend(vault_form_failures(tab, &grouped, false, &what));
                if tab == Tab::Password {
                    failures.extend(tool_failures(&grouped, [false; 2], false, &what));
                }
                if tab == Tab::Encrypt {
                    let what = format!("{lang:?} @{viewport_w} scale={scale_pct}%");
                    failures.extend(encrypt_form_failures(&grouped, true, &what));
                }
                if tab == Tab::Settings {
                    failures.extend(settings_failures(&grouped, &what));
                }
                if let Some(inline_edits) = grouped.get("inline_inputs") {
                    let expected_h = inline_edits[0].rect.height();
                    for (idx, m) in inline_edits.iter().enumerate() {
                        if m.rect.height() < 27.5 || (m.rect.height() - expected_h).abs() > 1.0 {
                            failures.push(format!(
                                "{tab:?} inline_input[{idx}] height {:.1} not uniform/control-sized (expected ~{expected_h:.1}, >=28) ({lang:?} @{viewport_w} scale={scale_pct}%)",
                                m.rect.height()
                            ));
                        }
                        if m.rect.max.x > logical_w - 8.0 {
                            failures.push(format!(
                                "{tab:?} inline_input[{idx}] overflows viewport ({lang:?} @{viewport_w} scale={scale_pct}%): max_x={:.1} > logical_w={logical_w:.1}",
                                m.rect.max.x
                            ));
                        }
                    }
                }
            }
        }

        assert!(
            failures.is_empty(),
            "form symmetry/layout regressions ({}):\n{}",
            failures.len(),
            failures.into_iter().take(25).collect::<Vec<_>>().join("\n")
        );
    }

    #[test]
    fn password_tab_transfers_invalidate_confirmed_recovery() {
        for keyfile in [false, true] {
            let ctx = egui::Context::default();
            let mut state = AppState::from_config(AppConfig::default(), None);
            let (tx, _rx) = mpsc::channel();
            let cancel = Arc::new(AtomicBool::new(false));
            state.select_tab(Tab::Password);
            state.encrypt.recovery_prompt = Some(crate::state::RecoveryPrompt {
                share_threshold: 2,
                share_total: 3,
                share_status: None,
                share_status_error: false,
                phrase: "abandon ".repeat(24),
                entropy: rpm_core::SecretKey::new([0x33; 32]),
                confirmed: true,
                queue_after_confirm: false,
                planned_output: None,
            });
            if keyfile {
                state.pwgen.last_keyfile_path = Some("test.key".into());
                state.pwgen.keyfile_open = true;
            } else {
                state.pwgen.generated = "generated password".into();
            }
            let s = state.strings();
            // Render the tab in isolation so the stale prompt cannot intercept the click.
            let mut frame = |events| {
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1000.0, 800.0),
                    )),
                    events,
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| {
                    tabs::tools::ui(ui, &ctx, &mut state, &tx, &cancel);
                });
                out.textures_delta.clear();
                out.shapes
            };
            let pos = frame(vec![])
                .iter()
                .find_map(|shape| match &shape.shape {
                    egui::Shape::Text(t) if t.galley.text() == s.btn_use_in_encrypt => {
                        Some(t.visual_bounding_rect().center())
                    }
                    _ => None,
                })
                .expect("transfer button");
            let click = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            frame(vec![
                egui::Event::PointerMoved(pos),
                click(true),
                click(false),
            ]);
            assert!(state.encrypt.recovery_prompt.is_none());
            assert_eq!(state.active_tab, Tab::Encrypt);
            if keyfile {
                assert_eq!(state.encrypt.keyfile, state.pwgen.last_keyfile_path);
                assert_eq!(state.status, s.status_keyfile_transferred);
            } else {
                assert_eq!(state.encrypt.password, state.pwgen.generated);
                assert_eq!(state.encrypt.confirm_password, state.pwgen.generated);
                assert_eq!(state.status, s.status_pw_transferred);
            }
        }
    }

    #[test]
    fn narrow_scaled_hidpi_long_inputs_recovery_and_tree_manifest_stay_contained_and_symmetric() {
        use std::collections::BTreeMap;

        let mut failures = Vec::new();
        let long_unbreakable_path = PathBuf::from(format!(
            r"C:\Users\furak\Desktop\{}\archive_2026_final.vault",
            "VeryLongSingleFolderSegmentWithoutSpaces_0123456789".repeat(4)
        ));
        let long_manifest_folder = "VeryLongFolderSegmentWithoutSpaces_0123456789".repeat(3);
        let long_manifest_path = format!(
            "{long_manifest_folder}/{}_report_2026.txt",
            "LongManifestFileWithoutSpaces".repeat(4)
        );

        let configs: &[(AppLanguage, ThemeMode, f32, u16, f32, bool)] = &[
            (AppLanguage::Tr, ThemeMode::Dark, 1080.0, 150, 1.0, false),
            (AppLanguage::En, ThemeMode::Dark, 1080.0, 150, 1.25, true),
            (AppLanguage::Tr, ThemeMode::Dark, 860.0, 120, 1.0, false),
            (AppLanguage::En, ThemeMode::Dark, 860.0, 150, 1.5, true),
            (AppLanguage::Tr, ThemeMode::Light, 860.0, 150, 1.5, true),
            (AppLanguage::Tr, ThemeMode::Dark, 860.0, 150, 1.5, false),
            (AppLanguage::En, ThemeMode::Light, 860.0, 150, 2.0, true),
            (AppLanguage::Tr, ThemeMode::Dark, 860.0, 100, 1.25, false),
        ];

        // Both kinds of target B, each with the fonts of this system and with a wide one.
        let cases = (0..configs.len() * 4).map(|i| (i, configs[i % configs.len()]));
        for (case, (lang, theme_mode, viewport_w, scale_pct, native_dpi, use_recovery)) in cases {
            let folder_mode = case / configs.len() % 2 == 1;
            let ctx = egui::Context::default();
            crate::fonts::configure_test_fonts(&ctx, case >= configs.len() * 2);
            let mut app = isolated_app();
            app.state.set_language(lang);
            app.state.config.theme = theme_mode;
            app.state.config.ui_scale_percent = scale_pct;

            app.state.encrypt.save_next_to_source = false;
            app.state.encrypt.output_dir = long_unbreakable_path.display().to_string();
            app.state.encrypt.password = "A".repeat(220);
            app.state.encrypt.sources = vec![long_unbreakable_path.clone()];
            app.state.encrypt.set_hidden_enabled(true);
            app.state.encrypt.hidden_sources = vec![long_unbreakable_path.clone()];
            app.state.encrypt.container_preset = crate::state::ContainerSizePreset::Custom;
            app.state.encrypt.split_preset = crate::state::SplitSizePreset::Custom;
            app.state.encrypt.keyfile = Some(long_unbreakable_path.clone());

            app.state.decrypt.use_recovery = use_recovery;
            app.state.decrypt.vaults = vec![long_unbreakable_path.clone()];
            app.state.decrypt.output_dir = long_unbreakable_path.display().to_string();
            app.state.decrypt.keyfile = Some(long_unbreakable_path.clone());

            app.state.inspect.use_recovery = use_recovery;
            app.state.inspect.vault_path = long_unbreakable_path.display().to_string();
            app.state.inspect.keyfile = Some(long_unbreakable_path.clone());
            app.state.inspect.set_manifest(
                long_unbreakable_path.clone(),
                vec![rpm_core::FileManifestEntry {
                    path: long_manifest_path.clone(),
                    size: 4096,
                    modified_unix: 1_700_000_000,
                }],
            );
            app.state.inspect.view_mode = if case % 2 == 0 {
                crate::explorer::ManifestViewMode::Flat
            } else {
                crate::explorer::ManifestViewMode::Tree
            };
            app.state.diff.use_recovery_a = use_recovery;
            app.state.diff.use_recovery_b = !use_recovery;
            app.state.diff.vault_a_path = long_unbreakable_path.display().to_string();
            app.state.diff.vault_b_path = long_unbreakable_path.display().to_string();
            open_every_tool(&mut app.state);
            app.state.split_join.joining = use_recovery;
            app.state.shamir.combining = case % 3 == 0;
            app.state.encrypt.show_options = true;
            app.state.decrypt.show_options = true;
            app.state.encrypt.exclude_patterns_text = "*.log,cache/".repeat(45);
            app.state.decrypt.only_filter_text = "docs/**/*.md".repeat(45);
            if folder_mode {
                app.state.pwgen.mode = crate::state::PasswordGenMode::Diceware;
                app.state.diff.results = format!("REPORT\n+ {long_manifest_path}");
                app.state.pwgen.last_keyfile_path = Some(long_unbreakable_path.clone());
                app.state.pwgen.generated = "acoustic ".repeat(16);
                app.state.kdf_benchmark.result = Some(rpm_core::KdfBenchmarkResult {
                    recommended: rpm_core::KdfParams {
                        memory_kib: 524_288,
                        iterations: 12,
                        parallelism: 4,
                    },
                    target_ms: 1000,
                    measured_ms: 1234,
                    probe_ms: 12,
                    stealth_fixed: true,
                });
                app.state.diff.last_diff = Some(crate::state::DiffExportData {
                    label_a: app.state.diff.vault_a_path.clone(),
                    label_b: long_unbreakable_path.display().to_string(),
                    ignore_mtime: false,
                    diff: rpm_core::VaultDiff {
                        added: app.state.inspect.manifest.clone(),
                        ..Default::default()
                    },
                });
                app.state.audit.target_dir = long_unbreakable_path.display().to_string();
                app.state.audit.report = Some(rpm_storage::AuditReport {
                    scanned_count: 200,
                    opaque_count: 200,
                    entries: vec![
                        rpm_storage::AuditEntry {
                            path: long_unbreakable_path.clone(),
                            status: rpm_storage::AuditStatus::OpaqueOrStealth,
                            split_parts: None,
                            file_size: 1024,
                            version: 0,
                            has_reed_solomon: false,
                            rs_repaired_bytes: 0,
                            header_repaired: false,
                            sha256_only: true,
                            sha256: None,
                            message: long_manifest_path.clone()
                        };
                        200
                    ],
                    ..Default::default()
                });
                app.state
                    .diff
                    .set_target_b_kind(crate::state::DiffTargetKind::LocalFolder);
                app.state.diff.folder_b = long_unbreakable_path.display().to_string();
            }
            app.state.update.open = true;
            app.state.update.output_path = long_unbreakable_path.display().to_string();
            app.state.update.add_sources = vec![long_unbreakable_path.clone()];
            app.state.update.remove_paths_text = long_manifest_path.clone();
            app.state.update.last_summary = long_manifest_path.clone();
            app.state.update.keep_existing_recovery = folder_mode;
            app.state.update.sync = folder_mode;
            app.state.update.sync_folder = long_unbreakable_path.display().to_string();
            app.state.update.sync_vault_folder = long_manifest_path.clone();
            app.state.rekey.full = folder_mode;
            app.state.rekey.output_path = long_unbreakable_path.display().to_string();
            app.state.inspect.set_results(
                long_unbreakable_path.clone(),
                format!("REPORT\nName : {long_manifest_path}\n\n{long_manifest_path}"),
                true,
            );
            app.state.shamir.split_phrase =
                rpm_core::entropy_to_mnemonic(&rpm_core::generate_recovery_entropy())
                    .unwrap()
                    .to_string();
            app.state.shamir.generate().unwrap();
            let share = rpm_core::encode_recovery_share(&app.state.shamir.split_shares[0]);
            app.state.shamir.combine_input = format!("{}\n", share.as_str()).repeat(3);
            app.state.shamir.combine_result = Zeroizing::new("abandon ".repeat(24));
            app.state.shamir.status = Some(long_manifest_path.clone());
            if !folder_mode {
                app.state.pwgen.generated = "AbcDef!23456#XyZ".repeat(4);
            }
            app.state.split_join.split_preset = crate::state::SplitSizePreset::Custom;

            app.state.rekey.vault_path = long_unbreakable_path.display().to_string();
            app.state.rekey.current_keyfile = Some(long_unbreakable_path.clone());
            app.state.rekey.keep_same_keyfile = false;
            app.state.rekey.new_keyfile = Some(long_unbreakable_path.clone());

            // Simulate active busy transfer in status bar
            app.state.busy = true;
            app.state.progress = 0.42;
            app.state.status = app.state.strings().status_enc_running.to_string();
            app.state.transfer = Some(crate::progress::TransferSnapshot {
                fraction: 0.42,
                bytes_done: 42 * 1024 * 1024,
                bytes_total: 100 * 1024 * 1024,
                bytes_per_sec: Some(125.0 * 1024.0 * 1024.0),
                eta: Some(Duration::from_secs(12)),
                item_index: Some((2, 5)),
            });

            let zoom = crate::state::ui_scale_zoom_factor(scale_pct);
            let logical_w = viewport_w / zoom;

            for tab in Tab::ALL {
                app.state.select_tab(tab);
                let mut final_metrics = Vec::new();
                for frame in 0..4 {
                    let mut raw = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(logical_w, 900.0),
                        )),
                        ..Default::default()
                    };
                    raw.viewports
                        .entry(egui::ViewportId::ROOT)
                        .or_default()
                        .native_pixels_per_point = Some(native_dpi);
                    let (mut out, metrics) = theme::capture_form_metrics(|| {
                        ctx.run_ui(raw, |ui| {
                            app.render_ui(ui);
                        })
                    });
                    out.textures_delta.clear();
                    if frame == 3 {
                        final_metrics = metrics;
                    }
                }

                let expected_central = logical_w - theme::RAIL_WIDTH;
                if app.last_central_width > expected_central + 4.0 {
                    failures.push(format!(
                        "CENTRAL EXPANDED on {tab:?} ({lang:?} @{viewport_w} scale={scale_pct}% dpi={native_dpi} rec={use_recovery}): central={:.1} > expected={expected_central:.1} (content={:.1})",
                        app.last_central_width, app.last_content_width
                    ));
                }
                if app.last_content_width > expected_central - 24.0 {
                    failures.push(format!(
                        "OVERFLOW on {tab:?} ({lang:?} @{viewport_w} scale={scale_pct}% dpi={native_dpi} rec={use_recovery}): content={:.1} > max_content={:.1}",
                        app.last_content_width, expected_central - 24.0
                    ));
                }
                if app.last_status_bar_width > logical_w + 2.0 {
                    failures.push(format!(
                        "STATUS BAR OVERFLOW on {tab:?} ({lang:?} @{viewport_w} scale={scale_pct}% dpi={native_dpi}): status_w={:.1} > logical_w={logical_w:.1}",
                        app.last_status_bar_width
                    ));
                }

                let mut grouped: BTreeMap<&'static str, Vec<theme::FormWidgetMetric>> =
                    BTreeMap::new();
                for m in final_metrics {
                    if m.rect.max.x > logical_w - 8.0 {
                        failures.push(format!(
                            "WIDGET OVERFLOW on {tab:?}/{} ({lang:?} @{viewport_w} scale={scale_pct}% dpi={native_dpi}): max_x={:.1} > logical_w={logical_w:.1}",
                            m.group, m.rect.max.x
                        ));
                    }
                    grouped.entry(m.group).or_default().push(m);
                }

                if tab == Tab::Inspect {
                    assert_eq!(grouped["inspect_update"].len(), 2);
                    assert_eq!(grouped.contains_key("sync_folder"), folder_mode);
                    if folder_mode {
                        assert_eq!(grouped["sync_folder"].len(), 2);
                        for (a, b) in grouped["sync_folder"]
                            .iter()
                            .zip(&grouped["inspect_update"])
                        {
                            assert!((a.rect.left() - b.rect.left()).abs() <= 0.5);
                            assert!((a.rect.right() - b.rect.right()).abs() <= 0.5);
                        }
                    }
                    assert_eq!(grouped["update_main"].len(), 1);
                    let new_password = grouped.get("update_new").map_or(0, Vec::len);
                    assert_eq!(new_password, if use_recovery { 3 } else { 0 });
                }
                if tab == Tab::Rekey {
                    assert_eq!(
                        grouped.get("rekey_output").map_or(0, Vec::len),
                        if folder_mode { 2 } else { 0 }
                    );
                }
                let what = format!("{tab:?} {lang:?} @{viewport_w} scale={scale_pct}%");
                failures.extend(vault_form_failures(tab, &grouped, use_recovery, &what));
                if tab == Tab::Settings {
                    failures.extend(settings_failures(&grouped, &what));
                }
                if tab == Tab::Password {
                    let words = [use_recovery, !use_recovery];
                    failures.extend(tool_failures(&grouped, words, folder_mode, &what));
                    let paths = if use_recovery { 4 } else { 2 };
                    assert_eq!(grouped["tool_split"].len(), paths);
                }
                // Every form group must remain symmetric even when stacked on narrow/scaled viewports
                if tab == Tab::Encrypt {
                    let what = format!("{lang:?} @{viewport_w} scale={scale_pct}%");
                    failures.extend(encrypt_form_failures(&grouped, true, &what));
                }
                for group in [
                    "decrypt_out",
                    "inspect_extract",
                    "inspect_update",
                    "sync_folder",
                    "rekey_output",
                    "diff_path_a",
                    "diff_path_b",
                    "tool_split",
                    "tool_audit",
                    "rekey_new_kf",
                ] {
                    if let Some(items) = grouped.get(group) {
                        let inputs: Vec<egui::Rect> = items
                            .iter()
                            .filter(|m| !m.is_button)
                            .map(|m| m.rect)
                            .collect();
                        let buttons: Vec<egui::Rect> = items
                            .iter()
                            .filter(|m| m.is_button)
                            .map(|m| m.rect)
                            .collect();
                        if let Some(&base_in) = inputs.first() {
                            for (idx, r) in inputs.iter().enumerate() {
                                if (r.min.x - base_in.min.x).abs() > 0.5
                                    || (r.width() - base_in.width()).abs() > 0.5
                                    || (r.height() - base_in.height()).abs() > 0.5
                                {
                                    failures.push(format!(
                                        "{tab:?}/{group} input[{idx}] asymmetric ({lang:?} @{viewport_w} scale={scale_pct}%): {r:?} vs {base_in:?}"
                                    ));
                                }
                            }
                            if let Some(&base_btn) = buttons.first() {
                                for (idx, b) in buttons.iter().enumerate() {
                                    if (b.min.x - base_btn.min.x).abs() > 0.5
                                        || (b.width() - base_btn.width()).abs() > 0.5
                                        || (b.height() - base_in.height()).abs() > 0.5
                                    {
                                        failures.push(format!(
                                            "{tab:?}/{group} button[{idx}] asymmetric ({lang:?} @{viewport_w} scale={scale_pct}%): {b:?} vs {base_btn:?}"
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Toggle use_recovery back to false across Inspect/Decrypt/Diff and verify recovery->password
            // return transition restores symmetric password + action button layout cleanly.
            if use_recovery {
                app.state.inspect.use_recovery = false;
                app.state.decrypt.use_recovery = false;
                app.state.diff.use_recovery_a = false;
                app.state.diff.use_recovery_b = false;
                app.state.select_tab(Tab::Inspect);
                let mut raw = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(logical_w, 900.0),
                    )),
                    ..Default::default()
                };
                raw.viewports
                    .entry(egui::ViewportId::ROOT)
                    .or_default()
                    .native_pixels_per_point = Some(native_dpi);
                let (mut out, metrics) = theme::capture_form_metrics(|| {
                    ctx.run_ui(raw, |ui| {
                        app.render_ui(ui);
                    })
                });
                out.textures_delta.clear();
                let mut grouped: BTreeMap<&'static str, Vec<theme::FormWidgetMetric>> =
                    BTreeMap::new();
                for m in metrics {
                    grouped.entry(m.group).or_default().push(m);
                }
                let what = format!("back to the password {lang:?} @{viewport_w} {scale_pct}%");
                failures.extend(vault_form_failures(Tab::Inspect, &grouped, false, &what));
            }
        }

        assert!(
            failures.is_empty(),
            "narrow/scaled/long-input layout failures ({}):\n{}",
            failures.len(),
            failures.into_iter().take(40).collect::<Vec<_>>().join("\n")
        );
    }

    #[test]
    fn faz2_run_logic_handles_minimized_timers_worker_prompts_and_queue_without_render_ui() {
        let ctx = egui::Context::default();
        let mut app = isolated_app();

        // 1. Expired clipboard deadline is disarmed inside `run_logic` alone (simulating minimized window).
        app.state.clipboard_deadline = Some(Instant::now() - Duration::from_secs(1));
        app.state.clipboard_secret_hash = Some(Zeroizing::new([0xAA; 32]));
        app.run_logic(&ctx);
        assert!(app.state.clipboard_deadline.is_none());
        assert!(app.state.clipboard_secret_hash.is_none());

        // 2. Idle-clear triggers inside `run_logic` even without `render_ui`.
        app.state.config.idle_clear_minutes = 1;
        app.state.encrypt.password = "SecretMinimized!1".into();
        app.state.last_activity = Instant::now() - Duration::from_secs(120);
        app.run_logic(&ctx);
        assert!(app.state.encrypt.password.is_empty());

        // The list of messages goes with it, also when nothing else is left to clear.
        for with_password in [true, false] {
            app.state.set_status("cannot read secret-name.txt", true);
            run_frame(&ctx, &mut app, vec![]);
            assert!(app.shell.has_messages());
            app.state.last_activity = Instant::now();
            app.run_logic(&ctx);
            assert!(app.shell.has_messages());
            if with_password {
                app.state.encrypt.password = "SecretMinimized!1".into();
            }
            app.state.last_activity = Instant::now() - Duration::from_secs(120);
            app.run_logic(&ctx);
            assert!(!app.shell.has_messages());
        }

        // 3. WorkerUpdate::ExpensiveKdfRequired delivered during `run_logic` opens confirmation
        //    modal and pauses the batch queue if a queued job hit it.
        let mut app2 = isolated_app();
        let (scope, _) = app2.state.begin_transfer_job("decrypting", &app2.cancel);
        app2.state.active_queue_job = Some("Decrypt big.vault".into());
        app2.tx
            .send(WorkerUpdate::Scoped {
                epoch: scope.epoch,
                job_id: scope.job_id,
                update: Box::new(WorkerUpdate::ExpensiveKdfRequired(
                    crate::state::ExpensiveKdfPrompt {
                        approvals: Default::default(),
                        memory_kib: 2 * 1024 * 1024,
                        iterations: 32,
                        parallelism: 4,
                        is_padded: true,
                        retry: crate::state::ExpensiveKdfRetry::Inspect {
                            vault: PathBuf::from("big.vault"),
                            secret: Zeroizing::new("pw".into()),
                            keyfile: None,
                            use_recovery: false,
                        },
                    },
                )),
            })
            .unwrap();
        app2.run_logic(&ctx);
        assert!(!app2.state.busy);
        assert!(app2.state.queue_paused);
        let prompt = app2
            .state
            .expensive_kdf_prompt
            .as_ref()
            .expect("expensive KDF confirmation modal must be populated");
        assert_eq!(prompt.memory_kib, 2 * 1024 * 1024);
        assert!(prompt.is_padded);
        app2.state.dismiss_modals();
        assert!(app2.state.expensive_kdf_prompt.is_none());
    }

    #[test]
    fn faz2_queue_prehashes_keyfiles_and_rejects_cross_job_wipe_conflicts() {
        let dir = tempfile::tempdir().unwrap();
        let wipe_dir = dir.path().join("to_wipe");
        let other_dir = dir.path().join("other");
        std::fs::create_dir_all(&wipe_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();

        let src_in_wipe = wipe_dir.join("doc.txt");
        let kf_in_wipe = wipe_dir.join("key.bin");
        let safe_src = other_dir.join("safe.txt");
        let safe_kf = other_dir.join("safe.key");
        std::fs::write(&src_in_wipe, b"wipe-me").unwrap();
        std::fs::write(&kf_in_wipe, b"key-inside-wipe").unwrap();
        std::fs::write(&safe_src, b"safe-payload").unwrap();
        std::fs::write(&safe_kf, b"original-keyfile-secret").unwrap();

        let mut app = isolated_app();

        // 1. Keyfile is pre-hashed at enqueue time; deleting it afterwards leaves the hash intact.
        let expected_hash =
            rpm_core::hash_keyfile_reader(&mut std::io::Cursor::new(b"original-keyfile-secret"))
                .unwrap();
        let job_id = app
            .state
            .try_enqueue_job(crate::queue::QueuedJobKind::Encrypt {
                filter: Default::default(),
                sources: vec![safe_src.clone()],
                password: Zeroizing::new("PreHash!1".into()),
                recovery_entropy: rpm_core::generate_recovery_entropy(),
                keyfile: Some(safe_kf.clone()),
                keyfile_hash: None,
                output_dir: Some(other_dir.clone()),
                planned_output: None,
                compress: false,
                container_size_bytes: None,
                split_part_bytes: None,
                stealth: false,
                reed_solomon: false,
                secure_wipe: false,
                wipe_passes: 1,
                kdf: rpm_core::KdfParams::fast_test(),
            })
            .expect("valid job must enqueue");
        assert_eq!(app.state.job_queue.len(), 1);
        match &app.state.job_queue[0].kind {
            crate::queue::QueuedJobKind::Encrypt { keyfile_hash, .. } => {
                assert_eq!(
                    keyfile_hash.as_ref().map(|k| k.as_bytes()),
                    Some(expected_hash.as_bytes()),
                    "enqueue must pre-hash keyfile immediately"
                );
            }
            _ => panic!("expected Encrypt job"),
        }

        // Remove keyfile from disk and execute the queued job via `run_logic` -> must succeed
        // using the pre-hashed keyfile and decrypt ONLY with the original keyfile hash!
        std::fs::remove_file(&safe_kf).unwrap();
        let ctx = egui::Context::default();
        app.run_logic(&ctx);
        assert!(app.state.busy, "queued job should start via run_logic");
        let vault_path = loop {
            match app.rx.recv_timeout(Duration::from_secs(30)).unwrap() {
                WorkerUpdate::Scoped { update, .. } => match *update {
                    WorkerUpdate::EncryptDone { output_path, .. } => break output_path,
                    WorkerUpdate::Error(e) => panic!("queued pre-hashed encrypt failed: {e}"),
                    _ => {}
                },
                WorkerUpdate::Error(e) => panic!("queued pre-hashed encrypt failed: {e}"),
                _ => {}
            }
        };
        let dec_dir = dir.path().join("dec_prehash");
        rpm_storage::decrypt_vault_v5(
            &vault_path,
            &dec_dir,
            rpm_core::Auth::Password {
                password: b"PreHash!1",
                keyfile_hash: Some(&expected_hash),
            },
            Arc::new(|_, _| {}),
            Arc::new(AtomicBool::new(false)),
        )
        .expect("vault must decrypt with the keyfile hash captured at enqueue time");
        assert_eq!(
            std::fs::read(dec_dir.join("safe.txt")).unwrap(),
            b"safe-payload"
        );
        let _ = job_id;

        // 2. Cross-job wipe conflicts: Job 1 wipes `wipe_dir`, Job 2 references keyfile/source/output inside `wipe_dir`.
        let mut app2 = isolated_app();
        app2.state
            .try_enqueue_job(crate::queue::QueuedJobKind::Encrypt {
                filter: Default::default(),
                sources: vec![wipe_dir.clone()],
                password: Zeroizing::new("WipeJob!1".into()),
                recovery_entropy: rpm_core::generate_recovery_entropy(),
                keyfile: None,
                keyfile_hash: None,
                output_dir: Some(other_dir.clone()),
                planned_output: None,
                compress: false,
                container_size_bytes: None,
                split_part_bytes: None,
                stealth: false,
                reed_solomon: false,
                secure_wipe: true,
                wipe_passes: 1,
                kdf: rpm_core::KdfParams::fast_test(),
            })
            .expect("first wipe job enqueues cleanly");

        // Job 2 uses a keyfile inside `wipe_dir` -> rejected.
        let conflict_kf = app2
            .state
            .try_enqueue_job(crate::queue::QueuedJobKind::Encrypt {
                filter: Default::default(),
                sources: vec![safe_src.clone()],
                password: Zeroizing::new("Job2!1".into()),
                recovery_entropy: rpm_core::generate_recovery_entropy(),
                keyfile: Some(kf_in_wipe.clone()),
                keyfile_hash: None,
                output_dir: Some(other_dir.clone()),
                planned_output: None,
                compress: false,
                container_size_bytes: None,
                split_part_bytes: None,
                stealth: false,
                reed_solomon: false,
                secure_wipe: false,
                wipe_passes: 1,
                kdf: rpm_core::KdfParams::fast_test(),
            });
        assert!(
            conflict_kf.is_err(),
            "job referencing a keyfile inside another queued job's wipe target must be rejected"
        );

        // Job 2 outputs into `wipe_dir` -> rejected.
        let conflict_out = app2
            .state
            .try_enqueue_job(crate::queue::QueuedJobKind::Decrypt {
                only: Default::default(),
                vaults: vec![vault_path.clone()],
                output_dir: Some(wipe_dir.clone()),
                secret: Zeroizing::new("PreHash!1".into()),
                keyfile: None,
                keyfile_hash: Some(expected_hash.clone()),
                use_recovery: false,
            });
        assert!(
            conflict_out.is_err(),
            "job writing output into another queued job's wipe target must be rejected"
        );

        // Reverse order: Job 1 (non-wipe) reads from `wipe_dir`, Job 2 tries to wipe `wipe_dir` -> rejected.
        let mut app3 = isolated_app();
        app3.state
            .try_enqueue_job(crate::queue::QueuedJobKind::Encrypt {
                filter: Default::default(),
                sources: vec![src_in_wipe.clone()],
                password: Zeroizing::new("NoWipe!1".into()),
                recovery_entropy: rpm_core::generate_recovery_entropy(),
                keyfile: None,
                keyfile_hash: None,
                output_dir: Some(other_dir.clone()),
                planned_output: None,
                compress: false,
                container_size_bytes: None,
                split_part_bytes: None,
                stealth: false,
                reed_solomon: false,
                secure_wipe: false,
                wipe_passes: 1,
                kdf: rpm_core::KdfParams::fast_test(),
            })
            .expect("non-wipe job enqueues");
        let reverse_conflict = app3
            .state
            .try_enqueue_job(crate::queue::QueuedJobKind::Encrypt {
                filter: Default::default(),
                sources: vec![wipe_dir.clone()],
                password: Zeroizing::new("WipeLater!1".into()),
                recovery_entropy: rpm_core::generate_recovery_entropy(),
                keyfile: None,
                keyfile_hash: None,
                output_dir: Some(other_dir.clone()),
                planned_output: None,
                compress: false,
                container_size_bytes: None,
                split_part_bytes: None,
                stealth: false,
                reed_solomon: false,
                secure_wipe: true,
                wipe_passes: 1,
                kdf: rpm_core::KdfParams::fast_test(),
            });
        assert!(
            reverse_conflict.is_err(),
            "enqueuing a wipe job that overlaps an already-queued job's source must be rejected"
        );
    }
}

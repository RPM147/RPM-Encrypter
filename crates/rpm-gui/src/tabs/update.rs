//! Streaming update controls and pre-publication recovery confirmation.
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, mpsc, Arc};

use eframe::egui;
use rpm_storage::{PathFilterConfig, RecoverySheetInfo};
use zeroize::{Zeroize, Zeroizing};

use super::{encrypt, shamir};
use crate::i18n::Strings;
use crate::state::{
    AppState, RecoveryPrompt, UpdateFields, UpdateRecoveryPrompt, UpdateRetryRequest, WorkerUpdate,
};
use crate::{theme, worker};

const GROUP: &str = "inspect_update";

// Protect literal Explorer names from basename glob expansion, including '['.
fn literal_selector(path: &str) -> String {
    if !path.contains(['*', '?', '[']) && !path.starts_with(char::is_whitespace) {
        return path.to_owned();
    }
    let mut out = String::from("/");
    for c in path.chars() {
        match c {
            '*' => out.push_str("[*]"),
            '?' => out.push_str("[?]"),
            '[' => out.push_str("[[]"),
            _ => out.push(c),
        }
    }
    out
}

pub(crate) fn send_selected(state: &mut AppState) {
    if state.busy || state.inspect.selected_paths.is_empty() {
        return;
    }
    let s = state.strings();
    let mut paths: Vec<_> = state.inspect.selected_paths.iter().collect();
    if paths
        .iter()
        .any(|p| p.contains(['\n', '\r']) || p.trim_end() != p.as_str())
    {
        state.set_status(s.upd_unsafe, true);
        return;
    }
    paths.sort_unstable();
    let vault = state
        .inspect
        .manifest_vault
        .as_ref()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| state.inspect.vault_path.clone());
    if state.update.vault_path != vault {
        state.update = UpdateFields::default();
        state.update.vault_path = vault;
    }
    state.update.remove_paths_text.zeroize();
    for path in paths {
        if !state.update.remove_paths_text.is_empty() {
            state.update.remove_paths_text.push('\n');
        }
        state
            .update
            .remove_paths_text
            .push_str(&literal_selector(path));
    }
    state.update.open_requested = true;
    state.set_status(s.upd_sent, false);
}

fn password_row(
    ui: &mut egui::Ui,
    form: &theme::FormLayout,
    s: &Strings,
    label: &str,
    text: &mut String,
    show: &mut bool,
) -> bool {
    form.row(ui, label, |ui| {
        let changed =
            theme::form_secret_edit(ui, GROUP, text, form.field_w, form.row_h, !*show).changed();
        if theme::form_action_button(
            ui,
            GROUP,
            if *show { s.btn_hide } else { s.btn_show },
            form.row_h,
        )
        .clicked()
        {
            *show = !*show;
        }
        changed
    })
}

fn path_row(
    ui: &mut egui::Ui,
    form: &theme::FormLayout,
    s: &Strings,
    path: &mut String,
    output: bool,
) {
    form.row(ui, if output { s.upd_output } else { s.lbl_vault }, |ui| {
        let resp = theme::form_text_edit(ui, GROUP, path, form.field_w, form.row_h, false);
        theme::clear_text_edit_undoer(ui.ctx(), resp.id);
        if theme::form_action_button(ui, GROUP, s.btn_browse, form.row_h).clicked() {
            let dialog = rfd::FileDialog::new();
            let picked = if output {
                dialog.save_file()
            } else {
                dialog
                    .add_filter("RPM Vault", &["vault", "001"])
                    .add_filter("All Files", &["*"])
                    .pick_file()
            };
            if let Some(p) = picked {
                path.zeroize();
                *path = p.display().to_string();
            }
        }
    });
}

fn additions(ui: &mut egui::Ui, u: &mut UpdateFields, s: &Strings) {
    ui.horizontal_wrapped(|ui| {
        if ui.button(s.btn_add_files).clicked() {
            if let Some(files) = rfd::FileDialog::new().pick_files() {
                u.add_sources.extend(files);
            }
        }
        if ui.button(s.btn_add_folder).clicked() {
            if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                u.add_sources.push(dir);
            }
        }
        if ui.button(s.btn_clear_list).clicked() {
            u.add_sources.clear();
            u.wipe_added_sources = false;
            u.replace_existing = false;
        }
    });
    if u.add_sources.is_empty() {
        return;
    }
    egui::ScrollArea::vertical()
        .id_salt("update_sources")
        .max_height(92.0)
        .show(ui, |ui| {
            for path in &u.add_sources {
                let name = path.display().to_string();
                ui.add(egui::Label::new(&name).truncate())
                    .on_hover_text(name);
            }
        });
    ui.label(s.upd_prefix);
    let resp = ui.add(egui::TextEdit::singleline(&mut u.dest_prefix).desired_width(f32::INFINITY));
    theme::clear_text_edit_undoer(ui.ctx(), resp.id);
    ui.checkbox(&mut u.replace_existing, s.upd_replace);
    ui.collapsing(s.enc_exclude, |ui| {
        ui.checkbox(&mut u.respect_rpmignore, s.enc_respect_ignore);
        ui.checkbox(&mut u.use_dev_exclude_preset, s.enc_dev_junk);
        ui.weak(s.enc_glob_hint);
        shamir::secret_box(ui, "upd_exclude", &mut u.exclude_patterns_text, 2);
    });
    ui.checkbox(&mut u.wipe_added_sources, s.chk_secure_wipe);
    if u.wipe_added_sources {
        ui.colored_label(theme::semantic_warn(ui.visuals()), s.wipe_warning_note);
    }
}

pub(super) fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    let lang = state.config.language;
    let mut start = false;
    let u = &mut state.update;
    theme::section_card(ui, |ui| {
        let open = std::mem::take(&mut u.open_requested);
        #[cfg(test)]
        let open = open || u.force_open_for_test;
        let header = egui::CollapsingHeader::new(s.upd_heading)
            .id_salt(GROUP)
            .default_open(false)
            .open(open.then_some(true));
        let response = header.show(ui, |ui| {
            ui.weak(s.upd_note);
            ui.add_enabled_ui(
                !state.busy && u.recovery_prompt.is_none() && state.expensive_kdf_prompt.is_none(),
                |ui| {
                    let form = theme::FormLayout::with_action_button(
                        ui,
                        ui.available_width(),
                        &[
                            s.lbl_vault,
                            s.lbl_password,
                            s.lbl_new_pw,
                            s.lbl_confirm_new,
                            s.upd_output,
                        ],
                        120.,
                        theme::FORM_MAX_FIELD_WIDTH,
                    );
                    path_row(ui, &form, s, &mut u.vault_path, false);
                    path_row(ui, &form, s, &mut u.output_path, true);
                    if ui.checkbox(&mut u.use_recovery, s.chk_unlock_rec).changed() {
                        u.scrub_credentials();
                    }
                    if u.use_recovery {
                        ui.weak(s.lbl_rec_phrase);
                        shamir::secret_box(ui, "upd_recovery", &mut u.recovery_phrase, 3);
                        ui.weak(s.upd_reset);
                        if password_row(
                            ui,
                            &form,
                            s,
                            s.lbl_new_pw,
                            &mut u.new_password,
                            &mut u.show_new_password,
                        ) {
                            u.allow_weak_password = false;
                        }
                        let score = u.pw_strength_cache.score(&u.new_password);
                        let (label, frac, color) =
                            crate::state::strength_label_and_color_from_score(score, lang);
                        form.row_with_height(ui, s.lbl_strength, 18., |ui| {
                            theme::strength_meter(ui, frac, color, label)
                        });
                        password_row(
                            ui,
                            &form,
                            s,
                            s.lbl_confirm_new,
                            &mut u.confirm_new_password,
                            &mut u.show_new_password,
                        );
                        if score.is_some_and(|score| score < zxcvbn::Score::Two) {
                            ui.colored_label(theme::semantic_warn(ui.visuals()), s.warn_weak_pw);
                            ui.checkbox(&mut u.allow_weak_password, s.chk_allow_weak_pw);
                        }
                    } else {
                        password_row(
                            ui,
                            &form,
                            s,
                            s.lbl_password,
                            &mut u.password,
                            &mut u.show_password,
                        );
                        theme::keyfile_row(
                            ui,
                            s.lbl_keyfile_opt,
                            false,
                            s.btn_select_keyfile,
                            s.btn_clear,
                            &mut u.keyfile,
                        );
                        if ui
                            .checkbox(&mut u.keep_existing_recovery, s.upd_keep)
                            .changed()
                        {
                            u.keep_recovery_phrase.zeroize();
                        }
                        if u.keep_existing_recovery {
                            ui.weak(s.lbl_rec_phrase);
                            shamir::secret_box(ui, "upd_keep", &mut u.keep_recovery_phrase, 3);
                        } else {
                            ui.weak(s.upd_fresh);
                        }
                    }
                    ui.separator();
                    additions(ui, u, s);
                    ui.label(s.upd_remove);
                    shamir::secret_box(ui, "upd_remove", &mut u.remove_paths_text, 3);
                    start = ui
                        .add(theme::primary_button(s.upd_start, ui.visuals()))
                        .clicked();
                },
            );
            if !u.last_summary.is_empty() {
                ui.add(egui::Label::new(&u.last_summary).wrap());
            }
        });
        if open {
            response
                .header_response
                .scroll_to_me(Some(egui::Align::Min));
        }
    });
    if start {
        match prepare(state) {
            Ok(Some(request)) => launch(ctx, state, tx, cancel, request),
            Ok(None) => {}
            Err(err) => state.set_status(err, true),
        }
    }
}

/// Freeze the operation before presenting a new recovery key. No worker starts
/// until the matching prompt has been confirmed.
pub(crate) fn prepare(state: &mut AppState) -> Result<Option<UpdateRetryRequest>, String> {
    let s = state.strings();
    let u = &mut state.update;
    let vault = PathBuf::from(u.vault_path.trim());
    if !vault.is_file() {
        return Err(crate::i18n::missing_vault(&vault, state.config.language));
    }
    let output = (!u.output_path.trim().is_empty()).then(|| PathBuf::from(u.output_path.trim()));
    let vault = if output.is_none() {
        rpm_storage::replacement_path(&vault).map_err(|e| e.to_string())?
    } else {
        vault
    };
    let removals = Zeroizing::new(
        u.remove_paths_text
            .lines()
            .map(str::trim)
            .filter(|p| !p.is_empty())
            .map(str::to_owned)
            .collect::<Vec<_>>(),
    );
    let prefix = if u.add_sources.is_empty() {
        String::new()
    } else {
        u.dest_prefix.trim().to_owned()
    };
    rpm_storage::repack::validate_update_paths(
        &vault,
        output.as_deref(),
        None,
        false,
        &u.add_sources,
        &removals,
        (!prefix.is_empty()).then_some(prefix.as_str()),
    )
    .map_err(|e| e.to_string())?;
    let keyfile = if u.use_recovery {
        None
    } else {
        u.keyfile.clone()
    };
    let wipe = !u.add_sources.is_empty() && u.wipe_added_sources;
    if let Some(key) = &keyfile {
        rpm_storage::workflow::check_rekey_keyfile(&vault, key).map_err(|e| e.to_string())?;
        if wipe
            && u.add_sources
                .iter()
                .any(|src| rpm_storage::path_is_within_dir(key, src))
        {
            return Err(s.err_wipe_protected_target.into());
        }
    }
    let fresh = !u.use_recovery && !u.keep_existing_recovery;
    let recovery = if u.use_recovery {
        if u.new_password.is_empty() || u.recovery_phrase.trim().is_empty() {
            return Err(s.err_enter_pw_or_rec.into());
        }
        if u.new_password != u.confirm_new_password {
            return Err(s.err_new_pw_mismatch.into());
        }
        if u.pw_strength_cache.is_weak(&u.new_password) && !u.allow_weak_password {
            return Err(s.err_weak_pw_confirm.into());
        }
        rpm_core::parse_recovery_secret(&u.recovery_phrase).map_err(|e| e.to_string())?
    } else {
        if u.password.is_empty() {
            return Err(s.err_enter_pw.into());
        }
        if fresh {
            rpm_core::generate_recovery_entropy()
        } else {
            rpm_core::parse_recovery_secret(&u.keep_recovery_phrase).map_err(|e| e.to_string())?
        }
    };
    let password = Zeroizing::new(std::mem::take(if u.use_recovery {
        &mut u.new_password
    } else {
        &mut u.password
    }));
    u.scrub_credentials();
    let request = UpdateRetryRequest {
        vault,
        output,
        password,
        keyfile,
        recovery,
        use_recovery: u.use_recovery,
        fresh,
        additions: u.add_sources.clone(),
        prefix,
        removals,
        replace: u.replace_existing,
        filter: PathFilterConfig {
            exclude_patterns: u
                .exclude_patterns_text
                .split(['\n', ','])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect(),
            use_dev_preset: u.use_dev_exclude_preset,
            respect_rpmignore: u.respect_rpmignore,
            ..Default::default()
        },
        wipe,
        passes: state.config.wipe_passes,
    };
    if !fresh {
        return Ok(Some(request));
    }
    let phrase = rpm_core::entropy_to_mnemonic(&request.recovery).map_err(|e| e.to_string())?;
    u.recovery_prompt = Some(UpdateRecoveryPrompt {
        prompt: RecoveryPrompt {
            phrase: phrase.to_string(),
            entropy: request.recovery.clone(),
            confirmed: false,
            queue_after_confirm: false,
            planned_output: None,
            share_threshold: 2,
            share_total: 3,
            share_status: None,
            share_status_error: false,
        },
        request,
    });
    Ok(None)
}

pub(crate) fn launch(
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
    request: UpdateRetryRequest,
) {
    let (scope, job_cancel) = state.begin_transfer_job(state.strings().upd_running, cancel);
    worker::spawn_update_scoped(
        ctx.clone(),
        tx.clone(),
        job_cancel,
        scope,
        request,
        usize::from(state.config.pipeline_threads),
        Default::default(),
        state.config.language,
    );
}

fn validate_export(path: &Path, request: &UpdateRetryRequest) -> Result<(), String> {
    let set = rpm_storage::discover_split_parts(&request.vault).map_err(|e| e.to_string())?;
    let base = set
        .as_ref()
        .map_or(request.vault.as_path(), |s| s.base.as_path());
    let protected: Vec<_> = request
        .additions
        .iter()
        .chain(&request.keyfile)
        .chain(&request.output)
        .map(PathBuf::as_path)
        .collect();
    rpm_storage::check_share_targets([path], base, set.is_some(), &protected, &[])
        .map_err(|e| e.to_string())
}

pub(crate) fn take_confirmed(state: &mut AppState) -> Option<UpdateRetryRequest> {
    let pending = state.update.recovery_prompt.as_ref()?;
    if state.busy || !pending.prompt.confirmed || state.expensive_kdf_prompt.is_some() {
        return None;
    }
    state
        .update
        .recovery_prompt
        .take()
        .map(|pending| pending.request)
}

pub(crate) fn recovery_modal(
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    let Some(pending) = &mut state.update.recovery_prompt else {
        return;
    };
    let request = &pending.request;
    let prompt = &mut pending.prompt;
    let target = request.output.as_ref().unwrap_or(&request.vault);
    let label = target.file_name().unwrap_or_default().to_string_lossy();
    let response = egui::Modal::new(egui::Id::unique("update_recovery")).show(ctx, |ui| {
        ui.set_width((ctx.content_rect().width() - 72.).clamp(240., 520.));
        egui::ScrollArea::vertical()
            .max_height((ctx.content_rect().height() - 64.).max(120.))
            .show(ui, |ui| {
                ui.heading(s.modal_rec_title);
                ui.add(egui::Label::new(label.as_ref()).truncate())
                    .on_hover_text(target.display().to_string());
                encrypt::recovery_controls(ui, ctx, s, prompt, false, state.busy, s.upd_confirm)
            })
            .inner
    });
    if response.should_close() || response.inner.cancel {
        state.update.recovery_prompt = None;
        state.set_status(s.status_cancelled, false);
        return;
    }
    let actions = response.inner;
    let lang = state.config.language;
    let bound = request.keyfile.is_some();
    let mut saved = None;
    if let Some(folder) = actions.folder {
        saved = Some(
            rpm_core::split_recovery_entropy(
                &prompt.entropy,
                prompt.share_threshold,
                prompt.share_total,
            )
            .map_err(|e| e.to_string())
            .and_then(|shares| {
                shamir::save_cards_checked(&folder, &shares, &label, bound, lang, s, |path| {
                    validate_export(path, request)
                })
            }),
        );
    }
    if let Some(phrase) = actions.sheet {
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("HTML", &["html"])
            .set_file_name(rpm_storage::suggested_recovery_sheet_filename(Some(&label)))
            .save_file()
        {
            saved = Some(validate_export(&path, request).and_then(|_| {
                let info = RecoverySheetInfo {
                    phrase: phrase.as_str(),
                    vault_label: Some(&label),
                    created_at_utc: None,
                    has_keyfile: bound,
                    language: lang,
                };
                rpm_storage::write_recovery_sheet_html_new(&path, &info)
                    .map_err(|e| format!("{}: {e}", s.err_rec_sheet_save))?;
                Ok(format!("{}: {}", s.status_rec_sheet_saved, path.display()))
            }));
        }
    }
    if let Some(result) = saved {
        prompt.share_status.zeroize();
        prompt.share_status_error = result.is_err();
        if result.is_err() {
            prompt.confirmed = false;
        }
        prompt.share_status = Some(result.unwrap_or_else(|err| err));
    }
    if let Some(mut copy) = actions.copy {
        state.copy_secret_with_autoclear(ctx, std::mem::take(&mut *copy), s.status_rec_copied);
    }
    if actions.launch {
        if let Some(request) = take_confirmed(state) {
            launch(ctx, state, tx, cancel, request);
        }
    }
}

#[test]
fn missing_vault_errors_show_the_selected_path_in_both_languages() {
    use rpm_storage::config::AppLanguage;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.vault");
    for (language, message) in [
        (AppLanguage::En, "Vault file not found"),
        (AppLanguage::Tr, "Kasa dosyası bulunamadı"),
    ] {
        let mut state = AppState::from_config(Default::default(), None);
        state.config.language = language;
        state.update.vault_path = path.to_string_lossy().into_owned();
        let Err(err) = prepare(&mut state) else {
            panic!("missing vault accepted")
        };
        assert_eq!(err, format!("{message}: {}", path.display()));
    }
}

//! Edit or sync the vault on the Inspect page. Full key changes share its recovery dialog.
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, mpsc, Arc};

use eframe::egui;
use rpm_storage::{config::AppLanguage, PathFilterConfig, RecoverySheetInfo};
use zeroize::{Zeroize, Zeroizing};

use super::{encrypt, shamir};
use crate::i18n::Strings;
use crate::state::{
    AppState, RecoveryPrompt, UpdateFields, UpdateKind, UpdateRecoveryPrompt, UpdateRetryRequest,
    UpdateWords, WorkerUpdate,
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
    state.update.sync = false;
    state.update.open = true;
    state.update.scroll_to = true;
    state.set_status(s.upd_sent, false);
}

fn removal_lines(u: &UpdateFields) -> impl Iterator<Item = &str> {
    u.remove_paths_text
        .lines()
        .map(str::trim)
        .filter(|p| !p.is_empty())
}

/// What the update does: "2 to add  ·  1 to delete".
fn summary(u: &UpdateFields, lang: AppLanguage) -> String {
    if u.sync {
        return String::new();
    }
    counts(u.add_sources.len(), 0, removal_lines(u).count(), lang)
}

fn counts(add: usize, replace: usize, remove: usize, lang: AppLanguage) -> String {
    let mut parts = Vec::new();
    if add > 0 {
        parts.push(match lang {
            AppLanguage::Tr => format!("{add} eklenecek"),
            AppLanguage::En => format!("{add} to add"),
        });
    }
    if replace > 0 {
        parts.push(match lang {
            AppLanguage::Tr => format!("{replace} değiştirilecek"),
            AppLanguage::En => format!("{replace} to replace"),
        });
    }
    if remove > 0 {
        parts.push(match lang {
            AppLanguage::Tr => format!("{remove} silinecek"),
            AppLanguage::En => format!("{remove} to delete"),
        });
    }
    parts.join("  ·  ")
}

fn additions(ui: &mut egui::Ui, u: &mut UpdateFields, s: &'static Strings) {
    let head = ("upd_sources", s.upd_add, None);
    match super::sources(ui, s, head, &mut u.add_sources) {
        Some(super::AddSources::Files) => {
            if let Some(files) = rfd::FileDialog::new().pick_files() {
                u.add_sources.extend(files);
            }
        }
        Some(super::AddSources::Folder) => {
            if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                u.add_sources.push(folder);
            }
        }
        None => {}
    }
    if u.add_sources.is_empty() {
        u.wipe_added_sources = false;
        u.replace_existing = false;
    }
}

fn inputs(ui: &mut egui::Ui, u: &mut UpdateFields, s: &'static Strings) {
    if u.sync {
        let label = theme::PathLabel {
            name: s.sync_folder,
            help: Some(s.sync_help),
            hint: "",
            link: None,
        };
        theme::path_field(ui, "sync_folder", label, &mut u.sync_folder, s, || {
            rfd::FileDialog::new().pick_folder()
        });
    } else {
        additions(ui, u, s);
    }
    if u.sync || !u.add_sources.is_empty() {
        theme::columns(
            ui,
            u,
            |ui, u| {
                let (name, hint, value) = if u.sync {
                    (
                        s.sync_vault_folder,
                        s.sync_vault_folder_hint,
                        &mut u.sync_vault_folder,
                    )
                } else {
                    (s.upd_prefix, s.upd_prefix_hint, &mut u.dest_prefix)
                };
                theme::named_field(ui, name, None, |ui, label| {
                    let row_h = theme::form_control_height(ui);
                    let width = ui.available_width().floor();
                    let edit = theme::styled_singleline_edit(value, width, row_h);
                    let field = ui.add(edit.hint_text(hint)).labelled_by(label);
                    theme::clear_text_edit_undoer(ui.ctx(), field.id);
                });
                theme::named_field(ui, s.opt_exclude, None, |ui, label| {
                    let font = egui::TextStyle::Body;
                    let text = &mut u.exclude_patterns_text;
                    theme::lines_field(ui, label, text, 2, font, s.enc_glob_hint)
                });
            },
            |ui, u| {
                ui.spacing_mut().item_spacing.y = 2.0;
                if !u.sync {
                    theme::switch_row(ui, &mut u.replace_existing, s.upd_replace, None);
                    theme::switch_row(ui, &mut u.wipe_added_sources, s.chk_secure_wipe, None);
                }
                theme::switch_row(ui, &mut u.respect_rpmignore, s.enc_respect_ignore, None);
                let junk = rpm_storage::DEV_OS_EXCLUDE_PRESET.join(", ");
                let help = Some(junk.as_str());
                theme::switch_row(ui, &mut u.use_dev_exclude_preset, s.enc_dev_junk, help);
            },
        );
        ui.separator();
    }
    if !u.sync {
        let title = theme::section_title(ui, s.upd_remove);
        theme::lines_field(
            ui,
            title.id,
            &mut u.remove_paths_text,
            3,
            egui::TextStyle::Body,
            s.upd_remove_hint,
        );
    }
}

/// The keys of the updated vault. They depend on how the old one is unlocked.
fn new_keys(
    ui: &mut egui::Ui,
    u: &mut UpdateFields,
    with_words: bool,
    s: &'static Strings,
    lang: AppLanguage,
) {
    if with_words {
        let password = super::NewPassword {
            group: "update_new",
            name: s.lbl_new_pw,
            password: &mut u.new_password,
            confirm: &mut u.confirm_new_password,
            shown: &mut u.show_new_password,
            cache: &mut u.pw_strength_cache,
        };
        let (changed, score) = password.show(ui, s, lang);
        if changed {
            u.allow_weak_password = false;
        }
        if super::is_weak(score) {
            super::weak_password_row(ui, &mut u.allow_weak_password, s);
        }
        ui.weak(s.upd_reset);
        return;
    }
    if theme::switch_row(ui, &mut u.keep_existing_recovery, s.upd_keep, None).changed() {
        u.keep_recovery_phrase.zeroize();
    }
    if u.keep_existing_recovery {
        theme::named_field(ui, s.words_name, None, |ui, label| {
            let font = egui::TextStyle::Monospace;
            let words = &mut u.keep_recovery_phrase;
            theme::lines_field(ui, label, words, 3, font, s.words_hint)
        });
    } else {
        ui.weak(s.upd_fresh);
    }
}

pub(super) fn output_field(
    ui: &mut egui::Ui,
    group: &'static str,
    output: &mut String,
    s: &'static Strings,
) {
    let label = theme::PathLabel {
        name: s.upd_output,
        help: Some(s.upd_note),
        link: None,
        hint: s.upd_output_hint,
    };
    theme::path_field(ui, group, label, output, s, || {
        rfd::FileDialog::new()
            .add_filter("RPM Vault", &["vault"])
            .add_filter("All Files", &["*"])
            .save_file()
    });
}

/// Returns whether to start.
fn form(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) -> bool {
    let lang = state.config.language;
    let with_words = state.inspect.use_recovery;
    let u = &mut state.update;
    theme::controls_row(ui, |ui| {
        theme::choices(
            ui,
            &mut u.sync,
            &[(false, s.upd_mode_edit), (true, s.upd_mode_sync)],
        );
    });
    inputs(ui, u, s);
    output_field(ui, GROUP, &mut u.output_path, s);
    ui.separator();
    new_keys(ui, u, with_words, s, lang);
    ui.separator();
    if !u.sync && u.wipe_added_sources {
        let warn = theme::semantic_warn(ui.visuals());
        theme::notes(ui, &[(warn, s.wipe_warning_note.to_owned())]);
    }
    let start = theme::action_row(ui, summary(u, lang), |ui| {
        let label = if u.sync { s.sync_check } else { s.upd_start };
        let main = ui.add(theme::primary_button(label, ui.visuals()));
        #[cfg(test)]
        theme::record_form_metric("update_main", true, main.rect);
        main.clicked()
    });
    if !u.last_summary.is_empty() {
        ui.add(egui::Label::new(&u.last_summary).wrap());
    }
    start
}

pub(super) fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    let set = summary(&state.update, state.config.language);
    let mut start = false;
    let mut open = state.update.open;
    let header = theme::expander(ui, GROUP, &mut open, s.upd_heading, &set, |ui| {
        let ready =
            !state.busy && !state.update.confirming() && state.expensive_kdf_prompt.is_none();
        ui.add_enabled_ui(ready, |ui| start = form(ui, state, s));
    });
    state.update.open = open;
    if std::mem::take(&mut state.update.scroll_to) {
        header.scroll_to_me(Some(egui::Align::Min));
    }
    if start {
        match prepare(state) {
            Ok(Some(request)) => launch(ctx, state, tx, cancel, request),
            Ok(None) => {}
            Err(err) => state.set_status(err, true),
        }
    }
}

/// Take the credentials once. Sync needs a preview before it can issue new words.
pub(crate) fn prepare(state: &mut AppState) -> Result<Option<UpdateRetryRequest>, String> {
    let s = state.strings();
    let vault = state.inspect.vault();
    let (u, key) = (&mut state.update, &mut state.inspect);
    if !vault.is_file() {
        return Err(crate::i18n::missing_vault(&vault, state.config.language));
    }
    let output = (!u.output_path.trim().is_empty()).then(|| PathBuf::from(u.output_path.trim()));
    let vault = if !u.sync && output.is_none() {
        rpm_storage::replacement_path(&vault).map_err(|e| e.to_string())?
    } else {
        vault
    };
    let keyfile = if key.use_recovery {
        None
    } else {
        key.keyfile.clone()
    };
    let kind = if u.sync {
        let folder = u.sync_folder.trim();
        if folder.is_empty() {
            return Err(s.sync_choose_folder.into());
        }
        UpdateKind::Sync {
            folder: folder.into(),
            vault_folder: Zeroizing::new(u.sync_vault_folder.trim().to_owned()),
            approved: None,
        }
    } else {
        let removals = Zeroizing::new(removal_lines(u).map(str::to_owned).collect::<Vec<_>>());
        let prefix = Zeroizing::new(if u.add_sources.is_empty() {
            String::new()
        } else {
            u.dest_prefix.trim().to_owned()
        });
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
        let wipe = !u.add_sources.is_empty() && u.wipe_added_sources;
        if let Some(keyfile) = &keyfile {
            rpm_storage::workflow::check_rekey_keyfile(&vault, keyfile)
                .map_err(|e| e.to_string())?;
            if wipe
                && u.add_sources
                    .iter()
                    .any(|src| rpm_storage::path_is_within_dir(keyfile, src))
            {
                return Err(s.err_wipe_protected_target.into());
            }
        }
        UpdateKind::Edit {
            additions: u.add_sources.clone(),
            prefix,
            removals,
            replace: u.replace_existing,
            wipe,
        }
    };
    if key.secret_missing() {
        state.focus_secret = true;
        return Err(s.err_enter_pw_or_rec.into());
    }
    let words = if key.use_recovery {
        if u.new_password.is_empty() {
            return Err(s.upd_enter_new_pw.into());
        }
        if u.new_password != u.confirm_new_password {
            return Err(s.err_new_pw_mismatch.into());
        }
        if u.pw_strength_cache.is_weak(&u.new_password) && !u.allow_weak_password {
            return Err(s.err_weak_pw_confirm.into());
        }
        UpdateWords::Unlock(
            rpm_core::parse_recovery_secret(&key.recovery_phrase).map_err(|e| e.to_string())?,
        )
    } else if !u.keep_existing_recovery {
        UpdateWords::Generate
    } else {
        UpdateWords::Keep(
            rpm_core::parse_recovery_secret(&u.keep_recovery_phrase).map_err(|e| e.to_string())?,
        )
    };
    let password = Zeroizing::new(std::mem::take(if key.use_recovery {
        &mut u.new_password
    } else {
        &mut key.password
    }));
    u.scrub_credentials();
    let request = UpdateRetryRequest {
        vault,
        output,
        password,
        keyfile,
        words,
        kind,
        approvals: Default::default(),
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
        passes: state.config.wipe_passes,
    };
    state.clear_inspect_secrets();
    if request.previewing() {
        return Ok(Some(request));
    }
    prepare_words(state, request)
}

pub(super) fn prepare_words(
    state: &mut AppState,
    mut request: UpdateRetryRequest,
) -> Result<Option<UpdateRetryRequest>, String> {
    if !matches!(request.words, UpdateWords::Generate) {
        return Ok(Some(request));
    }
    let entropy = rpm_core::generate_recovery_entropy();
    let phrase = rpm_core::entropy_to_mnemonic(&entropy).map_err(|e| e.to_string())?;
    request.words = UpdateWords::Fresh(entropy.clone());
    state.update.recovery_prompt = Some(UpdateRecoveryPrompt {
        prompt: RecoveryPrompt {
            phrase: phrase.to_string(),
            entropy,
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
    let s = state.strings();
    let status = if request.previewing() {
        s.sync_checking
    } else {
        s.upd_running
    };
    let (scope, job_cancel) = state.begin_transfer_job(status, cancel);
    worker::spawn_update_scoped(
        ctx.clone(),
        tx.clone(),
        job_cancel,
        scope,
        request,
        usize::from(state.config.pipeline_threads),
        state.config.language,
    );
}

fn validate_export(path: &Path, request: &UpdateRetryRequest) -> Result<(), String> {
    let set = rpm_storage::discover_split_parts(&request.vault).map_err(|e| e.to_string())?;
    let base = set
        .as_ref()
        .map_or(request.vault.as_path(), |s| s.base.as_path());
    let sources = match &request.kind {
        UpdateKind::Edit { additions, .. } => additions.as_slice(),
        UpdateKind::Sync { folder, .. } => std::slice::from_ref(folder),
        UpdateKind::Rekey { .. } => &[],
    };
    let protected: Vec<_> = sources
        .iter()
        .chain(&request.keyfile)
        .chain(&request.output)
        .map(PathBuf::as_path)
        .chain(request.output_keyfile())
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

fn plan_rows(ui: &mut egui::Ui, plan: &rpm_storage::SyncPlan, job_id: u64) {
    let removed = plan.removed.len();
    let changed = removed + plan.changed.len();
    let rows = changed + plan.added.len();
    let height = ui.text_style_height(&egui::TextStyle::Body);
    egui::ScrollArea::vertical()
        // Each new plan starts at the deletions, even after scrolling the last one.
        .id_salt(("sync_changes", job_id))
        .max_height(260.0)
        .auto_shrink([false, true])
        .show_rows(ui, height, rows, |ui, range| {
            for i in range {
                let (sign, file) = if i < removed {
                    ("−", &plan.removed[i])
                } else if i < changed {
                    ("~", &plan.changed[i - removed])
                } else {
                    ("+", &plan.added[i - changed])
                };
                let mut text = egui::RichText::new(format!("{sign}  {}", file.path));
                if i < removed {
                    text = text.color(theme::semantic_warn(ui.visuals()));
                }
                // A name that does not fit is shown in full on hover.
                let _row = ui.add(egui::Label::new(text).truncate());
                #[cfg(test)]
                theme::record_form_metric("sync_row", false, _row.rect);
            }
        });
}

pub(crate) fn confirm_sync(state: &mut AppState) -> Result<Option<UpdateRetryRequest>, String> {
    if state.busy || state.expensive_kdf_prompt.is_some() {
        return Ok(None);
    }
    let Some(pending) = state.update.sync_prompt.take() else {
        return Ok(None);
    };
    let mut request = pending.request;
    let UpdateKind::Sync { approved, .. } = &mut request.kind else {
        return Err(state.strings().sync_changed.into());
    };
    *approved = Some(Box::new(pending.plan));
    prepare_words(state, request)
}

pub(crate) fn sync_modal(
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let Some(pending) = &state.update.sync_prompt else {
        return;
    };
    let s = state.strings();
    let plan = &pending.plan.0;
    let mut actions = (false, false);
    theme::dialog(
        ctx,
        "sync_plan",
        s.sync_title,
        &mut actions,
        |ui, _| {
            ui.label(counts(
                plan.added.len(),
                plan.changed.len(),
                plan.removed.len(),
                state.config.language,
            ));
            if plan.kept > 0 {
                ui.weak(format!("{}: {}", s.sync_kept, plan.kept));
            }
            plan_rows(ui, plan, pending.job_id);
        },
        |ui, actions| {
            *actions = theme::dialog_buttons(ui, s.upd_start, !state.busy, s.btn_cancel);
        },
    );
    if actions.1 {
        state.update.sync_prompt = None;
        state.set_status(s.status_cancelled, false);
    } else if actions.0 {
        match confirm_sync(state) {
            Ok(Some(request)) => launch(ctx, state, tx, cancel, request),
            Ok(None) => {}
            Err(err) => state.set_status(err, true),
        }
    }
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
    let bound = request.output_keyfile().is_some();
    let rekey = matches!(request.kind, UpdateKind::Rekey { .. });
    let actions = encrypt::recovery_dialog(
        ctx,
        s,
        prompt,
        Some((label.as_ref(), target.display().to_string(), bound)),
        false,
        state.busy,
        if rekey {
            s.btn_rekey_now
        } else {
            s.upd_confirm
        },
    );
    if actions.cancel {
        state.update.recovery_prompt = None;
        state.set_status(s.cancelled(true), false);
        return;
    }
    let lang = state.config.language;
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
        state.inspect.vault_path = path.to_string_lossy().into_owned();
        let Err(err) = prepare(&mut state) else {
            panic!("missing vault accepted")
        };
        assert_eq!(err, format!("{message}: {}", path.display()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tabs::test_page::Page;

    #[test]
    fn sync_shows_only_shared_options_and_keeps_the_edit_list() {
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            let mut state = AppState::from_config(Default::default(), None);
            state.set_language(lang);
            let s = state.strings();
            state.update.open = true;
            state.update.add_sources.push("local.txt".into());
            state.update.wipe_added_sources = true;
            let mut page = Page::new(state, |panel, ctx, state, (tx, cancel)| {
                ui(panel, ctx, state, tx, cancel)
            });
            for sync in [false, true, false] {
                let texts = page.settle();
                let shown = |name: &str| texts.iter().any(|(t, _)| t == name);
                assert_eq!(page.state.update.sync, sync);
                for name in [s.sync_folder, s.sync_vault_folder_hint, s.sync_check] {
                    assert_eq!(shown(name), sync, "{name}");
                }
                for name in [
                    s.upd_remove,
                    s.upd_prefix_hint,
                    s.upd_replace,
                    s.chk_secure_wipe,
                    s.upd_start,
                ] {
                    assert_eq!(shown(name), !sync, "{name}");
                }
                for name in [
                    s.upd_heading,
                    if sync {
                        s.sync_vault_folder
                    } else {
                        s.upd_prefix
                    },
                    s.opt_exclude,
                    s.enc_respect_ignore,
                    s.enc_dev_junk,
                    s.upd_output,
                    s.upd_keep,
                ] {
                    assert!(shown(name), "{name}");
                }
                assert!(page.state.update.wipe_added_sources);
                page.click(if sync {
                    s.upd_mode_edit
                } else {
                    s.upd_mode_sync
                });
            }
        }
    }

    #[test]
    fn large_plan_draws_only_visible_rows_in_delete_replace_add_order() {
        let entry = |name: &str| rpm_core::FileManifestEntry {
            path: name.into(),
            size: 1,
            modified_unix: 1,
        };
        let mut state = AppState::from_config(Default::default(), None);
        let plan = rpm_storage::SyncPlan {
            needs_output: false,
            vault_folder: ".".into(),
            removed: vec![entry("gone")],
            changed: vec![entry("edited")],
            added: vec![entry("new"); 99_998],
            kept: 1,
            unchanged: 0,
            skipped: 0,
        };
        state.update.sync_prompt = Some(Box::new(crate::state::SyncPrompt {
            plan: crate::state::SyncChanges(plan),
            job_id: 1,
            request: UpdateRetryRequest {
                vault: "a.vault".into(),
                output: None,
                password: Default::default(),
                keyfile: None,
                words: UpdateWords::Generate,
                approvals: Default::default(),
                kind: UpdateKind::Sync {
                    folder: "docs".into(),
                    vault_folder: Default::default(),
                    approved: None,
                },
                filter: Default::default(),
                passes: 1,
            },
        }));
        let mut page = Page::new(state, |_, ctx, state, (tx, cancel)| {
            sync_modal(ctx, state, tx, cancel)
        });
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            page.state.set_language(lang);
            page.settle();
            let (texts, metrics) = page.frame(vec![]);
            let rows = metrics.iter().filter(|m| m.group == "sync_row").count();
            assert!((3..50).contains(&rows), "{rows}");
            let y = |text: &str| texts.iter().find(|(t, _)| t == text).unwrap().1.y;
            assert!(y("−  gone") < y("~  edited") && y("~  edited") < y("+  new"));
            let s = page.state.strings();
            let kept = y(&format!("{}: 1", s.sync_kept));
            assert!(y(&counts(99_998, 1, 1, lang)) < kept && kept < y("−  gone"));

            let size = egui::vec2(860.0, 560.0) / 1.5;
            for mode in [
                rpm_storage::config::ThemeMode::Dark,
                rpm_storage::config::ThemeMode::Light,
            ] {
                let ctx = egui::Context::default();
                crate::fonts::configure_fonts(&ctx);
                theme::apply_theme(&ctx, mode);
                let mut measured = Vec::new();
                for _ in 0..4 {
                    let input = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                        ..Default::default()
                    };
                    measured = theme::capture_form_metrics(|| {
                        let mut out = ctx.run_ui(input, |_| {
                            sync_modal(&ctx, &mut page.state, &mpsc::channel().0, &Arc::default())
                        });
                        out.textures_delta.clear();
                    })
                    .1;
                }
                let button = measured.iter().find(|m| m.group == "dialog_main").unwrap();
                assert!(
                    button.rect.right() <= size.x && button.rect.bottom() <= size.y,
                    "{button:?}"
                );
            }
        }
    }
}

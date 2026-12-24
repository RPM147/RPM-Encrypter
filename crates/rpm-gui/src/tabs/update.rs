//! Add files to the vault of the Inspect page or delete some of its files. The password fields of
//! that page unlock it.
use std::path::{Path, PathBuf};
use std::sync::{atomic::AtomicBool, mpsc, Arc};

use eframe::egui;
use rpm_storage::{config::AppLanguage, PathFilterConfig, RecoverySheetInfo};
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
    let (add, remove) = (u.add_sources.len(), removal_lines(u).count());
    let mut parts = Vec::new();
    if add > 0 {
        parts.push(match lang {
            AppLanguage::Tr => format!("{add} eklenecek"),
            AppLanguage::En => format!("{add} to add"),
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
        return;
    }
    theme::columns(
        ui,
        u,
        |ui, u| {
            theme::named_field(ui, s.upd_prefix, None, |ui, label| {
                let row_h = theme::form_control_height(ui);
                let width = ui.available_width().floor();
                let edit = theme::styled_singleline_edit(&mut u.dest_prefix, width, row_h);
                let field = ui.add(edit.hint_text(s.upd_prefix_hint));
                let field = field.labelled_by(label);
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
            theme::switch_row(ui, &mut u.replace_existing, s.upd_replace, None);
            theme::switch_row(ui, &mut u.wipe_added_sources, s.chk_secure_wipe, None);
            theme::switch_row(ui, &mut u.respect_rpmignore, s.enc_respect_ignore, None);
            let junk = rpm_storage::DEV_OS_EXCLUDE_PRESET.join(", ");
            let help = Some(junk.as_str());
            theme::switch_row(ui, &mut u.use_dev_exclude_preset, s.enc_dev_junk, help);
        },
    );
    ui.separator();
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

/// Returns whether to start.
fn form(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) -> bool {
    let lang = state.config.language;
    let with_words = state.inspect.use_recovery;
    let u = &mut state.update;
    additions(ui, u, s);
    let title = theme::section_title(ui, s.upd_remove);
    let font = egui::TextStyle::Body;
    let text = &mut u.remove_paths_text;
    theme::lines_field(ui, title.id, text, 3, font, s.upd_remove_hint);
    let label = theme::PathLabel {
        name: s.upd_output,
        help: Some(s.upd_note),
        link: None,
        hint: s.upd_output_hint,
    };
    theme::path_field(ui, GROUP, label, &mut u.output_path, s, || {
        rfd::FileDialog::new()
            .add_filter("RPM Vault", &["vault"])
            .add_filter("All Files", &["*"])
            .save_file()
    });
    ui.separator();
    new_keys(ui, u, with_words, s, lang);
    ui.separator();
    if u.wipe_added_sources {
        let warn = theme::semantic_warn(ui.visuals());
        theme::notes(ui, &[(warn, s.wipe_warning_note.to_owned())]);
    }
    let start = theme::action_row(ui, summary(u, lang), |ui| {
        let main = ui.add(theme::primary_button(s.upd_start, ui.visuals()));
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
        let ready = !state.busy
            && state.update.recovery_prompt.is_none()
            && state.expensive_kdf_prompt.is_none();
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

/// Freeze the operation before presenting a new recovery key. No worker starts
/// until the matching prompt has been confirmed.
pub(crate) fn prepare(state: &mut AppState) -> Result<Option<UpdateRetryRequest>, String> {
    let s = state.strings();
    let vault = state.inspect.vault();
    let (u, key) = (&mut state.update, &mut state.inspect);
    if !vault.is_file() {
        return Err(crate::i18n::missing_vault(&vault, state.config.language));
    }
    let output = (!u.output_path.trim().is_empty()).then(|| PathBuf::from(u.output_path.trim()));
    let vault = if output.is_none() {
        rpm_storage::replacement_path(&vault).map_err(|e| e.to_string())?
    } else {
        vault
    };
    let removals = Zeroizing::new(removal_lines(u).map(str::to_owned).collect::<Vec<_>>());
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
    let keyfile = if key.use_recovery {
        None
    } else {
        key.keyfile.clone()
    };
    let wipe = !u.add_sources.is_empty() && u.wipe_added_sources;
    if let Some(keyfile) = &keyfile {
        rpm_storage::workflow::check_rekey_keyfile(&vault, keyfile).map_err(|e| e.to_string())?;
        if wipe
            && u.add_sources
                .iter()
                .any(|src| rpm_storage::path_is_within_dir(keyfile, src))
        {
            return Err(s.err_wipe_protected_target.into());
        }
    }
    let fresh = !key.use_recovery && !u.keep_existing_recovery;
    if key.secret_missing() {
        state.focus_secret = true;
        return Err(s.err_enter_pw_or_rec.into());
    }
    let recovery = if key.use_recovery {
        if u.new_password.is_empty() {
            return Err(s.upd_enter_new_pw.into());
        }
        if u.new_password != u.confirm_new_password {
            return Err(s.err_new_pw_mismatch.into());
        }
        if u.pw_strength_cache.is_weak(&u.new_password) && !u.allow_weak_password {
            return Err(s.err_weak_pw_confirm.into());
        }
        rpm_core::parse_recovery_secret(&key.recovery_phrase).map_err(|e| e.to_string())?
    } else if fresh {
        rpm_core::generate_recovery_entropy()
    } else {
        rpm_core::parse_recovery_secret(&u.keep_recovery_phrase).map_err(|e| e.to_string())?
    };
    let use_recovery = key.use_recovery;
    let password = Zeroizing::new(std::mem::take(if use_recovery {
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
        recovery,
        use_recovery,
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
    state.clear_inspect_secrets();
    if !fresh {
        return Ok(Some(request));
    }
    let phrase = rpm_core::entropy_to_mnemonic(&request.recovery).map_err(|e| e.to_string())?;
    state.update.recovery_prompt = Some(UpdateRecoveryPrompt {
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
    let actions = encrypt::recovery_dialog(
        ctx,
        s,
        prompt,
        Some((label.as_ref(), target.display().to_string())),
        false,
        state.busy,
        s.upd_confirm,
    );
    if actions.cancel {
        state.update.recovery_prompt = None;
        state.set_status(s.status_cancelled, false);
        return;
    }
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
        state.inspect.vault_path = path.to_string_lossy().into_owned();
        let Err(err) = prepare(&mut state) else {
            panic!("missing vault accepted")
        };
        assert_eq!(err, format!("{message}: {}", path.display()));
    }
}

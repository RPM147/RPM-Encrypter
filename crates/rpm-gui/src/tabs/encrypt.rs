//! Encrypt tab UI + recovery phrase modal confirmation.

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui;
use rpm_core::{entropy_to_mnemonic, generate_recovery_entropy};
use rpm_storage::config::{normalize_profile_name_key, AppLanguage};
use rpm_storage::{
    check_compartment_sources, check_wipe_targets, path_is_within_dir,
    suggested_recovery_sheet_filename, write_recovery_sheet_html, RecoverySheetInfo, StorageError,
    MAX_SPLIT_PARTS,
};
use zeroize::{Zeroize, Zeroizing};

use crate::estimator::{
    rs_wire_size, ContainerFitStatus, EncryptPreflightEstimate, SourceSizeSummary,
    SplitEstimateStatus,
};
use crate::i18n::Strings;
use crate::progress::format_bytes;
use crate::queue::QueuedJobKind;
use crate::state::{
    AppState, BuiltinEncryptPreset, ContainerSizeError, ContainerSizePreset, EncryptFields,
    LaunchedEncrypt, RecoveryPrompt, SplitSizeError, SplitSizePreset, Tab, WorkerUpdate,
};
use crate::{theme, worker};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) enum RecoverySheetPathConflict {
    InsideSourceWillBeWiped,
    InsideSource,
    OverwritesKeyfile,
}

/// Prevent saving the HTML recovery sheet over a keyfile or inside a source directory
/// (which would pack it into the vault and, when `secure_wipe` is enabled, wipe it from disk).
pub(crate) fn check_recovery_sheet_save_path(
    sheet_path: &Path,
    sources: &[PathBuf],
    hidden_sources: &[PathBuf],
    keyfile: Option<&Path>,
    hidden_keyfile: Option<&Path>,
    secure_wipe: bool,
) -> Result<(), RecoverySheetPathConflict> {
    for kf in keyfile.into_iter().chain(hidden_keyfile) {
        if path_is_within_dir(sheet_path, kf) {
            return Err(RecoverySheetPathConflict::OverwritesKeyfile);
        }
    }
    for src in sources.iter().chain(hidden_sources) {
        if path_is_within_dir(sheet_path, src) {
            return Err(if secure_wipe {
                RecoverySheetPathConflict::InsideSourceWillBeWiped
            } else {
                RecoverySheetPathConflict::InsideSource
            });
        }
    }
    Ok(())
}

fn container_size_error_msg(err: ContainerSizeError, s: &'static Strings) -> &'static str {
    match err {
        ContainerSizeError::InvalidCustomValue => s.err_container_invalid_mb,
        ContainerSizeError::OutOfRange => s.err_container_out_of_range,
        ContainerSizeError::RequiredForHidden => s.err_hidden_requires_container,
    }
}

fn split_size_error_msg(err: SplitSizeError, s: &'static Strings) -> &'static str {
    match err {
        SplitSizeError::InvalidCustomValue => s.err_split_invalid_mb,
        SplitSizeError::OutOfRange => s.err_split_out_of_range,
        SplitSizeError::TooManyParts => s.err_split_too_many_parts,
    }
}

/// The file name of the new vault, as it is printed on the recovery cards.
fn card_label(output: &Path, is_split: bool) -> String {
    let name = output.file_name().unwrap_or_default().to_string_lossy();
    if is_split {
        format!("{name}.001")
    } else {
        name.into_owned()
    }
}

/// The cards name the vault. If its name changed after they were shown, ask again.
fn confirm_output(state: &mut AppState, s: &'static Strings) -> Option<PathBuf> {
    let old = state
        .encrypt
        .recovery_prompt
        .as_mut()?
        .planned_output
        .take();
    let output = state.plan_encrypt_output(old.as_deref());
    let is_split = !matches!(state.encrypt.split_preset, SplitSizePreset::None);
    let prompt = state.encrypt.recovery_prompt.as_mut()?;
    prompt.planned_output = Some(output.clone());
    if old.is_some_and(|old| old.file_name() != output.file_name()) {
        prompt.confirmed = false;
        prompt.share_status.zeroize();
        let name = card_label(&output, is_split);
        state.set_status(format!("{} {name}", s.warn_vault_renamed), true);
        return None;
    }
    Some(output)
}

/// Whether the recovery confirmation modal's primary launch button may execute right now.
/// Direct launches are blocked while another worker is active (`busy == true`), whereas
/// queuing after confirmation stays allowed.
pub fn can_launch_recovery_prompt(prompt: &RecoveryPrompt, busy: bool) -> bool {
    prompt.confirmed && (prompt.queue_after_confirm || !busy)
}

pub fn validate_encrypt_inputs(
    state: &AppState,
    s: &'static Strings,
) -> Result<(Option<u64>, Option<u64>), &'static str> {
    if state.encrypt.sources.is_empty() {
        return Err(s.err_add_source);
    }
    if state.encrypt.password.is_empty() {
        return Err(s.err_enter_pw);
    }
    if state.encrypt.password != state.encrypt.confirm_password {
        return Err(s.err_pw_mismatch);
    }
    let resolved_out_dir = if !state.encrypt.save_next_to_source {
        let p = PathBuf::from(state.encrypt.output_dir.trim());
        if !p.is_dir() {
            return Err(s.err_invalid_out_dir);
        }
        p
    } else {
        state.encrypt.sources[0]
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    };
    let container_size = state
        .encrypt
        .resolve_container_size()
        .map_err(|e| container_size_error_msg(e, s))?;
    let split_part_size = state
        .encrypt
        .resolve_split_size()
        .map_err(|e| split_size_error_msg(e, s))?;
    if let Some(s_bytes) = split_part_size {
        let min_inner = container_size.or_else(|| {
            (!state.encrypt.compress
                && !state.encrypt.preflight_scanning
                && state.encrypt.preflight_scanned_key.0 == state.encrypt.sources
                && state.encrypt.preflight_scanned_key.2 == state.encrypt.exclude_filter_config()
                && state.encrypt.preflight_outer.raw_bytes > 0)
                .then_some(state.encrypt.preflight_outer.raw_bytes)
        });
        if let Some(inner_bytes) = min_inner {
            let disk_bytes = if state.encrypt.reed_solomon {
                rs_wire_size(inner_bytes)
            } else {
                inner_bytes
            };
            if disk_bytes.div_ceil(s_bytes) > MAX_SPLIT_PARTS as u64 {
                return Err(s.err_split_too_many_parts);
            }
        }
    }
    if state.encrypt.enable_hidden {
        if state.encrypt.hidden_sources.is_empty() {
            return Err(s.err_hidden_add_source);
        }
        if state.encrypt.hidden_password.is_empty() {
            return Err(s.err_hidden_enter_pw);
        }
        if state.encrypt.hidden_password != state.encrypt.hidden_confirm_password {
            return Err(s.err_hidden_pw_mismatch);
        }
        if state.encrypt.hidden_password == state.encrypt.password {
            return Err(s.err_hidden_same_pw);
        }
        if matches!(
            check_compartment_sources(&state.encrypt.sources, &state.encrypt.hidden_sources),
            Err(StorageError::InvalidPath(_))
        ) {
            return Err(s.err_compartment_overlap);
        }
    }
    let outer_weak = zxcvbn::zxcvbn(&state.encrypt.password, &[]).score() < zxcvbn::Score::Two;
    let hidden_weak = state.encrypt.enable_hidden
        && zxcvbn::zxcvbn(&state.encrypt.hidden_password, &[]).score() < zxcvbn::Score::Two;
    if (outer_weak || hidden_weak) && !state.encrypt.allow_weak_password {
        return Err(s.err_weak_pw_confirm);
    }
    if state.encrypt.secure_wipe {
        let hidden_slice: &[PathBuf] = if state.encrypt.enable_hidden {
            &state.encrypt.hidden_sources
        } else {
            &[]
        };
        let hidden_kf = if state.encrypt.enable_hidden {
            state.encrypt.hidden_keyfile.as_ref()
        } else {
            None
        };
        if matches!(
            check_wipe_targets(
                state.encrypt.sources.iter().chain(hidden_slice),
                &resolved_out_dir,
                state.encrypt.keyfile.iter().chain(hidden_kf),
            ),
            Err(StorageError::InvalidPath(_))
        ) {
            return Err(s.err_wipe_protected_target);
        }
    }
    Ok((container_size, split_part_size))
}

#[derive(Default)]
pub(super) struct RecoveryActions {
    pub launch: bool,
    pub cancel: bool,
    pub copy: Option<Zeroizing<String>>,
    pub sheet: Option<Zeroizing<String>>,
    pub folder: Option<PathBuf>,
}

/// The recovery words with everything that can be done before the vault is written. Names the
/// vault when an existing one is updated.
pub(super) fn recovery_dialog(
    ctx: &egui::Context,
    s: &Strings,
    prompt: &mut RecoveryPrompt,
    vault: Option<(&str, String)>,
    enable_hidden_now: bool,
    busy_now: bool,
    continue_label: &str,
) -> RecoveryActions {
    let id = match vault {
        Some(_) => "update_recovery",
        None => "encrypt_recovery",
    };
    let mut view = (RecoveryActions::default(), prompt);
    theme::dialog(
        ctx,
        id,
        s.modal_rec_title,
        &mut view,
        |ui, (actions, prompt)| {
            if let Some((name, path)) = vault {
                ui.add(egui::Label::new(name).truncate())
                    .on_hover_text(path);
            }
            recovery_words(ui, s, prompt, enable_hidden_now, actions);
        },
        |ui, (actions, prompt)| {
            theme::check(ui, &mut prompt.confirmed, s.modal_rec_confirm);
            ui.add_space(4.0);
            let ready = can_launch_recovery_prompt(prompt, busy_now);
            (actions.launch, actions.cancel) =
                theme::dialog_buttons(ui, continue_label, ready, s.btn_cancel);
        },
    );
    view.0
}

fn recovery_words(
    ui: &mut egui::Ui,
    s: &Strings,
    prompt: &mut RecoveryPrompt,
    enable_hidden_now: bool,
    actions: &mut RecoveryActions,
) {
    ui.label(s.modal_rec_body);
    if enable_hidden_now {
        ui.colored_label(theme::semantic_warn(ui.visuals()), s.hidden_recovery_note);
    }
    ui.add_space(4.0);
    word_grid(ui, &prompt.phrase);
    ui.add_space(4.0);
    theme::controls_row(ui, |ui| {
        if ui.button(s.btn_copy_phrase).clicked() {
            actions.copy = Some(Zeroizing::new(prompt.phrase.clone()));
        }
        if ui.button(s.btn_save_recovery_sheet).clicked() {
            actions.sheet = Some(Zeroizing::new(prompt.phrase.clone()));
        }
        theme::help(ui, s.modal_rec_sheet_note);
    });
    ui.collapsing(s.rec_split_title, |ui| {
        if super::shamir::counts(ui, s, &mut prompt.share_threshold, &mut prompt.share_total) {
            prompt.share_status.zeroize();
        }
        theme::controls_row(ui, |ui| {
            if ui.button(s.shamir_cards).clicked() {
                actions.folder = rfd::FileDialog::new().pick_folder();
            }
            theme::help(ui, s.shamir_warning);
        });
        if let Some(msg) = &prompt.share_status {
            super::shamir::show_status(ui, msg, prompt.share_status_error);
        }
    });
}

/// The recovery words with their numbers, easy to copy to paper.
fn word_grid(ui: &mut egui::Ui, phrase: &str) {
    const ROW: f32 = 24.0;
    const CELL: f32 = 108.0;
    theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
        let width = ui.available_width().floor();
        ui.set_width(width);
        ui.spacing_mut().item_spacing = egui::Vec2::ZERO;
        let words: Vec<&str> = phrase.split_whitespace().collect();
        let columns = ((width / CELL) as usize).clamp(1, 4);
        let rows = words.len().div_ceil(columns);
        for row in 0..rows {
            ui.horizontal(|ui| {
                // Read down, column by column, like the printed card.
                for i in (row..words.len()).step_by(rows) {
                    let cell = egui::vec2(width / columns as f32, ROW);
                    let layout = egui::Layout::left_to_right(egui::Align::Center);
                    ui.allocate_ui_with_layout(cell, layout, |ui| {
                        ui.set_min_size(cell);
                        let number = egui::RichText::new(format!("{:>2} ", i + 1));
                        ui.weak(number.monospace().size(12.0));
                        ui.label(egui::RichText::new(words[i]).monospace().size(14.0));
                    });
                }
            });
        }
    });
}

/// Report what is wrong with the form. If it is inside the closed options, open them.
fn show_input_error(state: &mut AppState, s: &'static Strings, err: &'static str) {
    state.encrypt.show_options |= [
        s.err_invalid_out_dir,
        s.err_container_invalid_mb,
        s.err_container_out_of_range,
        s.err_hidden_requires_container,
        s.err_split_invalid_mb,
        s.err_split_out_of_range,
        s.err_split_too_many_parts,
        s.err_wipe_protected_target,
    ]
    .contains(&err);
    state.set_status(err, true);
}

fn open_recovery_prompt(state: &mut AppState, s: &'static Strings, queue_after_confirm: bool) {
    if let Err(err_msg) = validate_encrypt_inputs(state, s) {
        show_input_error(state, s, err_msg);
        return;
    }
    let entropy = generate_recovery_entropy();
    let planned_output = Some(state.plan_encrypt_output(None));
    match entropy_to_mnemonic(&entropy) {
        Ok(phrase) => {
            state.encrypt.recovery_prompt = Some(RecoveryPrompt {
                share_threshold: 2,
                share_total: 3,
                share_status: None,
                share_status_error: false,
                phrase: phrase.to_string(),
                entropy,
                confirmed: false,
                queue_after_confirm,
                planned_output,
            });
        }
        Err(e) => state.set_status(e.to_string(), true),
    }
}

fn count_files(count: u64, lang: AppLanguage) -> String {
    match lang {
        AppLanguage::Tr => format!("{count} dosya"),
        AppLanguage::En if count == 1 => "1 file".to_owned(),
        AppLanguage::En => format!("{count} files"),
    }
}

/// The chosen profile, while the form still has its settings.
fn current_profile<'a>(state: &'a AppState, s: &'static Strings) -> Option<&'a str> {
    let name = state.encrypt.selected_profile_name.as_deref()?;
    let key = normalize_profile_name_key(name);
    let saved = &state.config.encrypt_profiles;
    let saved = saved
        .iter()
        .find(|p| normalize_profile_name_key(&p.name) == key)
        .is_some_and(|p| state.encrypt.uses_profile(p));
    let builtin = || {
        BuiltinEncryptPreset::ALL
            .iter()
            .any(|p| p.localized_label(s) == name && state.encrypt.uses_profile(&p.to_profile(s)))
    };
    (saved || builtin()).then_some(name)
}

fn profile_menu(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) {
    let current = current_profile(state, s).map(str::to_owned);
    let text = current.as_deref().unwrap_or(s.lbl_profile);
    let response = theme::menu_button(ui, text, s.lbl_profile);
    #[cfg(test)]
    theme::record_form_metric("profile_menu", true, response.rect);
    let mut apply = None;
    let mut delete = None;
    let mut save = false;
    egui::Popup::menu(&response)
        .close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside)
        // A menu would draw the field and the button without a frame.
        .style(egui::style::StyleModifier::default())
        .align(egui::RectAlign::BOTTOM_END)
        .gap(6.0)
        .width(280.0)
        .show(|ui| {
            for preset in BuiltinEncryptPreset::ALL {
                let label = preset.localized_label(s);
                let chosen = current.as_deref() == Some(label);
                if theme::menu_item(ui, chosen, label, None).0 {
                    apply = Some(preset.to_profile(s));
                    ui.close();
                }
            }
            if !state.config.encrypt_profiles.is_empty() {
                ui.separator();
            }
            // About five lines. The field below stays inside the smallest window.
            egui::ScrollArea::vertical()
                .max_height(190.0)
                .show(ui, |ui| {
                    for profile in &state.config.encrypt_profiles {
                        let chosen = current.as_deref().is_some_and(|name| {
                            let name = normalize_profile_name_key(name);
                            name == normalize_profile_name_key(&profile.name)
                        });
                        let remove = Some(s.btn_delete_profile);
                        let (picked, removed) = theme::menu_item(ui, chosen, &profile.name, remove);
                        if removed {
                            delete = Some(profile.name.clone());
                        } else if picked {
                            apply = Some(profile.clone());
                            ui.close();
                        }
                    }
                });
            ui.separator();
            let row_h = theme::form_control_height(ui);
            let row = egui::vec2(ui.available_width(), row_h);
            let layout = egui::Layout::right_to_left(egui::Align::Center);
            ui.allocate_ui_with_layout(row, layout, |ui| {
                let button = egui::Button::new(s.btn_save_profile);
                let button = ui.add(button.min_size(egui::vec2(0.0, row_h)));
                #[cfg(test)]
                theme::record_form_metric("save_profile", true, button.rect);
                save = button.on_hover_text(s.profile_note).clicked();
                let name = &mut state.encrypt.profile_name_input;
                let width = ui.available_width();
                let edit = theme::styled_singleline_edit(name, width, row_h);
                ui.add(edit.hint_text(s.profile_name_hint));
            });
        });
    if let Some(profile) = apply {
        state.apply_encrypt_profile(&profile);
    }
    if let Some(name) = delete {
        state.delete_encrypt_profile(&name);
    }
    if save {
        let name = state.encrypt.profile_name_input.clone();
        if state.save_current_encrypt_profile(&name).is_ok() {
            egui::Popup::close_all(ui.ctx());
        }
    }
}

fn pick_files(state: &mut AppState) {
    if let Some(files) = rfd::FileDialog::new().pick_files() {
        state.add_dropped_paths(files, Some(Tab::Encrypt));
    }
}

fn pick_folder(state: &mut AppState) {
    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
        state.add_dropped_paths(vec![folder], Some(Tab::Encrypt));
    }
}

enum AddSources {
    Files,
    Folder,
}

/// Title with the buttons that fill the list, and the list below it.
fn sources(
    ui: &mut egui::Ui,
    s: &'static Strings,
    (id, title, help): (&'static str, &str, Option<&str>),
    paths: &mut Vec<PathBuf>,
) -> Option<AddSources> {
    let mut add = None;
    ui.horizontal(|ui| {
        let title = theme::semibold(ui.ctx(), title, 14.0);
        let _title = ui.label(title);
        #[cfg(test)]
        theme::record_form_metric("files_header", false, _title.rect);
        if let Some(help) = help {
            theme::help(ui, help);
        }
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if paths.len() > 1 && ui.button(s.btn_clear_list).clicked() {
                paths.clear();
            }
            if ui.button(s.btn_add_folder).clicked() {
                add = Some(AddSources::Folder);
            }
            let files = ui.button(s.btn_add_files);
            #[cfg(test)]
            theme::record_form_metric("files_header", true, files.rect);
            if files.clicked() {
                add = Some(AddSources::Files);
            }
        });
    });
    if !paths.is_empty() {
        ui.add_space(4.0);
        // Half of the next row shows that there are more.
        super::file_list(ui, id, 151.0, paths, s.btn_remove);
    }
    add
}

fn weak_password_row(ui: &mut egui::Ui, allow: &mut bool, s: &'static Strings) {
    ui.horizontal_wrapped(|ui| {
        ui.colored_label(theme::semantic_warn(ui.visuals()), s.warn_weak_pw);
        ui.add_space(8.0);
        let _check = theme::check(ui, allow, s.chk_allow_weak_pw);
        #[cfg(test)]
        theme::record_form_metric("accept_weak", true, _check.rect);
    });
}

fn is_weak(score: Option<zxcvbn::Score>) -> bool {
    score.is_some_and(|score| score < zxcvbn::Score::Two)
}

fn custom_size(ui: &mut egui::Ui, mib: &mut String) {
    let row = egui::vec2(ui.available_width(), theme::form_control_height(ui));
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        ui.weak("MiB");
        let _field = ui.add(theme::styled_singleline_edit(mib, 72.0, row.y));
        #[cfg(test)]
        theme::record_form_metric("inline_inputs", false, _field.rect);
    });
}

fn size_text(label: &str, custom: bool, mib: &str) -> String {
    if custom {
        format!("{} MiB", mib.trim())
    } else {
        label.to_owned()
    }
}

/// What is set in the options, the most important first.
fn options_summary(e: &EncryptFields, s: &'static Strings) -> String {
    let mut parts = Vec::new();
    if let Some(path) = &e.keyfile {
        let name = path.file_name().unwrap_or(path.as_os_str());
        parts.push(format!("{}: {}", s.opt_keyfile, name.to_string_lossy()));
    }
    for (on, name) in [
        (e.enable_hidden, s.hidden_section_title),
        (e.stealth, s.opt_stealth),
        (e.reed_solomon, s.rs_mode),
    ] {
        if on {
            parts.push(name.to_owned());
        }
    }
    if e.container_preset != ContainerSizePreset::Auto {
        let custom = e.container_preset == ContainerSizePreset::Custom;
        let label = e.container_preset.localized_label(s);
        let size = size_text(label, custom, &e.container_custom_mb);
        parts.push(format!("{}: {size}", s.lbl_container_size));
    }
    if e.split_preset != SplitSizePreset::None {
        let custom = e.split_preset == SplitSizePreset::Custom;
        let label = e.split_preset.localized_label(s);
        let size = size_text(label, custom, &e.split_custom_mb);
        parts.push(format!("{}: {size}", s.lbl_split_volume));
    }
    if !e.save_next_to_source {
        parts.push(format!("{}: {}", s.opt_save_to, e.output_dir.trim()));
    }
    if e.use_dev_exclude_preset || !e.exclude_filter_config().exclude_patterns.is_empty() {
        parts.push(s.opt_exclude.to_owned());
    }
    if e.compress {
        parts.push(s.chk_compress.to_owned());
    }
    parts.join("  ·  ")
}

fn options(ui: &mut egui::Ui, e: &mut EncryptFields, s: &'static Strings) {
    theme::columns(
        ui,
        e,
        |ui, e| {
            // While the vault goes next to its first file, the field is empty.
            let mut dir = if e.save_next_to_source {
                String::new()
            } else {
                e.output_dir.clone()
            };
            if theme::folder_field(ui, s.opt_save_to, s.hint_first_file, &mut dir, s) {
                e.set_output_dir(dir);
            }
        },
        |ui, e| theme::keyfile_field(ui, s.opt_keyfile, Some(s.keyfile_help), &mut e.keyfile, s),
    );
    ui.add_space(4.0);
    theme::columns(
        ui,
        e,
        |ui, e| {
            ui.spacing_mut().item_spacing.y = 2.0;
            theme::switch_row(ui, &mut e.compress, s.chk_compress, None);
            let mut stealth = e.stealth;
            let row = ui.add_enabled_ui(!e.reed_solomon, |ui| {
                theme::switch_row(ui, &mut stealth, s.opt_stealth, Some(s.stealth_help))
            });
            let row = row.inner.on_disabled_hover_text(s.stealth_disabled_tip);
            if row.changed() {
                e.set_stealth(stealth);
            }
            let mut rs = e.reed_solomon;
            let row = ui.add_enabled_ui(!e.stealth, |ui| {
                theme::switch_row(ui, &mut rs, s.rs_mode, Some(s.rs_help))
            });
            let row = row.inner.on_disabled_hover_text(s.rs_disabled_tip);
            if row.changed() {
                e.set_reed_solomon(rs);
            }

            let help = s.hint_container_padding;
            theme::option_row(ui, s.lbl_container_size, help, |ui| {
                let _combo = egui::ComboBox::from_id_salt("enc_container_preset")
                    .icon(theme::combo_arrow)
                    .selected_text(e.container_preset.localized_label(s))
                    .show_ui(ui, |ui| {
                        for preset in ContainerSizePreset::ALL {
                            if e.enable_hidden && preset == ContainerSizePreset::Auto {
                                continue;
                            }
                            let label = preset.localized_label(s);
                            ui.selectable_value(&mut e.container_preset, preset, label);
                        }
                    });
                #[cfg(test)]
                theme::record_form_metric("encrypt_opt_controls", false, _combo.response.rect);
            });
            if e.container_preset == ContainerSizePreset::Custom {
                custom_size(ui, &mut e.container_custom_mb);
            }
            theme::option_row(ui, s.lbl_split_volume, s.hint_split_volume, |ui| {
                let _combo = egui::ComboBox::from_id_salt("enc_split_preset")
                    .icon(theme::combo_arrow)
                    .selected_text(e.split_preset.localized_label(s))
                    .show_ui(ui, |ui| {
                        for preset in SplitSizePreset::ALL {
                            let label = preset.localized_label(s);
                            ui.selectable_value(&mut e.split_preset, preset, label);
                        }
                    });
                #[cfg(test)]
                theme::record_form_metric("encrypt_opt_controls", false, _combo.response.rect);
            });
            if e.split_preset == SplitSizePreset::Custom {
                custom_size(ui, &mut e.split_custom_mb);
            }
        },
        |ui, e| {
            ui.spacing_mut().item_spacing.y = 2.0;
            let mut hidden = e.enable_hidden;
            let help = Some(s.hidden_section_hint);
            if theme::switch_row(ui, &mut hidden, s.hidden_section_title, help).changed() {
                e.set_hidden_enabled(hidden);
            }
            theme::switch_row(ui, &mut e.secure_wipe, s.chk_secure_wipe, None);
            theme::switch_row(ui, &mut e.respect_rpmignore, s.enc_respect_ignore, None);
            let junk = rpm_storage::DEV_OS_EXCLUDE_PRESET.join(", ");
            let help = Some(junk.as_str());
            theme::switch_row(ui, &mut e.use_dev_exclude_preset, s.enc_dev_junk, help);
            theme::named_field(ui, s.opt_exclude, None, |ui, label| {
                ui.add(
                    egui::TextEdit::multiline(&mut e.exclude_patterns_text)
                        .desired_rows(2)
                        .desired_width(f32::INFINITY)
                        .hint_text(s.enc_glob_hint),
                )
                .labelled_by(label);
            });
        },
    );
}

fn hidden_vault(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings, outer_weak: bool) {
    let lang = state.config.language;
    let e = &mut state.encrypt;
    let head = (
        "enc_hidden_sources",
        s.hidden_section_title,
        Some(s.hidden_limits_note),
    );
    match sources(ui, s, head, &mut e.hidden_sources) {
        Some(AddSources::Files) => {
            if let Some(files) = rfd::FileDialog::new().pick_files() {
                e.add_hidden_sources(files);
            }
        }
        Some(AddSources::Folder) => {
            if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                e.add_hidden_sources(vec![folder]);
            }
        }
        None => {}
    }
    ui.add_space(4.0);
    let password = super::NewPassword {
        group: "encrypt_hidden_creds",
        name: s.lbl_hidden_password,
        password: &mut e.hidden_password,
        confirm: &mut e.hidden_confirm_password,
        shown: &mut e.show_hidden_password,
        cache: &mut e.hidden_pw_strength_cache,
    };
    let (changed, score) = password.show(ui, s, lang);
    if changed {
        e.allow_weak_password = false;
    }
    if is_weak(score) && !outer_weak {
        weak_password_row(ui, &mut e.allow_weak_password, s);
    }
    theme::columns(
        ui,
        e,
        |ui, e| {
            let help = Some(s.keyfile_help_hidden);
            theme::keyfile_field(ui, s.opt_keyfile, help, &mut e.hidden_keyfile, s);
        },
        |ui, e| {
            ui.add_space(21.0);
            theme::switch_row(ui, &mut e.hidden_compress, s.chk_compress, None);
        },
    );
    ui.add_space(4.0);
    ui.colored_label(theme::semantic_warn(ui.visuals()), s.hidden_recovery_note);
}

/// The scanned files that go into the vault.
fn scans<'a>(state: &AppState, est: &'a EncryptPreflightEstimate) -> Vec<&'a SourceSizeSummary> {
    let hidden = state.encrypt.enable_hidden.then_some(&est.hidden);
    std::iter::once(&est.outer).chain(hidden).collect()
}

/// Everything about the coming vault that the user has to know before the start.
fn notes(
    state: &AppState,
    s: &'static Strings,
    visuals: &egui::Visuals,
) -> Vec<(egui::Color32, String)> {
    let mut out = Vec::new();
    let (warn, err) = (theme::semantic_warn(visuals), theme::semantic_err(visuals));
    if state.encrypt.secure_wipe {
        out.push((warn, s.wipe_warning_note.to_owned()));
    }
    if state.encrypt.preflight_scanning {
        return out;
    }
    let lang = state.config.language;
    let est = state.encrypt.preflight_estimate();
    let scans = scans(state, &est);
    let skipped: u64 = scans.iter().map(|x| x.skipped_symlinks).sum();
    let unreadable: u64 = scans.iter().map(|x| x.unreadable_entries).sum();
    let truncated = scans.iter().any(|x| x.truncated);
    if skipped > 0 {
        out.push((warn, format!("{} {skipped}", s.preflight_symlinks)));
    }
    if unreadable > 0 {
        out.push((warn, format!("{} {unreadable}", s.preflight_unreadable)));
    }
    if truncated {
        out.push((warn, s.preflight_truncated.to_owned()));
    }
    match est.split {
        SplitEstimateStatus::Off | SplitEstimateStatus::Parts { .. } => {}
        SplitEstimateStatus::Invalid(e) => out.push((err, split_size_error_msg(e, s).to_owned())),
        SplitEstimateStatus::TooManyParts { .. } => {
            out.push((err, s.err_split_too_many_parts.to_owned()));
        }
    }
    match est.fit {
        ContainerFitStatus::NoContainer | ContainerFitStatus::Fits { .. } => {}
        ContainerFitStatus::InvalidContainer(e) => {
            out.push((err, container_size_error_msg(e, s).to_owned()));
        }
        ContainerFitStatus::CompressionDependent {
            required_uncompressed,
            container_bytes,
            suggested_mib,
        } => {
            let need = format_bytes(required_uncompressed);
            let have = format_bytes(container_bytes);
            let text = match lang {
                AppLanguage::Tr => format!(
                    "Sabit kasa boyutu ({have}) yetmeyebilir: sıkıştırmadan ~{need}. En az {suggested_mib} MiB seçin."
                ),
                AppLanguage::En => format!(
                    "The fixed vault size ({have}) may be too small: ~{need} without compression. Choose at least {suggested_mib} MiB."
                ),
            };
            out.push((warn, text));
        }
        ContainerFitStatus::ExceedsContainer {
            required_bytes,
            container_bytes,
            suggested_mib,
        } => {
            let need = format_bytes(required_bytes);
            let have = format_bytes(container_bytes);
            let text = match lang {
                AppLanguage::Tr => format!(
                    "Sabit kasa boyutu ({have}) yetmiyor: ~{need} gerekli. En az {suggested_mib} MiB seçin."
                ),
                AppLanguage::En => format!(
                    "The fixed vault size ({have}) is too small: ~{need} needed. Choose at least {suggested_mib} MiB."
                ),
            };
            out.push((err, text));
        }
    }
    out
}

fn has_no_files(e: &EncryptFields) -> bool {
    e.sources.is_empty() && !(e.enable_hidden && !e.hidden_sources.is_empty())
}

/// One line about the coming vault: "2 files (4 B) → ~7.2 KiB".
fn vault_summary(state: &AppState, s: &'static Strings) -> String {
    if has_no_files(&state.encrypt) {
        return String::new();
    }
    if state.encrypt.preflight_scanning {
        return s.preflight_scanning.to_owned();
    }
    let lang = state.config.language;
    let est = state.encrypt.preflight_estimate();
    let scans = scans(state, &est);
    let sum = |value: fn(&SourceSizeSummary) -> u64| -> u64 {
        scans.iter().fold(0, |n, x| n.saturating_add(value(x)))
    };
    let files = count_files(sum(|x| x.file_count), lang);
    let bytes = format_bytes(sum(|x| x.raw_bytes));
    let vault = format_bytes(est.estimated_disk_bytes);
    let mut line = format!("{files} ({bytes})  →  ~{vault}");
    if let SplitEstimateStatus::Parts {
        estimated_parts, ..
    } = est.split
    {
        let parts = match lang {
            AppLanguage::Tr => "parça",
            AppLanguage::En if estimated_parts == 1 => "part",
            AppLanguage::En => "parts",
        };
        line.push_str(&format!("  ·  ~{estimated_parts} {parts}"));
    }
    if let ContainerFitStatus::Fits { free_bytes, .. } = est.fit {
        let free = format_bytes(free_bytes);
        line.push_str(&match lang {
            AppLanguage::Tr => format!("  ·  ~{free} boş"),
            AppLanguage::En => format!("  ·  ~{free} free"),
        });
    }
    let excluded = sum(|x| x.excluded_files);
    if excluded > 0 {
        line.push_str(&match lang {
            AppLanguage::Tr => format!("  ·  {excluded} dosya hariç"),
            AppLanguage::En => format!("  ·  {excluded} excluded"),
        });
    }
    line
}

fn action_card(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) {
    const BUTTONS: f32 = 300.0;
    let notes = notes(state, s, ui.visuals());
    for (color, text) in &notes {
        ui.colored_label(*color, text);
    }
    if !notes.is_empty() {
        ui.add_space(4.0);
    }
    let summary = vault_summary(state, s);
    let narrow = ui.available_width() < BUTTONS + 240.0;
    if narrow {
        ui.label(&summary);
    }
    let mut start = None;
    let row = egui::vec2(ui.available_width(), 40.0);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        let main = theme::primary_button(s.btn_encrypt_now, ui.visuals());
        let main = ui.add_enabled(!state.busy, main);
        #[cfg(test)]
        theme::record_form_metric("encrypt_main", true, main.rect);
        if main.clicked() {
            start = Some(false);
        }
        let queue = theme::secondary_button(s.btn_add_to_queue);
        if ui.add(queue).clicked() {
            start = Some(true);
        }
        if !narrow {
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                ui.add(egui::Label::new(&summary).truncate());
            });
        }
    });
    if let Some(queue) = start {
        open_recovery_prompt(state, s, queue);
    }
}

fn form(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) {
    const GAP: f32 = 12.0;
    theme::page_header_with(ui, s.tab_encrypt, |ui| profile_menu(ui, state, s));

    let head = ("enc_sources", s.enc_sources, None);
    let add = theme::section_card(ui, |ui| sources(ui, s, head, &mut state.encrypt.sources));
    match add {
        Some(AddSources::Files) => pick_files(state),
        Some(AddSources::Folder) => pick_folder(state),
        None => {}
    }

    ui.add_space(GAP);
    let lang = state.config.language;
    let e = &mut state.encrypt;
    let outer_weak = theme::section_card(ui, |ui| {
        let password = super::NewPassword {
            group: "encrypt_creds",
            name: s.lbl_password,
            password: &mut e.password,
            confirm: &mut e.confirm_password,
            shown: &mut e.show_password,
            cache: &mut e.pw_strength_cache,
        };
        let (changed, score) = password.show(ui, s, lang);
        if changed {
            e.allow_weak_password = false;
        }
        if is_weak(score) {
            weak_password_row(ui, &mut e.allow_weak_password, s);
        }
        is_weak(score)
    });

    ui.add_space(GAP);
    let summary = options_summary(e, s);
    let mut open = e.show_options;
    theme::expander(ui, "enc_options", &mut open, s.opt_title, &summary, |ui| {
        options(ui, e, s);
    });
    e.show_options = open;

    if state.encrypt.enable_hidden {
        ui.add_space(GAP);
        theme::section_card(ui, |ui| hidden_vault(ui, state, s, outer_weak));
    }

    ui.add_space(GAP);
    theme::section_card(ui, |ui| action_card(ui, state, s));
}

pub fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    state.trigger_preflight_scan_if_needed(ctx, tx);
    let s = state.strings();
    if has_no_files(&state.encrypt) && state.encrypt.recovery_prompt.is_none() {
        let just_done = state
            .last_action
            .as_ref()
            .is_some_and(|a| a.tab == Tab::Encrypt)
            && !state.is_error;
        let title = if just_done {
            s.done_encrypt
        } else {
            s.hero_encrypt
        };
        let buttons = [s.btn_choose_files, s.btn_choose_folder];
        match super::empty_state(ui, title, true, just_done, &buttons) {
            Some(0) => pick_files(state),
            Some(_) => pick_folder(state),
            None => {}
        }
        return;
    }
    form(ui, state, s);

    // Modal recovery phrase confirmation before launching worker thread
    let mut launch = false;
    let mut close_modal = false;
    let mut copy_phrase_now: Option<Zeroizing<String>> = None;
    let mut share_folder = None;
    let mut save_sheet_phrase: Option<Zeroizing<String>> = None;
    let enable_hidden_now = state.encrypt.enable_hidden;
    let busy_now = state.busy;
    if let Some(prompt) = state.encrypt.recovery_prompt.as_mut() {
        let actions = recovery_dialog(
            ctx,
            s,
            prompt,
            None,
            enable_hidden_now,
            busy_now,
            if prompt.queue_after_confirm {
                s.btn_add_to_queue
            } else {
                s.btn_continue_encrypt
            },
        );
        launch = actions.launch;
        close_modal = actions.cancel;
        copy_phrase_now = actions.copy;
        share_folder = actions.folder;
        save_sheet_phrase = actions.sheet;
    }

    if let (Some(folder), Some(prompt)) = (share_folder, state.encrypt.recovery_prompt.as_ref()) {
        let label = card_label(
            prompt.planned_output.as_deref().unwrap_or(Path::new("")),
            !matches!(state.encrypt.split_preset, SplitSizePreset::None),
        );
        let status = rpm_core::split_recovery_entropy(
            &prompt.entropy,
            prompt.share_threshold,
            prompt.share_total,
        )
        .map_err(|e| e.to_string())
        .and_then(|shares| {
            super::shamir::save_cards(
                &folder,
                &shares,
                &label,
                state.encrypt.keyfile.is_some(),
                state.config.language,
                &state.encrypt,
                s,
            )
        });
        if let Some(prompt) = &mut state.encrypt.recovery_prompt {
            prompt.share_status.zeroize();
            prompt.share_status_error = status.is_err();
            prompt.share_status = Some(status.unwrap_or_else(|e| e));
        }
    }
    if let Some(mut phrase) = copy_phrase_now {
        state.copy_secret_with_autoclear(ctx, std::mem::take(&mut *phrase), s.status_rec_copied);
    }

    if let Some(phrase) = save_sheet_phrase {
        let is_split = !matches!(state.encrypt.split_preset, SplitSizePreset::None);
        let prompt = state.encrypt.recovery_prompt.as_ref();
        let planned = prompt.and_then(|p| p.planned_output.as_deref());
        let vault_label = card_label(planned.unwrap_or(Path::new("")), is_split);
        let default_name = suggested_recovery_sheet_filename(Some(&vault_label));
        if let Some(path) = rfd::FileDialog::new()
            .add_filter("HTML Printable Sheet", &["html"])
            .set_file_name(&default_name)
            .save_file()
        {
            let hidden_srcs: &[PathBuf] = if state.encrypt.enable_hidden {
                &state.encrypt.hidden_sources
            } else {
                &[]
            };
            let hidden_kf = if state.encrypt.enable_hidden {
                state.encrypt.hidden_keyfile.as_deref()
            } else {
                None
            };
            if let Err(conflict) = check_recovery_sheet_save_path(
                &path,
                &state.encrypt.sources,
                hidden_srcs,
                state.encrypt.keyfile.as_deref(),
                hidden_kf,
                state.encrypt.secure_wipe,
            ) {
                let msg = match conflict {
                    RecoverySheetPathConflict::InsideSourceWillBeWiped => {
                        s.err_rec_sheet_in_source_wipe
                    }
                    RecoverySheetPathConflict::InsideSource => s.err_rec_sheet_in_source,
                    RecoverySheetPathConflict::OverwritesKeyfile => {
                        s.err_rec_sheet_conflicts_keyfile
                    }
                };
                state.set_status(msg, true);
            } else {
                let info = RecoverySheetInfo {
                    phrase: phrase.as_str(),
                    vault_label: Some(&vault_label),
                    created_at_utc: None,
                    has_keyfile: state.encrypt.keyfile.is_some(),
                    language: state.config.language,
                };
                match write_recovery_sheet_html(&path, &info) {
                    Ok(()) => state.set_status(
                        format!("{}: {}", s.status_rec_sheet_saved, path.display()),
                        false,
                    ),
                    Err(err) => state.set_status(format!("{}: {err}", s.err_rec_sheet_save), true),
                }
            }
        }
    }

    if close_modal {
        state.encrypt.recovery_prompt = None;
        state.set_status(s.status_enc_cancelled, false);
    } else if launch {
        let wants_direct_launch = state
            .encrypt
            .recovery_prompt
            .as_ref()
            .is_some_and(|p| !p.queue_after_confirm);
        if wants_direct_launch && state.busy {
            return;
        }
        let (container_size, split_part_bytes) = match validate_encrypt_inputs(state, s) {
            Ok(pair) => pair,
            Err(err_msg) => {
                state.encrypt.recovery_prompt = None;
                show_input_error(state, s, err_msg);
                return;
            }
        };
        let Some(output) = confirm_output(state, s) else {
            return;
        };
        let planned_output = Some(output.clone());
        if let Some(prompt) = state.encrypt.recovery_prompt.take() {
            let out_dir = if state.encrypt.save_next_to_source {
                None
            } else {
                Some(PathBuf::from(state.encrypt.output_dir.trim()))
            };
            if prompt.queue_after_confirm {
                if state.encrypt.enable_hidden {
                    let Some(container_size_bytes) = container_size else {
                        state.set_status(s.err_hidden_requires_container, true);
                        return;
                    };
                    let decoy_pw = Zeroizing::new(std::mem::take(&mut state.encrypt.password));
                    let hidden_pw =
                        Zeroizing::new(std::mem::take(&mut state.encrypt.hidden_password));
                    let decoy_sources = state.encrypt.sources.clone();
                    let hidden_sources = state.encrypt.hidden_sources.clone();
                    let enqueued = state.try_enqueue_job(QueuedJobKind::EncryptHidden {
                        filter: state.encrypt.exclude_filter_config(),
                        decoy_sources,
                        hidden_sources,
                        decoy_password: decoy_pw,
                        hidden_password: hidden_pw,
                        decoy_recovery_entropy: prompt.entropy.clone(),
                        decoy_keyfile: state.encrypt.keyfile.clone(),
                        decoy_keyfile_hash: None,
                        hidden_keyfile: state.encrypt.hidden_keyfile.clone(),
                        hidden_keyfile_hash: None,
                        output_dir: out_dir,
                        planned_output,
                        decoy_compressed: state.encrypt.compress,
                        hidden_compressed: state.encrypt.hidden_compress,
                        container_size_bytes,
                        split_part_bytes,
                        stealth: state.encrypt.stealth,
                        reed_solomon: state.encrypt.reed_solomon,
                        secure_wipe: state.encrypt.secure_wipe,
                        wipe_passes: state.config.wipe_passes,
                        kdf: state.config.kdf_params(),
                    });
                    if enqueued.is_ok() {
                        state.encrypt.sources.clear();
                        state.encrypt.hidden_sources.clear();
                    }
                    state.clear_encrypt_secrets();
                } else {
                    let pw = Zeroizing::new(std::mem::take(&mut state.encrypt.password));
                    let sources = state.encrypt.sources.clone();
                    let enqueued = state.try_enqueue_job(QueuedJobKind::Encrypt {
                        filter: state.encrypt.exclude_filter_config(),
                        sources,
                        password: pw,
                        recovery_entropy: prompt.entropy.clone(),
                        keyfile: state.encrypt.keyfile.clone(),
                        keyfile_hash: None,
                        output_dir: out_dir,
                        planned_output,
                        compress: state.encrypt.compress,
                        container_size_bytes: container_size,
                        split_part_bytes,
                        stealth: state.encrypt.stealth,
                        reed_solomon: state.encrypt.reed_solomon,
                        secure_wipe: state.encrypt.secure_wipe,
                        wipe_passes: state.config.wipe_passes,
                        kdf: state.config.kdf_params(),
                    });
                    if enqueued.is_ok() {
                        state.encrypt.sources.clear();
                    }
                    state.clear_encrypt_secrets();
                }
            } else {
                if state.busy {
                    return;
                }
                if state.encrypt.enable_hidden {
                    let Some(container_size_bytes) = container_size else {
                        state.set_status(s.err_hidden_requires_container, true);
                        return;
                    };
                    let (scope, job_cancel) =
                        state.begin_transfer_job(s.status_enc_hidden_running, cancel);
                    state.encrypt.launched = Some(LaunchedEncrypt {
                        sources: state.encrypt.sources.clone(),
                        hidden_sources: state.encrypt.hidden_sources.clone(),
                        output,
                    });
                    let decoy_pw = Zeroizing::new(std::mem::take(&mut state.encrypt.password));
                    let hidden_pw =
                        Zeroizing::new(std::mem::take(&mut state.encrypt.hidden_password));
                    state.clear_encrypt_secrets();
                    worker::spawn_encrypt_hidden_scoped(
                        state.encrypt.exclude_filter_config(),
                        ctx.clone(),
                        tx.clone(),
                        job_cancel,
                        Some(scope),
                        state.encrypt.sources.clone(),
                        state.encrypt.hidden_sources.clone(),
                        decoy_pw,
                        hidden_pw,
                        prompt.entropy.clone(),
                        state.encrypt.keyfile.clone(),
                        state.encrypt.hidden_keyfile.clone(),
                        out_dir,
                        planned_output,
                        state.encrypt.compress,
                        state.encrypt.hidden_compress,
                        container_size_bytes,
                        split_part_bytes,
                        state.encrypt.stealth,
                        state.encrypt.reed_solomon,
                        state.encrypt.secure_wipe,
                        state.config.wipe_passes,
                        state.config.kdf_params(),
                        usize::from(state.config.pipeline_threads),
                        state.config.language,
                    );
                } else {
                    let (scope, job_cancel) =
                        state.begin_transfer_job(s.status_enc_running, cancel);
                    state.encrypt.launched = Some(LaunchedEncrypt {
                        sources: state.encrypt.sources.clone(),
                        hidden_sources: Vec::new(),
                        output,
                    });
                    let pw = Zeroizing::new(std::mem::take(&mut state.encrypt.password));
                    state.clear_encrypt_secrets();
                    worker::spawn_encrypt_scoped(
                        state.encrypt.exclude_filter_config(),
                        ctx.clone(),
                        tx.clone(),
                        job_cancel,
                        Some(scope),
                        state.encrypt.sources.clone(),
                        pw,
                        prompt.entropy.clone(),
                        state.encrypt.keyfile.clone(),
                        out_dir,
                        planned_output,
                        state.encrypt.compress,
                        container_size,
                        split_part_bytes,
                        state.encrypt.stealth,
                        state.encrypt.reed_solomon,
                        state.encrypt.secure_wipe,
                        state.config.wipe_passes,
                        state.config.kdf_params(),
                        usize::from(state.config.pipeline_threads),
                        state.config.language,
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use eframe::egui::{Event, Key};

    use super::*;
    use crate::app::preview_tests::{isolated_app, run_frame};
    use crate::app::RpmApp;

    const STRONG: &str = "Correct-Horse!42";

    fn ready_app(dir: &Path) -> RpmApp {
        let source = dir.join("note.txt");
        std::fs::write(&source, b"note").unwrap();
        let mut app = isolated_app();
        app.state.encrypt.sources = vec![source];
        app.state.encrypt.password = STRONG.into();
        app.state.encrypt.confirm_password = STRONG.into();
        app
    }

    fn click(ctx: &egui::Context, app: &mut RpmApp, pos: egui::Pos2) {
        run_frame(ctx, app, vec![Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            let event = Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: egui::Modifiers::NONE,
            };
            run_frame(ctx, app, vec![event]);
        }
    }

    fn rects(ctx: &egui::Context, app: &mut RpmApp, group: &str) -> Vec<egui::Rect> {
        let (_, all) = theme::capture_form_metrics(|| run_frame(ctx, app, vec![]));
        let wanted = all.iter().filter(|m| m.group == group);
        wanted.map(|m| m.rect).collect()
    }

    #[test]
    fn the_main_button_is_visible_without_scrolling() {
        let dir = tempfile::tempdir().unwrap();
        for (width, height, files, card) in [(1080.0, 760.0, 3, true), (860.0, 560.0, 1, false)] {
            for (lang, wide) in [
                (AppLanguage::Tr, false),
                (AppLanguage::En, false),
                (AppLanguage::Tr, true),
                (AppLanguage::En, true),
            ] {
                let ctx = egui::Context::default();
                crate::fonts::configure_test_fonts(&ctx, wide);
                let mut app = ready_app(dir.path());
                app.state.set_language(lang);
                app.state.encrypt.sources = (0..files)
                    .map(|i| dir.path().join(format!("{i}.txt")))
                    .collect();
                if card {
                    app.state.set_status("an error that stays", true);
                } else {
                    app.state.status.clear();
                }
                let mut button = egui::Rect::NOTHING;
                for _ in 0..40 {
                    let raw = egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(
                            egui::Pos2::ZERO,
                            egui::vec2(width, height),
                        )),
                        ..Default::default()
                    };
                    let (mut out, all) =
                        theme::capture_form_metrics(|| ctx.run_ui(raw, |ui| app.render_ui(ui)));
                    out.textures_delta.clear();
                    button = all
                        .iter()
                        .rfind(|m| m.group == "encrypt_main")
                        .unwrap()
                        .rect;
                }
                let bottom = height - app.last_status_bar_height;
                assert_eq!(app.last_status_bar_height > 0.0, card);
                assert!(
                    button.max.y <= bottom,
                    "{lang:?} {wide}: {button:?} {bottom}"
                );
            }
        }
    }

    #[test]
    fn an_error_inside_the_closed_options_opens_them() {
        type Break = fn(&mut EncryptFields);
        let dir = tempfile::tempdir().unwrap();
        let inside: [(&str, Break); 7] = [
            ("folder", |e| e.set_output_dir("no/such/folder".into())),
            ("size", |e| {
                e.container_preset = ContainerSizePreset::Custom;
                e.container_custom_mb = "x".into();
            }),
            ("size limit", |e| {
                e.container_preset = ContainerSizePreset::Custom;
                e.container_custom_mb = "65537".into();
            }),
            ("part", |e| {
                e.split_preset = SplitSizePreset::Custom;
                e.split_custom_mb = "0".into();
            }),
            ("part limit", |e| {
                e.split_preset = SplitSizePreset::Custom;
                e.split_custom_mb = "65537".into();
            }),
            ("too many parts", |e| {
                e.container_preset = ContainerSizePreset::Custom;
                e.container_custom_mb = "20000".into();
                e.split_preset = SplitSizePreset::Custom;
                e.split_custom_mb = "1".into();
            }),
            ("wiped keyfile", |e| {
                e.secure_wipe = true;
                e.keyfile = Some(e.sources[0].clone());
            }),
        ];
        let outside: [(&str, Break); 4] = [
            ("no file", |e| e.sources.clear()),
            ("no password", |e| e.password.clear()),
            ("other password", |e| e.confirm_password.push('x')),
            ("hidden vault without files", |e| e.set_hidden_enabled(true)),
        ];
        let cases = inside.map(|c| (c, true)).into_iter();
        for ((name, change), opens) in cases.chain(outside.map(|c| (c, false))) {
            let mut app = ready_app(dir.path());
            let state = &mut app.state;
            change(&mut state.encrypt);
            let s = state.strings();
            open_recovery_prompt(state, s, false);
            assert!(state.is_error, "{name}");
            assert!(state.encrypt.recovery_prompt.is_none(), "{name}");
            assert_eq!(
                state.encrypt.show_options, opens,
                "{name}: {}",
                state.status
            );
        }
    }

    #[test]
    fn closed_options_tell_what_is_set_and_wiping_is_always_announced() {
        let dir = tempfile::tempdir().unwrap();
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            let mut app = ready_app(dir.path());
            app.state.set_language(lang);
            let s = app.state.strings();
            let e = &mut app.state.encrypt;
            e.compress = false;
            assert_eq!(options_summary(e, s), "");

            e.compress = true;
            e.keyfile = Some(dir.path().join("my.key"));
            e.set_stealth(true);
            e.set_hidden_enabled(true);
            e.split_preset = SplitSizePreset::Custom;
            e.split_custom_mb = " 7 ".into();
            e.set_output_dir("D:/backup".into());
            e.exclude_patterns_text = "*.log".into();
            let summary = options_summary(e, s);
            for part in [
                "my.key",
                s.opt_stealth,
                s.hidden_section_title,
                "50 MiB",
                "7 MiB",
                "D:/backup",
                s.opt_exclude,
                s.chk_compress,
            ] {
                assert!(summary.contains(part), "{part} is missing in {summary}");
            }
            e.set_reed_solomon(true);
            assert!(options_summary(e, s).contains(s.rs_mode));

            let visuals = egui::Visuals::dark();
            let warned = |state: &AppState| {
                let notes = notes(state, s, &visuals);
                notes.iter().any(|(_, text)| text == s.wipe_warning_note)
            };
            assert!(!warned(&app.state));
            app.state.encrypt.secure_wipe = true;
            for scanning in [false, true] {
                app.state.encrypt.preflight_scanning = scanning;
                assert!(warned(&app.state));
            }
        }
    }

    #[test]
    fn the_summary_counts_both_vaults() {
        let mut app = isolated_app();
        app.state.set_language(AppLanguage::En);
        let s = app.state.strings();
        assert_eq!(vault_summary(&app.state, s), "");
        let size = |file_count, raw_bytes, excluded_files| SourceSizeSummary {
            file_count,
            raw_bytes,
            excluded_files,
            ..Default::default()
        };
        app.state.encrypt.sources = vec!["a".into()];
        app.state.encrypt.preflight_outer = size(1, 1024, 0);
        app.state.encrypt.preflight_hidden = size(2, 2048, 4);
        let line = vault_summary(&app.state, s);
        assert!(line.starts_with("1 file (1.0 KiB)"), "{line}");
        assert!(!line.contains("excluded"), "{line}");
        app.state.encrypt.set_hidden_enabled(true);
        let line = vault_summary(&app.state, s);
        assert!(line.starts_with("3 files (3.0 KiB)"), "{line}");
        for part in ["50.0 MiB", "free", "4 excluded"] {
            assert!(line.contains(part), "{line}");
        }
    }

    #[test]
    fn files_that_stay_out_of_the_vault_are_reported() {
        let mut app = isolated_app();
        let s = app.state.strings();
        app.state.encrypt.preflight_outer = SourceSizeSummary {
            skipped_symlinks: 2,
            unreadable_entries: 3,
            truncated: true,
            ..Default::default()
        };
        // Without a hidden vault its old scan does not count.
        app.state.encrypt.preflight_hidden = app.state.encrypt.preflight_outer.clone();
        let notes = notes(&app.state, s, &egui::Visuals::dark());
        let text: Vec<_> = notes.into_iter().map(|(_, text)| text).collect();
        assert_eq!(
            text,
            [
                format!("{} 2", s.preflight_symlinks),
                format!("{} 3", s.preflight_unreadable),
                s.preflight_truncated.to_owned(),
            ]
        );
    }

    #[test]
    fn a_profile_name_is_shown_only_while_its_settings_are_unchanged() {
        let mut app = isolated_app();
        let s = app.state.strings();
        assert_eq!(current_profile(&app.state, s), None);
        for preset in BuiltinEncryptPreset::ALL {
            let profile = preset.to_profile(s);
            app.state.apply_encrypt_profile(&profile);
            assert_eq!(current_profile(&app.state, s), Some(profile.name.as_str()));
            app.state.encrypt.secure_wipe = true;
            assert_eq!(current_profile(&app.state, s), None);
            app.state.encrypt.secure_wipe = false;
        }

        // An old profile can name a folder that it does not use.
        let old = rpm_storage::EncryptProfile {
            name: "Old".into(),
            save_next_to_source: true,
            output_dir: "D:/unused".into(),
            ..Default::default()
        };
        app.state.config.encrypt_profiles = vec![old.clone()];
        app.state.encrypt.set_output_dir("D:/other".into());
        app.state.apply_encrypt_profile(&old);
        assert!(app.state.encrypt.save_next_to_source);
        assert_eq!(app.state.encrypt.output_dir, "");
        assert_eq!(current_profile(&app.state, s), Some("Old"));
        app.state.encrypt.set_output_dir(" D:/other ".into());
        assert!(!app.state.encrypt.save_next_to_source);
        assert_eq!(current_profile(&app.state, s), None);
        app.state.encrypt.set_output_dir("  ".into());
        assert!(app.state.encrypt.save_next_to_source);
    }

    #[test]
    fn escape_closes_the_profile_menu_and_leaves_the_job_alone() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut app = ready_app(dir.path());
        let (_, cancel) = app
            .state
            .begin_transfer_job("working", &Arc::new(AtomicBool::new(false)));
        run_frame(&ctx, &mut app, vec![]);
        let button = rects(&ctx, &mut app, "profile_menu")[0];
        click(&ctx, &mut app, button.center());
        assert!(egui::Popup::is_any_open(&ctx));
        let escape = || {
            vec![Event::Key {
                key: Key::Escape,
                physical_key: None,
                pressed: true,
                repeat: false,
                modifiers: egui::Modifiers::NONE,
            }]
        };
        let stopped = || cancel.load(std::sync::atomic::Ordering::Relaxed);
        run_frame(&ctx, &mut app, escape());
        assert!(!egui::Popup::is_any_open(&ctx) && !stopped());
        run_frame(&ctx, &mut app, vec![]);
        run_frame(&ctx, &mut app, escape());
        assert!(stopped(), "without a menu the key still cancels the job");
    }

    #[test]
    fn many_profiles_do_not_push_the_save_button_out_of_the_window() {
        let dir = tempfile::tempdir().unwrap();
        let ctx = egui::Context::default();
        let mut app = ready_app(dir.path());
        app.state.config.encrypt_profiles = (0..rpm_storage::config::MAX_ENCRYPT_PROFILES)
            .map(|i| rpm_storage::EncryptProfile {
                name: format!("Profile {i}"),
                ..Default::default()
            })
            .collect();
        run_frame(&ctx, &mut app, vec![]);
        let button = rects(&ctx, &mut app, "profile_menu")[0];
        click(&ctx, &mut app, button.center());
        let mut save = egui::Rect::NOTHING;
        for _ in 0..10 {
            save = *rects(&ctx, &mut app, "save_profile").last().unwrap();
        }
        assert!(save.min.y > button.max.y && save.max.y < 520.0, "{save:?}");
    }

    #[test]
    fn a_weak_password_can_be_accepted_where_it_was_typed() {
        let dir = tempfile::tempdir().unwrap();
        for (outer, hidden, count) in [
            (STRONG, "Other-Horse!77x", 0),
            ("abc", "Other-Horse!77x", 1),
            (STRONG, "abc", 1),
            ("abc", "abd", 1),
        ] {
            let ctx = egui::Context::default();
            let mut app = ready_app(dir.path());
            let e = &mut app.state.encrypt;
            e.password = outer.into();
            e.confirm_password = outer.into();
            e.set_hidden_enabled(true);
            e.hidden_password = hidden.into();
            e.hidden_confirm_password = hidden.into();
            run_frame(&ctx, &mut app, vec![]);
            let boxes = rects(&ctx, &mut app, "accept_weak");
            assert_eq!(boxes.len(), count, "{outer} {hidden}");
        }
    }

    #[test]
    fn recovery_sheet_save_path_rejects_sources_hidden_sources_and_keyfiles() {
        let dir = tempfile::tempdir().unwrap();
        let src_dir = dir.path().join("docs");
        let hidden_dir = dir.path().join("secret_docs");
        let safe_dir = dir.path().join("outside");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&hidden_dir).unwrap();
        std::fs::create_dir_all(&safe_dir).unwrap();
        let keyfile = dir.path().join("my.key");
        let hidden_keyfile = dir.path().join("hidden.key");
        std::fs::write(&keyfile, b"k1").unwrap();
        std::fs::write(&hidden_keyfile, b"k2").unwrap();

        assert_eq!(
            check_recovery_sheet_save_path(
                &src_dir.join("sheet.html"),
                std::slice::from_ref(&src_dir),
                std::slice::from_ref(&hidden_dir),
                Some(&keyfile),
                Some(&hidden_keyfile),
                true,
            ),
            Err(RecoverySheetPathConflict::InsideSourceWillBeWiped)
        );
        assert_eq!(
            check_recovery_sheet_save_path(
                &hidden_dir.join("sub").join("sheet.html"),
                std::slice::from_ref(&src_dir),
                std::slice::from_ref(&hidden_dir),
                Some(&keyfile),
                Some(&hidden_keyfile),
                false,
            ),
            Err(RecoverySheetPathConflict::InsideSource)
        );
        assert_eq!(
            check_recovery_sheet_save_path(
                &keyfile,
                std::slice::from_ref(&src_dir),
                std::slice::from_ref(&hidden_dir),
                Some(&keyfile),
                Some(&hidden_keyfile),
                false,
            ),
            Err(RecoverySheetPathConflict::OverwritesKeyfile)
        );
        assert_eq!(
            check_recovery_sheet_save_path(
                &hidden_keyfile,
                std::slice::from_ref(&src_dir),
                std::slice::from_ref(&hidden_dir),
                Some(&keyfile),
                Some(&hidden_keyfile),
                true,
            ),
            Err(RecoverySheetPathConflict::OverwritesKeyfile)
        );
        assert_eq!(
            check_recovery_sheet_save_path(
                &safe_dir.join("sheet.html"),
                std::slice::from_ref(&src_dir),
                std::slice::from_ref(&hidden_dir),
                Some(&keyfile),
                Some(&hidden_keyfile),
                true,
            ),
            Ok(())
        );
    }
}

#[test]
fn the_card_names_the_vault_that_will_be_written() {
    let dir = tempfile::tempdir().unwrap();
    let mut st = AppState::from_config(rpm_storage::AppConfig::default(), None);
    let s = st.strings();
    st.encrypt.sources = vec![dir.path().join("Docs")];
    st.encrypt.save_next_to_source = true;
    st.encrypt.split_preset = SplitSizePreset::None;
    std::fs::write(dir.path().join("Docs.vault"), b"old").unwrap();
    let prompt = |st: &mut AppState, planned| {
        st.encrypt.recovery_prompt = Some(RecoveryPrompt {
            share_threshold: 2,
            share_total: 3,
            share_status: None,
            share_status_error: false,
            phrase: String::new(),
            entropy: generate_recovery_entropy(),
            confirmed: true,
            queue_after_confirm: true,
            planned_output: planned,
        });
    };
    let first = st.plan_encrypt_output(None);
    assert_eq!(first, dir.path().join("Docs_1.vault"));
    assert_eq!(card_label(&first, false), "Docs_1.vault");
    assert_eq!(card_label(&first, true), "Docs_1.vault.001");
    prompt(&mut st, Some(first.clone()));
    assert_eq!(confirm_output(&mut st, s).unwrap(), first);

    // The same folder waits in the queue, so its name is not free any more.
    let job = |planned_output| QueuedJobKind::Encrypt {
        filter: Default::default(),
        sources: vec![dir.path().join("Docs")],
        password: Zeroizing::new("QueuePass!1".into()),
        recovery_entropy: generate_recovery_entropy(),
        keyfile: None,
        keyfile_hash: None,
        output_dir: None,
        planned_output,
        compress: false,
        container_size_bytes: None,
        split_part_bytes: None,
        stealth: false,
        reed_solomon: false,
        secure_wipe: false,
        wipe_passes: 1,
        kdf: rpm_core::KdfParams::fast_test(),
    };
    st.active_queue_job_kind = Some(job(Some(first.clone())));
    let second = dir.path().join("Docs_2.vault");
    assert_eq!(st.plan_encrypt_output(None), second);

    // It was promised before: the card must be saved again.
    assert!(confirm_output(&mut st, s).is_none());
    assert!(st.is_error && st.status.contains("Docs_2.vault"));
    let shown = st.encrypt.recovery_prompt.as_mut().unwrap();
    assert!(!shown.confirmed);
    shown.confirmed = true;
    // The other job failed. The new card stays valid although the first name is free again.
    st.active_queue_job_kind = None;
    assert_eq!(confirm_output(&mut st, s).unwrap(), second);

    // A running direct job keeps its name too, but only while it runs.
    st.encrypt.launched = Some(LaunchedEncrypt {
        output: first.clone(),
        ..Default::default()
    });
    assert_eq!(st.plan_encrypt_output(None), first);
    st.busy = true;
    assert_eq!(st.plan_encrypt_output(None), second);
}

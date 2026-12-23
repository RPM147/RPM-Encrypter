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

use crate::estimator::{rs_wire_size, ContainerFitStatus, SplitEstimateStatus};
use crate::i18n::Strings;
use crate::progress::format_bytes;
use crate::queue::QueuedJobKind;
use crate::state::{
    strength_label_and_color_from_score, AppState, BuiltinEncryptPreset, ContainerSizeError,
    ContainerSizePreset, LaunchedEncrypt, RecoveryPrompt, SplitSizeError, SplitSizePreset, Tab,
    WorkerUpdate,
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

fn render_source_list(
    ui: &mut egui::Ui,
    id_salt: &str,
    max_height: f32,
    paths: &mut Vec<PathBuf>,
    empty_label: &str,
    remove_label: &str,
) {
    let mut remove_idx = None;
    theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
        let inner = ui.available_width().floor().max(0.0);
        ui.set_min_width(inner);
        ui.set_max_width(inner);
        let h = ui
            .spacing()
            .interact_size
            .y
            .max(ui.text_style_height(&egui::TextStyle::Body));
        egui::ScrollArea::vertical()
            .id_salt(id_salt)
            .auto_shrink([false, true])
            .max_height(max_height)
            .show_rows(ui, h, paths.len().max(1), |ui, range| {
                if paths.is_empty() {
                    ui.add_space(10.0);
                    ui.weak(empty_label);
                    ui.add_space(10.0);
                } else {
                    for i in range {
                        ui.push_id(i, |ui| {
                            let path = &paths[i];
                            let display = path.to_string_lossy();
                            ui.allocate_ui_with_layout(
                                egui::vec2(ui.available_width(), h),
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.set_height(h);
                                    if ui.small_button(remove_label).clicked() {
                                        remove_idx = Some(i);
                                    }
                                    ui.with_layout(
                                        egui::Layout::left_to_right(egui::Align::Center),
                                        |ui| {
                                            ui.add(egui::Label::new(display.as_ref()).truncate())
                                                .on_hover_text(display.as_ref());
                                        },
                                    );
                                },
                            );
                        });
                    }
                }
            });
    });
    if let Some(idx) = remove_idx {
        paths.remove(idx);
    }
}

#[derive(Default)]
pub(super) struct RecoveryActions {
    pub launch: bool,
    pub cancel: bool,
    pub copy: Option<Zeroizing<String>>,
    pub sheet: Option<Zeroizing<String>>,
    pub folder: Option<PathBuf>,
}

pub(super) fn recovery_controls(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    s: &Strings,
    prompt: &mut RecoveryPrompt,
    enable_hidden_now: bool,
    busy_now: bool,
    continue_label: &str,
) -> RecoveryActions {
    let mut actions = RecoveryActions::default();
    let max_width = (ctx.content_rect().width() - 64.0).clamp(240.0, 520.0);
    ui.set_max_width(max_width);
    ui.label(s.modal_rec_body);
    if enable_hidden_now {
        ui.add_space(4.0);
        ui.weak(s.hidden_recovery_note);
    }
    ui.add_space(6.0);
    let mut view = prompt.phrase.as_str();
    let modal_w = max_width.min(500.0);
    let rec_resp = ui.add(
        egui::TextEdit::multiline(&mut view)
            .desired_width(modal_w)
            .desired_rows(3)
            .font(egui::TextStyle::Monospace),
    );
    theme::clear_text_edit_undoer(ui.ctx(), rec_resp.id);
    ui.add_space(4.0);
    ui.weak(s.modal_rec_sheet_note);
    ui.add_space(6.0);
    if super::shamir::counts(ui, s, &mut prompt.share_threshold, &mut prompt.share_total) {
        prompt.share_status.zeroize();
    }
    if ui.button(s.shamir_cards).clicked() {
        actions.folder = rfd::FileDialog::new().pick_folder();
    }
    ui.weak(s.shamir_warning);
    if let Some(msg) = &prompt.share_status {
        super::shamir::show_status(ui, msg, prompt.share_status_error);
    }
    ui.checkbox(&mut prompt.confirmed, s.modal_rec_confirm);
    ui.add_space(8.0);
    ui.horizontal_wrapped(|ui| {
        if ui.button(s.btn_cancel).clicked() {
            actions.cancel = true;
        }
        if ui.button(s.btn_copy_phrase).clicked() {
            actions.copy = Some(Zeroizing::new(prompt.phrase.clone()));
        }
        if ui.button(s.btn_save_recovery_sheet).clicked() {
            actions.sheet = Some(Zeroizing::new(prompt.phrase.clone()));
        }
        if ui
            .add_enabled(
                can_launch_recovery_prompt(prompt, busy_now),
                theme::primary_button(continue_label, ui.visuals()),
            )
            .clicked()
        {
            actions.launch = true;
        }
    });
    actions
}

fn open_recovery_prompt(state: &mut AppState, s: &'static Strings, queue_after_confirm: bool) {
    if let Err(err_msg) = validate_encrypt_inputs(state, s) {
        state.set_status(err_msg, true);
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

fn format_scan_summary(
    count: u64,
    bytes: u64,
    lang: AppLanguage,
    label_tr: &str,
    label_en: &str,
) -> String {
    match lang {
        AppLanguage::Tr => format!("{label_tr}: {count} dosya ({})", format_bytes(bytes)),
        AppLanguage::En => format!("{label_en}: {count} file(s) ({})", format_bytes(bytes)),
    }
}

fn render_profile_card(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) {
    theme::section_card(ui, |ui| {
        let row_h = theme::form_control_height(ui);
        ui.horizontal_wrapped(|ui| {
            ui.label(s.lbl_profile);
            let selected_text = state
                .encrypt
                .selected_profile_name
                .as_deref()
                .unwrap_or(s.profile_custom_none);
            let mut apply_profile = None;
            egui::ComboBox::from_id_salt("enc_profile_combo")
                .selected_text(selected_text)
                .show_ui(ui, |ui| {
                    for preset in BuiltinEncryptPreset::ALL {
                        let label = preset.localized_label(s);
                        let is_selected =
                            state.encrypt.selected_profile_name.as_deref() == Some(label);
                        if ui.selectable_label(is_selected, label).clicked() {
                            apply_profile = Some(preset.to_profile(s));
                        }
                    }
                    if !state.config.encrypt_profiles.is_empty() {
                        ui.separator();
                        for prof in &state.config.encrypt_profiles {
                            let prof_key = normalize_profile_name_key(&prof.name);
                            let is_selected = state
                                .encrypt
                                .selected_profile_name
                                .as_deref()
                                .is_some_and(|n| normalize_profile_name_key(n) == prof_key);
                            if ui.selectable_label(is_selected, &prof.name).clicked() {
                                apply_profile = Some(prof.clone());
                            }
                        }
                    }
                });
            if let Some(prof) = apply_profile {
                state.apply_encrypt_profile(&prof);
            }

            let name_w = ui.available_width().clamp(80.0, 160.0);
            let name_resp = ui.add(
                theme::styled_singleline_edit(&mut state.encrypt.profile_name_input, name_w, row_h)
                    .hint_text(s.profile_name_hint),
            );
            #[cfg(test)]
            theme::record_form_metric("inline_inputs", false, name_resp.rect);
            let _ = name_resp;

            if ui
                .add(egui::Button::new(s.btn_save_profile).min_size(egui::vec2(0.0, row_h)))
                .clicked()
            {
                let name = state.encrypt.profile_name_input.clone();
                let _ = state.save_current_encrypt_profile(&name);
            }
            let selected_is_user =
                state
                    .encrypt
                    .selected_profile_name
                    .as_deref()
                    .is_some_and(|sel| {
                        let sel_key = normalize_profile_name_key(sel);
                        state
                            .config
                            .encrypt_profiles
                            .iter()
                            .any(|p| normalize_profile_name_key(&p.name) == sel_key)
                    });
            if selected_is_user
                && ui
                    .add(egui::Button::new(s.btn_delete_profile).min_size(egui::vec2(0.0, row_h)))
                    .clicked()
            {
                if let Some(name) = state.encrypt.selected_profile_name.clone() {
                    state.delete_encrypt_profile(&name);
                }
            }
        });
        ui.add_space(2.0);
        ui.weak(s.profile_note);
    });
}

fn render_preflight_summary(ui: &mut egui::Ui, state: &AppState, s: &'static Strings) {
    if state.encrypt.sources.is_empty()
        && !(state.encrypt.enable_hidden && !state.encrypt.hidden_sources.is_empty())
    {
        return;
    }
    theme::section_title(ui, s.preflight_heading);
    if state.encrypt.preflight_scanning {
        ui.weak(s.preflight_scanning);
        return;
    }
    let est = state.encrypt.preflight_estimate();
    let lang = state.config.language;
    let outer_summary = format_scan_summary(
        est.outer.file_count,
        est.outer.raw_bytes,
        lang,
        "Dış kaynak",
        "Outer sources",
    );
    if state.encrypt.enable_hidden {
        let hidden_summary = format_scan_summary(
            est.hidden.file_count,
            est.hidden.raw_bytes,
            lang,
            "Gizli kaynak",
            "Hidden sources",
        );
        ui.label(format!("{outer_summary}  •  {hidden_summary}"));
    } else {
        ui.label(outer_summary);
    }

    let mut count = est.outer.excluded_files;
    let mut bytes = est.outer.excluded_bytes;
    if state.encrypt.enable_hidden {
        count += est.hidden.excluded_files;
        bytes = bytes.saturating_add(est.hidden.excluded_bytes);
    }
    if count > 0 {
        ui.label(format!(
            "{} {count} (~{})",
            s.preflight_excluded,
            format_bytes(bytes)
        ));
    }
    if est.outer.truncated
        || est.hidden.truncated
        || est.outer.skipped_symlinks > 0
        || est.hidden.skipped_symlinks > 0
        || est.outer.unreadable_entries > 0
        || est.hidden.unreadable_entries > 0
    {
        let skipped = est.outer.skipped_symlinks + est.hidden.skipped_symlinks;
        let unreadable = est.outer.unreadable_entries + est.hidden.unreadable_entries;
        let truncated = est.outer.truncated || est.hidden.truncated;
        let note = match lang {
            AppLanguage::Tr => format!(
                "Tarama notu: atlanan sembolik bağ={skipped}, okunamayan={unreadable}{}",
                if truncated { ", sınırda kesildi" } else { "" }
            ),
            AppLanguage::En => format!(
                "Scan note: skipped symlinks={skipped}, unreadable={unreadable}{}",
                if truncated {
                    ", truncated at limit"
                } else {
                    ""
                }
            ),
        };
        ui.weak(note);
    }

    let output_line = if state.encrypt.reed_solomon {
        format!(
            "{} ~{}  ({} +{})",
            s.preflight_est_output,
            format_bytes(est.estimated_disk_bytes),
            s.preflight_rs_overhead,
            format_bytes(est.rs_overhead_bytes)
        )
    } else {
        format!(
            "{} ~{}",
            s.preflight_est_output,
            format_bytes(est.estimated_disk_bytes)
        )
    };
    ui.label(output_line);

    match est.split {
        SplitEstimateStatus::Off => {}
        SplitEstimateStatus::Invalid(err) => {
            ui.colored_label(
                theme::semantic_err(ui.visuals()),
                split_size_error_msg(err, s),
            );
        }
        SplitEstimateStatus::TooManyParts {
            part_bytes,
            estimated_parts,
        } => {
            let warn = match lang {
                AppLanguage::Tr => format!(
                    "{} (~{estimated_parts} parça, {} boyutunda — sınır: {MAX_SPLIT_PARTS})",
                    s.err_split_too_many_parts,
                    format_bytes(part_bytes)
                ),
                AppLanguage::En => format!(
                    "{} (~{estimated_parts} parts at {} each — max: {MAX_SPLIT_PARTS})",
                    s.err_split_too_many_parts,
                    format_bytes(part_bytes)
                ),
            };
            ui.colored_label(theme::semantic_err(ui.visuals()), warn);
        }
        SplitEstimateStatus::Parts {
            part_bytes,
            estimated_parts,
        } => {
            let split_line = match lang {
                AppLanguage::Tr => format!(
                    "{} ~{estimated_parts} parça (parça başına en fazla {})",
                    s.preflight_split_parts,
                    format_bytes(part_bytes)
                ),
                AppLanguage::En => format!(
                    "{} ~{estimated_parts} part(s) (max {} each)",
                    s.preflight_split_parts,
                    format_bytes(part_bytes)
                ),
            };
            ui.label(split_line);
        }
    }

    match est.fit {
        ContainerFitStatus::NoContainer => {}
        ContainerFitStatus::InvalidContainer(err) => {
            ui.colored_label(
                theme::semantic_err(ui.visuals()),
                container_size_error_msg(err, s),
            );
        }
        ContainerFitStatus::Fits {
            used_bytes,
            container_bytes,
            free_bytes,
        } => {
            let frac = (used_bytes as f32 / container_bytes.max(1) as f32).clamp(0.0, 1.0);
            let fill = theme::semantic_ok(ui.visuals());
            theme::slim_progress_bar(ui, frac, 150.0, fill, false);
            let msg = match lang {
                AppLanguage::Tr => {
                    format!("{} (~{} boş)", s.preflight_fit_ok, format_bytes(free_bytes))
                }
                AppLanguage::En => format!(
                    "{} (~{} free)",
                    s.preflight_fit_ok,
                    format_bytes(free_bytes)
                ),
            };
            ui.colored_label(fill, msg);
        }
        ContainerFitStatus::CompressionDependent {
            required_uncompressed,
            container_bytes,
            suggested_mib,
        } => {
            let amber = theme::semantic_warn(ui.visuals());
            theme::slim_progress_bar(ui, 1.0, 150.0, amber, false);
            let msg = match lang {
                AppLanguage::Tr => format!(
                    "{}: ~{} > {} — güvenli öneri: >= {suggested_mib} MiB",
                    s.preflight_fit_comp,
                    format_bytes(required_uncompressed),
                    format_bytes(container_bytes)
                ),
                AppLanguage::En => format!(
                    "{}: ~{} > {} — safe minimum: >= {suggested_mib} MiB",
                    s.preflight_fit_comp,
                    format_bytes(required_uncompressed),
                    format_bytes(container_bytes)
                ),
            };
            ui.colored_label(amber, msg);
        }
        ContainerFitStatus::ExceedsContainer {
            required_bytes,
            container_bytes,
            suggested_mib,
        } => {
            let red = theme::semantic_err(ui.visuals());
            theme::slim_progress_bar(ui, 1.0, 150.0, red, false);
            let msg = match lang {
                AppLanguage::Tr => format!(
                    "{}: ~{} > {} — en az {suggested_mib} MiB seçin",
                    s.preflight_fit_exceeds,
                    format_bytes(required_bytes),
                    format_bytes(container_bytes)
                ),
                AppLanguage::En => format!(
                    "{}: ~{} > {} — choose at least {suggested_mib} MiB",
                    s.preflight_fit_exceeds,
                    format_bytes(required_bytes),
                    format_bytes(container_bytes)
                ),
            };
            ui.colored_label(red, msg);
        }
    }
    ui.add_space(8.0);
    ui.separator();
    ui.add_space(8.0);
}

fn render_sources_and_credentials(
    ui: &mut egui::Ui,
    state: &mut AppState,
    s: &'static Strings,
) -> bool {
    let mut weak = false;
    theme::section_card(ui, |ui| {
        ui.label(s.enc_sources_hint);
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            if ui.button(s.btn_add_files).clicked() {
                if let Some(files) = rfd::FileDialog::new().pick_files() {
                    state.add_dropped_paths(files, Some(Tab::Encrypt));
                }
            }
            if ui.button(s.btn_add_folder).clicked() {
                if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                    state.add_dropped_paths(vec![folder], Some(Tab::Encrypt));
                }
            }
            if !state.encrypt.sources.is_empty() && ui.button(s.btn_clear_list).clicked() {
                state.encrypt.sources.clear();
            }
        });
        ui.add_space(6.0);
        render_source_list(
            ui,
            "enc_sources",
            120.0,
            &mut state.encrypt.sources,
            s.enc_no_sources,
            s.btn_remove,
        );
        let header = egui::CollapsingHeader::new(s.enc_exclude)
            .id_salt("enc_exclude_filter")
            .default_open(false);
        #[cfg(test)]
        let header = header.open(state.encrypt.exclude_force_open_for_test.then_some(true));
        header.show(ui, |ui| {
            ui.checkbox(&mut state.encrypt.respect_rpmignore, s.enc_respect_ignore);
            ui.checkbox(&mut state.encrypt.use_dev_exclude_preset, s.enc_dev_junk)
                .on_hover_text(rpm_storage::DEV_OS_EXCLUDE_PRESET.join(", "));
            ui.add(
                egui::TextEdit::multiline(&mut state.encrypt.exclude_patterns_text)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text(s.enc_glob_hint),
            );
        });
    });

    ui.add_space(12.0);
    theme::section_card(ui, |ui| {
        let form = theme::FormLayout::with_action_button(
            ui,
            ui.available_width(),
            &[
                s.lbl_password,
                s.lbl_strength,
                s.lbl_confirm,
                s.lbl_output_dir,
            ],
            105.0,
            theme::FORM_MAX_FIELD_WIDTH,
        );

        form.row(ui, s.lbl_password, |ui| {
            let pw_resp = theme::form_secret_edit(
                ui,
                "encrypt_creds",
                &mut state.encrypt.password,
                form.field_w,
                form.row_h,
                !state.encrypt.show_password,
            );
            if pw_resp.changed() {
                state.encrypt.allow_weak_password = false;
            }
            let toggle_lbl = if state.encrypt.show_password {
                s.btn_hide
            } else {
                s.btn_show
            };
            if theme::form_action_button(ui, "encrypt_creds", toggle_lbl, form.row_h).clicked() {
                state.encrypt.show_password = !state.encrypt.show_password;
            }
        });

        let pw_score = state
            .encrypt
            .pw_strength_cache
            .score(&state.encrypt.password);
        let (label, frac, color) =
            strength_label_and_color_from_score(pw_score, state.config.language);
        weak = pw_score.is_some_and(|v| v < zxcvbn::Score::Two);
        form.row_with_height(ui, s.lbl_strength, 18.0, |ui| {
            theme::strength_meter(ui, frac, color, label);
        });

        form.row(ui, s.lbl_confirm, |ui| {
            theme::form_secret_edit(
                ui,
                "encrypt_creds",
                &mut state.encrypt.confirm_password,
                form.field_w,
                form.row_h,
                !state.encrypt.show_password,
            );
        });

        ui.add_space(6.0);
        theme::keyfile_row(
            ui,
            s.lbl_keyfile_opt,
            false,
            s.btn_select_keyfile,
            s.btn_clear,
            &mut state.encrypt.keyfile,
        );

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(6.0);

        ui.checkbox(
            &mut state.encrypt.save_next_to_source,
            s.chk_save_next_to_source,
        );
        if !state.encrypt.save_next_to_source {
            ui.add_space(4.0);
            form.row(ui, s.lbl_output_dir, |ui| {
                theme::form_text_edit(
                    ui,
                    "encrypt_creds",
                    &mut state.encrypt.output_dir,
                    form.field_w,
                    form.row_h,
                    false,
                );
                if theme::form_action_button(ui, "encrypt_creds", s.btn_browse, form.row_h)
                    .clicked()
                {
                    if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                        state.encrypt.output_dir = dir.display().to_string();
                    }
                }
            });
        }
    });
    weak
}

fn render_protection_and_actions(
    ui: &mut egui::Ui,
    state: &mut AppState,
    s: &'static Strings,
    outer_weak: bool,
) {
    let mut hidden_weak = None;
    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut state.encrypt.compress, s.chk_compress);
            ui.checkbox(&mut state.encrypt.secure_wipe, s.chk_secure_wipe);
        });
        if state.encrypt.secure_wipe {
            ui.colored_label(
                theme::semantic_warn(ui.visuals()),
                egui::RichText::new(s.wipe_warning_note).small(),
            );
        }

        ui.add_space(4.0);
        let mut stealth = state.encrypt.stealth;
        let stealth_resp = ui
            .add_enabled(
                !state.encrypt.reed_solomon,
                egui::Checkbox::new(&mut stealth, s.stealth_mode),
            )
            .on_disabled_hover_text(s.stealth_disabled_tip);
        if stealth_resp.changed() {
            state.encrypt.set_stealth(stealth);
        }
        if state.encrypt.stealth {
            ui.weak(s.stealth_help);
        }

        let mut rs = state.encrypt.reed_solomon;
        let rs_resp = ui
            .add_enabled(
                !state.encrypt.stealth,
                egui::Checkbox::new(&mut rs, s.rs_mode),
            )
            .on_disabled_hover_text(s.rs_disabled_tip);
        if rs_resp.changed() {
            state.encrypt.set_reed_solomon(rs);
        }
        ui.weak(s.rs_help);

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(6.0);

        let opt_form = theme::FormLayout::for_controls(
            ui,
            ui.available_width(),
            &[s.lbl_container_size, s.lbl_split_volume],
            140.0,
            170.0,
        );
        opt_form.row(ui, s.lbl_container_size, |ui| {
            let wrap = ui.horizontal_wrapped(|ui| {
                let combo = egui::ComboBox::from_id_salt("enc_container_preset")
                    .selected_text(state.encrypt.container_preset.localized_label(s))
                    .show_ui(ui, |ui| {
                        for preset in ContainerSizePreset::ALL {
                            if state.encrypt.enable_hidden && preset == ContainerSizePreset::Auto {
                                continue;
                            }
                            ui.selectable_value(
                                &mut state.encrypt.container_preset,
                                preset,
                                preset.localized_label(s),
                            );
                        }
                    });
                #[cfg(test)]
                theme::record_form_metric("encrypt_opt_controls", false, combo.response.rect);
                let _ = combo;
                if state.encrypt.container_preset == ContainerSizePreset::Custom {
                    let resp = ui.add(theme::styled_singleline_edit(
                        &mut state.encrypt.container_custom_mb,
                        72.0,
                        opt_form.row_h,
                    ));
                    #[cfg(test)]
                    theme::record_form_metric("inline_inputs", false, resp.rect);
                    let _ = resp;
                    ui.label("MiB");
                }
            });
            let _ = wrap;
        });
        opt_form.row(ui, s.lbl_split_volume, |ui| {
            let wrap = ui.horizontal_wrapped(|ui| {
                let combo = egui::ComboBox::from_id_salt("enc_split_preset")
                    .selected_text(state.encrypt.split_preset.localized_label(s))
                    .show_ui(ui, |ui| {
                        for preset in SplitSizePreset::ALL {
                            ui.selectable_value(
                                &mut state.encrypt.split_preset,
                                preset,
                                preset.localized_label(s),
                            );
                        }
                    });
                #[cfg(test)]
                theme::record_form_metric("encrypt_opt_controls", false, combo.response.rect);
                let _ = combo;
                if state.encrypt.split_preset == SplitSizePreset::Custom {
                    let resp = ui.add(theme::styled_singleline_edit(
                        &mut state.encrypt.split_custom_mb,
                        72.0,
                        opt_form.row_h,
                    ));
                    #[cfg(test)]
                    theme::record_form_metric("inline_inputs", false, resp.rect);
                    let _ = resp;
                    ui.label("MiB");
                }
            });
            let _ = wrap;
        });

        if state.encrypt.container_preset != ContainerSizePreset::Auto {
            ui.add_space(2.0);
            ui.weak(s.hint_container_padding);
        }
        if state.encrypt.split_preset != SplitSizePreset::None {
            ui.add_space(2.0);
            ui.weak(s.hint_split_volume);
        }
    });

    ui.add_space(12.0);
    theme::section_card(ui, |ui| {
        egui::CollapsingHeader::new(s.hidden_section_title)
            .id_salt("enc_hidden_vault")
            .default_open(state.encrypt.enable_hidden)
            .show(ui, |ui| {
                let mut enable_hidden = state.encrypt.enable_hidden;
                if ui
                    .checkbox(&mut enable_hidden, s.chk_enable_hidden)
                    .changed()
                {
                    state.encrypt.set_hidden_enabled(enable_hidden);
                }
                ui.weak(s.hidden_section_hint);

                if state.encrypt.enable_hidden {
                    ui.add_space(6.0);
                    ui.label(s.hidden_sources_hint);
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(s.btn_add_files).clicked() {
                            if let Some(files) = rfd::FileDialog::new().pick_files() {
                                state.encrypt.add_hidden_sources(files);
                            }
                        }
                        if ui.button(s.btn_add_folder).clicked() {
                            if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                                state.encrypt.add_hidden_sources(vec![folder]);
                            }
                        }
                        if !state.encrypt.hidden_sources.is_empty()
                            && ui.button(s.btn_clear_list).clicked()
                        {
                            state.encrypt.hidden_sources.clear();
                        }
                    });
                    ui.add_space(4.0);
                    render_source_list(
                        ui,
                        "enc_hidden_sources",
                        100.0,
                        &mut state.encrypt.hidden_sources,
                        s.hidden_no_sources,
                        s.btn_remove,
                    );

                    ui.add_space(6.0);
                    let h_form = theme::FormLayout::with_action_button(
                        ui,
                        ui.available_width(),
                        &[s.lbl_hidden_password, s.lbl_strength, s.lbl_hidden_confirm],
                        105.0,
                        theme::FORM_MAX_FIELD_WIDTH,
                    );
                    h_form.row(ui, s.lbl_hidden_password, |ui| {
                        let hpw_resp = theme::form_secret_edit(
                            ui,
                            "encrypt_hidden_creds",
                            &mut state.encrypt.hidden_password,
                            h_form.field_w,
                            h_form.row_h,
                            !state.encrypt.show_hidden_password,
                        );
                        if hpw_resp.changed() {
                            state.encrypt.allow_weak_password = false;
                        }
                        let toggle_lbl = if state.encrypt.show_hidden_password {
                            s.btn_hide
                        } else {
                            s.btn_show
                        };
                        if theme::form_action_button(
                            ui,
                            "encrypt_hidden_creds",
                            toggle_lbl,
                            h_form.row_h,
                        )
                        .clicked()
                        {
                            state.encrypt.show_hidden_password =
                                !state.encrypt.show_hidden_password;
                        }
                    });

                    let h_score = state
                        .encrypt
                        .hidden_pw_strength_cache
                        .score(&state.encrypt.hidden_password);
                    let (h_label, h_frac, h_color) =
                        strength_label_and_color_from_score(h_score, state.config.language);
                    hidden_weak = Some(h_score.is_some_and(|v| v < zxcvbn::Score::Two));
                    h_form.row_with_height(ui, s.lbl_strength, 18.0, |ui| {
                        theme::strength_meter(ui, h_frac, h_color, h_label);
                    });

                    h_form.row(ui, s.lbl_hidden_confirm, |ui| {
                        theme::form_secret_edit(
                            ui,
                            "encrypt_hidden_creds",
                            &mut state.encrypt.hidden_confirm_password,
                            h_form.field_w,
                            h_form.row_h,
                            !state.encrypt.show_hidden_password,
                        );
                    });

                    ui.add_space(4.0);
                    theme::keyfile_row(
                        ui,
                        s.lbl_hidden_keyfile_opt,
                        false,
                        s.btn_select_keyfile,
                        s.btn_clear,
                        &mut state.encrypt.hidden_keyfile,
                    );

                    ui.add_space(4.0);
                    ui.checkbox(&mut state.encrypt.hidden_compress, s.chk_hidden_compress);
                    ui.weak(s.hidden_recovery_note);
                    ui.weak(s.hidden_limits_note);
                }
            });
    });

    ui.add_space(12.0);
    theme::section_card(ui, |ui| {
        render_preflight_summary(ui, state, s);
        let any_weak_pw = outer_weak
            || (state.encrypt.enable_hidden
                && hidden_weak.unwrap_or_else(|| {
                    state
                        .encrypt
                        .hidden_pw_strength_cache
                        .is_weak(&state.encrypt.hidden_password)
                }));
        if any_weak_pw {
            ui.colored_label(theme::semantic_warn(ui.visuals()), s.warn_weak_pw);
            ui.checkbox(&mut state.encrypt.allow_weak_password, s.chk_allow_weak_pw);
            ui.add_space(6.0);
        }
        ui.horizontal_wrapped(|ui| {
            if ui
                .add_enabled(
                    !state.busy,
                    theme::primary_button(s.btn_encrypt_now, ui.visuals()),
                )
                .clicked()
            {
                open_recovery_prompt(state, s, false);
            }
            if ui
                .add(egui::Button::new(s.btn_add_to_queue).min_size(egui::vec2(120.0, 34.0)))
                .clicked()
            {
                open_recovery_prompt(state, s, true);
            }
        });
    });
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
    theme::page_header(ui, s.enc_heading, None);

    render_profile_card(ui, state, s);
    ui.add_space(12.0);

    let avail_w = ui.available_width().floor();
    let mut outer_weak = false;
    if avail_w >= 780.0 {
        let gap = 12.0_f32;
        let left_w = ((avail_w - gap) * 0.51).floor();
        let right_w = (avail_w - gap - left_w).floor().max(260.0);
        let orig_spacing_x = ui.spacing().item_spacing.x;
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            ui.allocate_ui_with_layout(
                egui::vec2(left_w, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.spacing_mut().item_spacing.x = orig_spacing_x;
                    ui.set_width(left_w);
                    ui.set_max_width(left_w);
                    outer_weak = render_sources_and_credentials(ui, state, s);
                },
            );
            ui.allocate_ui_with_layout(
                egui::vec2(right_w, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.spacing_mut().item_spacing.x = orig_spacing_x;
                    ui.set_width(right_w);
                    ui.set_max_width(right_w);
                    render_protection_and_actions(ui, state, s, outer_weak);
                },
            );
        });
    } else {
        outer_weak = render_sources_and_credentials(ui, state, s);
        ui.add_space(12.0);
        render_protection_and_actions(ui, state, s, outer_weak);
    }

    // Modal recovery phrase confirmation before launching worker thread
    let mut launch = false;
    let mut close_modal = false;
    let mut copy_phrase_now: Option<Zeroizing<String>> = None;
    let mut share_folder = None;
    let mut save_sheet_phrase: Option<Zeroizing<String>> = None;
    let enable_hidden_now = state.encrypt.enable_hidden;
    let busy_now = state.busy;
    if let Some(prompt) = state.encrypt.recovery_prompt.as_mut() {
        egui::Window::new(s.modal_rec_title)
            .vscroll(true)
            .max_height((ctx.content_rect().height() - 56.0).max(120.0))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                let actions = recovery_controls(
                    ui,
                    ctx,
                    s,
                    prompt,
                    enable_hidden_now,
                    busy_now,
                    s.btn_continue_encrypt,
                );
                launch = actions.launch;
                close_modal = actions.cancel;
                copy_phrase_now = actions.copy;
                share_folder = actions.folder;
                save_sheet_phrase = actions.sheet;
            });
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
                state.set_status(err_msg, true);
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
    use super::*;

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

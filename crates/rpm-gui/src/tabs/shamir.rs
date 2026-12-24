//! Local recovery tools shared by the Inspect tab and encryption confirmation.
use super::encrypt::{check_recovery_sheet_save_path, RecoverySheetPathConflict};
use crate::{
    i18n::Strings,
    state::{AppState, EncryptFields},
    theme,
};
use eframe::egui;
use rpm_core::{encode_recovery_share, RecoveryShare};
use rpm_storage::{
    config::AppLanguage, suggested_recovery_share_filename, write_recovery_share_card_html_new,
    RecoveryShareCardInfo,
};
use std::path::Path;
use zeroize::Zeroize;

pub(super) fn counts(ui: &mut egui::Ui, s: &Strings, m: &mut u8, n: &mut u8) -> bool {
    let old = (*m, *n);
    crate::theme::controls_row(ui, |ui| {
        ui.label(s.shamir_threshold);
        ui.add(egui::DragValue::new(m).range(2..=16));
        *n = (*n).max(*m);
        ui.label(s.shamir_total);
        ui.add(egui::DragValue::new(n).range(*m..=16));
    });
    old != (*m, *n)
}

pub(super) fn save_cards(
    folder: &Path,
    shares: &[RecoveryShare],
    label: &str,
    has_keyfile: bool,
    language: AppLanguage,
    enc: &EncryptFields,
    s: &Strings,
) -> Result<String, String> {
    save_cards_checked(folder, shares, label, has_keyfile, language, s, |path| {
        check_recovery_sheet_save_path(
            path,
            &enc.sources,
            if enc.enable_hidden {
                &enc.hidden_sources
            } else {
                &[]
            },
            enc.keyfile.as_deref(),
            if enc.enable_hidden {
                enc.hidden_keyfile.as_deref()
            } else {
                None
            },
            enc.secure_wipe,
        )
        .map_err(|e| match e {
            RecoverySheetPathConflict::InsideSourceWillBeWiped => s.err_rec_sheet_in_source_wipe,
            RecoverySheetPathConflict::InsideSource => s.err_rec_sheet_in_source,
            RecoverySheetPathConflict::OverwritesKeyfile => s.err_rec_sheet_conflicts_keyfile,
        })
        .map_err(str::to_owned)
    })
}

pub(super) fn save_cards_checked(
    folder: &Path,
    shares: &[RecoveryShare],
    label: &str,
    has_keyfile: bool,
    language: AppLanguage,
    s: &Strings,
    validate: impl Fn(&Path) -> Result<(), String>,
) -> Result<String, String> {
    let first = shares.first().ok_or(s.shamir_input)?;
    let label = Some(label.trim()).filter(|s| !s.is_empty());
    let mut paths = Vec::with_capacity(shares.len());
    for share in shares {
        let path = folder.join(suggested_recovery_share_filename(
            label,
            share.index,
            share.total,
            "html",
        ));
        validate(&path)?;
        if path.symlink_metadata().is_ok() {
            return Err(s.shamir_exists.into());
        }
        paths.push(path);
    }
    for (share, path) in shares.iter().zip(paths) {
        write_recovery_share_card_html_new(
            &path,
            &RecoveryShareCardInfo {
                share,
                vault_label: label,
                created_at_utc: None,
                has_keyfile,
                language,
            },
        )
        .map_err(|e| {
            format!(
                "{} ({}/{}) — {e}",
                s.err_rec_sheet_save, share.index, share.total
            )
        })?;
    }
    Ok(format!("{} [{}]", s.shamir_saved, first.set_id_hex()))
}

pub(super) fn show_status(ui: &mut egui::Ui, msg: &str, error: bool) {
    let color = if error {
        theme::semantic_err(ui.visuals())
    } else {
        theme::semantic_ok(ui.visuals())
    };
    ui.colored_label(color, msg);
}

pub(super) fn secret_box(
    ui: &mut egui::Ui,
    id: &'static str,
    text: &mut dyn egui::TextBuffer,
    rows: usize,
) -> bool {
    let resp = ui.add(
        egui::TextEdit::multiline(text)
            .id_salt(id)
            .desired_width(f32::INFINITY)
            .desired_rows(rows)
            .font(egui::TextStyle::Monospace),
    );
    theme::clear_text_edit_undoer(ui.ctx(), resp.id);
    resp.changed()
}

pub(super) fn section(ui: &mut egui::Ui, state: &mut AppState) {
    let s = state.strings();
    let mut copy = None;
    theme::section_card(ui, |ui| {
        let header = egui::CollapsingHeader::new(s.shamir_title)
            .id_salt("inspect_shamir")
            .default_open(false);
        #[cfg(test)]
        let header = if state.shamir.force_open_for_test {
            header.open(Some(true))
        } else {
            header
        };
        header.show(ui, |ui| {
            let fields = &mut state.shamir;
            ui.push_id("split", |ui| {
                ui.strong(s.shamir_split);
                ui.weak(s.shamir_warning);
                let changed = secret_box(ui, "split_phrase", &mut fields.split_phrase, 3);
                if counts(ui, s, &mut fields.split_threshold, &mut fields.split_total) || changed {
                    fields.split_shares.clear();
                    fields.status.zeroize();
                }
                ui.label(s.shamir_label);
                let w = ui
                    .available_width()
                    .floor()
                    .clamp(1.0, theme::FORM_MAX_FIELD_WIDTH);
                let h = theme::form_control_height(ui);
                let label = theme::form_text_edit(
                    ui,
                    "inspect_shamir",
                    &mut fields.vault_label,
                    w,
                    h,
                    false,
                );
                theme::clear_text_edit_undoer(ui.ctx(), label.id);
                theme::check(ui, &mut fields.has_keyfile, s.shamir_keyfile);
                if ui.button(s.shamir_generate).clicked() {
                    fields.status.zeroize();
                    fields.status = fields.generate().err().map(|e| e.to_string());
                    fields.status_error = fields.status.is_some();
                }
                if !fields.split_shares.is_empty() {
                    if ui.button(s.shamir_cards).clicked() {
                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                            let result = save_cards(
                                &dir,
                                &fields.split_shares,
                                &fields.vault_label,
                                fields.has_keyfile,
                                state.config.language,
                                &state.encrypt,
                                s,
                            );
                            fields.status.zeroize();
                            fields.status_error = result.is_err();
                            fields.status = Some(result.unwrap_or_else(|e| e));
                        }
                    }
                    for share in &fields.split_shares {
                        ui.push_id((share.set_id, share.index), |ui| {
                            let code = encode_recovery_share(share);
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(format!(
                                    "{}/{} · {}",
                                    share.index,
                                    share.total,
                                    share.set_id_hex()
                                ));
                                if ui.button(s.shamir_copy).clicked() {
                                    copy = Some(code.clone());
                                }
                            });
                            secret_box(ui, "share", &mut code.as_str(), 2);
                        });
                    }
                }
            });
            ui.separator();
            ui.push_id("combine", |ui| {
                ui.strong(s.shamir_input);
                if secret_box(ui, "combine_input", &mut fields.combine_input, 4) {
                    fields.combine_result.zeroize();
                    fields.status.zeroize();
                }
                if ui.button(s.shamir_combine).clicked() {
                    fields.status.zeroize();
                    fields.status = fields.combine().err().map(|e| e.to_string());
                    fields.status_error = fields.status.is_some();
                }
                if !fields.combine_result.is_empty() {
                    secret_box(ui, "combine_result", &mut fields.combine_result.as_str(), 3);
                    if ui.button(s.btn_copy_phrase).clicked() {
                        copy = Some(fields.combine_result.clone());
                    }
                }
            });
            if let Some(msg) = &fields.status {
                show_status(ui, msg, fields.status_error);
            }
        });
    });
    if let Some(mut text) = copy {
        state.copy_secret_with_autoclear(ui.ctx(), std::mem::take(&mut *text), s.shamir_copied);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn card_batch_checks_all_paths_before_first_write() {
        let mut state = AppState::from_config(Default::default(), None);
        let dir = tempfile::tempdir().unwrap();
        let shares =
            rpm_core::split_recovery_entropy(&rpm_core::generate_recovery_entropy(), 2, 3).unwrap();
        let save = |st: &AppState| {
            save_cards(
                dir.path(),
                &shares,
                "A",
                false,
                AppLanguage::En,
                &st.encrypt,
                st.strings(),
            )
        };
        state.encrypt.enable_hidden = true;
        state.encrypt.hidden_sources.push(dir.path().to_owned());
        assert!(save(&state).is_err());
        state.encrypt.hidden_sources.clear();
        state.encrypt.keyfile = Some(dir.path().join("A-share-03-of-03.html"));
        assert!(save(&state).is_err());
        assert_eq!(dir.path().read_dir().unwrap().count(), 0);
        state.encrypt.hidden_keyfile = state.encrypt.keyfile.take();
        assert!(save(&state).is_err());
        state.encrypt.hidden_sources.push(dir.path().to_owned());
        state.encrypt.enable_hidden = false;
        save(&state).unwrap();
        assert!(save(&state).is_err());
    }
}

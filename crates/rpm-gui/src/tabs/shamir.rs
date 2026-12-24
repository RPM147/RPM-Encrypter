//! Shamir shares: the tool, and the parts of it that the dialog with the recovery words uses.
use super::encrypt::{check_recovery_sheet_save_path, RecoverySheetPathConflict};
use crate::{
    i18n::Strings,
    icons::{Icon, IconButton},
    state::{AppState, EncryptFields, ShamirToolFields},
    theme,
};
use eframe::egui;
use rpm_core::{encode_recovery_share, RecoveryShare};
use rpm_storage::{
    config::AppLanguage, suggested_recovery_share_filename, write_recovery_share_card_html_new,
    RecoveryShareCardInfo,
};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub(super) fn counts(ui: &mut egui::Ui, s: &Strings, m: &mut u8, n: &mut u8) -> bool {
    let old = (*m, *n);
    theme::controls_row(ui, |ui| {
        ui.label(s.shamir_total);
        ui.add(egui::DragValue::new(n).range(*m..=16));
        ui.add_space(8.0);
        ui.label(s.shamir_threshold);
        ui.add(egui::DragValue::new(m).range(2..=16));
        *n = (*n).max(*m);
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
    Ok(format!("{} {}", s.shamir_saved, first.set_id_hex()))
}

pub(super) fn show_status(ui: &mut egui::Ui, msg: &str, error: bool) {
    let color = if error {
        theme::semantic_err(ui.visuals())
    } else {
        theme::semantic_ok(ui.visuals())
    };
    ui.colored_label(color, msg);
}

/// The recovery words, and how many shares they make.
fn split_form(ui: &mut egui::Ui, fields: &mut ShamirToolFields, s: &'static Strings) {
    let words = theme::named_field(ui, s.shamir_split, None, |ui, label| {
        let font = egui::TextStyle::Monospace;
        theme::lines_field(ui, label, &mut fields.split_phrase, 3, font, "")
    });
    let mut changed = words.changed();
    theme::columns(
        ui,
        fields,
        |ui, fields| {
            theme::named_field(ui, s.shamir_label, None, |ui, label| {
                let row_h = theme::form_control_height(ui);
                let width = ui.available_width().floor();
                let name = &mut fields.vault_label;
                let edit = theme::styled_singleline_edit(name, width, row_h);
                let edit = ui.add(edit.hint_text(s.hint_optional)).labelled_by(label);
                theme::clear_text_edit_undoer(ui.ctx(), edit.id);
                #[cfg(test)]
                theme::record_form_metric("tool_shamir", false, edit.rect);
            });
        },
        |ui, fields| {
            theme::named_field(ui, s.shamir_counts, None, |ui, _| {
                changed |= counts(ui, s, &mut fields.split_threshold, &mut fields.split_total);
            });
        },
    );
    theme::switch_row(ui, &mut fields.has_keyfile, s.shamir_keyfile, None);
    if changed {
        fields.split_shares.clear();
        fields.status.zeroize();
    }
}

/// One line for each share. Returns the code to copy.
fn share_list(
    ui: &mut egui::Ui,
    shares: &[RecoveryShare],
    s: &'static Strings,
) -> Option<Zeroizing<String>> {
    let mut copy = None;
    if let Some(first) = shares.first() {
        let set = format!("Set {}", first.set_id_hex());
        ui.weak(egui::RichText::new(set).small());
    }
    for share in shares {
        ui.push_id((share.set_id, share.index), |ui| {
            let code = encode_recovery_share(share);
            theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
                ui.horizontal(|ui| {
                    let number = format!("{}/{}", share.index, share.total);
                    ui.label(theme::semibold(ui.ctx(), number, 14.0));
                    let layout = egui::Layout::right_to_left(egui::Align::Center);
                    ui.with_layout(layout, |ui| {
                        let button = IconButton::new(Icon::Copy, s.shamir_copy);
                        if ui.add(button.size(28.0).icon_size(17.0)).clicked() {
                            copy = Some(code.clone());
                        }
                        let layout = egui::Layout::left_to_right(egui::Align::Center);
                        ui.with_layout(layout, |ui| theme::mono_text(ui, &code));
                    });
                });
            });
        });
    }
    copy
}

fn save_share_cards(state: &mut AppState, s: &'static Strings) {
    let Some(folder) = rfd::FileDialog::new().pick_folder() else {
        return;
    };
    let fields = &mut state.shamir;
    let result = save_cards(
        &folder,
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

/// Returns the code to copy.
fn split(
    ui: &mut egui::Ui,
    state: &mut AppState,
    s: &'static Strings,
) -> Option<Zeroizing<String>> {
    split_form(ui, &mut state.shamir, s);
    let fields = &mut state.shamir;
    let copy = share_list(ui, &fields.split_shares, s);
    let made = !fields.split_shares.is_empty();
    let hint = egui::RichText::new(s.shamir_warning).weak();
    let (save, generate) = theme::action_row(ui, hint, |ui| {
        if !made {
            let main = theme::primary_button(s.shamir_generate, ui.visuals());
            return (false, super::tool_main(ui, true, main));
        }
        let main = theme::primary_button(s.shamir_cards, ui.visuals());
        let save = super::tool_main(ui, true, main);
        (
            save,
            ui.add(theme::secondary_button(s.shamir_generate)).clicked(),
        )
    });
    if generate {
        fields.status.zeroize();
        fields.status = fields.generate().err().map(|e| e.to_string());
        fields.status_error = fields.status.is_some();
    }
    if save {
        save_share_cards(state, s);
    }
    copy
}

/// Returns the words to copy.
fn combine(
    ui: &mut egui::Ui,
    fields: &mut ShamirToolFields,
    s: &'static Strings,
) -> Option<Zeroizing<String>> {
    let shares = theme::named_field(ui, s.shamir_input, None, |ui, label| {
        let font = egui::TextStyle::Monospace;
        theme::lines_field(ui, label, &mut fields.combine_input, 4, font, s.words_hint)
    });
    if shares.changed() {
        fields.combine_result.zeroize();
        fields.status.zeroize();
    }
    let done = !fields.combine_result.is_empty();
    if done {
        theme::named_field(ui, s.shamir_split, None, |ui, _| {
            theme::dropzone_frame(ui.visuals()).show(ui, |ui| {
                ui.set_width(ui.available_width().floor());
                theme::mono_text(ui, &fields.combine_result);
            });
        });
    }
    let (start, copy) = theme::action_row(ui, "", |ui| {
        let main = theme::primary_button(s.shamir_combine, ui.visuals());
        let start = super::tool_main(ui, true, main);
        let copy = done && ui.add(theme::secondary_button(s.btn_copy_phrase)).clicked();
        (start, copy)
    });
    if start {
        fields.status.zeroize();
        fields.status = fields.combine().err().map(|e| e.to_string());
        fields.status_error = fields.status.is_some();
    }
    copy.then(|| fields.combine_result.clone())
}

pub(super) fn section(ui: &mut egui::Ui, state: &mut AppState) {
    let s = state.strings();
    let mut copy = None;
    let mut open = state.shamir.open;
    let about = s.shamir_about;
    theme::expander(ui, "tool_shamir", &mut open, s.shamir_title, about, |ui| {
        ui.horizontal(|ui| {
            let modes = [(false, s.shamir_mode_split), (true, s.shamir_mode_combine)];
            if theme::choices(ui, &mut state.shamir.combining, &modes) {
                state.shamir.status.zeroize();
            }
        });
        copy = if state.shamir.combining {
            combine(ui, &mut state.shamir, s)
        } else {
            split(ui, state, s)
        };
        if let Some(msg) = &state.shamir.status {
            show_status(ui, msg, state.shamir.status_error);
        }
    });
    state.shamir.open = open;
    if let Some(mut text) = copy {
        state.copy_secret_with_autoclear(ui.ctx(), std::mem::take(&mut *text), s.shamir_copied);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tabs::test_page::Page;

    #[test]
    fn shares_go_away_with_their_words_and_open_them_again() {
        let mut state = AppState::from_config(Default::default(), None);
        let words = rpm_core::entropy_to_mnemonic(&rpm_core::generate_recovery_entropy()).unwrap();
        state.shamir.split_phrase = words.to_string();
        state.shamir.open = true;
        let mut page = Page::new(state, |ui, _, state, _| section(ui, state));
        let s = page.state.strings();
        assert!(!page.shows(s.shamir_cards));
        page.click(s.shamir_generate);
        let shares = &page.state.shamir.split_shares;
        let codes = shares.iter().map(|x| encode_recovery_share(x).to_string());
        let codes: Vec<String> = codes.collect();
        assert_eq!(codes.len(), 3);
        assert!(codes.iter().all(|code| page.shows(code)));

        page.click(s.shamir_mode_combine);
        page.state.shamir.combine_input = codes[1..].join("\n");
        assert!(!page.shows(s.btn_copy_phrase));
        page.click(s.shamir_combine);
        assert_eq!(*page.state.shamir.combine_result, *words);
        assert!(page.shows(&words) && page.shows(s.btn_copy_phrase));
        // Other shares: the old words must not look like their result.
        page.state.shamir.combine_input = codes[0].clone();
        page.click(&codes[0]);
        page.frame(vec![egui::Event::Text(" ".into())]);
        assert!(page.state.shamir.combine_result.is_empty());
        page.click(s.shamir_combine);
        assert!(page.state.shamir.status_error && page.state.shamir.combine_result.is_empty());

        // Other words: the old shares must not be saved for them.
        page.click(s.shamir_mode_split);
        assert!(page.state.shamir.status.is_none());
        page.click(&words);
        page.frame(vec![egui::Event::Text("x".into())]);
        assert!(page.state.shamir.split_shares.is_empty());
        page.click(s.shamir_generate);
        assert!(page.state.shamir.status_error && page.state.shamir.split_shares.is_empty());
    }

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

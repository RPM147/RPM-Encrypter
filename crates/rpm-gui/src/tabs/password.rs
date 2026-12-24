//! The generators of the Tools page: passwords, passphrases and keyfiles.

use std::time::Instant;

use eframe::egui::{self, vec2};
use rpm_storage::config::AppLanguage;
use zeroize::Zeroize;

use crate::i18n::Strings;
use crate::icons::{Icon, IconButton};
use crate::state::{strength_from_score, AppState, PasswordGenFields, PasswordGenMode, Tab};
use crate::theme;

/// The generated password. It can also be edited, for example to see how strong an own one is.
/// Returns whether to copy it.
fn result_field(ui: &mut egui::Ui, g: &mut PasswordGenFields, s: &'static Strings) -> bool {
    const HEIGHT: f32 = 48.0;
    let width = ui.available_width().floor();
    let edit = theme::styled_singleline_edit(&mut g.generated, width, HEIGHT)
        .font(egui::FontId::monospace(16.0))
        .hint_text(s.pwg_result_hint)
        .margin(egui::Margin {
            left: 14,
            right: 48,
            // The fixed-width font sits higher in its line than the others.
            top: 3,
            bottom: 0,
        });
    let field = ui.add(edit);
    theme::clear_text_edit_undoer(ui.ctx(), field.id);
    if field.changed() {
        g.from_generator = false;
    }
    #[cfg(test)]
    theme::record_form_metric("pwgen", false, field.rect);
    if g.generated.is_empty() {
        return false;
    }
    let at = egui::pos2(field.rect.right() - 25.0, field.rect.center().y);
    let copy = theme::overlay(ui, at, IconButton::new(Icon::Copy, s.btn_copy_30s), 34.0);
    #[cfg(test)]
    theme::record_form_metric("pwgen", true, copy.rect);
    copy.clicked()
}

/// How strong the password is, and how long a copied one stays in the clipboard.
fn strength_row(ui: &mut egui::Ui, state: &mut AppState) {
    let lang = state.config.language;
    let g = &mut state.pwgen;
    let left = state
        .clipboard_deadline
        .and_then(|deadline| deadline.checked_duration_since(Instant::now()))
        .map(|left| left.as_secs() + 1);
    let note = match (left, g.entropy_bits(), lang) {
        (Some(left), _, AppLanguage::Tr) => format!("Pano {left} saniye sonra temizlenir"),
        (Some(left), _, AppLanguage::En) => format!("The clipboard is cleared in {left} s"),
        (None, Some(bits), AppLanguage::Tr) => format!("~{bits:.0} bit"),
        (None, Some(bits), AppLanguage::En) => format!("~{bits:.0} bits"),
        (None, None, _) => String::new(),
    };
    let score = g.pw_strength_cache.score(&g.generated);
    let (label, frac) = strength_from_score(score, lang);
    let row = vec2(ui.available_width(), 20.0);
    let layout = egui::Layout::right_to_left(egui::Align::Center);
    ui.allocate_ui_with_layout(row, layout, |ui| {
        ui.weak(egui::RichText::new(note).small());
        theme::strength_meter(ui, frac, label);
    });
}

fn slider<N: egui::emath::Numeric>(
    ui: &mut egui::Ui,
    name: &str,
    value: &mut N,
    range: std::ops::RangeInclusive<N>,
) -> bool {
    theme::named_field(ui, name, None, |ui, label| {
        // The rail is as high as the number next to it. The rest of the width is for the number.
        ui.spacing_mut().interact_size.y = 32.0;
        ui.spacing_mut().slider_width = (ui.available_width() - 70.0).max(60.0);
        let slider = ui.add(egui::Slider::new(value, range));
        slider.labelled_by(label).changed()
    })
}

/// Kinds of characters. The last one cannot be turned off.
fn character_classes(ui: &mut egui::Ui, g: &mut PasswordGenFields, s: &'static Strings) -> bool {
    let only_one = g.enabled_class_count() <= 1;
    let mut changed = false;
    theme::named_field(ui, s.pwg_characters, None, |ui, _| {
        ui.horizontal_wrapped(|ui| {
            for (on, text, name) in [
                (&mut g.include_uppercase, "A-Z", s.chk_uppercase),
                (&mut g.include_lowercase, "a-z", s.chk_lowercase),
                (&mut g.include_digits, "0-9", s.chk_digits),
                (&mut g.include_symbols, "!@#$", s.chk_symbols),
            ] {
                let button = theme::chip(*on, text);
                let button = ui
                    .add_enabled(!(only_one && *on), button)
                    .on_hover_text(name)
                    .on_disabled_hover_text(s.err_pw_no_class);
                if button.clicked() {
                    *on = !*on;
                    changed = true;
                }
            }
        });
    });
    changed
}

/// Returns whether something changed.
fn options(ui: &mut egui::Ui, g: &mut PasswordGenFields, s: &'static Strings) -> bool {
    if g.mode == PasswordGenMode::Diceware {
        let words = rpm_core::MIN_DICEWARE_WORDS..=rpm_core::MAX_DICEWARE_WORDS;
        let (a, b) = theme::columns(
            ui,
            g,
            |ui, g| slider(ui, s.pwg_words, &mut g.diceware_words, words),
            |ui, g| {
                theme::named_field(ui, s.pwg_separator, None, |ui, _| {
                    let options = [("-", "-"), (" ", s.pwg_space), (".", "."), ("_", "_")]
                        .map(|(value, text)| (value.to_owned(), text));
                    ui.horizontal_wrapped(|ui| {
                        theme::choices(ui, &mut g.diceware_separator, &options)
                    })
                    .inner
                })
            },
        );
        return a || b;
    }
    let (a, b) = theme::columns(
        ui,
        g,
        |ui, g| slider(ui, s.pwg_length, &mut g.length, 12..=64),
        |ui, g| character_classes(ui, g, s),
    );
    let on = &mut g.exclude_ambiguous;
    let c = theme::switch_row(ui, on, s.chk_exclude_ambiguous, None).changed();
    a || b || c
}

fn use_password(state: &mut AppState, s: &'static Strings) {
    let e = &mut state.encrypt;
    e.recovery_prompt = None;
    for field in [&mut e.password, &mut e.confirm_password] {
        field.zeroize();
        field.push_str(&state.pwgen.generated);
    }
    e.allow_weak_password = false;
    state.select_tab(Tab::Encrypt);
    state.set_status(s.status_pw_transferred, false);
}

pub(super) fn generator(ui: &mut egui::Ui, ctx: &egui::Context, state: &mut AppState) {
    let s = state.strings();
    let mut changed = false;
    ui.horizontal(|ui| {
        theme::section_title(ui, s.pwg_title);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            // The first one stands on the right.
            let modes = [
                (PasswordGenMode::Diceware, s.pwg_diceware),
                (PasswordGenMode::Random, s.pwg_random),
            ];
            changed = theme::choices(ui, &mut state.pwgen.mode, &modes);
        });
    });
    ui.add_space(4.0);
    if result_field(ui, &mut state.pwgen, s) {
        let text = state.pwgen.generated.clone();
        state.copy_secret_with_autoclear(ctx, text, s.status_pw_copied);
    }
    strength_row(ui, state);
    ui.add_space(8.0);
    changed |= options(ui, &mut state.pwgen, s);
    // The shown password always matches the options, but an own text is never replaced.
    if changed && state.pwgen.from_generator && !state.pwgen.generated.is_empty() {
        state.generate_password();
    }
    ui.add_space(4.0);
    let (generate, take) = theme::action_row(ui, "", |ui| {
        let main = ui.add(theme::primary_button(s.btn_generate, ui.visuals()));
        #[cfg(test)]
        theme::record_form_metric("page_main", true, main.rect);
        let take = !state.pwgen.generated.is_empty()
            && ui
                .add(theme::secondary_button(s.btn_use_in_encrypt))
                .clicked();
        (main.clicked(), take)
    });
    if generate {
        state.generate_password();
    }
    if take {
        use_password(state, s);
    }
}

fn save_keyfile(state: &mut AppState, s: &'static Strings) {
    let dialog = rfd::FileDialog::new().set_file_name("keyfile.key");
    let Some(path) = dialog.save_file() else {
        return;
    };
    match rpm_storage::generate_keyfile(&path, state.pwgen.keyfile_size_bytes, false) {
        Ok(file) => {
            state.pwgen.clear_keyfile_path();
            state.pwgen.last_keyfile_path = Some(file.path);
            state.set_status(s.pwg_keyfile_saved, false);
        }
        Err(rpm_storage::StorageError::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            state.set_status(s.pwg_keyfile_exists, true);
        }
        Err(e) => state.set_status(format!("{}: {e}", s.pwg_keyfile_error), true),
    }
}

pub(super) fn keyfile(ui: &mut egui::Ui, state: &mut AppState) {
    let s = state.strings();
    let mut open = state.pwgen.keyfile_open;
    let about = s.pwg_keyfile_about;
    theme::expander(ui, "tool_keyfile", &mut open, s.pwg_keyfile, about, |ui| {
        theme::option_row(ui, s.pwg_keyfile_size, None, |ui| {
            // The first one stands on the right.
            let sizes = [(4096, "4 KiB"), (1024, "1 KiB"), (64, "64 B")];
            theme::choices(ui, &mut state.pwgen.keyfile_size_bytes, &sizes);
        });
        let hint = egui::RichText::new(s.pwg_keyfile_hint).weak();
        let save = theme::action_row(ui, hint, |ui| {
            let main = theme::primary_button(s.pwg_save_keyfile, ui.visuals());
            super::tool_main(ui, !state.busy, main)
        });
        if save {
            save_keyfile(state, s);
        }
        let Some(path) = state.pwgen.last_keyfile_path.clone() else {
            return;
        };
        ui.separator();
        let row = vec2(ui.available_width(), 40.0);
        let layout = egui::Layout::right_to_left(egui::Align::Center);
        ui.allocate_ui_with_layout(row, layout, |ui| {
            let take = theme::secondary_button(s.btn_use_in_encrypt);
            if ui.add_enabled(!state.busy, take).clicked() {
                state.encrypt.recovery_prompt = None;
                state.encrypt.keyfile = Some(path.clone());
                state.select_tab(Tab::Encrypt);
                state.set_status(s.status_keyfile_transferred, false);
            }
            ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                super::path_line(ui, Icon::Key, &path);
            });
        });
    });
    state.pwgen.keyfile_open = open;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tabs::test_page::Page;

    fn page() -> Page {
        let state = AppState::from_config(Default::default(), None);
        Page::new(state, |ui, ctx, state, _| generator(ui, ctx, state))
    }

    #[test]
    fn options_change_a_generated_password_but_never_a_typed_one() {
        let mut page = page();
        let s = page.state.strings();
        page.settle();
        // Opening the page alone must not make a secret.
        assert!(page.state.pwgen.generated.is_empty());
        assert!(!page.shows(s.btn_use_in_encrypt));
        page.click("0-9");
        assert!(page.state.pwgen.generated.is_empty());

        page.click(s.btn_generate);
        let first = page.state.pwgen.generated.clone();
        assert_eq!(first.len(), 24);
        assert!(!first.contains(|c: char| c.is_ascii_digit()));
        assert!(page.shows(&format!(
            "~{:.0} bit",
            page.state.pwgen.entropy_bits().unwrap()
        )));
        for off in ["A-Z", "a-z"] {
            page.click(off);
        }
        let symbols = page.state.pwgen.generated.clone();
        assert!(symbols.len() == 24 && !symbols.contains(|c: char| c.is_ascii_alphanumeric()));
        // The last kind stays on.
        page.click("!@#$");
        assert!(page.state.pwgen.include_symbols);
        assert_eq!(page.state.pwgen.generated, symbols);

        page.click(s.pwg_diceware);
        let words = page.state.pwgen.generated.clone();
        assert_eq!(words.split('-').count(), 6, "{words}");
        page.click("_");
        assert_eq!(page.state.pwgen.generated.split('_').count(), 6);

        // A click behind the text and a letter make it a text of the user.
        let field = page.frame(vec![]).1;
        let field = field.iter().find(|m| m.group == "pwgen").unwrap().rect;
        page.click_at(field.center());
        page.frame(vec![egui::Event::Text("x".into())]);
        let own = page.state.pwgen.generated.clone();
        assert!(own.contains('x') && page.state.pwgen.entropy_bits().is_none());
        page.click(".");
        page.click(s.pwg_random);
        assert_eq!(page.state.pwgen.generated, own);
    }

    #[test]
    fn the_copy_button_belongs_to_the_shown_password() {
        // Without the real clipboard of this computer.
        let state = AppState::from_config(Default::default(), None);
        let mut page = Page::new(state, |ui, _, state, _| {
            let s = state.strings();
            if result_field(ui, &mut state.pwgen, s) {
                state.set_status("copy", false);
            }
        });
        page.state.pwgen.generated = "Abc".into();
        let parts = page.frame(vec![]).1;
        let button = parts.iter().find(|m| m.is_button).unwrap().rect;
        page.click_at(button.center());
        assert_eq!(page.state.status, "copy");
        page.state.pwgen.generated.clear();
        assert!(page.frame(vec![]).1.iter().all(|m| !m.is_button));
    }
}

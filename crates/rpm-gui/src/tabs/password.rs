//! Password Generator tab UI with 30-second auto-clearing clipboard timer.

use std::time::Instant;

use eframe::egui;
use rpm_storage::config::AppLanguage;
use zeroize::Zeroize;

use crate::state::{strength_label_and_color_from_score, AppState, PasswordGenMode, Tab};
use crate::theme;

pub fn ui(ui: &mut egui::Ui, ctx: &egui::Context, state: &mut AppState) {
    let s = state.strings();
    theme::page_header(ui, s.pwg_heading, None);

    theme::section_card(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut state.pwgen.mode, PasswordGenMode::Random, s.pwg_random);
            ui.selectable_value(&mut state.pwgen.mode, PasswordGenMode::Diceware, "Diceware");
        });
        ui.add_space(6.0);
        let row_h = theme::form_control_height(ui).max(32.0);
        let gen_resp = ui.add(
            egui::TextEdit::singleline(&mut state.pwgen.generated)
                .desired_width(f32::INFINITY)
                .min_size(egui::vec2(0.0, row_h))
                .align(egui::Align2::LEFT_CENTER)
                .font(egui::FontId::monospace(15.0)),
        );
        theme::clear_text_edit_undoer(ui.ctx(), gen_resp.id);
        ui.add_space(6.0);
        let gen_score = state.pwgen.pw_strength_cache.score(&state.pwgen.generated);
        let (label, frac, color) =
            strength_label_and_color_from_score(gen_score, state.config.language);
        ui.horizontal(|ui| {
            ui.label(s.lbl_strength);
            theme::strength_meter(ui, frac, color, label);
        });

        if let Some(deadline) = state.clipboard_deadline {
            let now = Instant::now();
            if now < deadline {
                let secs = (deadline - now).as_secs() + 1;
                let msg = match state.config.language {
                    AppLanguage::Tr => format!("Pano {secs} saniye içinde otomatik temizlenecek"),
                    AppLanguage::En => format!("Clipboard auto-clear in {secs}s"),
                };
                ui.weak(msg);
            }
        }

        ui.add_space(8.0);
        ui.horizontal_wrapped(|ui| {
            if ui
                .add(theme::primary_button(s.btn_generate, ui.visuals()))
                .clicked()
            {
                state.generate_password();
            }
            if !state.pwgen.generated.is_empty()
                && ui
                    .add(egui::Button::new(s.btn_copy_30s).min_size(egui::vec2(0.0, 34.0)))
                    .clicked()
            {
                let text = state.pwgen.generated.clone();
                state.copy_secret_with_autoclear(ctx, text, s.status_pw_copied);
            }
            if !state.pwgen.generated.is_empty()
                && ui
                    .add(egui::Button::new(s.btn_use_in_encrypt).min_size(egui::vec2(0.0, 34.0)))
                    .clicked()
            {
                state.encrypt.recovery_prompt = None;
                state.encrypt.password.zeroize();
                state.encrypt.confirm_password.zeroize();
                state.encrypt.password.push_str(&state.pwgen.generated);
                state
                    .encrypt
                    .confirm_password
                    .push_str(&state.pwgen.generated);
                state.encrypt.allow_weak_password = false;
                state.select_tab(Tab::Encrypt);
                state.set_status(s.status_pw_transferred, false);
            }
        });

        ui.add_space(8.0);
        ui.separator();
        ui.add_space(6.0);

        if state.pwgen.mode == PasswordGenMode::Diceware {
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::Slider::new(
                        &mut state.pwgen.diceware_words,
                        rpm_core::MIN_DICEWARE_WORDS..=rpm_core::MAX_DICEWARE_WORDS,
                    )
                    .text(s.pwg_words),
                );
                ui.weak(format!(
                    "~{:.0} {}",
                    rpm_core::diceware_entropy_bits(state.pwgen.diceware_words),
                    s.pwg_bits
                ));
            });
            ui.horizontal_wrapped(|ui| {
                ui.label(s.pwg_separator);
                for (sep, label) in [("-", "-"), (" ", s.pwg_space), (".", "."), ("_", "_")] {
                    ui.selectable_value(&mut state.pwgen.diceware_separator, sep.to_owned(), label);
                }
            });
            return;
        }
        ui.add(egui::Slider::new(&mut state.pwgen.length, 12..=64).text(s.pwg_length));
        ui.add_space(6.0);

        let only_one = state.pwgen.enabled_class_count() <= 1;
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled(
                !(only_one && state.pwgen.include_uppercase),
                egui::Checkbox::new(&mut state.pwgen.include_uppercase, s.chk_uppercase),
            )
            .on_disabled_hover_text(s.err_pw_no_class);
            ui.add_enabled(
                !(only_one && state.pwgen.include_lowercase),
                egui::Checkbox::new(&mut state.pwgen.include_lowercase, s.chk_lowercase),
            )
            .on_disabled_hover_text(s.err_pw_no_class);
            ui.add_enabled(
                !(only_one && state.pwgen.include_digits),
                egui::Checkbox::new(&mut state.pwgen.include_digits, s.chk_digits),
            )
            .on_disabled_hover_text(s.err_pw_no_class);
            ui.add_enabled(
                !(only_one && state.pwgen.include_symbols),
                egui::Checkbox::new(&mut state.pwgen.include_symbols, s.chk_symbols),
            )
            .on_disabled_hover_text(s.err_pw_no_class);
        });
        ui.add_space(2.0);
        ui.checkbox(&mut state.pwgen.exclude_ambiguous, s.chk_exclude_ambiguous);
    });

    ui.add_space(12.0);
    theme::section_card(ui, |ui| {
        theme::section_title(ui, s.pwg_keyfile);
        ui.weak(s.pwg_keyfile_hint);
        ui.horizontal_wrapped(|ui| {
            for (size, label) in [(64, "64 B"), (1024, "1 KiB"), (4096, "4 KiB")] {
                ui.selectable_value(&mut state.pwgen.keyfile_size_bytes, size, label);
            }
            if ui
                .add_enabled(!state.busy, egui::Button::new(s.pwg_save_keyfile))
                .clicked()
            {
                if let Some(path) = rfd::FileDialog::new()
                    .set_file_name("keyfile.key")
                    .save_file()
                {
                    match rpm_storage::generate_keyfile(
                        &path,
                        state.pwgen.keyfile_size_bytes,
                        false,
                    ) {
                        Ok(file) => {
                            state.pwgen.clear_keyfile_path();
                            state.pwgen.last_keyfile_path = Some(file.path);
                            state.set_status(s.pwg_keyfile_saved, false);
                        }
                        Err(rpm_storage::StorageError::Io(e))
                            if e.kind() == std::io::ErrorKind::AlreadyExists =>
                        {
                            state.set_status(s.pwg_keyfile_exists, true);
                        }
                        Err(e) => state.set_status(format!("{}: {e}", s.pwg_keyfile_error), true),
                    }
                }
            }
        });
        if let Some(path) = &state.pwgen.last_keyfile_path {
            ui.add(egui::Label::new(path.to_string_lossy()).truncate())
                .on_hover_text(path.to_string_lossy());
            if ui
                .add_enabled(!state.busy, egui::Button::new(s.btn_use_in_encrypt))
                .clicked()
            {
                state.encrypt.recovery_prompt = None;
                state.encrypt.keyfile = Some(path.clone());
                state.select_tab(Tab::Encrypt);
                state.set_status(s.status_keyfile_transferred, false);
            }
        }
    });
}

//! Decrypt tab UI (password or 24-word recovery phrase + optional keyfile).

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use crate::i18n::Strings;
use crate::queue::QueuedJobKind;
use crate::state::{AppState, Tab, WorkerUpdate};
use crate::{theme, worker};

pub(crate) struct ValidatedDecryptRequest {
    pub only: Zeroizing<Vec<String>>,
    pub vaults: Vec<PathBuf>,
    pub use_recovery: bool,
    pub secret: Zeroizing<String>,
    pub keyfile: Option<PathBuf>,
    pub output_dir: Option<PathBuf>,
}

pub(crate) fn take_validated_decrypt_request(
    state: &mut AppState,
    s: &'static Strings,
) -> Option<ValidatedDecryptRequest> {
    if state.decrypt.vaults.is_empty() {
        state.set_status(s.err_select_vaults, true);
        return None;
    }
    let only = Zeroizing::new(state.decrypt.only_selectors());
    if !only.is_empty() && state.decrypt.vaults.len() > 1 {
        state.set_status(s.err_only_multi, true);
        return None;
    }
    let empty_secret = if state.decrypt.use_recovery {
        state.decrypt.recovery_phrase.trim().is_empty()
    } else {
        state.decrypt.password.is_empty()
    };
    if empty_secret {
        state.set_status(s.err_enter_pw_or_rec, true);
        return None;
    }
    let out_opt = {
        let trimmed = state.decrypt.output_dir.trim();
        if trimmed.is_empty() {
            None
        } else {
            let p = PathBuf::from(trimmed);
            if !p.is_dir() {
                state.set_status(s.err_invalid_out_dir, true);
                return None;
            }
            Some(p)
        }
    };
    let secret_raw = if state.decrypt.use_recovery {
        std::mem::take(&mut state.decrypt.recovery_phrase)
    } else {
        std::mem::take(&mut state.decrypt.password)
    };
    let use_recovery = state.decrypt.use_recovery;
    let keyfile = (!use_recovery)
        .then(|| state.decrypt.keyfile.clone())
        .flatten();
    let vaults = state.decrypt.vaults.clone();
    state.clear_decrypt_secrets();
    Some(ValidatedDecryptRequest {
        only,
        vaults,
        use_recovery,
        secret: Zeroizing::new(secret_raw),
        keyfile,
        output_dir: out_opt,
    })
}

pub(crate) fn enqueue_decrypt(state: &mut AppState) {
    let Some(req) = take_validated_decrypt_request(state, state.strings()) else {
        return;
    };
    if state
        .try_enqueue_job(QueuedJobKind::Decrypt {
            only: req.only,
            vaults: req.vaults,
            use_recovery: req.use_recovery,
            secret: req.secret,
            keyfile: req.keyfile,
            keyfile_hash: None,
            output_dir: req.output_dir,
        })
        .is_ok()
    {
        state.decrypt.vaults.clear();
        state.decrypt.only_filter_text.zeroize();
    }
}

pub fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    theme::page_header(ui, s.dec_heading, None);

    theme::section_card(ui, |ui| {
        ui.horizontal(|ui| {
            if ui.button(s.btn_add_vaults).clicked() {
                if let Some(files) = rfd::FileDialog::new()
                    .add_filter("RPM Vault", &["vault", "001"])
                    .add_filter("All Files", &["*"])
                    .pick_files()
                {
                    state.add_dropped_paths(files, Some(Tab::Decrypt));
                }
            }
            if !state.decrypt.vaults.is_empty() && ui.button(s.btn_clear).clicked() {
                state.decrypt.vaults.clear();
            }
        });
        ui.add_space(6.0);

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
                .id_salt("dec_sources")
                .auto_shrink([false, true])
                .max_height(130.0)
                .show_rows(ui, h, state.decrypt.vaults.len().max(1), |ui, range| {
                    if state.decrypt.vaults.is_empty() {
                        ui.add_space(10.0);
                        ui.weak(s.dec_no_vaults);
                        ui.add_space(10.0);
                    } else {
                        for i in range {
                            ui.push_id(i, |ui| {
                                let path = &state.decrypt.vaults[i];
                                let display = path.to_string_lossy();
                                ui.allocate_ui_with_layout(
                                    egui::vec2(ui.available_width(), h),
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.set_height(h);
                                        if ui.small_button(s.btn_remove).clicked() {
                                            remove_idx = Some(i);
                                        }
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                ui.add(
                                                    egui::Label::new(display.as_ref()).truncate(),
                                                )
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
            state.decrypt.vaults.remove(idx);
        }
        ui.add_space(4.0);
        ui.weak(s.dec_stealth_drop_hint);
    });

    ui.add_space(12.0);
    theme::section_card(ui, |ui| {
        ui.checkbox(&mut state.decrypt.use_recovery, s.chk_use_recovery);
        ui.add_space(6.0);

        if state.decrypt.use_recovery {
            ui.weak(s.lbl_rec_phrase);
            let rec_resp = ui.add(
                egui::TextEdit::multiline(&mut state.decrypt.recovery_phrase)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .font(egui::TextStyle::Monospace),
            );
            theme::clear_text_edit_undoer(ui.ctx(), rec_resp.id);
            ui.weak(s.dec_recovery_hidden_note);
            ui.add_space(6.0);
        }

        let form = theme::FormLayout::with_action_button(
            ui,
            ui.available_width(),
            &[s.lbl_password, s.lbl_output_folder],
            120.0,
            theme::FORM_MAX_FIELD_WIDTH,
        );

        if !state.decrypt.use_recovery {
            form.row(ui, s.lbl_password, |ui| {
                theme::form_secret_edit(
                    ui,
                    "decrypt_creds",
                    &mut state.decrypt.password,
                    form.field_w,
                    form.row_h,
                    !state.decrypt.show_password,
                );
                let toggle_lbl = if state.decrypt.show_password {
                    s.btn_hide
                } else {
                    s.btn_show
                };
                if theme::form_action_button(ui, "decrypt_creds", toggle_lbl, form.row_h).clicked()
                {
                    state.decrypt.show_password = !state.decrypt.show_password;
                }
            });
        }

        form.row(ui, s.lbl_output_folder, |ui| {
            theme::form_folder_edit(
                ui,
                "decrypt_creds",
                &mut state.decrypt.output_dir,
                s.hint_own_folder,
                form.field_w,
                form.row_h,
            );
            if theme::form_action_button(ui, "decrypt_creds", s.btn_browse, form.row_h).clicked() {
                if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                    state.decrypt.output_dir = dir.display().to_string();
                }
            }
        });

        if !state.decrypt.use_recovery {
            ui.add_space(4.0);
            theme::keyfile_row(
                ui,
                s.lbl_keyfile_if_bound,
                false,
                s.btn_select_keyfile,
                s.btn_clear,
                &mut state.decrypt.keyfile,
            );
        }
    });

    if state.decrypt.vaults.len() <= 1 {
        let count = state.decrypt.only_selector_lines().count();
        let label = if count == 0 {
            s.dec_filter.to_owned()
        } else {
            format!("{} ({count})", s.dec_filter)
        };
        let header = egui::CollapsingHeader::new(label)
            .id_salt("dec_only_filter")
            .default_open(false);
        #[cfg(test)]
        let header = header.open(state.decrypt.filter_force_open_for_test.then_some(true));
        header.show(ui, |ui| {
            let resp = ui.add(
                egui::TextEdit::multiline(&mut state.decrypt.only_filter_text)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text(s.dec_glob_hint),
            );
            theme::clear_text_edit_undoer(ui.ctx(), resp.id);
        });
    } else if !state.decrypt.only_filter_text.trim().is_empty() {
        ui.colored_label(ui.visuals().error_fg_color, s.err_only_multi);
        if ui.button(s.btn_clear).clicked() {
            state.decrypt.only_filter_text.zeroize();
        }
    }
    ui.add_space(12.0);
    ui.horizontal_wrapped(|ui| {
        if ui
            .add_enabled(
                !state.busy,
                theme::primary_button(s.btn_decrypt_now, ui.visuals()),
            )
            .clicked()
        {
            if let Some(req) = take_validated_decrypt_request(state, s) {
                let (scope, job_cancel) = state.begin_transfer_job(s.status_dec_running, cancel);
                worker::spawn_decrypt_scoped(
                    req.only,
                    ctx.clone(),
                    tx.clone(),
                    job_cancel,
                    Some(scope),
                    req.vaults,
                    req.use_recovery,
                    req.secret,
                    req.keyfile,
                    req.output_dir,
                    usize::from(state.config.pipeline_threads),
                    state.config.language,
                );
            }
        }
        if ui
            .add(egui::Button::new(s.btn_add_to_queue).min_size(egui::vec2(120.0, 34.0)))
            .clicked()
        {
            enqueue_decrypt(state);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpm_storage::config::AppConfig;

    #[test]
    fn decrypt_validation_accepts_whitespace_password_and_strips_keyfile_for_recovery() {
        let mut st = AppState::from_config(AppConfig::default(), None);
        st.decrypt.vaults = vec![PathBuf::from("sample.vault")];
        st.decrypt.keyfile = Some(PathBuf::from("missing_usb.key"));

        // 1. Whitespace-only password is accepted (matching Encrypt, Re-Key, and CLI).
        st.decrypt.use_recovery = false;
        st.decrypt.password = "   ".into();
        let s = st.strings();
        let req = take_validated_decrypt_request(&mut st, s)
            .expect("whitespace-only password must match Encrypt/CLI acceptance");
        assert!(!req.use_recovery);
        assert_eq!(req.secret.as_str(), "   ");
        assert_eq!(req.keyfile, Some(PathBuf::from("missing_usb.key")));
        assert!(st.decrypt.password.is_empty());

        // 2. Empty password is still rejected.
        st.decrypt.password.clear();
        assert!(take_validated_decrypt_request(&mut st, s).is_none());

        // 3. Whitespace-only recovery phrase is rejected, while valid recovery phrase strips keyfile.
        st.decrypt.use_recovery = true;
        st.decrypt.recovery_phrase = "   ".into();
        assert!(take_validated_decrypt_request(&mut st, s).is_none());

        st.decrypt.recovery_phrase = "abandon ".repeat(24);
        let rec_req = take_validated_decrypt_request(&mut st, s)
            .expect("recovery phrase request should validate");
        assert!(rec_req.use_recovery);
        assert!(
            rec_req.keyfile.is_none(),
            "recovery mode must strip hidden/stale keyfile path"
        );
    }
}

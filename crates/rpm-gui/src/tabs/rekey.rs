//! Re-Key tab UI (O(1) password and optional keyfile rotation).

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui;
use zeroize::Zeroizing;

use crate::state::{strength_label_and_color_for, AppState, WorkerUpdate};
use crate::{theme, worker};

pub fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    theme::page_header(ui, s.rek_heading, Some(s.rek_subtitle));
    ui.weak(s.rek_limits_note);
    ui.add_space(10.0);

    theme::section_card(ui, |ui| {
        let row_h = theme::form_control_height(ui);
        let label_w = theme::form_label_width(
            ui,
            &[
                s.lbl_vault,
                s.lbl_current_pw,
                s.lbl_new_pw,
                s.lbl_strength,
                s.lbl_confirm_new,
            ],
            140.0,
        );
        let field_w = theme::form_field_width(
            ui.available_width(),
            label_w,
            theme::FORM_MAX_FIELD_WIDTH,
            ui.spacing().item_spacing.x,
        );

        theme::form_row(ui, s.lbl_vault, label_w, row_h, |ui| {
            theme::form_text_edit(
                ui,
                "rekey_form",
                &mut state.rekey.vault_path,
                field_w,
                row_h,
                false,
            );
            if theme::form_action_button(ui, "rekey_form", s.btn_browse, row_h).clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("RPM Vault", &["vault", "001"])
                    .add_filter("All Files", &["*"])
                    .pick_file()
                {
                    state.rekey.vault_path = p.display().to_string();
                }
            }
        });

        theme::form_row(ui, s.lbl_current_pw, label_w, row_h, |ui| {
            theme::form_text_edit(
                ui,
                "rekey_form",
                &mut state.rekey.current_password,
                field_w,
                row_h,
                !state.rekey.show_password,
            );
            let toggle_lbl = if state.rekey.show_password {
                s.btn_hide
            } else {
                s.btn_show
            };
            if theme::form_action_button(ui, "rekey_form", toggle_lbl, row_h).clicked() {
                state.rekey.show_password = !state.rekey.show_password;
            }
        });

        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(s.lbl_current_kf);
            if let Some(ref kf) = state.rekey.current_keyfile {
                ui.label(kf.display().to_string());
                if ui.small_button(s.btn_clear).clicked() {
                    state.rekey.current_keyfile = None;
                }
            } else if ui.button(s.btn_select_keyfile).clicked() {
                if let Some(kf) = rfd::FileDialog::new().pick_file() {
                    state.rekey.current_keyfile = Some(kf);
                }
            }
        });

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(6.0);

        let (lbl, frac, color) =
            strength_label_and_color_for(&state.rekey.new_password, state.config.language);
        theme::form_row(ui, s.lbl_new_pw, label_w, row_h, |ui| {
            theme::form_text_edit(
                ui,
                "rekey_form",
                &mut state.rekey.new_password,
                field_w,
                row_h,
                !state.rekey.show_password,
            );
        });

        theme::form_row(ui, s.lbl_strength, label_w, 18.0, |ui| {
            theme::strength_meter(ui, frac, color, lbl);
        });

        theme::form_row(ui, s.lbl_confirm_new, label_w, row_h, |ui| {
            theme::form_text_edit(
                ui,
                "rekey_form",
                &mut state.rekey.confirm_password,
                field_w,
                row_h,
                !state.rekey.show_password,
            );
        });

        ui.add_space(6.0);
        ui.checkbox(&mut state.rekey.keep_same_keyfile, s.chk_keep_same_kf);
        if !state.rekey.keep_same_keyfile {
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(s.lbl_new_kf_opt);
                if let Some(ref kf) = state.rekey.new_keyfile {
                    ui.label(kf.display().to_string());
                    if ui.small_button(s.btn_clear).clicked() {
                        state.rekey.new_keyfile = None;
                    }
                } else if ui.button(s.btn_select_new_kf).clicked() {
                    if let Some(kf) = rfd::FileDialog::new().pick_file() {
                        state.rekey.new_keyfile = Some(kf);
                    }
                }
            });
        }
    });

    ui.add_space(12.0);
    if ui
        .add_enabled(
            !state.busy,
            theme::primary_button(s.btn_rekey_now, ui.visuals()),
        )
        .clicked()
    {
        let p = PathBuf::from(state.rekey.vault_path.trim());
        if !p.is_file() {
            state.set_status(s.err_select_vault, true);
            return;
        }
        if state.rekey.current_password.is_empty() || state.rekey.new_password.is_empty() {
            state.set_status(s.err_enter_both_pw, true);
            return;
        }
        if state.rekey.new_password != state.rekey.confirm_password {
            state.set_status(s.err_new_pw_mismatch, true);
            return;
        }
        let old_pw = Zeroizing::new(std::mem::take(&mut state.rekey.current_password));
        let new_pw = Zeroizing::new(std::mem::take(&mut state.rekey.new_password));
        let new_kf = if state.rekey.keep_same_keyfile {
            state.rekey.current_keyfile.clone()
        } else {
            state.rekey.new_keyfile.clone()
        };
        state.clear_rekey_secrets();
        let (scope, job_cancel) = state.begin_busy_job(s.status_rekeying, cancel);
        worker::spawn_rekey_scoped(
            ctx.clone(),
            tx.clone(),
            job_cancel,
            Some(scope),
            p,
            old_pw,
            new_pw,
            state.rekey.current_keyfile.clone(),
            new_kf,
            state.config.kdf_params(),
            state.config.language,
        );
    }
}

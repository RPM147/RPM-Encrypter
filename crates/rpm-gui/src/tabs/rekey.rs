//! Re-Key tab UI (O(1) password and optional keyfile rotation).

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui;
use zeroize::Zeroizing;

use crate::state::{strength_label_and_color_from_score, AppState, WorkerUpdate};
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
        let form = theme::FormLayout::with_action_button(
            ui,
            ui.available_width(),
            &[
                s.lbl_vault,
                s.lbl_current_pw,
                s.lbl_new_pw,
                s.lbl_strength,
                s.lbl_confirm_new,
            ],
            140.0,
            theme::FORM_MAX_FIELD_WIDTH,
        );

        form.row(ui, s.lbl_vault, |ui| {
            theme::form_text_edit(
                ui,
                "rekey_form",
                &mut state.rekey.vault_path,
                form.field_w,
                form.row_h,
                false,
            );
            if theme::form_action_button(ui, "rekey_form", s.btn_browse, form.row_h).clicked() {
                if let Some(p) = rfd::FileDialog::new()
                    .add_filter("RPM Vault", &["vault", "001"])
                    .add_filter("All Files", &["*"])
                    .pick_file()
                {
                    state.rekey.vault_path = p.display().to_string();
                }
            }
        });

        form.row(ui, s.lbl_current_pw, |ui| {
            theme::form_secret_edit(
                ui,
                "rekey_form",
                &mut state.rekey.current_password,
                form.field_w,
                form.row_h,
                !state.rekey.show_password,
            );
            let toggle_lbl = if state.rekey.show_password {
                s.btn_hide
            } else {
                s.btn_show
            };
            if theme::form_action_button(ui, "rekey_form", toggle_lbl, form.row_h).clicked() {
                state.rekey.show_password = !state.rekey.show_password;
            }
        });

        ui.add_space(4.0);
        theme::keyfile_row(
            ui,
            s.lbl_current_kf,
            false,
            s.btn_select_keyfile,
            s.btn_clear,
            &mut state.rekey.current_keyfile,
        );

        ui.add_space(6.0);
        ui.separator();
        ui.add_space(6.0);

        let new_pw_score = state
            .rekey
            .new_pw_strength_cache
            .score(&state.rekey.new_password);
        let (lbl, frac, color) =
            strength_label_and_color_from_score(new_pw_score, state.config.language);
        form.row(ui, s.lbl_new_pw, |ui| {
            let resp = theme::form_secret_edit(
                ui,
                "rekey_form",
                &mut state.rekey.new_password,
                form.field_w,
                form.row_h,
                !state.rekey.show_password,
            );
            if resp.changed() {
                state.rekey.allow_weak_new_password = false;
            }
        });

        form.row_with_height(ui, s.lbl_strength, 18.0, |ui| {
            theme::strength_meter(ui, frac, color, lbl);
        });

        form.row(ui, s.lbl_confirm_new, |ui| {
            theme::form_secret_edit(
                ui,
                "rekey_form",
                &mut state.rekey.confirm_password,
                form.field_w,
                form.row_h,
                !state.rekey.show_password,
            );
        });

        let new_pw_weak = new_pw_score.is_some_and(|score| score < zxcvbn::Score::Two);
        if new_pw_weak {
            ui.add_space(4.0);
            ui.colored_label(theme::semantic_warn(ui.visuals()), s.warn_weak_pw);
            ui.checkbox(
                &mut state.rekey.allow_weak_new_password,
                s.chk_allow_weak_pw,
            );
        }

        ui.add_space(6.0);
        ui.checkbox(&mut state.rekey.keep_same_keyfile, s.chk_keep_same_kf);
        if !state.rekey.keep_same_keyfile {
            ui.add_space(4.0);
            theme::keyfile_row(
                ui,
                s.lbl_new_kf_opt,
                false,
                s.btn_select_new_kf,
                s.btn_clear,
                &mut state.rekey.new_keyfile,
            );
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
            state.set_status(crate::i18n::missing_vault(&p, state.config.language), true);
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
        if state
            .rekey
            .new_pw_strength_cache
            .is_weak(&state.rekey.new_password)
            && !state.rekey.allow_weak_new_password
        {
            state.set_status(s.err_weak_pw_confirm, true);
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

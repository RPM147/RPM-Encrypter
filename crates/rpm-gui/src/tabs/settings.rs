//! Settings & Windows Shell Integration tab UI.

use std::sync::{atomic::AtomicBool, mpsc, Arc};

use eframe::egui;
use rpm_storage::config::{AppLanguage, ThemeMode};
use rpm_storage::shell_integration;

use crate::i18n::Strings;
use crate::state::{
    AppState, WorkerUpdate, ARGON_ITERATIONS_RANGE, ARGON_PARALLELISM_RANGE,
    IDLE_CLEAR_PRESET_MINUTES, PIPELINE_THREADS_PRESETS, UI_SCALE_PRESETS,
};
use crate::theme;

fn pipeline_threads_label(threads: u16, s: &'static Strings, lang: AppLanguage) -> String {
    if threads == 0 {
        let detected = rpm_core::default_pipeline_threads();
        match lang {
            AppLanguage::Tr => format!("{} ({detected} çekirdek)", s.pipeline_threads_auto),
            AppLanguage::En => format!("{} ({detected} cores)", s.pipeline_threads_auto),
        }
    } else if threads == 1 {
        match lang {
            AppLanguage::Tr => "1 (Tek iş parçacığı)".to_owned(),
            AppLanguage::En => "1 (Single-threaded)".to_owned(),
        }
    } else {
        match lang {
            AppLanguage::Tr => format!("{threads} iş parçacığı"),
            AppLanguage::En => format!("{threads} threads"),
        }
    }
}

fn idle_clear_label(minutes: u16, s: &'static Strings, lang: AppLanguage) -> String {
    match minutes {
        0 => s.idle_clear_off.to_owned(),
        1 => s.idle_clear_1_min.to_owned(),
        5 => s.idle_clear_5_min.to_owned(),
        15 => s.idle_clear_15_min.to_owned(),
        30 => s.idle_clear_30_min.to_owned(),
        other => match lang {
            AppLanguage::Tr => format!("{other} dakika"),
            AppLanguage::En => format!("{other} min"),
        },
    }
}

pub fn ui(ui: &mut egui::Ui, ctx: &egui::Context, state: &mut AppState) {
    ui_with_worker(ui, ctx, state, None);
}

pub(crate) fn ui_with_worker(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    worker: Option<(&mpsc::Sender<WorkerUpdate>, &Arc<AtomicBool>)>,
) {
    let s = state.strings();
    theme::page_header(ui, s.set_heading, None);

    // Compute a single shared form layout across Appearance and Crypto cards so both sections
    // align on the same vertical axis and gracefully stack on narrow/scaled viewports.
    let card_inner_w = (ui.available_width() - 28.0).floor().max(0.0);
    let settings_labels = [
        s.lbl_theme,
        s.lbl_language,
        s.lbl_ui_scale,
        s.lbl_idle_clear,
        s.lbl_argon_mem,
        s.lbl_argon_iterations,
        s.lbl_argon_parallelism,
        s.lbl_pipeline_threads,
        s.lbl_wipe_passes,
    ];
    let form = theme::FormLayout::for_controls(ui, card_inner_w, &settings_labels, 180.0, 210.0);

    theme::section_card(ui, |ui| {
        theme::section_title(ui, s.set_section_appearance);

        form.row(ui, s.lbl_theme, |ui| {
            let resp = ui
                .horizontal_wrapped(|ui| {
                    if ui
                        .radio_value(&mut state.config.theme, ThemeMode::Dark, s.theme_dark)
                        .clicked()
                        || ui
                            .radio_value(&mut state.config.theme, ThemeMode::Light, s.theme_light)
                            .clicked()
                    {
                        state.apply_theme_visuals(ctx);
                    }
                })
                .response;
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        form.row(ui, s.lbl_language, |ui| {
            let resp = ui
                .horizontal_wrapped(|ui| {
                    let mut selected_lang = state.config.language;
                    let mut lang_changed = false;
                    lang_changed |= ui
                        .radio_value(&mut selected_lang, AppLanguage::Tr, "Türkçe")
                        .clicked();
                    lang_changed |= ui
                        .radio_value(&mut selected_lang, AppLanguage::En, "English")
                        .clicked();
                    if lang_changed {
                        state.set_language(selected_lang);
                    }
                })
                .response;
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        let s = state.strings();
        form.row(ui, s.lbl_ui_scale, |ui| {
            let resp = ui
                .horizontal_wrapped(|ui| {
                    let mut selected_scale = state.config.ui_scale_percent;
                    let mut scale_changed = false;
                    for pct in UI_SCALE_PRESETS {
                        if ui
                            .selectable_value(&mut selected_scale, pct, format!("{pct}%"))
                            .clicked()
                        {
                            scale_changed = true;
                        }
                    }
                    if !UI_SCALE_PRESETS.contains(&selected_scale) {
                        ui.weak(format!("({selected_scale}%)"));
                    }
                    if scale_changed {
                        state.set_ui_scale_percent(selected_scale, ctx);
                    }
                })
                .response;
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        form.row(ui, s.lbl_idle_clear, |ui| {
            let selected_lbl =
                idle_clear_label(state.config.idle_clear_minutes, s, state.config.language);
            let resp = egui::ComboBox::from_id_salt("set_idle_clear_minutes")
                .selected_text(selected_lbl)
                .show_ui(ui, |ui| {
                    for mins in IDLE_CLEAR_PRESET_MINUTES {
                        let lbl = idle_clear_label(mins, s, state.config.language);
                        ui.selectable_value(&mut state.config.idle_clear_minutes, mins, lbl);
                    }
                })
                .response;
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        let s = state.strings();
        ui.add_space(4.0);
        ui.weak(s.idle_clear_note);
        ui.checkbox(&mut state.config.notify_on_complete, s.chk_notify_complete);
    });

    ui.add_space(12.0);
    let s = state.strings();
    theme::section_card(ui, |ui| {
        let mut argon_mem = state.config.argon_memory_kib;
        let mut argon_iters = state.config.argon_iterations;
        let mut argon_par = state.config.argon_parallelism;

        form.row(ui, s.lbl_argon_mem, |ui| {
            let resp = egui::ComboBox::from_id_salt("argon_mem")
                .selected_text(format!("{} MiB", argon_mem / 1024))
                .show_ui(ui, |ui| {
                    for kib in rpm_core::KDF_MEMORY_STEPS_KIB {
                        let label = match kib {
                            19_456 => s.argon_19,
                            65_536 => s.argon_64,
                            131_072 => s.argon_128,
                            262_144 => s.argon_256,
                            524_288 => s.argon_512,
                            _ => &format!("{} MiB", kib / 1024),
                        };
                        ui.selectable_value(&mut argon_mem, kib, label);
                    }
                })
                .response;
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        form.row(ui, s.lbl_argon_iterations, |ui| {
            let resp = ui.add(egui::Slider::new(&mut argon_iters, ARGON_ITERATIONS_RANGE));
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        form.row(ui, s.lbl_argon_parallelism, |ui| {
            let resp = ui.add(egui::Slider::new(&mut argon_par, ARGON_PARALLELISM_RANGE));
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        form.row(ui, s.lbl_pipeline_threads, |ui| {
            let selected_lbl =
                pipeline_threads_label(state.config.pipeline_threads, s, state.config.language);
            let resp = egui::ComboBox::from_id_salt("set_pipeline_threads")
                .selected_text(selected_lbl)
                .show_ui(ui, |ui| {
                    for threads in PIPELINE_THREADS_PRESETS {
                        let lbl = pipeline_threads_label(threads, s, state.config.language);
                        ui.selectable_value(&mut state.config.pipeline_threads, threads, lbl);
                    }
                })
                .response;
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        form.row(ui, s.lbl_wipe_passes, |ui| {
            let resp = ui.add(egui::Slider::new(&mut state.config.wipe_passes, 1..=5));
            #[cfg(test)]
            theme::record_form_metric("settings_controls", false, resp.rect);
            let _ = resp;
        });

        if argon_mem != state.config.argon_memory_kib
            || argon_iters != state.config.argon_iterations
            || argon_par != state.config.argon_parallelism
        {
            if let Err(e) = state.set_argon_params(argon_mem, argon_iters, argon_par) {
                state.set_status(format!("{}: {e}", s.err_invalid_kdf), true);
            }
        }

        if let Err(e) = state.validate_kdf_params() {
            ui.colored_label(
                theme::semantic_err(ui.visuals()),
                format!("{}: {e}", s.err_invalid_kdf),
            );
        }
        ui.add_space(4.0);
        ui.separator();
        ui.strong(s.kdf_calibrate);
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(!state.busy, |ui| {
                for (ms, label) in [(500, "0.5 s"), (1000, "1.0 s"), (2000, "2.0 s")] {
                    if ui
                        .selectable_value(&mut state.kdf_benchmark.target_ms, ms, label)
                        .changed()
                    {
                        state.kdf_benchmark.result = None;
                    }
                }
            });
            if ui
                .add_enabled(
                    !state.busy && worker.is_some(),
                    egui::Button::new(s.kdf_benchmark),
                )
                .clicked()
            {
                if let Some((tx, cancel)) = worker {
                    let (scope, job_cancel) = state.begin_busy_job(s.kdf_running, cancel);
                    state.kdf_benchmark.running = true;
                    state.kdf_benchmark.result = None;
                    crate::worker::spawn_kdf_benchmark_scoped(
                        state.kdf_benchmark.target_ms,
                        tx.clone(),
                        ctx.clone(),
                        scope,
                        job_cancel,
                        state.config.language,
                    );
                }
            }
            if state.kdf_benchmark.running {
                ui.spinner();
            }
        });
        if let Some(result) = state.kdf_benchmark.result {
            ui.horizontal_wrapped(|ui| {
                let p = result.recommended;
                ui.label(format!(
                    "{} MiB / {} / {} ({} ms)",
                    p.memory_kib / 1024,
                    p.iterations,
                    p.parallelism,
                    result.measured_ms
                ));
                if ui
                    .add_enabled(!state.busy, egui::Button::new(s.kdf_apply))
                    .clicked()
                {
                    match state.set_argon_params(p.memory_kib, p.iterations, p.parallelism) {
                        Ok(_) => state.set_status(s.kdf_applied, false),
                        Err(e) => state.set_status(format!("{}: {e}", s.err_invalid_kdf), true),
                    }
                }
            });
        }
        ui.weak(s.set_argon_scope_note);
        ui.weak(s.pipeline_threads_note);
        ui.weak(s.wipe_warning_note);
        ui.add_space(4.0);
        ui.checkbox(
            &mut state.config.compress_by_default,
            s.chk_default_compress,
        );

        ui.add_space(8.0);
        if ui
            .add(theme::primary_button(s.btn_save_prefs, ui.visuals()))
            .clicked()
        {
            let _ = state.save_preferences();
        }
    });

    ui.add_space(12.0);
    theme::section_card(ui, |ui| {
        theme::section_title(ui, s.set_section_shell);
        if !state.shell_status.supported {
            ui.weak(s.shell_windows_only);
        } else {
            let status_str = if state.shell_status.installed {
                s.shell_installed
            } else {
                s.shell_not_installed
            };
            ui.label(status_str);
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                if ui.button(s.btn_install_shell).clicked() {
                    state.show_shell_install_modal = true;
                }
                if ui.button(s.btn_remove_shell).clicked() {
                    match shell_integration::uninstall_shell_integration() {
                        Ok(st) => {
                            state.shell_status = st;
                            state.set_status(s.status_shell_removed, false);
                        }
                        Err(e) => state.set_status(format!("Error: {e}"), true),
                    }
                }
            });
        }
    });

    if state.show_shell_install_modal {
        let mut close = false;
        egui::Window::new(s.modal_shell_title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(s.modal_shell_body);
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button(s.btn_cancel).clicked() {
                        close = true;
                    }
                    if ui
                        .add(theme::primary_button(s.btn_install, ui.visuals()))
                        .clicked()
                    {
                        match shell_integration::install_shell_integration() {
                            Ok(st) => {
                                state.shell_status = st;
                                state.set_status(s.status_shell_installed, false);
                            }
                            Err(e) => state.set_status(format!("Error: {e}"), true),
                        }
                        close = true;
                    }
                });
            });
        if close {
            state.show_shell_install_modal = false;
        }
    }
}

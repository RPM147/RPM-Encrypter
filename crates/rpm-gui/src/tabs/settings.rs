//! The Settings page. Every change is saved at once.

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

type Channel<'a> = (&'a mpsc::Sender<WorkerUpdate>, &'a Arc<AtomicBool>);

fn pipeline_threads_label(threads: u16, lang: AppLanguage) -> String {
    match (threads, lang) {
        (0, AppLanguage::Tr) => {
            let cores = rpm_core::default_pipeline_threads();
            format!("Otomatik ({cores} çekirdek)")
        }
        (0, AppLanguage::En) => {
            let cores = rpm_core::default_pipeline_threads();
            format!("Automatic ({cores} cores)")
        }
        (_, AppLanguage::Tr) => format!("{threads} çekirdek"),
        (1, AppLanguage::En) => "1 core".to_owned(),
        (_, AppLanguage::En) => format!("{threads} cores"),
    }
}

fn idle_clear_label(minutes: u16, s: &'static Strings, lang: AppLanguage) -> String {
    match (minutes, lang) {
        (0, _) => s.idle_clear_off.to_owned(),
        (_, AppLanguage::Tr) => format!("{minutes} dakika sonra"),
        (1, AppLanguage::En) => "After 1 minute".to_owned(),
        (_, AppLanguage::En) => format!("After {minutes} minutes"),
    }
}

fn times_label(count: u8, lang: AppLanguage) -> String {
    match (count, lang) {
        (_, AppLanguage::Tr) => format!("{count} kez"),
        (1, AppLanguage::En) => "Once".to_owned(),
        (_, AppLanguage::En) => format!("{count} times"),
    }
}

/// Row with a list to choose from.
fn list_row<T: PartialEq + Copy>(
    ui: &mut egui::Ui,
    id: &'static str,
    (name, help): (&str, Option<&str>),
    value: &mut T,
    options: impl IntoIterator<Item = T>,
    label: impl Fn(T) -> String,
) {
    theme::option_row(ui, name, help, |ui| {
        let _combo = egui::ComboBox::from_id_salt(id)
            .icon(theme::combo_arrow)
            .selected_text(label(*value))
            .show_ui(ui, |ui| {
                for option in options {
                    ui.selectable_value(value, option, label(option));
                }
            });
        #[cfg(test)]
        theme::record_form_metric("settings_controls", false, _combo.response.rect);
    });
}

/// Row with a few choices next to each other, in reading order.
fn choice_row<T: PartialEq + Clone>(
    ui: &mut egui::Ui,
    name: &str,
    value: &mut T,
    options: &[(T, &str)],
) -> bool {
    theme::option_row(ui, name, None, |ui| {
        let mut changed = false;
        // The first one stands on the right.
        for (option, text) in options.iter().rev() {
            let chosen = value == option;
            let chip = ui.add(theme::chip(chosen, text));
            #[cfg(test)]
            if Some(option) == options.last().map(|(last, _)| last) {
                theme::record_form_metric("settings_controls", false, chip.rect);
            }
            if chip.clicked() && !chosen {
                *value = option.clone();
                changed = true;
            }
        }
        changed
    })
}

fn general(ui: &mut egui::Ui, ctx: &egui::Context, state: &mut AppState) {
    let s = state.strings();
    theme::section_title(ui, s.set_general);
    ui.add_space(4.0);
    let themes = [
        (ThemeMode::Dark, s.theme_dark),
        (ThemeMode::Light, s.theme_light),
    ];
    if choice_row(ui, s.lbl_theme, &mut state.config.theme, &themes) {
        state.apply_theme_visuals(ctx);
    }
    let mut lang = state.config.language;
    let languages = [(AppLanguage::Tr, "Türkçe"), (AppLanguage::En, "English")];
    if choice_row(ui, s.lbl_language, &mut lang, &languages) {
        state.set_language(lang);
    }
    let s = state.strings();
    let mut scale = state.config.ui_scale_percent;
    let name = (s.lbl_ui_scale, None);
    list_row(ui, "set_scale", name, &mut scale, UI_SCALE_PRESETS, |pct| {
        format!("{pct}%")
    });
    if scale != state.config.ui_scale_percent {
        state.set_ui_scale_percent(scale, ctx);
    }
    let lang = state.config.language;
    let config = &mut state.config;
    list_row(
        ui,
        "set_idle_clear_minutes",
        (s.lbl_idle_clear, Some(s.idle_clear_note)),
        &mut config.idle_clear_minutes,
        IDLE_CLEAR_PRESET_MINUTES,
        |minutes| idle_clear_label(minutes, s, lang),
    );
    theme::switch_row(
        ui,
        &mut config.notify_on_complete,
        s.chk_notify_complete,
        None,
    );
}

fn encryption(ui: &mut egui::Ui, state: &mut AppState) {
    let s = state.strings();
    let lang = state.config.language;
    let config = &mut state.config;
    theme::section_title(ui, s.set_encryption);
    ui.add_space(4.0);
    theme::switch_row(
        ui,
        &mut config.compress_by_default,
        s.chk_default_compress,
        None,
    );
    list_row(
        ui,
        "set_wipe_passes",
        (s.lbl_wipe_passes, Some(s.wipe_ssd_note)),
        &mut config.wipe_passes,
        1..=5,
        |passes| times_label(passes, lang),
    );
    list_row(
        ui,
        "set_pipeline_threads",
        (s.lbl_pipeline_threads, Some(s.pipeline_threads_note)),
        &mut config.pipeline_threads,
        PIPELINE_THREADS_PRESETS,
        |threads| pipeline_threads_label(threads, lang),
    );
}

fn kdf_text(memory_kib: u32, iterations: u32, parallelism: u32, lang: AppLanguage) -> String {
    let mib = memory_kib / 1024;
    match lang {
        AppLanguage::Tr => format!("{mib} MiB  ·  {iterations} tekrar  ·  {parallelism} şerit"),
        AppLanguage::En => {
            format!("{mib} MiB  ·  {iterations} iterations  ·  {parallelism} lanes")
        }
    }
}

/// Measures which values make opening a vault take a chosen time on this computer.
fn calibration(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    worker: Option<Channel<'_>>,
) {
    let s = state.strings();
    let lang = state.config.language;
    let mut start = false;
    theme::option_row(ui, s.kdf_calibrate, Some(s.kdf_calibrate_help), |ui| {
        ui.add_enabled_ui(!state.busy, |ui| {
            start = ui
                .add_enabled(worker.is_some(), egui::Button::new(s.kdf_benchmark))
                .clicked();
            let bench = &mut state.kdf_benchmark;
            // The first one stands on the right.
            let times = match lang {
                AppLanguage::Tr => [(2000, "2 sn"), (1000, "1 sn"), (500, "0,5 sn")],
                AppLanguage::En => [(2000, "2 s"), (1000, "1 s"), (500, "0.5 s")],
            };
            if theme::choices(ui, &mut bench.target_ms, &times) {
                bench.result = None;
            }
        });
    });
    if let (true, Some((tx, cancel))) = (start, worker) {
        let (scope, job_cancel) = state.begin_busy_job(s.kdf_running, cancel);
        state.kdf_benchmark.running = true;
        state.kdf_benchmark.result = None;
        crate::worker::spawn_kdf_benchmark_scoped(
            state.kdf_benchmark.target_ms,
            tx.clone(),
            ctx.clone(),
            scope,
            job_cancel,
            lang,
        );
    }
    let Some(result) = state.kdf_benchmark.result else {
        return;
    };
    let p = result.recommended;
    let text = kdf_text(p.memory_kib, p.iterations, p.parallelism, lang);
    let text = format!("{text}  ({} ms)", result.measured_ms);
    let apply = theme::action_row(ui, text, |ui| {
        let main = theme::primary_button(s.kdf_apply, ui.visuals());
        ui.add_enabled(!state.busy, main).clicked()
    });
    if apply {
        match state.set_argon_params(p.memory_kib, p.iterations, p.parallelism) {
            Ok(_) => {
                state.kdf_benchmark.result = None;
                state.set_status(s.kdf_applied, false);
            }
            Err(e) => state.set_status(format!("{}: {e}", s.err_invalid_kdf), true),
        }
    }
}

fn argon_values(state: &AppState) -> (u32, u32, u32) {
    let c = &state.config;
    (c.argon_memory_kib, c.argon_iterations, c.argon_parallelism)
}

fn password_protection(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    worker: Option<Channel<'_>>,
) {
    let s = state.strings();
    let (memory, iterations, lanes) = argon_values(state);
    let summary = kdf_text(memory, iterations, lanes, state.config.language);
    let mut open = state.settings_argon_open;
    theme::expander(ui, "set_argon", &mut open, s.set_argon, &summary, |ui| {
        ui.add(egui::Label::new(egui::RichText::new(s.set_argon_scope_note).weak()).wrap());
        calibration(ui, ctx, state, worker);
        ui.separator();
        // The calibration above can have changed them.
        let before = argon_values(state);
        let (mut memory, mut iterations, mut lanes) = before;
        let steps = rpm_core::KDF_MEMORY_STEPS_KIB;
        let name = (s.lbl_argon_mem, None);
        list_row(ui, "argon_mem", name, &mut memory, steps, |kib| {
            format!("{} MiB", kib / 1024)
        });
        let name = (s.lbl_argon_iterations, None);
        let range = ARGON_ITERATIONS_RANGE;
        list_row(ui, "argon_iterations", name, &mut iterations, range, |n| {
            n.to_string()
        });
        let name = (s.lbl_argon_parallelism, None);
        let range = ARGON_PARALLELISM_RANGE;
        list_row(ui, "argon_lanes", name, &mut lanes, range, |n| {
            n.to_string()
        });
        if (memory, iterations, lanes) != before {
            if let Err(e) = state.set_argon_params(memory, iterations, lanes) {
                state.set_status(format!("{}: {e}", s.err_invalid_kdf), true);
            }
        }
        if let Err(e) = state.validate_kdf_params() {
            let err = theme::semantic_err(ui.visuals());
            theme::notes(ui, &[(err, format!("{}: {e}", s.err_invalid_kdf))]);
        }
    });
    state.settings_argon_open = open;
}

/// The entry in the menu of the Windows Explorer.
fn explorer_menu(ui: &mut egui::Ui, state: &mut AppState) {
    let s = state.strings();
    let installed = state.shell_status.installed;
    let help = Some(s.shell_help);
    let (install, remove) = theme::option_row(ui, s.set_section_shell, help, |ui| {
        if !installed {
            return (ui.button(s.btn_install).clicked(), false);
        }
        let remove = ui.button(s.btn_remove_shell).clicked();
        (ui.button(s.btn_reinstall).clicked(), remove)
    });
    if install {
        state.show_shell_install_modal = true;
    }
    if remove {
        match shell_integration::uninstall_shell_integration() {
            Ok(status) => {
                state.shell_status = status;
                state.set_status(s.status_shell_removed, false);
            }
            Err(e) => state.set_status(e.to_string(), true),
        }
    }
}

fn install_dialog(ctx: &egui::Context, state: &mut AppState) {
    let s = state.strings();
    let mut clicks = (false, false);
    theme::dialog(
        ctx,
        "install_shell",
        s.modal_shell_title,
        &mut clicks,
        |ui, _| {
            ui.label(s.modal_shell_body);
        },
        |ui, clicks| {
            *clicks = theme::dialog_buttons(ui, s.btn_install, true, s.btn_cancel);
        },
    );
    let (install, cancel) = clicks;
    if install {
        match shell_integration::install_shell_integration() {
            Ok(status) => {
                state.shell_status = status;
                state.set_status(s.status_shell_installed, false);
            }
            Err(e) => state.set_status(e.to_string(), true),
        }
    }
    if install || cancel {
        state.show_shell_install_modal = false;
    }
}

pub fn ui(ui: &mut egui::Ui, ctx: &egui::Context, state: &mut AppState) {
    ui_with_worker(ui, ctx, state, None);
}

pub(crate) fn ui_with_worker(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    worker: Option<Channel<'_>>,
) {
    const GAP: f32 = 12.0;
    let before = state.config.clone();
    theme::page_header(ui, state.strings().set_heading);
    theme::section_card(ui, |ui| general(ui, ctx, state));
    ui.add_space(GAP);
    theme::section_card(ui, |ui| encryption(ui, state));
    ui.add_space(GAP);
    password_protection(ui, ctx, state, worker);
    if state.shell_status.supported {
        ui.add_space(GAP);
        theme::section_card(ui, |ui| explorer_menu(ui, state));
    }
    if state.show_shell_install_modal {
        install_dialog(ctx, state);
    }
    if state.config != before {
        // An error is shown once. The next change tries again.
        let _ = state.save_preferences();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tabs::test_page::Page;
    use rpm_storage::config::load_config_from;

    fn page(path: std::path::PathBuf) -> Page {
        let state = AppState::from_config(Default::default(), Some(path));
        Page::new(state, |ui, ctx, state, channel| {
            ui_with_worker(ui, ctx, state, Some(channel))
        })
    }

    #[test]
    fn every_change_is_saved_at_once_and_only_a_change() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut page = page(path.clone());
        let status = page.state.status.clone();
        page.settle();
        assert!(!path.exists());

        page.click(page.state.strings().theme_light);
        assert_eq!(load_config_from(&path).theme, ThemeMode::Light);
        page.click("English");
        assert_eq!(load_config_from(&path).language, AppLanguage::En);
        let s = page.state.strings();
        page.click(s.chk_default_compress);
        assert!(!load_config_from(&path).compress_by_default);
        page.click("Once");
        page.click("3 times");
        assert_eq!(load_config_from(&path).wipe_passes, 3);
        assert_eq!(load_config_from(&path), page.state.config);
        // It works without a message.
        assert!(!page.state.is_error, "{}", page.state.status);
        assert!([status.as_str(), s.status_ready].contains(&page.state.status.as_str()));

        // The app does not write again by itself.
        std::fs::remove_file(&path).unwrap();
        page.settle();
        assert!(!path.exists());
    }

    #[test]
    fn a_failed_save_is_reported_until_the_next_one_works() {
        let dir = tempfile::tempdir().unwrap();
        // A file stands where the folder of the settings should be.
        let blocker = dir.path().join("folder");
        std::fs::write(&blocker, b"x").unwrap();
        let mut page = page(blocker.join("config.json"));
        let s = page.state.strings();
        page.click(s.theme_light);
        assert!(page.state.is_error && page.state.status.starts_with(s.err_save_prefs));
        let messages = page.state.status_seq;
        page.settle();
        assert_eq!(page.state.status_seq, messages);
        page.state.config_path = Some(dir.path().join("config.json"));
        page.click(s.theme_dark);
        assert!(!page.state.is_error);

        // Another message stays.
        page.state.set_status("other error", true);
        page.click(s.theme_light);
        assert_eq!(page.state.status, "other error");

        // After an unreadable file the settings of the user are never replaced.
        page.state.config_unreadable = true;
        let before = load_config_from(&dir.path().join("config.json"));
        page.click(s.theme_dark);
        assert_eq!(page.state.status, s.warn_config_unreadable);
        assert_eq!(load_config_from(&dir.path().join("config.json")), before);
    }

    #[test]
    fn measured_values_are_used_only_after_a_click() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        let mut page = page(path.clone());
        page.state.settings_argon_open = true;
        let s = page.state.strings();
        let recommended = rpm_core::KdfParams {
            memory_kib: 131_072,
            iterations: 4,
            parallelism: 2,
        };
        page.state.kdf_benchmark.result = Some(rpm_core::KdfBenchmarkResult {
            recommended,
            target_ms: 1000,
            measured_ms: 990,
            probe_ms: 10,
            stealth_fixed: true,
        });
        page.settle();
        assert_eq!(page.state.config.argon_memory_kib, 65_536);
        page.click(s.kdf_apply);
        assert_eq!(load_config_from(&path).kdf_params(), recommended);
        assert!(page.state.kdf_benchmark.result.is_none());
        assert_eq!(page.state.status, s.kdf_applied);
        // A list below changes one value and keeps the others.
        page.click("128 MiB");
        page.click("256 MiB");
        let saved = load_config_from(&path).kdf_params();
        assert_eq!((saved.memory_kib, saved.iterations), (262_144, 4));
        // Another time makes the old result useless.
        page.state.kdf_benchmark.result = Some(rpm_core::KdfBenchmarkResult {
            recommended,
            target_ms: 1000,
            measured_ms: 990,
            probe_ms: 10,
            stealth_fixed: true,
        });
        page.click("2 sn");
        assert!(page.state.kdf_benchmark.result.is_none());
    }
}

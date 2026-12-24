//! Decrypt tab UI (password or 24-word recovery phrase + optional keyfile).

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui;
use rpm_storage::config::AppLanguage;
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
        state.decrypt.show_options = true;
        state.set_status(s.err_only_multi, true);
        return None;
    }
    let empty_secret = if state.decrypt.use_recovery {
        state.decrypt.recovery_phrase.trim().is_empty()
    } else {
        state.decrypt.password.is_empty()
    };
    if empty_secret {
        state.focus_secret = true;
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
                state.decrypt.show_options = true;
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

fn pick_vaults(state: &mut AppState) {
    if let Some(files) = super::vault_dialog().pick_files() {
        state.add_dropped_paths(files, Some(Tab::Decrypt));
    }
}

/// How many vaults, and where their files go: "2 vaults → their own folders".
fn summary(state: &AppState) -> String {
    let d = &state.decrypt;
    let count = d.vaults.len();
    let folder = d.output_dir.trim();
    match (state.config.language, folder.is_empty()) {
        (AppLanguage::Tr, true) if count == 1 => "1 kasa  →  kendi klasörü".to_owned(),
        (AppLanguage::Tr, true) => format!("{count} kasa  →  kendi klasörleri"),
        (AppLanguage::Tr, false) => format!("{count} kasa  →  {folder}"),
        (AppLanguage::En, own) => {
            let vaults = if count == 1 { "vault" } else { "vaults" };
            let target = match (own, count) {
                (false, _) => folder,
                (true, 1) => "its own folder",
                (true, _) => "their own folders",
            };
            format!("{count} {vaults}  →  {target}")
        }
    }
}

/// What is set in the closed options.
fn options_summary(state: &AppState, s: &'static Strings) -> String {
    let d = &state.decrypt;
    let mut parts = Vec::new();
    if !d.output_dir.trim().is_empty() {
        parts.push(format!("{}: {}", s.opt_save_to, d.output_dir.trim()));
    }
    let only = d.only_selector_lines().count();
    if only > 0 {
        parts.push(format!("{}: {only}", s.dec_only));
    }
    parts.join("  ·  ")
}

fn vaults(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) {
    let mut add = false;
    ui.horizontal(|ui| {
        theme::section_title(ui, s.dec_vaults);
        theme::help(ui, s.dec_stealth_drop_hint);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if state.decrypt.vaults.len() > 1 && ui.button(s.btn_clear).clicked() {
                state.decrypt.vaults.clear();
            }
            add = ui.button(s.btn_add_vaults).clicked();
        });
    });
    ui.add_space(4.0);
    super::file_list(
        ui,
        "dec_sources",
        151.0,
        &mut state.decrypt.vaults,
        s.btn_remove,
    );
    if add {
        pick_vaults(state);
    }
}

/// Returns whether to start now or to add the job to the queue.
fn form(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) -> Option<bool> {
    const GAP: f32 = 12.0;
    theme::section_card(ui, |ui| vaults(ui, state, s));

    ui.add_space(GAP);
    let d = &mut state.decrypt;
    theme::section_card(ui, |ui| {
        let unlock = super::Unlock {
            group: "decrypt_creds",
            name: s.lbl_password,
            password: &mut d.password,
            shown: &mut d.show_password,
            keyfile: &mut d.keyfile,
            words: Some((&mut d.use_recovery, &mut d.recovery_phrase)),
            focus: &mut state.focus_secret,
        };
        unlock.show(ui, s);
    });

    ui.add_space(GAP);
    let set = options_summary(state, s);
    let d = &mut state.decrypt;
    let mut open = d.show_options;
    theme::expander(ui, "dec_options", &mut open, s.opt_title, &set, |ui| {
        theme::columns(
            ui,
            d,
            |ui, d| {
                let folder = &mut d.output_dir;
                theme::folder_field(
                    ui,
                    "decrypt_out",
                    s.opt_save_to,
                    s.hint_own_folder,
                    folder,
                    s,
                );
            },
            |ui, d| {
                theme::named_field(ui, s.dec_only, None, |ui, label| {
                    let font = egui::TextStyle::Body;
                    let text = &mut d.only_filter_text;
                    theme::lines_field(ui, label, text, 2, font, s.dec_glob_hint)
                });
            },
        );
    });
    d.show_options = open;

    ui.add_space(GAP);
    theme::section_card(ui, |ui| {
        let d = &state.decrypt;
        if d.vaults.len() > 1 && !d.only_filter_text.trim().is_empty() {
            let err = theme::semantic_err(ui.visuals());
            theme::notes(ui, &[(err, s.err_only_multi.to_owned())]);
        }
        theme::action_row(ui, summary(state), |ui| {
            let main = theme::primary_button(s.btn_decrypt_now, ui.visuals());
            let main = ui.add_enabled(!state.busy, main);
            #[cfg(test)]
            theme::record_form_metric("page_main", true, main.rect);
            let queue = ui.add(theme::secondary_button(s.btn_add_to_queue));
            match (main.clicked(), queue.clicked()) {
                (true, _) => Some(false),
                (_, true) => Some(true),
                _ => None,
            }
        })
    })
}

pub fn ui(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    let s = state.strings();
    if state.decrypt.vaults.is_empty() {
        let just_done = state
            .last_action
            .as_ref()
            .is_some_and(|a| a.tab == Tab::Decrypt)
            && !state.is_error;
        let title = if just_done {
            s.done_decrypt
        } else {
            s.hero_decrypt
        };
        let buttons = [s.btn_choose_vaults];
        if super::empty_state(ui, title, false, just_done, &buttons).is_some() {
            pick_vaults(state);
        }
        return;
    }
    match form(ui, state, s) {
        Some(true) => enqueue_decrypt(state),
        Some(false) => {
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
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rpm_storage::config::AppConfig;

    #[test]
    fn a_wrong_option_opens_the_options_and_keeps_the_password() {
        for multi in [false, true] {
            let mut st = AppState::from_config(AppConfig::default(), None);
            let s = st.strings();
            st.decrypt.vaults = vec!["a.vault".into()];
            st.decrypt.password = "pw".into();
            if multi {
                st.decrypt.vaults.push("b.vault".into());
                st.decrypt.only_filter_text = "*.pdf".into();
            } else {
                st.decrypt.output_dir = "no/such/folder".into();
            }
            assert!(take_validated_decrypt_request(&mut st, s).is_none());
            assert!(st.is_error && st.decrypt.show_options);
            assert_eq!(st.decrypt.password, "pw");
            assert!(!options_summary(&st, s).is_empty());
        }
        let mut st = AppState::from_config(AppConfig::default(), None);
        st.decrypt.vaults = vec!["a.vault".into()];
        let s = st.strings();
        assert!(take_validated_decrypt_request(&mut st, s).is_none());
        assert!(st.focus_secret && !st.decrypt.show_options);
    }

    #[test]
    fn the_summary_says_where_the_files_go() {
        let mut st = AppState::from_config(AppConfig::default(), None);
        st.decrypt.vaults = vec!["a.vault".into()];
        assert_eq!(summary(&st), "1 kasa  →  kendi klasörü");
        st.config.language = AppLanguage::En;
        assert_eq!(summary(&st), "1 vault  →  its own folder");
        st.decrypt.vaults.push("b.vault".into());
        assert_eq!(summary(&st), "2 vaults  →  their own folders");
        st.decrypt.output_dir = " out ".into();
        assert_eq!(summary(&st), "2 vaults  →  out");
    }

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

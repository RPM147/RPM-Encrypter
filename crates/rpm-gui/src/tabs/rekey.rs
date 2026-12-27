//! Change the password and the keyfile of a vault.

use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc};

use eframe::egui;
use zeroize::Zeroizing;

use crate::i18n::Strings;
use crate::state::{AppState, UpdateKind, UpdateRetryRequest, UpdateWords, WorkerUpdate};
use crate::{theme, worker};

struct Request {
    vault: PathBuf,
    old_password: Zeroizing<String>,
    new_password: Zeroizing<String>,
    old_keyfile: Option<PathBuf>,
    new_keyfile: Option<PathBuf>,
}

/// Take the form if it is complete. Its passwords are gone from it afterwards.
fn take_request(state: &mut AppState, s: &'static Strings) -> Result<Request, String> {
    let mut vault = PathBuf::from(state.rekey.vault_path.trim());
    if !vault.is_file() {
        return Err(crate::i18n::missing_vault(&vault, state.config.language));
    }
    let r = &mut state.rekey;
    if r.current_password.is_empty() || r.new_password.is_empty() {
        state.focus_secret = r.current_password.is_empty();
        return Err(s.err_enter_both_pw.into());
    }
    if r.new_password != r.confirm_password {
        return Err(s.err_new_pw_mismatch.into());
    }
    if r.new_pw_strength_cache.is_weak(&r.new_password) && !r.allow_weak_new_password {
        return Err(s.err_weak_pw_confirm.into());
    }
    let new_keyfile = if r.keep_same_keyfile {
        r.current_keyfile.clone()
    } else {
        r.new_keyfile.clone()
    };
    if r.full {
        let output = r.output_path.trim();
        let output = (!output.is_empty()).then(|| std::path::Path::new(output));
        if output.is_none() {
            vault = rpm_storage::replacement_path(&vault).map_err(|e| e.to_string())?;
        }
        rpm_storage::repack::validate_rebuild_paths(&vault, output, None, false)
            .map_err(|e| e.to_string())?;
        let keyfile_error = |err| worker::keyfile_error_msg(&err, state.config.language);
        let changed_key = new_keyfile
            .iter()
            .filter(|_| new_keyfile != r.current_keyfile);
        for path in r.current_keyfile.iter().chain(changed_key) {
            rpm_storage::workflow::check_rekey_keyfile(&vault, path).map_err(keyfile_error)?;
            let mut byte = Zeroizing::new([0u8; 1]);
            let n = std::fs::File::open(path)
                .and_then(|mut file| file.read(&mut *byte))
                .map_err(|e| keyfile_error(e.into()))?;
            if n == 0 {
                return Err(keyfile_error(
                    rpm_core::CryptoError::InvalidFormat("keyfile cannot be empty".into()).into(),
                ));
            }
        }
    }
    let request = Request {
        vault,
        old_password: Zeroizing::new(std::mem::take(&mut r.current_password)),
        new_password: Zeroizing::new(std::mem::take(&mut r.new_password)),
        old_keyfile: r.current_keyfile.clone(),
        new_keyfile,
    };
    state.clear_rekey_secrets();
    Ok(request)
}

fn new_key(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) {
    let lang = state.config.language;
    let r = &mut state.rekey;
    let password = super::NewPassword {
        group: "rekey_new",
        name: s.lbl_new_pw,
        password: &mut r.new_password,
        confirm: &mut r.confirm_password,
        shown: &mut r.show_new_password,
        cache: &mut r.new_pw_strength_cache,
    };
    let (changed, score) = password.show(ui, s, lang);
    if changed {
        r.allow_weak_new_password = false;
    }
    if super::is_weak(score) {
        super::weak_password_row(ui, &mut r.allow_weak_new_password, s);
    }
    theme::columns(
        ui,
        r,
        |ui, r| {
            ui.add_space(21.0);
            theme::switch_row(ui, &mut r.keep_same_keyfile, s.chk_keep_same_kf, None);
        },
        |ui, r| {
            if !r.keep_same_keyfile {
                let help = Some(s.rek_new_kf_help);
                let keyfile = &mut r.new_keyfile;
                theme::keyfile_field(ui, "rekey_new_kf", s.rek_new_kf, help, keyfile, s);
            }
        },
    );
    theme::columns(
        ui,
        r,
        |ui, r| {
            ui.add_space(21.0);
            theme::switch_row(ui, &mut r.full, s.rek_full, Some(s.rek_full_help));
        },
        |ui, r| {
            if r.full {
                super::update::output_field(ui, "rekey_output", &mut r.output_path, s);
            }
        },
    );
}

/// Returns whether to start.
fn form(ui: &mut egui::Ui, state: &mut AppState, s: &'static Strings) -> bool {
    const GAP: f32 = 12.0;
    if super::vault_card(ui, &state.rekey.vault_path, s, |_| {}) {
        if let Some(vault) = super::pick_vault() {
            state.rekey.vault_path = vault.display().to_string();
        }
    }

    ui.add_space(GAP);
    let r = &mut state.rekey;
    theme::section_card(ui, |ui| {
        let unlock = super::Unlock {
            group: "rekey_old",
            name: s.lbl_current_pw,
            password: &mut r.current_password,
            shown: &mut r.show_password,
            keyfile: &mut r.current_keyfile,
            words: None,
            focus: &mut state.focus_secret,
        };
        unlock.show(ui, s);
    });

    ui.add_space(GAP);
    theme::section_card(ui, |ui| new_key(ui, state, s));

    ui.add_space(GAP);
    theme::section_card(ui, |ui| {
        let warn = theme::semantic_warn(ui.visuals());
        let (note, help) = if state.rekey.full {
            (s.rek_full_note, s.rek_full_help)
        } else {
            (s.rek_leak_note, s.rek_limits_note)
        };
        theme::with_help(ui, help, |ui| {
            let text = egui::RichText::new(note).color(warn);
            ui.add(egui::Label::new(text).wrap());
        });
        ui.add_space(4.0);
        theme::action_row(ui, "", |ui| {
            let main = theme::primary_button(s.btn_rekey_now, ui.visuals());
            let main = ui.add_enabled(!state.busy, main);
            #[cfg(test)]
            theme::record_form_metric("page_main", true, main.rect);
            main.clicked()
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
    if state.rekey.vault_path.trim().is_empty() {
        let buttons = [s.btn_choose_vault];
        if super::empty_state(ui, s.hero_decrypt, false, false, &buttons).is_some() {
            if let Some(vault) = super::pick_vault() {
                state.rekey.vault_path = vault.display().to_string();
            }
        }
        return;
    }
    if !form(ui, state, s) {
        return;
    }
    start(ctx, state, tx, cancel);
}

pub(crate) fn start(
    ctx: &egui::Context,
    state: &mut AppState,
    tx: &mpsc::Sender<WorkerUpdate>,
    cancel: &Arc<AtomicBool>,
) {
    if state.busy || state.update.confirming() || state.expensive_kdf_prompt.is_some() {
        return;
    }
    let s = state.strings();
    match take_request(state, s) {
        Ok(request) if state.rekey.full => {
            let output = state.rekey.output_path.trim();
            let request = UpdateRetryRequest {
                vault: request.vault,
                output: (!output.is_empty()).then(|| output.into()),
                password: request.old_password,
                keyfile: request.old_keyfile,
                words: UpdateWords::Generate,
                kind: UpdateKind::Rekey {
                    password: request.new_password,
                    keyfile: request.new_keyfile,
                    kdf: state.config.kdf_params(),
                },
                filter: Default::default(),
                passes: state.config.wipe_passes,
                approvals: Default::default(),
            };
            if let Err(err) = super::update::prepare_words(state, request) {
                state.set_status(err, true);
            }
        }
        Ok(request) => {
            let (scope, job_cancel) = state.begin_busy_job(s.status_rekeying, cancel);
            worker::spawn_rekey_scoped(
                ctx.clone(),
                tx.clone(),
                job_cancel,
                Some(scope),
                request.vault,
                request.old_password,
                request.new_password,
                request.old_keyfile,
                request.new_keyfile,
                state.config.kdf_params(),
                state.config.language,
            );
        }
        Err(err) => state.set_status(err, true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_switch_changes_the_note_and_output_field() {
        use crate::tabs::test_page::Page;
        use rpm_storage::config::AppLanguage;
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            let mut state = AppState::from_config(Default::default(), None);
            state.set_language(lang);
            state.rekey.vault_path = "a.vault".into();
            let s = state.strings();
            let mut page = Page::new(state, |panel, ctx, state, (tx, cancel)| {
                ui(panel, ctx, state, tx, cancel)
            });
            for full in [false, true, false] {
                let texts = page.settle();
                let shown = |name: &str| texts.iter().any(|(t, _)| t == name);
                assert_eq!(page.state.rekey.full, full);
                assert_eq!(shown(s.rek_leak_note), !full);
                assert_eq!(shown(s.rek_full_note), full);
                assert_eq!(shown(s.upd_output), full);
                assert!(!shown(s.rek_full_help));
                page.click(s.rek_full);
            }
        }
    }

    #[test]
    fn recovery_dialog_names_the_new_keyfile_requirement() {
        use crate::tabs::test_page::Page;
        use rpm_storage::config::AppLanguage;
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("a.vault");
        std::fs::write(&vault, b"test").unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, [42; 64]).unwrap();
        for lang in [AppLanguage::Tr, AppLanguage::En] {
            for bound in [true, false] {
                let mut state = AppState::from_config(Default::default(), None);
                state.set_language(lang);
                let s = state.strings();
                let r = &mut state.rekey;
                r.full = true;
                r.vault_path = vault.display().to_string();
                r.current_password = "old".into();
                r.new_password = "new".into();
                r.confirm_password = "new".into();
                r.allow_weak_new_password = true;
                r.current_keyfile = (!bound).then(|| key.clone());
                r.keep_same_keyfile = false;
                r.new_keyfile = bound.then(|| key.clone());
                start(
                    &egui::Context::default(),
                    &mut state,
                    &mpsc::channel().0,
                    &Arc::default(),
                );
                let mut page = Page::new(state, |_, ctx, state, (tx, cancel)| {
                    crate::tabs::update::recovery_modal(ctx, state, tx, cancel)
                });
                assert!(page.shows(s.btn_rekey_now));
                assert_eq!(page.shows(s.shamir_keyfile), bound);
                assert_eq!(
                    page.shows(&format!("{}: {}", s.opt_keyfile, s.keyfile_none)),
                    !bound
                );
                page.click(s.btn_cancel);
                assert!(!page.state.busy && !page.state.update.confirming());
                assert_eq!(page.state.status, s.cancelled(true));
            }
        }
    }

    #[test]
    fn the_form_is_taken_only_when_it_is_complete() {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("a.vault");
        std::fs::write(&vault, b"x").unwrap();
        let mut state = AppState::from_config(Default::default(), None);
        let s = state.strings();
        let missing = dir.path().join("b.vault").display().to_string();
        state.rekey.vault_path = missing.clone();
        assert!(take_request(&mut state, s)
            .err()
            .unwrap()
            .contains(&missing));

        state.rekey.vault_path = vault.display().to_string();
        let error = |state: &mut AppState| take_request(state, s).err();
        assert_eq!(error(&mut state).as_deref(), Some(s.err_enter_both_pw));
        assert!(state.focus_secret);
        state.rekey.current_password = "old".into();
        state.rekey.new_password = "abcd".into();
        assert_eq!(error(&mut state).as_deref(), Some(s.err_new_pw_mismatch));
        state.rekey.confirm_password = "abcd".into();
        assert_eq!(error(&mut state).as_deref(), Some(s.err_weak_pw_confirm));
        assert_eq!(state.rekey.current_password, "old");

        state.rekey.allow_weak_new_password = true;
        state.rekey.current_keyfile = Some("old.key".into());
        state.rekey.new_keyfile = Some("new.key".into());
        let request = take_request(&mut state, s).ok().unwrap();
        assert_eq!(request.old_password.as_str(), "old");
        assert_eq!(request.new_password.as_str(), "abcd");
        // The new keyfile counts only when the old one is not kept.
        assert_eq!(request.new_keyfile, Some(PathBuf::from("old.key")));
        assert!(state.rekey.current_password.is_empty() && state.rekey.new_password.is_empty());
        assert!(!state.rekey.allow_weak_new_password);

        state.rekey.keep_same_keyfile = false;
        state.rekey.new_keyfile = None;
        let strong = "C0rrect-H0rse-B@ttery!99";
        state.rekey.current_password = "old".into();
        state.rekey.new_password = strong.into();
        state.rekey.confirm_password = strong.into();
        let request = take_request(&mut state, s).ok().unwrap();
        assert_eq!(request.old_keyfile, Some(PathBuf::from("old.key")));
        assert_eq!(request.new_keyfile, None);
    }
}

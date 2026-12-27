use super::preview_tests::{isolated_app, run_frame};
use super::*;
use crate::state::{UpdateKind, UpdateRetryRequest, UpdateWords};
use crate::tabs::{rekey, update};
use rpm_core::{Auth, EncryptOptions, KdfParams, SecretKey};
use std::fs;
use zeroize::Zeroizing;

fn wait(ctx: &egui::Context, app: &mut RpmApp) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while app.state.busy {
        assert!(Instant::now() < deadline, "{}", app.state.status);
        std::thread::sleep(Duration::from_millis(5));
        app.drain_updates(ctx);
    }
}

fn approve_kdf(ctx: &egui::Context, app: &mut RpmApp) {
    let mut prompt = app.state.expensive_kdf_prompt.take().unwrap();
    assert!(matches!(prompt.retry, ExpensiveKdfRetry::Update(_)));
    assert!(format!("{:?}", prompt.retry).contains("[REDACTED]"));
    assert!(prompt.approvals[0].pending());
    prompt.approvals[0].confirm();
    app.launch_expensive_kdf_retry(ctx, prompt.retry, prompt.approvals);
    wait(ctx, app);
}

fn launch(ctx: &egui::Context, app: &mut RpmApp, job: UpdateRetryRequest) {
    update::launch(ctx, &mut app.state, &app.tx, &app.cancel, job);
    assert!(app.state.busy);
    wait(ctx, app);
}

fn confirm_words(ctx: &egui::Context, app: &mut RpmApp) -> SecretKey {
    assert!(!app.state.busy);
    assert!(update::take_confirmed(&mut app.state).is_none());
    let pending = app.state.update.recovery_prompt.as_mut().unwrap();
    assert_eq!(pending.prompt.phrase.split_whitespace().count(), 24);
    let words = rpm_core::mnemonic_to_entropy(&pending.prompt.phrase).unwrap();
    pending.prompt.confirmed = true;
    let job = update::take_confirmed(&mut app.state).unwrap();
    launch(ctx, app, job);
    words
}

fn create(vault: &Path, source: PathBuf, options: &EncryptOptions) -> RpmApp {
    let (_, meta) = rpm_storage::encrypt_sources_v5(
        &[source],
        vault,
        b"unlock",
        options,
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    let mut app = isolated_app();
    app.state.config.notify_on_complete = false;
    app.state.set_language(AppLanguage::En);
    app.state.inspect.vault_path = vault.display().to_string();
    app.state.inspect.set_manifest(vault.into(), meta.files);
    app
}

fn read(
    vault: &Path,
    auth: Auth<'_>,
    name: &str,
) -> Result<Zeroizing<Vec<u8>>, rpm_storage::StorageError> {
    rpm_storage::extract_entry_to_memory_v5_with_options(
        vault,
        auth,
        name,
        100,
        &rpm_core::STEALTH_KDF_PARAMS,
        1,
        true,
        Arc::new(|_, _| {}),
        Arc::default(),
    )
}

fn password<'a>(password: &'a [u8], keyfile_hash: Option<&'a SecretKey>) -> Auth<'a> {
    Auth::Password {
        password,
        keyfile_hash,
    }
}

fn expensive() -> KdfParams {
    KdfParams {
        parallelism: rpm_core::UNCONFIRMED_MAX_KDF_PARALLELISM + 1,
        ..KdfParams::fast_test()
    }
}

#[test]
fn full_rekey_changes_credentials_preserves_files_and_inspect_form() {
    for mode in ["keep", "replace", "remove", "stealth", "fixed"] {
        let ctx = egui::Context::default();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let vault = root.join("a.vault");
        let data = root.join("file");
        fs::write(&data, "contents").unwrap();
        let old = root.join("old.key");
        let new = root.join("new.key");
        fs::write(&old, [12; 64]).unwrap();
        fs::write(&new, [34; 64]).unwrap();
        let hash =
            |p: &Path| rpm_core::hash_keyfile_reader(&mut fs::File::open(p).unwrap()).unwrap();
        let old_hash = hash(&old);
        let stealth = mode == "stealth";
        let options = EncryptOptions {
            kdf: match mode {
                "stealth" => rpm_core::STEALTH_KDF_PARAMS,
                "replace" => expensive(),
                _ => KdfParams::fast_test(),
            },
            keyfile_hash: Some(old_hash.clone()),
            container_size_bytes: (mode == "fixed").then_some(256 * 1024),
            stealth,
            reed_solomon: mode == "keep",
            ..Default::default()
        };
        let mut app = create(&vault, data.clone(), &options);
        let before = fs::read(&vault).unwrap();
        let dest = if stealth {
            root.join("out")
        } else {
            vault.clone()
        };
        let new_keyfile = match mode {
            "keep" => Some(old.clone()),
            "replace" => Some(new.clone()),
            _ => None,
        };
        app.state.select_tab(Tab::Rekey);
        let u = &mut app.state.update;
        u.sync = true;
        u.sync_folder = "local".into();
        u.add_sources.push(data.clone());
        u.remove_paths_text = "abc".into();
        u.new_password = "inspect secret".into();
        let r = &mut app.state.rekey;
        r.vault_path = vault.display().to_string();
        r.full = true;
        if stealth {
            r.output_path = dest.display().to_string();
        }
        r.current_password = "unlock".into();
        r.new_password = "changed".into();
        r.confirm_password = "changed".into();
        r.allow_weak_new_password = true;
        r.current_keyfile = Some(old.clone());
        r.keep_same_keyfile = mode == "keep";
        r.new_keyfile = if r.keep_same_keyfile {
            Some(new)
        } else {
            new_keyfile.clone()
        };
        rekey::start(&ctx, &mut app.state, &app.tx, &app.cancel);
        let pending = app.state.update.recovery_prompt.as_ref().unwrap();
        assert_eq!(pending.request.output_keyfile(), new_keyfile.as_deref());
        assert!(
            matches!(pending.request.kind, UpdateKind::Rekey { kdf, .. } if kdf == app.state.config.kdf_params())
        );
        assert!(
            app.state.rekey.current_password.is_empty() && app.state.rekey.new_password.is_empty()
        );
        assert_eq!(fs::read(&vault).unwrap(), before);
        let words = confirm_words(&ctx, &mut app);
        if mode == "replace" {
            approve_kdf(&ctx, &mut app);
        }
        if mode == "fixed" {
            assert!(app.state.is_error);
            assert_eq!(
                app.state.status,
                format!(
                    "{}\n{INVALID_WORDS}",
                    app.state.strings().rek_full_unsupported
                )
            );
            assert_eq!(fs::read(&vault).unwrap(), before);
            continue;
        }
        assert_eq!(
            app.state.status,
            app.state.strings().rek_full_done,
            "{mode}"
        );
        let last = app.state.last_action.as_ref().unwrap();
        assert_eq!(last.tab, Tab::Rekey);
        assert_eq!(last.reveal_path, dest);
        assert_eq!(last.verify_vault.as_ref(), Some(&dest));
        assert_eq!(app.state.inspect.manifest_vault.is_some(), stealth);
        let u = &app.state.update;
        assert!(u.sync && u.sync_folder == "local");
        assert_eq!(u.add_sources, [data]);
        assert_eq!(u.remove_paths_text, "abc");
        assert_eq!(u.new_password, "inspect secret");
        if stealth {
            assert_eq!(fs::read(&vault).unwrap(), before);
        }
        let new_hash = new_keyfile.as_deref().map(hash);
        assert!(read(&dest, password(b"unlock", Some(&old_hash)), "file").is_err());
        if new_hash.is_some() {
            assert!(read(&dest, password(b"changed", None), "file").is_err());
        }
        if mode == "replace" {
            assert!(read(&dest, password(b"changed", Some(&old_hash)), "file").is_err());
        }
        for auth in [
            password(b"changed", new_hash.as_ref()),
            Auth::RecoveryKey(&words),
        ] {
            assert_eq!(read(&dest, auth, "file").unwrap().as_slice(), b"contents");
        }
        app.clear_sensitive_session(SessionClearReason::ManualPanic);
        assert!(!app.state.rekey.full && app.state.rekey.output_path.is_empty());
    }
}

fn preview(ctx: &egui::Context, app: &mut RpmApp, secret: &str) {
    app.state.inspect.password = secret.into();
    let job = update::prepare(&mut app.state).unwrap().unwrap();
    assert!(job.previewing());
    assert!(matches!(job.words, UpdateWords::Generate));
    assert!(app.state.inspect.password.is_empty());
    launch(ctx, app, job);
    assert!(app.state.update.recovery_prompt.is_none());
}

#[test]
fn sync_compares_then_applies_only_the_approved_plan() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("a.vault");
    let folder = dir.path().join("docs");
    fs::create_dir(&folder).unwrap();
    for file in ["gone", "kept.log", "edit"] {
        fs::write(folder.join(file), "old").unwrap();
    }
    let mut app = create(
        &vault,
        folder.clone(),
        &EncryptOptions {
            kdf: expensive(),
            ..Default::default()
        },
    );
    let before = fs::read(&vault).unwrap();
    fs::remove_file(folder.join("gone")).unwrap();
    fs::remove_file(folder.join("kept.log")).unwrap();
    fs::write(folder.join("edit"), "edited").unwrap();
    fs::write(folder.join("new"), "added").unwrap();
    app.state.update.sync = true;
    assert_eq!(
        update::prepare(&mut app.state).unwrap_err(),
        app.state.strings().sync_choose_folder
    );
    let u = &mut app.state.update;
    u.sync_folder = folder.display().to_string();
    u.sync_vault_folder = "docs".into();
    u.exclude_patterns_text = "*.log".into();
    u.add_sources = vec![folder.clone()];
    u.remove_paths_text = "*".into();
    u.dest_prefix = "ignored".into();
    u.replace_existing = true;
    u.wipe_added_sources = true;
    for drift in [true, false] {
        preview(&ctx, &mut app, "unlock");
        approve_kdf(&ctx, &mut app);
        let pending = app.state.update.sync_prompt.as_ref().unwrap();
        let plan = &pending.plan.0;
        assert_eq!(
            (
                plan.added.len(),
                plan.changed.len(),
                plan.removed.len(),
                plan.kept
            ),
            (1, 1, 1, 1)
        );
        assert_eq!(plan.removed[0].path, "docs/gone");
        assert_eq!(plan.changed[0].path, "docs/edit");
        assert_eq!(plan.added[0].path, "docs/new");
        assert!(matches!(pending.request.words, UpdateWords::Generate));
        assert!(update::confirm_sync(&mut app.state).unwrap().is_none());
        assert!(app.state.update.sync_prompt.is_none());
        assert_eq!(fs::read(&vault).unwrap(), before);
        if drift {
            fs::write(folder.join("extra"), "late").unwrap();
        }
        let words = confirm_words(&ctx, &mut app);
        assert!(app.state.expensive_kdf_prompt.is_none());
        if drift {
            assert!(app.state.is_error);
            assert_eq!(
                app.state.status,
                format!("{}\n{INVALID_WORDS}", app.state.strings().sync_changed)
            );
            assert_eq!(fs::read(&vault).unwrap(), before);
            fs::remove_file(folder.join("extra")).unwrap();
            continue;
        }
        assert!(!app.state.is_error, "{}", app.state.status);
        let u = &app.state.update;
        assert!(
            u.last_summary.contains("1 added, 1 replaced, 1 removed"),
            "{}",
            u.last_summary
        );
        assert!(app.state.inspect.manifest_vault.is_none());
        assert_eq!(u.sync_folder, folder.display().to_string());
        assert!(u.sync && u.wipe_added_sources && u.replace_existing);
        assert_eq!(u.exclude_patterns_text, "*.log");
        assert_eq!(u.remove_paths_text, "*");
        assert!(folder.join("new").is_file());
        for (name, content) in [
            ("docs/edit", "edited"),
            ("docs/new", "added"),
            ("docs/kept.log", "old"),
        ] {
            assert_eq!(
                read(&vault, Auth::RecoveryKey(&words), name)
                    .unwrap()
                    .as_slice(),
                content.as_bytes()
            );
        }
        assert!(read(&vault, Auth::RecoveryKey(&words), "docs/gone").is_err());
    }
}

#[test]
fn sync_noop_error_cancel_and_session_cleanup() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("a.vault");
    let folder = dir.path().join("docs");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("one"), "old").unwrap();
    let mut app = create(
        &vault,
        folder.clone(),
        &EncryptOptions {
            kdf: KdfParams::fast_test(),
            ..Default::default()
        },
    );
    let before = fs::read(&vault).unwrap();
    let fill = |app: &mut RpmApp| {
        app.state.update.sync = true;
        app.state.update.sync_folder = folder.display().to_string();
    };
    app.state.select_tab(Tab::Inspect);
    fill(&mut app);
    let target = app.state.drop_target(std::slice::from_ref(&folder));
    assert_eq!(target, Tab::Inspect);
    app.state
        .add_dropped_paths(vec![folder.clone()], Some(target));
    assert_eq!(app.state.inspect.vault(), folder);
    assert!(!app.state.update.sync);
    app.state.set_inspect_vault(&vault);
    // On the open form a folder is the one to sync, and a file is still another vault.
    app.state.update.open = true;
    app.state.update.sync = true;
    app.state
        .add_dropped_paths(vec![folder.clone()], Some(target));
    assert_eq!(app.state.inspect.vault(), vault);
    assert_eq!(app.state.update.sync_folder, folder.display().to_string());
    let file = folder.join("one");
    app.state
        .add_dropped_paths(vec![file.clone()], Some(target));
    assert_eq!(app.state.inspect.vault(), file);
    app.state.set_inspect_vault(&vault);
    fill(&mut app);
    preview(&ctx, &mut app, "unlock");
    assert_eq!(app.state.status, app.state.strings().sync_up_to_date);
    assert!(!app.state.update.confirming());
    preview(&ctx, &mut app, "wrong");
    assert!(app.state.is_error && !app.state.update.confirming());
    assert!(!app.state.status.contains(INVALID_WORDS));
    fs::write(folder.join("two"), "new").unwrap();
    app.state.inspect.password = "unlock".into();
    let job = update::prepare(&mut app.state).unwrap().unwrap();
    update::launch(&ctx, &mut app.state, &app.tx, &app.cancel, job);
    app.request_cancel();
    wait(&ctx, &mut app);
    assert!(app.state.inspect.password.is_empty() && !app.state.update.confirming());
    assert_eq!(app.state.status, app.state.strings().status_cancelled);
    for action in ["escape", "clear", "idle"] {
        fill(&mut app);
        preview(&ctx, &mut app, "unlock");
        let prompt = app.state.update.sync_prompt.take().unwrap();
        assert_eq!(format!("{prompt:?}"), "SyncPrompt([REDACTED])");
        app.clear_sensitive_session(SessionClearReason::ManualPanic);
        app.state.update.sync_prompt = Some(prompt);
        assert!(app.state.has_sensitive_session_data());
        app.state.toggle_language();
        app.state.select_tab(Tab::Rekey);
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::CTRL,
        };
        run_frame(&ctx, &mut app, vec![key(egui::Key::Num1)]);
        assert_eq!(app.state.active_tab, Tab::Rekey);
        assert!(app.state.update.sync_prompt.is_some() && !app.state.busy);
        match action {
            "escape" => run_frame(&ctx, &mut app, vec![key(egui::Key::Escape)]),
            "clear" => run_frame(&ctx, &mut app, vec![key(egui::Key::L)]),
            _ => {
                app.state.config.idle_clear_minutes = 1;
                assert!(app
                    .state
                    .check_idle_timeout(Instant::now() + Duration::from_secs(61)));
            }
        }
        assert!(!app.state.update.confirming() && !app.state.busy);
        assert_eq!(fs::read(&vault).unwrap(), before);
    }
}

#[test]
fn sync_with_recovery_goes_straight_from_plan_to_update() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("a.vault");
    let folder = dir.path().join("docs");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("one"), "old").unwrap();
    let words = rpm_core::generate_recovery_entropy();
    let mut app = create(
        &vault,
        folder.clone(),
        &EncryptOptions {
            kdf: KdfParams::fast_test(),
            recovery_key: Some(words.clone()),
            ..Default::default()
        },
    );
    fs::write(folder.join("two"), "new").unwrap();
    app.state.inspect.use_recovery = true;
    app.state.inspect.recovery_phrase = rpm_core::entropy_to_mnemonic(&words).unwrap().to_string();
    let u = &mut app.state.update;
    u.sync = true;
    u.sync_folder = folder.display().to_string();
    u.new_password = "new".into();
    u.confirm_new_password = "new".into();
    u.allow_weak_password = true;
    let job = update::prepare(&mut app.state).unwrap().unwrap();
    launch(&ctx, &mut app, job);
    let job = update::confirm_sync(&mut app.state).unwrap().unwrap();
    assert!(!app.state.update.confirming());
    launch(&ctx, &mut app, job);
    assert!(!app.state.is_error, "{}", app.state.status);
    for auth in [password(b"new", None), Auth::RecoveryKey(&words)] {
        assert_eq!(read(&vault, auth, "docs/two").unwrap().as_slice(), b"new");
    }
    app.state.inspect.selected_paths.insert("docs/two".into());
    update::send_selected(&mut app.state);
    assert!(!app.state.update.sync);
    app.state.inspect.use_recovery = false;
    app.state.inspect.password = "new".into();
    assert!(update::prepare(&mut app.state).unwrap().is_none());
    let job = &app.state.update.recovery_prompt.as_ref().unwrap().request;
    assert!(
        matches!(&job.kind, UpdateKind::Edit { removals, .. } if removals.as_slice() == ["docs/two"])
    );
}

const INVALID_WORDS: &str = "The new 24 words are not valid. The vault was not changed.";

#[test]
fn stealth_sync_needs_output_before_any_prompt() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("opaque");
    let folder = dir.path().join("docs");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("one"), "old").unwrap();
    let mut app = create(
        &vault,
        folder.clone(),
        &EncryptOptions {
            stealth: true,
            kdf: rpm_core::STEALTH_KDF_PARAMS,
            ..Default::default()
        },
    );
    app.state.update.sync = true;
    app.state.update.sync_folder = folder.display().to_string();
    for lang in [AppLanguage::En, AppLanguage::Tr] {
        app.state.set_language(lang);
        preview(&ctx, &mut app, "unlock");
        assert!(
            app.state.is_error && !app.state.update.confirming(),
            "{}",
            app.state.status
        );
        assert!(app
            .state
            .status
            .contains(&format!("\"{}\"", app.state.strings().upd_output)));
        assert!(!app.state.status.contains(INVALID_WORDS));
        fs::write(folder.join("new"), "new").unwrap();
    }
}

#[test]
fn full_rekey_checks_paths_before_taking_form() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("a.vault");
    let output = dir.path().join("taken");
    let missing = dir.path().join("missing");
    let empty = dir.path().join("empty");
    fs::write(&empty, []).unwrap();
    fs::write(&vault, "vault").unwrap();
    fs::write(&output, "existing").unwrap();
    for (out, old, new) in [
        (Some(&output), None, None),
        (None, Some(&missing), None),
        (None, None, Some(&missing)),
        (None, Some(&vault), None),
        (None, None, Some(&vault)),
        (None, Some(&empty), None),
        (None, None, Some(&empty)),
    ] {
        let mut app = isolated_app();
        app.state.set_language(AppLanguage::En);
        let r = &mut app.state.rekey;
        r.vault_path = vault.display().to_string();
        r.output_path = out.map(|p| p.display().to_string()).unwrap_or_default();
        r.full = true;
        r.current_password = "unlock".into();
        r.new_password = "changed".into();
        r.confirm_password = "changed".into();
        r.allow_weak_new_password = true;
        r.keep_same_keyfile = false;
        r.current_keyfile = old.cloned();
        r.new_keyfile = new.cloned();
        rekey::start(&ctx, &mut app.state, &app.tx, &app.cancel);
        assert!(app.state.is_error && !app.state.busy && !app.state.update.confirming());
        if old == Some(&empty) || new == Some(&empty) {
            let error = rpm_core::hash_keyfile_reader(&mut std::io::empty())
                .err()
                .unwrap();
            assert_eq!(app.state.status, format!("Keyfile error: {error}"));
        }
        let r = &app.state.rekey;
        assert_eq!(r.current_password, "unlock");
        assert_eq!(r.new_password, "changed");
        assert_eq!(r.confirm_password, "changed");
        assert_eq!(r.current_keyfile.as_ref(), old);
        assert_eq!(r.new_keyfile.as_ref(), new);
    }
}

#[test]
fn fresh_words_are_invalid_on_failure_or_cancellation() {
    let ctx = egui::Context::default();
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("a.vault");
    let file = dir.path().join("file");
    let extra = dir.path().join("extra");
    fs::write(&file, "old").unwrap();
    fs::write(&extra, "new").unwrap();
    let mut app = create(
        &vault,
        file,
        &EncryptOptions {
            kdf: expensive(),
            ..Default::default()
        },
    );
    let before = fs::read(&vault).unwrap();
    for action in [
        "dialog", "both", "cancel", "keyfile", "kdf", "wrong", "success",
    ] {
        app.state.inspect.password = if action == "wrong" { "wrong" } else { "unlock" }.into();
        app.state.update.add_sources = vec![extra.clone()];
        assert!(update::prepare(&mut app.state).unwrap().is_none());
        let pending = app.state.update.recovery_prompt.as_mut().unwrap();
        if action == "both" {
            app.state.encrypt.recovery_prompt = Some(crate::state::RecoveryPrompt {
                phrase: String::new(),
                entropy: rpm_core::generate_recovery_entropy(),
                confirmed: false,
                queue_after_confirm: false,
                planned_output: None,
                share_threshold: 2,
                share_total: 3,
                share_status: None,
                share_status_error: false,
            });
        }
        if matches!(action, "dialog" | "both") {
            assert!(app.state.dismiss_modals());
            assert!(app.state.encrypt.recovery_prompt.is_none());
        } else {
            pending.prompt.confirmed = true;
            let mut job = update::take_confirmed(&mut app.state).unwrap();
            if action == "keyfile" {
                job.keyfile = Some(dir.path().join("missing"));
            }
            update::launch(&ctx, &mut app.state, &app.tx, &app.cancel, job);
            if action == "cancel" {
                app.request_cancel();
            }
            wait(&ctx, &mut app);
            if action == "kdf" {
                assert!(app.state.dismiss_modals());
            } else if matches!(action, "wrong" | "success") {
                approve_kdf(&ctx, &mut app);
            }
        }
        if action == "success" {
            assert!(!app.state.is_error && !app.state.status.contains(INVALID_WORDS));
            assert_ne!(fs::read(&vault).unwrap(), before);
        } else {
            assert_eq!(fs::read(&vault).unwrap(), before);
            assert!(
                app.state.status.ends_with(INVALID_WORDS),
                "{action}: {}",
                app.state.status
            );
            if matches!(action, "dialog" | "both" | "cancel" | "kdf") {
                assert!(app
                    .state
                    .status
                    .starts_with(app.state.strings().status_cancelled));
            } else {
                assert!(app.state.is_error);
            }
        }
    }
}

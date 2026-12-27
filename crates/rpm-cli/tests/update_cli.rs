use rpm_core::{Auth, EncryptOptions, KdfParams};
use std::{fs, io::Cursor, path::Path, sync::Arc};

fn create(v: &Path, stealth: bool) -> String {
    let root = v.parent().unwrap();
    let a = root.join("a");
    let log = root.join("old.log");
    fs::write(&a, "before").unwrap();
    fs::write(&log, "remove").unwrap();
    let key = rpm_core::generate_recovery_entropy();
    let phrase = rpm_core::entropy_to_mnemonic(&key).unwrap();
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        recovery_key: Some(key),
        stealth,
        ..Default::default()
    };
    rpm_storage::encrypt_sources_v5_with_threads_custom_stealth_kdf(
        &[a, log],
        v,
        b"pw",
        &opts,
        1,
        false,
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    phrase.to_string()
}

fn run(v: &Path, args: &[&str], input: &str, expected: i32) -> (String, String) {
    let mut stdin = Cursor::new(input);
    let (mut out, mut err) = (vec![], vec![]);
    let code = rpm_cli::run_cli_args(
        ["cli", "update", v.to_str().unwrap(), "--password-stdin"]
            .into_iter()
            .chain(args.iter().copied()),
        &mut stdin,
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    let stderr = String::from_utf8(err).unwrap();
    assert_eq!(code, expected, "{stderr}");
    if input == "unread" {
        assert_eq!(stdin.position(), 0);
    }
    (String::from_utf8(out).unwrap(), stderr)
}

fn read(v: &Path, password: &[u8], path: &str) -> Vec<u8> {
    rpm_storage::extract_entry_to_memory_v5_with_stealth_kdf(
        v,
        Auth::Password {
            password,
            keyfile_hash: None,
        },
        path,
        1024,
        &KdfParams::fast_test(),
        Arc::new(|_, _| {}),
        Arc::default(),
    )
    .unwrap()
    .to_vec()
}

#[test]
fn missing_vault_errors_include_the_input_name_before_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("none.vault");
    for command in ["rekey", "repair"] {
        let mut err = vec![];
        let code = rpm_cli::run_cli_args(
            ["cli", command, path.to_str().unwrap()],
            &mut Cursor::new(""),
            &mut std::io::sink(),
            &mut err,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(code, 1);
        assert!(String::from_utf8(err)
            .unwrap()
            .contains(path.to_str().unwrap()));
    }
    let (_, err) = run(&path, &["--remove", "a"], "unread", 1);
    assert_eq!(
        err.trim(),
        format!(
            "Error: invalid path or archive entry: vault file not found: {}",
            path.display()
        )
    );
}

#[test]
fn update_and_rekey_discover_the_target_of_a_numbered_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("real.vault");
    create(&vault, false);
    let link = dir.path().join("alias.vault.002");
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&vault, &link);
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&vault, &link);
    if let Err(err) = made {
        if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314) {
            return;
        }
        panic!("{err}");
    }
    let mut out = vec![];
    let status = rpm_cli::run_cli_args(
        [
            "cli",
            "update",
            link.to_str().unwrap(),
            "--remove",
            "old.log",
            "--json",
            "--password-stdin",
        ],
        &mut Cursor::new("pw\n"),
        &mut out,
        &mut std::io::sink(),
        Some(KdfParams::fast_test()),
    );
    assert_eq!(status, 0);
    let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
    // The resolved path can spell a short folder name such as RUNNER~1 in full.
    let reported = Path::new(json["output_path"].as_str().unwrap());
    assert!(!reported.is_symlink());
    assert_eq!(
        fs::canonicalize(reported).unwrap(),
        fs::canonicalize(&vault).unwrap()
    );
    let status = rpm_cli::run_cli_args(
        ["cli", "rekey", link.to_str().unwrap(), "--password-stdin"],
        &mut Cursor::new("pw\nNewKeyPass!123\n"),
        &mut std::io::sink(),
        &mut std::io::sink(),
        Some(KdfParams::fast_test()),
    );
    assert_eq!(status, 0);
    assert!(link.is_symlink());
    assert_eq!(read(&vault, b"NewKeyPass!123", "a"), b"before");
}

#[test]
fn add_replace_remove_filter_keep_and_wipe_json() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    let phrase = create(&v, false);
    let a = root.join("a");
    let folder = root.join("folder");
    fs::write(&a, "after").unwrap();
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("keep"), "kept").unwrap();
    fs::write(folder.join("skip.tmp"), "excluded").unwrap();
    let (out, _) = run(
        &v,
        &[
            "--add",
            a.to_str().unwrap(),
            folder.to_str().unwrap(),
            "--remove",
            "*.log",
            "--replace",
            "--exclude",
            "*.tmp",
            "--keep-recovery-stdin",
            "--wipe",
            "--json",
            "--threads",
            "1",
        ],
        &format!("pw\n{phrase}\n"),
        0,
    );
    let value: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(value["total_files"], 2);
    assert_eq!(value["replaced_files"], 1);
    assert_eq!(value["added_files"], 1);
    assert_eq!(value["removed_files"], 1);
    assert_eq!(value["recovery_rotated"], false);
    assert!(!out.contains(&phrase));
    assert_eq!(read(&v, b"pw", "a"), b"after");
    assert_eq!(read(&v, b"pw", "folder/keep"), b"kept");
    assert!(folder.join("skip.tmp").exists());
    assert!(!folder.join("keep").exists() && !a.exists());
    assert!(root.join("old.log").exists());
    let auth = Auth::RecoveryKey(&rpm_core::mnemonic_to_entropy(&phrase).unwrap());
    rpm_core::unlock_seekable(&mut rpm_storage::open_vault_reader(&v).unwrap(), auth).unwrap();
}

#[test]
fn reject_before_credentials_and_exit_codes() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("a.vault");
    run(&v, &["--remove", "a"], "unread", 1);
    create(&v, false);
    let name = v.to_str().unwrap();
    let bytes = fs::read(&v).unwrap();
    run(&v, &[], "unread", 1);
    for args in [
        vec!["--recovery-out", name, "--force"],
        vec!["-o", name, "--force"],
        vec!["--recovery-sheet", name],
    ] {
        run(&v, &[&["--remove", "a"][..], &args].concat(), "unread", 1);
    }
    for args in [
        vec!["--keep-recovery", "--keep-recovery-stdin"],
        vec!["--keep-recovery", "--recovery-out", "out"],
        vec!["--recovery-stdin", "--keyfile", "key"],
        vec!["--recovery", "--keep-recovery-stdin"],
        vec!["--recovery-stdin", "--recovery-sheet", "out"],
        vec!["--password", "bad"],
        vec!["--threads", "65"],
    ] {
        run(&v, &args, "unread", 2);
    }
    run(&v, &["--remove", "a"], "wrong\n", 2);
    assert_eq!(bytes, fs::read(&v).unwrap());
}

#[test]
fn recovery_sheet_and_shares_then_unlock_with_new_password() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("a.vault");
    let old = create(&v, false);
    let sheet = d.path().join("sheet.html");
    let txt = d.path().join("words");
    let (shares, _) = run(
        &v,
        &[
            "--remove",
            "old.log",
            "--recovery-sheet",
            sheet.to_str().unwrap(),
            "--recovery-out",
            txt.to_str().unwrap(),
            "--recovery-shares",
            "2/3",
        ],
        "pw\n",
        0,
    );
    assert_eq!(shares.lines().count(), 3);
    let phrase = fs::read_to_string(&txt).unwrap();
    assert_ne!(phrase.trim(), old);
    assert!(fs::read_to_string(sheet)
        .unwrap()
        .contains(phrase.split_whitespace().next().unwrap()));
    let log = d.path().join("old.log");
    let args = ["--add", log.to_str().unwrap(), "--recovery-stdin"];
    run(&v, &args, &format!("123\n{shares}"), 1);
    run(
        &v,
        &[&args[..], &["--allow-weak-password"]].concat(),
        &format!("123\n{shares}"),
        0,
    );
    assert_eq!(read(&v, b"123", "a"), b"before");
    let auth = Auth::RecoveryKey(&rpm_core::mnemonic_to_entropy(&phrase).unwrap());
    rpm_core::unlock_seekable(&mut rpm_storage::open_vault_reader(&v).unwrap(), auth).unwrap();
}

#[test]
fn stealth_requires_output_and_refuses_overwrite_even_with_force() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("opaque");
    let out = d.path().join("new");
    create(&v, true);
    let bytes = fs::read(&v).unwrap();
    run(&v, &["--remove", "a"], "pw\n", 1);
    let args = ["--remove", "a", "-o", out.to_str().unwrap(), "--force"];
    run(&v, &args, "pw\n", 0);
    assert_eq!(read(&out, b"pw", "old.log"), b"remove");
    let after = fs::read(&out).unwrap();
    run(&v, &args, "pw\n", 1);
    assert_eq!(fs::read(out).unwrap(), after);
    assert_eq!(fs::read(v).unwrap(), bytes);
}

#[test]
fn recovery_keyfile_choice_is_explicit_and_applies_to_wipe_and_password_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("v.vault");
    let key = dir.path().join("key");
    let add = dir.path().join("extra");
    fs::write(&key, "key bytes").unwrap();
    fs::write(&add, "packed").unwrap();
    let input = format!("new\n{}\n", create(&vault, false));
    let recovery = ["--recovery-stdin", "--allow-weak-password"];
    let new = ["--new-keyfile", key.to_str().unwrap()];
    run(&vault, &new, "unread", 2);
    run(&vault, &["--clear-keyfile"], "unread", 2);
    run(
        &vault,
        &[&recovery[..], &new, &["--clear-keyfile"]].concat(),
        "unread",
        2,
    );
    run(
        &vault,
        &[
            &recovery[..],
            &new,
            &["--add", add.to_str().unwrap(), "--wipe"],
        ]
        .concat(),
        &input,
        0,
    );
    assert!(!add.exists());
    let hash = rpm_core::hash_keyfile_reader(&mut fs::File::open(&key).unwrap()).unwrap();
    for keyfile_hash in [None, Some(&hash)] {
        let auth = Auth::Password {
            password: b"new",
            keyfile_hash,
        };
        let result =
            rpm_core::unlock_seekable(&mut rpm_storage::open_vault_reader(&vault).unwrap(), auth);
        assert_eq!(result.is_ok(), keyfile_hash.is_some());
    }
    let before = fs::read(&vault).unwrap();
    let remove = [&recovery[..], &["--remove", "old.log"]].concat();
    let (_, err) = run(&vault, &remove, &input, 1);
    assert!(err.contains("--new-keyfile") && err.contains("--clear-keyfile"));
    assert!(before == fs::read(&vault).unwrap());
    run(
        &vault,
        &[&remove[..], &["--clear-keyfile"]].concat(),
        &input,
        0,
    );
    assert_eq!(read(&vault, b"new", "extra"), b"packed");
    run(
        &vault,
        &[&recovery[..], &["--clear-keyfile", "--remove", "extra"]].concat(),
        &input,
        0,
    );
    assert_eq!(read(&vault, b"new", "a"), b"before");
}

#[test]
fn recovery_keyfile_binding_is_reflected_in_later_recovery_documents() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("v.vault");
    let key = dir.path().join("key");
    fs::write(&key, "key bytes").unwrap();
    let input = format!("new\n{}\n", create(&vault, false));
    let key = key.to_str().unwrap();
    run(
        &vault,
        &[
            "--recovery-stdin",
            "--allow-weak-password",
            "--new-keyfile",
            key,
            "--remove",
            "old.log",
        ],
        &input,
        0,
    );
    let sheet = dir.path().join("sheet.html");
    let cards = dir.path().join("cards");
    let log = dir.path().join("old.log");
    run(
        &vault,
        &[
            "--keyfile",
            key,
            "--add",
            log.to_str().unwrap(),
            "--recovery-sheet",
            sheet.to_str().unwrap(),
            "--recovery-shares",
            "2/3",
            "--recovery-shares-sheets-dir",
            cards.to_str().unwrap(),
        ],
        "new\n",
        0,
    );
    let bound = "Bound for password unlock";
    assert!(fs::read_to_string(sheet).unwrap().contains(bound));
    let cards = fs::read_dir(cards)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(cards.len(), 3);
    for card in cards {
        assert!(fs::read_to_string(card.path()).unwrap().contains(bound));
    }
}

#[test]
fn recovery_keyfile_paths_are_protected_and_rechecked_before_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("v.vault");
    let input = format!("new\n{}\n", create(&vault, false));
    let folder = dir.path().join("folder");
    fs::create_dir(&folder).unwrap();
    let key = folder.join("key");
    fs::write(&key, "key bytes").unwrap();
    let name = key.to_str().unwrap();
    let args = ["--recovery-stdin", "--new-keyfile"];
    for extra in [
        vec![vault.to_str().unwrap(), "--remove", "a"],
        vec![name, "--remove", "a", "-o", name, "--force"],
        vec![name, "--add", folder.to_str().unwrap(), "--wipe"],
    ] {
        run(&vault, &[&args[..], &extra].concat(), "unread", 1);
    }
    let add = dir.path().join("extra");
    fs::write(&add, "original").unwrap();
    let mut err = Vec::new();
    let code = rpm_cli::run_cli_args_with_pre_wipe_hook(
        [
            "cli",
            "update",
            vault.to_str().unwrap(),
            "--password-stdin",
            "--allow-weak-password",
            "--recovery-stdin",
            "--new-keyfile",
            name,
            "--wipe",
            "--add",
            add.to_str().unwrap(),
        ],
        &mut Cursor::new(input),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
        false,
        Some(|| fs::write(&key, "changed").unwrap()),
    );
    assert_eq!(code, 1);
    assert!(std::str::from_utf8(&err)
        .unwrap()
        .contains("keyfile changed"));
    assert_eq!(fs::read(add).unwrap(), b"original");
}

#[test]
fn json_recovery_write_failure_sends_words_only_to_stderr() {
    let dir = tempfile::tempdir().unwrap();
    let vault = dir.path().join("v.vault");
    let words = dir.path().join("words");
    create(&vault, false);
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = rpm_cli::run_cli_args_with_hooks(
        [
            "cli",
            "update",
            vault.to_str().unwrap(),
            "--password-stdin",
            "--remove",
            "old.log",
            "--json",
            "--recovery-out",
            words.to_str().unwrap(),
        ],
        &mut Cursor::new("pw\n"),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
        false,
        Some(|| fs::write(&words, "occupied").unwrap()),
        None::<fn()>,
    );
    assert_eq!(code, 1);
    assert!(out.is_empty());
    assert_eq!(fs::read(words).unwrap(), b"occupied");
    let key = std::str::from_utf8(&err)
        .unwrap()
        .lines()
        .find_map(|l| rpm_core::mnemonic_to_entropy(l).ok())
        .unwrap();
    rpm_core::unlock_seekable(
        &mut rpm_storage::open_vault_reader(&vault).unwrap(),
        Auth::RecoveryKey(&key),
    )
    .unwrap();
}

#[cfg(windows)]
#[test]
fn locked_source_fails_wipe_but_keeps_summary_and_recovery() {
    use std::os::windows::fs::OpenOptionsExt;
    for command in ["encrypt", "update"] {
        let dir = tempfile::tempdir().unwrap();
        let vault = dir.path().join("extra.vault");
        let source = dir.path().join("extra");
        fs::write(&source, "original").unwrap();
        let mut args = vec![
            "cli",
            command,
            "--wipe",
            "--password-stdin",
            "--allow-weak-password",
        ];
        if command == "update" {
            create(&vault, false);
            args.extend(["--json", vault.to_str().unwrap(), "--add"]);
        }
        args.push(source.to_str().unwrap());
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let mut lock = None;
        let code = rpm_cli::run_cli_args_with_pre_wipe_hook(
            args,
            &mut Cursor::new("pw\n"),
            &mut out,
            &mut err,
            Some(KdfParams::fast_test()),
            false,
            Some(|| {
                lock = Some(
                    fs::OpenOptions::new()
                        .read(true)
                        .share_mode(3)
                        .open(&source)
                        .unwrap(),
                )
            }),
        );
        drop(lock);
        assert_eq!(code, 1);
        assert_eq!(fs::read(source).unwrap(), b"original");
        let stdout = std::str::from_utf8(&out).unwrap();
        let stderr = std::str::from_utf8(&err).unwrap();
        let words = if command == "update" {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&out).unwrap()["added_files"],
                1
            );
            assert!(stderr.contains("Vault updated"));
            stderr
        } else {
            assert!(stdout.contains("Encrypted:"));
            assert!(stderr.contains("Vault created"));
            stdout
        };
        assert!(stderr.contains("Warning wiping"));
        let key = words
            .lines()
            .find_map(|l| rpm_core::mnemonic_to_entropy(l).ok())
            .unwrap();
        rpm_core::unlock_seekable(
            &mut rpm_storage::open_vault_reader(&vault).unwrap(),
            Auth::RecoveryKey(&key),
        )
        .unwrap();
    }
}

#[test]
fn recovery_write_race_and_failed_readback_never_wipe() {
    for conflict in [true, false] {
        let d = tempfile::tempdir().unwrap();
        let v = d.path().join("a.vault");
        let add = d.path().join("new");
        let sheet = d.path().join("sheet.html");
        create(&v, false);
        fs::write(&add, "preserve").unwrap();
        let mut stdout = vec![];
        let mut stderr = vec![];
        let code = rpm_cli::run_cli_args_with_hooks(
            [
                "cli",
                "update",
                v.to_str().unwrap(),
                "--add",
                add.to_str().unwrap(),
                "--wipe",
                "--password-stdin",
                "--recovery-sheet",
                sheet.to_str().unwrap(),
            ],
            &mut Cursor::new("pw\n"),
            &mut stdout,
            &mut stderr,
            Some(KdfParams::fast_test()),
            false,
            Some(|| {
                if conflict {
                    fs::write(&sheet, "occupied").unwrap()
                }
            }),
            Some(|| {
                if !conflict {
                    let mut b = fs::read(&v).unwrap();
                    *b.last_mut().unwrap() ^= 1;
                    fs::write(&v, b).unwrap()
                }
            }),
        );
        assert_ne!(code, 0);
        assert_eq!(fs::read(&add).unwrap(), b"preserve");
        if conflict {
            assert_eq!(fs::read(&sheet).unwrap(), b"occupied");
            let out = String::from_utf8(stdout).unwrap();
            let phrase = out
                .lines()
                .find(|l| l.split_whitespace().count() == 24)
                .unwrap();
            let key = rpm_core::mnemonic_to_entropy(phrase).unwrap();
            rpm_core::unlock_seekable(
                &mut rpm_storage::open_vault_reader(&v).unwrap(),
                Auth::RecoveryKey(&key),
            )
            .unwrap();
        } else {
            assert!(String::from_utf8(stderr)
                .unwrap()
                .contains("verification failed"));
        }
    }
}

#[test]
fn exclude_options_never_apply_to_removals() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("a.vault");
    create(&v, false);
    for extra in [
        &["--exclude", "audit.log"][..],
        &["--exclude-dev-junk"],
        &["--no-rpmignore"],
    ] {
        let (_, err) = run(
            &v,
            &[&["--remove", "*.log"][..], extra].concat(),
            "unread",
            2,
        );
        assert!(err.contains("--add"));
    }
}

#[test]
fn sync_requires_consent_before_reading_any_secret() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    create(&v, false);
    for secret in [
        "--password-stdin",
        "--recovery-stdin",
        "--keep-recovery-stdin",
    ] {
        let mut input = Cursor::new("unread");
        let mut err = Vec::new();
        let code = rpm_cli::run_cli_args(
            ["cli", "update", v.to_str().unwrap(), "--sync", ".", secret],
            &mut input,
            &mut vec![],
            &mut err,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(code, 1);
        assert_eq!(input.position(), 0);
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("--sync with secrets from stdin needs --yes or --dry-run"));
    }
    for args in [
        &["--sync", ".", "--add", "x"][..],
        &["--sync", ".", "--remove", "x"],
        &["--vault-folder", "x"],
        &["--yes"],
        &["--dry-run"],
        &["--sync", ".", "--dry-run", "--yes"],
    ] {
        run(&v, args, "unread", 2);
    }
}

#[test]
fn sync_dry_run_real_and_noop_have_consistent_reports() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let words = create(&v, false);
    let before = fs::read(&v).unwrap();
    let dir = d.path().join("local");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("a"), "changed").unwrap();
    fs::write(dir.join("b"), "new").unwrap();
    fs::write(dir.join("ignore"), "ignore").unwrap();
    let output = d.path().join("missing/out");
    let recovery = d.path().join("missing/words");
    let args = [
        "--sync",
        dir.to_str().unwrap(),
        "--vault-folder",
        ".",
        "--exclude",
        "ignore",
        "--no-rpmignore",
        "--exclude-dev-junk",
    ];
    let call = |extra: &[&str]| run(&v, &[&args[..], extra].concat(), "pw\n", 0);
    let (text, _) = call(&[
        "--dry-run",
        "--output",
        output.to_str().unwrap(),
        "--recovery-out",
        v.to_str().unwrap(),
    ]);
    assert!(text.contains("+ b\n~ a\n- old.log\n1 to add, 1 to replace, 1 to remove, 0 unchanged, 0 kept (excluded or skipped here)\nDry run, vault not changed."),"{text}");
    let (json, err) = call(&[
        "--dry-run",
        "--json",
        "--recovery-out",
        recovery.to_str().unwrap(),
    ]);
    let mut preview: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        preview,
        serde_json::json!({"dry_run":true,"vault_folder":".","added":["b"],"changed":["a"],"removed":["old.log"],"unchanged":0,"kept":0,"skipped":0})
    );
    assert!(!err.contains("to add"));
    assert_eq!(fs::read(&v).unwrap(), before);
    assert!(!output.parent().unwrap().exists());
    let (json, err) = call(&["--yes", "--json"]);
    assert!(
        !err.contains("to add") && err.contains("24 words") && !err.contains(&words),
        "{err}"
    );
    let result: serde_json::Value = serde_json::from_str(&json).unwrap();
    preview.as_object_mut().unwrap().remove("dry_run");
    assert_eq!(result["sync"], preview);
    assert_eq!(result["written"], true);
    assert_eq!(read(&v, b"pw", "a"), b"changed");
    assert_eq!(read(&v, b"pw", "b"), b"new");
    let after = fs::read(&v).unwrap();
    let (text, _) = call(&[
        "--yes",
        "-o",
        output.to_str().unwrap(),
        "--recovery-out",
        recovery.to_str().unwrap(),
    ]);
    assert!(text.contains(&format!("Already up to date: {}", v.display())));
    let (json, err) = call(&["--yes", "--json"]);
    let r: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(r["written"], false);
    assert_eq!(r["sync"]["unchanged"], 2);
    assert_eq!(r["vault_id"], result["vault_id"]);
    assert!(!err.contains("24 words"));
    assert_eq!(after, fs::read(&v).unwrap());
    assert!(!output.parent().unwrap().exists());
}

#[test]
fn stealth_sync_preview_and_explicit_output() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("opaque");
    create(&v, true);
    let original = fs::read(&v).unwrap();
    let folder = d.path().join("local");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("new"), "data").unwrap();
    let out = d.path().join("second");
    let args = ["--sync", folder.to_str().unwrap(), "--vault-folder", "."];
    let (plan, note) = run(&v, &[&args[..], &["--dry-run"]].concat(), "pw\n", 0);
    assert!(plan.contains("+ new"));
    assert!(note.contains("--output"), "{note}");
    run(&v, &[&args[..], &["--yes"]].concat(), "pw\n", 1);
    run(
        &v,
        &[&args[..], &["--yes", "-o", out.to_str().unwrap()]].concat(),
        "pw\n",
        0,
    );
    assert_eq!(read(&out, b"pw", "new"), b"data");
    assert_eq!(original, fs::read(&v).unwrap());
}

#[test]
fn sync_stdout_pipes_directly_to_share_combine() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    create(&v, false);
    let folder = d.path().join("local");
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("new"), "data").unwrap();
    let (shares, report) = run(
        &v,
        &[
            "--sync",
            folder.to_str().unwrap(),
            "--vault-folder",
            ".",
            "--yes",
            "--recovery-shares",
            "2/3",
        ],
        "pw\n",
        0,
    );
    assert_eq!(shares.lines().count(), 3);
    assert!(
        report.contains("+ new") && report.contains("- old.log"),
        "{report}"
    );
    let (mut out, mut err) = (vec![], vec![]);
    let code = rpm_cli::run_cli_args(
        ["cli", "recovery-shares", "combine", "--shares-stdin"],
        &mut Cursor::new(shares),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
    assert_eq!(
        String::from_utf8(out).unwrap().split_whitespace().count(),
        24
    );
}

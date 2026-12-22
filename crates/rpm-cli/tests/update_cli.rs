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
    assert_eq!(json["output_path"], vault.to_str().unwrap());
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

use rpm_cli::{run_cli_args, run_cli_args_with_pre_wipe_hook};
use rpm_core::{header::read_header_and_meta, EncryptOptions, KdfParams};
use std::{fs, io::Cursor, path::Path, sync::Arc};
fn fixture(root: &Path) -> std::path::PathBuf {
    let source = root.join("data");
    fs::write(&source, b"original").unwrap();
    let vault = root.join("data.vault");
    rpm_storage::encrypt_sources_v5(
        &[source],
        &vault,
        b"old",
        &EncryptOptions {
            kdf: KdfParams::fast_test(),
            recovery_key: Some(rpm_core::SecretKey::new([42; 32])),
            ..Default::default()
        },
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    vault
}
fn rotate(vault: &Path, key: Option<&Path>) -> i32 {
    let mut args = vec![
        "rpm",
        "rekey",
        vault.to_str().unwrap(),
        "--allow-weak-password",
        "--password-stdin",
    ];
    if let Some(k) = key {
        args.extend(["--new-keyfile", k.to_str().unwrap()]);
    }
    run_cli_args(
        args,
        &mut Cursor::new(b"old\nnew\n"),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
    )
}
#[test]
fn reject_self_key() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = fixture(tmp.path());
    let before = fs::read(&vault).unwrap();
    let alias = tmp.path().join("alias.key");
    fs::hard_link(&vault, &alias).unwrap();
    for key in [&vault, &alias, &tmp.path().join("./data.vault")] {
        assert_ne!(rotate(&vault, Some(key)), 0);
        assert_eq!(fs::read(&vault).unwrap(), before);
    }
    let link = tmp.path().join("alias.link");
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&vault, &link);
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&vault, &link);
    if linked.is_ok() {
        assert_ne!(rotate(&vault, Some(&link)), 0)
    }
    #[cfg(windows)]
    assert_ne!(rotate(&vault, Some(&tmp.path().join("DATA.VAULT"))), 0);
    rpm_core::inspect_header_seekable(
        &mut fs::File::open(&vault).unwrap(),
        rpm_core::Auth::Password {
            password: b"old",
            keyfile_hash: None,
        },
    )
    .unwrap();
    let part = tmp.path().join("data.vault.001");
    fs::rename(&vault, &part).unwrap();
    let second = tmp.path().join("data.vault.002");
    fs::write(&part, &before[..512]).unwrap();
    fs::write(&second, &before[512..]).unwrap();
    assert_ne!(rotate(&part, Some(&second)), 0);
    assert_eq!(fs::read(&second).unwrap(), before[512..]);
}
#[test]
fn upgrade_legacy_rekey() {
    let tmp = tempfile::tempdir().unwrap();
    let vault = fixture(tmp.path());
    let key = tmp.path().join("other");
    fs::write(&key, [12; 64]).unwrap();
    assert_eq!(rotate(&vault, Some(&key)), 0);
    let mut file = fs::File::open(&vault).unwrap();
    let (h, _, _) = read_header_and_meta(&mut file).unwrap();
    h.kdf_params().validate_for_encrypt().unwrap();
    rpm_core::inspect_header_seekable(
        &mut file,
        rpm_core::Auth::RecoveryKey(&rpm_core::SecretKey::new([42; 32])),
    )
    .unwrap();
}
#[test]
fn wipe_rechecks_both_keys() {
    for change in ["outer", "hidden", "missing", "unreadable", "none"] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        for name in ["outer", "hidden", "a", "b"] {
            fs::write(root.join(name), [45; 64]).unwrap();
        }
        let args = [
            "rpm",
            "encrypt",
            "a",
            "--hidden",
            "b",
            "--keyfile",
            "outer",
            "--hidden-keyfile",
            "hidden",
            "--wipe",
            "--container-mb",
            "1",
            "-o",
            ".",
            "--allow-weak-password",
            "--password-stdin",
        ]
        .map(|s| {
            if matches!(s, "." | "a" | "b" | "outer" | "hidden") {
                root.join(s).to_str().unwrap().to_owned()
            } else {
                s.to_owned()
            }
        });
        let mut out = Vec::new();
        let code = run_cli_args_with_pre_wipe_hook(
            args,
            &mut Cursor::new(b"foo\nbar\n"),
            &mut out,
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
            false,
            Some(|| match change {
                "none" => (),
                "missing" => fs::remove_file(root.join("hidden")).unwrap(),
                "unreadable" => {
                    fs::remove_file(root.join("outer")).unwrap();
                    fs::create_dir(root.join("outer")).unwrap();
                }
                key => fs::write(root.join(key), [46; 64]).unwrap(),
            }),
        );
        assert_eq!(code == 0, change == "none", "{change}");
        for src in ["a", "b"] {
            if change == "none" {
                assert!(!root.join(src).exists())
            } else {
                assert_eq!(fs::read(root.join(src)).unwrap(), [45; 64]);
            }
        }
        assert!(String::from_utf8(out).unwrap().contains("24 words"));
    }
}

#[test]
fn oversized_wipe_never_publishes_or_removes_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = root.join("documents");
    let mut nested = dir.clone();
    for _ in 0..16 {
        nested.push("ö".repeat(100));
    }
    fs::create_dir_all(&nested).unwrap();
    for n in 0..335 {
        fs::write(nested.join(format!("{n}.txt")), b"").unwrap();
    }
    let prior = root.join("documents.vault");
    fs::write(&prior, b"prior").unwrap();
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm",
            "encrypt",
            dir.to_str().unwrap(),
            "-o",
            root.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
            "--allow-weak-password",
        ],
        &mut Cursor::new(b"pw\n"),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(code, 0);
    let msg = String::from_utf8(err).unwrap();
    assert!(msg.contains("1 MiB"), "{msg}");
    assert_eq!(fs::read(prior).unwrap(), b"prior");
    assert_eq!(fs::read_dir(nested).unwrap().count(), 335);
    assert_eq!(fs::read_dir(root).unwrap().count(), 2);
}

fn rekey(vault: &Path, args: &[&str], input: &str, expected: i32) -> (String, String) {
    let (mut out, mut err) = (vec![], vec![]);
    let mut stdin = Cursor::new(input);
    let code = run_cli_args(
        [
            "cli",
            "rekey",
            vault.to_str().unwrap(),
            "--password-stdin",
            "--allow-weak-password",
        ]
        .into_iter()
        .chain(args.iter().copied()),
        &mut stdin,
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, expected, "{err}");
    if input == "unread" {
        assert_eq!(stdin.position(), 0);
    }
    (String::from_utf8(out).unwrap(), err)
}

#[test]
fn full_rekey_add_change_and_clear_keyfile_with_fresh_words() {
    let d = tempfile::tempdir().unwrap();
    let vault = fixture(d.path());
    let a = d.path().join("a");
    let b = d.path().join("b");
    fs::write(&a, [1; 64]).unwrap();
    fs::write(&b, [2; 64]).unwrap();
    let words = d.path().join("new.words");
    let check = |password: &[u8], key: Option<&Path>| {
        let hash =
            key.map(|p| rpm_core::hash_keyfile_reader(&mut fs::File::open(p).unwrap()).unwrap());
        rpm_core::inspect_header_seekable(
            &mut fs::File::open(&vault).unwrap(),
            rpm_core::Auth::Password {
                password,
                keyfile_hash: hash.as_ref(),
            },
        )
    };
    let (out, err) = rekey(
        &vault,
        &[
            "--full",
            "--new-keyfile",
            a.to_str().unwrap(),
            "--json",
            "--recovery-out",
            words.to_str().unwrap(),
        ],
        "old\nnext\n",
        0,
    );
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["written"], true);
    assert_eq!(json["recovery_rotated"], true);
    assert!(json.get("sync").is_none());
    assert!(check(b"next", Some(&a)).unwrap().has_keyfile);
    assert!(check(b"next", None).is_err());
    let key = rpm_core::mnemonic_to_entropy(fs::read_to_string(words).unwrap().trim()).unwrap();
    assert!(!err.contains("24 words"));
    let opens = |key: &rpm_core::SecretKey| {
        rpm_core::inspect_header_seekable(
            &mut fs::File::open(&vault).unwrap(),
            rpm_core::Auth::RecoveryKey(key),
        )
        .is_ok()
    };
    assert!(!opens(&rpm_core::SecretKey::new([42; 32])));
    assert!(opens(&key));
    let (out, _) = rekey(
        &vault,
        &[
            "--full",
            "--keyfile",
            a.to_str().unwrap(),
            "--new-keyfile",
            b.to_str().unwrap(),
        ],
        "next\nsecond\n",
        0,
    );
    assert!(
        out.contains("Re-encrypted with a new key: ")
            && out.contains("Fresh recovery key issued.")
            && out.contains("24 words")
    );
    assert!(!opens(&key));
    assert!(check(b"second", Some(&a)).is_err());
    assert!(check(b"next", Some(&b)).is_err());
    assert!(check(b"second", Some(&b)).is_ok());
    rekey(
        &vault,
        &[
            "--full",
            "--keyfile",
            b.to_str().unwrap(),
            "--clear-keyfile",
        ],
        "second\nlast\n",
        0,
    );
    assert!(!check(b"last", None).unwrap().has_keyfile);
    assert!(check(b"last", Some(&b)).is_err());
}

#[test]
fn rekey_flags_require_full_and_plain_recommends_it() {
    let d = tempfile::tempdir().unwrap();
    let vault = fixture(d.path());
    for args in [
        &["-o", "out"][..],
        &["--force"],
        &["--recovery-out", "words"],
        &["--recovery-sheet", "sheet"],
        &["--recovery-shares", "2/3"],
        &["--recovery-sheet-lang", "tr"],
        &["--json"],
        &["--threads", "1"],
        &["--progress", "never"],
    ] {
        assert!(rekey(&vault, args, "unread", 2).1.contains("--full"));
    }
    rekey(&vault, &["--full", "--split-mb", "1"], "unread", 2);
    let (_, err) = rekey(&vault, &[], "old\nnew\n", 0);
    assert!(err.contains("rekey --full") && err.contains("old password or words"));
}

#[test]
fn rekey_stealth_output_and_rs_share_export() {
    let mut hints = Vec::new();
    for stealth in [true, false] {
        let d = tempfile::tempdir().unwrap();
        let v = d.path().join("vault");
        let data = d.path().join("data");
        fs::write(&data, "test").unwrap();
        let enc = EncryptOptions {
            stealth,
            reed_solomon: !stealth,
            kdf: KdfParams::fast_test(),
            ..Default::default()
        };
        rpm_storage::encrypt_sources_v5_with_threads_custom_stealth_kdf(
            &[data],
            &v,
            b"old",
            &enc,
            1,
            false,
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        let original = fs::read(&v).unwrap();
        let (_, err) = rekey(&v, &[], "old\nnew\n", 1);
        hints.push(
            err.lines()
                .find(|l| l.contains("rekey --full"))
                .unwrap()
                .to_owned(),
        );
        let output = d.path().join("other");
        let mut args = vec!["--full", "-o", output.to_str().unwrap()];
        let cards = d.path().join("cards");
        let texts = d.path().join("texts");
        let sheet = d.path().join("sheet.html");
        if stealth {
            rekey(&v, &["--full"], "old\nnew\n", 1);
        } else {
            args.extend([
                "--recovery-shares",
                "2/3",
                "--recovery-shares-dir",
                texts.to_str().unwrap(),
                "--recovery-shares-sheets-dir",
                cards.to_str().unwrap(),
                "--recovery-sheet",
                sheet.to_str().unwrap(),
                "--recovery-sheet-lang",
                "tr",
                "--split-mb",
                "1",
            ]);
        }
        let (out, _) = rekey(&v, &args, "old\nnew\n", 0);
        assert_eq!(fs::read(&v).unwrap(), original);
        assert_eq!(out.contains("Fresh recovery key issued"), !stealth);
        let target = if stealth {
            output
        } else {
            assert_eq!(fs::read_dir(texts).unwrap().count(), 3);
            assert_eq!(fs::read_dir(cards).unwrap().count(), 3);
            assert!(sheet.is_file());
            rpm_storage::split_part_path(&output, 1)
        };
        let auth = rpm_core::Auth::Password {
            password: b"new",
            keyfile_hash: None,
        };
        let meta = rpm_core::inspect_header_seekable_with_kdf(
            &mut rpm_storage::open_vault_reader(&target).unwrap(),
            auth,
            &enc.kdf,
        )
        .unwrap();
        assert_eq!(
            (meta.is_stealth, meta.has_reed_solomon, meta.has_recovery),
            (stealth, !stealth, !stealth)
        );
        let bytes = rpm_storage::extract_entry_to_memory_v5_with_stealth_kdf(
            &target,
            auth,
            "data",
            100,
            &enc.kdf,
            Arc::new(|_, _| {}),
            Arc::default(),
        )
        .unwrap();
        assert_eq!(&bytes[..], b"test");
    }
    assert_eq!(hints[0], hints[1]);
}

#[test]
fn full_rekey_recovery_publication_failure_preserves_the_new_words() {
    let d = tempfile::tempdir().unwrap();
    let v = fixture(d.path());
    let words = d.path().join("words");
    let (mut out, mut err) = (vec![], vec![]);
    let code = rpm_cli::run_cli_args_with_hooks(
        [
            "cli",
            "rekey",
            v.to_str().unwrap(),
            "--full",
            "--password-stdin",
            "--allow-weak-password",
            "--json",
            "--recovery-out",
            words.to_str().unwrap(),
        ],
        &mut Cursor::new("old\nnext\n"),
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
        .find_map(|s| rpm_core::mnemonic_to_entropy(s).ok())
        .unwrap();
    rpm_core::inspect_header_seekable(
        &mut fs::File::open(&v).unwrap(),
        rpm_core::Auth::RecoveryKey(&key),
    )
    .unwrap();
}

#[test]
fn full_rekey_allows_an_empty_folder() {
    let d = tempfile::tempdir().unwrap();
    let vault = d.path().join("empty.vault");
    let folder = d.path().join("docs");
    fs::create_dir(&folder).unwrap();
    rpm_storage::encrypt_sources_v5(
        &[folder],
        &vault,
        b"old",
        &EncryptOptions {
            kdf: KdfParams::fast_test(),
            ..Default::default()
        },
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    let (out, _) = rekey(&vault, &["--full", "--json"], "old\nnext\n", 0);
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["written"], true);
    assert_eq!(json["total_files"], 0);
}

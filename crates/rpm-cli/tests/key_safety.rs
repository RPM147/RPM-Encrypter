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

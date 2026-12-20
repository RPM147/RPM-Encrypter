use rpm_core::{EncryptOptions, KdfParams};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
    sync::Arc,
};

fn run(dir: &Path, args: &[&str], code: i32) -> (String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rpm-encrypter-cli"))
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if args.contains(&"--password-stdin") {
        child.stdin.take().unwrap().write_all(b"pw\n").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.code(), Some(code), "{args:?} {err}");
    (String::from_utf8(out.stdout).unwrap(), err)
}
fn make(dir: &Path, rs: bool) {
    let source = dir.join("photos");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("a"), b"data").unwrap();
    rpm_storage::encrypt_sources_v5(
        &[source],
        &dir.join("a.vault"),
        b"pw",
        &EncryptOptions {
            reed_solomon: rs,
            kdf: KdfParams::fast_test(),
            ..Default::default()
        },
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
}
fn json(s: String) -> serde_json::Value {
    serde_json::from_str(&s).unwrap()
}
#[test]
fn audit_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    make(d, true);
    let p = d.join("a.vault");
    let clean = fs::read(&p).unwrap();
    let (text, progress) = run(
        d,
        &["audit", ".", "--progress", "always", "--threads", "2"],
        0,
    );
    assert!(text.contains("HealthyReedSolomon") && text.contains("AEAD tags not verified"));
    assert!(progress.contains("100%"));
    let mut bad = clean.clone();
    for b in &mut bad[..512] {
        *b ^= 0xff;
    }
    fs::write(&p, &bad).unwrap();
    assert_eq!(
        json(run(d, &["audit", ".", "--json"], 1).0)["degraded_count"],
        1
    );
    assert_eq!(fs::read(&p).unwrap(), bad);
    assert_eq!(
        json(run(d, &["audit", ".", "--auto-repair", "--json"], 0).0)["repaired_count"],
        1
    );
    assert_eq!(fs::read(&p).unwrap(), clean);
    assert_eq!(
        json(run(d, &["audit", ".", "--all-files", "--json"], 0).0)["opaque_count"],
        1
    );
    for (name, status) in [
        ("broken.vault", "Corrupt"),
        ("lost.vault.002", "MissingSplitPart"),
        (
            ".rpm_split_journal_deadbeef.json",
            "InterruptedSplitJournal",
        ),
    ] {
        let path = d.join("photos").join(name);
        fs::write(&path, b"RPMV").unwrap();
        assert!(run(d, &["audit", "."], 1).0.contains(status));
        run(d, &["audit", ".", "--no-recursive"], 0);
        fs::remove_file(path).unwrap();
    }
}
#[test]
fn diff_folder_both_directions() {
    let tmp = tempfile::tempdir().unwrap();
    let d = tmp.path();
    make(d, false);
    let renamed = d.join("backup");
    fs::rename(d.join("photos"), &renamed).unwrap();
    fs::File::options()
        .write(true)
        .open(renamed.join("a"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1000))
        .unwrap();
    fs::write(renamed.join("extra"), b"x").unwrap();
    let compare =
        |a, b, flag| json(run(d, &["diff", a, b, "--password-stdin", "--json", flag], 0).0);
    let normal = compare("a.vault", "backup", "--threads=1");
    assert_eq!(normal["changed"][0]["before"]["path"], "a");
    let fwd = compare("a.vault", "backup", "--ignore-mtime");
    let rev = compare("backup", "a.vault", "--ignore-mtime");
    assert_eq!(fwd.as_object().unwrap().len(), 4);
    assert_eq!(fwd["added"][0]["path"], "extra");
    assert_eq!(fwd["unchanged"][0]["path"], "a");
    assert_eq!(fwd["added"], rev["removed"]);
    assert_eq!(fwd["removed"], rev["added"]);
    assert!(run(
        d,
        &[
            "diff",
            "a.vault",
            "backup",
            "--password-stdin",
            "--ignore-mtime"
        ],
        0
    )
    .0
    .contains("path, size only"));
    for args in [
        &["diff", "backup", "backup"][..],
        &["diff", "a.vault", "backup", "--keyfile-b", "x"],
        &["diff", "backup", "a.vault", "--recovery-a"],
    ] {
        assert!(!run(d, args, 1).1.is_empty());
    }
}

#[test]
fn linked_folder_rejected_before_reading_either_secret() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    make(dir, false);
    let alias = dir.join("alias");
    #[cfg(unix)]
    std::os::unix::fs::symlink(dir.join("photos"), &alias).unwrap();
    #[cfg(windows)]
    if std::os::windows::fs::symlink_dir(dir.join("photos"), &alias).is_err() {
        return;
    }
    let vault = dir.join("a.vault");
    for linked in [alias.clone(), alias.join(""), alias.join(".")] {
        for (a, b) in [(&vault, &linked), (&linked, &vault)] {
            let mut stdin = std::io::Cursor::new(b"pw\n");
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = rpm_cli::run_cli_args(
                [
                    "cli",
                    "diff",
                    a.to_str().unwrap(),
                    b.to_str().unwrap(),
                    "--password-stdin",
                ],
                &mut stdin,
                &mut out,
                &mut err,
                Some(KdfParams::fast_test()),
            );
            assert_eq!(code, 1);
            assert_eq!(stdin.position(), 0);
            assert!(out.is_empty());
            let msg = String::from_utf8_lossy(&err);
            assert!(
                msg.contains("symlink") && !msg.contains("password"),
                "{msg}"
            );
        }
    }
}

#[test]
fn folder_skip_warnings_are_bounded_and_leave_json_clean() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    make(dir, false);
    let folder = dir.join("photos");
    for i in 0..104 {
        let link = folder.join(format!("link-{i:03}"));
        #[cfg(unix)]
        std::os::unix::fs::symlink(folder.join("a"), link).unwrap();
        #[cfg(windows)]
        if let Err(e) = std::os::windows::fs::symlink_file(folder.join("a"), link) {
            if i == 0 {
                return;
            }
            panic!("{e}");
        }
    }
    let (out, err) = run(
        dir,
        &["diff", "a.vault", "photos", "--json", "--password-stdin"],
        0,
    );
    let report = json(out);
    assert_eq!(report["unchanged"][0]["path"], "a");
    assert_eq!(report["added"].as_array().unwrap().len(), 0);
    assert_eq!(err.lines().count(), 101);
    assert_eq!(err.matches("symlink skipped").count(), 100);
    assert!(err.contains("4 additional warnings suppressed"));
}

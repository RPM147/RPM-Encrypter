use rpm_core::KdfParams;
use std::{fs, io::Cursor, path::Path};

fn run(args: &[&str], secret: &str, expected: i32) -> Vec<u8> {
    let mut output = Vec::new();
    let mut err = Vec::new();
    let status = rpm_cli::run_cli_args(
        std::iter::once("cli").chain(args.iter().copied()),
        &mut Cursor::new(secret),
        &mut output,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(
        status,
        expected,
        "{args:?} {}",
        String::from_utf8_lossy(&err)
    );
    if expected != 0 {
        assert!(output.is_empty());
        assert!(!err.is_empty());
    }
    output
}
fn encrypt(root: &Path, extra: &[&str]) {
    let mut args = vec![
        "encrypt",
        root.to_str().unwrap(),
        "--no-compress",
        "--password-stdin",
        "--allow-weak-password",
    ];
    args.extend_from_slice(extra);
    run(&args, "pw\n", 0);
}
#[test]
fn cat_rejects_invalid_inputs_before_reading_credentials() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let vault = root.join("test.vault");
    let split = root.join("gap.vault.001");
    for file in [&vault, &split, &root.join("gap.vault.003")] {
        fs::write(file, b"placeholder").unwrap();
    }
    let missing = root.join("missing.vault");
    for (path, entry, message) in [
        (missing.as_path(), "note", "vault not found"),
        (root, "note", "not a file"),
        (&split, "note", "missing split volume part"),
        (&vault, " /./ ", "empty archive entry"),
        (&vault, "a/../b", "unsafe archive entry"),
        (&vault, r".\C:\file", "drive-qualified"),
    ] {
        for options in [
            &["--password-stdin"][..],
            &["--recovery-stdin"],
            &["--password-stdin", "--keyfile", missing.to_str().unwrap()],
        ] {
            let mut input = Cursor::new(b"untouched\n");
            let mut out = Vec::new();
            let mut err = Vec::new();
            let args = ["cli", "cat", path.to_str().unwrap(), entry];
            let code = rpm_cli::run_cli_args(
                args.into_iter().chain(options.iter().copied()),
                &mut input,
                &mut out,
                &mut err,
                Some(KdfParams::fast_test()),
            );
            assert_eq!(input.position(), 0, "{entry}");
            assert!(out.is_empty());
            assert_eq!(code, 1);
            let err = String::from_utf8(err).unwrap();
            assert!(err.contains(message), "{err}");
        }
    }
}

#[test]
fn cat_exact_bytes_limits_and_auth_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("payload");
    fs::create_dir(&root).unwrap();
    let binary = b"\0\xff\xfe\r\n\x01";
    fs::write(root.join("a"), binary).unwrap();
    fs::write(root.join("b"), "no newline").unwrap();
    fs::write(root.join("z"), vec![3; 5 * 1024 * 1024]).unwrap();
    encrypt(&root, &[]);
    let path = tmp.path().join("payload.vault");
    let v = path.to_str().unwrap();
    let args = ["cat", v, "payload/a", "--password-stdin"];
    assert_eq!(run(&args, "pw", 0), binary);
    assert_eq!(
        run(&["cat", v, r" ./payload\b ", "--password-stdin"], "pw", 0),
        b"no newline"
    );
    run(&args, "bad", 2);
    run(
        &["cat", v, "payload/z", "--max-mb", "1", "--password-stdin"],
        "pw",
        1,
    );
    for limit in ["0", "257"] {
        run(
            &["cat", v, "payload/a", "--max-mb", limit, "--password-stdin"],
            "pw",
            2,
        );
    }
    let mut data = fs::read(v).unwrap();
    *data.last_mut().unwrap() ^= 1;
    fs::write(v, data).unwrap();
    run(&args, "pw", 2);
}

#[test]
fn encryption_and_folder_diff_share_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("src");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::write(root.join(".rpmignore"), "*.log").unwrap();
    for file in ["target/x", "a.log", "b.dat", "c.txt", "d.old"] {
        fs::write(root.join(file), file).unwrap();
    }
    let flags = [
        "--exclude",
        "*.dat",
        "--exclude",
        "*.old",
        "--exclude-dev-junk",
    ];
    encrypt(&root, &flags);
    let path = tmp.path().join("src.vault");
    let v = path.to_str().unwrap();
    let mut args = vec![
        "diff",
        v,
        root.to_str().unwrap(),
        "--json",
        "--password-stdin",
    ];
    args.extend(flags);
    let diff: serde_json::Value = serde_json::from_slice(&run(&args, "pw", 0)).unwrap();
    assert_eq!(diff["unchanged"].as_array().unwrap().len(), 2);
    for key in ["added", "removed", "changed"] {
        assert_eq!(diff[key], serde_json::json!([]));
    }
    for file in ["target/x", "a.log", "b.dat", "d.old"] {
        run(
            &["cat", v, &format!("src/{file}"), "--password-stdin"],
            "pw",
            1,
        );
    }
    for flags in [
        &["--exclude", "*"][..],
        &["--no-rpmignore"],
        &["--exclude-dev-junk"],
    ] {
        let mut args = vec!["diff", v, v, "--password-stdin"];
        args.extend_from_slice(flags);
        run(&args, "pw\npw\n", 1);
    }
    fs::remove_file(v).unwrap();
    encrypt(&root, &["--no-rpmignore"]);
    assert_eq!(
        run(&["cat", v, "src/a.log", "--password-stdin"], "pw", 0),
        b"a.log"
    );
}

#[test]
fn decrypt_only_basename_glob() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("docs");
    let out = tmp.path().join("out");
    fs::create_dir(&out).unwrap();
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/a.txt"), "included").unwrap();
    fs::write(root.join("b.md"), "excluded").unwrap();
    encrypt(&root, &[]);
    run(
        &[
            "decrypt",
            tmp.path().join("docs.vault").to_str().unwrap(),
            "--password-stdin",
            "--only",
            "*.txt",
            "--output-dir",
            out.to_str().unwrap(),
        ],
        "pw",
        0,
    );
    assert_eq!(fs::read(out.join("docs/sub/a.txt")).unwrap(), b"included");
    assert!(!out.join("docs/b.md").exists());
}

#[test]
fn filtered_hidden_wipe_and_recovery_cat() {
    let tmp = tempfile::tempdir().unwrap();
    let outer = tmp.path().join("outer");
    let hidden = tmp.path().join("hidden");
    let phrase = tmp.path().join("recovery.txt");
    for root in [&outer, &hidden] {
        fs::create_dir(root).unwrap();
        fs::write(root.join("in"), b"packed").unwrap();
        fs::write(root.join("out.log"), b"remain").unwrap();
    }
    run(
        &[
            "encrypt",
            outer.to_str().unwrap(),
            "--hidden",
            hidden.to_str().unwrap(),
            "--container-mb",
            "1",
            "--exclude",
            "*.log",
            "--wipe",
            "--allow-weak-password",
            "--password-stdin",
            "--recovery-out",
            phrase.to_str().unwrap(),
        ],
        "pw\nsecret\n",
        0,
    );
    let vault = tmp.path().join("outer.vault");
    let v = vault.to_str().unwrap();
    for root in [&outer, &hidden] {
        assert_eq!(fs::read(root.join("out.log")).unwrap(), b"remain");
        assert!(!root.join("in").exists());
    }
    assert_eq!(
        run(
            &["cat", v, "outer/in", "--recovery-stdin"],
            &fs::read_to_string(phrase).unwrap(),
            0
        ),
        b"packed"
    );
    assert_eq!(
        run(&["cat", v, "hidden/in", "--password-stdin"], "secret", 0),
        b"packed"
    );
}
#[test]
fn all_excluded_aborts_before_publication() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("src");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("only.log"), "keep").unwrap();
    run(
        &[
            "encrypt",
            src.to_str().unwrap(),
            "--exclude",
            "*.log",
            "--password-stdin",
            "--allow-weak-password",
            "--wipe",
        ],
        "pw",
        1,
    );
    assert_eq!(fs::read(src.join("only.log")).unwrap(), b"keep");
    assert!(!tmp.path().join("src.vault").exists());
}

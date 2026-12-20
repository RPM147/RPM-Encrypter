use rpm_core::{entropy_to_mnemonic, generate_recovery_entropy, KdfParams};
use std::{fs, io::Cursor};
use zeroize::Zeroizing;

fn run(args: &[&str], input: &str, success: bool) -> Zeroizing<String> {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = rpm_cli::run_cli_args(
        std::iter::once("rpm").chain(args.iter().copied()),
        &mut Cursor::new(input),
        &mut stdout,
        &mut stderr,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code == 0, success, "{}", String::from_utf8_lossy(&stderr));
    Zeroizing::new(String::from_utf8(stdout).unwrap())
}
#[test]
fn offline_round_trip() {
    let phrase = entropy_to_mnemonic(&generate_recovery_entropy()).unwrap();
    let mut args = vec![
        "recovery-shares",
        "split",
        "--threshold",
        "2",
        "--shares",
        "3",
        "--recovery-stdin",
    ];
    let shares = run(&args, &phrase, true);
    assert_eq!(shares.lines().count(), 3);
    let combine = ["recovery-shares", "combine", "--shares-stdin"];
    assert!(run(&combine, &shares, true).trim() == phrase.as_str());
    run(&combine, shares.lines().next().unwrap(), false);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().to_str().unwrap();
    args.extend([
        "--out-dir",
        path,
        "--sheet-dir",
        path,
        "--vault-name",
        "Archive",
    ]);
    assert!(run(&args, &phrase, true).is_empty());
    run(&args, &phrase, false);
    args.push("--force");
    run(&args, &phrase, true);
    for i in 1..=3 {
        let p = dir.path().join(format!("Archive-share-{i:02}-of-03"));
        let card = Zeroizing::new(fs::read_to_string(p.with_extension("html")).unwrap());
        let text = Zeroizing::new(fs::read_to_string(p.with_extension("txt")).unwrap());
        assert!(card.contains(text.trim()));
    }
    let out = dir.path().join("phrase");
    let mut cmd = combine.to_vec();
    cmd.extend(["--out", out.to_str().unwrap()]);
    run(&cmd, &shares, true);
    run(&cmd, &shares, false);
    cmd.push("--force");
    run(&cmd, &shares, true);
    assert!(Zeroizing::new(fs::read_to_string(out).unwrap()).trim() == phrase.as_str());
}

#[test]
fn flags_and_ratio() {
    for command in ["split", "combine"] {
        let help = run(&["recovery-shares", command, "--help"], "", true);
        for flag in ["--phrase", "--share", "--password", "--recovery-phrase"] {
            assert!(!help.split_whitespace().any(|word| word == flag));
        }
    }
    for (m, n) in [("1", "3"), ("2", "0"), ("2", "256")] {
        use clap::Parser;
        assert!(rpm_cli::Cli::try_parse_from([
            "rpm",
            "recovery-shares",
            "split",
            "--threshold",
            m,
            "--shares",
            n
        ])
        .is_err());
    }
    for ratio in ["1/2", "3/2", "2/256", "2/3/4", "+2/3", "02/3"] {
        use clap::Parser;
        assert!(rpm_cli::Cli::try_parse_from([
            "rpm",
            "encrypt",
            "missing",
            "--recovery-shares",
            ratio,
            "--password-stdin"
        ])
        .is_err());
    }
}
#[test]
fn vault_share_unlock_and_conflicts() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("test");
    fs::create_dir(&src).unwrap();
    fs::write(src.join("file"), b"abc").unwrap();
    let mut args = vec![
        "encrypt",
        src.to_str().unwrap(),
        "--password-stdin",
        "--allow-weak-password",
        "--recovery-shares",
        "2/3",
        "--recovery-shares-dir",
        src.to_str().unwrap(),
    ];
    run(&args, "test", false);
    let path = dir.path().to_str().unwrap();
    args.pop();
    args.extend([
        path,
        "--recovery-shares-sheets-dir",
        path,
        "--recovery-sheet-lang",
        "tr",
    ]);
    let vault = dir.path().join("test.vault");
    assert!(!vault.exists());
    let summary = run(&args, "test", true);
    assert!(!summary.contains("24 words"));
    assert!(
        summary.contains("Recovery shares (2 of 3)")
            && summary.contains("(print offline and delete the HTML files)")
    );
    let mut lines = Zeroizing::new(String::with_capacity(200));
    for i in [3, 1] {
        let p = dir.path().join(format!("test-share-{i:02}-of-03"));
        assert!(p.with_extension("html").exists());
        lines.push_str(&Zeroizing::new(
            fs::read_to_string(p.with_extension("txt")).unwrap(),
        ));
    }
    let v = vault.to_str().unwrap();
    run(
        &["inspect", v, "--recovery-stdin"],
        lines.lines().next().unwrap(),
        false,
    );
    lines.insert_str(0, "\u{feff}\r\n  \n\u{feff}");
    run(&["inspect", v, "--recovery-stdin"], &lines, true);
    let output = dir.path().join("unpacked");
    fs::create_dir(&output).unwrap();
    let args = [
        "decrypt",
        v,
        "--recovery-stdin",
        "--output-dir",
        output.to_str().unwrap(),
    ];
    run(&args, lines.lines().nth(2).unwrap(), false);
    run(&args, &lines, true);
    assert_eq!(fs::read(output.join("test").join("file")).unwrap(), b"abc");
}

#[test]
fn share_write_failure_prevents_wipe() {
    let d = tempfile::tempdir().unwrap();
    let file = d.path().join("source");
    fs::write(&file, b"data").unwrap();
    let mut stdout = Zeroizing::new(Vec::new());
    let mut stderr = Vec::new();
    let code = rpm_cli::run_cli_args_with_hooks(
        [
            "rpm",
            "encrypt",
            file.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
            "--allow-weak-password",
            "--recovery-shares",
            "2/3",
            "--recovery-shares-dir",
            d.path().to_str().unwrap(),
        ],
        &mut Cursor::new("pw"),
        &mut *stdout,
        &mut stderr,
        Some(KdfParams::fast_test()),
        false,
        Some(|| fs::create_dir(d.path().join("source-share-01-of-03.txt")).unwrap()),
        None::<fn()>,
    );
    assert_ne!(code, 0);
    assert!(
        file.exists() && d.path().join("source.vault").exists(),
        "{}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(std::str::from_utf8(&stdout)
        .unwrap()
        .lines()
        .any(|line| rpm_core::mnemonic_to_entropy(line).is_ok()));
    assert!(String::from_utf8_lossy(&stderr).contains("skipping --wipe"));
}

#[test]
fn encrypted_stdout_pipes_to_combine_and_diff() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("sample");
    fs::write(&src, b"content").unwrap();
    let lines = run(
        &[
            "encrypt",
            src.to_str().unwrap(),
            "--recovery-shares",
            "2/3",
            "--password-stdin",
            "--allow-weak-password",
        ],
        "pw",
        true,
    );
    assert_eq!(lines.lines().count(), 3);
    let phrase = run(
        &["recovery-shares", "combine", "--shares-stdin"],
        &lines,
        true,
    );
    let vault = dir.path().join("sample.vault");
    let v = vault.to_str().unwrap();
    run(&["inspect", v, "--recovery-stdin"], &phrase, true);
    let pair = Zeroizing::new(lines.trim().replace('\n', ","));
    let both = Zeroizing::new(format!("{0}\n{0}\n", pair.as_str()));
    run(
        &[
            "diff",
            v,
            v,
            "--recovery-a",
            "--recovery-b",
            "--password-stdin",
        ],
        &both,
        true,
    );
}

#[test]
fn no_share_directories_before_success() {
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("missing").join("shares");
    let path = out.to_str().unwrap();
    let args = [
        "recovery-shares",
        "split",
        "--threshold",
        "2",
        "--shares",
        "3",
        "--recovery-stdin",
        "--out-dir",
        path,
    ];
    run(&args, "invalid phrase", false);
    let src = dir.path().join("input");
    fs::write(&src, b"sample").unwrap();
    run(
        &[
            "encrypt",
            src.to_str().unwrap(),
            "--recovery-shares",
            "2/3",
            "--recovery-shares-dir",
            path,
            "--password-stdin",
        ],
        "",
        false,
    );
    assert!(!dir.path().join("missing").exists());
    let phrase = entropy_to_mnemonic(&generate_recovery_entropy()).unwrap();
    run(&args, &phrase, true);
    assert_eq!(out.read_dir().unwrap().count(), 3);
}

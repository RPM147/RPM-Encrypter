use std::fs;
use std::io::Cursor;
use std::time::{Duration, Instant};

use clap::CommandFactory;
use rpm_cli::progress::{
    format_bytes, format_eta, format_progress_line, format_rate, CliProgressMeter,
};
use rpm_cli::{run_cli_args, run_cli_args_with_hooks, run_cli_args_with_pre_wipe_hook, Cli};
use rpm_core::KdfParams;

#[test]
fn cli_exposes_no_password_flag() {
    let mut help = Vec::new();
    Cli::command().write_long_help(&mut help).unwrap();
    let txt = String::from_utf8(help).unwrap();
    assert!(!txt.contains("--password "));
}

#[test]
fn cli_full_round_trip_encrypt_inspect_rekey_decrypt_and_password() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("report.txt");
    fs::write(&src, b"pure rust cli payload!").unwrap();

    let keyfile = dir.path().join("app.key");
    fs::write(&keyfile, b"keyfile-entropy-data").unwrap();

    let vaults_dir = dir.path().join("vaults");
    fs::create_dir_all(&vaults_dir).unwrap();
    let rec_file = dir.path().join("recovery.txt");

    // 1. Encrypt with keyfile + password stdin
    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            vaults_dir.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--recovery-out",
            rec_file.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"FirstPw!1\n".to_vec()),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let vault = vaults_dir.join("report.txt.vault");
    assert!(vault.is_file());
    let phrase = fs::read_to_string(&rec_file).unwrap();
    assert_eq!(phrase.split_whitespace().count(), 24);

    // 2. Integrity inspect JSON
    out.clear();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "inspect",
            vault.to_str().unwrap(),
            "--integrity-only",
            "--json",
        ],
        &mut Cursor::new(Vec::new()),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0);
    let integ: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(integ["ok"], true);
    assert_eq!(integ["version"], 5);
    assert_eq!(integ["has_keyfile"], true);
    assert!(integ["chunk_count"].as_u64().unwrap() >= 1);

    // 3. Re-key password via 2-line stdin
    out.clear();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "rekey",
            vault.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"FirstPw!1\nSecondPw!2\n".to_vec()),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));

    // 4. Wrong keyfile / old password fail with exit code 2
    let dec_out = dir.path().join("dec_out");
    fs::create_dir_all(&dec_out).unwrap();
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "decrypt",
                vault.to_str().unwrap(),
                "-o",
                dec_out.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"SecondPw!2\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        ),
        2
    );

    // 5. Decrypt with rotated password + keyfile succeeds
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vault.to_str().unwrap(),
            "-o",
            dec_out.to_str().unwrap(),
            "--keyfile",
            keyfile.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"SecondPw!2\n".to_vec()),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        fs::read(dec_out.join("report.txt")).unwrap(),
        b"pure rust cli payload!"
    );

    // 6. Password generator works
    out.clear();
    let code = run_cli_args(
        ["rpm-encrypter-cli", "password", "--length", "20"],
        &mut Cursor::new(Vec::new()),
        &mut out,
        &mut err,
        None,
    );
    assert_eq!(code, 0);
    let pw_out = String::from_utf8(out).unwrap();
    assert_eq!(pw_out.lines().next().unwrap().len(), 20);
}

#[test]
fn cli_recovery_rekey_keyfile_and_corrupt_integrity_exit_codes() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("notes.md");
    fs::write(&src, b"recovery + rekey keyfile e2e").unwrap();

    let vaults_dir = dir.path().join("v");
    fs::create_dir_all(&vaults_dir).unwrap();
    let rec_file = dir.path().join("rec.txt");
    let kf2 = dir.path().join("second.key");
    fs::write(&kf2, b"second-keyfile-entropy").unwrap();

    // 1. Encrypt without keyfile
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                src.to_str().unwrap(),
                "-o",
                vaults_dir.to_str().unwrap(),
                "--recovery-out",
                rec_file.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"AlphaVault!2026\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        ),
        0
    );
    let vault = vaults_dir.join("notes.md.vault");
    let phrase = fs::read_to_string(&rec_file).unwrap();

    // 2. Re-key adding a new keyfile
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "rekey",
                vault.to_str().unwrap(),
                "--new-keyfile",
                kf2.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"AlphaVault!2026\nBetaVault!2026\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        ),
        0
    );

    // 3. Decrypt via --recovery-stdin directly (bypasses password & keyfile)
    let out_rec = dir.path().join("rec_dec");
    fs::create_dir_all(&out_rec).unwrap();
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "decrypt",
                vault.to_str().unwrap(),
                "-o",
                out_rec.to_str().unwrap(),
                "--recovery-stdin",
            ],
            &mut Cursor::new(phrase.as_bytes().to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        ),
        0
    );
    assert_eq!(
        fs::read(out_rec.join("notes.md")).unwrap(),
        b"recovery + rekey keyfile e2e"
    );

    // 4. Inspect via --recovery-stdin JSON
    let mut inspect_out = Vec::new();
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "inspect",
                vault.to_str().unwrap(),
                "--json",
                "--recovery-stdin",
            ],
            &mut Cursor::new(phrase.as_bytes().to_vec()),
            &mut inspect_out,
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        ),
        0
    );
    let info: serde_json::Value = serde_json::from_slice(&inspect_out).unwrap();
    assert_eq!(info["has_keyfile"], true);
    assert_eq!(info["metadata"]["filename"], "notes.md");

    // 5. Corrupt integrity_only returns exit code 1
    let mut corrupted = fs::read(&vault).unwrap();
    corrupted.push(0x00);
    fs::write(&vault, corrupted).unwrap();
    let mut bad_json = Vec::new();
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "inspect",
                vault.to_str().unwrap(),
                "--integrity-only",
                "--json",
            ],
            &mut Cursor::new(Vec::new()),
            &mut bad_json,
            &mut Vec::new(),
            None,
        ),
        1
    );
    let bad_val: serde_json::Value = serde_json::from_slice(&bad_json).unwrap();
    assert_eq!(bad_val["ok"], false);
}

#[test]
fn cli_selective_decrypt_with_only_flag_and_errors() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("bundle");
    fs::create_dir_all(folder.join("sub")).unwrap();
    fs::write(folder.join("keep.txt"), b"kept").unwrap();
    fs::write(folder.join("skip.txt"), b"skipped").unwrap();
    fs::write(folder.join("sub/deep.txt"), b"deep-kept").unwrap();

    let vaults = dir.path().join("vaults");
    fs::create_dir_all(&vaults).unwrap();
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                folder.to_str().unwrap(),
                "-o",
                vaults.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"CliSel!1\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        ),
        0
    );
    let vault = vaults.join("bundle.vault");

    let out_dir = dir.path().join("sel_out");
    fs::create_dir_all(&out_dir).unwrap();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vault.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--only",
            "bundle/keep.txt",
            "--only",
            "bundle/sub",
            "--password-stdin",
        ],
        &mut Cursor::new(b"CliSel!1\n".to_vec()),
        &mut stdout,
        &mut stderr,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
    assert_eq!(fs::read(out_dir.join("bundle/keep.txt")).unwrap(), b"kept");
    assert_eq!(
        fs::read(out_dir.join("bundle/sub/deep.txt")).unwrap(),
        b"deep-kept"
    );
    assert!(!out_dir.join("bundle/skip.txt").exists());

    // Passing --only with multiple vaults returns exit code 1 cleanly
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "decrypt",
                vault.to_str().unwrap(),
                vault.to_str().unwrap(),
                "--only",
                "bundle/keep.txt",
                "--password-stdin",
            ],
            &mut Cursor::new(b"CliSel!1\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            None,
        ),
        1
    );
}

#[test]
fn cli_progress_modes_and_meter_formatting() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("payload.bin");
    fs::write(&src, vec![0xABu8; 4096]).unwrap();
    let vaults = dir.path().join("vaults");
    fs::create_dir_all(&vaults).unwrap();

    // 1. --progress always emits progress lines on stderr without polluting stdout
    let mut enc_out = Vec::new();
    let mut enc_err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--password-stdin",
            "--progress",
            "always",
        ],
        &mut Cursor::new(b"ProgPw!1\n".to_vec()),
        &mut enc_out,
        &mut enc_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&enc_err));
    let enc_stdout = String::from_utf8(enc_out).unwrap();
    let enc_stderr = String::from_utf8(enc_err).unwrap();
    assert!(enc_stdout.starts_with("Encrypted: "));
    assert!(
        enc_stderr.contains("Encrypting:") && enc_stderr.contains('%'),
        "expected progress lines in stderr, got: {enc_stderr:?}"
    );
    assert!(!enc_stdout.contains("Encrypting:"));

    let vault = vaults.join("payload.bin.vault");

    // 2. Default (--progress auto) with non-TTY stderr emits zero progress lines
    let out_auto = dir.path().join("out_auto");
    fs::create_dir_all(&out_auto).unwrap();
    let mut auto_out = Vec::new();
    let mut auto_err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vault.to_str().unwrap(),
            "-o",
            out_auto.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"ProgPw!1\n".to_vec()),
        &mut auto_out,
        &mut auto_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&auto_err));
    assert!(
        auto_err.is_empty(),
        "expected empty stderr under non-TTY auto mode, got: {}",
        String::from_utf8_lossy(&auto_err)
    );

    // 3. --progress never emits zero progress lines, while --progress always emits Decrypting
    let out_never = dir.path().join("out_never");
    fs::create_dir_all(&out_never).unwrap();
    let mut never_err = Vec::new();
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "decrypt",
                vault.to_str().unwrap(),
                "-o",
                out_never.to_str().unwrap(),
                "--password-stdin",
                "--progress",
                "never",
            ],
            &mut Cursor::new(b"ProgPw!1\n".to_vec()),
            &mut Vec::new(),
            &mut never_err,
            Some(KdfParams::fast_test()),
        ),
        0
    );
    assert!(never_err.is_empty());

    let out_always = dir.path().join("out_always");
    fs::create_dir_all(&out_always).unwrap();
    let mut dec_err = Vec::new();
    assert_eq!(
        run_cli_args(
            [
                "rpm-encrypter-cli",
                "decrypt",
                vault.to_str().unwrap(),
                "-o",
                out_always.to_str().unwrap(),
                "--password-stdin",
                "--progress",
                "always",
            ],
            &mut Cursor::new(b"ProgPw!1\n".to_vec()),
            &mut Vec::new(),
            &mut dec_err,
            Some(KdfParams::fast_test()),
        ),
        0
    );
    let dec_stderr = String::from_utf8(dec_err).unwrap();
    assert!(dec_stderr.contains("Decrypting:") && dec_stderr.contains('%'));

    // 4. Deterministic CliProgressMeter clamping & formatting
    let t0 = Instant::now();
    let mut meter = CliProgressMeter::new(t0);
    let snap1 = meter.update_at(
        t0 + Duration::from_secs(1),
        2 * 1024 * 1024,
        8 * 1024 * 1024,
    );
    assert_eq!(snap1.percent, 25);
    assert!(snap1.bytes_per_sec.is_some());
    assert_eq!(snap1.eta, Some(Duration::from_secs(3)));
    let formatted = format_progress_line("[1/2] Decrypting", &snap1);
    assert!(formatted.contains("[1/2] Decrypting:  25%"));
    assert!(formatted.contains("MiB/s"));
    assert!(formatted.contains("ETA 3s"));

    let clamped = meter.update_at(
        t0 + Duration::from_secs(2),
        9 * 1024 * 1024,
        8 * 1024 * 1024,
    );
    assert_eq!(clamped.percent, 100);
    assert_eq!(clamped.bytes_done, 8 * 1024 * 1024);
    assert_eq!(clamped.eta, Some(Duration::ZERO));

    let mut zero_meter = CliProgressMeter::new(t0);
    let zero_snap = zero_meter.update_at(t0 + Duration::from_millis(80), 256, 0);
    assert_eq!(zero_snap.percent, 100);
    assert_eq!(zero_snap.eta, None);
    let zero_line = format_progress_line("Encrypting", &zero_snap);
    assert!(zero_line.contains("100% (256 B)"));

    assert_eq!(format_bytes(1024), "1.0 KiB");
    assert_eq!(format_rate(2.0 * 1024.0 * 1024.0), "2.0 MiB/s");
    assert_eq!(format_eta(Duration::from_secs(125)), "2m 05s");
    assert_eq!(format_eta(Duration::from_secs(3660)), "1h 01m");
}

fn extract_words_from_recovery_sheet(html: &str) -> Vec<String> {
    let marker = r#"<span class="word-text">"#;
    let mut words = Vec::new();
    let mut rest = html;
    while let Some(pos) = rest.find(marker) {
        let after = &rest[pos + marker.len()..];
        let end = after.find("</span>").expect("closing </span> for word");
        words.push(after[..end].to_owned());
        rest = &after[end + "</span>".len()..];
    }
    words
}

#[test]
fn cli_recovery_sheet_encrypt_round_trip_and_standalone_subcommand() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("secret.txt");
    let payload = b"recovery sheet offline round-trip payload!";
    fs::write(&src, payload).unwrap();

    let vaults_dir = dir.path().join("vaults");
    fs::create_dir_all(&vaults_dir).unwrap();
    let sheet_tr = dir.path().join("cards").join("secret-tr.html");

    // 1. Help must never expose a --phrase / --recovery-phrase flag (INV-02)
    let mut rs_help_out = Vec::new();
    let mut rs_help_err = Vec::new();
    let help_code = run_cli_args(
        ["rpm-encrypter-cli", "recovery-sheet", "--help"],
        &mut Cursor::new(Vec::new()),
        &mut rs_help_out,
        &mut rs_help_err,
        None,
    );
    assert_eq!(help_code, 0);
    let help_txt = String::from_utf8(rs_help_out).unwrap();
    assert!(!help_txt.contains("--phrase"));
    assert!(!help_txt.contains("--recovery-phrase"));

    // 2. --recovery-sheet-lang without --recovery-sheet is rejected by clap (exit 2)
    let mut lang_err = Vec::new();
    let lang_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "--recovery-sheet-lang",
            "tr",
            "--password-stdin",
        ],
        &mut Cursor::new(b"Pw123!@#\n".to_vec()),
        &mut Vec::new(),
        &mut lang_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(lang_code, 2);

    // 3. Encrypt with --recovery-sheet + --recovery-sheet-lang tr
    let mut enc_out = Vec::new();
    let mut enc_err = Vec::new();
    let enc_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            vaults_dir.to_str().unwrap(),
            "--recovery-sheet",
            sheet_tr.to_str().unwrap(),
            "--recovery-sheet-lang",
            "tr",
            "--password-stdin",
        ],
        &mut Cursor::new(b"SheetPw!2026\n".to_vec()),
        &mut enc_out,
        &mut enc_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(enc_code, 0, "stderr: {}", String::from_utf8_lossy(&enc_err));
    let enc_stdout = String::from_utf8(enc_out).unwrap();
    assert!(enc_stdout.contains("Recovery sheet (HTML) written to:"));
    assert!(
        !enc_stdout.contains("IMPORTANT -"),
        "phrase must not be printed to stdout when --recovery-sheet is set: {enc_stdout}"
    );

    let html_tr = fs::read_to_string(&sheet_tr).unwrap();
    assert!(html_tr.contains(r#"<html lang="tr">"#));
    assert!(html_tr.contains("default-src 'none'; style-src 'unsafe-inline';"));
    assert!(!html_tr.contains("<script"));
    assert!(!html_tr.contains("http://") && !html_tr.contains("https://"));
    assert!(html_tr.contains("secret.txt.vault"));

    let words = extract_words_from_recovery_sheet(&html_tr);
    assert_eq!(words.len(), 24);
    let phrase = words.join(" ");
    assert!(!enc_stdout.contains(&phrase));

    // 4. Decrypt the created vault using ONLY the 24 words extracted from the HTML sheet
    let vault = vaults_dir.join("secret.txt.vault");
    assert!(vault.is_file());
    let dec_dir = dir.path().join("restored");
    fs::create_dir_all(&dec_dir).unwrap();
    let mut dec_err = Vec::new();
    let dec_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vault.to_str().unwrap(),
            "-o",
            dec_dir.to_str().unwrap(),
            "--recovery-stdin",
        ],
        &mut Cursor::new(format!("{phrase}\n").into_bytes()),
        &mut Vec::new(),
        &mut dec_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(dec_code, 0, "stderr: {}", String::from_utf8_lossy(&dec_err));
    assert_eq!(fs::read(dec_dir.join("secret.txt")).unwrap(), payload);

    // 5. Standalone `recovery-sheet` subcommand (EN + --has-keyfile)
    let sheet_en = dir.path().join("backup-en.html");
    let mut standalone_out = Vec::new();
    let mut standalone_err = Vec::new();
    let st_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "recovery-sheet",
            "-o",
            sheet_en.to_str().unwrap(),
            "--vault-name",
            "Backup.vault",
            "--has-keyfile",
            "--lang",
            "en",
            "--recovery-stdin",
        ],
        &mut Cursor::new(format!("{phrase}\n").into_bytes()),
        &mut standalone_out,
        &mut standalone_err,
        None,
    );
    assert_eq!(
        st_code,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&standalone_err)
    );
    let html_en = fs::read_to_string(&sheet_en).unwrap();
    assert!(html_en.contains(r#"<html lang="en">"#));
    assert!(html_en.contains("Backup.vault"));
    assert!(html_en.contains("Bound for password unlock — NOT required for 24-word recovery"));
    assert_eq!(extract_words_from_recovery_sheet(&html_en), words);

    // 6. Invalid mnemonic rejected cleanly without creating the file
    let bad_sheet = dir.path().join("bad.html");
    let bad_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "recovery-sheet",
            "-o",
            bad_sheet.to_str().unwrap(),
            "--recovery-stdin",
        ],
        &mut Cursor::new(b"not a valid bip39 phrase\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        None,
    );
    assert_ne!(bad_code, 0);
    assert!(!bad_sheet.exists());

    // 7. --wipe refuses a --recovery-sheet target inside a wiped source folder without wiping
    let wipe_dir = dir.path().join("wipe_src");
    fs::create_dir_all(&wipe_dir).unwrap();
    let victim = wipe_dir.join("keep.txt");
    fs::write(&victim, b"must survive").unwrap();
    let safe_out = dir.path().join("safe_out");
    fs::create_dir_all(&safe_out).unwrap();
    let bad_target = wipe_dir.join("nested").join("sheet.html");
    let mut wipe_err = Vec::new();
    let wipe_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            wipe_dir.to_str().unwrap(),
            "-o",
            safe_out.to_str().unwrap(),
            "--wipe",
            "--recovery-sheet",
            bad_target.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"WipeGuard!1\n".to_vec()),
        &mut Vec::new(),
        &mut wipe_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(wipe_code, 0);
    assert!(String::from_utf8_lossy(&wipe_err).contains("--wipe"));
    assert!(
        victim.is_file(),
        "source file must not be wiped on guard failure"
    );

    // 8. --recovery-out and --recovery-sheet pointing to the same path is rejected
    let dup = dir.path().join("same_target.html");
    let mut dup_err = Vec::new();
    let dup_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            safe_out.to_str().unwrap(),
            "--recovery-out",
            dup.to_str().unwrap(),
            "--recovery-sheet",
            dup.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"DupGuard!1\n".to_vec()),
        &mut Vec::new(),
        &mut dup_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(dup_code, 0);
    assert!(String::from_utf8_lossy(&dup_err).contains("same path"));
}

#[test]
fn cli_threads_flag_works_across_encrypt_decrypt_inspect_and_repair() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("payload.bin");
    let data: Vec<u8> = (0..(256 * 1024 + 517)).map(|i| (i % 241) as u8).collect();
    fs::write(&src, &data).unwrap();

    let out_dir = dir.path().join("vaults");
    fs::create_dir(&out_dir).unwrap();

    // 1. Encrypt with RS + explicit --threads 4
    let mut enc_out = Vec::new();
    let mut enc_err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--reed-solomon",
            "--no-compress",
            "--threads",
            "4",
            "--password-stdin",
        ],
        &mut Cursor::new(b"ThreadPw!1\n".to_vec()),
        &mut enc_out,
        &mut enc_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(
        code,
        0,
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc_err)
    );
    let vault = out_dir.join("payload.bin.vault");
    assert!(vault.is_file());

    // 2. Corrupt 512 bytes in block 1 and verify inspect --integrity-only --threads 2 detects & counts repairs
    let mut damaged = fs::read(&vault).unwrap();
    for b in &mut damaged[48 + 16320 + 10..48 + 16320 + 522] {
        *b ^= 0xA5;
    }
    fs::write(&vault, &damaged).unwrap();

    let mut ins_out = Vec::new();
    let mut ins_err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "inspect",
            vault.to_str().unwrap(),
            "--integrity-only",
            "--json",
            "--threads",
            "2",
        ],
        &mut Cursor::new(Vec::<u8>::new()),
        &mut ins_out,
        &mut ins_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(
        code,
        0,
        "inspect failed: {}",
        String::from_utf8_lossy(&ins_err)
    );
    let val: serde_json::Value = serde_json::from_slice(&ins_out).unwrap();
    assert_eq!(val["ok"], true);
    assert_eq!(val["rs_repaired_bytes"], 512);

    // 3. Repair with --threads 4
    let repaired = dir.path().join("repaired.vault");
    let mut rep_out = Vec::new();
    let mut rep_err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "repair",
            vault.to_str().unwrap(),
            "-o",
            repaired.to_str().unwrap(),
            "--json",
            "--threads",
            "4",
        ],
        &mut Cursor::new(Vec::<u8>::new()),
        &mut rep_out,
        &mut rep_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(
        code,
        0,
        "repair failed: {}",
        String::from_utf8_lossy(&rep_err)
    );
    let rval: serde_json::Value = serde_json::from_slice(&rep_out).unwrap();
    assert_eq!(rval["repaired_bytes"], 512);

    // 4. Decrypt with --threads 1 and --threads 4 and verify identical payload
    for threads in ["1", "4"] {
        let dec_dir = dir.path().join(format!("dec_{threads}"));
        fs::create_dir(&dec_dir).unwrap();
        let mut dec_out = Vec::new();
        let mut dec_err = Vec::new();
        let code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "decrypt",
                repaired.to_str().unwrap(),
                "-o",
                dec_dir.to_str().unwrap(),
                "--threads",
                threads,
                "--password-stdin",
            ],
            &mut Cursor::new(b"ThreadPw!1\n".to_vec()),
            &mut dec_out,
            &mut dec_err,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(
            code,
            0,
            "decrypt threads={threads} failed: {}",
            String::from_utf8_lossy(&dec_err)
        );
        assert_eq!(fs::read(dec_dir.join("payload.bin")).unwrap(), data);
    }

    // 5. Diff damaged vs repaired RS vault with --threads 1 and --threads 4
    for threads in ["1", "4"] {
        let mut diff_out = Vec::new();
        let mut diff_err = Vec::new();
        let code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "diff",
                vault.to_str().unwrap(),
                repaired.to_str().unwrap(),
                "--json",
                "--threads",
                threads,
                "--password-stdin",
            ],
            &mut Cursor::new(b"ThreadPw!1\nThreadPw!1\n".to_vec()),
            &mut diff_out,
            &mut diff_err,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(
            code,
            0,
            "diff threads={threads} failed: {}",
            String::from_utf8_lossy(&diff_err)
        );
        let dval: serde_json::Value = serde_json::from_slice(&diff_out).unwrap();
        assert_eq!(dval["unchanged"][0]["path"], "payload.bin");
        assert!(dval["added"].as_array().unwrap().is_empty());
        assert!(dval["removed"].as_array().unwrap().is_empty());
        assert!(dval["changed"].as_array().unwrap().is_empty());
    }

    // 6. Out-of-range --threads rejected by clap with exit code 2
    for args in [
        vec![
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "--threads",
            "999",
            "--password-stdin",
        ],
        vec![
            "rpm-encrypter-cli",
            "diff",
            vault.to_str().unwrap(),
            repaired.to_str().unwrap(),
            "--threads",
            "999",
            "--password-stdin",
        ],
    ] {
        let mut bad_err = Vec::new();
        let bad_code = run_cli_args(
            args,
            &mut Cursor::new(b"pw\npw\n".to_vec()),
            &mut Vec::new(),
            &mut bad_err,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(bad_code, 2);
    }
}

#[test]
fn cli_rejects_conflicting_keyfile_with_recovery_on_decrypt_and_inspect() {
    for args in [
        vec![
            "rpm-encrypter-cli",
            "decrypt",
            "dummy.vault",
            "--recovery-stdin",
            "--keyfile",
            "missing.key",
        ],
        vec![
            "rpm-encrypter-cli",
            "decrypt",
            "dummy.vault",
            "--recovery",
            "--keyfile",
            "missing.key",
        ],
        vec![
            "rpm-encrypter-cli",
            "inspect",
            "dummy.vault",
            "--recovery-stdin",
            "--keyfile",
            "missing.key",
        ],
        vec![
            "rpm-encrypter-cli",
            "inspect",
            "dummy.vault",
            "--recovery",
            "--keyfile",
            "missing.key",
        ],
    ] {
        let mut stderr = Vec::new();
        let code = run_cli_args(
            args,
            &mut Cursor::new(Vec::<u8>::new()),
            &mut Vec::new(),
            &mut stderr,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(
            code,
            2,
            "expected clap conflict exit 2, got stderr: {}",
            String::from_utf8_lossy(&stderr)
        );
    }
}

#[cfg(windows)]
fn cli_test_fs_path(path: &std::path::Path) -> std::path::PathBuf {
    use std::os::windows::ffi::OsStrExt;
    if path.as_os_str().encode_wide().count() < 240 {
        return path.to_path_buf();
    }
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy();
    if s.starts_with(r"\\?\") {
        abs
    } else {
        let mut out = std::ffi::OsString::from(r"\\?\");
        out.push(abs.as_os_str());
        std::path::PathBuf::from(out)
    }
}

#[cfg(not(windows))]
fn cli_test_fs_path(path: &std::path::Path) -> std::path::PathBuf {
    path.to_path_buf()
}

fn build_deep_tree(
    base: &std::path::Path,
    root_name: &str,
    total_components: usize,
    payload: &[u8],
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    assert!(total_components >= 2);
    let root = base.join(root_name);
    let mut cur = root.clone();
    let mut rel = std::path::PathBuf::from(root_name);
    for _ in 0..(total_components - 2) {
        cur.push("d");
        rel.push("d");
    }
    fs::create_dir_all(cli_test_fs_path(&cur)).unwrap();
    let file = cur.join("x.txt");
    rel.push("x.txt");
    fs::write(cli_test_fs_path(&file), payload).unwrap();
    (root, file, rel)
}

#[test]
fn cli_finding1_enforces_exact_128_depth_and_preserves_sources_on_129_with_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let out_dir = dir.path().join("vaults");
    fs::create_dir_all(&out_dir).unwrap();

    // 1. Exact 128 components: encrypt -> decrypt -> identical payload
    let payload_128 = b"cli-128-depth-exact-ok";
    let (root_128, _file_128, rel_128) = build_deep_tree(dir.path(), "ok128", 128, payload_128);
    let mut enc_err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            root_128.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"Deep128!Pw\n".to_vec()),
        &mut Vec::new(),
        &mut enc_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&enc_err));
    let vault_128 = out_dir.join("ok128.vault");
    assert!(vault_128.is_file());

    let dec_dir = dir.path().join("dec_128");
    fs::create_dir_all(&dec_dir).unwrap();
    let mut dec_err = Vec::new();
    let dec_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vault_128.to_str().unwrap(),
            "-o",
            dec_dir.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"Deep128!Pw\n".to_vec()),
        &mut Vec::new(),
        &mut dec_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(dec_code, 0, "stderr: {}", String::from_utf8_lossy(&dec_err));
    assert_eq!(
        fs::read(cli_test_fs_path(&dec_dir.join(&rel_128))).unwrap(),
        payload_128
    );

    // 2. 129 components with --wipe: rejected before publish, sources preserved, no vault emitted
    let payload_129 = b"cli-129-must-stay-safe";
    let (root_129, file_129, _) = build_deep_tree(dir.path(), "bad129", 129, payload_129);
    let fail_out = dir.path().join("fail_vaults");
    fs::create_dir_all(&fail_out).unwrap();
    let mut fail_err = Vec::new();
    let fail_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            root_129.to_str().unwrap(),
            "-o",
            fail_out.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"Deep129!Pw\n".to_vec()),
        &mut Vec::new(),
        &mut fail_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(fail_code, 0);
    let fail_stderr = String::from_utf8_lossy(&fail_err);
    assert!(
        fail_stderr.contains("maximum path depth 128"),
        "expected depth limit error, got: {fail_stderr}"
    );
    assert_eq!(
        fs::read(cli_test_fs_path(&file_129)).unwrap(),
        payload_129,
        "129-depth source file must not be wiped when encryption fails"
    );
    assert_eq!(
        fs::read_dir(&fail_out).unwrap().count(),
        0,
        "failed encryption must not publish any vault or staging file"
    );
}

#[test]
fn cli_finding2_blocks_vault_recovery_collisions_and_wipes_only_after_all_outputs_succeed() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("report.txt");
    fs::write(&src, b"precious source payload").unwrap();
    let vaults = dir.path().join("vaults");
    let sub = vaults.join("sub");
    fs::create_dir_all(&sub).unwrap();

    // 1. --recovery-out == vault path (exact and alternate spelling with .. / Windows case)
    #[cfg(windows)]
    let conflict_targets = vec![
        vaults.join("report.txt.vault"),
        sub.join("..").join("report.txt.vault"),
        vaults.join("REPORT.TXT.VAULT"),
    ];
    #[cfg(not(windows))]
    let conflict_targets = vec![
        vaults.join("report.txt.vault"),
        sub.join("..").join("report.txt.vault"),
    ];

    for target in &conflict_targets {
        let mut err = Vec::new();
        let code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                src.to_str().unwrap(),
                "-o",
                vaults.to_str().unwrap(),
                "--wipe",
                "--recovery-out",
                target.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"GuardPw!1\n".to_vec()),
            &mut Vec::new(),
            &mut err,
            Some(KdfParams::fast_test()),
        );
        assert_ne!(
            code,
            0,
            "expected collision rejection for {}",
            target.display()
        );
        assert!(!vaults.join("report.txt.vault").exists());
        assert_eq!(fs::read(&src).unwrap(), b"precious source payload");
    }

    // 2. --recovery-sheet == vault path (alternate spelling)
    let mut sheet_err = Vec::new();
    let sheet_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--wipe",
            "--recovery-sheet",
            sub.join("..").join("report.txt.vault").to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"GuardPw!1\n".to_vec()),
        &mut Vec::new(),
        &mut sheet_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(sheet_code, 0);
    assert!(!vaults.join("report.txt.vault").exists());
    assert_eq!(fs::read(&src).unwrap(), b"precious source payload");

    // 3. Split mode: --recovery-out / --recovery-sheet conflicting with .001 or .002 part
    for part_name in ["report.txt.vault.001", "report.txt.vault.002"] {
        let mut split_err = Vec::new();
        let split_code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                src.to_str().unwrap(),
                "-o",
                vaults.to_str().unwrap(),
                "--split-mb",
                "1",
                "--wipe",
                "--recovery-out",
                sub.join("..").join(part_name).to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"SplitGuard!1\n".to_vec()),
            &mut Vec::new(),
            &mut split_err,
            Some(KdfParams::fast_test()),
        );
        assert_ne!(
            split_code, 0,
            "expected split part conflict rejection for {part_name}"
        );
        assert!(!vaults.join("report.txt.vault.001").exists());
        assert_eq!(fs::read(&src).unwrap(), b"precious source payload");
    }

    // 4. Existing file targeted by both --recovery-out and --recovery-sheet via different spellings
    //    must fail without modifying the existing file or wiping the source.
    let existing = dir.path().join("keep_existing.txt");
    fs::write(&existing, b"keep-existing-bytes").unwrap();
    let alt_existing = {
        #[cfg(windows)]
        {
            vaults.join("..").join("KEEP_EXISTING.TXT")
        }
        #[cfg(not(windows))]
        {
            vaults.join("..").join("keep_existing.txt")
        }
    };
    let mut dup_err = Vec::new();
    let dup_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--wipe",
            "--recovery-out",
            existing.to_str().unwrap(),
            "--recovery-sheet",
            alt_existing.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"DupAlt!1\n".to_vec()),
        &mut Vec::new(),
        &mut dup_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(dup_code, 0);
    assert_eq!(fs::read(&existing).unwrap(), b"keep-existing-bytes");
    assert_eq!(fs::read(&src).unwrap(), b"precious source payload");

    // 5. --recovery-out pointing to source file or keyfile is rejected without data loss.
    let kf = dir.path().join("vault.key");
    fs::write(&kf, b"keyfile-bytes").unwrap();
    for protected in [&src, &kf] {
        let code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                src.to_str().unwrap(),
                "-o",
                vaults.to_str().unwrap(),
                "--keyfile",
                kf.to_str().unwrap(),
                "--recovery-out",
                protected.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"ProtPw!1\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        );
        assert_ne!(code, 0);
    }
    assert_eq!(fs::read(&src).unwrap(), b"precious source payload");
    assert_eq!(fs::read(&kf).unwrap(), b"keyfile-bytes");

    // 6. Unwritable --recovery-out with --wipe MUST preserve source files!
    let blocker = dir.path().join("not_a_dir");
    fs::write(&blocker, b"regular file blocking dir creation").unwrap();
    let bad_rec = blocker.join("recovery.txt");
    let mut unwritable_err = Vec::new();
    let unwritable_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--wipe",
            "--recovery-out",
            bad_rec.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"Unwritable!1\n".to_vec()),
        &mut Vec::new(),
        &mut unwritable_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(unwritable_code, 0);
    assert_eq!(
        fs::read(&src).unwrap(),
        b"precious source payload",
        "source MUST remain intact when --recovery-out fails to write"
    );

    // 7. Unwritable --recovery-sheet (even when --recovery-out succeeds) with --wipe MUST preserve sources!
    let good_rec = dir.path().join("good_recovery.txt");
    let bad_sheet = blocker.join("sheet.html");
    let mut bad_sheet_err = Vec::new();
    let bad_sheet_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--wipe",
            "--recovery-out",
            good_rec.to_str().unwrap(),
            "--recovery-sheet",
            bad_sheet.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"UnwritableSheet!1\n".to_vec()),
        &mut Vec::new(),
        &mut bad_sheet_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(bad_sheet_code, 0);
    assert_eq!(
        fs::read(&src).unwrap(),
        b"precious source payload",
        "source MUST remain intact when --recovery-sheet fails to write"
    );

    // 8. Best-effort dangling symlink to the would-be vault path is rejected before encryption.
    let vaults_sym = dir.path().join("vaults_sym");
    fs::create_dir_all(&vaults_sym).unwrap();
    let dangling = dir.path().join("dangling_rec.txt");
    let link_target = vaults_sym.join("report.txt.vault");
    #[cfg(unix)]
    let link_ok = std::os::unix::fs::symlink(&link_target, &dangling).is_ok();
    #[cfg(windows)]
    let link_ok = std::os::windows::fs::symlink_file(&link_target, &dangling).is_ok();
    if link_ok {
        let code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                src.to_str().unwrap(),
                "-o",
                vaults_sym.to_str().unwrap(),
                "--wipe",
                "--recovery-out",
                dangling.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"SymGuard!1\n".to_vec()),
            &mut Vec::new(),
            &mut Vec::new(),
            Some(KdfParams::fast_test()),
        );
        assert_ne!(code, 0, "dangling symlink targeting vault must be rejected");
        assert!(!link_target.exists());
        assert_eq!(fs::read(&src).unwrap(), b"precious source payload");
    }
}

#[test]
fn cli_finding3_deterministic_pre_wipe_mutation_preserves_new_and_modified_files() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("docs");
    fs::create_dir_all(&folder).unwrap();
    let unchanged = folder.join("clean.txt");
    let tracked = folder.join("tracked.txt");
    fs::write(&unchanged, b"clean original").unwrap();
    fs::write(&tracked, b"OLD_VERSION_01").unwrap();

    let vaults = dir.path().join("vaults");
    fs::create_dir_all(&vaults).unwrap();

    let added = folder.join("added_late.txt");
    let tracked_hook = tracked.clone();
    let added_hook = added.clone();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_args_with_pre_wipe_hook(
        [
            "rpm-encrypter-cli",
            "encrypt",
            folder.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"PreWipe!1\n".to_vec()),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
        false,
        Some(move || {
            // Deterministically mutate right between packing/commit and wiping:
            fs::write(&added_hook, b"added after packing").unwrap();
            fs::write(&tracked_hook, b"NEW_VERSION_02").unwrap();
        }),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(
        !unchanged.exists(),
        "unchanged archived file should be wiped"
    );
    assert_eq!(
        fs::read(&tracked).unwrap(),
        b"NEW_VERSION_02",
        "modified file's latest contents must be preserved"
    );
    assert_eq!(
        fs::read(&added).unwrap(),
        b"added after packing",
        "newly added file must be preserved"
    );
    assert!(folder.is_dir(), "folder with preserved entries must stay");

    let stderr_txt = String::from_utf8(err).unwrap();
    assert!(
        stderr_txt.contains("Preserved")
            && stderr_txt.contains("tracked.txt")
            && stderr_txt.contains("added_late.txt"),
        "CLI must report preserved files to the user, got: {stderr_txt}"
    );

    // Decrypt vault and confirm it holds the archived original snapshot.
    let restored = dir.path().join("restored");
    fs::create_dir_all(&restored).unwrap();
    let dec_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vaults.join("docs.vault").to_str().unwrap(),
            "-o",
            restored.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"PreWipe!1\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(KdfParams::fast_test()),
    );
    assert_eq!(dec_code, 0);
    assert_eq!(
        fs::read(restored.join("docs/clean.txt")).unwrap(),
        b"clean original"
    );
    assert_eq!(
        fs::read(restored.join("docs/tracked.txt")).unwrap(),
        b"OLD_VERSION_01"
    );
    assert!(!restored.join("docs/added_late.txt").exists());
}

#[test]
fn cli_finding4_wipe_skips_overwrite_for_hard_link_and_preserves_other_name() {
    let dir = tempfile::tempdir().unwrap();
    let dir_a = dir.path().join("dir_a");
    let dir_b = dir.path().join("dir_b");
    let vaults = dir.path().join("vaults");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&vaults).unwrap();

    let payload: Vec<u8> = (0..32_768).map(|i| ((i * 19 + 3) % 251) as u8).collect();
    let selected = dir_a.join("chosen.bin");
    let sibling = dir_b.join("untouched.bin");
    fs::write(&selected, &payload).unwrap();
    fs::hard_link(&selected, &sibling).unwrap();

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            selected.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"CliHardLink!1\n".to_vec()),
        &mut out,
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(!selected.exists(), "selected path should be unlinked");
    assert_eq!(
        fs::read(&sibling).unwrap(),
        payload,
        "unselected hard link must remain byte-for-byte identical"
    );
    let stderr_txt = String::from_utf8(err).unwrap();
    assert!(
        stderr_txt.contains("hard-linked") && stderr_txt.contains("chosen.bin"),
        "CLI must notify user when hard-link overwrite is skipped, got: {stderr_txt}"
    );

    // Vault decrypts cleanly back to original bytes
    let restored = dir.path().join("restored");
    fs::create_dir_all(&restored).unwrap();
    let dec_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vaults.join("chosen.bin.vault").to_str().unwrap(),
            "-o",
            restored.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"CliHardLink!1\n".to_vec()),
        &mut Vec::new(),
        &mut Vec::new(),
        Some(KdfParams::fast_test()),
    );
    assert_eq!(dec_code, 0);
    assert_eq!(fs::read(restored.join("chosen.bin")).unwrap(), payload);
}

#[test]
fn cli_finding5_compressed_and_incompressible_progress_reach_100_without_positive_eta_and_failures_never_do(
) {
    let dir = tempfile::tempdir().unwrap();
    let vaults = dir.path().join("vaults");
    fs::create_dir_all(&vaults).unwrap();

    let size = 8 * 1024 * 1024usize;
    let compressible = dir.path().join("repeat_8m.bin");
    fs::write(&compressible, vec![0x41u8; size]).unwrap();

    let incompressible = dir.path().join("random_8m.bin");
    let mut rand_buf = vec![0u8; size];
    let mut s: u64 = 0xCAFE_BABE_DEAD_BEEF;
    for b in &mut rand_buf {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        *b = (s & 0xFF) as u8;
    }
    fs::write(&incompressible, &rand_buf).unwrap();

    // 1. Both 8 MiB highly compressible & 8 MiB incompressible inputs reach 100% (8.0 MiB / 8.0 MiB)
    //    with NO lingering positive ETA.
    for (label, path, vault_name) in [
        ("compressible", &compressible, "repeat_8m.bin.vault"),
        ("incompressible", &incompressible, "random_8m.bin.vault"),
    ] {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                path.to_str().unwrap(),
                "-o",
                vaults.to_str().unwrap(),
                "--progress",
                "always",
                "--password-stdin",
            ],
            &mut Cursor::new(b"Prog8M!1\n".to_vec()),
            &mut out,
            &mut err,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(code, 0, "{label} stderr: {}", String::from_utf8_lossy(&err));
        let stderr_txt = String::from_utf8(err).unwrap();
        let last_line = stderr_txt
            .lines()
            .rfind(|l| l.starts_with("Encrypting:"))
            .expect("at least one progress line");
        assert!(
            last_line.contains("100%") && last_line.contains("8.0 MiB / 8.0 MiB"),
            "{label}: final progress line must show 100% (8.0 MiB / 8.0 MiB), got: {last_line:?}"
        );
        assert!(
            !last_line.contains("ETA "),
            "{label}: completed progress line must not retain a positive ETA, got: {last_line:?}"
        );

        // Also check decrypt progress on the compressed vault
        let dec_dir = dir.path().join(format!("dec_{label}"));
        fs::create_dir_all(&dec_dir).unwrap();
        let mut dec_err = Vec::new();
        let dec_code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "decrypt",
                vaults.join(vault_name).to_str().unwrap(),
                "-o",
                dec_dir.to_str().unwrap(),
                "--progress",
                "always",
                "--password-stdin",
            ],
            &mut Cursor::new(b"Prog8M!1\n".to_vec()),
            &mut Vec::new(),
            &mut dec_err,
            Some(KdfParams::fast_test()),
        );
        assert_eq!(dec_code, 0);
        let dec_txt = String::from_utf8(dec_err).unwrap();
        let dec_last = dec_txt
            .lines()
            .rfind(|l| l.starts_with("Decrypting:"))
            .expect("decrypt progress line");
        assert!(
            dec_last.contains("100%") && dec_last.contains("8.0 MiB / 8.0 MiB"),
            "{label}: decrypt final line must show 100% (8.0 MiB / 8.0 MiB), got: {dec_last:?}"
        );
        assert!(
            !dec_last.contains("ETA "),
            "{label}: completed decrypt line must not retain a positive ETA, got: {dec_last:?}"
        );
    }

    // 2. Failed encryption (--container-mb 1 for 8 MiB incompressible input) MUST NEVER show 100%
    let mut fail_err = Vec::new();
    let fail_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            incompressible.to_str().unwrap(),
            "-o",
            vaults.to_str().unwrap(),
            "--container-mb",
            "1",
            "--progress",
            "always",
            "--password-stdin",
        ],
        &mut Cursor::new(b"Fail8M!1\n".to_vec()),
        &mut Vec::new(),
        &mut fail_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(fail_code, 1);
    let fail_txt = String::from_utf8(fail_err).unwrap();
    assert!(
        fail_txt.contains("exceeds target container size"),
        "{fail_txt}"
    );
    let mut lines = fail_txt
        .lines()
        .filter(|l| l.starts_with("Encrypting:"))
        .peekable();
    assert!(
        lines.peek().is_some(),
        "missing enabled progress: {fail_txt}"
    );
    for line in lines {
        assert!(
            !line.contains("100%"),
            "failed encryption must never show 100% completion, got: {line:?}"
        );
    }

    // 3. Deterministic CliProgressMeter check: total-1 never rounds to 100%, completed omits ETA
    let t0 = Instant::now();
    let mut meter = CliProgressMeter::new(t0);
    let near_done = meter.update_at(t0 + Duration::from_secs(1), (size as u64) - 1, size as u64);
    assert_eq!(near_done.percent, 99);
    let completed = meter.update_at(t0 + Duration::from_secs(2), size as u64, size as u64);
    assert_eq!(completed.percent, 100);
    assert_eq!(completed.eta, Some(Duration::ZERO));
    let completed_line = format_progress_line("Encrypting", &completed);
    assert!(completed_line.contains("100% (8.0 MiB / 8.0 MiB)"));
    assert!(!completed_line.contains("ETA "));
}

#[test]
fn cli_finding2_and_3_blocks_recovery_inside_source_dirs_without_wipe_and_guards_hidden_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src_folder");
    let hidden_dir = dir.path().join("hidden_folder");
    let out_dir = dir.path().join("vaults");
    fs::create_dir_all(&src_dir).unwrap();
    fs::create_dir_all(&hidden_dir).unwrap();
    fs::create_dir_all(&out_dir).unwrap();

    let important = src_dir.join("important.txt");
    fs::write(&important, b"MY_PRECIOUS_SOURCE_FILE").unwrap();
    let hidden_secret = hidden_dir.join("secret.txt");
    fs::write(&hidden_secret, b"MY_HIDDEN_SOURCE_FILE").unwrap();

    // 1. Without --wipe, --recovery-out and --recovery-sheet targeting an existing file inside
    //    a source directory MUST be rejected before encryption, keeping the source file untouched.
    for flag in ["--recovery-out", "--recovery-sheet"] {
        let mut err = Vec::new();
        let code = run_cli_args(
            [
                "rpm-encrypter-cli",
                "encrypt",
                src_dir.to_str().unwrap(),
                "-o",
                out_dir.to_str().unwrap(),
                flag,
                important.to_str().unwrap(),
                "--password-stdin",
            ],
            &mut Cursor::new(b"NoOverwrite!1\n".to_vec()),
            &mut Vec::new(),
            &mut err,
            Some(KdfParams::fast_test()),
        );
        assert_ne!(
            code,
            0,
            "{flag} inside source folder must fail, stderr: {}",
            String::from_utf8_lossy(&err)
        );
        assert_eq!(fs::read(&important).unwrap(), b"MY_PRECIOUS_SOURCE_FILE");
    }

    // 2. Without --wipe, --recovery-out targeting a file inside --hidden source directory MUST
    //    also be rejected before encryption.
    let mut hid_err = Vec::new();
    let hid_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src_dir.to_str().unwrap(),
            "--hidden",
            hidden_dir.to_str().unwrap(),
            "--container-mb",
            "1",
            "-o",
            out_dir.to_str().unwrap(),
            "--recovery-out",
            hidden_secret.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"OuterPw!1\nHiddenPw!1\n".to_vec()),
        &mut Vec::new(),
        &mut hid_err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(
        hid_code,
        0,
        "recovery target inside hidden source folder must fail, stderr: {}",
        String::from_utf8_lossy(&hid_err)
    );
    assert_eq!(fs::read(&hidden_secret).unwrap(), b"MY_HIDDEN_SOURCE_FILE");
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // 3. Hidden vault with --wipe + deterministic pre-wipe mutation in the hidden folder:
    //    unmodified decoy & hidden files are wiped; modified and late-added hidden files survive.
    let decoy_dir = dir.path().join("decoy_wipe");
    let hid_wipe_dir = dir.path().join("hidden_wipe");
    fs::create_dir_all(&decoy_dir).unwrap();
    fs::create_dir_all(&hid_wipe_dir).unwrap();
    let decoy_clean = decoy_dir.join("decoy.txt");
    let hid_clean = hid_wipe_dir.join("clean.txt");
    let hid_mod = hid_wipe_dir.join("edited.txt");
    let hid_added = hid_wipe_dir.join("late.txt");
    fs::write(&decoy_clean, b"decoy-ok").unwrap();
    fs::write(&hid_clean, b"hidden-ok").unwrap();
    fs::write(&hid_mod, b"hidden-v1").unwrap();

    let hook_mod = hid_mod.clone();
    let hook_added = hid_added.clone();
    let mut hw_err = Vec::new();
    let hw_code = run_cli_args_with_pre_wipe_hook(
        [
            "rpm-encrypter-cli",
            "encrypt",
            decoy_dir.to_str().unwrap(),
            "--hidden",
            hid_wipe_dir.to_str().unwrap(),
            "--container-mb",
            "1",
            "-o",
            out_dir.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"OuterWipe!1\nHiddenWipe!1\n".to_vec()),
        &mut Vec::new(),
        &mut hw_err,
        Some(KdfParams::fast_test()),
        false,
        Some(move || {
            fs::write(&hook_mod, b"hidden-v2-updated").unwrap();
            fs::write(&hook_added, b"hidden-late-file").unwrap();
        }),
    );
    assert_eq!(hw_code, 0, "stderr: {}", String::from_utf8_lossy(&hw_err));
    assert!(!decoy_clean.exists());
    assert!(!decoy_dir.exists());
    assert!(!hid_clean.exists());
    assert_eq!(fs::read(&hid_mod).unwrap(), b"hidden-v2-updated");
    assert_eq!(fs::read(&hid_added).unwrap(), b"hidden-late-file");
    let hw_stderr = String::from_utf8(hw_err).unwrap();
    assert!(hw_stderr.contains("edited.txt"), "stderr: {hw_stderr}");
    assert!(hw_stderr.contains("late.txt"), "stderr: {hw_stderr}");
}

#[test]
fn cli_recovery_files_refuse_overwrite_by_default_and_allow_force() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("doc.txt");
    fs::write(&src, b"important data").unwrap();
    let out_dir = dir.path().join("vaults");
    fs::create_dir_all(&out_dir).unwrap();

    let rec_txt = dir.path().join("existing-rec.txt");
    let rec_html = dir.path().join("existing-sheet.html");
    fs::write(&rec_txt, b"PREVIOUS VAULT RECOVERY PHRASE").unwrap();
    fs::write(&rec_html, b"<html>PREVIOUS SHEET</html>").unwrap();

    // 1) Refuses existing --recovery-out without --force and creates NO vault.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--recovery-out",
            rec_txt.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"NoClobber!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(code, 0);
    assert!(String::from_utf8_lossy(&err).contains("--force"));
    assert_eq!(
        fs::read(&rec_txt).unwrap(),
        b"PREVIOUS VAULT RECOVERY PHRASE"
    );
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // 2) Refuses existing --recovery-sheet without --force and creates NO vault.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--recovery-sheet",
            rec_html.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"NoClobber!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(code, 0);
    assert!(String::from_utf8_lossy(&err).contains("--force"));
    assert_eq!(fs::read(&rec_html).unwrap(), b"<html>PREVIOUS SHEET</html>");
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // 3) Rejects non-directory parent path BEFORE creating any vault.
    let not_a_dir = dir.path().join("regular_file");
    fs::write(&not_a_dir, b"not a directory").unwrap();
    let bad_rec = not_a_dir.join("rec.txt");
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--recovery-out",
            bad_rec.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"NoClobber!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(code, 0);
    assert_eq!(fs::read_dir(&out_dir).unwrap().count(), 0);

    // 4) Succeeds when --force is explicitly passed.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--recovery-out",
            rec_txt.to_str().unwrap(),
            "--recovery-sheet",
            rec_html.to_str().unwrap(),
            "--force",
            "--password-stdin",
        ],
        &mut Cursor::new(b"ForceOk!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    let new_phrase = fs::read_to_string(&rec_txt).unwrap();
    assert_eq!(new_phrase.split_whitespace().count(), 24);
    assert!(fs::read_to_string(&rec_html)
        .unwrap()
        .contains("Emergency Recovery Sheet"));

    // 5) Standalone `recovery-sheet -o` refuses overwrite without --force and succeeds with --force.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "recovery-sheet",
            "-o",
            rec_html.to_str().unwrap(),
            "--recovery-stdin",
        ],
        &mut Cursor::new(format!("{}\n", new_phrase.trim()).into_bytes()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(code, 0);
    assert!(String::from_utf8_lossy(&err).contains("--force"));

    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "recovery-sheet",
            "-o",
            rec_html.to_str().unwrap(),
            "--recovery-stdin",
            "--force",
        ],
        &mut Cursor::new(format!("{}\n", new_phrase.trim()).into_bytes()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
}

#[test]
fn cli_post_encrypt_recovery_write_failure_prints_phrase_and_skips_wipe() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("keep_me.txt");
    fs::write(&src, b"precious plaintext").unwrap();
    let out_dir = dir.path().join("vaults");
    fs::create_dir_all(&out_dir).unwrap();

    let rec_txt = dir.path().join("rec.txt");
    let rec_sheet = dir.path().join("sheet.html");
    let race_sheet = rec_sheet.clone();

    // Simulate a TOCTOU conflict appearing at --recovery-sheet AFTER encryption commits.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let code = run_cli_args_with_hooks(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--wipe",
            "--recovery-out",
            rec_txt.to_str().unwrap(),
            "--recovery-sheet",
            rec_sheet.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"PhraseSafe!1\n".to_vec()),
        &mut stdout,
        &mut stderr,
        Some(KdfParams::fast_test()),
        false,
        Some(move || {
            fs::write(&race_sheet, b"CONCURRENT FILE").unwrap();
        }),
        None::<fn()>,
    );
    assert_ne!(code, 0);
    // Source file MUST NOT be wiped when recovery output fails.
    assert_eq!(fs::read(&src).unwrap(), b"precious plaintext");
    // Concurrent file at rec_sheet MUST NOT be clobbered.
    assert_eq!(fs::read(&rec_sheet).unwrap(), b"CONCURRENT FILE");
    // rec_txt DID succeed and stdout MUST report both rec_txt AND the 24-word fallback phrase!
    assert!(rec_txt.is_file());
    let rec_phrase = fs::read_to_string(&rec_txt).unwrap();
    let stdout_str = String::from_utf8(stdout).unwrap();
    assert!(
        stdout_str.contains(rec_phrase.trim()),
        "recovery phrase missing from stdout fallback:\n{stdout_str}"
    );
    assert!(
        stdout_str.contains(&rec_txt.display().to_string()),
        "succeeded --recovery-out path should still be reported:\n{stdout_str}"
    );
    // Verify the printed phrase actually decrypts the created vault!
    let vault_path = out_dir.join("keep_me.txt.vault");
    let dec_dir = dir.path().join("restored");
    fs::create_dir_all(&dec_dir).unwrap();
    let mut dec_err = Vec::new();
    let dec_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            vault_path.to_str().unwrap(),
            "-o",
            dec_dir.to_str().unwrap(),
            "--recovery-stdin",
        ],
        &mut Cursor::new(format!("{}\n", rec_phrase.trim()).into_bytes()),
        &mut Vec::new(),
        &mut dec_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(dec_code, 0, "stderr: {}", String::from_utf8_lossy(&dec_err));
    assert_eq!(
        fs::read(dec_dir.join("keep_me.txt")).unwrap(),
        b"precious plaintext"
    );
}

#[test]
fn encrypt_flushes_words_or_shares_before_wipe_and_preserves_sources_on_output_failure() {
    use std::cell::Cell;
    use std::io::{self, Write};

    struct Output<'a> {
        bytes: Vec<u8>,
        flushed: &'a Cell<usize>,
        failure: &'a str,
    }
    impl Write for Output<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.failure == "write" {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.bytes.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            if self.failure == "flush" {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            self.flushed.set(self.bytes.len());
            Ok(())
        }
    }

    for (mode, failure) in [
        ("plain", ""),
        ("hidden", ""),
        ("shares", ""),
        ("plain", "write"),
        ("hidden", "flush"),
        ("shares", "flush"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("outer");
        let hidden = dir.path().join("inner");
        fs::write(&src, "original").unwrap();
        let mut args = vec![
            "cli",
            "encrypt",
            src.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
            "--allow-weak-password",
        ];
        if mode == "hidden" {
            fs::write(&hidden, "inner").unwrap();
            args.extend(["--hidden", hidden.to_str().unwrap(), "--container-mb", "1"]);
        } else if mode == "shares" {
            args.extend(["--recovery-shares", "2/3"]);
        }
        let flushed = Cell::new(0);
        let mut out = Output {
            bytes: Vec::new(),
            flushed: &flushed,
            failure,
        };
        let mut err = Vec::new();
        let mut before_wipe = None;
        let code = run_cli_args_with_pre_wipe_hook(
            args,
            &mut Cursor::new("pw\nother\n"),
            &mut out,
            &mut err,
            Some(KdfParams::fast_test()),
            false,
            Some(|| before_wipe = Some(flushed.get())),
        );
        let stdout = std::str::from_utf8(&out.bytes).unwrap();
        let stderr = std::str::from_utf8(&err).unwrap();
        let vault = dir.path().join("outer.vault");
        assert!(vault.is_file());
        if failure.is_empty() {
            assert_eq!(code, 0);
            assert_eq!(before_wipe, Some(stdout.len()));
            assert!(!src.exists() && !hidden.exists());
            if mode == "shares" {
                assert_eq!(stdout.lines().count(), 3);
                assert!(stdout
                    .lines()
                    .all(|l| rpm_core::decode_recovery_share(l).is_ok()));
                assert_eq!(stderr.matches("Encrypted:").count(), 1);
                continue;
            }
            assert_eq!(stdout.matches("Encrypted:").count(), 1);
            assert!(!stderr
                .lines()
                .any(|l| rpm_core::mnemonic_to_entropy(l).is_ok()));
        } else {
            assert_eq!(code, 1);
            assert!(before_wipe.is_none());
            assert_eq!(fs::read(src).unwrap(), b"original");
            if mode == "hidden" {
                assert_eq!(fs::read(hidden).unwrap(), b"inner");
            }
            if mode == "shares" {
                assert!(stdout
                    .lines()
                    .all(|l| rpm_core::decode_recovery_share(l).is_ok()));
            }
        }
        let words = if failure.is_empty() { stdout } else { stderr };
        let label = if mode == "hidden" {
            "Outer vault recovery phrase"
        } else {
            "Recovery phrase"
        };
        assert_eq!(words.matches(label).count(), 1);
        let mut keys = words
            .lines()
            .filter_map(|l| rpm_core::mnemonic_to_entropy(l).ok());
        let key = keys.next().unwrap();
        assert!(keys.next().is_none());
        rpm_core::unlock_seekable(
            &mut rpm_storage::open_vault_reader(&vault).unwrap(),
            rpm_core::Auth::RecoveryKey(&key),
        )
        .unwrap();
    }
}

#[test]
fn cli_wipe_aborts_if_post_encryption_vault_verification_fails() {
    // 1) Single vault corrupted right before wipe -> source preserved.
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("secret.txt");
    fs::write(&src, b"must survive bad disk write").unwrap();
    let out_dir = dir.path().join("vaults");
    fs::create_dir_all(&out_dir).unwrap();
    let vault_path = out_dir.join("secret.txt.vault");
    let vault_corrupt = vault_path.clone();

    let mut err = Vec::new();
    let code = run_cli_args_with_pre_wipe_hook(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"VerifyWipe!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
        false,
        Some(move || {
            let mut bytes = fs::read(&vault_corrupt).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0xFF;
            fs::write(&vault_corrupt, bytes).unwrap();
        }),
    );
    assert_ne!(code, 0);
    let err_str = String::from_utf8_lossy(&err);
    assert!(
        err_str.contains("aborting --wipe"),
        "expected aborting --wipe message, got: {err_str}"
    );
    assert_eq!(
        fs::read(&src).unwrap(),
        b"must survive bad disk write",
        "source file MUST be preserved when vault verification fails"
    );

    // 2) Hidden vault trailing mini-header corrupted right before wipe -> both compartments preserved.
    let decoy = dir.path().join("decoy.txt");
    let hidden = dir.path().join("hidden.txt");
    fs::write(&decoy, b"decoy-intact").unwrap();
    fs::write(&hidden, b"hidden-intact").unwrap();
    let h_out = dir.path().join("hidden_vaults");
    fs::create_dir_all(&h_out).unwrap();
    let h_vault = h_out.join("decoy.txt.vault");
    let h_corrupt = h_vault.clone();

    let mut h_err = Vec::new();
    let h_code = run_cli_args_with_pre_wipe_hook(
        [
            "rpm-encrypter-cli",
            "encrypt",
            decoy.to_str().unwrap(),
            "--hidden",
            hidden.to_str().unwrap(),
            "--container-mb",
            "1",
            "-o",
            h_out.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"DecoyVerify!1\nHiddenVerify!2\n".to_vec()),
        &mut Vec::new(),
        &mut h_err,
        Some(KdfParams::fast_test()),
        false,
        Some(move || {
            let mut bytes = fs::read(&h_corrupt).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 0x01;
            fs::write(&h_corrupt, bytes).unwrap();
        }),
    );
    assert_ne!(h_code, 0);
    assert_eq!(fs::read(&decoy).unwrap(), b"decoy-intact");
    assert_eq!(fs::read(&hidden).unwrap(), b"hidden-intact");

    // 3) Split vault missing/corrupted part right before wipe -> source preserved.
    let split_src = dir.path().join("big.bin");
    fs::write(&split_src, vec![0x5Au8; 1_600_000]).unwrap();
    let s_out = dir.path().join("split_vaults");
    fs::create_dir_all(&s_out).unwrap();
    let part2 = s_out.join("big.bin.vault.002");
    let part2_rm = part2.clone();

    let mut s_err = Vec::new();
    let s_code = run_cli_args_with_pre_wipe_hook(
        [
            "rpm-encrypter-cli",
            "encrypt",
            split_src.to_str().unwrap(),
            "--no-compress",
            "--split-mb",
            "1",
            "-o",
            s_out.to_str().unwrap(),
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"SplitVerify!1\n".to_vec()),
        &mut Vec::new(),
        &mut s_err,
        Some(KdfParams::fast_test()),
        false,
        Some(move || {
            fs::remove_file(&part2_rm).unwrap();
        }),
    );
    assert_ne!(s_code, 0);
    assert!(
        split_src.is_file(),
        "split source MUST be preserved when part 2 disappears"
    );
}

#[test]
fn cli_expensive_kdf_requires_opt_in_across_decrypt_inspect_rekey_and_diff() {
    use rpm_core::{EncryptOptions, UNCONFIRMED_MAX_KDF_ITERATIONS};
    use rpm_storage::encrypt_sources_v5;
    use std::sync::{atomic::AtomicBool, Arc};

    let dir = tempfile::tempdir().unwrap();
    let f1 = dir.path().join("alpha.txt");
    let f2 = dir.path().join("beta.txt");
    fs::write(&f1, b"alpha-content").unwrap();
    fs::write(&f2, b"beta-content").unwrap();

    let expensive_kdf = KdfParams {
        memory_kib: 8 * 1024,
        iterations: UNCONFIRMED_MAX_KDF_ITERATIONS + 1,
        parallelism: 1,
    };
    let opts = EncryptOptions {
        kdf: expensive_kdf,
        compressed: false,
        ..Default::default()
    };

    let v1 = dir.path().join("v1.vault");
    let v2 = dir.path().join("v2.vault");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&f1),
        &v1,
        b"ExpKdf!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();
    encrypt_sources_v5(
        std::slice::from_ref(&f2),
        &v2,
        b"ExpKdf!2",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    // 1. inspect: blocked without --allow-expensive-kdf, succeeds with it.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "inspect",
            v1.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        None,
    );
    assert_ne!(code, 0);
    assert!(
        String::from_utf8_lossy(&err).contains("--allow-expensive-kdf"),
        "expected hint in stderr, got: {}",
        String::from_utf8_lossy(&err)
    );

    let mut out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "inspect",
            v1.to_str().unwrap(),
            "--allow-expensive-kdf",
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\n".to_vec()),
        &mut out,
        &mut err,
        None,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(String::from_utf8_lossy(&out).contains("alpha.txt"));

    // 2. decrypt: blocked without --allow-expensive-kdf, succeeds with it.
    let dec_out = dir.path().join("dec_out");
    fs::create_dir_all(&dec_out).unwrap();
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            v1.to_str().unwrap(),
            "-o",
            dec_out.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        None,
    );
    assert_ne!(code, 0);
    assert!(String::from_utf8_lossy(&err).contains("--allow-expensive-kdf"));

    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "decrypt",
            v1.to_str().unwrap(),
            "-o",
            dec_out.to_str().unwrap(),
            "--allow-expensive-kdf",
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        None,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert_eq!(
        fs::read(dec_out.join("alpha.txt")).unwrap(),
        b"alpha-content"
    );

    // 3. diff: blocked without --allow-expensive-kdf, succeeds with it.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "diff",
            v1.to_str().unwrap(),
            v2.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\nExpKdf!2\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        None,
    );
    assert_ne!(code, 0);
    assert!(String::from_utf8_lossy(&err).contains("--allow-expensive-kdf"));

    let mut diff_out = Vec::new();
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "diff",
            v1.to_str().unwrap(),
            v2.to_str().unwrap(),
            "--allow-expensive-kdf",
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\nExpKdf!2\n".to_vec()),
        &mut diff_out,
        &mut err,
        None,
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
    assert!(String::from_utf8_lossy(&diff_out).contains("beta.txt"));

    // 4. rekey: blocked without --allow-expensive-kdf, succeeds with it.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "rekey",
            v1.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\nRekeyed!2\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(code, 0);
    assert!(String::from_utf8_lossy(&err).contains("--allow-expensive-kdf"));

    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "rekey",
            v1.to_str().unwrap(),
            "--allow-expensive-kdf",
            "--password-stdin",
        ],
        &mut Cursor::new(b"ExpKdf!1\nRekeyed!2\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
}

#[test]
fn cli_skipped_symlink_emits_warning_and_strict_mode_aborts() {
    let dir = tempfile::tempdir().unwrap();
    let src_folder = dir.path().join("with_link");
    fs::create_dir_all(&src_folder).unwrap();
    fs::write(src_folder.join("keep.txt"), b"keep-me").unwrap();

    let target_dir = dir.path().join("outside_target");
    fs::create_dir_all(&target_dir).unwrap();
    fs::write(target_dir.join("secret.txt"), b"outside").unwrap();
    let link_path = src_folder.join("escaped_link");

    #[cfg(unix)]
    let link_created = std::os::unix::fs::symlink(&target_dir, &link_path).is_ok();
    #[cfg(windows)]
    let link_created = std::os::windows::fs::symlink_dir(&target_dir, &link_path).is_ok()
        || std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                link_path.to_str().unwrap(),
                target_dir.to_str().unwrap(),
            ])
            .output()
            .is_ok_and(|o| o.status.success());

    assert!(
        link_created,
        "test requires symlink or NTFS directory junction creation"
    );

    // 1. Default mode: succeeds, emits skip warning + summary on stderr.
    let out_warn = dir.path().join("out_warn");
    fs::create_dir_all(&out_warn).unwrap();
    let mut err_warn = Vec::new();
    let code_warn = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src_folder.to_str().unwrap(),
            "-o",
            out_warn.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"SkipWarn!1\n".to_vec()),
        &mut Vec::new(),
        &mut err_warn,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(
        code_warn,
        0,
        "stderr: {}",
        String::from_utf8_lossy(&err_warn)
    );
    let warn_text = String::from_utf8_lossy(&err_warn);
    assert!(
        warn_text.contains("Warning:") && warn_text.contains("skipped"),
        "expected skipped item warning in stderr, got: {warn_text}"
    );
    assert!(out_warn.join("with_link.vault").is_file());

    // 2. --strict mode: aborts with non-zero exit code, creates NO vault, preserves sources.
    let out_strict = dir.path().join("out_strict");
    fs::create_dir_all(&out_strict).unwrap();
    let mut err_strict = Vec::new();
    let code_strict = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src_folder.to_str().unwrap(),
            "-o",
            out_strict.to_str().unwrap(),
            "--strict",
            "--wipe",
            "--password-stdin",
        ],
        &mut Cursor::new(b"SkipStrict!1\n".to_vec()),
        &mut Vec::new(),
        &mut err_strict,
        Some(KdfParams::fast_test()),
    );
    assert_ne!(code_strict, 0);
    let strict_text = String::from_utf8_lossy(&err_strict);
    assert!(
        strict_text.contains("--strict") && strict_text.contains("skipped"),
        "expected --strict failure reason in stderr, got: {strict_text}"
    );
    assert!(
        !out_strict.join("with_link.vault").exists(),
        "--strict must not leave a created vault behind when items were skipped"
    );
    assert_eq!(
        fs::read(src_folder.join("keep.txt")).unwrap(),
        b"keep-me",
        "--strict abort must never wipe sources"
    );
}

#[test]
fn cli_weak_password_policy_rekey_security_note_and_passwordless_inspect() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("doc.txt");
    let hidden = dir.path().join("hid.txt");
    fs::write(&src, b"weak-policy-check").unwrap();
    fs::write(&hidden, b"hidden-weak-check").unwrap();
    let out_dir = dir.path().join("out");
    fs::create_dir_all(&out_dir).unwrap();

    // 1. Encrypt with weak password fails without --allow-weak-password and leaves no vault.
    let mut err = Vec::new();
    let code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"12345\n".to_vec()),
        &mut Vec::new(),
        &mut err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code, 1);
    let err_txt = String::from_utf8_lossy(&err);
    assert!(
        err_txt.contains("--allow-weak-password"),
        "expected weak password hint, got: {err_txt}"
    );
    assert!(!out_dir.join("doc.txt.vault").exists());

    // 2. Hidden encrypt with strong outer + weak hidden password also refuses without --allow-weak-password.
    let mut err_h = Vec::new();
    let code_h = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "--hidden",
            hidden.to_str().unwrap(),
            "--container-mb",
            "1",
            "-o",
            out_dir.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"StrongOuter!2026#\nabc\n".to_vec()),
        &mut Vec::new(),
        &mut err_h,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code_h, 1);
    assert!(String::from_utf8_lossy(&err_h).contains("--allow-weak-password"));
    assert!(!out_dir.join("doc.txt.vault").exists());

    // 3. Encrypt with --allow-weak-password succeeds intentionally.
    let mut err_ok = Vec::new();
    let code_ok = run_cli_args(
        [
            "rpm-encrypter-cli",
            "encrypt",
            src.to_str().unwrap(),
            "-o",
            out_dir.to_str().unwrap(),
            "--allow-weak-password",
            "--password-stdin",
        ],
        &mut Cursor::new(b"12345\n".to_vec()),
        &mut Vec::new(),
        &mut err_ok,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(code_ok, 0, "stderr: {}", String::from_utf8_lossy(&err_ok));
    let vault = out_dir.join("doc.txt.vault");
    assert!(vault.is_file());

    // 4. Passwordless inspect --integrity-only explicitly states AEAD is NOT authenticated (#20.10).
    let mut int_out = Vec::new();
    let int_code = run_cli_args(
        [
            "rpm-encrypter-cli",
            "inspect",
            vault.to_str().unwrap(),
            "--integrity-only",
        ],
        &mut Cursor::new(Vec::new()),
        &mut int_out,
        &mut Vec::new(),
        Some(KdfParams::fast_test()),
    );
    assert_eq!(int_code, 0);
    let int_txt = String::from_utf8_lossy(&int_out);
    assert!(
        int_txt.contains("passwordless") && int_txt.contains("AEAD ciphertext NOT authenticated"),
        "expected explicit passwordless non-AEAD wording, got: {int_txt}"
    );

    // 5. Rekey with weak new password refuses without --allow-weak-password, succeeds with it,
    //    and prints the DEK/recovery persistence warning (#8).
    let mut rek_err = Vec::new();
    let rek_fail = run_cli_args(
        [
            "rpm-encrypter-cli",
            "rekey",
            vault.to_str().unwrap(),
            "--password-stdin",
        ],
        &mut Cursor::new(b"12345\npassword\n".to_vec()),
        &mut Vec::new(),
        &mut rek_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(rek_fail, 1);
    assert!(String::from_utf8_lossy(&rek_err).contains("--allow-weak-password"));

    let mut rek_ok_err = Vec::new();
    let rek_ok = run_cli_args(
        [
            "rpm-encrypter-cli",
            "rekey",
            vault.to_str().unwrap(),
            "--allow-weak-password",
            "--password-stdin",
        ],
        &mut Cursor::new(b"12345\npassword\n".to_vec()),
        &mut Vec::new(),
        &mut rek_ok_err,
        Some(KdfParams::fast_test()),
    );
    assert_eq!(rek_ok, 0);
    let note = String::from_utf8_lossy(&rek_ok_err);
    assert!(
        note.contains("DEK") && note.contains("recovery"),
        "expected rekey DEK/recovery persistence note on stderr, got: {note}"
    );
}

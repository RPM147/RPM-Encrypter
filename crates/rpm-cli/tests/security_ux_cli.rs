fn run(args: &[&str]) -> (i32, String) {
    let mut out = Vec::new();
    let code = rpm_cli::run_cli_args(
        std::iter::once("rpm").chain(args.iter().copied()),
        &mut std::io::empty(),
        &mut out,
        &mut Vec::new(),
        None,
    );
    (code, String::from_utf8(out).unwrap())
}

#[test]
fn passwords_keep_defaults_and_reject_mixed_options() {
    let (code, pw) = run(&["password"]);
    assert_eq!(code, 0);
    assert_eq!(pw.lines().next().unwrap().len(), 24);
    assert!(pw.contains("Strength score:"));
    let (_, pw) = run(&["password", "--length", "16", "--no-symbols"]);
    let first = pw.lines().next().unwrap();
    assert_eq!(first.len(), 16);
    assert!(first.bytes().all(|b| b.is_ascii_alphanumeric()));
    let (_, words) = run(&["password", "--diceware"]);
    assert_eq!(words.trim().split('-').count(), 6);
    let (_, words) = run(&["password", "--diceware", "--words", "4", "--separator", "."]);
    assert_eq!(words.trim().split('.').count(), 4);
    for args in [
        &["password", "--diceware", "--no-symbols"][..],
        &["password", "--diceware", "--length", "16"],
        &["password", "--words", "4"],
        &["password", "--separator", "_"],
    ] {
        assert_eq!(run(args).0, 2);
    }
    assert_ne!(run(&["password", "--diceware", "--words", "3"]).0, 0);
}

#[test]
fn binary_keyfile_is_exclusive_by_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secret.key");
    let mut args = vec!["keyfile", "-o", path.to_str().unwrap()];
    let (code, out) = run(&args);
    assert_eq!(code, 0);
    assert_eq!(
        out.trim(),
        format!("Keyfile saved: {} (4096 bytes)", path.display())
    );
    assert_eq!(path.metadata().unwrap().len(), 4096);
    assert_ne!(run(&args).0, 0);
    args.extend(["--force", "--bytes", "64"]);
    assert_eq!(run(&args).0, 0);
    assert_eq!(path.metadata().unwrap().len(), 64);
}

#[test]
fn benchmark_json_and_human_output() {
    let (code, out) = run(&["bench-kdf", "--target-ms", "1", "--json"]);
    assert_eq!(code, 0);
    let result: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(result["target_ms"], 200);
    assert_eq!(result["recommended"]["parallelism"], 4);
    assert_eq!(result["stealth_fixed"], true);
    let (_, out) = run(&["bench-kdf", "--target-ms", "200"]);
    assert!(out.contains("Measured:") && out.contains("Stealth"));
}

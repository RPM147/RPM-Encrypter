//! Windows PowerShell can send an invisible byte order mark in front of piped text.
use rpm_core::{EncryptOptions, KdfParams};
use std::{fs, io::Cursor, path::Path, sync::Arc};

const MARK: &str = "\u{feff}";
const PW: &str = "Piped-Secret-4821";

fn run(args: &[&str], input: &str) -> (i32, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let args = [&["cli"], args].concat();
    let mut input = Cursor::new(input.as_bytes().to_vec());
    let fast = Some(KdfParams::fast_test());
    let code = rpm_cli::run_cli_args(args, &mut input, &mut out, &mut err, fast);
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (code, text(out), text(err))
}

fn path(dir: &Path, name: &str) -> String {
    dir.join(name).to_str().unwrap().to_owned()
}

/// A vault of an older version, whose password really begins with the mark.
fn old_vault(dir: &Path) -> String {
    let source = dir.join("doc.txt");
    fs::write(&source, b"content").unwrap();
    let vault = dir.join("old.vault");
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        ..Default::default()
    };
    let password = format!("{MARK}{PW}");
    let quiet = Arc::new(|_, _| {});
    rpm_storage::encrypt_sources_v5(
        &[source],
        &vault,
        password.as_bytes(),
        &opts,
        quiet,
        Arc::default(),
        |_| {},
    )
    .unwrap();
    vault.to_str().unwrap().to_owned()
}

#[test]
fn a_new_password_never_contains_the_mark() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("doc.txt"), b"content").unwrap();
    let (source, out) = (path(dir.path(), "doc.txt"), path(dir.path(), ""));
    let marked = format!("{MARK}{PW}\r\n");
    let args = ["encrypt", &source, "-o", &out, "--password-stdin"];
    let (code, _, err) = run(&args, &marked);
    assert_eq!(code, 0, "{err}");
    let vault = path(dir.path(), "doc.txt.vault");
    for input in [marked.as_str(), PW] {
        let (code, _, err) = run(&["inspect", &vault, "--password-stdin"], input);
        assert_eq!(code, 0, "{err}");
        assert!(!err.contains("byte order mark"), "{err}");
    }
    let (code, _, err) = run(
        &["encrypt", &source, "-o", &out, "--password-stdin"],
        &format!("{MARK}\n"),
    );
    assert_eq!(code, 1);
    assert!(err.contains("empty"), "{err}");
}

#[test]
fn every_command_still_opens_a_vault_that_was_made_with_the_mark() {
    let dir = tempfile::tempdir().unwrap();
    let vault = old_vault(dir.path());
    let folder = path(dir.path(), "out");
    fs::create_dir(&folder).unwrap();
    let new = path(dir.path(), "new.txt");
    fs::write(&new, b"new").unwrap();
    let marked = format!("{MARK}{PW}\n");
    let twice = format!("{marked}{marked}");
    let commands: [(&[&str], &str); 5] = [
        (&["inspect", &vault, "--password-stdin"], &marked),
        (&["cat", &vault, "doc.txt", "--password-stdin"], &marked),
        (
            &["decrypt", &vault, "-o", &folder, "--password-stdin"],
            &marked,
        ),
        (&["diff", &vault, &vault, "--password-stdin"], &twice),
        (
            &["update", &vault, "--add", &new, "--password-stdin"],
            &marked,
        ),
    ];
    for (args, input) in commands {
        // Typed by hand, the password cannot contain the mark.
        let typed = input.replace(MARK, "");
        let (code, ..) = run(args, &typed);
        assert_eq!(code, 2, "{args:?}");
        let (code, _, err) = run(args, input);
        assert_eq!(code, 0, "{args:?} {err}");
        assert!(
            err.contains("byte order mark") && err.contains("rekey"),
            "{err}"
        );
    }
    assert_eq!(
        fs::read(Path::new(&folder).join("doc.txt")).unwrap(),
        b"content"
    );

    // A wrong password stays wrong, and a new password opens the vault from every shell.
    let wrong = format!("{MARK}wrong\n");
    let (code, _, err) = run(&["inspect", &vault, "--password-stdin"], &wrong);
    assert_eq!(code, 2);
    assert!(!err.contains("byte order mark"), "{err}");
    let both = format!("{MARK}{PW}\n{PW}\n");
    let (code, _, err) = run(&["rekey", &vault, "--password-stdin"], &both);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) = run(&["inspect", &vault, "--password-stdin"], PW);
    assert_eq!(code, 0, "{err}");
}

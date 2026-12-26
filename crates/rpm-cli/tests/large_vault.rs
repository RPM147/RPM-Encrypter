//! A vault with more contents than versions before 4.12.0 could open. The large file is empty
//! space, so it needs no room on the disk, but every step has to read all of it.
#[path = "support/process.rs"]
mod process;
use process::{cli, Case, PW};
use std::{
    fs::{self, File},
    io::Write,
    process::{Command, Stdio},
};

const GIB: u64 = 1024 * 1024 * 1024;

/// Runs without a time limit. Returns both outputs.
fn run(c: &Case, args: &[&str]) -> (String, String) {
    let mut child = Command::new(cli())
        .current_dir(c.path(""))
        .args(args)
        .arg("--password-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(stdin, "{PW}").unwrap();
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).unwrap();
    let (out, err) = (text(output.stdout), text(output.stderr));
    assert!(output.status.success(), "{args:?}: {err}");
    (out, err)
}

fn hole(c: &Case, len: u64) {
    let file = File::create(c.path("data/big.bin")).unwrap();
    #[cfg(windows)]
    assert!(Command::new("fsutil")
        .args(["sparse", "setflag"])
        .arg(c.path("data/big.bin"))
        .status()
        .unwrap()
        .success());
    file.set_len(len).unwrap();
}

fn case(len: u64) -> Case {
    let c = Case::new();
    for folder in ["data", "out"] {
        fs::create_dir(c.path(folder)).unwrap();
    }
    hole(&c, len);
    // The small file comes after the large one.
    fs::write(c.path("data/z.txt"), "first").unwrap();
    c
}

const NOTE: &str = "before 4.12.0 cannot open";

#[test]
#[ignore = "reads 64 GiB"]
fn exactly_64_gib_of_contents_get_no_note() {
    let c = case(64 * GIB - 5);
    let (_, err) = run(&c, &["encrypt", "data"]);
    assert!(!err.contains(NOTE), "{err}");
}

#[test]
#[ignore = "reads 65 GiB several times"]
fn more_than_64_gib_of_contents() {
    let c = case(65 * GIB);
    let plain = std::env::var_os("RPM_TEST_NO_COMPRESS").is_some();
    let mut args = vec!["encrypt", "data"];
    if plain {
        args.push("--no-compress");
    }
    let (_, err) = run(&c, &args);
    assert!(err.contains(NOTE), "{err}");
    let (out, _) = run(&c, &["cat", "data.vault", "data/z.txt"]);
    assert_eq!(out, "first");
    if plain {
        return;
    }

    fs::write(c.path("data/z.txt"), "second").unwrap();
    let (out, err) = run(&c, &["update", "data.vault", "--sync", "data", "--yes"]);
    assert!(
        out.contains("~ data/z.txt") && out.contains("1 unchanged"),
        "{out}"
    );
    assert!(err.contains(NOTE), "{err}");
    let only = ["decrypt", "data.vault", "--only", "data/z.txt", "-o", "out"];
    run(&c, &only);
    assert_eq!(fs::read(c.path("out/data/z.txt")).unwrap(), b"second");
    assert!(!c.path("out/data/big.bin").exists());
}

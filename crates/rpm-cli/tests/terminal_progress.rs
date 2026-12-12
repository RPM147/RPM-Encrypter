//! Run with --nocapture in a console for the live stderr path (including ConPTY).
use std::{
    fs,
    io::{IsTerminal, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[test]
fn executable_finishes_with_worker_progress() {
    let tty = std::io::stderr().is_terminal();
    eprintln!("Inherited stderr is a terminal: {tty}");
    for inherit in [false, true] {
        if inherit && !tty {
            continue;
        }
        for mode in ["auto", "always", "never"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path();
            let src = root.join("input.txt");
            fs::write(&src, vec![42; 100_000]).unwrap();
            let run = |op: &str, path: &std::path::Path, pass: &[u8], code: i32| {
                let mut child = Command::new(env!("CARGO_BIN_EXE_rpm-encrypter-cli"))
                    .arg(op)
                    .args((op == "encrypt" && code == 1).then_some("--strict"))
                    .arg(path)
                    .arg("-o")
                    .arg(root)
                    .args(["--password-stdin", "--progress", mode])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(if inherit {
                        Stdio::inherit()
                    } else {
                        Stdio::null()
                    })
                    .spawn()
                    .unwrap();
                child.stdin.take().unwrap().write_all(pass).unwrap();
                let start = Instant::now();
                loop {
                    if let Some(status) = child.try_wait().unwrap() {
                        assert_eq!(status.code(), Some(code), "{op} {mode}");
                        break;
                    }
                    if start.elapsed() > Duration::from_secs(20) {
                        let _ = child.kill();
                        let _ = child.wait();
                        panic!("timeout {op} {mode} tty={inherit}")
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            };
            let pw = b"Z81Foo_never$6!zz\n";
            run("encrypt", &src, pw, 0);
            let vault = fs::read_dir(root)
                .unwrap()
                .flatten()
                .map(|e| e.path())
                .find(|p| p.extension().is_some_and(|x| x == "vault"))
                .unwrap();
            run("decrypt", &vault, pw, 0);
            if mode == "auto" {
                run("decrypt", &vault, b"bad\n", 2);
                let folder = root.join("strict");
                fs::create_dir(&folder).unwrap();
                fs::copy(&src, folder.join("a")).unwrap();
                let link = folder.join("z");
                #[cfg(windows)]
                let linked = std::os::windows::fs::symlink_file(&src, &link);
                #[cfg(unix)]
                let linked = std::os::unix::fs::symlink(&src, &link);
                if linked.is_ok() {
                    run("encrypt", &folder, pw, 1);
                    assert!(!root.join("strict.vault").exists());
                }
            }
        }
    }
}

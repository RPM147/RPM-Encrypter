//! Failures seen by a user of the real program: interrupted, killed and concurrent
//! commands, files locked by other programs, links and permissions.
#[path = "support/process.rs"]
mod process;

use process::{exclusive, skip, until_reached, words, Case, NEW_PW, PW};
use std::fs;

#[test]
fn concurrent_updates_never_lose_a_file() {
    let _one = exclusive();
    until_reached(&[40, 160, 480], |c, mib| {
        c.write("base/b.txt", "x");
        c.write_big("a.bin", 8, 1);
        c.write_big("b.bin", mib, 2);
        c.encrypt(&["base"]);
        let update = ["update", "base.vault", "--password-stdin", "--add"];
        let first = c.start(&[&update[..], &["b.bin"]].concat(), &[PW]);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let second = c.start(&[&update[..], &["a.bin", "--wipe"]].concat(), &[PW]);
        let results = [("b.bin", first.finish()), ("a.bin", second.finish())];

        let listing = c.listing("base.vault", PW).expect("the vault opens");
        let mut done = 0;
        for (name, result) in &results {
            let ok = result.code == Some(0);
            done += usize::from(ok);
            assert_eq!(listing.contains(name), ok, "{name}: {result}");
            assert!(ok || c.exists(name), "{name} is lost: {result}");
        }
        assert!(done > 0, "{}\n{}", results[0].1, results[1].1);
        // Both succeed only when they did not overlap.
        done == 1
    });
}

#[cfg(windows)]
#[test]
fn locked_backup_part_keeps_the_recovery_words() {
    use std::os::windows::fs::OpenOptionsExt;
    let _one = exclusive();
    until_reached(&[40, 120], |c, mib| {
        c.write_big("s/big.bin", mib, 1);
        c.write("add.txt", "x");
        c.encrypt(&["s", "--split-mb", "1", "--no-compress"]);
        let args = [
            "update",
            "s.vault.001",
            "--add",
            "add.txt",
            "--password-stdin",
        ];
        let mut run = c.start(&args, &[PW]);
        let mut held = None;
        run.wait_until(|| {
            // Another program reads the file and does not allow deleting it.
            held = c
                .list(".")
                .iter()
                .filter(|n| n.contains(".rpm_bak_"))
                .find_map(|n| {
                    fs::OpenOptions::new()
                        .read(true)
                        .share_mode(3)
                        .open(c.path(n))
                        .ok()
                });
            held.is_some()
        });
        let result = run.finish();
        if held.is_none() {
            return false;
        }
        let result = result.ok();
        assert!(words(&result.out).is_some(), "{result}");
        assert!(result.err.contains("previous encrypted copy"), "{result}");
        true
    });
}

#[test]
fn unwipeable_source_ends_with_an_error() {
    let c = Case::new();
    let file = c.write("src/locked.txt", "plain");
    #[cfg(windows)]
    let held = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(&file)
            .unwrap()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir = file.parent().unwrap();
        let locked = fs::set_permissions(dir, fs::Permissions::from_mode(0o555));
        if locked.is_err() || fs::write(dir.join("probe"), "").is_ok() {
            return skip("unwipeable_source", "folders cannot be made read-only here");
        }
    }
    let args = ["encrypt", "src", "-o", ".", "--wipe", "--password-stdin"];
    let result = c.run(&args, &[PW]);
    #[cfg(windows)]
    drop(held);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(file.parent().unwrap(), fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert_eq!(result.code, Some(1), "{result}");
    assert!(file.exists() && c.exists("src.vault"), "{result}");
    assert!(words(&result.out).is_some(), "{result}");
}

#[test]
fn json_output_never_contains_recovery_words() {
    let _one = exclusive();
    until_reached(&[60, 240, 600], |c, mib| {
        c.write("s/x.txt", "x");
        c.write_big("add.bin", mib, 1);
        c.encrypt(&["s"]);
        let args = [
            "update",
            "s.vault",
            "--add",
            "add.bin",
            "--recovery-out",
            "rec.txt",
            "--json",
            "--password-stdin",
        ];
        let mut run = c.start(&args, &[PW]);
        // Another program takes the name of the recovery file while the vault is written.
        let staged = run.wait_until(|| c.has(".rpm_tmp_"));
        if !staged {
            return false;
        }
        c.write("rec.txt", "other");
        let result = run.finish();
        assert!(words(&result.out).is_none(), "{result}");
        if result.code == Some(0) {
            return false;
        }
        assert!(words(&result.err).is_some(), "{result}");
        assert_eq!(c.read("rec.txt"), b"other");
        true
    });
}

#[test]
fn rekey_through_a_symlink_changes_the_real_vault() {
    let c = Case::new();
    c.write("real/f.txt", "x");
    c.run(
        &["encrypt", "real/f.txt", "-o", "real", "--password-stdin"],
        &[PW],
    )
    .ok();
    let (target, link) = (c.path("real/f.txt.vault"), c.path("link.vault"));
    #[cfg(windows)]
    let linked = std::os::windows::fs::symlink_file(&target, &link);
    #[cfg(unix)]
    let linked = std::os::unix::fs::symlink(&target, &link);
    if let Err(err) = linked {
        return skip("rekey_through_a_symlink", err);
    }
    c.run(&["rekey", "link.vault", "--password-stdin"], &[PW, NEW_PW])
        .ok();
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(c.listing("real/f.txt.vault", NEW_PW).is_some());
    assert!(c.listing("real/f.txt.vault", PW).is_none());
}

#[test]
fn rekey_keeps_restricted_permissions() {
    let c = Case::new();
    c.write("f.txt", "x");
    c.encrypt(&["f.txt"]);
    let vault = c.path("f.txt.vault");
    #[cfg(windows)]
    let access = {
        let icacls = |args: &[&str]| {
            let out = std::process::Command::new("icacls")
                .arg(&vault)
                .args(args)
                .output()
                .unwrap();
            (out.status.success(), out.stdout)
        };
        let user = format!("{}:F", std::env::var("USERNAME").unwrap());
        let before = icacls(&[]).1;
        let restricted = icacls(&["/inheritance:r", "/grant:r", &user]).0;
        if !restricted || icacls(&[]).1 == before {
            return skip("rekey_keeps_restricted_permissions", "no access lists here");
        }
        move || icacls(&[]).1
    };
    #[cfg(unix)]
    let access = {
        use std::os::unix::fs::PermissionsExt;
        let mode = || fs::metadata(&vault).unwrap().permissions().mode();
        let set = fs::set_permissions(&vault, fs::Permissions::from_mode(0o640));
        if set.is_err() || mode() & 0o777 != 0o640 {
            return skip("rekey_keeps_restricted_permissions", "no file modes here");
        }
        mode
    };
    let before = access();
    c.run(&["rekey", "f.txt.vault", "--password-stdin"], &[PW, NEW_PW])
        .ok();
    assert_eq!(access(), before);
}

#[test]
fn hard_link_between_outer_and_hidden_files_is_refused() {
    let c = Case::new();
    c.write("out/pub.txt", "x");
    let secret = c.write("hid/secret.txt", "TOP");
    if let Err(err) = fs::hard_link(secret, c.path("out/inn.txt")) {
        return skip("hard_link_between_outer_and_hidden", err);
    }
    let args = [
        "encrypt",
        "out",
        "--hidden",
        "hid",
        "--container-mb",
        "10",
        "-o",
        ".",
        "--password-stdin",
    ];
    c.run(&args, &[PW, "hid-Test-5521q"]).fails();
    assert!(!c.exists("out.vault"));
}

#[test]
fn native_exclude_path_works_and_unused_patterns_are_reported() {
    let c = Case::new();
    c.write("src/sub/secret.txt", "x");
    c.write("src/ok.txt", "x");
    let secret = std::path::Path::new("sub").join("secret.txt");
    let result = c.encrypt(&[
        "src",
        "--exclude",
        secret.to_str().unwrap(),
        "--exclude",
        "nothing.zzz",
    ]);
    let listing = c.listing("src.vault", PW).unwrap();
    assert!(listing.contains("ok.txt") && !listing.contains("secret.txt"));
    assert!(result.err.contains("nothing.zzz"), "{result}");
    assert!(!result.err.contains("secret"), "{result}");
}

#[test]
fn names_with_leading_spaces_stay_separate() {
    let c = Case::new();
    c.write("rapor.txt", "GOOD");
    c.write(" rapor.txt", "SPACE");
    c.encrypt(&["rapor.txt", " rapor.txt"]);
    let cat = |name| {
        c.run(&["cat", "Archive.vault", name, "--password-stdin"], &[PW])
            .ok()
            .out
    };
    assert_eq!(cat(" rapor.txt"), "SPACE");
    let args = [
        "update",
        "Archive.vault",
        "--remove",
        " rapor.txt",
        "--password-stdin",
    ];
    c.run(&args, &[PW]).ok();
    assert_eq!(cat("rapor.txt"), "GOOD");
}

#[test]
fn many_changes_in_a_row_work() {
    let c = Case::new();
    c.write_big("s/big.bin", 6, 1);
    c.write_big("add.bin", 2, 2);
    c.encrypt(&["s", "--no-compress"]);
    c.run(&["split", "s.vault", "--part-mb", "1"], &[]).ok();
    let mut failed = Vec::new();
    for round in 0..12 {
        for vault in ["s.vault", "s.vault.001"] {
            let rekey = c.run(&["rekey", vault, "--password-stdin"], &[PW, PW]);
            let add = ["update", vault, "--add", "add.bin", "--replace"];
            let update = c.run(&[&add[..], &["--password-stdin"]].concat(), &[PW]);
            for (name, result) in [("rekey", rekey), ("update", update)] {
                if result.code != Some(0) {
                    failed.push(format!("round {round} {name} {vault}: {}", result.err));
                }
            }
        }
    }
    assert!(failed.is_empty(), "{} failed: {failed:#?}", failed.len());
}

#[test]
fn join_and_repair_replace_a_file_only_with_force() {
    let c = Case::new();
    c.write_big("s/big.bin", 3, 1);
    c.encrypt(&["s", "--split-mb", "1", "--reed-solomon", "--no-compress"]);
    for command in ["join", "repair"] {
        c.write("doc.txt", "keep");
        let args = [command, "s.vault.001", "-o", "doc.txt"];
        c.run(&args, &[]).fails();
        assert_eq!(c.read("doc.txt"), b"keep", "{command}");
        c.run(&[&args[..], &["--force"]].concat(), &[]).ok();
        assert_ne!(c.read("doc.txt"), b"keep", "{command}");
    }
}

#[test]
fn audit_reports_a_damaged_key_slot() {
    let c = Case::new();
    c.write("f.txt", "x");
    c.encrypt(&["f.txt"]);
    let mut vault = c.read("f.txt.vault");
    let end = 9 + u32::from_be_bytes(vault[5..9].try_into().unwrap()) as usize;
    let header: serde_json::Value = serde_json::from_slice(&vault[9..end]).unwrap();
    let slot = header["password_slot"]["wrapped_dek"].as_str().unwrap();
    let at = 9 + vault[9..end]
        .windows(slot.len())
        .position(|w| w == slot.as_bytes())
        .unwrap();
    vault[at..at + slot.len()].fill(b'!');
    c.write("f.txt.vault", vault);
    let result = c.run(&["audit", "."], &[]).fails();
    assert!(!result.out.contains("HealthyStandard"), "{result}");
}

#[test]
fn update_with_recovery_asks_what_to_do_with_the_keyfile() {
    let c = Case::new();
    c.write("f.txt", "x");
    c.write("g.txt", "x");
    c.write_big("k.bin", 1, 9);
    let created = c.encrypt(&["f.txt", "--keyfile", "k.bin"]);
    let phrase = words(&created.out).unwrap();
    let before = c.read("f.txt.vault");
    let args = [
        "update",
        "f.txt.vault",
        "--add",
        "g.txt",
        "--recovery-stdin",
        "--password-stdin",
    ];
    let refused = c.run(&args, &[NEW_PW, phrase]);
    assert_eq!(refused.code, Some(1), "{refused}");
    assert!(refused.err.contains("--clear-keyfile"), "{refused}");
    assert_eq!(c.read("f.txt.vault"), before);
    c.run(
        &[&args[..], &["--clear-keyfile"]].concat(),
        &[NEW_PW, phrase],
    )
    .ok();
    assert!(c.listing("f.txt.vault", NEW_PW).is_some());
}

/// Files that a decrypting command has started to write.
fn partly_decrypted(c: &Case) -> bool {
    c.files("out").iter().any(|f| f.contains(".rpm_unpack_"))
}

#[test]
fn ctrl_c_while_decrypting_leaves_no_plaintext() {
    let _one = exclusive();
    until_reached(&[30, 120, 360], |c, mib| {
        for i in 0..4 {
            c.write_big(&format!("s/d{i}.bin"), mib, i);
        }
        c.encrypt(&["s", "--no-compress"]);
        fs::create_dir(c.path("out")).unwrap();
        let args = ["decrypt", "s.vault", "-o", "out", "--password-stdin"];
        let mut run = c.start(&args, &[PW]);
        if !run.wait_until(|| partly_decrypted(c)) {
            return false;
        }
        run.interrupt();
        let result = run.finish();
        if result.code == Some(0) {
            return false;
        }
        assert_eq!(result.code, Some(130), "{result}");
        assert_eq!(c.files("out"), [""; 0], "{result}");
        true
    });
}

#[test]
fn ctrl_c_while_wiping_leaves_every_source_whole_or_gone() {
    let _one = exclusive();
    until_reached(&[60, 200, 500], |c, mib| {
        const FILES: u8 = 3;
        for i in 0..FILES {
            c.write_big(&format!("s/{i}.bin"), mib, i);
        }
        let start = |i: u8| {
            let mut head = [0; 4096];
            use std::io::Read;
            fs::File::open(c.path(format!("s/{i}.bin")))
                .and_then(|mut f| f.read_exact(&mut head))
                .ok()
                .map(|()| head)
        };
        let before: Vec<_> = (0..FILES).map(start).collect();
        let args = [
            "encrypt",
            "s",
            "-o",
            ".",
            "--no-compress",
            "--wipe",
            "--password-stdin",
        ];
        let mut run = c.start(&args, &[PW]);
        if !run.wait_until(|| (0..FILES).any(|i| start(i) != before[usize::from(i)])) {
            return false;
        }
        run.interrupt();
        let result = run.finish();
        if result.code == Some(0) {
            return false;
        }
        assert_eq!(result.code, Some(130), "{result}");
        for i in 0..FILES {
            let name = format!("s/{i}.bin");
            assert!(
                !c.exists(&name) || c.is_big(&name, mib, i),
                "{name} is damaged"
            );
        }
        assert!(
            c.exists("s.vault") && words(&result.out).is_some(),
            "{result}"
        );
        true
    });
}

#[test]
fn split_recover_reopens_a_vault_after_a_killed_rekey() {
    let _one = exclusive();
    let c = Case::new();
    c.write_big("s/big.bin", 120, 1);
    c.encrypt(&["s", "--split-mb", "1", "--no-compress"]);
    // The same password keeps the vault usable for the next attempt.
    let moved = || !c.list(".").iter().any(|name| name == "s.vault.001");
    let interrupted = (0..40).any(|_| {
        let mut run = c.start(&["rekey", "s.vault.001", "--password-stdin"], &[PW, PW]);
        run.wait_until(moved);
        run.kill();
        if c.has(".rpm_split_journal_") && !moved() {
            // Too late: the first new part is already there. A journal blocks the next attempt.
            c.run(&["split-recover", "s.vault.001"], &[]).ok();
        }
        c.has(".rpm_split_journal_")
    });
    assert!(interrupted, "could not interrupt the replacement");
    assert!(c.listing("s.vault.001", PW).is_none());
    c.run(&["split-recover", "s.vault.001"], &[]).ok();
    assert!(c.listing("s.vault.001", PW).is_some());
    assert!(!c.has(".rpm_split_journal_") && !c.has(".rpm_bak_"));
}

#[cfg(windows)]
mod console {
    use super::*;
    use std::os::windows::{ffi::OsStrExt, io::AsRawHandle};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT},
        System::{
            Console::{AttachConsole, FreeConsole, GetConsoleWindow},
            Threading::{
                CreateProcessW, GetExitCodeProcess, TerminateProcess, WaitForSingleObject,
                CREATE_NEW_CONSOLE, PROCESS_INFORMATION, STARTF_USESHOWWINDOW,
                STARTF_USESTDHANDLES, STARTUPINFOW,
            },
        },
        UI::WindowsAndMessaging::{PostMessageW, SW_HIDE, WM_CLOSE},
    };

    /// A program in its own hidden console. `Command` cannot hide the window.
    struct InConsole(PROCESS_INFORMATION);

    impl InConsole {
        fn start(c: &Case, args: &str) -> Self {
            c.write("password", format!("{PW}\n"));
            let input = fs::File::open(c.path("password")).unwrap();
            let output = fs::File::create(c.path("log")).unwrap();
            let handles = [&input, &output].map(|f| f.as_raw_handle() as HANDLE);
            let wide = |s: &std::ffi::OsStr| s.encode_wide().chain([0]).collect::<Vec<_>>();
            let mut line = std::ffi::OsString::from("\"");
            line.push(process::cli());
            line.push(format!("\" {args}"));
            let (mut line, dir) = (wide(&line), wide(c.path("").as_os_str()));
            // SAFETY: every pointer and handle stays valid during the calls.
            unsafe {
                for handle in handles {
                    assert_ne!(
                        SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT),
                        0
                    );
                }
                let mut startup: STARTUPINFOW = std::mem::zeroed();
                startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
                startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
                startup.wShowWindow = SW_HIDE as u16;
                startup.hStdInput = handles[0];
                startup.hStdOutput = handles[1];
                startup.hStdError = handles[1];
                let mut info: PROCESS_INFORMATION = std::mem::zeroed();
                let ok = CreateProcessW(
                    std::ptr::null(),
                    line.as_mut_ptr(),
                    std::ptr::null(),
                    std::ptr::null(),
                    1,
                    CREATE_NEW_CONSOLE,
                    std::ptr::null(),
                    dir.as_ptr(),
                    &startup,
                    &mut info,
                );
                assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
                Self(info)
            }
        }

        fn wait(&self, ms: u32) -> bool {
            // SAFETY: the process handle is open until drop.
            unsafe { WaitForSingleObject(self.0.hProcess, ms) == 0 }
        }
    }

    impl Drop for InConsole {
        fn drop(&mut self) {
            // SAFETY: both handles are owned here.
            unsafe {
                TerminateProcess(self.0.hProcess, 1);
                CloseHandle(self.0.hProcess);
                CloseHandle(self.0.hThread);
            }
        }
    }

    const HELPER: &str = "RPM_TEST_CLOSE_CONSOLE_OF";

    /// Runs in its own process, because it has to leave the console of the test run.
    #[test]
    #[ignore = "helper process of closing_the_console_leaves_no_plaintext"]
    fn close_console_helper() {
        let Ok(pid) = std::env::var(HELPER) else {
            return;
        };
        // SAFETY: plain calls without pointers.
        unsafe {
            FreeConsole();
            assert_ne!(AttachConsole(pid.parse().unwrap()), 0);
            let window = GetConsoleWindow();
            assert!(!window.is_null());
            assert_ne!(PostMessageW(window, WM_CLOSE, 0, 0), 0);
        }
    }

    #[test]
    fn closing_the_console_leaves_no_plaintext() {
        let _one = exclusive();
        until_reached(&[200, 600], |c, mib| {
            for i in 0..3 {
                c.write_big(&format!("s/d{i}.bin"), mib, i);
            }
            c.encrypt(&["s", "--no-compress"]);
            fs::create_dir(c.path("out")).unwrap();
            let run = InConsole::start(c, "decrypt s.vault -o out --password-stdin");
            while !run.wait(1) && !partly_decrypted(c) {}
            if run.wait(0) {
                return false;
            }
            let helper = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored", "--exact", "console::close_console_helper"])
                .env(HELPER, run.0.dwProcessId.to_string())
                .output()
                .unwrap();
            assert!(run.wait(60_000), "still running");
            let mut code = 0;
            // SAFETY: the handle is open and `code` outlives the call.
            assert_ne!(unsafe { GetExitCodeProcess(run.0.hProcess, &mut code) }, 0);
            if code == 0 {
                return false;
            }
            // Cleaned up and left, or ended by Windows. The helper gets the same event and may
            // end before it reports success.
            assert!(
                [130, 0xC000_013A].contains(&code),
                "exit {code:#x} {helper:?}"
            );
            assert_eq!(c.files("out"), [""; 0], "exit {code:#x}");
            true
        });
    }
}

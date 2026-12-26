//! Fills a small disk and runs every writing command with too little space. The command must
//! warn, fail, leave the old data as it was, and work again once there is space.
//!
//! `RPM_TEST_SMALL_DISK` is a folder on a disk of 32 to 512 MiB that nothing else uses.
#[path = "support/process.rs"]
mod process;
use process::{words, Case, Output, NEW_PW, PW};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

const BIG: usize = 4;
const ADDED: usize = 1;
const KIB: u64 = 1024;
const FILLER: &str = "filler.bin";

struct Command {
    name: &'static str,
    prepare: fn(&Case),
    args: &'static [&'static str],
    input: &'static [&'static str],
    /// Start of the names of the new files, relative to the test folder.
    output: &'static str,
    /// The command did not succeed.
    undone: fn(&Case, &Output),
    done: fn(&Case),
}

#[cfg(windows)]
fn free(folder: &Path) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let name: Vec<u16> = folder.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0;
    let null = std::ptr::null_mut();
    // SAFETY: the name ends with a zero and the result outlives the call.
    let ok = unsafe { GetDiskFreeSpaceExW(name.as_ptr(), &mut free, null, null) };
    assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
    free
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)]
fn free(folder: &Path) -> u64 {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(folder.as_os_str().as_bytes()).unwrap();
    // SAFETY: the name ends with a zero, and the zeroed result outlives the call.
    unsafe {
        let mut info: libc::statvfs = std::mem::zeroed();
        assert_eq!(libc::statvfs(name.as_ptr(), &mut info), 0);
        info.f_bavail as u64 * info.f_frsize as u64
    }
}

/// Leave about `leave` bytes. Returns what is really free.
fn fill(c: &Case, leave: u64) -> u64 {
    let folder = c.path("");
    let mut file = fs::File::create(c.path(FILLER)).unwrap();
    for block in [1024 * KIB, 64 * KIB, 4 * KIB, 512] {
        let data = vec![0xa5; block as usize];
        while free(&folder) >= leave + block {
            if file.write_all(&data).is_err() {
                break;
            }
        }
    }
    let _ = file.sync_all();
    free(&folder)
}

fn fill_the_disk(command: Command) {
    let Command {
        name,
        prepare,
        args,
        input,
        output,
        undone,
        done,
    } = command;
    let Some(root) = std::env::var_os("RPM_TEST_SMALL_DISK").map(PathBuf::from) else {
        process::skip(name, "RPM_TEST_SMALL_DISK is not set");
        return;
    };
    let _alone = process::exclusive();
    let space = free(&root);
    let expected = 30 * 1024 * KIB..512 * 1024 * KIB;
    assert!(expected.contains(&space), "{space} bytes free");

    let run = |leave: Option<u64>| {
        let folder = tempfile::Builder::new().tempdir_in(&root).unwrap();
        let c = Case::keep(folder.path().join("t"));
        prepare(&c);
        let Some(leave) = leave else {
            c.run(args, input).ok();
            done(&c);
            let files = c.files(".");
            let new = files.iter().filter(|f| f.starts_with(output));
            return new.map(|f| fs::metadata(c.path(f)).unwrap().len()).sum();
        };

        let real = fill(&c, leave);
        let result = c.run(args, input);
        let failed = result.code != Some(0);
        let moment = format!("{name} with {real} bytes free: {result}");
        let files = c.files(".");
        fs::remove_file(c.path(FILLER)).unwrap();
        println!(
            "{name}: {real} bytes free, {}{}",
            if failed { "failed" } else { "succeeded" },
            if result.err.contains("run out of space") {
                " after a warning"
            } else {
                ""
            }
        );
        assert!(result.code.is_some(), "{moment}");
        assert!(
            !files.iter().any(|f| f.contains(".rpm_")),
            "{moment}\nleft behind: {files:#?}"
        );
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            if failed {
                undone(&c, &result);
            } else {
                done(&c);
            }
        }));
        assert!(checked.is_ok(), "{moment}\nfiles: {files:#?}");
        u64::from(failed) | u64::from(result.err.contains("run out of space")) << 1
    };

    let size = run(None);
    assert!(size > 1024 * KIB, "{name} wrote only {size} bytes");
    for leave in [0, size / 2, size - 256 * KIB] {
        assert_eq!(run(Some(leave)), 3, "{name} must warn and fail");
    }
    // Close to the limit a command can succeed, or run out of space at one of its last steps.
    for near in [-32, -4, 0, 1, 2, 4, 8, 12, 16, 24, 32, 48, 64, 128] {
        run(Some(size.saturating_add_signed(near * KIB as i64)));
    }
}

fn sources(c: &Case) {
    c.write_big("s/big.bin", BIG, 1);
    c.write("s/note.txt", "note");
}

fn vault(c: &Case) {
    sources(c);
    c.encrypt(&["s", "--no-compress"]);
    c.write_big("add.bin", ADDED, 2);
}

fn split_vault(c: &Case) {
    sources(c);
    c.encrypt(&["s", "--no-compress", "--split-mb", "1"]);
    c.write_big("add.bin", ADDED, 2);
}

fn assert_sources(c: &Case) {
    c.check_big("s/big.bin", BIG, 1).unwrap();
    assert_eq!(c.read("s/note.txt"), b"note");
}

fn assert_opens(c: &Case, vault: &str, password: &str) {
    fs::create_dir(c.path("check")).unwrap();
    let args = ["decrypt", vault, "-o", "check", "--password-stdin"];
    c.run(&args, &[password]).ok();
    let files = c.files("check");
    let find = |name: &str| files.iter().find(|f| f.ends_with(name)).unwrap();
    c.check_big(find("big.bin"), BIG, 1).unwrap();
    assert_eq!(c.read(find("note.txt")), b"note");
    fs::remove_dir_all(c.path("check")).unwrap();
}

fn has_added(c: &Case, vault: &str) -> bool {
    c.listing(vault, PW).unwrap().contains("add.bin")
}

fn not_updated(c: &Case, vault: &str, again: &[&str]) {
    c.check_big("add.bin", ADDED, 2).unwrap();
    assert!(!has_added(c, vault));
    assert_opens(c, vault, PW);
    c.run(again, &[PW]).ok();
    assert!(has_added(c, vault));
    assert_opens(c, vault, PW);
}

#[test]
fn encrypt_and_wipe() {
    const ARGS: &[&str] = &[
        "encrypt",
        "s",
        "-o",
        ".",
        "--no-compress",
        "--wipe",
        "--recovery-out",
        "words.txt",
        "--password-stdin",
    ];
    fill_the_disk(Command {
        name: "encrypt --wipe",
        prepare: sources,
        args: ARGS,
        input: &[PW],
        output: "./s.vault",
        undone: |c, result| {
            assert_sources(c);
            if c.exists("s.vault") {
                // Only the words did not fit into their file.
                assert_opens(c, "s.vault", PW);
                assert!(words(&result.out).or(words(&result.err)).is_some());
            } else {
                assert!(!c.exists("words.txt"));
                c.run(ARGS, &[PW]).ok();
                assert_opens(c, "s.vault", PW);
            }
        },
        done: |c| {
            assert!(!c.exists("s/big.bin") && !c.exists("s/note.txt"));
            assert!(c.exists("words.txt"));
            assert_opens(c, "s.vault", PW);
        },
    });
}

#[test]
fn encrypt_split() {
    const ARGS: &[&str] = &[
        "encrypt",
        "s",
        "-o",
        ".",
        "--no-compress",
        "--split-mb",
        "1",
        "--password-stdin",
    ];
    fill_the_disk(Command {
        name: "split encrypt",
        prepare: sources,
        args: ARGS,
        input: &[PW],
        output: "./s.vault",
        undone: |c, _| {
            assert_sources(c);
            assert!(!c.has("s.vault"));
            c.run(ARGS, &[PW]).ok();
            assert_opens(c, "s.vault.001", PW);
        },
        done: |c| assert_opens(c, "s.vault.001", PW),
    });
}

#[test]
fn decrypt() {
    const ARGS: &[&str] = &["decrypt", "s.vault", "-o", "out", "--password-stdin"];
    fill_the_disk(Command {
        name: "decrypt",
        prepare: |c| {
            vault(c);
            fs::create_dir(c.path("out")).unwrap();
        },
        args: ARGS,
        input: &[PW],
        output: "./out/",
        undone: |c, _| {
            assert_eq!(c.files("out"), [""; 0]);
            c.run(ARGS, &[PW]).ok();
            c.check_big("out/s/big.bin", BIG, 1).unwrap();
        },
        done: |c| c.check_big("out/s/big.bin", BIG, 1).unwrap(),
    });
}

#[test]
fn update_single_file() {
    const ARGS: &[&str] = &["update", "s.vault", "--add", "add.bin", "--password-stdin"];
    fill_the_disk(Command {
        name: "update",
        prepare: vault,
        args: ARGS,
        input: &[PW],
        output: "./s.vault",
        undone: |c, _| not_updated(c, "s.vault", ARGS),
        done: |c| assert!(has_added(c, "s.vault")),
    });
}

#[test]
fn update_split_and_wipe() {
    const ARGS: &[&str] = &[
        "update",
        "s.vault.001",
        "--add",
        "add.bin",
        "--wipe",
        "--password-stdin",
    ];
    fill_the_disk(Command {
        name: "split update --wipe",
        prepare: split_vault,
        args: ARGS,
        input: &[PW],
        output: "./s.vault",
        undone: |c, _| not_updated(c, "s.vault.001", ARGS),
        done: |c| {
            assert!(!c.exists("add.bin"));
            assert!(has_added(c, "s.vault.001"));
        },
    });
}

#[test]
fn rekey() {
    const ARGS: &[&str] = &["rekey", "s.vault", "--password-stdin"];
    fill_the_disk(Command {
        name: "rekey",
        prepare: vault,
        args: ARGS,
        input: &[PW, NEW_PW],
        output: "./s.vault",
        undone: |c, _| {
            assert_opens(c, "s.vault", PW);
            c.run(ARGS, &[PW, NEW_PW]).ok();
            assert_opens(c, "s.vault", NEW_PW);
        },
        done: |c| assert_opens(c, "s.vault", NEW_PW),
    });
}

#[test]
fn sync() {
    const ARGS: &[&str] = &[
        "update",
        "s.vault",
        "--sync",
        "s",
        "--yes",
        "--password-stdin",
    ];
    fill_the_disk(Command {
        name: "update --sync",
        prepare: |c| {
            vault(c);
            c.write_big("s/add.bin", ADDED, 2);
        },
        args: ARGS,
        input: &[PW],
        output: "./s.vault",
        undone: |c, _| {
            assert_sources(c);
            c.check_big("s/add.bin", ADDED, 2).unwrap();
            not_updated(c, "s.vault", ARGS);
        },
        done: |c| assert!(has_added(c, "s.vault")),
    });
}

#[test]
fn full_rekey_split() {
    const ARGS: &[&str] = &["rekey", "s.vault.001", "--full", "--password-stdin"];
    fill_the_disk(Command {
        name: "split full rekey",
        prepare: split_vault,
        args: ARGS,
        input: &[PW, NEW_PW],
        output: "./s.vault",
        undone: |c, _| {
            assert_sources(c);
            assert_opens(c, "s.vault.001", PW);
            c.run(ARGS, &[PW, NEW_PW]).ok();
            assert_opens(c, "s.vault.001", NEW_PW);
        },
        done: |c| assert_opens(c, "s.vault.001", NEW_PW),
    });
}

#[test]
fn rekey_split() {
    const ARGS: &[&str] = &["rekey", "s.vault.001", "--password-stdin"];
    fill_the_disk(Command {
        name: "split rekey",
        prepare: split_vault,
        args: ARGS,
        input: &[PW, NEW_PW],
        output: "./s.vault",
        undone: |c, _| {
            assert_opens(c, "s.vault.001", PW);
            c.run(ARGS, &[PW, NEW_PW]).ok();
            assert_opens(c, "s.vault.001", NEW_PW);
        },
        done: |c| assert_opens(c, "s.vault.001", NEW_PW),
    });
}

#[test]
fn repair_split() {
    const ARGS: &[&str] = &["repair", "s.vault.001"];
    fill_the_disk(Command {
        name: "split repair",
        prepare: |c| {
            sources(c);
            let split = ["s", "--no-compress", "--split-mb", "1", "--reed-solomon"];
            c.encrypt(&split);
            let mut part = c.read("s.vault.003");
            part[5000..5400].iter_mut().for_each(|b| *b ^= 0x5a);
            c.write("s.vault.003", part);
        },
        args: ARGS,
        input: &[],
        output: "./s.vault",
        undone: |c, _| {
            // Still damaged, and still repairable.
            c.run(&["audit", "s.vault.001"], &[]).fails();
            c.run(ARGS, &[]).ok();
            c.run(&["audit", "s.vault.001"], &[]).ok();
            assert_opens(c, "s.vault.001", PW);
        },
        done: |c| {
            c.run(&["audit", "s.vault.001"], &[]).ok();
        },
    });
}

#[test]
fn split() {
    const ARGS: &[&str] = &["split", "s.vault", "--part-mb", "1", "-o", "parts"];
    fill_the_disk(Command {
        name: "split",
        prepare: |c| {
            vault(c);
            fs::create_dir(c.path("parts")).unwrap();
        },
        args: ARGS,
        input: &[],
        output: "./parts/",
        undone: |c, _| {
            assert_eq!(c.files("parts"), [""; 0]);
            assert_opens(c, "s.vault", PW);
            c.run(ARGS, &[]).ok();
            assert_opens(c, "parts/s.vault.001", PW);
        },
        done: |c| assert_opens(c, "parts/s.vault.001", PW),
    });
}

#[test]
fn join() {
    const ARGS: &[&str] = &["join", "s.vault.001", "-o", "joined.vault"];
    fill_the_disk(Command {
        name: "join",
        prepare: split_vault,
        args: ARGS,
        input: &[],
        output: "./joined.vault",
        undone: |c, _| {
            assert!(!c.exists("joined.vault"));
            assert_opens(c, "s.vault.001", PW);
            c.run(ARGS, &[]).ok();
            assert_opens(c, "joined.vault", PW);
        },
        done: |c| assert_opens(c, "joined.vault", PW),
    });
}

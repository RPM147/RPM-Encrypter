//! Kills the real program at many moments, as a crash or power button would, and checks
//! that nothing is lost and no plaintext is left in an unexpected place.
//!
//! - `RPM_KILL_POINTS`: kills per command (default 3).
//! - `RPM_KILL_SEED`: chooses the moments. A failure prints both values.
#[path = "support/process.rs"]
mod process;

use process::{words, Case, Output, NEW_PW, PW};
use rand::{rngs::StdRng, Rng, SeedableRng};
use std::time::{Duration, Instant};

const BIG: usize = 24;
const ADDED: usize = 12;

struct Command {
    name: &'static str,
    prepare: fn(&Case),
    args: &'static [&'static str],
    input: &'static [&'static str],
    /// Part of a file name that appears at the moment that is worth more tests.
    marker: Option<&'static str>,
    check: fn(&Case, &Output),
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |v| v.parse().unwrap())
}

fn kill_at_many_moments(command: Command) {
    let Command {
        name,
        prepare,
        args,
        input,
        marker,
        check,
    } = command;
    let points = env("RPM_KILL_POINTS", 3) as usize;
    let seed = env("RPM_KILL_SEED", 0x52fe_2026);

    let c = Case::new();
    prepare(&c);
    let start = Instant::now();
    let whole = c.run(args, input).ok();
    let duration = start.elapsed();
    check(&c, &whole);

    let mut killed = 0;
    let mut point = 0;
    let mut seen = [0; 3];
    // A command that finished first is checked too, but does not count.
    while killed < points && point < points * 5 {
        let mut rng = StdRng::seed_from_u64(seed ^ (point as u64) << 32);
        let c = Case::new();
        prepare(&c);
        let mut run = c.start(args, input);
        let moment = match marker.filter(|_| point % 3 == 2) {
            // Publishing files is a tiny part of the whole duration.
            Some(marker) => {
                run.wait_until(|| c.files(".").iter().any(|f| f.contains(marker)));
                let extra = Duration::from_micros(rng.gen_range(0..8000));
                std::thread::sleep(extra);
                format!("{extra:?} after {marker}")
            }
            None => {
                let at = duration.mul_f64((point % points) as f64 / points as f64)
                    + duration.mul_f64(rng.gen::<f64>() / points as f64);
                std::thread::sleep(at);
                format!("{at:?} of {duration:?}")
            }
        };
        killed += usize::from(run.is_running());
        run.kill();
        let result = run.finish();
        let files = c.files(".");
        let traces = [
            files.iter().any(|f| f.contains(".rpm_split_journal_")),
            files.iter().any(|f| f.contains(".rpm_unpack_")),
            !c.is_big("s/big.bin", BIG, 1),
        ];
        for (count, trace) in seen.iter_mut().zip(traces) {
            *count += usize::from(trace);
        }
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            no_stray_plaintext(&c);
            check(&c, &result);
        }));
        if checked.is_err() {
            panic!(
                "{name} killed at {moment}, RPM_KILL_SEED={seed} point {point}\n{result}\n\
                 files after the kill: {files:#?}\nfiles now: {:?}\nserver now: {:?}",
                c.files("."),
                on_server(&c)
            );
        }
        point += 1;
    }
    println!(
        "{name}: {killed} kills in {point} runs, whole command {duration:?}. Left behind: \
         {} journals, {} staging folders, {} overwritten or deleted sources",
        seen[0], seen[1], seen[2]
    );
    assert!(killed > 0, "{name} always finished first");
}

/// Plaintext may only be in the sources, in the output folder and in the staging folders
/// that `audit` reports.
fn no_stray_plaintext(c: &Case) {
    let mut staging = false;
    for file in c.files(".") {
        let name = file.trim_start_matches("./");
        if name.contains(".rpm_unpack_") {
            staging = true;
        } else if !["s/", "out/", "add.bin"]
            .iter()
            .any(|p| name.starts_with(p))
        {
            let data = c.read(name);
            for seed in [1, 2] {
                assert!(!process::contains_big(&data, seed), "plaintext in {name}");
            }
        }
    }
    let stages: Vec<_> = c
        .files(".")
        .into_iter()
        .filter(|f| f.contains(".rpm_tmp_") && !f.contains(".rpm_unpack_"))
        .collect();
    if !stages.is_empty() {
        let audit = c.run(&["audit", "."], &[]);
        for stage in stages {
            let name = stage.rsplit('/').next().unwrap();
            assert!(
                audit
                    .out
                    .lines()
                    .any(|l| l.starts_with("LeftoverEncrypted") && l.contains(name)),
                "{name} is not reported\n{audit}"
            );
        }
    }
    if staging {
        let audit = c.run(&["audit", "."], &[]).fails();
        assert!(audit.out.contains(".rpm_unpack_"), "{audit}");
    }
}

/// What a user does after an interrupted replacement.
fn recover(c: &Case) {
    if c.has(".rpm_split_journal_") {
        split_recover(c, "s.vault.001");
        assert!(!c.has(".rpm_split_journal_"));
    }
}

/// The file list of a vault that is there from the first to the last byte.
fn complete_vault(c: &Case, part: &str) -> Option<String> {
    let whole = c.exists(part) && c.run(&["audit", part], &[]).out.contains("Healthy 1");
    whole.then(|| {
        c.listing(part, PW)
            .or_else(|| c.listing(part, process::NEW_PW))
            .expect("a complete vault opens")
    })
}

fn split_recover(c: &Case, part: &str) {
    let before = complete_vault(c, part);
    let result = c.run(&["split-recover", part], &[]);
    if result.code != Some(0) {
        compare_with_server(c, part);
    }
    let result = result.ok();
    if before.is_some() {
        // The user may already rely on it.
        assert_eq!(complete_vault(c, part), before, "{result}");
    }
}

/// The files on the server (`RPM_TEST_SERVER`) with their numbers and link counts.
fn on_server(c: &Case) -> Vec<String> {
    let Some(server) = std::env::var_os("RPM_TEST_SERVER") else {
        return Vec::new();
    };
    let folder = std::path::Path::new(&server).join(c.path("").file_name().unwrap());
    let entries = std::fs::read_dir(folder).into_iter().flatten().flatten();
    let mut found: Vec<_> = entries
        .map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            #[cfg(unix)]
            if let Ok(m) = e.metadata() {
                use std::os::unix::fs::MetadataExt;
                return format!("{name} #{} x{} {}", m.ino(), m.nlink(), m.len());
            }
            name
        })
        .collect();
    found.sort();
    found
}

/// Print names that the client and the server (`RPM_TEST_SERVER`) do not agree on.
fn compare_with_server(c: &Case, part: &str) {
    let Some(server) = std::env::var_os("RPM_TEST_SERVER") else {
        return;
    };
    let client = c.path("");
    let server = std::path::Path::new(&server).join(client.file_name().unwrap());
    let folder = std::path::Path::new(part).parent().unwrap();
    let names = |root: &std::path::Path| {
        let entries = std::fs::read_dir(root.join(folder)).unwrap();
        let names = entries.map(|e| e.unwrap().file_name().into_string().unwrap());
        names.collect::<std::collections::BTreeSet<_>>()
    };
    let (seen, real) = (names(&client), names(&server));
    // The client can also remember names that it no longer lists.
    let parts = (1..=40).map(|n| format!("s.vault.{n:03}"));
    let all: std::collections::BTreeSet<_> = seen.union(&real).cloned().chain(parts).collect();
    for name in &all {
        let path = client.join(folder).join(name);
        let stat = std::fs::symlink_metadata(&path).is_ok();
        let open = std::fs::File::open(&path).map(drop);
        let views = [real.contains(name), seen.contains(name), stat, open.is_ok()];
        if views != [true; 4] && views != [false; 4] {
            println!(
                "NETWORK   {name}: server {}, client list {}, stat {stat}, open {open:?}",
                real.contains(name),
                seen.contains(name)
            );
        }
    }
}

fn checked_file(c: &Case, name: &str) -> String {
    c.files("check")
        .into_iter()
        .find(|f| f.ends_with(name))
        .unwrap_or_else(|| panic!("{name} is not in the vault"))
}

fn assert_original_data(c: &Case, vault: &str, password: &str) {
    // NFS keeps a deleted file as .nfs* while it is open. A process that another test starts at
    // this moment can still hold it until its own program runs.
    for _ in 0..100 {
        match std::fs::remove_dir_all(c.path("check")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => break,
        }
    }
    std::fs::create_dir(c.path("check")).unwrap();
    let args = ["decrypt", vault, "-o", "check", "--password-stdin"];
    c.run(&args, &[password]).ok();
    let big = checked_file(c, "big.bin");
    if let Err(first) = c.check_big(&big, BIG, 1) {
        // Tell wrong data on the disk from an outdated view of a network client.
        std::thread::sleep(Duration::from_secs(5));
        let later = c.check_big(&big, BIG, 1);
        let server = std::env::var_os("RPM_TEST_SERVER").map(|root| {
            let folder = c.path("");
            let copy = Case::keep(std::path::Path::new(&root).join(folder.file_name().unwrap()));
            copy.check_big(&big, BIG, 1)
        });
        panic!("wrong data: {first}. After 5 s: {later:?}. On the server: {server:?}");
    }
    assert_eq!(c.read(&checked_file(c, "note.txt")), b"note");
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

fn check_update(c: &Case, vault: &str, result: &Output) {
    recover(c);
    assert_original_data(c, vault, PW);
    if c.is_big("add.bin", ADDED, 2) {
        // The update may have been complete already.
        let again = [
            "update",
            vault,
            "--add",
            "add.bin",
            "--replace",
            "--password-stdin",
        ];
        c.run(&again, &[PW]).ok();
        assert_original_data(c, vault, PW);
    } else {
        assert!(words(&result.out).is_some(), "wiped before the words");
    }
    assert!(c.is_big(checked_file(c, "add.bin"), ADDED, 2));
}

#[test]
fn encrypt_and_wipe() {
    kill_at_many_moments(Command {
        name: "encrypt --wipe",
        prepare: sources,
        args: &[
            "encrypt",
            "s",
            "-o",
            ".",
            "--no-compress",
            "--wipe",
            "--password-stdin",
        ],
        input: &[PW],
        marker: None,
        check: |c, result| {
            let whole = c.is_big("s/big.bin", BIG, 1)
                && std::fs::read(c.path("s/note.txt")).is_ok_and(|d| d == b"note");
            if c.exists("s.vault") {
                assert_original_data(c, "s.vault", PW);
            }
            if whole {
                c.encrypt(&["s", "--no-compress"]);
            } else {
                assert!(c.exists("s.vault"), "sources are gone without a vault");
                assert!(words(&result.out).is_some(), "wiped before the words");
            }
        },
    });
}

#[test]
fn decrypt() {
    kill_at_many_moments(Command {
        name: "decrypt",
        prepare: |c| {
            vault(c);
            std::fs::create_dir(c.path("out")).unwrap();
        },
        args: &["decrypt", "s.vault", "-o", "out", "--password-stdin"],
        input: &[PW],
        marker: Some(".rpm_unpack_"),
        check: |c, _| {
            let finished: Vec<_> = c
                .files("out")
                .into_iter()
                .filter(|f| !f.contains(".rpm_unpack_"))
                .collect();
            if !finished.is_empty() {
                assert_eq!(finished, ["out/s/big.bin", "out/s/note.txt"]);
                assert!(c.is_big("out/s/big.bin", BIG, 1));
            }
            assert_original_data(c, "s.vault", PW);
        },
    });
}

#[test]
fn update_single_file() {
    kill_at_many_moments(Command {
        name: "update",
        prepare: vault,
        args: &["update", "s.vault", "--add", "add.bin", "--password-stdin"],
        input: &[PW],
        marker: Some(".rpm_tmp_"),
        check: |c, result| check_update(c, "s.vault", result),
    });
}

#[test]
fn update_split_and_wipe() {
    kill_at_many_moments(Command {
        name: "split update --wipe",
        prepare: split_vault,
        args: &[
            "update",
            "s.vault.001",
            "--add",
            "add.bin",
            "--wipe",
            "--password-stdin",
        ],
        input: &[PW],
        marker: Some(".rpm_bak_"),
        check: |c, result| check_update(c, "s.vault.001", result),
    });
}

// These operations retain the sources, so compare each verified member directly.
fn check_copy(c: &Case, vault: &str, password: &str, added: bool) {
    c.check_big("s/big.bin", BIG, 1).unwrap();
    assert_eq!(c.read("s/note.txt"), b"note");
    for name in ["s/big.bin", "s/note.txt"]
        .into_iter()
        .chain(added.then_some("s/add.bin"))
    {
        let bytes = rpm_storage::extract_entry_to_memory_v5(
            &c.path(vault),
            rpm_core::Auth::Password {
                password: password.as_bytes(),
                keyfile_hash: None,
            },
            name,
            BIG * 1024 * 1024,
            std::sync::Arc::new(|_, _| {}),
            Default::default(),
        )
        .unwrap();
        assert!(bytes.as_slice() == c.read(name), "wrong bytes for {name}");
    }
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
    kill_at_many_moments(Command {
        name: "update --sync",
        prepare: |c| {
            vault(c);
            c.write_big("s/add.bin", ADDED, 2);
        },
        args: ARGS,
        input: &[PW],
        marker: Some(".rpm_tmp_"),
        check: |c, _| {
            let added = c.listing("s.vault", PW).unwrap().contains("s/add.bin");
            c.check_big("s/add.bin", ADDED, 2).unwrap();
            check_copy(c, "s.vault", PW, added);
            c.run(ARGS, &[PW]).ok();
            check_copy(c, "s.vault", PW, true);
        },
    });
}

#[test]
fn full_rekey_split() {
    const ARGS: &[&str] = &["rekey", "s.vault.001", "--full", "--password-stdin"];
    kill_at_many_moments(Command {
        name: "split full rekey",
        prepare: split_vault,
        args: ARGS,
        input: &[PW, NEW_PW],
        marker: Some(".rpm_bak_"),
        check: |c, _| {
            recover(c);
            let password = if c.listing("s.vault.001", PW).is_some() {
                PW
            } else {
                NEW_PW
            };
            check_copy(c, "s.vault.001", password, false);
            c.run(ARGS, &[password, "third-Test-1204k"]).ok();
            check_copy(c, "s.vault.001", "third-Test-1204k", false);
        },
    });
}

#[test]
fn rekey_split() {
    kill_at_many_moments(Command {
        name: "split rekey",
        prepare: split_vault,
        args: &["rekey", "s.vault.001", "--password-stdin"],
        input: &[PW, NEW_PW],
        marker: Some(".rpm_bak_"),
        check: |c, _| {
            recover(c);
            let password = if c.listing("s.vault.001", PW).is_some() {
                PW
            } else {
                NEW_PW
            };
            assert_original_data(c, "s.vault.001", password);
            let again = ["rekey", "s.vault.001", "--password-stdin"];
            c.run(&again, &[password, "third-Test-1204k"]).ok();
            assert_original_data(c, "s.vault.001", "third-Test-1204k");
        },
    });
}

#[test]
fn repair_split() {
    kill_at_many_moments(Command {
        name: "split repair",
        prepare: |c| {
            sources(c);
            let split = ["s", "--no-compress", "--split-mb", "1", "--reed-solomon"];
            c.encrypt(&split);
            let mut part = c.read("s.vault.005");
            part[5000..5400].iter_mut().for_each(|b| *b ^= 0x5a);
            c.write("s.vault.005", part);
        },
        args: &["repair", "s.vault.001"],
        input: &[],
        marker: Some(".rpm_bak_"),
        check: |c, _| {
            recover(c);
            assert_original_data(c, "s.vault.001", PW);
            c.run(&["repair", "s.vault.001"], &[]).ok();
            assert_original_data(c, "s.vault.001", PW);
            c.run(&["audit", "s.vault.001"], &[]).ok();
        },
    });
}

#[test]
fn split() {
    kill_at_many_moments(Command {
        name: "split",
        prepare: |c| {
            vault(c);
            std::fs::create_dir(c.path("parts")).unwrap();
        },
        args: &["split", "s.vault", "--part-mb", "1", "-o", "parts"],
        input: &[],
        marker: Some(".rpm_split_journal_"),
        check: |c, _| {
            assert_original_data(c, "s.vault", PW);
            if c.files("parts").iter().any(|f| f.contains("journal")) {
                split_recover(c, "parts/s.vault.001");
            }
            if !c.exists("parts/s.vault.001") {
                let again = ["split", "s.vault", "--part-mb", "1", "-o", "parts"];
                c.run(&again, &[]).ok();
            }
            assert_original_data(c, "parts/s.vault.001", PW);
        },
    });
}

#[test]
fn join() {
    kill_at_many_moments(Command {
        name: "join",
        prepare: split_vault,
        args: &["join", "s.vault.001", "-o", "joined.vault"],
        input: &[],
        marker: None,
        check: |c, _| {
            if !c.exists("joined.vault") {
                let again = ["join", "s.vault.001", "-o", "joined.vault"];
                c.run(&again, &[]).ok();
            }
            assert_original_data(c, "joined.vault", PW);
            assert_original_data(c, "s.vault.001", PW);
        },
    });
}

//! A disk is unplugged while a split vault is being replaced and connected again later.
//! Two ignored tests, because the disk is detached between them. See `hardening.yml`:
//! `RPM_TEST_ROOT` is the disk.
#[path = "support/process.rs"]
mod process;

use process::{Case, NEW_PW, PW};

const FOLDER: &str = "remount";

fn folder(name: &str) -> Case {
    let root = std::env::var_os("RPM_TEST_ROOT").expect("RPM_TEST_ROOT names the disk");
    Case::keep(std::path::Path::new(&root).join(FOLDER).join(name))
}

/// Early, in the middle and late among 60 parts.
const MOMENTS: [(&str, usize); 3] = [("early", 1), ("middle", 30), ("late", 60)];

#[test]
#[ignore = "needs a disk that is detached afterwards"]
fn before_detach() {
    for (name, moved) in MOMENTS {
        let c = folder(name);
        c.write_big("s/big.bin", 60, 1);
        c.encrypt(&["s", "--split-mb", "1", "--no-compress"]);
        let interrupted = (0..40).any(|_| {
            let mut run = c.start(&["rekey", "s.vault.001", "--password-stdin"], &[PW, PW]);
            run.wait_until(|| {
                let names = c.list(".");
                names.iter().filter(|n| n.contains(".rpm_bak_")).count() >= moved
            });
            run.kill();
            c.has(".rpm_split_journal_") && c.has(".rpm_bak_")
        });
        assert!(interrupted, "{name}: could not interrupt the replacement");
    }
}

#[test]
#[ignore = "needs the disk from before_detach, attached again"]
fn after_attach() {
    let mut failed = Vec::new();
    for (name, _) in MOMENTS {
        let c = folder(name);
        assert!(c.has(".rpm_split_journal_"), "{name}: wrong disk");
        let result = c.run(&["split-recover", "s.vault.001"], &[]);
        if result.code != Some(0) {
            failed.push(format!("{name}: {result}"));
            continue;
        }
        assert!(c.listing("s.vault.001", PW).is_some(), "{name}");
        assert!(!c.has(".rpm_split_journal_"), "{name}");
        // If the new version was complete it stays, and so do the old parts beside it.
        let kept_new = result.to_string().contains("so it was kept");
        assert_eq!(c.has(".rpm_bak_"), kept_new, "{name}: {result}");
        c.run(&["rekey", "s.vault.001", "--password-stdin"], &[PW, NEW_PW])
            .ok();
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

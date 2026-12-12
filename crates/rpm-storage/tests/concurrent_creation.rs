use rpm_core::{Auth, EncryptOptions, KdfParams};
use rpm_storage::{
    decrypt_vault_v5, encrypt_sources_v5, encrypt_sources_v5_split, split_part_path, StorageError,
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::Path,
    sync::{Arc, Barrier},
};

fn opts() -> EncryptOptions {
    EncryptOptions {
        compressed: false,
        kdf: KdfParams::fast_test(),
        ..Default::default()
    }
}
fn produce(
    src: &Path,
    base: &Path,
    split: bool,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
) -> Result<(), StorageError> {
    let inputs = [src.to_owned()];
    if split {
        encrypt_sources_v5_split(
            &inputs,
            base,
            65536,
            b"pw",
            &opts(),
            progress,
            Arc::default(),
            |_| {},
        )?;
    } else {
        encrypt_sources_v5(
            &inputs,
            base,
            b"pw",
            &opts(),
            progress,
            Arc::default(),
            |_| {},
        )?;
    }
    Ok(())
}

#[test]
fn concurrent_creation_one_complete_owner() {
    for (split, longer) in [(false, false), (true, false), (true, true)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let base = root.join("data.vault");
        let gate = Arc::new(Barrier::new(2));
        let results = std::thread::scope(|scope| {
            let jobs = [0, 1].map(|id| {
                let folder = root.join(id.to_string());
                fs::create_dir(&folder).unwrap();
                let src = folder.join("data");
                let bytes = vec![id; 100000 + if longer && id == 1 { 95000 } else { 0 }];
                fs::write(&src, &bytes).unwrap();
                let gate = gate.clone();
                let target = base.clone();
                scope.spawn(move || {
                    gate.wait();
                    let res = produce(&src, &target, split, Arc::new(|_, _| {}));
                    assert_eq!(fs::read(&src).unwrap(), bytes);
                    (res, Sha256::digest(bytes))
                })
            });
            jobs.map(|h| h.join().unwrap())
        });
        let winners: Vec<_> = results.iter().filter(|(r, _)| r.is_ok()).collect();
        assert_eq!(winners.len(), 1, "{results:?}");
        let vault = if split {
            split_part_path(&base, 1)
        } else {
            base
        };
        let out = decrypt_vault_v5(
            &vault,
            &root.join("out"),
            Auth::Password {
                password: b"pw",
                keyfile_hash: None,
            },
            Arc::new(|_, _| {}),
            Arc::default(),
        )
        .unwrap();
        assert_eq!(
            Sha256::digest(fs::read(out.output_path).unwrap()),
            winners[0].1
        );
    }
}
#[test]
fn concurrent_creation_late_competitor_is_preserved() {
    for split in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path().join("data.vault");
        let src = tmp.path().join("data");
        fs::write(&src, vec![4; 120000]).unwrap();
        let target = if split {
            split_part_path(&base, 2)
        } else {
            base.clone()
        };
        let path = target.clone();
        let once = std::sync::Once::new();
        let result = produce(
            &src,
            &base,
            split,
            Arc::new(move |n, total| {
                if n < total {
                    once.call_once(|| fs::write(&path, b"other").unwrap());
                }
            }),
        );
        assert!(result.is_err());
        assert_eq!(fs::read(target).unwrap(), b"other");
        assert_eq!(fs::read(src).unwrap(), vec![4; 120000]);
        assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 2);
    }
}

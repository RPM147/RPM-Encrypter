use rpm_core::{Auth, CryptoError, EncryptOptions, HiddenEncryptOptions, KdfParams, VaultInfo};
use rpm_storage::*;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

fn pw(p: &[u8]) -> Auth<'_> {
    Auth::Password {
        password: p,
        keyfile_hash: None,
    }
}
fn options() -> EncryptOptions {
    EncryptOptions {
        kdf: KdfParams::fast_test(),
        chunk_size: 64 * 1024,
        ..Default::default()
    }
}
fn create(v: &Path, files: &[PathBuf], o: &EncryptOptions) {
    encrypt_sources_v5_with_threads_custom_stealth_kdf(
        files,
        v,
        b"pw",
        o,
        2,
        false,
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
}
fn info(v: &Path, auth: Auth<'_>) -> Result<VaultInfo, CryptoError> {
    rpm_core::inspect_header_seekable_with_kdf(
        &mut open_vault_reader(v).unwrap(),
        auth,
        &KdfParams::fast_test(),
    )
}
fn read(v: &Path, auth: Auth<'_>, path: &str) -> Vec<u8> {
    extract_entry_to_memory_v5_with_stealth_kdf(
        v,
        auth,
        path,
        8 * 1024 * 1024,
        &KdfParams::fast_test(),
        Arc::new(|_, _| {}),
        Arc::default(),
    )
    .unwrap()
    .to_vec()
}
fn add<'a>(v: &'a Path, file: &'a PathBuf) -> VaultUpdateOptions<'a> {
    let mut o = VaultUpdateOptions::new(v, pw(b"pw"));
    o.add_sources = std::slice::from_ref(file);
    o
}
fn write(path: PathBuf, data: impl AsRef<[u8]>) -> PathBuf {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, data).unwrap();
    path
}
fn names(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    files
}

#[test]
fn compressed_merge_long_names_filter_and_deferred_wipe() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    let folder = root.join("src/data");
    let long = "abc".repeat(42);
    write(folder.join(&long), b"long");
    write(folder.join("old/x"), b"old");
    write(folder.join("x.log"), b"log");
    write(folder.join("x"), b"x");
    write(folder.join("new"), b"before");
    create(&v, &[folder], &options());
    let second = root.join("local/data");
    let file = write(second.join("new"), b"after");
    write(second.join("ignored"), b"ignore");
    write(second.join(".rpmignore"), "ignored\n.rpmignore\n");
    write(second.join("ignored.tmp"), b"tmp");
    let mut o = add(&v, &second);
    let removals = ["data/old".into(), "*.log".into(), "data/x".into()];
    o.remove_selectors = &removals;
    o.replace_existing = true;
    o.filter.exclude_patterns.push("*.tmp".into());
    o.wipe_added_sources = true;
    let result = update_vault_v5(o).unwrap();
    assert_eq!(
        (
            result.kept_files,
            result.removed_files,
            result.replaced_files,
            result.added_files,
            result.total_files
        ),
        (1, 3, 1, 0, 2)
    );
    assert!(file.exists());
    assert_eq!(read(&v, pw(b"pw"), "data/new"), b"after");
    assert_eq!(read(&v, pw(b"pw"), &format!("data/{long}")), b"long");
    result.verify_for_wipe(2, None).unwrap();
    let plan = result.wipe_plan.unwrap();
    assert_eq!(plan.files.len(), 1);
    SecureWiper::new(1).wipe_packed_plan(&plan, None).unwrap();
    assert!(!file.exists());
    for name in [".rpmignore", "ignored", "ignored.tmp"] {
        assert!(second.join(name).exists());
    }
    assert!(v.is_file());
}

#[test]
fn recovery_update_refuses_implicit_keyfile_removal_after_unlock() {
    for (stealth, reed_solomon) in [(false, false), (false, true), (true, false)] {
        let d = tempfile::tempdir().unwrap();
        let vault = d.path().join("v.vault");
        let output = d.path().join("out.vault");
        let key = rpm_core::generate_recovery_entropy();
        let opts = EncryptOptions {
            recovery_key: Some(key.clone()),
            keyfile_hash: Some(rpm_core::generate_recovery_entropy()),
            stealth,
            reed_solomon,
            ..options()
        };
        create(&vault, &[write(d.path().join("a"), "one")], &opts);
        let before = fs::read(&vault).unwrap();
        let additions = [write(d.path().join("b"), "two")];
        let mut update = VaultUpdateOptions::new(&vault, Auth::RecoveryKey(&key));
        update.output_password = Some(b"new");
        update.stealth_kdf = &opts.kdf;
        update.output_path = stealth.then_some(output.as_path());
        update.add_sources = &additions;
        assert!(matches!(update_vault_v5_with_stealth_kdf(update),
            Err(StorageError::InvalidInput(msg)) if msg.contains("--new-keyfile") && msg.contains("--clear-keyfile")));
        assert!(before == fs::read(vault).unwrap());
        assert!(!output.exists());
    }
}

#[test]
fn rotate_verify_reuse_and_recover_password() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("a.vault");
    let old = rpm_core::generate_recovery_entropy();
    let mut opt = options();
    opt.recovery_key = Some(old.clone());
    create(&v, &[write(d.path().join("a"), "one")], &opt);
    let file = write(d.path().join("b"), "two");
    let initial = fs::read(&v).unwrap();
    let id = info(&v, pw(b"pw")).unwrap().vault_id;
    let mut bad = add(&v, &file);
    bad.recovery_mode = UpdateRecoveryMode::ReuseProvided(rpm_core::generate_recovery_entropy());
    assert!(matches!(
        update_vault_v5(bad),
        Err(StorageError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert_eq!(initial, fs::read(&v).unwrap());
    let result = update_vault_v5(add(&v, &file)).unwrap();
    assert!(result.recovery_rotated && result.has_recovery);
    assert_ne!(id, result.vault_id);
    let bytes = fs::read(&v).unwrap();
    assert_ne!(initial, bytes);
    assert!(matches!(
        info(&v, Auth::RecoveryKey(&old)),
        Err(CryptoError::AuthenticationFailed)
    ));
    let fresh = rpm_core::mnemonic_to_entropy(&result.recovery_phrase.unwrap()).unwrap();
    assert_eq!(read(&v, Auth::RecoveryKey(&fresh), "a"), b"one");
    let mut keep = add(&v, &file);
    keep.replace_existing = true;
    keep.recovery_mode = UpdateRecoveryMode::ReuseProvided(fresh.clone());
    let next = update_vault_v5(keep).unwrap();
    assert!(next.has_recovery && !next.recovery_rotated && next.recovery_phrase.is_none());
    assert_ne!(next.vault_id, result.vault_id);
    assert_ne!(bytes, fs::read(&v).unwrap());
    let mut recover = VaultUpdateOptions::new(&v, Auth::RecoveryKey(&fresh));
    let remove = ["a".into()];
    recover.remove_selectors = &remove;
    recover.output_password = Some(b"new");
    let updated = update_vault_v5(recover).unwrap();
    assert!(!updated.recovery_rotated);
    assert_eq!(read(&v, Auth::RecoveryKey(&fresh), "b"), b"two");
    assert_eq!(read(&v, pw(b"new"), "b"), b"two");
    assert!(matches!(
        info(&v, pw(b"pw")),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn uncompressed_multichunk_keyfile_and_rs_correction() {
    for threads in [1, 4] {
        let d = tempfile::tempdir().unwrap();
        let v = d.path().join("a.vault");
        let key = rpm_core::generate_recovery_entropy();
        let mut opt = options();
        opt.keyfile_hash = Some(key.clone());
        opt.compressed = false;
        opt.reed_solomon = threads == 4;
        opt.chunk_size = 1024 * 1024;
        let data = vec![77; 6 * 1024 * 1024];
        create(&v, &[write(d.path().join("a"), &data)], &opt);
        if opt.reed_solomon {
            let mut bytes = fs::read(&v).unwrap();
            bytes[3 * 1024 * 1024] ^= 4;
            fs::write(&v, bytes).unwrap();
        }
        let file = write(d.path().join("b"), "two");
        let mut o = add(&v, &file);
        o.dest_prefix = Some("sub/dir");
        o.threads = threads;
        let auth = Auth::Password {
            password: b"pw",
            keyfile_hash: Some(&key),
        };
        o.auth = auth;
        let result = update_vault_v5(o).unwrap();
        assert!(!result.has_recovery);
        assert_eq!(
            result.repaired_rs_bytes_on_read,
            u64::from(opt.reed_solomon)
        );
        let vault = info(&v, auth).unwrap();
        assert!(vault.has_keyfile && !vault.compressed);
        assert_eq!(vault.has_reed_solomon, opt.reed_solomon);
        assert_eq!(read(&v, auth, "a"), data);
        assert_eq!(read(&v, auth, "sub/dir/b"), b"two");
    }
}

#[test]
fn split_grow_shrink_then_single_part_stays_single() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    let mut opt = options();
    opt.compressed = false;
    let (_, _, parts) = encrypt_sources_v5_split(
        &[
            write(root.join("large"), vec![1; 80000]),
            write(root.join("tiny"), b"t"),
        ],
        &v,
        65536,
        b"pw",
        &opt,
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    assert_eq!(parts.len(), 2);
    assert!(matches!(
        update_vault_v5(add(&parts[0], &parts[1])),
        Err(StorageError::InvalidPath(_))
    ));
    let file = write(root.join("other"), vec![2; 70000]);
    let result = update_vault_v5(add(&parts[1], &file)).unwrap();
    assert_eq!(result.split_parts.len(), 3);
    assert_eq!(read(&parts[0], pw(b"pw"), "other"), vec![2; 70000]);
    let mut o = VaultUpdateOptions::new(&parts[0], pw(b"pw"));
    let remove = ["large".into(), "other".into()];
    o.remove_selectors = &remove;
    let result = update_vault_v5(o).unwrap();
    assert_eq!(result.split_parts, parts[..1]);
    assert!(!parts[1].exists() && !split_part_path(&v, 3).exists());
    let again = update_vault_v5(add(&parts[0], &file)).unwrap();
    assert_eq!(again.split_parts, parts[..1]);
    assert!(!parts[1].exists());
    assert_eq!(read(&parts[0], pw(b"pw"), "tiny"), b"t");
}

#[test]
fn padded_and_hidden_rejected_without_modification() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    let plain = write(root.join("data"), b"outer");
    let extra = write(root.join("add"), b"new");
    let hidden = write(root.join("secret"), b"secret");
    let mut opt = options();
    opt.container_size_bytes = Some(256 * 1024);
    create(&v, std::slice::from_ref(&plain), &opt);
    let check = |password: &[u8]| {
        let bytes = fs::read(&v).unwrap();
        let mut o = add(&v, &extra);
        o.auth = pw(password);
        assert!(matches!(
            update_vault_v5(o),
            Err(StorageError::Crypto(CryptoError::UnsupportedOperation(_)))
        ));
        assert_eq!(fs::read(&v).unwrap(), bytes);
    };
    check(b"pw");
    fs::remove_file(&v).unwrap();
    encrypt_hidden_sources_v5(
        &[plain],
        &[hidden],
        &v,
        b"pw",
        b"secret",
        &HiddenEncryptOptions {
            kdf: opt.kdf,
            container_size_bytes: 256 * 1024,
            ..Default::default()
        },
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    check(b"pw");
    check(b"secret");
}

#[test]
fn stealth_exclusive_output_without_staging() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("opaque");
    let extra = write(root.join("new"), b"new");
    let mut opt = options();
    opt.stealth = true;
    create(&v, &[write(root.join("data"), "old")], &opt);
    let mut o = add(&v, &extra);
    o.stealth_kdf = &opt.kdf;
    assert!(matches!(
        update_vault_v5_with_stealth_kdf(o),
        Err(StorageError::InvalidInput(_))
    ));
    let out = root.join("result/out.dat");
    let dst = out.clone();
    let mut o = add(&v, &extra);
    o.stealth_kdf = &opt.kdf;
    o.output_path = Some(&out);
    o.progress = Arc::new(move |_, _| assert_eq!(names(dst.parent().unwrap()), vec![dst.clone()]));
    update_vault_v5_with_stealth_kdf(o).unwrap();
    assert_eq!(read(&out, pw(b"pw"), "data"), b"old");
    assert!(info(&out, pw(b"pw")).unwrap().is_stealth);
}

#[test]
fn rejects_unsafe_plans_and_tampered_final_frame() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    write(root.join("a/b"), "b");
    create(
        &v,
        &[write(root.join("Notes.txt"), "old"), root.join("a")],
        &options(),
    );
    let case = write(root.join("sub/notes.txt"), "case");
    let same = write(root.join("other/Notes.txt"), "exact");
    let nested = write(root.join("c"), "c");
    let original = fs::read(&v).unwrap();
    let mut refused = vec![
        (&same, None, false),
        (&nested, Some("a/b"), true),
        (&nested, Some("../oops"), false),
        (&v, None, false),
    ];
    if cfg!(windows) {
        // Both would be one file here.
        refused.push((&case, None, true));
        refused.push((&nested, Some("A/B"), false));
        refused.push((&nested, Some("nul"), false));
        refused.push((&nested, Some("x:y"), false));
    }
    for (file, prefix, replace) in refused {
        let mut o = add(&v, file);
        o.dest_prefix = prefix;
        o.replace_existing = replace;
        assert!(matches!(
            update_vault_v5(o),
            Err(StorageError::InvalidPath(_))
        ));
    }
    for paths in [
        vec!["a".into(), "missing".into()],
        vec!["a".into(), "Notes.txt".into()],
    ] {
        let mut o = VaultUpdateOptions::new(&v, pw(b"pw"));
        o.remove_selectors = &paths;
        assert!(matches!(
            update_vault_v5(o),
            Err(StorageError::InvalidInput(_))
        ));
    }
    assert_eq!(fs::read(&v).unwrap(), original);
    let mut tampered = original;
    *tampered.last_mut().unwrap() ^= 1;
    fs::write(&v, &tampered).unwrap();
    let before = names(root);
    let o = add(&v, &nested);
    let cancel = o.cancel.clone();
    assert!(matches!(
        update_vault_v5(o),
        Err(StorageError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert!(!cancel.load(Ordering::Relaxed));
    assert_eq!(fs::read(&v).unwrap(), tampered);
    assert_eq!(names(root), before);
}

#[test]
fn cancel_during_stream_does_not_publish() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    let mut opt = options();
    opt.compressed = false;
    create(&v, &[write(root.join("a"), vec![1; 2 * 1024 * 1024])], &opt);
    let original = fs::read(&v).unwrap();
    let file = write(root.join("b"), "b");
    let mut o = add(&v, &file);
    let cancel = Arc::new(AtomicBool::new(false));
    o.cancel = cancel.clone();
    o.progress = Arc::new(move |_, _| cancel.store(true, Ordering::Relaxed));
    assert!(matches!(update_vault_v5(o), Err(StorageError::Cancelled)));
    assert_eq!(fs::read(&v).unwrap(), original);
}

/// A vault with these entries, as another system can make it. A final slash means a folder.
fn foreign_vault(path: &Path, entries: &[&str]) {
    let mut tar = tar::Builder::new(Vec::new());
    let mut manifest =
        packager::collect_manifest(&[write(path.with_extension("tmp"), "")], false, None).unwrap();
    manifest.files.clear();
    for name in entries {
        let folder = name.ends_with('/');
        let data = if folder { "" } else { *name };
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o600);
        header.set_size(data.len() as u64);
        header.set_entry_type(if folder {
            tar::EntryType::Directory
        } else {
            tar::EntryType::Regular
        });
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_cksum();
        tar.append(&header, data.as_bytes()).unwrap();
        if !folder {
            manifest.files.push(rpm_core::FileManifestEntry {
                path: (*name).into(),
                size: data.len() as u64,
                modified_unix: 0,
            });
        }
    }
    manifest.file_count = manifest.files.len() as u64;
    manifest.original_size = manifest.files.iter().map(|f| f.size).sum();
    let tar = tar.into_inner().unwrap();
    let mut wire = vec![];
    let opts = EncryptOptions {
        compressed: false,
        ..options()
    };
    let (mut tar, mut quiet) = (tar.as_slice(), |_| {});
    rpm_core::encrypt_stream(
        &mut tar, &mut wire, &manifest, b"pw", &opts, &mut quiet, None,
    )
    .unwrap();
    fs::write(path, wire).unwrap();
}

#[test]
fn entries_from_another_system_do_not_block_an_update() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("a.vault");
    let old = [
        "docs/",
        "docs/Not: 2024.txt",
        "docs/what?.md",
        "docs/end.",
        "docs/aux.c",
        "docs/nul",
        "docs/README",
        "docs/readme",
        "Docs/",
        "Docs/x",
        "empty|/",
    ];
    let files: Vec<_> = old.into_iter().filter(|n| !n.ends_with('/')).collect();
    let new = write(d.path().join("new.txt"), "new");
    let listed = || {
        let info = info(&v, pw(b"pw")).unwrap();
        let names: std::collections::BTreeSet<_> =
            info.metadata.files.iter().map(|f| f.path.clone()).collect();
        names
    };
    foreign_vault(&v, &old);
    let result = update_vault_v5(add(&v, &new)).unwrap();
    assert_eq!((result.kept_files, result.added_files), (files.len(), 1));
    let mut expected: std::collections::BTreeSet<_> = files.iter().map(|n| n.to_string()).collect();
    expected.insert("new.txt".into());
    assert_eq!(listed(), expected);
    for name in &files {
        assert_eq!(read(&v, pw(b"pw"), name), name.as_bytes(), "{name}");
    }

    // Each of them can be removed.
    for name in files {
        let selectors = [name.replace('?', "[?]")];
        let mut o = VaultUpdateOptions::new(&v, pw(b"pw"));
        o.remove_selectors = &selectors;
        update_vault_v5(o).unwrap();
        expected.remove(name);
        assert_eq!(listed(), expected, "{name}");
    }
}

#[test]
fn an_escaping_entry_still_stops_an_update() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("a.vault");
    let new = write(d.path().join("new.txt"), "new");
    for bad in ["../up", "a/../../up", "/root", "C:/x"] {
        foreign_vault(&v, &["ok", bad]);
        let before = fs::read(&v).unwrap();
        let err = update_vault_v5(add(&v, &new)).unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)), "{bad}: {err}");
        assert_eq!(fs::read(&v).unwrap(), before);
    }
}

#[test]
fn authenticated_but_inconsistent_tar_or_gzip_never_commits() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("bad.vault");
    let extra = write(root.join("add"), "added");
    let sources = [write(root.join("a"), vec![8; 2 * 1024 * 1024])];
    for bad_crc in [false, true] {
        let mut opts = options();
        opts.compressed = bad_crc;
        let mut manifest = packager::collect_manifest(&sources, bad_crc, None).unwrap();
        let mut tar = vec![];
        packager::pack_sources(&sources, &mut tar, bad_crc, None, |_| {}).unwrap();
        if bad_crc {
            let trailer = tar.len() - 8;
            tar[trailer] ^= 1;
        } else {
            manifest.files[0].size += 1;
        }
        let mut wire = vec![];
        rpm_core::encrypt_stream(
            &mut tar.as_slice(),
            &mut wire,
            &manifest,
            b"pw",
            &opts,
            |_| {},
            None,
        )
        .unwrap();
        fs::write(&v, &wire).unwrap();
        let before = names(root);
        let o = add(&v, &extra);
        let cancel = o.cancel.clone();
        let err = update_vault_v5(o).unwrap_err();
        if bad_crc {
            assert!(matches!(err, StorageError::Io(_)), "{err}");
        } else {
            assert!(matches!(err, StorageError::InvalidPath(_)), "{err}");
        }
        assert!(!cancel.load(Ordering::Relaxed));
        assert_eq!(names(root), before);
        assert_eq!(fs::read(&v).unwrap(), wire);
    }
}

#[test]
fn explicit_output_no_clobber_and_split_without_touching_source() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("src.vault");
    let mut opts = options();
    opts.compressed = false;
    create(&v, &[write(root.join("a"), "a")], &opts);
    let before = fs::read(&v).unwrap();
    let extra = write(root.join("b"), vec![9; 90000]);
    let out = write(root.join("dest.vault"), "existing");
    let mut o = add(&v, &extra);
    o.output_path = Some(&out);
    assert!(
        matches!(update_vault_v5(o),Err(StorageError::Io(err)) if err.kind()==std::io::ErrorKind::AlreadyExists)
    );
    assert_eq!(fs::read(&out).unwrap(), b"existing");
    let mut o = add(&v, &extra);
    o.output_path = Some(&out);
    o.force_overwrite_output = true;
    update_vault_v5(o).unwrap();
    assert_eq!(read(&out, pw(b"pw"), "a"), b"a");
    let split = root.join("new.vault");
    let mut o = add(&v, &extra);
    o.output_path = Some(&split);
    o.split_part_size = Some(65536);
    let r = update_vault_v5(o).unwrap();
    assert_eq!(r.split_parts.len(), 2);
    assert_eq!(read(&r.output_path, pw(b"pw"), "b"), vec![9; 90000]);
    assert_eq!(fs::read(&v).unwrap(), before);
}

#[test]
fn hard_link_in_added_tree_aborts_without_wipe_or_publication() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    create(&v, &[write(root.join("a"), "original")], &options());
    let before = fs::read(&v).unwrap();
    let folder = root.join("local");
    fs::create_dir(&folder).unwrap();
    let alias = folder.join("alias");
    fs::hard_link(&v, &alias).unwrap();
    let mut o = add(&v, &folder);
    o.wipe_added_sources = true;
    assert!(matches!(
        update_vault_v5(o),
        Err(StorageError::InvalidPath(_))
    ));
    assert_eq!(fs::read(&v).unwrap(), before);
    assert_eq!(fs::read(&alias).unwrap(), before);
}

#[test]
fn no_recovery_cannot_be_reused_and_recovery_requires_new_password() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("a.vault");
    create(&v, &[write(root.join("a"), "original")], &options());
    let key = rpm_core::generate_recovery_entropy();
    let file = write(root.join("b"), "extra");
    let mut o = add(&v, &file);
    o.recovery_mode = UpdateRecoveryMode::ReuseProvided(key.clone());
    assert!(matches!(
        update_vault_v5(o),
        Err(StorageError::InvalidInput(_))
    ));
    let mut o = add(&v, &file);
    o.recovery_mode = UpdateRecoveryMode::UseExplicitFresh(key.clone());
    let r = update_vault_v5(o).unwrap();
    assert!(r.has_recovery && r.recovery_rotated);
    assert_eq!(
        *r.recovery_phrase.unwrap(),
        *rpm_core::entropy_to_mnemonic(&key).unwrap()
    );
    let before = fs::read(&v).unwrap();
    let remove = ["a".into()];
    for empty in [None, Some(&b""[..])] {
        let mut o = VaultUpdateOptions::new(&v, Auth::RecoveryKey(&key));
        o.remove_selectors = &remove;
        o.output_password = empty;
        assert!(matches!(
            update_vault_v5(o),
            Err(StorageError::InvalidInput(_))
        ));
    }
    assert_eq!(fs::read(&v).unwrap(), before);
}

#[test]
fn nested_vault_requires_frozen_exclusion_and_survives_wipe() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let folder = root.join("tree");
    let v = folder.join("a.vault");
    let extra = write(folder.join("new"), "added");
    create(&v, &[write(root.join("a"), "original")], &options());
    assert!(matches!(
        update_vault_v5(add(&v, &folder)),
        Err(StorageError::InvalidPath(_))
    ));
    let mut o = add(&v, &folder);
    o.filter.exclude_patterns.push("*.vault".into());
    o.wipe_added_sources = true;
    let result = update_vault_v5(o).unwrap();
    result.verify_for_wipe(2, None).unwrap();
    let plan = result.wipe_plan.unwrap();
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files[0].path, extra);
    SecureWiper::new(1).wipe_packed_plan(&plan, None).unwrap();
    assert!(!extra.exists());
    assert_eq!(read(&v, pw(b"pw"), "tree/new"), b"added");
}

#[test]
fn large_v5_chunks_use_sequential_stages() {
    let dir = tempfile::tempdir().unwrap();
    let v = dir.path().join("large.vault");
    let mut opt = options();
    opt.chunk_size = 8 * 1024 * 1024;
    opt.compressed = false;
    create(
        &v,
        &[write(
            dir.path().join("a"),
            vec![5; opt.chunk_size as usize + 1],
        )],
        &opt,
    );
    let file = write(dir.path().join("b"), "new");
    update_vault_v5(add(&v, &file)).unwrap();
    assert_eq!(info(&v, pw(b"pw")).unwrap().chunk_size, opt.chunk_size);
    assert_eq!(read(&v, pw(b"pw"), "b"), b"new");
}

#[test]
fn recovery_update_requires_bound_interactive_approval() {
    use rpm_core::header::{KdfConsent, KdfPolicy};
    let dir = tempfile::tempdir().unwrap();
    let v = dir.path().join("costly.vault");
    let key = rpm_core::generate_recovery_entropy();
    let mut opt = options();
    opt.kdf.parallelism = rpm_core::UNCONFIRMED_MAX_KDF_PARALLELISM + 1;
    opt.recovery_key = Some(key.clone());
    create(&v, &[write(dir.path().join("a"), "a")], &opt);
    let file = write(dir.path().join("b"), "new");
    let attempt = |approval: &KdfConsent| {
        let mut o = add(&v, &file);
        o.auth = Auth::RecoveryKey(&key);
        o.output_password = Some(b"new");
        o.allow_expensive_kdf = KdfPolicy::Interactive(approval);
        update_vault_v5(o)
    };
    let mut approval = KdfConsent::default();
    assert!(matches!(
        attempt(&approval),
        Err(StorageError::Crypto(CryptoError::ExpensiveKdf { .. }))
    ));
    assert!(approval.pending());
    approval.confirm();
    attempt(&approval).unwrap();
    assert_eq!(read(&v, Auth::RecoveryKey(&key), "b"), b"new");
}

#[test]
fn reject_nameless_additions_before_traversal() {
    let d = tempfile::tempdir().unwrap();
    let vault = write(d.path().join("test.vault"), "placeholder");
    for src in [PathBuf::from("."), PathBuf::from(".."), d.path().join("..")] {
        let err = repack::validate_update_paths(&vault, None, None, false, &[src], &[], None)
            .unwrap_err();
        assert!(matches!(err, StorageError::InvalidPath(_)));
    }
}

#[cfg(any(unix, windows))]
#[test]
fn skipped_links_are_reported_and_not_added_to_wipe_plan() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let vault = root.join("test.vault");
    let source = write(root.join("a"), "a");
    create(&vault, std::slice::from_ref(&source), &options());
    let folder = root.join("local");
    let regular = write(folder.join("regular"), "added");
    let link = folder.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&source, &link).unwrap();
    #[cfg(windows)]
    if let Err(err) = std::os::windows::fs::symlink_file(&source, &link) {
        if err.raw_os_error() == Some(1314) {
            eprintln!("symlink privilege unavailable");
            return;
        }
        panic!("{err}");
    }
    let mut o = add(&vault, &folder);
    o.wipe_added_sources = true;
    let result = update_vault_v5(o).unwrap();
    assert_eq!(result.skipped_entries, 1);
    let plan = result.wipe_plan.unwrap();
    assert_eq!(plan.files.len(), 1);
    assert_eq!(plan.files[0].path, regular);
}

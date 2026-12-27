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
        let mut full = VaultUpdateOptions::new(&v, pw(password));
        full.reencrypt = true;
        full.output_password = Some(b"new");
        let error = update_vault_v5(full).unwrap_err();
        assert!(matches!(
            error,
            StorageError::Crypto(CryptoError::UnsupportedOperation(_))
        ));
        assert_eq!(fs::read(&v).unwrap(), bytes);
        error.to_string()
    };
    let refusal = check(b"pw");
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
    assert_eq!(check(b"pw"), refusal);
    assert_eq!(check(b"secret"), refusal);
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

#[test]
fn full_rotation_changes_payload_and_dek_and_preserves_or_raises_kdf() {
    let dir = tempfile::tempdir().unwrap();
    let v = dir.path().join("data.vault");
    let mut enc = options();
    enc.compressed = true;
    enc.kdf = KdfParams {
        memory_kib: 24 * 1024,
        iterations: 3,
        parallelism: 1,
    };
    let old = rpm_core::generate_recovery_entropy();
    enc.recovery_key = Some(old.clone());
    create(&v, &[write(dir.path().join("data"), b"content")], &enc);
    let unlock = |pw_bytes: &[u8]| {
        let mut input = open_vault_reader(&v).unwrap();
        let rpm_core::UnlockedVault::Outer { dek, hdr_len, .. } =
            rpm_core::unlock_seekable(&mut input, pw(pw_bytes)).unwrap()
        else {
            panic!()
        };
        (dek, fs::read(&v).unwrap()[hdr_len as usize..].to_vec())
    };
    let (before, bytes) = unlock(b"pw");
    let mut opts = VaultUpdateOptions::new(&v, pw(b"pw"));
    opts.reencrypt = true;
    opts.output_password = Some(b"new");
    opts.new_kdf = Some(KdfParams {
        memory_kib: 32 * 1024,
        iterations: 2,
        parallelism: 2,
    });
    let result = update_vault_v5(opts).unwrap();
    assert!(result.written && result.recovery_rotated && result.has_recovery);
    let key = rpm_core::mnemonic_to_entropy(&result.recovery_phrase.unwrap()).unwrap();
    let (after, payload) = unlock(b"new");
    assert!(before.as_bytes() != after.as_bytes());
    assert_ne!(bytes, payload);
    assert!(info(&v, pw(b"pw")).is_err());
    assert!(info(&v, Auth::RecoveryKey(&old)).is_err());
    assert_eq!(read(&v, Auth::RecoveryKey(&key), "data"), b"content");
    let vault = info(&v, pw(b"new")).unwrap();
    assert!(vault.compressed);
    assert_eq!(
        (vault.argon_memory_kib, vault.argon_iterations),
        (24 * 1024, 3)
    );
    for (memory_kib, expected) in [(20 * 1024, (24 * 1024, 3)), (28 * 1024, (28 * 1024, 4))] {
        let mut opts = VaultUpdateOptions::new(&v, pw(b"new"));
        opts.reencrypt = true;
        opts.new_kdf = Some(KdfParams {
            memory_kib,
            iterations: 4,
            parallelism: 1,
        });
        update_vault_v5(opts).unwrap();
        let vault = info(&v, pw(b"new")).unwrap();
        assert_eq!((vault.argon_memory_kib, vault.argon_iterations), expected);
    }
}

#[test]
fn full_rotation_split_and_rs_in_place_and_to_output() {
    for rs in [true, false] {
        let d = tempfile::tempdir().unwrap();
        let vault = d.path().join("input.vault");
        let mut enc = options();
        enc.reed_solomon = rs;
        enc.compressed = false;
        let bytes = vec![42; 150_000];
        create(&vault, &[write(d.path().join("data"), &bytes)], &enc);
        let original = fs::read(&vault).unwrap();
        let output = d.path().join("split.vault");
        let mut opts = VaultUpdateOptions::new(&vault, pw(b"pw"));
        opts.output_password = Some(b"new");
        opts.reencrypt = true;
        opts.output_path = Some(&output);
        opts.split_part_size = Some(65536);
        let split = update_vault_v5(opts).unwrap();
        assert!(!split.has_recovery && split.recovery_phrase.is_none());
        assert_eq!(original, fs::read(&vault).unwrap());
        assert!(split.split_parts.len() > 1);
        assert_eq!(read(&split.output_path, pw(b"new"), "data"), bytes);
        let mut opts = VaultUpdateOptions::new(&split.split_parts[1], pw(b"new"));
        opts.output_password = Some(b"again");
        opts.reencrypt = true;
        let updated = update_vault_v5(opts).unwrap();
        assert_eq!(updated.output_path, split.output_path);
        assert!(info(&updated.output_path, pw(b"new")).is_err());
        assert_eq!(
            info(&updated.output_path, pw(b"again"))
                .unwrap()
                .has_reed_solomon,
            rs
        );
        assert_eq!(read(&updated.output_path, pw(b"again"), "data"), bytes);
    }
}

fn sync<'a>(
    v: &'a Path,
    folder: &'a Path,
    vault_folder: Option<&'a str>,
) -> VaultUpdateOptions<'a> {
    let mut opts = VaultUpdateOptions::new(v, pw(b"pw"));
    opts.sync = Some(SyncSource {
        folder,
        vault_folder,
    });
    opts
}

#[test]
fn sync_preview_confirmation_and_exact_tree() {
    let d = tempfile::tempdir().unwrap();
    let root = d.path();
    let v = root.join("v");
    let folder = root.join("Photos");
    let outside = write(root.join("Other/note"), b"outside");
    for name in [
        "same",
        "sub/a",
        "gone",
        "skip/kept",
        "missing/f.log",
        "becomes_dir",
        "becomes_file/old",
    ] {
        write(folder.join(name), b"old");
    }
    fs::create_dir(folder.join("gone_dir")).unwrap();
    create(
        &v,
        &[folder.clone(), outside.parent().unwrap().to_owned()],
        &options(),
    );
    let original = fs::read(&v).unwrap();
    for name in [
        "gone",
        "becomes_dir",
        "missing/f.log",
        "becomes_file/old",
        "skip/kept",
    ] {
        fs::remove_file(folder.join(name)).unwrap();
    }
    for name in ["missing", "skip", "gone_dir", "becomes_file"] {
        fs::remove_dir(folder.join(name)).unwrap();
    }
    fs::create_dir(folder.join("new_empty")).unwrap();
    for name in ["becomes_file", "becomes_dir/new", "sub/a", "sub/new"] {
        write(folder.join(name), b"updated");
    }
    let options = || {
        let mut o = sync(&v, &folder, None);
        o.filter.exclude_patterns = vec!["skip/".into(), "*.log".into(), "typo".into()];
        o
    };
    let o = options();
    let plan = preview_sync(&o).unwrap();
    // The other two patterns match only files that are gone from the folder.
    assert_eq!(o.filter.unmatched.take(), ["typo"]);
    let paths = |entries: &[rpm_core::FileManifestEntry]| {
        entries.iter().map(|e| e.path.clone()).collect::<Vec<_>>()
    };
    assert_eq!(
        paths(&plan.added),
        [
            "Photos/becomes_dir/new",
            "Photos/becomes_file",
            "Photos/sub/new"
        ]
    );
    assert_eq!(paths(&plan.changed), ["Photos/sub/a"]);
    assert_eq!(plan.changed[0].size, 7);
    assert_eq!(
        paths(&plan.removed),
        [
            "Photos/becomes_dir",
            "Photos/becomes_file/old",
            "Photos/gone"
        ]
    );
    assert_eq!((plan.unchanged, plan.kept, plan.skipped), (1, 2, 0));
    let calls = std::cell::Cell::new(0);
    let thread = std::thread::current().id();
    let confirm = |p: &SyncPlan| {
        assert_eq!(thread, std::thread::current().id());
        assert_eq!(p, &plan);
        calls.set(calls.get() + 1);
        false
    };
    let mut o = options();
    o.on_sync_plan = Some(&confirm);
    o.on_low_space = Some(&|_| panic!());
    assert!(matches!(update_vault_v5(o), Err(StorageError::Cancelled)));
    assert_eq!(calls.get(), 1);
    assert_eq!(original, fs::read(&v).unwrap());
    let mut o = options();
    let ignore_unchanged = |_: &SyncPlan| {
        fs::remove_file(folder.join("same")).unwrap();
        true
    };
    o.on_sync_plan = Some(&ignore_unchanged);
    let unmatched = o.filter.unmatched.clone();
    let result = update_vault_v5(o).unwrap();
    assert_eq!(unmatched.take(), ["typo"]);
    assert!(result.written);
    assert_eq!(result.sync, Some(plan));
    let expected = [
        "Other/note",
        "Photos/becomes_dir/new",
        "Photos/becomes_file",
        "Photos/missing/f.log",
        "Photos/same",
        "Photos/skip/kept",
        "Photos/sub/a",
        "Photos/sub/new",
    ];
    assert_eq!(
        paths(&info(&v, pw(b"pw")).unwrap().metadata.files),
        expected
    );
    let mut reader = open_vault_reader(&v).unwrap();
    let unlocked = rpm_core::unlock_seekable(&mut reader, pw(b"pw")).unwrap();
    let mut tar_bytes = zeroize::Zeroizing::new(Vec::new());
    rpm_core::decrypt_unlocked_stream(&mut reader, &mut *tar_bytes, &unlocked, |_| {}, None)
        .unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&tar_bytes[..]));
    let entries: Vec<_> = archive
        .entries()
        .unwrap()
        .map(|e| e.unwrap().path().unwrap().into_owned())
        .collect();
    assert!(entries.contains(&PathBuf::from("Photos/new_empty")));
    assert!(!entries.contains(&PathBuf::from("Photos/gone_dir")));
    for path in expected {
        let bytes = match path {
            "Other/note" => "outside",
            "Photos/same" | "Photos/skip/kept" | "Photos/missing/f.log" => "old",
            _ => "updated",
        };
        assert_eq!(read(&v, pw(b"pw"), path), bytes.as_bytes());
    }
}

#[test]
fn sync_rejects_missing_empty_unknown_and_conflicting_inputs() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let file = write(d.path().join("A/item"), "abc");
    write(d.path().join("B/file"), "x");
    create(
        &v,
        &[file.parent().unwrap().to_owned(), d.path().join("B")],
        &options(),
    );
    let bytes = fs::read(&v).unwrap();
    let local = d.path().join("local");
    for folder in [&local, &file] {
        assert!(preview_sync(&sync(&v, folder, Some("A"))).is_err());
    }
    fs::create_dir(&local).unwrap();
    let error = preview_sync(&sync(&v, &local, None))
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("found: A, B") && error.contains("--vault-folder"),
        "{error}"
    );
    for exclude in [false, true] {
        let mut o = sync(&v, &local, Some("A"));
        if exclude {
            write(local.join("x"), "x");
            o.filter.exclude_patterns = vec!["*".into()];
        }
        let err = update_vault_v5(o).unwrap_err();
        assert!(
            matches!(err, StorageError::InvalidInput(_))
                && err.to_string().contains("klasörde dosya yok")
        );
    }
    let removes = ["A".to_owned()];
    for i in 0..5 {
        let mut o = sync(&v, &local, Some("A"));
        match i {
            0 => o.add_sources = std::slice::from_ref(&file),
            1 => o.remove_selectors = &removes,
            2 => o.dest_prefix = Some("prefix"),
            3 => o.replace_existing = true,
            _ => o.wipe_added_sources = true,
        }
        assert!(matches!(
            update_vault_v5(o),
            Err(StorageError::InvalidInput(_))
        ));
    }
    assert_eq!(fs::read(&v).unwrap(), bytes);
    let result = update_vault_v5(sync(&v, &local, Some("./A/"))).unwrap();
    assert_eq!(result.sync.unwrap().vault_folder, "A");
    assert_eq!(read(&v, pw(b"pw"), "A/x"), b"x");
    assert_eq!(read(&v, pw(b"pw"), "B/file"), b"x");
}

#[test]
fn sync_noop_and_source_drift_leave_original_and_destination_untouched() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("local");
    let mut enc = options();
    enc.recovery_key = Some(rpm_core::generate_recovery_entropy());
    create(&v, &[write(folder.join("a"), "a")], &enc);
    let bytes = fs::read(&v).unwrap();
    let id = info(&v, pw(b"pw")).unwrap().vault_id;
    fs::create_dir(folder.join("empty")).unwrap();
    let out = d.path().join("destination/v");
    let mut o = sync(&v, &folder, Some("."));
    o.output_path = Some(&out);
    let r = update_vault_v5(o).unwrap();
    assert!(
        !r.written
            && r.sync.unwrap().is_empty()
            && r.has_recovery
            && !r.recovery_rotated
            && r.recovery_phrase.is_none()
    );
    assert_eq!((r.vault_id, r.output_path), (id, v.clone()));
    for i in 0..3 {
        let new = write(folder.join("new"), "new");
        let drift = |_: &SyncPlan| {
            match i {
                0 => fs::remove_file(&new).unwrap(),
                1 => fs::write(&new, "longer").unwrap(),
                _ => fs::write(folder.join("unexpected"), "unplanned").unwrap(),
            }
            true
        };
        let mut o = sync(&v, &folder, Some("."));
        o.on_sync_plan = Some(&drift);
        assert!(update_vault_v5(o).is_err());
        assert_eq!(fs::read(&v).unwrap(), bytes);
        assert!(!out.parent().unwrap().exists());
    }
}

#[test]
fn sync_protects_vault_output_and_hard_links() {
    let d = tempfile::tempdir().unwrap();
    let folder = d.path().join("local");
    let v = folder.join("self.vault");
    let file = write(folder.join("item"), "data");
    create(&v, &[file], &options());
    let original = fs::read(&v).unwrap();
    let options = || sync(&v, &folder, Some("."));
    assert!(preview_sync(&options()).is_err());
    let mut o = options();
    o.filter.exclude_patterns = vec!["self.vault".into()];
    assert!(preview_sync(&o).unwrap().is_empty());
    let out = folder.join("out");
    o.output_path = Some(&out);
    assert!(preview_sync(&o).is_err());
    o.output_path = None;
    fs::hard_link(&v, folder.join("alias")).unwrap();
    assert!(preview_sync(&o).is_err());
    assert!(update_vault_v5(o).is_err());
    assert_eq!(fs::read(&v).unwrap(), original);
}

#[cfg(windows)]
#[test]
fn sync_case_only_file_and_directory_renames() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("Photos");
    write(folder.join("Dir/a"), "data");
    write(folder.join("Foo.txt"), "foo");
    create(&v, std::slice::from_ref(&folder), &options());
    for (from, to) in [("Dir", "dir"), ("Foo.txt", "foo.txt")] {
        fs::rename(folder.join(from), folder.join(to)).unwrap();
    }
    let result = update_vault_v5(sync(&v, &d.path().join("photos"), None)).unwrap();
    let plan = result.sync.unwrap();
    assert_eq!(plan.vault_folder, "Photos");
    assert_eq!((plan.added.len(), plan.removed.len()), (2, 2));
    let names = info(&v, pw(b"pw"))
        .unwrap()
        .metadata
        .files
        .into_iter()
        .map(|e| e.path)
        .collect::<Vec<_>>();
    assert_eq!(names, ["Photos/dir/a", "Photos/foo.txt"]);
    assert_eq!(read(&v, pw(b"pw"), "Photos/dir/a"), b"data");
}

#[cfg(unix)]
#[test]
fn sync_never_follows_links_or_removes_their_old_files() {
    use std::os::unix::fs::symlink;
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("local");
    write(folder.join("dir/a"), "data");
    write(folder.join("file"), "old");
    create(&v, std::slice::from_ref(&folder), &options());
    fs::remove_dir_all(folder.join("dir")).unwrap();
    fs::remove_file(folder.join("file")).unwrap();
    symlink("missing", folder.join("file")).unwrap();
    symlink(d.path(), folder.join("dir")).unwrap();
    symlink(&folder, d.path().join("link")).unwrap();
    write(folder.join("new"), "add");
    assert!(preview_sync(&sync(&v, &d.path().join("link"), Some("local"))).is_err());
    let p = update_vault_v5(sync(&v, &folder, None))
        .unwrap()
        .sync
        .unwrap();
    assert_eq!((p.kept, p.skipped, p.removed.len()), (2, 2, 0));
    assert_eq!(read(&v, pw(b"pw"), "local/dir/a"), b"data");
    assert_eq!(read(&v, pw(b"pw"), "local/file"), b"old");
}

#[test]
fn sync_keeps_files_whose_folder_became_a_link_even_after_approval() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("local");
    let elsewhere = d.path().join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    write(folder.join("moved/a"), "data");
    write(folder.join("gone"), "old");
    create(&v, std::slice::from_ref(&folder), &options());
    let before = fs::read(&v).unwrap();
    fs::remove_dir_all(folder.join("moved")).unwrap();
    fs::remove_file(folder.join("gone")).unwrap();
    write(folder.join("new"), "add");
    // The user moves the folder to another disk and leaves a link to it.
    let link = || {
        #[cfg(unix)]
        std::os::unix::fs::symlink(&elsewhere, folder.join("moved")).unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([&folder.join("moved"), &elsewhere])
            .output()
            .unwrap()
            .status
            .success());
    };
    let late = |plan: &SyncPlan| {
        assert_eq!((plan.removed.len(), plan.kept), (2, 0));
        link();
        true
    };
    let mut o = sync(&v, &folder, None);
    o.on_sync_plan = Some(&late);
    let err = update_vault_v5(o).unwrap_err().to_string();
    assert!(err.contains("changed after scan"), "{err}");
    assert_eq!(fs::read(&v).unwrap(), before);

    let plan = update_vault_v5(sync(&v, &folder, None))
        .unwrap()
        .sync
        .unwrap();
    assert_eq!((plan.removed.len(), plan.kept, plan.skipped), (1, 1, 1));
    assert_eq!(plan.removed[0].path, "local/gone");
    assert_eq!(read(&v, pw(b"pw"), "local/moved/a"), b"data");
}

#[cfg(unix)]
#[test]
fn sync_skips_an_excluded_unreadable_folder() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("local");
    let private = folder.join("private");
    write(private.join("a"), "data");
    create(&v, std::slice::from_ref(&folder), &options());
    write(folder.join("new"), "add");
    let mut opts = sync(&v, &folder, None);
    opts.filter.exclude_patterns.push("private/".into());
    fs::set_permissions(&private, fs::Permissions::from_mode(0o000)).unwrap();
    let result = update_vault_v5(opts);
    fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(result.unwrap().sync.unwrap().kept, 1);
    assert_eq!(read(&v, pw(b"pw"), "local/private/a"), b"data");
}

#[cfg(unix)]
#[test]
fn sync_stops_at_an_unreadable_folder() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("local");
    write(folder.join("private/a"), "data");
    write(folder.join("b"), "data");
    create(&v, std::slice::from_ref(&folder), &options());
    let before = fs::read(&v).unwrap();
    let private = folder.join("private");
    let mode = |mode| fs::set_permissions(&private, fs::Permissions::from_mode(mode)).unwrap();
    write(folder.join("new"), "add");
    // Without any access, and with a readable list of files that cannot be opened.
    for denied in [0o000, 0o400] {
        mode(denied);
        let is_root = fs::symlink_metadata(private.join("a")).is_ok();
        let result = update_vault_v5(sync(&v, &folder, None)).map(|_| ());
        mode(0o700);
        if is_root {
            return;
        }
        assert!(result.is_err());
        assert_eq!(fs::read(&v).unwrap(), before);
    }
}

#[test]
fn nested_sync_respects_mtimes_and_rechecks_deletions_after_approval() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("vault");
    let backup = d.path().join("backup");
    let folder = backup.join("Photos");
    let same = write(folder.join("same"), "aaa");
    let changed = write(folder.join("changed"), "aaa");
    let removed = write(folder.join("gone"), "aaa");
    write(backup.join("Photos2/item"), "outside");
    create(&v, &[backup], &options());
    let before = fs::read(&v).unwrap();
    let mtime = fs::metadata(&same).unwrap().modified().unwrap();
    for (file, time) in [
        (&same, mtime),
        (&changed, mtime + std::time::Duration::from_secs(60)),
    ] {
        fs::write(file, "bbb").unwrap();
        fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(time)
            .unwrap();
    }
    fs::remove_file(&removed).unwrap();
    let options = || sync(&v, &folder, Some("backup/Photos"));
    let undo = |plan: &SyncPlan| {
        assert_eq!(plan.unchanged, 1);
        assert_eq!(plan.changed[0].path, "backup/Photos/changed");
        assert_eq!(plan.removed[0].path, "backup/Photos/gone");
        fs::write(&removed, "back").unwrap();
        true
    };
    let mut o = options();
    o.on_sync_plan = Some(&undo);
    assert!(update_vault_v5(o).is_err());
    assert_eq!(before, fs::read(&v).unwrap());
    fs::remove_file(&removed).unwrap();
    let result = update_vault_v5(options()).unwrap();
    assert_eq!(
        (
            result.kept_files,
            result.replaced_files,
            result.removed_files
        ),
        (2, 1, 1)
    );
    assert_eq!(read(&v, pw(b"pw"), "backup/Photos/same"), b"aaa");
    assert_eq!(read(&v, pw(b"pw"), "backup/Photos/changed"), b"bbb");
    assert_eq!(read(&v, pw(b"pw"), "backup/Photos2/item"), b"outside");
}

#[test]
fn stealth_full_rotation_ignores_proposed_kdf() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("opaque");
    let out = d.path().join("new");
    let mut enc = options();
    enc.stealth = true;
    create(&v, &[write(d.path().join("item"), "data")], &enc);
    let mut opts = VaultUpdateOptions::new(&v, pw(b"pw"));
    opts.reencrypt = true;
    opts.output_password = Some(b"new");
    opts.output_path = Some(&out);
    opts.new_kdf = Some(KdfParams::default());
    opts.stealth_kdf = &enc.kdf;
    update_vault_v5_with_stealth_kdf(opts).unwrap();
    assert_eq!(read(&out, pw(b"new"), "item"), b"data");
    assert!(matches!(
        info(&out, pw(b"pw")),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[cfg(windows)]
#[test]
fn sync_keeps_distinct_windows_names() {
    for excluded in [false, true] {
        let d = tempfile::tempdir().unwrap();
        let v = d.path().join("v");
        let folder = d.path().join("docs");
        let pairs = [
            ("\u{212a}.txt", "k.txt"),
            ("\u{212b}.txt", "å.txt"),
            ("İ.txt", "i\u{307}.txt"),
        ];
        for (old, _) in pairs {
            write(folder.join(old), "old");
        }
        create(&v, std::slice::from_ref(&folder), &options());
        let mut opts = sync(&v, &folder, None);
        for (old, new) in pairs {
            if excluded {
                fs::remove_file(folder.join(old)).unwrap();
                opts.filter.exclude_patterns.push(old.into());
            }
            write(folder.join(new), "new");
        }
        let plan = update_vault_v5(opts).unwrap().sync.unwrap();
        assert!(plan.removed.is_empty());
        assert_eq!(plan.kept, if excluded { 3 } else { 0 });
        for (old, new) in pairs {
            assert_eq!(read(&v, pw(b"pw"), &format!("docs/{old}")), b"old");
            assert_eq!(read(&v, pw(b"pw"), &format!("docs/{new}")), b"new");
        }
    }
}

#[cfg(windows)]
#[test]
fn sync_does_not_select_a_distinct_windows_root() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("\u{212a}");
    write(folder.join("a"), "old");
    create(&v, &[folder], &options());
    let other = d.path().join("k");
    write(other.join("b"), "new");
    assert!(preview_sync(&sync(&v, &other, None)).is_err());
}

#[cfg(windows)]
#[test]
fn sync_excluded_case_rename_is_a_collision() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("docs");
    let old = write(folder.join("README.txt"), "old");
    create(&v, std::slice::from_ref(&folder), &options());
    let before = fs::read(&v).unwrap();
    fs::rename(old, folder.join("readme.txt")).unwrap();
    let mut opts = sync(&v, &folder, None);
    opts.filter.exclude_patterns.push("README.txt".into());
    let err = update_vault_v5(opts).unwrap_err();
    assert!(err.to_string().contains("same name"), "{err}");
    assert_eq!(fs::read(&v).unwrap(), before);
    let result = update_vault_v5(sync(&v, &folder, None)).unwrap();
    assert_eq!(result.sync.unwrap().removed[0].path, "docs/README.txt");
    assert_eq!(
        info(&v, pw(b"pw")).unwrap().metadata.files[0].path,
        "docs/readme.txt"
    );
}

#[cfg(windows)]
#[test]
fn sync_rechecks_protected_rename_after_approval() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("Photos");
    write(folder.join("Sub/README"), "old");
    create(&v, std::slice::from_ref(&folder), &options());
    let before = fs::read(&v).unwrap();
    fs::rename(folder.join("Sub"), folder.join("sub")).unwrap();
    fs::rename(folder.join("sub/README"), folder.join("sub/readme")).unwrap();
    let mut opts = sync(&v, &folder, None);
    opts.filter.exclude_patterns.push("SUB/README".into());
    let rename = |plan: &SyncPlan| {
        assert_eq!(plan.removed[0].path, "Photos/Sub/README");
        fs::rename(folder.join("sub"), folder.join("SUB")).unwrap();
        true
    };
    opts.on_sync_plan = Some(&rename);
    let err = update_vault_v5(opts).unwrap_err();
    assert!(
        err.to_string().contains("folder changed after scan"),
        "{err}"
    );
    assert_eq!(fs::read(&v).unwrap(), before);
}

#[cfg(windows)]
#[test]
fn sync_respects_inner_rules_after_nested_case_renames() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("Photos");
    let secret = write(folder.join("A/B/secret.dat"), "keep");
    create(&v, std::slice::from_ref(&folder), &options());
    fs::remove_file(secret).unwrap();
    fs::rename(folder.join("A"), folder.join("a")).unwrap();
    fs::rename(folder.join("a/B"), folder.join("a/b")).unwrap();
    write(folder.join("a/.rpmignore"), "B/*.dat");
    write(folder.join("a/b/new"), "new");
    let plan = update_vault_v5(sync(&v, &folder, None))
        .unwrap()
        .sync
        .unwrap();
    assert_eq!(plan.kept, 1);
    assert!(plan.removed.is_empty());
    assert_eq!(read(&v, pw(b"pw"), "Photos/A/B/secret.dat"), b"keep");
}

#[cfg(windows)]
#[test]
fn sync_protects_a_file_replaced_by_an_excluded_directory() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("Photos");
    let file = write(folder.join("Sub/foo"), "keep");
    create(&v, std::slice::from_ref(&folder), &options());
    let before = fs::read(&v).unwrap();
    fs::remove_file(file).unwrap();
    fs::rename(folder.join("Sub"), folder.join("sub")).unwrap();
    fs::create_dir(folder.join("sub/foo")).unwrap();
    write(folder.join(".rpmignore"), "Sub/foo/");
    write(folder.join("new"), "new");
    let plan = preview_sync(&sync(&v, &folder, None)).unwrap();
    assert_eq!(plan.kept, 1);
    assert!(plan.removed.is_empty());
    let err = update_vault_v5(sync(&v, &folder, None)).unwrap_err();
    assert!(err.to_string().contains("same name"), "{err}");
    assert_eq!(fs::read(&v).unwrap(), before);
}

#[cfg(windows)]
#[test]
fn sync_distinguishes_present_and_gone_under_renamed_folders() {
    for (rule, name, present, kept) in [
        ("*.tmp", "ok.tmp", true, false),
        ("*.tmp", "ok.tmp", false, false),
        ("Sub/*.dat", "x.dat", true, false),
        ("Sub/*.dat", "x.dat", false, true),
        ("Sub/", "x.dat", true, false),
        ("Sub/", "x.dat", false, true),
    ] {
        let d = tempfile::tempdir().unwrap();
        let v = d.path().join("v");
        let folder = d.path().join("Photos");
        let file = write(folder.join("Sub").join(name), "old");
        create(&v, std::slice::from_ref(&folder), &options());
        fs::remove_file(file).unwrap();
        fs::rename(folder.join("Sub"), folder.join("sub")).unwrap();
        write(folder.join(".rpmignore"), rule);
        if name == "ok.tmp" {
            write(folder.join("sub/.rpmignore"), "!ok.tmp");
        }
        if present {
            write(folder.join("sub").join(name), "new");
        }
        write(folder.join("other"), "other");
        let plan = update_vault_v5(sync(&v, &folder, None))
            .unwrap_or_else(|e| panic!("{rule}, present={present}: {e}"))
            .sync
            .unwrap();
        assert_eq!(plan.kept, usize::from(kept), "{rule}, present={present}");
        assert_eq!(plan.removed.len(), usize::from(!kept));
        if present {
            assert_eq!(read(&v, pw(b"pw"), &format!("Photos/sub/{name}")), b"new");
        } else if kept {
            assert_eq!(read(&v, pw(b"pw"), &format!("Photos/Sub/{name}")), b"old");
        }
    }
}

#[cfg(windows)]
#[test]
fn sync_uses_real_directory_spelling_for_ignore_rules() {
    for (file, rule) in [
        ("sub/.rpmignore", "*.dat"),
        (".rpmignore", "sub/*.dat"),
        (".rpmignore", "Sub/*.dat"),
    ] {
        let d = tempfile::tempdir().unwrap();
        let v = d.path().join("v");
        let folder = d.path().join("Photos");
        let secret = write(folder.join("Sub/secret.dat"), "keep");
        create(&v, std::slice::from_ref(&folder), &options());
        fs::remove_file(secret).unwrap();
        fs::rename(folder.join("Sub"), folder.join("sub")).unwrap();
        write(folder.join(file), rule);
        write(folder.join("sub/new"), "new");
        let plan = update_vault_v5(sync(&v, &folder, None))
            .unwrap()
            .sync
            .unwrap();
        assert_eq!(plan.kept, 1, "{file}");
        assert!(plan.removed.is_empty());
        let out = d.path().join("out");
        decrypt_vault_v5(&v, &out, pw(b"pw"), Arc::new(|_, _| {}), Arc::default()).unwrap();
        assert_eq!(
            fs::read(out.join("Photos/sub/secret.dat")).unwrap(),
            b"keep"
        );
        assert_eq!(fs::read(out.join("Photos/sub/new")).unwrap(), b"new");
    }
}

#[test]
fn sync_rejects_same_size_edit_after_approval() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("docs");
    let file = write(folder.join("a"), "old");
    create(&v, std::slice::from_ref(&folder), &options());
    let before = fs::read(&v).unwrap();
    fs::write(&file, "plan").unwrap();
    let drift = |plan: &SyncPlan| {
        let time = std::time::UNIX_EPOCH
            + std::time::Duration::from_secs(plan.changed[0].modified_unix + 60);
        fs::write(&file, "late").unwrap();
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(time)
            .unwrap();
        true
    };
    let mut opts = sync(&v, &folder, None);
    opts.on_sync_plan = Some(&drift);
    let err = update_vault_v5(opts).unwrap_err();
    assert!(
        err.to_string().contains("folder changed after scan"),
        "{err}"
    );
    assert_eq!(fs::read(&v).unwrap(), before);
    update_vault_v5(sync(&v, &folder, None)).unwrap();
    assert_eq!(read(&v, pw(b"pw"), "docs/a"), b"late");
}

#[test]
fn full_rotation_preserves_empty_directories() {
    let d = tempfile::tempdir().unwrap();
    let v = d.path().join("v");
    let folder = d.path().join("docs");
    fs::create_dir_all(folder.join("empty/nested")).unwrap();
    create(&v, &[folder], &options());
    let mut opts = VaultUpdateOptions::new(&v, pw(b"pw"));
    opts.reencrypt = true;
    opts.output_password = Some(b"new");
    let result = update_vault_v5(opts).unwrap();
    assert!(result.written);
    assert_eq!(result.total_files, 0);
    let out = d.path().join("out");
    decrypt_vault_v5(&v, &out, pw(b"new"), Arc::new(|_, _| {}), Arc::default()).unwrap();
    assert!(out.join("docs/empty/nested").is_dir());
}

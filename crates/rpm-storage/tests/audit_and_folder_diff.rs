use rpm_core::{diff_metadata, diff_metadata_with_options, DiffOptions, EncryptOptions, KdfParams};
use rpm_storage::{AuditStatus::*, *};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

fn make(root: &Path, name: &str, rs: bool, stealth: bool) -> Vec<u8> {
    let src = root.join("data.txt");
    fs::write(&src, b"data").unwrap();
    let out = root.join(name);
    encrypt_sources_v5_with_threads_custom_stealth_kdf(
        &[src],
        &out,
        b"pw",
        &EncryptOptions {
            reed_solomon: rs,
            stealth,
            kdf: KdfParams::fast_test(),
            ..Default::default()
        },
        1,
        false,
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    fs::read(out).unwrap()
}
fn scan(paths: &[PathBuf], opts: AuditOptions) -> AuditReport {
    audit_paths(paths, &opts, Arc::new(|_| {}), Arc::default()).unwrap()
}
fn link(src: &Path, dst: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).unwrap();
        true
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(src, dst).is_ok()
    }
}

#[test]
fn mixed_audit_and_atomic_repair() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let standard = make(root, "standard.vault", false, false);
    let stealth = make(root, "stealth.vault", false, true);
    let rs = make(root, "rs.vault", true, false);
    let mut damaged = rs.clone();
    for b in &mut damaged[512..1024] {
        *b ^= 0xff;
    }
    fs::write(root.join("bad.vault"), &damaged).unwrap();
    let mut corrupt = rs.clone();
    for b in &mut corrupt[48..1072] {
        *b = b.wrapping_add(1);
    }
    fs::write(root.join("corrupt.vault"), &corrupt).unwrap();
    for name in [
        "orphan.vault.002",
        "orphan.vault.003",
        ".rpm_split_journal_deadbeef.json",
        ".rpm_tmp_123456.part",
        "a.rpm_bak_123.vault",
    ] {
        fs::write(root.join(name), b"x").unwrap();
    }
    fs::create_dir(root.join(".rpm_unpack_1.part")).unwrap();
    fs::write(root.join(".rpm_unpack_1.part/skip.vault"), b"x").unwrap();
    fs::write(root.join("tail.vault.001"), &standard[..100]).unwrap();
    fs::write(
        root.join("tail.vault.002"),
        &standard[100..standard.len() - 1],
    )
    .unwrap();
    let linked = link(&root.join("rs.vault"), &root.join("link.vault"));
    let paths = [
        root.to_owned(),
        root.join("tail.vault.002"),
        root.join("rs.vault"),
    ];
    let r = scan(&paths, Default::default());
    assert!(r.has_issues());
    // The staging folder is reported as one finding. Its contents are not scanned.
    assert_eq!(r.scanned_count, 9, "{r:?}");
    assert_eq!(r.leftover_count, 1, "{r:?}");
    assert_eq!(
        (
            r.healthy_count,
            r.degraded_count,
            r.corrupt_count,
            r.opaque_count,
            r.missing_part_count,
            r.journal_count,
            r.error_count
        ),
        (2, 1, 2, 1, 1, 1, 0),
        "{r:?}"
    );
    assert_eq!(r.skipped_symlinks, usize::from(linked));
    assert_eq!(
        r.entries
            .iter()
            .filter(|e| e.status == MissingSplitPart)
            .count(),
        1
    );
    assert!(r
        .entries
        .iter()
        .any(|e| e.status == Corrupt && e.split_parts == Some(2)));
    assert!(r
        .entries
        .iter()
        .any(|e| e.status == OpaqueOrStealth && e.sha256_only));
    assert!(r
        .entries
        .iter()
        .any(|e| e.status == HealthyStandard && e.message.contains("AEAD tags not verified")));
    assert_eq!(fs::read(root.join("bad.vault")).unwrap(), damaged);
    assert_eq!(
        scan(
            &paths,
            AuditOptions {
                include_all_files: true,
                ..Default::default()
            }
        )
        .scanned_count,
        10
    );
    assert_eq!(
        scan(&[root.join("data.txt")], Default::default()).opaque_count,
        1
    );
    let fixed = scan(
        &paths,
        AuditOptions {
            auto_repair: true,
            ..Default::default()
        },
    );
    assert_eq!(fixed.repaired_count, 1, "{fixed:?}");
    let repaired = fixed.entries.iter().find(|e| e.status == Repaired).unwrap();
    assert_eq!(repaired.rs_repaired_bytes, 512);
    for (file, bytes) in [
        ("standard.vault", &standard),
        ("stealth.vault", &stealth),
        ("corrupt.vault", &corrupt),
        ("rs.vault", &rs),
        ("bad.vault", &rs),
    ] {
        assert_eq!(fs::read(root.join(file)).unwrap(), *bytes);
    }
    let after = scan(&paths, Default::default());
    assert_eq!(after.degraded_count, 0);
    assert!(after.entries.iter().any(|e| e.status == HealthyReedSolomon
        && e.path.ends_with("bad.vault")
        && e.sha256 == repaired.sha256));
}

#[test]
fn audit_reports_leftover_staging_folders_without_touching_them() {
    let tmp = tempfile::tempdir().unwrap();
    let stage = tmp.path().join("out/.rpm_unpack_a1b2c3d4e5f6.part");
    fs::create_dir_all(&stage).unwrap();
    fs::write(stage.join("secret.vault"), b"plaintext").unwrap();
    let report = audit_paths(
        &[tmp.path().to_owned()],
        &AuditOptions {
            auto_repair: true,
            ..Default::default()
        },
        Arc::new(|_| {}),
        Arc::default(),
    )
    .unwrap();
    assert!(report.has_issues());
    assert_eq!((report.leftover_count, report.entries.len()), (1, 1));
    assert_eq!(report.entries[0].path, stage);
    assert_eq!(fs::read(stage.join("secret.vault")).unwrap(), b"plaintext");
}

#[test]
fn audit_tells_leftover_encrypted_copies_from_possible_secrets() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let standard = make(root, "a.vault", false, false);
    let rs = make(root, "b.vault", true, false);
    let files: [(&str, &[u8], Option<AuditStatus>); 11] = [
        (
            ".rpm_tmp_000000000001.part",
            &standard[..40],
            Some(LeftoverEncrypted),
        ),
        (
            ".rpm_tmp_000000000002.part",
            &rs[..40],
            Some(LeftoverEncrypted),
        ),
        (".rpm_tmp_000000000003.part", b"", Some(LeftoverEncrypted)),
        (
            ".rpm_tmp_00000000000a.002.part",
            b"\x01\x02",
            Some(LeftoverEncrypted),
        ),
        (
            ".rpm_tmp_00000000000b.part",
            b"abandon ability able",
            Some(LeftoverPlaintext),
        ),
        (".rpm_tmp_00000000000c.part", b"ab", Some(LeftoverPlaintext)),
        // A split journal, and a report with file names.
        (
            ".rpm_tmp_000000000004.part",
            br#"{"pairs":[],"promoted_targets":["a.vault.001"]}"#,
            Some(LeftoverEncrypted),
        ),
        (
            ".rpm_tmp_00000000000e.part",
            br#"{"scanned_count":1}"#,
            Some(LeftoverPlaintext),
        ),
        // Names the program never creates.
        (".rpm_tmp_notes.part", b"mine", None),
        (".rpm_tmp_00000000000d.txt", b"mine", None),
        (".rpm_tmp_00000000000d.x01.part", b"mine", None),
    ];
    for (name, bytes, _) in files {
        fs::write(root.join(name), bytes).unwrap();
    }
    let r = scan(&[root.to_owned()], Default::default());
    assert_eq!(
        (r.leftover_encrypted_count, r.leftover_count),
        (5, 3),
        "{r:?}"
    );
    assert_eq!((r.healthy_count, r.entries.len()), (2, 10), "{r:?}");
    for (name, bytes, status) in files {
        let found = r.entries.iter().find(|e| e.path.ends_with(name));
        assert_eq!(found.map(|e| e.status), status, "{name}");
        assert!(found.is_none_or(|e| !e.message.contains("abandon")));
        assert_eq!(fs::read(root.join(name)).unwrap(), bytes);
    }
    assert!(r.has_issues());

    // An encrypted copy can also belong to a running command, so it is not an issue.
    for id in ['b', 'c', 'e'] {
        fs::remove_file(root.join(format!(".rpm_tmp_00000000000{id}.part"))).unwrap();
    }
    let r = scan(&[root.to_owned()], Default::default());
    assert_eq!(r.leftover_encrypted_count, 5);
    assert!(!r.has_issues());
}

#[test]
fn cancelled_audit_returns_completed_repairs() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("bad.vault");
    let mut bytes = make(tmp.path(), "bad.vault", true, false);
    bytes[512] ^= 1;
    fs::write(&path, bytes).unwrap();
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    let report = audit_paths(
        &[path],
        &AuditOptions {
            auto_repair: true,
            ..Default::default()
        },
        Arc::new(move |progress| {
            if progress.vaults_done == 1 {
                flag.store(true, Ordering::Relaxed);
            }
        }),
        cancel,
    )
    .unwrap();
    assert_eq!(report.repaired_count, 1);
    assert_eq!(report.entries[0].status, Repaired);
}

#[test]
fn audit_cancels_and_continues_after_io_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let paths = [tmp.path().join("a.vault"), tmp.path().join("b.vault")];
    for p in &paths {
        fs::write(p, b"data").unwrap();
    }
    let cancel = Arc::new(AtomicBool::new(false));
    let flag = cancel.clone();
    assert!(matches!(
        audit_paths(
            &paths,
            &Default::default(),
            Arc::new(move |_| flag.store(true, Ordering::Relaxed)),
            cancel
        ),
        Err(StorageError::Cancelled)
    ));
    let first = paths[0].clone();
    let r = audit_paths(
        &paths,
        &Default::default(),
        Arc::new(move |p| {
            if p.vaults_done == 0 {
                fs::remove_file(&first).unwrap();
            }
        }),
        Arc::default(),
    )
    .unwrap();
    assert_eq!((r.error_count, r.opaque_count), (1, 1));
    for invalid in [&paths[..1], &[][..]] {
        assert!(audit_paths(
            invalid,
            &Default::default(),
            Arc::new(|_| {}),
            Arc::default()
        )
        .is_err());
    }
}

#[test]
fn local_alignment_and_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = root.join("photos");
    fs::create_dir_all(dir.join("sub")).unwrap();
    let files = [dir.join("a.txt"), dir.join("sub/b.txt")];
    for f in &files {
        fs::write(f, b"a").unwrap();
    }
    let linked = link(&files[0], &dir.join("alias"));
    let vault = packager::collect_manifest(std::slice::from_ref(&dir), false, None).unwrap();
    let batch =
        packager::collect_manifest(&[files[0].clone(), dir.join("sub")], false, None).unwrap();
    let compare = |folder: &Path, meta: &rpm_core::VaultMetadata| {
        let mut skips = 0;
        let local = collect_directory_contents_manifest(folder, None, &mut |_| skips += 1).unwrap();
        assert_eq!(skips, usize::from(linked));
        let (a, mut b) = align_vault_and_folder_manifests(meta, &local);
        assert_eq!(diff_metadata(&a, &b).unwrap().unchanged.len(), 2);
        b.files[0].modified_unix += 1;
        assert_eq!(diff_metadata(&a, &b).unwrap().changed.len(), 1);
        assert_eq!(
            diff_metadata_with_options(&a, &b, DiffOptions { ignore_mtime: true })
                .unwrap()
                .unchanged
                .len(),
            2
        );
    };
    compare(&dir, &vault);
    compare(root, &vault);
    compare(&dir, &batch);
    assert!(collect_directory_contents_manifest(&files[0], None, &mut |_| {}).is_err());
    assert!(matches!(
        collect_directory_contents_manifest(root, Some(&AtomicBool::new(true)), &mut |_| {}),
        Err(StorageError::Cancelled)
    ));
    let renamed = root.join("photos_backup");
    fs::rename(dir, &renamed).unwrap();
    compare(&renamed, &vault);
}

#[test]
fn linked_part_never_supplies_split_data() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let bytes = make(root, "original.bin", true, false);
    let outside = tempfile::tempdir().unwrap();
    let rest = outside.path().join("rest");
    fs::write(root.join("split.vault.001"), &bytes[..512]).unwrap();
    fs::write(&rest, &bytes[512..]).unwrap();
    if !link(&rest, &root.join("split.vault.002")) {
        return;
    }
    let r = scan(
        &[root.to_owned()],
        AuditOptions {
            auto_repair: true,
            ..Default::default()
        },
    );
    assert_eq!(
        (r.missing_part_count, r.skipped_symlinks, r.scanned_count),
        (1, 1, 1)
    );
    assert!(r.entries[0].sha256.is_none());
    assert_eq!(fs::read(rest).unwrap(), bytes[512..]);
}

#[test]
fn split_repair_rechecks_logical_volume_once() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let src = root.join("src");
    fs::write(&src, vec![42; 180_000]).unwrap();
    let path = root.join("test.vault");
    encrypt_sources_v5(
        &[src],
        &path,
        b"pw",
        &EncryptOptions {
            compressed: false,
            reed_solomon: true,
            kdf: KdfParams::fast_test(),
            ..Default::default()
        },
        Arc::new(|_, _| {}),
        Arc::default(),
        |_| {},
    )
    .unwrap();
    let clean = fs::read(&path).unwrap();
    assert!(clean.len() > MIN_SPLIT_PART_SIZE as usize);
    let first = split_part_path(&path, 1);
    let mut parts = Vec::new();
    for (idx, chunk) in clean.chunks(MIN_SPLIT_PART_SIZE as usize).enumerate() {
        let part = split_part_path(&path, idx + 1);
        fs::write(&part, chunk).unwrap();
        parts.push(part);
    }
    let mut bad = fs::read(&first).unwrap();
    for b in &mut bad[..512] {
        *b ^= 0xff;
    }
    fs::write(&first, bad).unwrap();
    parts.reverse();
    let report = scan(
        &parts,
        AuditOptions {
            auto_repair: true,
            ..Default::default()
        },
    );
    assert_eq!(
        (report.scanned_count, report.repaired_count),
        (1, 1),
        "{report:?}"
    );
    let e = &report.entries[0];
    assert_eq!(e.path, first);
    assert!(e.header_repaired);
    assert_eq!(e.split_parts, Some(parts.len()));
    assert_eq!(e.rs_repaired_bytes, 512);
    assert_eq!(scan(&parts, Default::default()).healthy_count, 1);
}

#[test]
fn overlap_selects_the_correct_root_with_same_named_children() {
    for (root, names) in [
        ("app", &["README.md", "app/main.rs"][..]),
        ("tool", &["tool"][..]),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join(root);
        for name in names {
            let file = dir.join(name);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(file, b"v1").unwrap();
        }
        let vault = packager::collect_manifest(std::slice::from_ref(&dir), false, None).unwrap();
        for folder in [&dir as &Path, tmp.path()] {
            let local = collect_directory_contents_manifest(folder, None, &mut |_| {}).unwrap();
            let (a, b) = align_vault_and_folder_manifests(&vault, &local);
            assert_eq!(diff_metadata(&a, &b).unwrap().unchanged.len(), names.len());
        }
    }
}

#[test]
fn alignment_keeps_positive_ties_and_rejects_empty_suffixes() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir(tmp.path().join("app")).unwrap();
    for path in ["app/tool", "tool"] {
        fs::write(tmp.path().join(path), b"data").unwrap();
    }
    let local = collect_directory_contents_manifest(tmp.path(), None, &mut |_| {}).unwrap();
    let mut vault = local.clone();
    vault.files.retain(|f| f.path == "app/tool");
    let (tie, _) = align_vault_and_folder_manifests(&vault, &local);
    assert_eq!(tie.files[0].path, "app/tool");
    vault.files[0].path = "absent/".into();
    let (malformed, _) = align_vault_and_folder_manifests(&vault, &local);
    assert_eq!(malformed.files[0].path, "absent/");
}

#[test]
fn shallow_audit_recognizes_uppercase_vaults_and_explicit_staging_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let bytes = make(root, "upper.VAULT", false, false);
    fs::write(root.join("set.VAULT.001"), &bytes[..100]).unwrap();
    fs::write(root.join("set.VAULT.002"), &bytes[100..]).unwrap();
    let tmp_file = root.join(".rpm_tmp_file.VAULT");
    let backup = root.join("saved.rpm_bak_001.VAULT");
    let staging = root.join(".rpm_unpack_testing");
    fs::create_dir(&staging).unwrap();
    for f in [&tmp_file, &backup, &staging.join("child.vault")] {
        fs::write(f, &bytes).unwrap();
    }
    fs::create_dir(root.join("nested")).unwrap();
    fs::write(root.join("nested/child.vault"), &bytes).unwrap();
    let r = scan(
        &[root.to_owned()],
        AuditOptions {
            recursive: false,
            ..Default::default()
        },
    );
    assert_eq!(
        (r.scanned_count, r.healthy_count, r.leftover_count),
        (3, 2, 1)
    );
    assert!(r
        .entries
        .iter()
        .any(|e| e.path.ends_with("set.VAULT.001") && e.split_parts == Some(2)));
    assert_eq!(
        scan(&[root.to_owned()], Default::default()).healthy_count,
        3
    );
    assert_eq!(
        scan(&[tmp_file, backup, staging], Default::default()).healthy_count,
        3
    );
}

#[test]
fn read_only_degraded_rs_reports_failed_repair_and_continues() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut bytes = make(root, "healthy.vault", true, false);
    for b in &mut bytes[512..1024] {
        *b ^= 0xff;
    }
    let path = root.join("bad.vault");
    fs::write(&path, &bytes).unwrap();
    let original = fs::metadata(&path).unwrap().permissions();
    let mut readonly = original.clone();
    readonly.set_readonly(true);
    fs::set_permissions(&path, readonly).unwrap();
    let report = scan(
        &[root.to_owned()],
        AuditOptions {
            auto_repair: true,
            ..Default::default()
        },
    );
    fs::set_permissions(&path, original).unwrap();
    assert_eq!(report.entries[0].status, RepairFailed);
    assert_eq!(
        (
            report.error_count,
            report.healthy_count,
            report.repaired_count
        ),
        (1, 1, 0)
    );
    assert!(report.has_issues());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

fn directory_link(src: &Path, dst: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(src, dst).unwrap();
        true
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(src, dst).is_ok()
    }
}

#[test]
fn audit_and_local_folder_check_the_selected_root_but_trust_its_ancestors() {
    let tmp = tempfile::tempdir().unwrap();
    let real = tmp.path().join("real");
    let alias = tmp.path().join("link_dir");
    fs::create_dir_all(real.join("selected/inner")).unwrap();
    make(&real.join("selected/inner"), "valid.vault", false, false);
    assert!(is_real_directory(tmp.path().ancestors().last().unwrap()));
    assert!(is_real_directory(&real.join(".")));
    if !directory_link(&real, &alias) {
        return;
    }
    for input in [
        alias.clone(),
        alias.join(""),
        alias.join("."),
        alias.join("././"),
    ] {
        assert!(!is_real_directory(&input), "{input:?}");
        let report = scan(std::slice::from_ref(&input), Default::default());
        assert_eq!((report.scanned_count, report.skipped_symlinks), (0, 1));
        assert!(matches!(
            collect_directory_contents_manifest(&input, None, &mut |_| {}),
            Err(StorageError::InvalidPath(_))
        ));
    }
    let selected = alias.join("selected");
    assert!(is_real_directory(&selected));
    assert_eq!(
        scan(std::slice::from_ref(&selected), Default::default()).healthy_count,
        1
    );
    assert_eq!(
        scan(&[selected.join("inner/valid.vault")], Default::default()).healthy_count,
        1
    );
    assert_eq!(
        collect_directory_contents_manifest(&selected, None, &mut |_| {})
            .unwrap()
            .file_count,
        2
    );
}

#[test]
fn audit_rechecks_directories_replaced_after_discovery() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("selected");
    let outside = tmp.path().join("outside");
    fs::create_dir_all(root.join("inner")).unwrap();
    fs::create_dir_all(outside.join("inner")).unwrap();
    fs::write(root.join("inner/input.vault"), b"inside").unwrap();
    fs::write(outside.join("inner/input.vault"), b"outside").unwrap();
    let alias = tmp.path().join("link");
    if !directory_link(&outside, &alias) {
        return;
    }
    let original = tmp.path().join("original");
    let paths = [root.clone()];
    let r = audit_paths(
        &paths,
        &Default::default(),
        Arc::new(move |p| {
            if p.vaults_done == 0 {
                fs::rename(&root, &original).unwrap();
                fs::rename(&alias, &root).unwrap();
            }
        }),
        Arc::default(),
    )
    .unwrap();
    assert_eq!(r.entries[0].status, IoError);
    assert!(r.entries[0].sha256.is_none());
}

#[test]
fn unrelated_high_numbered_link_does_not_poison_non_vault_split() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let bytes = make(root, "source.bin", false, false);
    fs::write(root.join("photos.001"), &bytes[..100]).unwrap();
    fs::write(root.join("photos.002"), &bytes[100..]).unwrap();
    if !link(&root.join("source.bin"), &root.join("photos.2026")) {
        return;
    }
    let r = scan(&[root.join("photos.001")], Default::default());
    assert_eq!(r.healthy_count, 1, "{r:?}");
}

#[test]
fn excessive_split_index_is_an_error_not_a_missing_part() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path().join("over.vault");
    fs::write(split_part_path(&base, 1), b"data").unwrap();
    fs::write(split_part_path(&base, MAX_SPLIT_PARTS + 1), b"data").unwrap();
    let r = scan(&[tmp.path().to_owned()], Default::default());
    assert_eq!(r.missing_part_count, 0);
    assert!(r.error_count > 0);
    assert!(r.entries.iter().all(|e| e.status == IoError));
}

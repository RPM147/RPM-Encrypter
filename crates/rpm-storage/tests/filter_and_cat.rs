use rpm_core::{constants::MIN_CHUNK_SIZE, Auth, EncryptOptions, KdfParams};
use rpm_storage::{
    align_vault_and_folder_manifests, collect_directory_contents_manifest_with_filter,
    decrypt_vault_selected_v5, encrypt_sources_v5_with_filter,
    extract_entry_chunks_to_memory_v5_with_options, verify_encrypted_vault_for_wipe,
    EncryptRunOptions, PathFilterConfig, SecureWiper, StorageError,
};
use std::{
    fs,
    sync::{atomic::AtomicBool, Arc},
};

fn auth() -> Auth<'static> {
    Auth::Password {
        password: b"pw",
        keyfile_hash: None,
    }
}
fn cancel() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}
fn opts() -> EncryptOptions {
    EncryptOptions {
        kdf: KdfParams::fast_test(),
        chunk_size: MIN_CHUNK_SIZE,
        compressed: false,
        ..Default::default()
    }
}
fn settings(filter: &PathFilterConfig) -> EncryptRunOptions<'_> {
    EncryptRunOptions {
        filter,
        split_part_bytes: None,
        threads: 1,
        capture_wipe_plan: true,
        allow_custom_stealth_kdf: false,
        on_low_space: None,
    }
}

#[test]
fn filtered_manifest_diff_and_verified_wipe_preserve_exclusions() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("docs");
    fs::create_dir_all(root.join("target")).unwrap();
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join(".rpmignore"), ".rpmignore\n*.log").unwrap();
    for name in [
        "a.txt",
        "sub/notes.md",
        "target/out",
        "a.log",
        "sub/private.dat",
    ] {
        fs::write(root.join(name), name).unwrap();
    }
    let filter = PathFilterConfig {
        use_dev_preset: true,
        exclude_patterns: vec!["*.dat".into()],
        ..Default::default()
    };
    let vault = tmp.path().join("docs.vault");
    let (_, meta, _, plan, verify) = encrypt_sources_v5_with_filter(
        std::slice::from_ref(&root),
        &vault,
        b"pw",
        &opts(),
        &settings(&filter),
        Arc::new(|_, _| {}),
        cancel(),
        |_| {},
    )
    .unwrap();
    assert_eq!(meta.file_count, 2);
    assert_eq!(plan.files.len(), 2);
    assert!(!plan.dirs.contains(&root.join("target")));
    let local =
        collect_directory_contents_manifest_with_filter(&root, &filter, None, &mut |_| {}).unwrap();
    let (a, b) = align_vault_and_folder_manifests(&meta, &local);
    let diff = rpm_core::diff_metadata(&a, &b).unwrap();
    assert_eq!(diff.unchanged.len(), 2);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    verify_encrypted_vault_for_wipe(&vault, &verify, 1, None).unwrap();
    SecureWiper::new(1).wipe_packed_plan(&plan, None).unwrap();
    assert!(!root.join("a.txt").exists() && !root.join("sub/notes.md").exists());
    for name in ["target/out", "a.log", "sub/private.dat"] {
        assert_eq!(fs::read_to_string(root.join(name)).unwrap(), name);
    }
}

#[test]
fn glob_selection_preserves_archive_root() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("docs");
    fs::create_dir_all(root.join("sub")).unwrap();
    for name in ["sub/a.txt", "sub/b.md", "c.md", "d.bin"] {
        fs::write(root.join(name), name).unwrap();
    }
    let vault = tmp.path().join("v.vault");
    encrypt_sources_v5_with_filter(
        &[root],
        &vault,
        b"pw",
        &opts(),
        &settings(&Default::default()),
        Arc::new(|_, _| {}),
        cancel(),
        |_| {},
    )
    .unwrap();
    let dest = tmp.path().join("out");
    fs::create_dir(&dest).unwrap();
    let result = decrypt_vault_selected_v5(
        &vault,
        &dest,
        auth(),
        &["*.txt".into(), "docs/**/*.md".into()],
        Arc::new(|_, _| {}),
        cancel(),
    )
    .unwrap();
    assert_eq!(result.files_extracted, 3);
    assert!(!result.output_path.join("d.bin").exists());
    assert_eq!(
        fs::read(result.output_path.join("sub/a.txt")).unwrap(),
        b"sub/a.txt"
    );
}

#[test]
fn preview_chunks_wait_for_final_frame() {
    let tmp = tempfile::tempdir().unwrap();
    let first = tmp.path().join("a");
    let last = tmp.path().join("z");
    let data = vec![42; 1024 * 1024 + 13];
    fs::write(&first, &data).unwrap();
    fs::write(&last, vec![7; MIN_CHUNK_SIZE as usize * 3]).unwrap();
    let vault = tmp.path().join("v.vault");
    encrypt_sources_v5_with_filter(
        &[first, last],
        &vault,
        b"pw",
        &opts(),
        &settings(&Default::default()),
        Arc::new(|_, _| {}),
        cancel(),
        |_| {},
    )
    .unwrap();
    let extract = |max| {
        extract_entry_chunks_to_memory_v5_with_options(
            &vault,
            auth(),
            "/./a",
            max,
            &rpm_core::STEALTH_KDF_PARAMS,
            1,
            false,
            Arc::new(|_, _| {}),
            cancel(),
        )
    };
    assert!(matches!(
        extract(data.len() - 1),
        Err(StorageError::LimitExceeded(_))
    ));
    let stream = extract(data.len()).unwrap();
    assert_eq!(
        stream.as_chunks().map(<[u8]>::len).collect::<Vec<_>>(),
        [1024 * 1024, 13]
    );
    assert_eq!(stream.into_contiguous().as_slice(), data);
    let mut damaged = fs::read(&vault).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&vault, damaged).unwrap();
    let mut output = Vec::new();
    let result = extract(data.len()).map(|stream| stream.write_all_to(&mut output));
    assert!(matches!(
        result,
        Err(StorageError::Crypto(
            rpm_core::CryptoError::AuthenticationFailed
        ))
    ));
    assert!(output.is_empty());
}

#[test]
fn hidden_vault_rejects_a_file_shared_through_a_hard_link() {
    let tmp = tempfile::tempdir().unwrap();
    let [outer, inner] = ["outer", "inner"].map(|name| {
        let dir = tmp.path().join(name);
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("own.txt"), name).unwrap();
        dir
    });
    fs::write(inner.join("secret.txt"), b"secret").unwrap();
    fs::hard_link(inner.join("secret.txt"), outer.join("notes.txt")).unwrap();
    // Two names inside one compartment are fine.
    fs::hard_link(inner.join("own.txt"), inner.join("copy.txt")).unwrap();
    let opts = rpm_core::HiddenEncryptOptions {
        kdf: rpm_core::KdfParams::fast_test(),
        container_size_bytes: 1 << 20,
        ..Default::default()
    };
    let run = |exclude: &[&str], name: &str| {
        let filter = PathFilterConfig {
            exclude_patterns: exclude.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        };
        let out = tmp.path().join(name);
        let result = rpm_storage::encrypt_hidden_sources_v5_with_filter(
            std::slice::from_ref(&outer),
            std::slice::from_ref(&inner),
            &out,
            b"outer pw",
            b"inner pw",
            &opts,
            &rpm_storage::EncryptRunOptions {
                filter: &filter,
                split_part_bytes: None,
                threads: 1,
                capture_wipe_plan: false,
                allow_custom_stealth_kdf: true,
                on_low_space: None,
            },
            std::sync::Arc::new(|_, _| {}),
            Default::default(),
            |_| {},
        );
        (result.map(|_| ()), out.exists())
    };
    let (result, created) = run(&[], "shared.vault");
    let err = result.unwrap_err().to_string();
    assert!(
        err.contains("notes.txt") && err.contains("secret.txt"),
        "{err}"
    );
    assert!(!created);
    // An excluded name is not packed, so nothing is shared.
    let (result, created) = run(&["notes.txt"], "separate.vault");
    result.unwrap();
    assert!(created);
}

#[cfg(unix)]
#[test]
fn backslash_names_are_rejected_during_the_scan_unless_excluded() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("docs");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("ok"), b"x").unwrap();
    fs::write(root.join(r"a\b"), b"x").unwrap();
    let scan = |exclude: &str| {
        let filter = PathFilterConfig {
            exclude_patterns: vec![exclude.into()],
            ..Default::default()
        };
        rpm_storage::collect_manifest_with_filter(std::slice::from_ref(&root), false, &filter, None)
    };
    let err = scan("other").err().unwrap().to_string();
    assert!(err.contains(r"a\b") && err.contains("backslash"), "{err}");
    assert_eq!(scan("a*").unwrap().0.file_count, 1);
}

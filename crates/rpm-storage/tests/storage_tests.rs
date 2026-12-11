use std::fs;
use std::io::Cursor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use rpm_core::{hash_keyfile_reader, Auth, CryptoError, EncryptOptions, KdfParams};
use rpm_storage::config::{load_config_from, save_config_to, AppConfig, ThemeMode};
use rpm_storage::packager::{
    collect_manifest, pack_sources, unpack_vault_stream, unpack_vault_stream_with_limits,
};
use rpm_storage::shell_integration::{
    get_status_with_backend, install_with_backend, uninstall_with_backend, MemoryRegistryBackend,
    DIR_MENU_KEY, FILE_MENU_KEY, PROG_ID_KEY, VAULT_EXT_KEY,
};
use rpm_storage::{
    decrypt_vault_selected_v5, decrypt_vault_v5, encrypt_sources_v5, parse_gui_launch_args,
    rekey_vault_v5, unique_path, GuiLaunchIntent, LaunchTab, SecureWiper, StorageError,
    UnpackLimits,
};
use tar::{Builder, EntryType, Header};

#[test]
fn streaming_pack_encrypt_decrypt_unpack_round_trip_with_zero_temp_files() {
    let dir = tempfile::tempdir().unwrap();
    let src_folder = dir.path().join("docs");
    fs::create_dir_all(src_folder.join("nested")).unwrap();
    fs::write(src_folder.join("a.txt"), b"hello pure rust v5!").unwrap();
    fs::write(src_folder.join("nested/big.bin"), vec![0xABu8; 95_000]).unwrap();

    let keyfile_hash = hash_keyfile_reader(&mut Cursor::new(b"kf-bytes")).unwrap();
    let vault_path = dir.path().join("docs.vault");
    let opts = EncryptOptions {
        reed_solomon: false,
        stealth: false,
        kdf: KdfParams::fast_test(),
        chunk_size: 16 * 1024,
        recovery_key: None,
        keyfile_hash: Some(keyfile_hash.clone()),
        compressed: true,
        container_size_bytes: None,
    };

    let cancel = Arc::new(AtomicBool::new(false));
    let (summary, meta) = encrypt_sources_v5(
        std::slice::from_ref(&src_folder),
        &vault_path,
        b"VaultPw!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();
    assert!(summary.chunks_written >= 1);
    assert_eq!(meta.file_count, 2);

    // No temp .part left behind
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(Result::unwrap)
        .filter(|e| e.file_name().to_string_lossy().contains(".rpm_tmp_"))
        .collect();
    assert!(leftovers.is_empty());

    // Decrypt back into fresh folder
    let out_dir = dir.path().join("restored");
    let dec = decrypt_vault_v5(
        &vault_path,
        &out_dir,
        Auth::Password {
            password: b"VaultPw!1",
            keyfile_hash: Some(&keyfile_hash),
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(dec.files_extracted, 2);
    assert_eq!(
        fs::read(out_dir.join("docs/a.txt")).unwrap(),
        b"hello pure rust v5!"
    );
    assert_eq!(
        fs::read(out_dir.join("docs/nested/big.bin")).unwrap(),
        vec![0xABu8; 95_000]
    );

    // Re-key in place on disk (verifies Windows handle closed before atomic rename!)
    rekey_vault_v5(
        &vault_path,
        b"VaultPw!1",
        b"NewVaultPw!2",
        Some(&keyfile_hash),
        Some(&keyfile_hash),
        None,
        None,
    )
    .unwrap();

    let out_dir2 = dir.path().join("restored2");
    assert!(decrypt_vault_v5(
        &vault_path,
        &out_dir2,
        Auth::Password {
            password: b"VaultPw!1",
            keyfile_hash: Some(&keyfile_hash),
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .is_err());
    assert!(!out_dir2.exists(), "partial output cleaned on auth error");

    decrypt_vault_v5(
        &vault_path,
        &out_dir2,
        Auth::Password {
            password: b"NewVaultPw!2",
            keyfile_hash: Some(&keyfile_hash),
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(
        fs::read(out_dir2.join("docs/a.txt")).unwrap(),
        b"hello pure rust v5!"
    );
}

#[test]
fn unpack_rejects_tar_slip_and_symlinks() {
    let mut tar_slip_bytes = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_slip_bytes);
        let mut header = Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        let slip = b"safe/../escape.txt";
        let raw = header.as_mut_bytes();
        raw[..slip.len()].copy_from_slice(slip);
        raw[slip.len()] = 0;
        header.set_cksum();
        builder.append(&header, &b"evil"[..]).unwrap();
        builder.finish().unwrap();
    }

    let dir = tempfile::tempdir().unwrap();
    let res = unpack_vault_stream(Cursor::new(tar_slip_bytes), dir.path(), false, None);
    assert!(matches!(res, Err(StorageError::InvalidPath(_))));
    assert!(!dir.path().join("escape.txt").exists());

    let mut symlink_bytes = Vec::new();
    {
        let mut builder = Builder::new(&mut symlink_bytes);
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        header.set_mode(0o777);
        header.set_link_name("outside.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "link.txt", std::io::empty())
            .unwrap();
        builder.finish().unwrap();
    }

    let res_sym = unpack_vault_stream(Cursor::new(symlink_bytes), dir.path(), false, None);
    assert!(matches!(res_sym, Err(StorageError::InvalidPath(_))));
    assert!(!dir.path().join("link.txt").exists());

    // Absolute entry path rejected
    let mut abs_bytes = Vec::new();
    {
        let mut builder = Builder::new(&mut abs_bytes);
        let mut header = Header::new_gnu();
        header.set_size(4);
        header.set_mode(0o644);
        let raw_abs = b"/etc/passwd";
        let raw = header.as_mut_bytes();
        raw[..raw_abs.len()].copy_from_slice(raw_abs);
        raw[raw_abs.len()] = 0;
        header.set_cksum();
        builder.append(&header, &b"evil"[..]).unwrap();
        builder.finish().unwrap();
    }
    let res_abs = unpack_vault_stream(Cursor::new(abs_bytes), dir.path(), false, None);
    assert!(matches!(res_abs, Err(StorageError::InvalidPath(_))));

    // Hardlink entry rejected
    let mut hardlink_bytes = Vec::new();
    {
        let mut builder = Builder::new(&mut hardlink_bytes);
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Link);
        header.set_size(0);
        header.set_mode(0o644);
        header.set_link_name("target.txt").unwrap();
        header.set_cksum();
        builder
            .append_data(&mut header, "hardlink.txt", std::io::empty())
            .unwrap();
        builder.finish().unwrap();
    }
    let res_hl = unpack_vault_stream(Cursor::new(hardlink_bytes), dir.path(), false, None);
    assert!(matches!(res_hl, Err(StorageError::InvalidPath(_))));
}

#[test]
fn basename_collisions_and_wiper_and_unique_path_work() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    fs::create_dir_all(&a).unwrap();
    fs::create_dir_all(&b).unwrap();
    let f1 = a.join("dup.txt");
    let f2 = b.join("dup.txt");
    fs::write(&f1, b"1").unwrap();
    fs::write(&f2, b"22").unwrap();

    let meta = collect_manifest(&[f1.clone(), f2.clone()], false, None).unwrap();
    let names: Vec<_> = meta.files.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(names, vec!["dup.txt", "dup_2.txt"]);

    assert_ne!(unique_path(&f1), f1);

    SecureWiper::new(2).wipe_folder(&a).unwrap();
    assert!(!a.exists());
}

#[test]
fn memory_shell_integration_and_launch_args() {
    let mut reg = MemoryRegistryBackend::default();
    let s0 = get_status_with_backend(&reg);
    assert!(!s0.installed);

    let s1 = install_with_backend(&mut reg, "\"C:\\RPM\\rpm-encrypter.exe\"", None).unwrap();
    assert!(s1.installed);
    assert_eq!(reg.keys[FILE_MENU_KEY][""], "Encrypt with RPM Encrypter");
    assert_eq!(
        reg.keys[&format!("{PROG_ID_KEY}\\shell\\open\\command")][""],
        "\"C:\\RPM\\rpm-encrypter.exe\" --gui-decrypt \"%1\""
    );

    // Foreign .vault ProgID is preserved on uninstall.
    reg.keys
        .get_mut(VAULT_EXT_KEY)
        .unwrap()
        .insert(String::new(), "ForeignApp.Vault".into());
    let s2 = uninstall_with_backend(&mut reg).unwrap();
    assert!(!s2.installed);
    assert_eq!(reg.keys[VAULT_EXT_KEY][""], "ForeignApp.Vault");
    assert!(!reg.keys.contains_key(DIR_MENU_KEY));

    assert_eq!(
        parse_gui_launch_args(&["secret.vault".into()]),
        GuiLaunchIntent {
            tab: Some(LaunchTab::Decrypt),
            paths: vec!["secret.vault".into()],
        }
    );
    assert_eq!(
        parse_gui_launch_args(&["folder".into()]),
        GuiLaunchIntent {
            tab: Some(LaunchTab::Encrypt),
            paths: vec!["folder".into()],
        }
    );
}

#[test]
fn single_file_unicode_empty_items_and_batch_extract_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("src");
    fs::create_dir_all(&src_dir).unwrap();

    // 1. Single Unicode file -> direct extraction without double nesting + collision suffix
    let uni = src_dir.join("Türkçe_Şifre_Ğüİöç.txt");
    fs::write(&uni, "Gizli Türkçe metin 🚀".as_bytes()).unwrap();
    let vault_uni = dir.path().join("uni.vault");
    let opts = EncryptOptions {
        reed_solomon: false,
        stealth: false,
        kdf: KdfParams::fast_test(),
        chunk_size: 16 * 1024,
        recovery_key: None,
        keyfile_hash: None,
        compressed: true,
        container_size_bytes: None,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&uni),
        &vault_uni,
        b"UniPw!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    let out_uni = dir.path().join("out_uni");
    let dec1 = decrypt_vault_v5(
        &vault_uni,
        &out_uni,
        Auth::Password {
            password: b"UniPw!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(dec1.output_path, out_uni.join("Türkçe_Şifre_Ğüİöç.txt"));
    assert_eq!(
        fs::read(&dec1.output_path).unwrap(),
        "Gizli Türkçe metin 🚀".as_bytes()
    );

    let dec2 = decrypt_vault_v5(
        &vault_uni,
        &out_uni,
        Auth::Password {
            password: b"UniPw!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(dec2.output_path, out_uni.join("Türkçe_Şifre_Ğüİöç_1.txt"));

    // 2. Folder containing 0-byte file + empty subdirectory
    let mix = src_dir.join("mix");
    fs::create_dir_all(mix.join("empty_sub")).unwrap();
    fs::write(mix.join("zero.bin"), b"").unwrap();
    let vault_mix = dir.path().join("mix.vault");
    encrypt_sources_v5(
        std::slice::from_ref(&mix),
        &vault_mix,
        b"MixPw!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();
    let out_mix = dir.path().join("out_mix");
    let dec_mix = decrypt_vault_v5(
        &vault_mix,
        &out_mix,
        Auth::Password {
            password: b"MixPw!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(dec_mix.output_path, out_mix.join("mix"));
    assert_eq!(fs::read(out_mix.join("mix/zero.bin")).unwrap().len(), 0);
    assert!(out_mix.join("mix/empty_sub").is_dir());

    // 3. Multi-item batch extracts grouped under vault stem
    let f1 = src_dir.join("first.txt");
    let f2 = src_dir.join("second.txt");
    fs::write(&f1, b"one").unwrap();
    fs::write(&f2, b"two").unwrap();
    let vault_batch = dir.path().join("batch_pack.vault");
    encrypt_sources_v5(
        &[f1, f2],
        &vault_batch,
        b"BatchPw!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();
    let out_batch = dir.path().join("out_batch");
    let dec_batch = decrypt_vault_v5(
        &vault_batch,
        &out_batch,
        Auth::Password {
            password: b"BatchPw!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(dec_batch.output_path, out_batch.join("batch_pack"));
    assert_eq!(
        fs::read(out_batch.join("batch_pack/first.txt")).unwrap(),
        b"one"
    );
    assert_eq!(
        fs::read(out_batch.join("batch_pack/second.txt")).unwrap(),
        b"two"
    );
}

#[test]
fn atomic_stage_and_swap_rolls_back_on_final_chunk_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("secret_docs");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("chunk0.bin"), vec![0x41u8; 64 * 1024]).unwrap();
    fs::write(folder.join("chunk_end.bin"), vec![0x42u8; 40 * 1024]).unwrap();

    let vault = dir.path().join("secret_docs.vault");
    let opts = EncryptOptions {
        reed_solomon: false,
        stealth: false,
        kdf: KdfParams::fast_test(),
        chunk_size: 16 * 1024,
        recovery_key: None,
        keyfile_hash: None,
        compressed: false,
        container_size_bytes: None,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&folder),
        &vault,
        b"AtomicPw!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    // Flip 1 byte in the final chunk tag after initial chunks already streamed to unpacker
    let mut raw = fs::read(&vault).unwrap();
    let idx = raw.len() - 5;
    raw[idx] ^= 0xAA;
    fs::write(&vault, raw).unwrap();

    let existing_root = dir.path().join("existing_root");
    fs::create_dir_all(&existing_root).unwrap();
    let res = decrypt_vault_v5(
        &vault,
        &existing_root,
        Auth::Password {
            password: b"AtomicPw!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        cancel,
    );
    assert!(matches!(
        res,
        Err(StorageError::Crypto(CryptoError::AuthenticationFailed))
    ));
    let remaining: Vec<_> = fs::read_dir(&existing_root).unwrap().collect();
    assert!(
        remaining.is_empty(),
        "staging and partial extracted files must be completely removed"
    );
}

#[test]
fn tar_bomb_limits_enforce_size_count_and_depth() {
    let dir = tempfile::tempdir().unwrap();

    // 1. Compressed payload size bomb
    let big_zeroes = dir.path().join("zeros.bin");
    fs::write(&big_zeroes, vec![0u8; 200 * 1024]).unwrap();
    let mut gz_tar = Vec::new();
    pack_sources(
        std::slice::from_ref(&big_zeroes),
        &mut gz_tar,
        true,
        None,
        |_| {},
    )
    .unwrap();
    let out1 = dir.path().join("u1");
    let res_size = unpack_vault_stream_with_limits(
        Cursor::new(&gz_tar),
        &out1,
        true,
        UnpackLimits {
            max_total_bytes: 50_000,
            max_file_count: 100,
            max_path_depth: 32,
        },
        None,
    );
    assert!(matches!(res_size, Err(StorageError::LimitExceeded(_))));

    // 2. Entry count limit
    let files_dir = dir.path().join("many");
    fs::create_dir_all(&files_dir).unwrap();
    for i in 0..5 {
        fs::write(files_dir.join(format!("f{i}.txt")), b"x").unwrap();
    }
    let mut tar_many = Vec::new();
    pack_sources(
        std::slice::from_ref(&files_dir),
        &mut tar_many,
        false,
        None,
        |_| {},
    )
    .unwrap();
    let out2 = dir.path().join("u2");
    let res_count = unpack_vault_stream_with_limits(
        Cursor::new(&tar_many),
        &out2,
        false,
        UnpackLimits {
            max_total_bytes: 1024 * 1024,
            max_file_count: 3,
            max_path_depth: 32,
        },
        None,
    );
    assert!(matches!(res_count, Err(StorageError::LimitExceeded(_))));

    // 3. Path depth limit
    let deep = dir.path().join("a/b/c/d/e");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("leaf.txt"), b"ok").unwrap();
    let mut tar_deep = Vec::new();
    pack_sources(
        std::slice::from_ref(&dir.path().join("a")),
        &mut tar_deep,
        false,
        None,
        |_| {},
    )
    .unwrap();
    let out3 = dir.path().join("u3");
    let res_depth = unpack_vault_stream_with_limits(
        Cursor::new(&tar_deep),
        &out3,
        false,
        UnpackLimits {
            max_total_bytes: 1024 * 1024,
            max_file_count: 100,
            max_path_depth: 4,
        },
        None,
    );
    assert!(matches!(res_depth, Err(StorageError::LimitExceeded(_))));
}

#[test]
fn streaming_16mib_multichunk_and_cancellation_and_config_wiper() {
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("large_16m.bin");
    // Uncompressible pseudo-random pattern across 16 x 1 MiB default chunks
    let mut payload = vec![0u8; 16 * 1024 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i.wrapping_mul(31).wrapping_add(i >> 9) & 0xFF) as u8;
    }
    fs::write(&big, &payload).unwrap();

    let vault = dir.path().join("large_16m.vault");
    let opts = EncryptOptions {
        reed_solomon: false,
        stealth: false,
        kdf: KdfParams::fast_test(),
        chunk_size: rpm_core::constants::DEFAULT_CHUNK_SIZE,
        recovery_key: None,
        keyfile_hash: None,
        compressed: false,
        container_size_bytes: None,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let (sum, _) = encrypt_sources_v5(
        std::slice::from_ref(&big),
        &vault,
        b"BigStreamPw!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();
    assert!(sum.chunks_written >= 16);

    let restore_root = dir.path().join("restored_big");
    let dec = decrypt_vault_v5(
        &vault,
        &restore_root,
        Auth::Password {
            password: b"BigStreamPw!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(fs::read(&dec.output_path).unwrap(), payload);

    // Mid-encrypt cancellation removes temp files and creates no vault
    let cancel_enc = Arc::new(AtomicBool::new(false));
    let c_enc_cb = Arc::clone(&cancel_enc);
    let cancel_vault = dir.path().join("cancelled.vault");
    let res_enc_cancel = encrypt_sources_v5(
        std::slice::from_ref(&big),
        &cancel_vault,
        b"CancelPw!1",
        &opts,
        Arc::new(move |done, _| {
            if done > 0 {
                c_enc_cb.store(true, Ordering::Relaxed);
            }
        }),
        cancel_enc,
        |_| {},
    );
    assert!(matches!(
        res_enc_cancel,
        Err(StorageError::Crypto(CryptoError::Cancelled)) | Err(StorageError::Cancelled)
    ));
    assert!(!cancel_vault.exists());

    // Mid-decrypt cancellation leaves destination root untouched
    let cancel_dec = Arc::new(AtomicBool::new(false));
    let c_dec_cb = Arc::clone(&cancel_dec);
    let cancel_out = dir.path().join("cancel_out");
    let res_dec_cancel = decrypt_vault_v5(
        &vault,
        &cancel_out,
        Auth::Password {
            password: b"BigStreamPw!1",
            keyfile_hash: None,
        },
        Arc::new(move |done, _| {
            if done > 0 {
                c_dec_cb.store(true, Ordering::Relaxed);
            }
        }),
        cancel_dec,
    );
    assert!(matches!(
        res_dec_cancel,
        Err(StorageError::Crypto(CryptoError::Cancelled)) | Err(StorageError::Cancelled)
    ));
    assert!(!cancel_out.exists());

    // Config save/load round-trip & corrupt JSON fallback
    let cfg_path = dir.path().join("cfg/config.json");
    let cfg = AppConfig {
        theme: ThemeMode::Light,
        wipe_passes: 3,
        argon_memory_kib: 131_072,
        argon_iterations: 4,
        argon_parallelism: 4,
        compress_by_default: false,
        ..AppConfig::default()
    };
    save_config_to(&cfg_path, &cfg).unwrap();
    assert_eq!(load_config_from(&cfg_path), cfg);
    fs::write(&cfg_path, b"{not json!").unwrap();
    assert_eq!(load_config_from(&cfg_path), AppConfig::default());

    // SecureWiper on 0-byte file
    let zero_file = dir.path().join("empty_wipe.txt");
    fs::write(&zero_file, b"").unwrap();
    SecureWiper::default().wipe_file(&zero_file).unwrap();
    assert!(!zero_file.exists());
}

#[test]
fn selective_extraction_files_folder_prefix_and_missing_error() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("workspace");
    fs::create_dir_all(root.join("alpha")).unwrap();
    fs::create_dir_all(root.join("beta/sub")).unwrap();
    fs::write(root.join("alpha/skip_large.bin"), vec![0x11u8; 90_000]).unwrap();
    fs::write(root.join("alpha/keep.txt"), b"keep-alpha").unwrap();
    fs::write(root.join("beta/sub/doc.txt"), b"nested-doc").unwrap();
    fs::write(root.join("beta/other.bin"), vec![0x22u8; 40_000]).unwrap();

    let vault = dir.path().join("workspace.vault");
    let opts = EncryptOptions {
        reed_solomon: false,
        stealth: false,
        kdf: KdfParams::fast_test(),
        chunk_size: 16 * 1024,
        recovery_key: None,
        keyfile_hash: None,
        compressed: true,
        container_size_bytes: None,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&root),
        &vault,
        b"SelPw!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    // 1. Exact file + folder prefix selection (using mixed slashes and leading ./)
    let out1 = dir.path().join("out1");
    let sum1 = decrypt_vault_selected_v5(
        &vault,
        &out1,
        Auth::Password {
            password: b"SelPw!1",
            keyfile_hash: None,
        },
        &[
            "./workspace\\alpha\\keep.txt".into(),
            "workspace/beta/sub".into(),
        ],
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(sum1.files_extracted, 2);
    assert_eq!(sum1.output_path, out1.join("workspace"));
    assert_eq!(
        fs::read(out1.join("workspace/alpha/keep.txt")).unwrap(),
        b"keep-alpha"
    );
    assert_eq!(
        fs::read(out1.join("workspace/beta/sub/doc.txt")).unwrap(),
        b"nested-doc"
    );
    assert!(!out1.join("workspace/alpha/skip_large.bin").exists());
    assert!(!out1.join("workspace/beta/other.bin").exists());

    // 2. Non-existent selector cleanly fails without leaving staging or empty root
    let out_missing = dir.path().join("out_missing");
    let err_missing = decrypt_vault_selected_v5(
        &vault,
        &out_missing,
        Auth::Password {
            password: b"SelPw!1",
            keyfile_hash: None,
        },
        &["workspace/does_not_exist.txt".into()],
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    );
    assert!(matches!(err_missing, Err(StorageError::InvalidPath(_))));
    assert!(!out_missing.exists());

    // 3. Empty selector list rejected immediately
    let err_empty = decrypt_vault_selected_v5(
        &vault,
        &dir.path().join("out_empty"),
        Auth::Password {
            password: b"SelPw!1",
            keyfile_hash: None,
        },
        &["   ".into()],
        Arc::new(|_, _| {}),
        cancel,
    );
    assert!(matches!(err_empty, Err(StorageError::InvalidPath(_))));
}

#[test]
fn selective_extraction_authenticates_final_chunk_and_rolls_back_on_tamper() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("pack");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("01_first.txt"), b"early-small-file").unwrap();
    fs::write(folder.join("02_tail.bin"), vec![0x99u8; 80 * 1024]).unwrap();

    let vault = dir.path().join("pack.vault");
    let opts = EncryptOptions {
        reed_solomon: false,
        stealth: false,
        kdf: KdfParams::fast_test(),
        chunk_size: 16 * 1024,
        recovery_key: None,
        keyfile_hash: None,
        compressed: false,
        container_size_bytes: None,
    };
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&folder),
        &vault,
        b"AuthTail!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    // Corrupt final chunk even though selected file lives in chunk 0
    let mut raw = fs::read(&vault).unwrap();
    let len = raw.len();
    raw[len - 4] ^= 0xFF;
    fs::write(&vault, raw).unwrap();

    let existing_dest = dir.path().join("existing_dest");
    fs::create_dir_all(&existing_dest).unwrap();
    let res = decrypt_vault_selected_v5(
        &vault,
        &existing_dest,
        Auth::Password {
            password: b"AuthTail!1",
            keyfile_hash: None,
        },
        &["pack/01_first.txt".into()],
        Arc::new(|_, _| {}),
        cancel,
    );
    assert!(matches!(
        res,
        Err(StorageError::Crypto(CryptoError::AuthenticationFailed))
    ));
    assert!(
        fs::read_dir(&existing_dest).unwrap().next().is_none(),
        "01_first.txt must never be promoted if later vault chunks fail AEAD auth"
    );
}

#[test]
fn normalize_archive_selector_handles_leading_slashes_dot_segments_and_backslashes() {
    use rpm_storage::packager::normalize_archive_selector;

    assert_eq!(
        normalize_archive_selector("pack/01_first.txt"),
        "pack/01_first.txt"
    );
    assert_eq!(
        normalize_archive_selector("./pack/01_first.txt"),
        "pack/01_first.txt"
    );
    assert_eq!(
        normalize_archive_selector("/./pack/01_first.txt"),
        "pack/01_first.txt"
    );
    assert_eq!(
        normalize_archive_selector("  /./pack//./sub\\file.txt/  "),
        "pack/sub/file.txt"
    );
    assert_eq!(normalize_archive_selector("/./"), "");
    assert_eq!(normalize_archive_selector("."), "");
    assert_eq!(normalize_archive_selector("   "), "");
    // Parent traversal segments are never silently stripped away.
    assert_eq!(normalize_archive_selector("../secret.txt"), "../secret.txt");

    // End-to-end selective extraction using a `/./` prefixed selector succeeds.
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("pack");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join("01_first.txt"), b"hello-selector").unwrap();
    fs::write(folder.join("02_other.txt"), b"ignored").unwrap();

    let vault = dir.path().join("sel.vault");
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        chunk_size: 16 * 1024,
        compressed: false,
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&folder),
        &vault,
        b"NormSel!1",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    let out = dir.path().join("out");
    let summary = decrypt_vault_selected_v5(
        &vault,
        &out,
        Auth::Password {
            password: b"NormSel!1",
            keyfile_hash: None,
        },
        &["/./pack//./01_first.txt".into()],
        Arc::new(|_, _| {}),
        cancel,
    )
    .unwrap();
    assert_eq!(summary.files_extracted, 1);
    assert_eq!(
        fs::read(out.join("pack/01_first.txt")).unwrap(),
        b"hello-selector"
    );
    assert!(!out.join("pack/02_other.txt").exists());
}

#[cfg(windows)]
fn test_fs_path(path: &std::path::Path) -> std::path::PathBuf {
    use std::os::windows::ffi::OsStrExt;
    if path.as_os_str().encode_wide().count() < 240 {
        return path.to_path_buf();
    }
    let abs = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let s = abs.to_string_lossy();
    if s.starts_with(r"\\?\") {
        abs
    } else {
        let mut out = std::ffi::OsString::from(r"\\?\");
        out.push(abs.as_os_str());
        std::path::PathBuf::from(out)
    }
}

#[cfg(not(windows))]
fn test_fs_path(path: &std::path::Path) -> std::path::PathBuf {
    path.to_path_buf()
}

fn create_nested_file_at_depth(
    base: &std::path::Path,
    root_name: &str,
    total_components: usize,
    payload: &[u8],
) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
    assert!(total_components >= 2);
    let root = base.join(root_name);
    let mut dir_path = root.clone();
    let mut rel_path = std::path::PathBuf::from(root_name);
    // root_name (1) + (total_components - 2) nested dirs + file (1) = total_components
    for _ in 0..(total_components - 2) {
        dir_path.push("d");
        rel_path.push("d");
    }
    fs::create_dir_all(test_fs_path(&dir_path)).unwrap();
    let file_path = dir_path.join("x.txt");
    rel_path.push("x.txt");
    fs::write(test_fs_path(&file_path), payload).unwrap();
    (root, file_path, rel_path)
}

#[test]
fn finding1_pack_and_encrypt_enforce_exact_128_depth_limit_and_reject_129() {
    use rpm_storage::encrypt_sources_v5_with_threads_and_wipe_plan;
    use rpm_storage::packager::pack_sources;

    let dir = tempfile::tempdir().unwrap();
    let payload_128 = b"exact-128-component-payload-ok";
    let (root_128, _file_128, rel_128) =
        create_nested_file_at_depth(dir.path(), "ok128", 128, payload_128);

    // 1. Exact 128 components: encrypt -> decrypt -> byte-for-byte identical
    let vault_128 = dir.path().join("ok128.vault");
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        compressed: true,
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let (_, meta, plan) = encrypt_sources_v5_with_threads_and_wipe_plan(
        std::slice::from_ref(&root_128),
        &vault_128,
        b"DepthPw!128",
        &opts,
        1,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();
    assert_eq!(meta.file_count, 1);
    assert_eq!(plan.files.len(), 1);
    assert!(vault_128.is_file());

    let dec_dir = dir.path().join("dec_128");
    let summary = decrypt_vault_v5(
        &vault_128,
        &dec_dir,
        Auth::Password {
            password: b"DepthPw!128",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
    )
    .unwrap();
    assert_eq!(summary.files_extracted, 1);
    assert_eq!(
        fs::read(test_fs_path(&dec_dir.join(&rel_128))).unwrap(),
        payload_128
    );

    // 2. 129 components: rejected during encrypt AND directly inside pack_sources (TOCTOU guard)
    let payload_129 = b"too-deep-129-component-payload";
    let (root_129, file_129, _) =
        create_nested_file_at_depth(dir.path(), "bad129", 129, payload_129);
    let vault_129 = dir.path().join("bad129.vault");
    let res = encrypt_sources_v5(
        std::slice::from_ref(&root_129),
        &vault_129,
        b"DepthPw!129",
        &opts,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    );
    assert!(
        matches!(res, Err(StorageError::LimitExceeded(_))),
        "expected LimitExceeded for 129-component path, got: {res:?}"
    );
    assert!(
        !vault_129.exists(),
        "failed 129-depth encryption must not publish a vault file"
    );
    assert_eq!(
        fs::read(test_fs_path(&file_129)).unwrap(),
        payload_129,
        "source file must remain untouched"
    );

    // Direct pack_sources check (verifying append_recursive itself rejects 129 even without collect_manifest)
    let mut sink = Vec::new();
    let pack_res = pack_sources(
        std::slice::from_ref(&root_129),
        &mut sink,
        false,
        None,
        |_| {},
    );
    assert!(
        matches!(pack_res, Err(StorageError::LimitExceeded(_))),
        "pack_sources itself must reject 129-component path, got: {pack_res:?}"
    );

    // Direct pack_sources check on 129-component empty directory
    let mut empty_deep = dir.path().join("empty129");
    for _ in 0..128 {
        empty_deep.push("e");
    }
    fs::create_dir_all(test_fs_path(&empty_deep)).unwrap();
    let mut sink2 = Vec::new();
    let empty_pack_res = pack_sources(
        &[dir.path().join("empty129")],
        &mut sink2,
        false,
        None,
        |_| {},
    );
    assert!(matches!(
        empty_pack_res,
        Err(StorageError::LimitExceeded(_))
    ));
}

#[test]
fn packing_a_shrinking_file_aborts_before_publishing_a_vault_or_wipe_plan() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("source.bin");
    let vault = dir.path().join("source.vault");
    let original = vec![0x42; 1024 * 1024];
    for compressed in [false, true] {
        fs::write(&source, &original).unwrap();
        let live_source = source.clone();
        let shortened = AtomicBool::new(false);
        let result = rpm_storage::encrypt_sources_v5_with_threads_and_wipe_plan(
            std::slice::from_ref(&source),
            &vault,
            b"test password",
            &EncryptOptions {
                compressed,
                kdf: KdfParams::fast_test(),
                ..Default::default()
            },
            1,
            Arc::new(move |read, total| {
                // This callback runs in the packer after reading source bytes.
                if read > 0 && read < total && !shortened.swap(true, Ordering::Relaxed) {
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&live_source)
                        .unwrap()
                        .set_len(1)
                        .unwrap();
                }
            }),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        );
        assert!(
            matches!(result, Err(StorageError::Io(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof)
        );
        assert_eq!(fs::read(&source).unwrap(), [0x42]);
        assert!(!vault.exists());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[test]
fn finding3_wipe_packed_plan_preserves_added_and_modified_files_deterministically() {
    use rpm_storage::{encrypt_sources_v5_with_threads_and_wipe_plan, WipePreservedReason};

    let dir = tempfile::tempdir().unwrap();
    let src_dir = dir.path().join("live_folder");
    let sub_dir = src_dir.join("sub");
    fs::create_dir_all(&sub_dir).unwrap();

    let unchanged_path = src_dir.join("unchanged.txt");
    let modified_same_len_path = src_dir.join("modified_inplace.txt");
    let replaced_atomic_path = sub_dir.join("replaced_atomic.txt");

    fs::write(&unchanged_path, b"unchanged original payload").unwrap();
    fs::write(&modified_same_len_path, b"AAAA-original-v1").unwrap();
    fs::write(&replaced_atomic_path, b"atomic original v1").unwrap();

    let vault = dir.path().join("live_folder.vault");
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        compressed: true,
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));

    // Step 1: Pack & encrypt while capturing the exact verified wipe plan.
    let (_summary, _meta, plan) = encrypt_sources_v5_with_threads_and_wipe_plan(
        std::slice::from_ref(&src_dir),
        &vault,
        b"RaceWipe!1",
        &opts,
        1,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    // Step 2: Deterministically pause between packing and wiping to simulate concurrent writes:
    //   a) Add a brand-new file & brand-new subdirectory not present during packing.
    let added_file = src_dir.join("added_after_pack.txt");
    fs::write(&added_file, b"brand new file after pack").unwrap();
    let added_sub = src_dir.join("added_subdir");
    fs::create_dir(&added_sub).unwrap();
    let added_sub_file = added_sub.join("note.txt");
    fs::write(&added_sub_file, b"inside new subdir").unwrap();

    //   b) Modify one packed file in place with the EXACT SAME byte length.
    fs::write(&modified_same_len_path, b"BBBB-modified-v2").unwrap();

    //   c) Atomically replace another packed file via sibling temp + rename (new file identity).
    let replacement_tmp = sub_dir.join("replacement.tmp");
    fs::write(&replacement_tmp, b"atomic replaced v2").unwrap();
    #[cfg(windows)]
    fs::remove_file(&replaced_atomic_path).unwrap();
    fs::rename(&replacement_tmp, &replaced_atomic_path).unwrap();

    // Step 3: Execute verified snapshot wipe.
    let report = SecureWiper::new(1).wipe_packed_plan(&plan, None).unwrap();

    // Unchanged archived file was securely wiped.
    assert!(!unchanged_path.exists());
    assert_eq!(report.wiped_files, 1);

    // Every modified, atomically replaced, and newly added file MUST be preserved intact.
    assert_eq!(
        fs::read(&modified_same_len_path).unwrap(),
        b"BBBB-modified-v2"
    );
    assert_eq!(
        fs::read(&replaced_atomic_path).unwrap(),
        b"atomic replaced v2"
    );
    assert_eq!(fs::read(&added_file).unwrap(), b"brand new file after pack");
    assert_eq!(fs::read(&added_sub_file).unwrap(), b"inside new subdir");
    assert!(src_dir.is_dir());
    assert!(sub_dir.is_dir());

    // Report must clearly identify every preserved file and directory.
    assert!(report.preserved.iter().any(|e| {
        e.path == modified_same_len_path && e.reason == WipePreservedReason::ContentChanged
    }));
    assert!(report.preserved.iter().any(|e| {
        e.path == replaced_atomic_path
            && matches!(
                e.reason,
                WipePreservedReason::IdentityChanged | WipePreservedReason::ContentChanged
            )
    }));
    assert!(report
        .preserved
        .iter()
        .any(|e| { e.path == added_file && e.reason == WipePreservedReason::NotArchived }));
    assert!(report
        .preserved
        .iter()
        .any(|e| { e.path == added_sub && e.reason == WipePreservedReason::NotArchived }));
    assert!(report
        .preserved
        .iter()
        .any(|e| { e.path == src_dir && e.reason == WipePreservedReason::DirectoryNotEmpty }));
    assert!(
        report.errors.is_empty(),
        "unexpected errors: {:?}",
        report.errors
    );

    // Step 4: Vault still decrypts cleanly to the exact original snapshot.
    let dec = dir.path().join("restored");
    decrypt_vault_v5(
        &vault,
        &dec,
        Auth::Password {
            password: b"RaceWipe!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        cancel,
    )
    .unwrap();
    assert_eq!(
        fs::read(dec.join("live_folder/unchanged.txt")).unwrap(),
        b"unchanged original payload"
    );
    assert_eq!(
        fs::read(dec.join("live_folder/modified_inplace.txt")).unwrap(),
        b"AAAA-original-v1"
    );
    assert_eq!(
        fs::read(dec.join("live_folder/sub/replaced_atomic.txt")).unwrap(),
        b"atomic original v1"
    );
    assert!(!dec.join("live_folder/added_after_pack.txt").exists());
}

#[test]
fn finding4_hard_link_skips_overwrite_preserving_sibling_and_single_link_overwrites() {
    use rpm_storage::{encrypt_sources_v5_with_threads_and_wipe_plan, FileWipeOutcome};
    use std::io::{Read, Seek, SeekFrom};

    let dir = tempfile::tempdir().unwrap();
    let folder_a = dir.path().join("folder_a");
    let folder_b = dir.path().join("folder_b");
    fs::create_dir_all(&folder_a).unwrap();
    fs::create_dir_all(&folder_b).unwrap();

    // 1. Two hard links in two separate folders: wiping one via wipe_packed_plan MUST preserve
    //    the sibling link's bytes byte-for-byte.
    let original: Vec<u8> = (0..16_384).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    let link_a = folder_a.join("selected.bin");
    let link_b = folder_b.join("unselected_peer.bin");
    fs::write(&link_a, &original).unwrap();
    fs::hard_link(&link_a, &link_b).unwrap();

    let vault = dir.path().join("hardlink.vault");
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        compressed: true,
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));
    let (_, _, plan) = encrypt_sources_v5_with_threads_and_wipe_plan(
        std::slice::from_ref(&link_a),
        &vault,
        b"HardLink!1",
        &opts,
        1,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    let report = SecureWiper::new(2).wipe_packed_plan(&plan, None).unwrap();
    assert!(!link_a.exists(), "selected hard link should be unlinked");
    assert!(link_b.is_file(), "unselected hard link must remain on disk");
    assert_eq!(
        fs::read(&link_b).unwrap(),
        original,
        "unselected hard link content must be byte-for-byte identical to original"
    );
    assert_eq!(report.hard_link_notices.len(), 1);
    assert_eq!(report.hard_link_notices[0].path, link_a);
    assert_eq!(report.hard_link_notices[0].hard_links, 2);

    // Direct wipe_file_detailed on a hard-linked file also skips overwrite and preserves peer.
    let link_c = folder_a.join("direct_a.bin");
    let link_d = folder_b.join("direct_b.bin");
    fs::write(&link_c, &original).unwrap();
    fs::hard_link(&link_c, &link_d).unwrap();
    let outcome = SecureWiper::new(2)
        .wipe_file_detailed(&link_c, None)
        .unwrap();
    assert_eq!(
        outcome,
        FileWipeOutcome::UnlinkedWithoutOverwrite { hard_links: 2 }
    );
    assert!(!link_c.exists());
    assert_eq!(fs::read(&link_d).unwrap(), original);

    // 2. Normal single-link file (nlink == 1): MUST actually overwrite bytes before unlinking.
    let single = dir.path().join("single_link.bin");
    let secret = vec![0x5Au8; 8192];
    fs::write(&single, &secret).unwrap();

    // Keep an independent read-only observer handle (not a hard link -> nlink remains 1)
    // so we can verify the underlying file content was genuinely overwritten before removal.
    let mut observer = {
        let mut oo = fs::OpenOptions::new();
        oo.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
            oo.share_mode(0x1 | 0x2 | 0x4);
        }
        oo.open(&single).unwrap()
    };

    let single_outcome = SecureWiper::new(1)
        .wipe_file_detailed(&single, None)
        .unwrap();
    assert_eq!(single_outcome, FileWipeOutcome::Wiped);

    observer.seek(SeekFrom::Start(0)).unwrap();
    let mut after_wipe = Vec::new();
    observer.read_to_end(&mut after_wipe).unwrap();
    assert_eq!(after_wipe.len(), secret.len());
    assert_ne!(
        after_wipe, secret,
        "single-link file bytes must actually be overwritten with random data"
    );
    drop(observer);
    assert!(!single.exists(), "single-link file must be removed");
}

#[test]
fn finding3_and_4_read_only_and_locked_hard_links_and_live_concurrent_writer_are_handled_cleanly() {
    use rpm_storage::{
        encrypt_sources_v5_with_threads_and_wipe_plan, FileWipeOutcome, WipePreservedReason,
    };
    use std::io::{Seek, SeekFrom};

    let dir = tempfile::tempdir().unwrap();
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        compressed: true,
        ..Default::default()
    };
    let cancel = Arc::new(AtomicBool::new(false));

    // 1. Hard-linked zero-byte file: unlinked without error, peer preserved, notice recorded.
    let zero_src = dir.path().join("zero_src");
    let zero_peer_dir = dir.path().join("zero_peer");
    fs::create_dir_all(&zero_src).unwrap();
    fs::create_dir_all(&zero_peer_dir).unwrap();
    let zero_a = zero_src.join("empty.bin");
    let zero_b = zero_peer_dir.join("empty_peer.bin");
    fs::write(&zero_a, b"").unwrap();
    fs::hard_link(&zero_a, &zero_b).unwrap();
    let (_, _, zero_plan) = encrypt_sources_v5_with_threads_and_wipe_plan(
        std::slice::from_ref(&zero_src),
        &dir.path().join("zero_hl.vault"),
        b"ZeroHl!1",
        &opts,
        1,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();
    let zero_report = SecureWiper::new(1)
        .wipe_packed_plan(&zero_plan, None)
        .unwrap();
    assert!(zero_report.errors.is_empty(), "{:?}", zero_report.errors);
    assert!(!zero_a.exists());
    assert!(zero_b.is_file());
    assert_eq!(zero_report.hard_link_notices.len(), 1);
    assert_eq!(zero_report.hard_link_notices[0].hard_links, 2);

    // 2. Hard-linked file when sibling is held open read-only without FILE_SHARE_WRITE (Windows)
    //    or when the file is chmod 0444 read-only (Unix): MUST NOT request write access, MUST
    //    unlink only the selected path cleanly with zero errors and preserve sibling bytes.
    let hl_src = dir.path().join("hl_locked_src");
    let hl_peer_dir = dir.path().join("hl_locked_peer");
    fs::create_dir_all(&hl_src).unwrap();
    fs::create_dir_all(&hl_peer_dir).unwrap();
    let hl_a = hl_src.join("shared.bin");
    let hl_b = hl_peer_dir.join("peer.bin");
    let hl_bytes = b"SHARED_HARD_LINK_LOCKED_OR_RO_BYTES".to_vec();
    fs::write(&hl_a, &hl_bytes).unwrap();
    fs::hard_link(&hl_a, &hl_b).unwrap();

    let (_, _, hl_plan) = encrypt_sources_v5_with_threads_and_wipe_plan(
        std::slice::from_ref(&hl_src),
        &dir.path().join("hl_locked.vault"),
        b"LockedHl!1",
        &opts,
        1,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    #[cfg(windows)]
    let _peer_read_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ (0x1) | FILE_SHARE_DELETE (0x4) — intentionally omits FILE_SHARE_WRITE!
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x4)
            .open(&hl_b)
            .unwrap()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&hl_a, fs::Permissions::from_mode(0o444)).unwrap();
    }

    let hl_report = SecureWiper::new(1)
        .wipe_packed_plan(&hl_plan, None)
        .unwrap();
    assert!(
        hl_report.errors.is_empty(),
        "hard link wipe must not fail with write/sharing errors: {:?}",
        hl_report.errors
    );
    assert!(!hl_a.exists(), "selected hard link should be unlinked");
    assert!(!hl_src.exists(), "empty source dir should be pruned");
    assert_eq!(hl_report.hard_link_notices.len(), 1);
    assert_eq!(hl_report.hard_link_notices[0].path, hl_a);
    assert_eq!(hl_report.hard_link_notices[0].hard_links, 2);
    #[cfg(windows)]
    drop(_peer_read_lock);
    assert_eq!(fs::read(&hl_b).unwrap(), hl_bytes);

    // Direct wipe_file_detailed on read-only (Unix) / peer-read-locked (Windows) hard link.
    let d_a = dir.path().join("direct_ro_a.bin");
    let d_b = dir.path().join("direct_ro_b.bin");
    fs::write(&d_a, &hl_bytes).unwrap();
    fs::hard_link(&d_a, &d_b).unwrap();
    #[cfg(windows)]
    let _direct_lock = {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0x1 | 0x4)
            .open(&d_b)
            .unwrap()
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&d_a, fs::Permissions::from_mode(0o444)).unwrap();
    }
    let direct_out = SecureWiper::new(1).wipe_file_detailed(&d_a, None).unwrap();
    assert_eq!(
        direct_out,
        FileWipeOutcome::UnlinkedWithoutOverwrite { hard_links: 2 }
    );
    #[cfg(windows)]
    drop(_direct_lock);
    assert!(!d_a.exists());
    assert_eq!(fs::read(&d_b).unwrap(), hl_bytes);

    // 3. Another process holds a packed file open for writing and modifies it in-place
    //    (same byte length!) between packing and wiping: MUST classify as ContentChanged
    //    (Preserved), NOT as a sharing-violation wipe error.
    let live_dir = dir.path().join("live_writer_src");
    fs::create_dir_all(&live_dir).unwrap();
    let live_file = live_dir.join("doc.txt");
    fs::write(&live_file, b"OLD_1234").unwrap();
    let (_, _, live_plan) = encrypt_sources_v5_with_threads_and_wipe_plan(
        std::slice::from_ref(&live_dir),
        &dir.path().join("live_writer.vault"),
        b"LiveW!1",
        &opts,
        1,
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    let mut live_writer = {
        let mut oo = fs::OpenOptions::new();
        oo.read(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            oo.share_mode(0x1 | 0x2 | 0x4);
        }
        oo.open(&live_file).unwrap()
    };
    live_writer.seek(SeekFrom::Start(0)).unwrap();
    std::io::Write::write_all(&mut live_writer, b"NEW_5678").unwrap();
    std::io::Write::flush(&mut live_writer).unwrap();

    let live_report = SecureWiper::new(1)
        .wipe_packed_plan(&live_plan, None)
        .unwrap();
    drop(live_writer);

    assert!(
        live_report.errors.is_empty(),
        "modified file held open by writer should be classified as ContentChanged, not error: {:?}",
        live_report.errors
    );
    assert!(
        live_report
            .preserved
            .iter()
            .any(|p| p.path == live_file && p.reason == WipePreservedReason::ContentChanged),
        "expected ContentChanged preservation, got: {:?}",
        live_report.preserved
    );
    assert_eq!(fs::read(&live_file).unwrap(), b"NEW_5678");
}

#[test]
fn finding5_progress_uses_source_bytes_and_never_reports_complete_on_cancel_or_error() {
    let dir = tempfile::tempdir().unwrap();
    let size = 4 * 1024 * 1024usize;
    let compressible = dir.path().join("zeros.bin");
    fs::write(&compressible, vec![0x41u8; size]).unwrap();

    let incompressible = dir.path().join("random.bin");
    let mut rand_data = vec![0u8; size];
    let mut state: u64 = 0x1234_5678_9ABC_DEF0;
    for b in &mut rand_data {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = (state & 0xFF) as u8;
    }
    fs::write(&incompressible, &rand_data).unwrap();

    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        compressed: true,
        ..Default::default()
    };

    // 1. Both highly compressible and incompressible equal-sized inputs reach 100% of original_size
    for (name, path) in [
        ("compressible", &compressible),
        ("incompressible", &incompressible),
    ] {
        let vault = dir.path().join(format!("{name}.vault"));
        let ticks = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let ticks_cb = Arc::clone(&ticks);
        let cancel = Arc::new(AtomicBool::new(false));
        encrypt_sources_v5(
            std::slice::from_ref(path),
            &vault,
            b"ProgUnit!1",
            &opts,
            Arc::new(move |done, total| {
                ticks_cb.lock().unwrap().push((done, total));
            }),
            Arc::clone(&cancel),
            |_| {},
        )
        .unwrap();

        let recorded = ticks.lock().unwrap();
        assert!(!recorded.is_empty(), "{name}: expected progress ticks");
        assert!(
            recorded.iter().all(|&(_, tot)| tot == size as u64),
            "{name}: all totals must equal original_size"
        );
        // Only the final post-commit tick reaches done == total
        let last = *recorded.last().unwrap();
        assert_eq!(
            last,
            (size as u64, size as u64),
            "{name}: final tick must be 100%"
        );
        for &(done, tot) in &recorded[..recorded.len() - 1] {
            assert!(
                done < tot,
                "{name}: in-flight tick ({done}/{tot}) must stay below 100% before commit"
            );
        }

        // Decrypting the compressed vault also reports uncompressed file bytes matching original_size
        let dec_dir = dir.path().join(format!("dec_{name}"));
        let dec_ticks = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
        let dec_cb = Arc::clone(&dec_ticks);
        decrypt_vault_v5(
            &vault,
            &dec_dir,
            Auth::Password {
                password: b"ProgUnit!1",
                keyfile_hash: None,
            },
            Arc::new(move |done, total| {
                dec_cb.lock().unwrap().push((done, total));
            }),
            cancel,
        )
        .unwrap();
        let dec_recorded = dec_ticks.lock().unwrap();
        assert_eq!(
            *dec_recorded.last().unwrap(),
            (size as u64, size as u64),
            "{name}: decrypt final tick must be 100% of original_size"
        );
    }

    // 2. Failing encryption (container_size too small for 4 MiB incompressible input) MUST NOT emit 100%
    let fail_vault = dir.path().join("fail_small_container.vault");
    let fail_opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        compressed: true,
        container_size_bytes: Some(1024 * 1024),
        ..Default::default()
    };
    let fail_ticks = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
    let fail_cb = Arc::clone(&fail_ticks);
    let fail_res = encrypt_sources_v5(
        std::slice::from_ref(&incompressible),
        &fail_vault,
        b"FailProg!1",
        &fail_opts,
        Arc::new(move |done, total| {
            fail_cb.lock().unwrap().push((done, total));
        }),
        Arc::new(AtomicBool::new(false)),
        |_| {},
    );
    assert!(fail_res.is_err());
    assert!(
        fail_ticks.lock().unwrap().iter().all(|&(d, t)| d < t),
        "failed encryption must never emit done >= total (100%)"
    );

    // 3. Cancelled encryption mid-stream MUST NOT emit 100%
    let cancel_vault = dir.path().join("cancel_prog.vault");
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let cancel_trigger = Arc::clone(&cancel_flag);
    let cancel_ticks = Arc::new(std::sync::Mutex::new(Vec::<(u64, u64)>::new()));
    let cancel_cb = Arc::clone(&cancel_ticks);
    let cancel_res = encrypt_sources_v5(
        std::slice::from_ref(&incompressible),
        &cancel_vault,
        b"CancelProg!1",
        &opts,
        Arc::new(move |done, total| {
            cancel_cb.lock().unwrap().push((done, total));
            if done > 0 {
                cancel_trigger.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }),
        Arc::clone(&cancel_flag),
        |_| {},
    );
    assert!(matches!(cancel_res, Err(StorageError::Cancelled)));
    assert!(
        cancel_ticks.lock().unwrap().iter().all(|&(d, t)| d < t),
        "cancelled encryption must never emit done >= total (100%)"
    );
}

#[test]
fn failed_decrypt_cleans_up_staging_and_all_newly_created_intermediate_directories() {
    let dir = tempfile::tempdir().unwrap();
    let folder = dir.path().join("multi_chunk_src");
    fs::create_dir_all(&folder).unwrap();
    // Create 2 files > 2 chunks (MIN_CHUNK_SIZE = 16 KiB) so chunk 0 succeeds into staging,
    // and tampering the final chunk triggers staging cleanup + intermediate dir rollback.
    fs::write(folder.join("01_first.bin"), vec![0x42u8; 24 * 1024]).unwrap();
    fs::write(folder.join("02_second.bin"), vec![0x77u8; 24 * 1024]).unwrap();

    let vault = dir.path().join("tampered.vault");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&folder),
        &vault,
        b"StageClean!1",
        &EncryptOptions {
            kdf: KdfParams::fast_test(),
            chunk_size: rpm_core::constants::MIN_CHUNK_SIZE,
            compressed: false,
            ..Default::default()
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    // Flip a byte in the final chunk's AEAD tag.
    let mut raw = fs::read(&vault).unwrap();
    let last = raw.len() - 2;
    raw[last] ^= 0xFF;
    fs::write(&vault, raw).unwrap();

    // Pre-existing parent dir must remain, while all newly created nested dirs a/b/c must be removed.
    let existing_parent = dir.path().join("existing_parent");
    fs::create_dir_all(&existing_parent).unwrap();
    let nested_dest = existing_parent.join("lvl_a").join("lvl_b").join("lvl_c");

    let err = decrypt_vault_v5(
        &vault,
        &nested_dest,
        Auth::Password {
            password: b"StageClean!1",
            keyfile_hash: None,
        },
        Arc::new(|_, _| {}),
        cancel,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        StorageError::Crypto(CryptoError::AuthenticationFailed)
    ));
    assert!(
        existing_parent.is_dir(),
        "pre-existing parent directory must not be removed"
    );
    assert!(
        !existing_parent.join("lvl_a").exists(),
        "all newly created intermediate directories (lvl_a/lvl_b/lvl_c) must be cleaned up on decrypt failure"
    );
    assert!(
        fs::read_dir(&existing_parent).unwrap().next().is_none(),
        "no leftover staging or intermediate entries should remain under existing_parent"
    );
}

#[test]
fn faz3_mtime_preservation_and_concurrent_unique_noreplace_decrypt() {
    use std::time::{Duration, UNIX_EPOCH};

    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("dated.txt");
    fs::write(&src, b"preserve-my-timestamp").unwrap();
    let expected_secs: u64 = 1_592_222_400; // 2020-06-15T12:00:00Z
    let target_time = UNIX_EPOCH + Duration::from_secs(expected_secs);
    fs::File::options()
        .write(true)
        .open(&src)
        .unwrap()
        .set_modified(target_time)
        .unwrap();

    let vault = dir.path().join("dated.vault");
    let cancel = Arc::new(AtomicBool::new(false));
    encrypt_sources_v5(
        std::slice::from_ref(&src),
        &vault,
        b"Timestamp!2026",
        &EncryptOptions {
            kdf: KdfParams::fast_test(),
            compressed: false,
            ..Default::default()
        },
        Arc::new(|_, _| {}),
        Arc::clone(&cancel),
        |_| {},
    )
    .unwrap();

    // 1. Concurrent decryptions into the same output directory must never clobber one another
    //    thanks to `rename_unique_noreplace` (#17), and every restored copy preserves `mtime` (#20.9).
    let out_dir = dir.path().join("concurrent_out");
    fs::create_dir_all(&out_dir).unwrap();

    let handles: Vec<_> = (0..4)
        .map(|_| {
            let v = vault.clone();
            let o = out_dir.clone();
            std::thread::spawn(move || {
                decrypt_vault_v5(
                    &v,
                    &o,
                    Auth::Password {
                        password: b"Timestamp!2026",
                        keyfile_hash: None,
                    },
                    Arc::new(|_, _| {}),
                    Arc::new(AtomicBool::new(false)),
                )
                .unwrap()
                .output_path
            })
        })
        .collect();

    let mut paths: Vec<std::path::PathBuf> =
        handles.into_iter().map(|h| h.join().unwrap()).collect();
    paths.sort();
    paths.dedup();
    assert_eq!(
        paths.len(),
        4,
        "4 concurrent decrypts must produce 4 distinct non-clobbering files: {paths:?}"
    );
    for restored in &paths {
        assert_eq!(fs::read(restored).unwrap(), b"preserve-my-timestamp");
        let got_secs = fs::metadata(restored)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert_eq!(
            got_secs,
            expected_secs,
            "restored mtime mismatch on {}",
            restored.display()
        );
    }
}

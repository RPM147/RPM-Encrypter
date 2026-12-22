use rpm_core::{Auth, EncryptOptions, KdfParams};
use rpm_storage::*;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

fn create(dir: &Path, split: bool, rs: bool) -> Vec<PathBuf> {
    let source = dir.join("data");
    fs::write(&source, vec![7; 85000]).unwrap();
    let path = dir.join("test.vault");
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        compressed: false,
        reed_solomon: rs,
        chunk_size: 65536,
        ..Default::default()
    };
    if split {
        encrypt_sources_v5_split(
            &[source],
            &path,
            65536,
            b"pw",
            &opts,
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap()
        .2
    } else {
        encrypt_sources_v5(
            &[source],
            &path,
            b"pw",
            &opts,
            Arc::new(|_, _| {}),
            Arc::default(),
            |_| {},
        )
        .unwrap();
        vec![path]
    }
}

fn auth(password: &[u8]) -> Auth<'_> {
    Auth::Password {
        password,
        keyfile_hash: None,
    }
}
fn add<'a>(path: &'a Path, source: &'a PathBuf) -> VaultUpdateOptions<'a> {
    let mut opts = VaultUpdateOptions::new(path, auth(b"pw"));
    opts.add_sources = std::slice::from_ref(source);
    opts
}
fn rekey(path: &Path) -> Result<(), StorageError> {
    rekey_vault_v5(
        path,
        b"pw",
        b"next",
        None,
        None,
        Some(KdfParams::fast_test()),
        None,
    )
}
fn read_parts(paths: &[PathBuf]) -> Vec<Vec<u8>> {
    paths.iter().map(|p| fs::read(p).unwrap()).collect()
}

#[test]
fn missing_vault_errors_name_the_supplied_path() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.vault");
    let link = dir.path().join("link.vault");
    let check = |path: &Path| {
        let expected = format!(
            "invalid path or archive entry: vault file not found: {}",
            path.display()
        );
        assert_eq!(rekey(path).unwrap_err().to_string(), expected);
        assert_eq!(
            repair_vault_v5(path, None, Arc::default())
                .unwrap_err()
                .to_string(),
            expected
        );
        let Err(err) = update_vault_v5(VaultUpdateOptions::new(path, auth(b"pw"))) else {
            panic!("missing vault updated")
        };
        assert_eq!(err.to_string(), expected);
    };
    check(&missing);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&missing, &link);
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&missing, &link);
    match made {
        Ok(()) => check(&link),
        Err(e)
            if e.kind() == std::io::ErrorKind::PermissionDenied
                || e.raw_os_error() == Some(1314) => {}
        Err(e) => panic!("{e}"),
    }
}

#[test]
fn in_place_busy_rejects_writers_but_allows_reads_and_other_outputs() {
    for split in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let parts = create(dir.path(), split, true);
        let source = dir.path().join("extra");
        fs::write(&source, vec![3; 140000]).unwrap();
        let mut opts = add(parts.last().unwrap(), &source);
        let called = Arc::new(AtomicBool::new(false));
        let seen = called.clone();
        let paths = parts.clone();
        let extra = source.clone();
        let copy = dir.path().join("copy.vault");
        let repaired = dir.path().join("repaired.vault");
        opts.progress = Arc::new(move |done, total| {
            if done >= total || seen.swap(true, Ordering::Relaxed) {
                return;
            }
            let first = &paths[0];
            let before = read_parts(&paths);
            rpm_core::inspect_header_seekable(&mut open_vault_reader(first).unwrap(), auth(b"pw"))
                .unwrap();
            let mut other = add(first, &extra);
            other.output_path = Some(&copy);
            update_vault_v5(other).unwrap();
            repair_vault_v5(first, Some(&repaired), Arc::default()).unwrap();
            let busy = |err: StorageError| {
                assert!(
                    err.to_string()
                        .contains("vault is being modified by another operation"),
                    "{err}"
                )
            };
            busy(rekey(first).unwrap_err());
            busy(repair_vault_v5(first, None, Arc::default()).unwrap_err());
            if paths.len() == 1 {
                busy(repair_vault_v5(first, Some(first), Arc::default()).unwrap_err());
            }
            busy(update_vault_v5(add(first, &extra)).err().unwrap());
            assert_eq!(read_parts(&paths), before);
        });
        update_vault_v5(opts).unwrap();
        assert!(called.load(Ordering::Relaxed));
        repair_vault_v5(&parts[0], None, Arc::default()).unwrap();
        assert!(rekey(&parts[0]).is_err());
        repair_vault_v5(&parts[0], None, Arc::default()).unwrap();
    }
}

#[test]
fn in_place_update_detects_replaced_or_modified_inputs_before_wipe() {
    for split in [false, true] {
        for mutation in ["replace", "append", "touch", "remove"] {
            let dir = tempfile::tempdir().unwrap();
            let parts = create(dir.path(), split, false);
            let target = parts.last().unwrap().clone();
            let source = dir.path().join("extra");
            fs::write(&source, vec![3; 140000]).unwrap();
            let mut opts = add(&parts[0], &source);
            opts.wipe_added_sources = true;
            let dest = target.clone();
            let changed = AtomicBool::new(false);
            let original = read_parts(&parts);
            opts.progress = Arc::new(move |done, total| {
                if done >= total || changed.swap(true, Ordering::Relaxed) {
                    return;
                }
                if mutation == "replace" {
                    let other = dest.with_extension("new");
                    fs::write(&other, b"replacement").unwrap();
                    fs::rename(other, &dest).unwrap();
                } else if mutation == "remove" {
                    fs::remove_file(&dest).unwrap();
                } else if mutation == "touch" {
                    fs::OpenOptions::new()
                        .write(true)
                        .open(&dest)
                        .unwrap()
                        .set_modified(
                            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_650_000_000),
                        )
                        .unwrap();
                } else {
                    fs::OpenOptions::new()
                        .append(true)
                        .open(&dest)
                        .unwrap()
                        .write_all(b"edit")
                        .unwrap();
                }
            });
            let Err(err) = update_vault_v5(opts) else {
                panic!("stale update published")
            };
            assert!(err.to_string().contains("changed"), "{err}");
            assert_eq!(fs::read(&source).unwrap(), vec![3; 140000]);
            let mut expected = original;
            if mutation == "remove" {
                assert!(!target.exists());
                assert_eq!(
                    read_parts(&parts[..parts.len() - 1]),
                    expected[..expected.len() - 1]
                );
                continue;
            }
            if mutation == "replace" {
                *expected.last_mut().unwrap() = b"replacement".to_vec();
            } else if mutation == "append" {
                expected.last_mut().unwrap().extend_from_slice(b"edit");
            }
            assert_eq!(read_parts(&parts), expected);
        }
    }
}

#[test]
fn in_place_preserves_linked_parent_spelling() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("real");
    fs::create_dir(&real).unwrap();
    let parts = create(&real, true, false);
    let parent = dir.path().join("alias");
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_dir(&real, &parent);
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&real, &parent);
    if let Err(err) = made {
        if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(1314) {
            return;
        }
        panic!("{err}");
    }
    let extra = dir.path().join("extra");
    fs::write(&extra, b"new").unwrap();
    let result = update_vault_v5(add(&parent.join("test.vault.002"), &extra)).unwrap();
    assert_eq!(result.output_path, parent.join("test.vault.001"));
    let info =
        rpm_core::inspect_header_seekable(&mut open_vault_reader(&parts[0]).unwrap(), auth(b"pw"))
            .unwrap();
    assert_eq!(info.vault_id, result.vault_id);
}

#[test]
fn in_place_symlink_targets_real_vault_and_reports_primary_path() {
    for split in [false, true] {
        for op in ["rekey", "update", "repair"] {
            let dir = tempfile::tempdir().unwrap();
            let parts = create(dir.path(), split, op == "repair");
            let link = dir.path().join("link.vault");
            let target = parts.last().unwrap().file_name().unwrap();
            #[cfg(windows)]
            let made = std::os::windows::fs::symlink_file(target, &link);
            #[cfg(unix)]
            let made = std::os::unix::fs::symlink(target, &link);
            if let Err(err) = made {
                if err.kind() == std::io::ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(1314)
                {
                    return;
                }
                panic!("{err}");
            }
            match op {
                "rekey" => {
                    rekey(&link).unwrap();
                    rpm_core::unlock_seekable(
                        &mut open_vault_reader(&parts[0]).unwrap(),
                        auth(b"next"),
                    )
                    .unwrap();
                }
                "update" => {
                    let source = dir.path().join("extra");
                    fs::write(&source, b"new").unwrap();
                    let result = update_vault_v5(add(&link, &source)).unwrap();
                    // The resolved path can spell a short folder name in full.
                    assert!(!result.output_path.is_symlink());
                    assert_eq!(
                        fs::canonicalize(&result.output_path).unwrap(),
                        fs::canonicalize(&parts[0]).unwrap()
                    );
                    let unlocked = rpm_core::unlock_seekable(
                        &mut open_vault_reader(&parts[0]).unwrap(),
                        auth(b"pw"),
                    )
                    .unwrap();
                    assert_eq!(unlocked.vault_info().vault_id, result.vault_id);
                }
                _ => {
                    let good = fs::read(&parts[0]).unwrap();
                    let mut bad = good.clone();
                    bad[1000] ^= 1;
                    fs::write(&parts[0], bad).unwrap();
                    repair_vault_v5(&link, None, Arc::default()).unwrap();
                    assert_eq!(fs::read(&parts[0]).unwrap(), good);
                }
            }
            assert_eq!(fs::read_link(&link).unwrap(), Path::new(target));
        }
    }
}

#[cfg(windows)]
fn access(path: &Path) -> String {
    use std::{os::windows::ffi::OsStrExt, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{
                ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
                SDDL_REVISION_1, SE_FILE_OBJECT,
            },
            DACL_SECURITY_INFORMATION,
        },
    };
    let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
    let mut sd = null_mut();
    let mut text = null_mut();
    // Both buffers are allocated by Windows and remain live through conversion.
    unsafe {
        assert_eq!(
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sd
            ),
            0
        );
        assert_ne!(
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                null_mut()
            ),
            0
        );
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let s = String::from_utf16(std::slice::from_raw_parts(text, len)).unwrap();
        LocalFree(text.cast());
        LocalFree(sd);
        // Windows adds this bookkeeping flag when a DACL is copied. It grants nothing, and a
        // protected DACL inherits nothing.
        s.replacen("D:PAI", "D:P", 1)
    }
}

#[cfg(unix)]
fn access(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).unwrap().permissions().mode() & 0o7777
}

#[cfg(windows)]
#[test]
fn rekey_keeps_explicit_and_inherited_aces_together() {
    use std::{
        os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
        ptr::null_mut,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{GetSecurityInfo, SetSecurityInfo, SE_FILE_OBJECT},
            DACL_SECURITY_INFORMATION, UNPROTECTED_DACL_SECURITY_INFORMATION,
        },
        Storage::FileSystem::{FILE_GENERIC_WRITE, WRITE_DAC},
    };
    let dir = tempfile::tempdir().unwrap();
    let bytes = fs::read(&create(dir.path(), false, false)[0]).unwrap();
    let path = &dir.path().join("mixed.vault");
    let private = dir.path().join("private");
    atomic_write_private(&private, |_| Ok(())).unwrap();
    let owner = fs::File::open(private).unwrap();
    // Enable inheritance while retaining the explicit owner ACE.
    let mut file = fs::OpenOptions::new()
        .access_mode(FILE_GENERIC_WRITE | WRITE_DAC)
        .create_new(true)
        .open(path)
        .unwrap();
    file.write_all(&bytes).unwrap();
    let mut descriptor = null_mut();
    let mut acl = null_mut();
    // SAFETY: the file stays open and the descriptor owns the ACL until LocalFree.
    unsafe {
        assert_eq!(
            GetSecurityInfo(
                owner.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut descriptor
            ),
            0
        );
        let status = SetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            acl,
            null_mut(),
        );
        LocalFree(descriptor);
        assert_eq!(status, 0);
    }
    drop(file);
    let before = access(path);
    assert!(!before.starts_with("D:P") && before.contains("(A;;") && before.contains(";ID;"));
    rekey(path).unwrap();
    assert!(access(path) == before);
}

#[test]
fn in_place_preserves_access_on_rekey_repair_and_growing_update() {
    for split in [false, true] {
        for op in ["rekey", "repair", "update"] {
            let dir = tempfile::tempdir().unwrap();
            let parts = create(dir.path(), split, op == "repair");
            let first = &parts[0];
            let bytes = fs::read(first).unwrap();
            atomic_write_private(first, |w| {
                w.write_all(&bytes)?;
                Ok(())
            })
            .unwrap();
            let before: Vec<_> = parts.iter().map(|p| access(p)).collect();
            #[cfg(windows)]
            {
                assert!(before[0].starts_with("D:P"));
                if split {
                    assert!(!before[1].starts_with("D:P"));
                }
            }
            #[cfg(unix)]
            assert_eq!(before[0], 0o600);
            let mut outputs = parts.clone();
            match op {
                "rekey" => rekey(first).unwrap(),
                "repair" => {
                    repair_vault_v5(first, None, Arc::default()).unwrap();
                }
                _ => {
                    let source = dir.path().join("extra");
                    fs::write(&source, vec![3; 140000]).unwrap();
                    let result = update_vault_v5(add(first, &source)).unwrap();
                    if split {
                        outputs = result.split_parts;
                        assert!(outputs.len() > parts.len());
                    }
                }
            }
            for (i, path) in outputs.iter().enumerate() {
                assert!(
                    &access(path) == before.get(i).unwrap_or(&before[0]),
                    "{op}, part {i}: {:?} {:?}",
                    access(path),
                    before.get(i).unwrap_or(&before[0])
                );
            }
        }
    }
}

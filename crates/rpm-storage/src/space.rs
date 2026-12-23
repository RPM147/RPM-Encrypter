//! Compares the free space of the target disk with what an operation will write. The result is
//! only a warning: disks can compress data, and network drives can report wrong numbers.
use crate::config::AppLanguage;
use crate::wiper::long_fs_path;
use std::io;
use std::path::Path;

/// The target disk is probably too small for an operation that is about to write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LowSpace {
    pub needed: u64,
    pub free: u64,
    /// Compression can make the output smaller than `needed`.
    pub up_to: bool,
    /// The vault is replaced only after its complete new copy was written.
    pub in_place: bool,
}

/// Called on the thread of the operation, before the first large write.
pub type OnLowSpace<'a> = Option<&'a dyn Fn(LowSpace)>;

impl LowSpace {
    pub fn message(&self, lang: AppLanguage) -> String {
        let (needed, free) = (format_bytes(self.needed), format_bytes(self.free));
        let tr = lang == AppLanguage::Tr;
        let mut text = match (tr, self.up_to) {
            (true, false) => format!("Diskte yer yetmeyebilir: {needed} gerekiyor, {free} boş."),
            (true, true) => {
                format!("Diskte yer yetmeyebilir: en fazla {needed} gerekebilir, {free} boş.")
            }
            (false, false) => {
                format!("The disk may run out of space: {needed} needed, {free} free.")
            }
            (false, true) => {
                format!("The disk may run out of space: up to {needed} needed, {free} free.")
            }
        };
        if self.in_place {
            text.push_str(if tr {
                " Eski kasa, yeni kopya tamamlanana kadar silinmez."
            } else {
                " The old vault stays until its new copy is complete."
            });
        }
        text
    }
}

/// Human-readable IEC byte size.
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;

    let b = bytes as f64;
    if b < KIB {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else {
        format!("{:.2} GiB", b / GIB)
    }
}

/// Check an operation that copies a whole vault: `rekey`, `repair`, `split` and `join`.
/// `output` is the new file or its folder. `None` stands for the folder of the vault.
pub fn low_space_for_copy(vault: &Path, output: Option<&Path>, in_place: bool) -> Option<LowSpace> {
    let real = in_place
        .then(|| crate::replacement_path(vault).ok())
        .flatten();
    let vault = real.as_deref().unwrap_or(vault);
    let size = match crate::discover_split_parts(vault) {
        Ok(Some(set)) => set.total_len,
        _ => std::fs::metadata(long_fs_path(vault)).ok()?.len(),
    };
    check(output.unwrap_or(vault), size, false, in_place)
}

/// Bytes of a new vault. Archives add a 512-byte header for each file. Encryption adds less.
pub(crate) fn vault_size(
    contents: u64,
    files: u64,
    container: Option<u64>,
    reed_solomon: bool,
) -> u64 {
    let inner = container.unwrap_or(contents.saturating_add(files.saturating_mul(512)));
    if reed_solomon {
        crate::split::rs_wire_size(inner)
    } else {
        inner
    }
}

pub(crate) fn check(target: &Path, needed: u64, up_to: bool, in_place: bool) -> Option<LowSpace> {
    let free = free_space(target)?;
    (needed > free).then_some(LowSpace {
        needed,
        free,
        up_to,
        in_place,
    })
}

#[cfg(test)]
thread_local! {
    /// Free space that the current test pretends to have.
    pub(crate) static FREE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Free bytes for this user on the disk of `path`, which may not exist yet.
fn free_space(path: &Path) -> Option<u64> {
    #[cfg(test)]
    if let Some(free) = FREE.get() {
        return Some(free);
    }
    let folder = path
        .ancestors()
        .map(|p| {
            if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            }
        })
        .find(|p| long_fs_path(p).is_dir())?;
    disk_free(folder).ok().flatten()
}

/// `None` when the disk reports no size at all, as some network and virtual drives do.
#[cfg(windows)]
fn disk_free(folder: &Path) -> io::Result<Option<u64>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    // A network share needs the backslash at the end.
    let mut name: Vec<u16> = long_fs_path(folder).as_os_str().encode_wide().collect();
    if !matches!(name.last(), Some(c) if *c == u16::from(b'\\') || *c == u16::from(b'/')) {
        name.push(b'\\'.into());
    }
    name.push(0);
    let (mut free, mut total) = (0, 0);
    // SAFETY: the name ends with a zero and both results outlive the call.
    let ok =
        unsafe { GetDiskFreeSpaceExW(name.as_ptr(), &mut free, &mut total, std::ptr::null_mut()) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((total > 0).then_some(free))
}

#[cfg(unix)]
#[allow(clippy::unnecessary_cast)] // The field types differ between systems.
fn disk_free(folder: &Path) -> io::Result<Option<u64>> {
    use std::os::unix::ffi::OsStrExt;
    let name = std::ffi::CString::new(folder.as_os_str().as_bytes())?;
    // SAFETY: all-zero bytes are a valid `statvfs`.
    let mut info: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: the name ends with a zero and the result outlives the call.
    if unsafe { libc::statvfs(name.as_ptr(), &mut info) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let block = info.f_frsize as u64;
    Ok((info.f_blocks > 0).then(|| (info.f_bavail as u64).saturating_mul(block)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EncryptRunOptions, PathFilterConfig, VaultUpdateOptions};
    use rpm_core::{Auth, EncryptOptions, KdfParams};
    use std::cell::RefCell;
    use std::fs;
    use std::sync::Arc;

    const PASSWORD: Auth<'static> = Auth::Password {
        password: b"pw",
        keyfile_hash: None,
    };

    #[test]
    fn real_disk_reports_space_for_existing_and_new_folders() {
        let dir = tempfile::tempdir().unwrap();
        let free = free_space(dir.path()).unwrap();
        assert!(free > 0);
        assert!(free_space(&dir.path().join("new/deep/a.vault")).is_some());
        assert!(free_space(Path::new("a.vault")).is_some());
        assert_eq!(check(dir.path(), 1, false, false), None);
        assert!(check(dir.path(), u64::MAX, false, false).is_some());
    }

    #[test]
    fn messages_name_both_sizes_in_both_languages() {
        let low = LowSpace {
            needed: 3 << 30,
            free: 5 << 20,
            up_to: true,
            in_place: true,
        };
        for (lang, words) in [
            (AppLanguage::Tr, ["en fazla", "Eski kasa"]),
            (AppLanguage::En, ["up to", "old vault"]),
        ] {
            let text = low.message(lang);
            assert!(
                text.contains("3.00 GiB") && text.contains("5.0 MiB"),
                "{text}"
            );
            assert!(words.iter().all(|w| text.contains(w)), "{text}");
            let sure = LowSpace {
                up_to: false,
                in_place: false,
                ..low
            };
            let text = sure.message(lang);
            assert!(words.iter().all(|w| !text.contains(w)), "{text}");
        }
    }

    #[test]
    fn every_operation_warns_only_when_the_disk_is_too_small() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("src");
        fs::create_dir(&src).unwrap();
        fs::write(src.join("a.bin"), vec![1; 60_000]).unwrap();
        fs::write(src.join("b.bin"), vec![2; 10_000]).unwrap();
        let add = dir.path().join("add.bin");
        fs::write(&add, vec![3; 5_000]).unwrap();
        let vault = dir.path().join("v.vault");
        let seen = RefCell::new(Vec::new());
        let note = |low: LowSpace| seen.borrow_mut().push(low);
        let filter = PathFilterConfig::none();
        let contents = 70_000 + 2 * 512;

        let encrypt = |free, compressed, container, reed_solomon| {
            FREE.set(Some(free));
            let _ = fs::remove_file(&vault);
            crate::encrypt_sources_v5_with_filter(
                std::slice::from_ref(&src),
                &vault,
                b"pw",
                &EncryptOptions {
                    kdf: KdfParams::fast_test(),
                    compressed,
                    container_size_bytes: container,
                    reed_solomon,
                    ..Default::default()
                },
                &EncryptRunOptions {
                    filter: &filter,
                    split_part_bytes: None,
                    threads: 1,
                    capture_wipe_plan: false,
                    allow_custom_stealth_kdf: false,
                    on_low_space: Some(&note),
                },
                Arc::new(|_, _| {}),
                Arc::default(),
                |_| {},
            )
            .unwrap();
            seen.take()
        };
        assert_eq!(encrypt(contents, false, None, false), []);
        let low = |needed, up_to| LowSpace {
            needed,
            free: needed - 1,
            up_to,
            in_place: false,
        };
        let container = 10 << 20;
        for (compressed, size, rs) in [
            (true, None, false),
            (false, None, true),
            (true, Some(container), false),
            (false, None, false),
        ] {
            let needed = vault_size(70_000, 2, size, rs);
            let warned = encrypt(needed - 1, compressed, size, rs);
            assert_eq!(warned, [low(needed, compressed && size.is_none())]);
            // The estimate is never above the real size of an uncompressed vault.
            assert!(compressed && size.is_none() || needed <= fs::metadata(&vault).unwrap().len());
        }

        let decrypt = |free, only: Option<&[String]>| {
            FREE.set(Some(free));
            let out = tempfile::tempdir().unwrap();
            crate::decrypt_vault_v5_with_options(
                &vault,
                out.path(),
                PASSWORD,
                only,
                &rpm_core::STEALTH_KDF_PARAMS,
                1,
                false,
                Some(&note),
                Arc::new(|_, _| {}),
                Arc::default(),
            )
            .unwrap();
            seen.take()
        };
        assert_eq!(decrypt(70_000, None), []);
        assert_eq!(decrypt(69_999, None), [low(70_000, false)]);
        let only = ["src/b.bin".to_owned()];
        assert_eq!(decrypt(10_000, Some(&only)), []);
        assert_eq!(decrypt(9_999, Some(&only)), [low(10_000, false)]);

        let size = fs::metadata(&vault).unwrap().len();
        FREE.set(Some(size));
        assert_eq!(low_space_for_copy(&vault, None, true), None);
        FREE.set(Some(size - 1));
        let warned = low_space_for_copy(&vault, None, true).unwrap();
        assert_eq!((warned.needed, warned.in_place), (size, true));
        assert_eq!(low_space_for_copy(&dir.path().join("no"), None, true), None);

        let mut update = VaultUpdateOptions::new(&vault, PASSWORD);
        let additions = [add];
        update.add_sources = &additions;
        update.on_low_space = Some(&note);
        FREE.set(Some(0));
        crate::update_vault_v5(update).unwrap();
        let warned = seen.take();
        assert_eq!(warned.len(), 1);
        assert_eq!(warned[0].needed, 75_000 + 3 * 512);
        assert!(warned[0].in_place && !warned[0].up_to);
        FREE.set(None);
    }
}

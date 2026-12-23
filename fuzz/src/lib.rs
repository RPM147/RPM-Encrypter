//! Bodies of the fuzz targets. Each one panics when a rule is broken.
use rpm_core::{rs::RsSeekableReader, *};
use rpm_storage::{packager::unpack_vault_stream_with_limits, *};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Cursor, Read, Write},
    path::Path,
};

pub struct Target {
    pub name: &'static str,
    pub run: fn(&[u8]),
    pub seeds: fn() -> Vec<Vec<u8>>,
}

pub const TARGETS: [Target; 5] = [
    Target {
        name: "vault_container",
        run: vault_container,
        seeds: vault_seeds,
    },
    Target {
        name: "archive",
        run: archive,
        seeds: archive_seeds,
    },
    Target {
        name: "split_journal",
        run: split_journal,
        seeds: journal_seeds,
    },
    Target {
        name: "metadata",
        run: metadata,
        seeds: metadata_seeds,
    },
    Target {
        name: "text_inputs",
        run: text_inputs,
        seeds: text_seeds,
    },
];

/// Headers, Stealth, Reed-Solomon and chunk framing. The recovery key skips Argon2.
pub fn vault_container(data: &[u8]) {
    let _ = header::read_header_and_meta(&mut Cursor::new(data));
    let mut file = Cursor::new(data);
    let _ = probe_rs_header(&mut file);
    let _ = check_integrity_reader(&mut file);
    if let Ok(mut reader) = RsSeekableReader::new(&mut file) {
        let _ = io::copy(&mut (&mut reader).take(1 << 20), &mut io::sink());
    }
    let mut repaired = Vec::new();
    if repair_vault_stream(&mut file, &mut repaired, None).is_ok() {
        // A repaired vault is clean.
        let again = repair_vault_stream(&mut Cursor::new(&repaired), &mut io::sink(), None);
        assert_eq!(again.unwrap().repaired_bytes, 0);
    }
    let key = SecretKey::new([42; 32]);
    if let Ok(unlocked) = unlock_seekable(&mut file, Auth::RecoveryKey(&key)) {
        let _ = decrypt_unlocked_stream(&mut file, &mut io::sink(), &unlocked, |_| {}, None);
    }
}

fn vault_seeds() -> Vec<Vec<u8>> {
    let dir =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../crates/rpm-core/tests/fixtures/v4_4_0");
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "vault"))
        .collect();
    paths.sort();
    paths.iter().map(|p| fs::read(p).unwrap()).collect()
}

/// Every file below `dir` with its content.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(snapshot(&path));
        } else {
            let name = path.to_string_lossy().into_owned();
            files.insert(name, fs::read(&path).unwrap());
        }
    }
    files
}

/// Decrypted archives. The fuzzer cannot get past AES-GCM, so it starts behind it.
/// The first byte chooses tar, gzip made from the tar, or unchanged gzip data.
pub fn archive(data: &[u8]) {
    let Some((mode, data)) = data.split_first() else {
        return;
    };
    let mut data = data.to_vec();
    if mode % 3 != 2 {
        fix_tar_checksums(&mut data);
    }
    if mode % 3 == 1 {
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gzip.write_all(&data).unwrap();
        data = gzip.finish().unwrap();
    }
    let limits = UnpackLimits {
        max_total_bytes: 1 << 20,
        max_file_count: 64,
        max_path_depth: 16,
    };
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("parent").join("out");
    fs::create_dir_all(&out).unwrap();
    fs::write(root.path().join("sentinel"), "untouched").unwrap();
    fs::write(root.path().join("parent/sentinel"), "untouched").unwrap();
    let result =
        unpack_vault_stream_with_limits(data.as_slice(), &out, mode % 3 != 0, limits, None);
    let inside = snapshot(&out);
    assert!(inside.len() <= 64);
    assert!(inside.values().map(Vec::len).sum::<usize>() <= 1 << 20);
    if let Ok(bytes) = result {
        assert!(bytes <= 1 << 20);
    }
    fs::remove_dir_all(&out).unwrap();
    let outside = snapshot(root.path());
    assert_eq!(outside.len(), 2, "written outside: {:?}", outside.keys());
    assert!(outside.values().all(|d| d == b"untouched"));
}

/// Otherwise almost every changed header would be refused for its checksum.
fn fix_tar_checksums(data: &mut [u8]) {
    let mut at = 0;
    while let Some(block) = data.get_mut(at..at + 512) {
        if block.iter().all(|b| *b == 0) {
            return;
        }
        let mut header = tar::Header::new_old();
        header.as_mut_bytes().copy_from_slice(block);
        header.set_cksum();
        block.copy_from_slice(header.as_bytes());
        let size = header.entry_size().unwrap_or(0).min(1 << 30) as usize;
        at += 512 + size.div_ceil(512) * 512;
    }
}

fn archive_seeds() -> Vec<Vec<u8>> {
    let mut plain = tar::Builder::new(Vec::new());
    let mut add = |name: &str, kind: tar::EntryType, data: &[u8]| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_mode(0o600);
        header.set_size(data.len() as u64);
        header.set_mtime(1 << 34);
        if matches!(kind, tar::EntryType::Symlink | tar::EntryType::Link) {
            header.set_link_name("../outside").unwrap();
        }
        plain.append_data(&mut header, name, data).unwrap();
    };
    add("dir/", tar::EntryType::Directory, b"");
    add("dir/a.txt", tar::EntryType::Regular, b"hello");
    add(&"long/".repeat(30), tar::EntryType::Directory, b"");
    let files = plain.get_ref().len();
    let mut link = |kind| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(0);
        header.set_link_name("../outside").unwrap();
        plain.append_data(&mut header, "link", io::empty()).unwrap();
    };
    link(tar::EntryType::Symlink);
    link(tar::EntryType::Link);
    let tar = plain.into_inner().unwrap();
    let mut slip = tar::Header::new_gnu();
    slip.set_size(1);
    slip.as_mut_bytes()[..10].copy_from_slice(b"../escaped");
    slip.set_cksum();
    let slip = [slip.as_bytes().as_slice(), &[b'x'; 512], &[0; 1024]].concat();
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    gzip.write_all(&tar).unwrap();
    vec![
        [&[0], tar.as_slice()].concat(),
        [&[1], tar.as_slice()].concat(),
        [&[0], &tar[..files], &[0; 1024]].concat(),
        [&[0], slip.as_slice()].concat(),
        [&[2], gzip.finish().unwrap().as_slice()].concat(),
    ]
}

const JOURNAL: &str = ".rpm_split_journal_0123456789ab.json";

fn backup(n: usize) -> String {
    format!("s.vault.{n:03}.rpm_bak_0123456789ab.{n:03}.part")
}

/// Recovery of an interrupted replacement from an untrusted journal. The first byte chooses
/// which parts exist, the second whether the recorded file identities are correct.
pub fn split_journal(data: &[u8]) {
    let [layout, identities, journal @ ..] = data else {
        return;
    };
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("vaults");
    fs::create_dir(&dir).unwrap();
    let others = ["notes.txt", "other.vault.001", "s.vault", "s.vault.001.txt"];
    for name in others {
        fs::write(dir.join(name), "keep").unwrap();
    }
    fs::write(root.path().join("s.vault.001"), "keep").unwrap();
    for n in 1..=3 {
        if layout & (1 << n) != 0 {
            fs::write(dir.join(format!("s.vault.{n:03}")), "new").unwrap();
        }
        if layout & (8 << n) != 0 {
            fs::write(dir.join(backup(n)), "old").unwrap();
        }
    }
    let mut journal = journal.to_vec();
    if identities & 1 != 0 {
        if let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&journal) {
            record_identities(&dir, &mut value);
            journal = serde_json::to_vec(&value).unwrap();
        }
    }
    fs::write(dir.join(JOURNAL), journal).unwrap();

    let restored = recover_split_volume(&dir.join(JOURNAL));

    let mut files = snapshot(root.path());
    for name in others {
        let path = dir.join(name).to_string_lossy().into_owned();
        assert_eq!(files.remove(&path).as_deref(), Some(&b"keep"[..]), "{name}");
    }
    let outside = root.path().join("s.vault.001");
    let outside = files.remove(&*outside.to_string_lossy());
    assert_eq!(outside.as_deref(), Some(&b"keep"[..]));
    files.remove(&*dir.join(JOURNAL).to_string_lossy());
    // A new version is removed only if it was not complete.
    if restored.as_ref().is_ok_and(|done| done.kept_new) {
        let new = files.values().filter(|d| *d == b"new").count();
        assert_eq!(new, (layout >> 1 & 7).count_ones() as usize);
    }
    // Backups are restored or stay. They are never deleted.
    let old = files.values().filter(|d| *d == b"old").count();
    assert_eq!(old, (layout >> 4 & 7).count_ones() as usize);
    if restored.is_ok() {
        assert!(!dir.join(JOURNAL).exists());
    }
}

/// Replace `ids` and `originals` with the real identities of the named files.
#[cfg(unix)]
fn record_identities(dir: &Path, journal: &mut serde_json::Value) {
    use std::os::unix::fs::MetadataExt;
    let id = |name: Option<&serde_json::Value>| {
        let name = name.and_then(|n| n.as_str()).unwrap_or("");
        fs::metadata(dir.join(name)).map_or([0; 3], |m| [m.dev(), m.ino(), 0])
    };
    let list = |v: &serde_json::Value| v.as_array().cloned().unwrap_or_default();
    let ids: Vec<_> = list(&journal["promoted_targets"])
        .iter()
        .map(|n| id(Some(n)))
        .collect();
    let originals: Vec<_> = list(&journal["pairs"])
        .iter()
        .map(|pair| match id(pair.get(1)) {
            [0, 0, 0] => id(pair.get(0)),
            found => found,
        })
        .collect();
    if let Some(object) = journal.as_object_mut() {
        object.insert("ids".into(), serde_json::json!(ids));
        object.insert("originals".into(), serde_json::json!(originals));
    }
}

#[cfg(not(unix))]
fn record_identities(_dir: &Path, _journal: &mut serde_json::Value) {}

fn journal_seeds() -> Vec<Vec<u8>> {
    let part = |n: usize| format!("s.vault.{n:03}");
    let journal = |old: usize, new: usize, ids: bool| {
        let pairs: Vec<_> = (1..=old).map(|n| (part(n), backup(n))).collect();
        let targets: Vec<_> = (1..=new).map(part).collect();
        let mut value = serde_json::json!({ "pairs": pairs, "promoted_targets": targets });
        if ids {
            value["ids"] = serde_json::json!(vec![[1, 2, 3]; new]);
            value["originals"] = serde_json::json!(vec![[1, 2, 3]; old]);
        }
        serde_json::to_vec(&value).unwrap()
    };
    let seed = |layout: u8, ids: u8, journal: Vec<u8>| [vec![layout, ids], journal].concat();
    vec![
        // All moved aside, two of three new parts in place.
        seed(0b0111_0110, 0, journal(3, 3, false)),
        seed(0b0111_0110, 1, journal(3, 3, true)),
        // Only the first part was moved aside.
        seed(0b0001_1100, 1, journal(3, 2, true)),
        // Interrupted creation of a new vault.
        seed(0b0000_0110, 1, journal(0, 3, true)),
        seed(0b0111_1110, 0, journal(1, 1, true)),
        // Complete new versions: replaced and newly created.
        seed(0b0111_1110, 1, journal(3, 3, true)),
        seed(0b0000_1110, 1, journal(0, 3, true)),
    ]
}

/// Listings of two vaults, separated by a zero byte.
pub fn metadata(data: &[u8]) {
    let parse = |d: &[u8]| serde_json::from_slice::<VaultMetadata>(d).ok();
    let mut halves = data.splitn(2, |b| *b == 0);
    let Some(a) = halves.next().and_then(parse) else {
        return;
    };
    let b = halves.next().and_then(parse).unwrap_or_else(|| a.clone());
    if let (Ok(there), Ok(back)) = (diff_metadata(&a, &b), diff_metadata(&b, &a)) {
        assert_eq!(there.added, back.removed);
        assert_eq!(there.removed, back.added);
        assert_eq!(there.changed.len(), back.changed.len());
        assert_eq!(there.unchanged, back.unchanged);
    }
    for file in a.files.iter().chain(&b.files) {
        if let Ok(path) = validate_entry_path(&file.path) {
            assert!(path
                .components()
                .all(|c| matches!(c, std::path::Component::Normal(_))));
        }
    }
}

fn metadata_seeds() -> Vec<Vec<u8>> {
    let listing = |names: &[(&str, u64)]| {
        let files = names
            .iter()
            .map(|(path, size)| FileManifestEntry {
                path: (*path).into(),
                size: *size,
                modified_unix: 1_700_000_000,
            })
            .collect::<Vec<_>>();
        serde_json::to_vec(&VaultMetadata {
            filename: "s".into(),
            source_type: "directory".into(),
            original_size: 3,
            file_count: files.len() as u64,
            created_at: "2026-01-01T00:00:00Z".into(),
            compressed: true,
            files,
        })
        .unwrap()
    };
    let a = listing(&[("s/a.txt", 1), ("s/b/ç.txt", 2)]);
    let b = listing(&[("s/a.txt", 9), ("../c", u64::MAX)]);
    vec![a.clone(), [a.as_slice(), &[0], &b].concat()]
}

/// Text typed or pasted by the user and small files read at startup. The first byte chooses.
pub fn text_inputs(data: &[u8]) {
    let Some((kind, data)) = data.split_first() else {
        return;
    };
    if kind % 6 == 0 {
        return config(data);
    }
    let text = String::from_utf8_lossy(data);
    let (first, rest) = text.split_once('\n').unwrap_or((&text, ""));
    match kind % 6 {
        1 => {
            let patterns: Vec<_> = rest.lines().map(String::from).collect();
            if let Ok(selector) = ArchiveSelector::patterns(&patterns) {
                selector.matches(first);
            }
            // A listed name is never a pattern.
            if let Ok(literal) = ArchiveSelector::literal_paths(&[first.to_owned()]) {
                assert!(literal.matches(first));
            }
        }
        2 => {
            let root = tempfile::tempdir().unwrap();
            fs::write(root.path().join(".rpmignore"), rest).unwrap();
            let config = PathFilterConfig {
                exclude_patterns: rest.lines().take(8).map(String::from).collect(),
                ..Default::default()
            };
            if let Ok(mut filter) = PathFilterBuilder::new(&config) {
                let _ = filter.load_directory(root.path(), root.path());
                filter.excludes(root.path(), &root.path().join(first), rest.len() % 2 == 0);
                filter.freeze().unused_excludes();
            }
        }
        3 => {
            if let Ok(key) = mnemonic_to_entropy(&text) {
                let words = entropy_to_mnemonic(&key).unwrap();
                assert!(mnemonic_to_entropy(&words).is_ok());
            }
            for line in text.lines() {
                if let Ok(share) = decode_recovery_share(line) {
                    assert!(decode_recovery_share(&encode_recovery_share(&share)).is_ok());
                }
            }
            let _ = parse_recovery_secret(&text);
        }
        4 => {
            let _ = is_vault_or_split_filename(Path::new(first));
            if let Some((base, n)) = parse_split_part_path(Path::new(first)) {
                assert!((1..=99_999).contains(&n));
                let path = split_part_path(&base, n);
                assert_eq!(parse_split_part_path(&path), Some((base, n)));
            }
        }
        _ => {
            let args: Vec<_> = text.lines().map(String::from).collect();
            let _ = parse_gui_launch_args(&args);
        }
    }
}

fn config(data: &[u8]) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    fs::write(&path, data).unwrap();
    let config = load_config_from(&path);
    config.kdf_params().validate_for_encrypt().unwrap();
    save_config_to(&path, &config).unwrap();
    let again = load_config_with_status(&path);
    assert!(again.corrupt_backup.is_none() && again.unreadable.is_none());
    assert_eq!(
        serde_json::to_value(&again.config).unwrap(),
        serde_json::to_value(&config).unwrap()
    );
}

fn text_seeds() -> Vec<Vec<u8>> {
    let key = SecretKey::new([42; 32]);
    let shares = split_recovery_entropy(&key, 2, 3).unwrap();
    let shares: Vec<_> = shares.iter().map(encode_recovery_share).collect();
    let shares = format!("{}\n{}", *shares[0], *shares[2]);
    let words = entropy_to_mnemonic(&key).unwrap();
    let seed = |kind: u8, text: &str| [&[kind], text.as_bytes()].concat();
    vec![
        seed(0, &serde_json::to_string(&AppConfig::default()).unwrap()),
        seed(1, "docs/a/b.pdf\n*.pdf\n/docs/**/b?[a-c]\ndir/"),
        seed(
            2,
            "build/x.o\n# note\nbuild/\n!build/x.o\n**/a*b*c\n\\#x\\ ",
        ),
        seed(3, &words),
        seed(3, &shares),
        seed(4, "C:\\x\\s.vault.001"),
        seed(4, "s.vault.20241231"),
        seed(5, "--encrypt\n/tmp/a b\nx.vault"),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// xorshift, so that the changes are the same in every run.
    fn random(state: &mut u64) -> usize {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state as usize
    }

    #[test]
    fn seeds_and_small_changes_keep_every_rule() {
        for target in TARGETS {
            let mut state = 0x9e37_79b9_7f4a_7c15;
            for seed in (target.seeds)() {
                (target.run)(&seed);
                for _ in 0..150 {
                    let mut data = seed.clone();
                    for _ in 0..1 + random(&mut state) % 3 {
                        let at = random(&mut state) % data.len();
                        match random(&mut state) % 4 {
                            0 => data.truncate(at.max(1)),
                            1 => data.insert(at, random(&mut state) as u8),
                            _ => data[at] = random(&mut state) as u8,
                        }
                    }
                    (target.run)(&data);
                }
            }
            println!("{} ok", target.name);
        }
    }

    #[test]
    fn valid_journals_reach_the_restoring_code() {
        let dir = tempfile::tempdir().unwrap();
        let journal = &journal_seeds()[0][2..];
        for n in 1..=3 {
            fs::write(dir.path().join(backup(n)), "old").unwrap();
        }
        fs::write(dir.path().join("s.vault.001"), "new").unwrap();
        fs::write(dir.path().join(JOURNAL), journal).unwrap();
        let done = recover_split_volume(&dir.path().join(JOURNAL)).unwrap();
        assert_eq!((done.restored, done.kept_new), (3, false));
        assert_eq!(done.vault, Some(dir.path().join("s.vault.001")));
    }
}

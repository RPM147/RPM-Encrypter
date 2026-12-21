#![forbid(unsafe_code)]
//! Generate random binary keyfiles with private, atomic publication.
use crate::{atomic_write_private, atomic_write_private_new, StorageError};
use rand::{rngs::OsRng, RngCore};
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MIN_KEYFILE_BYTES: usize = 32;
pub const DEFAULT_KEYFILE_BYTES: usize = 4096;
pub const MAX_KEYFILE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedKeyfile {
    pub path: PathBuf,
    pub bytes_written: usize,
}

pub fn generate_keyfile(
    path: &Path,
    byte_len: usize,
    force: bool,
) -> Result<GeneratedKeyfile, StorageError> {
    if !(MIN_KEYFILE_BYTES..=MAX_KEYFILE_BYTES).contains(&byte_len) {
        return Err(StorageError::LimitExceeded(format!(
            "keyfile size must be {MIN_KEYFILE_BYTES}..={MAX_KEYFILE_BYTES} bytes"
        )));
    }
    if path.as_os_str().is_empty() || path.file_name().is_none() || path.is_dir() {
        return Err(StorageError::InvalidPath(
            "keyfile requires a file path".into(),
        ));
    }
    let mut bytes = Zeroizing::new(vec![0; byte_len]);
    OsRng.fill_bytes(&mut bytes);
    let write = |writer: &mut std::io::BufWriter<std::fs::File>| {
        // The atomic writer is fresh. Avoid a second unprotected copy in its buffer.
        writer.get_mut().write_all(&bytes)?;
        Ok(())
    };
    if force {
        atomic_write_private(path, write)?;
    } else {
        atomic_write_private_new(path, write)?;
    }
    Ok(GeneratedKeyfile {
        path: path.to_owned(),
        bytes_written: byte_len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keyfile_without_filename_does_not_create_parent() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nonexistent");
        for force in [false, true] {
            assert!(matches!(
                generate_keyfile(&missing.join(".."), 32, force),
                Err(StorageError::InvalidPath(_))
            ));
            assert!(!missing.exists());
        }
    }

    #[test]
    fn keyfile_bounds_and_exclusive_creation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.key");
        for size in [0, 31, MAX_KEYFILE_BYTES + 1] {
            assert!(generate_keyfile(&path, size, true).is_err());
        }
        assert!(generate_keyfile(dir.path(), 32, true).is_err());
        assert!(generate_keyfile(Path::new(""), 32, false).is_err());
        let result = generate_keyfile(&path, 32, false).unwrap();
        assert_eq!(result.bytes_written, 32);
        assert_eq!(result.path, path);
        let first = std::fs::read(&path).unwrap();
        assert_eq!(first.len(), 32);
        assert!(generate_keyfile(&path, 32, false).is_err());
        assert_eq!(first, std::fs::read(&path).unwrap());
        generate_keyfile(&path, MAX_KEYFILE_BYTES, true).unwrap();
        let second = std::fs::read(&path).unwrap();
        assert_eq!(second.len(), MAX_KEYFILE_BYTES);
        assert_ne!(first, &second[..32]);
    }
}

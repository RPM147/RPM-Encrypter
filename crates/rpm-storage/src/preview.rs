use rpm_core::{
    decrypt_unlocked_stream_with_threads, unlock_seekable_with_options, Auth, CryptoError,
};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use zeroize::Zeroizing;

use crate::packager::{sanitize_archive_path, visit_tar_entries};
use crate::split::open_vault_reader;
use crate::{pipe::bounded_pipe, StorageError, UnpackLimits};

pub const DEFAULT_PREVIEW_MAX_BYTES: usize = 16 * 1024 * 1024;

pub const MAX_CAT_BYTES: usize = 256 * 1024 * 1024;
const ENTRY_CHUNK: usize = 1024 * 1024;

/// Only constructed for callers after final authentication. The outer Vec
/// may move handles, but no plaintext allocation is ever resized.
pub struct VerifiedEntryStream {
    chunks: Vec<Zeroizing<Vec<u8>>>,
    total_len: usize,
}
impl VerifiedEntryStream {
    pub fn as_chunks(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.chunks.iter().map(|v| v.as_slice())
    }
    pub fn write_all_to(&self, w: &mut impl Write) -> io::Result<()> {
        for chunk in self.as_chunks() {
            w.write_all(chunk)?;
        }
        Ok(())
    }
    pub fn into_contiguous(mut self) -> Zeroizing<Vec<u8>> {
        if self.chunks.len() == 1 {
            return self.chunks.pop().unwrap();
        }
        let mut out = Zeroizing::new(vec![0; self.total_len]);
        for (dst, src) in out.chunks_mut(ENTRY_CHUNK).zip(self.chunks) {
            dst.copy_from_slice(&src);
        }
        out
    }
}

fn relative_path(raw: &str, depth: usize) -> Result<PathBuf, StorageError> {
    let owned;
    let normalized = if raw.contains('\\') {
        owned = raw.replace('\\', "/");
        owned.as_str()
    } else {
        raw
    };
    if normalized.as_bytes().get(1) == Some(&b':') {
        return Err(StorageError::InvalidPath(
            "drive-qualified archive path".into(),
        ));
    }
    sanitize_archive_path(Path::new(normalized), depth)
}

/// Validate a user-supplied RAM extraction target before requesting credentials.
pub fn validate_entry_path(raw: &str) -> Result<PathBuf, StorageError> {
    relative_path(
        &crate::packager::normalize_archive_selector(raw),
        UnpackLimits::default().max_path_depth,
    )
}

fn read_member(
    reader: impl Read,
    target: &Path,
    limits: UnpackLimits,
    max: usize,
    cancel: &AtomicBool,
    mut on_bytes: impl FnMut(u64),
) -> Result<VerifiedEntryStream, StorageError> {
    let mut found = None;
    visit_tar_entries(reader, limits, Some(cancel), |rel, entry| {
        let raw = rel
            .to_str()
            .ok_or_else(|| StorageError::InvalidPath("non-UTF-8 archive path".into()))?;
        if relative_path(raw, limits.max_path_depth)? == target {
            if !entry.header().entry_type().is_file() || found.is_some() {
                return Err(StorageError::InvalidPath(
                    "expected one regular file".into(),
                ));
            }
            if entry.size() > max as u64 {
                return Err(StorageError::LimitExceeded(
                    "preview byte limit exceeded".into(),
                ));
            }
            let total_len = entry.size() as usize;
            let mut chunks = Vec::new();
            let mut filled = 0usize;
            while filled < total_len {
                if cancel.load(Ordering::Relaxed) {
                    return Err(StorageError::Cancelled);
                }
                let mut chunk = Zeroizing::new(vec![0; ENTRY_CHUNK.min(total_len - filled)]);
                for block in chunk.chunks_mut(64 * 1024) {
                    if cancel.load(Ordering::Relaxed) {
                        return Err(StorageError::Cancelled);
                    }
                    entry.read_exact(block)?;
                    filled += block.len();
                    on_bytes(block.len() as u64);
                }
                chunks.push(chunk);
            }
            if cancel.load(Ordering::Relaxed) {
                return Err(StorageError::Cancelled);
            }
            found = Some(VerifiedEntryStream { chunks, total_len });
        } else if entry.header().entry_type().is_file() && entry.size() > 0 {
            on_bytes(entry.size());
        }
        Ok(())
    })?;
    found.ok_or_else(|| StorageError::InvalidPath("preview file not found".into()))
}

/// Read one file in RAM, returning its bytes only after compartment authentication completes.
pub fn extract_entry_to_memory_v5(
    vault_path: &Path,
    auth: Auth<'_>,
    target_path: &str,
    max_bytes: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    extract_entry_to_memory_v5_with_stealth_kdf(
        vault_path,
        auth,
        target_path,
        max_bytes,
        &rpm_core::STEALTH_KDF_PARAMS,
        progress,
        cancel,
    )
}

pub fn extract_entry_to_memory_v5_with_stealth_kdf(
    vault_path: &Path,
    auth: Auth<'_>,
    target_path: &str,
    max_bytes: usize,
    stealth_kdf: &rpm_core::KdfParams,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    extract_entry_to_memory_v5_with_stealth_kdf_and_threads(
        vault_path,
        auth,
        target_path,
        max_bytes,
        stealth_kdf,
        0,
        progress,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn extract_entry_to_memory_v5_with_stealth_kdf_and_threads(
    vault_path: &Path,
    auth: Auth<'_>,
    target_path: &str,
    max_bytes: usize,
    stealth_kdf: &rpm_core::KdfParams,
    threads: usize,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    extract_entry_to_memory_v5_with_options(
        vault_path,
        auth,
        target_path,
        max_bytes,
        stealth_kdf,
        threads,
        false,
        progress,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn extract_entry_to_memory_v5_with_options<'a>(
    vault_path: &Path,
    auth: Auth<'_>,
    target_path: &str,
    max_bytes: usize,
    stealth_kdf: &rpm_core::KdfParams,
    threads: usize,
    allow_expensive_kdf: impl Into<rpm_core::header::KdfPolicy<'a>>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<Zeroizing<Vec<u8>>, StorageError> {
    extract_entry_chunks_to_memory_v5_with_options(
        vault_path,
        auth,
        target_path,
        max_bytes,
        stealth_kdf,
        threads,
        allow_expensive_kdf,
        progress,
        cancel,
    )
    .map(VerifiedEntryStream::into_contiguous)
}

#[allow(clippy::too_many_arguments)]
pub fn extract_entry_chunks_to_memory_v5_with_options<'a>(
    vault_path: &Path,
    auth: Auth<'_>,
    target_path: &str,
    max_bytes: usize,
    stealth_kdf: &rpm_core::KdfParams,
    threads: usize,
    allow_expensive_kdf: impl Into<rpm_core::header::KdfPolicy<'a>>,
    progress: Arc<dyn Fn(u64, u64) + Send + Sync>,
    cancel: Arc<AtomicBool>,
) -> Result<VerifiedEntryStream, StorageError> {
    let target = validate_entry_path(target_path)?;
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    let mut vault = open_vault_reader(vault_path)?;
    let unlocked = unlock_seekable_with_options(
        &mut vault,
        auth,
        stealth_kdf,
        threads,
        allow_expensive_kdf,
        Some(&cancel),
    )?;
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    let compressed = unlocked.is_compressed();
    let total = unlocked.metadata().original_size;
    let limits = UnpackLimits::for_contents(total);
    let (mut writer, mut reader) = bounded_pipe(8);
    let stop = Arc::clone(&cancel);
    let progress_worker = Arc::clone(&progress);
    let worker = std::thread::spawn(move || {
        let mut done = 0u64;
        let bytes = crate::packager::with_tar_reader(
            &mut reader,
            compressed,
            limits,
            Some(&stop),
            |tar| {
                read_member(tar, &target, limits, max_bytes, &stop, |delta| {
                    done = done.saturating_add(delta);
                    if total > 0 {
                        progress_worker(done.min(total.saturating_sub(1)), total);
                    }
                })
            },
        )?;
        // A tar end marker can precede the final authenticated frame.
        let mut scratch = Zeroizing::new(vec![0u8; 64 * 1024]);
        loop {
            if stop.load(Ordering::Relaxed) {
                return Err(StorageError::Cancelled);
            }
            if reader.read(&mut scratch)? == 0 {
                break;
            }
        }
        Ok(bytes)
    });
    let verified = decrypt_unlocked_stream_with_threads(
        &mut vault,
        &mut writer,
        &unlocked,
        threads,
        |_| {},
        Some(&cancel),
    );
    drop(writer);
    let extracted = worker
        .join()
        .map_err(|_| io::Error::other("preview worker panicked"))?;
    if cancel.load(Ordering::Relaxed) {
        return Err(StorageError::Cancelled);
    }
    // Early parser rejection can close the pipe while the verifier is writing.
    if matches!(&verified, Err(CryptoError::Io(e)) if e.kind() == io::ErrorKind::BrokenPipe) {
        if let Err(err) = extracted {
            return Err(err);
        }
    }
    verified?;
    let bytes = extracted?;
    if !cancel.load(Ordering::Relaxed) {
        progress(total, total);
    }
    Ok(bytes)
}

#[test]
fn preview_truncated_large_member_is_rejected() {
    let mut header = tar::Header::new_gnu();
    header.set_path("large").unwrap();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_size(MAX_CAT_BYTES as u64);
    header.set_cksum();
    let mut delivered = 0;
    let result = read_member(
        header.as_bytes().as_slice(),
        Path::new("large"),
        UnpackLimits::default(),
        MAX_CAT_BYTES,
        &AtomicBool::new(false),
        |n| delivered += n,
    );
    assert!(result.is_err());
    assert_eq!(delivered, 0);
}

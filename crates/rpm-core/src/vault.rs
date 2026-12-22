//! Vault Format v5 streaming Chunked AEAD encryption, decryption, inspect, and O(1) re-key.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::constants::{
    AES_NONCE_SIZE, AES_TAG_SIZE, CHUNKED_CIPHER_NAME, DEFAULT_CHUNK_SIZE, FLAG_COMPRESSED,
    FLAG_HAS_KEYFILE, FLAG_HAS_RECOVERY, MAX_CHUNK_SIZE, MAX_CONTAINER_SIZE, MIN_CHUNK_SIZE,
    MIN_CONTAINER_SIZE, SALT_SIZE, VAULT_VERSION,
};
use crate::error::CryptoError;
use crate::header::{
    build_password_slot_kdf_and_kek, build_recovery_slot, decrypt_metadata, encrypt_metadata,
    payload_context_with_container, random_dek, random_vault_id, read_header_and_meta,
    validate_header, write_header_and_meta, Auth, VaultHeader, VaultMetadata,
};
use crate::kdf::{derive_stream_nonce_prefix, KdfParams};
use crate::mem::SecretKey;
use crate::pipeline::{decrypt_chunks_pipeline, encrypt_chunks_pipeline, FrameMaskMode};

#[derive(Clone, Debug)]
pub struct EncryptOptions {
    pub reed_solomon: bool,
    pub stealth: bool,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub recovery_key: Option<SecretKey>,
    pub keyfile_hash: Option<SecretKey>,
    pub compressed: bool,
    pub container_size_bytes: Option<u64>,
}

impl Default for EncryptOptions {
    fn default() -> Self {
        Self {
            reed_solomon: false,
            stealth: false,
            kdf: KdfParams::default(),
            chunk_size: DEFAULT_CHUNK_SIZE,
            recovery_key: None,
            keyfile_hash: None,
            compressed: true,
            container_size_bytes: None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct EncryptSummary {
    pub vault_id: String,
    pub bytes_encrypted: u64,
    pub chunks_written: u32,
}

#[derive(Clone, Debug)]
pub struct VaultInfo {
    pub has_reed_solomon: bool,
    pub rs_repaired_bytes: u64,
    pub is_stealth: bool,
    pub version: u8,
    pub vault_id: String,
    pub cipher: String,
    pub chunk_size: u32,
    pub has_recovery: bool,
    pub has_keyfile: bool,
    pub compressed: bool,
    pub argon_memory_kib: u32,
    pub argon_iterations: u32,
    pub argon_parallelism: u32,
    pub container_size: Option<u64>,
    pub is_hidden_compartment: bool,
    pub metadata: VaultMetadata,
}

#[derive(Clone, Debug)]
pub struct IntegrityReport {
    pub has_reed_solomon: bool,
    pub rs_repaired_bytes: u64,
    pub sha256_only: bool,
    pub ok: bool,
    pub version: u8,
    pub file_size: u64,
    pub sha256_hex: String,
    pub message: String,
    pub has_keyfile: bool,
    pub has_recovery: bool,
    pub chunk_count: u32,
}

pub(crate) struct CountingWriter<W> {
    pub inner: W,
    pub written: u64,
}

impl<W> CountingWriter<W> {
    pub(crate) fn new(inner: W) -> Self {
        Self { inner, written: 0 }
    }
}

impl<W: Write> Write for CountingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

pub(crate) fn chunk_nonce(
    prefix: &[u8; 7],
    chunk_idx: u32,
    final_flag: u8,
) -> [u8; AES_NONCE_SIZE] {
    let mut nonce = [0u8; AES_NONCE_SIZE];
    nonce[..7].copy_from_slice(prefix);
    nonce[7..11].copy_from_slice(&chunk_idx.to_be_bytes());
    nonce[11] = final_flag;
    nonce
}

pub(crate) fn chunk_aad(
    payload_ctx: &[u8; 32],
    chunk_idx: u32,
    final_flag: u8,
    plain_len: u32,
) -> [u8; 52] {
    let mut aad = [0u8; 52];
    aad[..11].copy_from_slice(b"RPMV5-CHUNK");
    aad[11..43].copy_from_slice(payload_ctx);
    aad[43..47].copy_from_slice(&chunk_idx.to_be_bytes());
    aad[47] = final_flag;
    aad[48..52].copy_from_slice(&plain_len.to_be_bytes());
    aad
}

pub(crate) fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

pub(crate) fn write_random_padding(
    writer: &mut impl Write,
    mut remaining: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let mut buf = vec![0u8; 256 * 1024];
    while remaining > 0 {
        if is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        let want = (buf.len() as u64).min(remaining) as usize;
        OsRng.fill_bytes(&mut buf[..want]);
        writer.write_all(&buf[..want]).map_err(|e| {
            if is_cancelled(cancel) {
                CryptoError::Cancelled
            } else {
                e.into()
            }
        })?;
        remaining -= want as u64;
    }
    Ok(())
}

pub(crate) fn read_chunk_with_eof(
    reader: &mut impl Read,
    buf: &mut [u8],
    pending: &mut Option<u8>,
) -> io::Result<(usize, bool)> {
    let mut filled = 0usize;
    if let Some(first) = pending.take() {
        buf[0] = first;
        filled = 1;
    }

    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            return Ok((filled, true));
        }
        filled += n;
    }

    let mut lookahead = [0u8; 1];
    let n = reader.read(&mut lookahead)?;
    if n == 0 {
        Ok((filled, true))
    } else {
        *pending = Some(lookahead[0]);
        Ok((filled, false))
    }
}

pub(crate) type OuterHeaderContext = (String, [u8; 32], Option<[u8; SALT_SIZE]>);

fn write_standard_header(
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    dek: &SecretKey,
) -> Result<(OuterHeaderContext, SecretKey), CryptoError> {
    let container_salt_raw = if opts.container_size_bytes.is_some() {
        let mut s = [0u8; SALT_SIZE];
        OsRng.fill_bytes(&mut s);
        Some(s)
    } else {
        None
    };

    let vault_id = random_vault_id();
    let payload_ctx = payload_context_with_container(
        VAULT_VERSION,
        CHUNKED_CIPHER_NAME,
        opts.chunk_size,
        opts.compressed,
        &vault_id,
        opts.container_size_bytes,
        container_salt_raw.as_ref(),
    );

    let (hdr_kdf, password_slot, kek) = build_password_slot_kdf_and_kek(
        dek,
        password,
        &opts.kdf,
        opts.keyfile_hash.as_ref(),
        &payload_ctx,
    )?;

    let recovery_slot = match opts.recovery_key.as_ref() {
        Some(entropy) => Some(build_recovery_slot(dek, entropy, &payload_ctx)?),
        None => None,
    };

    let (meta_nonce, enc_meta) = encrypt_metadata(dek, metadata, &payload_ctx)?;

    let mut flags = 0u8;
    if recovery_slot.is_some() {
        flags |= FLAG_HAS_RECOVERY;
    }
    if opts.keyfile_hash.is_some() {
        flags |= FLAG_HAS_KEYFILE;
    }
    if opts.compressed {
        flags |= FLAG_COMPRESSED;
    }

    let header = VaultHeader {
        version: VAULT_VERSION,
        vault_id: vault_id.clone(),
        cipher: CHUNKED_CIPHER_NAME.to_string(),
        chunk_size: opts.chunk_size,
        flags,
        kdf: hdr_kdf,
        password_slot,
        recovery_slot,
        meta_nonce: B64.encode(meta_nonce),
        encrypted_meta_len: crate::header::metadata_len(enc_meta.len())?,
        container_size: opts.container_size_bytes,
        container_salt: container_salt_raw.map(|s| B64.encode(s)),
    };
    write_header_and_meta(writer, &header, &enc_meta)?;

    Ok(((vault_id, payload_ctx, container_salt_raw), kek))
}

pub(crate) struct OuterEncryptOutput {
    pub(crate) summary: EncryptSummary,
    pub(crate) container_salt: Option<[u8; SALT_SIZE]>,
    pub(crate) outer_kek: SecretKey,
    pub(crate) outer_dek: SecretKey,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn encrypt_outer_stream_raw(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    allow_custom_stealth_kdf: bool,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<OuterEncryptOutput, CryptoError> {
    if opts.chunk_size < MIN_CHUNK_SIZE || opts.chunk_size > MAX_CHUNK_SIZE {
        return Err(CryptoError::InvalidFormat(format!(
            "chunk_size {} outside [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]",
            opts.chunk_size
        )));
    }
    if let Some(sz) = opts.container_size_bytes {
        if !(MIN_CONTAINER_SIZE..=MAX_CONTAINER_SIZE).contains(&sz) {
            return Err(CryptoError::InvalidFormat(format!(
                "container_size {sz} outside [{MIN_CONTAINER_SIZE}, {MAX_CONTAINER_SIZE}]"
            )));
        }
    }
    if opts.stealth && !allow_custom_stealth_kdf && opts.kdf != crate::STEALTH_KDF_PARAMS {
        return Err(CryptoError::InvalidFormat(
            "Stealth vaults require the fixed STEALTH_KDF_PARAMS profile (64 MiB / 3 iterations / 4 lanes)".into(),
        ));
    }
    opts.kdf.validate()?;

    let dek = random_dek();
    let ((vault_id, payload_ctx, container_salt_raw), outer_kek) = if opts.stealth {
        crate::stealth::write_header(writer, metadata, password, opts, &dek)?
    } else {
        write_standard_header(writer, metadata, password, opts, &dek)?
    };

    let prefix = derive_stream_nonce_prefix(&dek, &payload_ctx)?;
    let mask_mode = if opts.stealth {
        FrameMaskMode::Stealth
    } else {
        FrameMaskMode::None
    };

    let (total_bytes, chunks_written) = encrypt_chunks_pipeline(
        reader,
        writer,
        &dek,
        &payload_ctx,
        &prefix,
        opts.chunk_size,
        mask_mode,
        None,
        threads,
        progress_cb,
        cancel,
    )?;

    Ok(OuterEncryptOutput {
        summary: EncryptSummary {
            vault_id,
            bytes_encrypted: total_bytes,
            chunks_written,
        },
        container_salt: container_salt_raw,
        outer_kek,
        outer_dek: dek,
    })
}

/// Encrypt a plaintext byte stream into Vault Format v5 (`Chunked AEAD`),
/// optionally padding the output with cryptographically random bytes to `container_size_bytes`.
pub fn encrypt_stream(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<EncryptSummary, CryptoError> {
    encrypt_stream_with_threads(
        reader,
        writer,
        metadata,
        password,
        opts,
        0,
        progress_cb,
        cancel,
    )
}

/// Encrypt a plaintext byte stream into Vault Format v5 using `threads` pipeline workers
/// (`0` = auto-detect logical CPU cores, `1` = single-threaded).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_stream_with_threads(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<EncryptSummary, CryptoError> {
    let (summary, _verify) = encrypt_stream_with_threads_for_verify(
        reader,
        writer,
        metadata,
        password,
        opts,
        threads,
        progress_cb,
        cancel,
    )?;
    Ok(summary)
}

/// Encrypt a plaintext byte stream into Vault Format v5 and return zeroized key material
/// for post-encryption disk readback AEAD verification without re-running Argon2id.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_stream_with_threads_for_verify(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(EncryptSummary, crate::hidden::EncryptVerificationMaterial), CryptoError> {
    encrypt_stream_with_threads_for_verify_impl(
        reader,
        writer,
        metadata,
        password,
        opts,
        false,
        threads,
        progress_cb,
        cancel,
    )
}

/// Test/integration-only Stealth KDF override entrypoint; production callers must use
/// [`encrypt_stream_with_threads`] / [`encrypt_stream_with_threads_for_verify`] which enforce
/// `STEALTH_KDF_PARAMS` (`INV-05`).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_stream_with_threads_for_verify_custom_stealth_kdf(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(EncryptSummary, crate::hidden::EncryptVerificationMaterial), CryptoError> {
    encrypt_stream_with_threads_for_verify_impl(
        reader,
        writer,
        metadata,
        password,
        opts,
        true,
        threads,
        progress_cb,
        cancel,
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_stream_with_threads_custom_stealth_kdf(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<EncryptSummary, CryptoError> {
    let (summary, _) = encrypt_stream_with_threads_for_verify_impl(
        reader,
        writer,
        metadata,
        password,
        opts,
        true,
        threads,
        progress_cb,
        cancel,
    )?;
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn encrypt_stream_with_threads_for_verify_impl(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    allow_custom_stealth_kdf: bool,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(EncryptSummary, crate::hidden::EncryptVerificationMaterial), CryptoError> {
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    if opts.reed_solomon {
        crate::rs::validate_mode(opts.stealth)?;
        let (aead_threads, rs_threads) =
            crate::pipeline::split_nested_threads(threads, opts.chunk_size);
        let mut rs = crate::RsEncoderWriter::with_threads(writer, rs_threads)?;
        let (summary, material) = encrypt_inner(
            reader,
            &mut rs,
            metadata,
            password,
            opts,
            allow_custom_stealth_kdf,
            aead_threads,
            progress_cb,
            cancel,
        )?;
        if is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        rs.finish().map_err(|e| {
            if is_cancelled(cancel) {
                CryptoError::Cancelled
            } else {
                e.into()
            }
        })?;
        Ok((summary, material))
    } else {
        encrypt_inner(
            reader,
            writer,
            metadata,
            password,
            opts,
            allow_custom_stealth_kdf,
            threads,
            progress_cb,
            cancel,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn encrypt_inner(
    reader: &mut impl Read,
    writer: &mut impl Write,
    metadata: &VaultMetadata,
    password: &[u8],
    opts: &EncryptOptions,
    allow_custom_stealth_kdf: bool,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(EncryptSummary, crate::hidden::EncryptVerificationMaterial), CryptoError> {
    let mut cw = CountingWriter::new(writer);
    let out = encrypt_outer_stream_raw(
        reader,
        &mut cw,
        metadata,
        password,
        opts,
        allow_custom_stealth_kdf,
        threads,
        progress_cb,
        cancel,
    )?;

    if let Some(target_size) = opts.container_size_bytes {
        if cw.written > target_size {
            return Err(CryptoError::InvalidFormat(format!(
                "encrypted vault ({} bytes) exceeds target container size ({target_size} bytes)",
                cw.written
            )));
        }
        let pad = target_size - cw.written;
        write_random_padding(&mut cw, pad, cancel)?;
    }

    cw.flush()?;
    let material = crate::hidden::EncryptVerificationMaterial {
        reed_solomon: opts.reed_solomon,
        stealth: opts.stealth,
        chunk_size: opts.chunk_size,
        container_size: opts.container_size_bytes,
        outer_kek: out.outer_kek,
        outer_dek: out.outer_dek,
        recovery_key: opts.recovery_key.clone(),
        has_keyfile: opts.keyfile_hash.is_some(),
        expected_outer_bytes: out.summary.bytes_encrypted,
        hidden: None,
    };
    Ok((out.summary, material))
}

/// Decrypt a Vault Format v5 stream. Each chunk is authenticated in RAM before
/// a single byte is passed to `writer`.
pub fn decrypt_stream(
    reader: &mut impl Read,
    writer: &mut impl Write,
    auth: Auth<'_>,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<VaultMetadata, CryptoError> {
    decrypt_stream_with_threads(reader, writer, auth, 0, progress_cb, cancel)
}

/// Decrypt a Vault Format v5 stream using `threads` pipeline workers (`0` = auto).
pub fn decrypt_stream_with_threads(
    reader: &mut impl Read,
    writer: &mut impl Write,
    auth: Auth<'_>,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<VaultMetadata, CryptoError> {
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let (header, enc_meta, hdr_len) = read_header_and_meta(reader)?;
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let dek = crate::header::unlock_dek(&header, auth)?;
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let metadata = decrypt_metadata(&dek, &header, &enc_meta)?;
    decrypt_outer_chunks(
        reader,
        |r, left, _, cancel| skip_exact(r, left, cancel),
        writer,
        header.chunk_size,
        header.container_size,
        hdr_len,
        &dek,
        header.payload_context()?,
        false,
        threads,
        progress_cb,
        cancel,
    )?;
    Ok(metadata)
}

/// Decrypt the chunked payload stream once the header and DEK have already been unlocked
/// (for unpadded vaults where the caller didn't preserve `hdr_bytes_read`).
pub fn decrypt_chunks_with_key(
    reader: &mut impl Read,
    writer: &mut impl Write,
    header: &VaultHeader,
    dek: &SecretKey,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    if header.container_size.is_some() {
        return Err(CryptoError::InvalidFormat(
            "padded container decryption requires header offset".into(),
        ));
    }
    decrypt_chunks_with_key_at(reader, writer, header, 0, dek, progress_cb, cancel)
}

/// Decrypt the chunked payload stream starting immediately after `hdr_bytes_read`,
/// validating exact container size if `header.container_size` is present.
pub fn decrypt_chunks_with_key_at(
    reader: &mut impl Read,
    writer: &mut impl Write,
    header: &VaultHeader,
    hdr_bytes_read: u64,
    dek: &SecretKey,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    decrypt_outer_chunks(
        reader,
        |r, left, _, cancel| skip_exact(r, left, cancel),
        writer,
        header.chunk_size,
        header.container_size,
        hdr_bytes_read,
        dek,
        header.payload_context()?,
        false,
        0,
        progress_cb,
        cancel,
    )
}

// Ordinary and Stealth outer compartments authenticate the same chunk AAD.
#[allow(clippy::too_many_arguments)]
pub(crate) fn decrypt_outer_chunks<R: Read>(
    reader: &mut R,
    finish_padding: impl FnOnce(&mut R, u64, u64, Option<&AtomicBool>) -> Result<(), CryptoError>,
    writer: &mut impl Write,
    chunk_size: u32,
    container_size: Option<u64>,
    hdr_bytes_read: u64,
    dek: &SecretKey,
    payload_ctx: [u8; 32],
    stealth: bool,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    let prefix = derive_stream_nonce_prefix(dek, &payload_ctx)?;
    let mask_mode = if stealth {
        FrameMaskMode::Stealth
    } else {
        FrameMaskMode::None
    };

    let (total_bytes, payload_bytes_read) = decrypt_chunks_pipeline(
        reader,
        writer,
        dek,
        &payload_ctx,
        &prefix,
        chunk_size,
        mask_mode,
        None,
        threads,
        progress_cb,
        cancel,
    )?;

    if let Some(target_size) = container_size {
        let total_consumed = hdr_bytes_read
            .checked_add(payload_bytes_read)
            .ok_or(CryptoError::AuthenticationFailed)?;
        if total_consumed > target_size {
            return Err(CryptoError::AuthenticationFailed);
        }
        finish_padding(reader, target_size - total_consumed, target_size, cancel)?;
    }
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let mut trailing = [0u8; 1];
    match reader.read(&mut trailing) {
        Ok(0) => {}
        Ok(_) => return Err(CryptoError::AuthenticationFailed),
        Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
        Err(e) => return Err(e.into()),
    }

    writer.flush().map_err(|e| {
        if is_cancelled(cancel) {
            CryptoError::Cancelled
        } else {
            e.into()
        }
    })?;
    Ok(total_bytes)
}

/// Inspect vault parameters and decrypted metadata without touching the chunk payload.
pub fn inspect_header(reader: &mut impl Read, auth: Auth<'_>) -> Result<VaultInfo, CryptoError> {
    let (header, enc_meta, _hdr_len) = read_header_and_meta(reader)?;
    let dek = crate::header::unlock_dek(&header, auth)?;
    let metadata = decrypt_metadata(&dek, &header, &enc_meta)?;
    Ok(VaultInfo {
        has_reed_solomon: false,
        rs_repaired_bytes: 0,
        is_stealth: false,
        version: header.version,
        vault_id: header.vault_id.clone(),
        cipher: header.cipher.clone(),
        chunk_size: header.chunk_size,
        has_recovery: header.has_recovery(),
        has_keyfile: header.has_keyfile(),
        compressed: header.is_compressed(),
        argon_memory_kib: header.kdf.memory_kib,
        argon_iterations: header.kdf.iterations,
        argon_parallelism: header.kdf.parallelism,
        container_size: header.container_size,
        is_hidden_compartment: false,
        metadata,
    })
}

struct HashingReader<R: Read> {
    inner: BufReader<R>,
    hasher: Sha256,
}

impl<R: Read> HashingReader<R> {
    fn new(reader: R) -> Self {
        Self {
            inner: BufReader::with_capacity(64 * 1024, reader),
            hasher: Sha256::new(),
        }
    }

    fn drain_and_finalize(mut self, cancel: Option<&AtomicBool>) -> Result<String, CryptoError> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            if is_cancelled(cancel) {
                return Err(CryptoError::Cancelled);
            }
            let n = match self.inner.read(&mut buf) {
                Ok(n) => n,
                Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
                Err(e) => return Err(e.into()),
            };
            if n == 0 {
                break;
            }
            self.hasher.update(&buf[..n]);
        }
        Ok(crate::stealth::id_string(&self.hasher.finalize()))
    }
}

impl<R: Read> Read for HashingReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.hasher.update(&buf[..n]);
        }
        Ok(n)
    }
}

pub(crate) fn skip_exact(
    reader: &mut impl Read,
    remaining: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    let mut scratch = [0; 64 * 1024];
    skip_with(|n| reader.read(&mut scratch[..n]), remaining, cancel)
}

pub(crate) fn skip_with(
    mut read: impl FnMut(usize) -> std::io::Result<usize>,
    mut remaining: u64,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    while remaining > 0 {
        if is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        let want = (64 * 1024u64).min(remaining) as usize;
        let n = match read(want) {
            Ok(n) => n,
            Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
            Err(e) => return Err(e.into()),
        };
        if n == 0 {
            return Err(CryptoError::AuthenticationFailed);
        }
        remaining -= n as u64;
    }
    Ok(())
}

pub(crate) trait SkipRead: Read + Sized {
    fn skip(&mut self, remaining: u64, cancel: Option<&AtomicBool>) -> Result<(), CryptoError> {
        skip_exact(self, remaining, cancel)
    }
}
impl<A: Read, B: Read> SkipRead for std::io::Chain<A, B> {}

fn scan_chunk_frames(
    reader: &mut impl SkipRead,
    max_chunk_size: u32,
    hdr_bytes_read: u64,
    container_size: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> Result<u32, String> {
    let mut chunk_count: u32 = 0;
    let mut payload_bytes_read: u64 = 0;
    loop {
        if is_cancelled(cancel) {
            return Err(CryptoError::Cancelled.to_string());
        }
        let mut frame = [0u8; 5];
        // Count partial reads to distinguish a truncated flag from a missing
        // length while requesting the whole prefix in the common case.
        let mut filled = 0;
        let result = loop {
            match reader.read(&mut frame[filled..]) {
                Ok(0) => break Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => {
                    filled += n;
                    if filled == frame.len() {
                        break Ok(());
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => break Err(err),
            }
        };
        let plain_len = u32::from_be_bytes(frame[..4].try_into().unwrap());
        if filled >= 4 && plain_len > max_chunk_size {
            return Err(format!(
                "Chunk length {plain_len} exceeds header chunk_size {max_chunk_size}"
            ));
        }
        if let Err(err) = result {
            return Err(match (filled, err.kind()) {
                (4, io::ErrorKind::UnexpectedEof) => "Truncated chunk header flags".into(),
                (_, io::ErrorKind::UnexpectedEof) => {
                    "Truncated chunk payload (missing final chunk)".into()
                }
                (4, _) => format!("I/O error reading chunk flags: {err}"),
                _ => format!("I/O error reading chunk frame: {err}"),
            });
        }
        let final_flag = frame[4];
        if final_flag > 1 {
            return Err(format!("Invalid chunk final flag: {final_flag}"));
        }
        if plain_len == 0 && final_flag == 0 {
            return Err("Invalid empty non-final chunk frame".into());
        }

        let payload_len = (plain_len as u64) + (AES_TAG_SIZE as u64);
        payload_bytes_read = payload_bytes_read
            .checked_add(5 + payload_len)
            .ok_or_else(|| "Payload byte offset overflow".to_string())?;
        if let Err(err) = reader.skip(payload_len, cancel) {
            return Err(match err {
                CryptoError::AuthenticationFailed => "Truncated chunk ciphertext/tag bytes".into(),
                other => other.to_string(),
            });
        }

        chunk_count = chunk_count
            .checked_add(1)
            .ok_or_else(|| "Chunk counter overflow".to_string())?;

        if final_flag == 1 {
            if let Some(target_size) = container_size {
                let total_consumed = hdr_bytes_read
                    .checked_add(payload_bytes_read)
                    .ok_or_else(|| "Container byte offset overflow".to_string())?;
                if total_consumed > target_size {
                    return Err("Payload exceeds declared container_size".into());
                }
                if let Err(err) = reader.skip(target_size - total_consumed, cancel) {
                    return Err(match err {
                        CryptoError::AuthenticationFailed => {
                            "Truncated padded container (file shorter than container_size)".into()
                        }
                        other => other.to_string(),
                    });
                }
            }
            if is_cancelled(cancel) {
                return Err(CryptoError::Cancelled.to_string());
            }
            let mut trailing = [0u8; 1];
            match reader.read(&mut trailing) {
                Ok(0) => return Ok(chunk_count),
                Ok(_) => {
                    return Err(if container_size.is_some() {
                        "Trailing bytes past container_size".into()
                    } else {
                        "Trailing unauthenticated bytes after final chunk".into()
                    });
                }
                Err(e) => return Err(format!("I/O error checking EOF: {e}")),
            }
        }
    }
}

/// Passwordless single-pass structural check (header + chunk frames) + SHA-256 hash.
pub fn check_integrity(path: &Path) -> Result<IntegrityReport, CryptoError> {
    check_integrity_with_threads(path, 0)
}

/// Passwordless single-pass structural check using `threads` RS workers (`0` = auto).
pub fn check_integrity_with_threads(
    path: &Path,
    threads: usize,
) -> Result<IntegrityReport, CryptoError> {
    check_integrity_with_threads_and_cancel(path, threads, None)
}

/// Passwordless single-pass structural check with cooperative cancellation.
pub fn check_integrity_with_threads_and_cancel(
    path: &Path,
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<IntegrityReport, CryptoError> {
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    check_integrity_reader_with_threads_and_cancel(&mut File::open(path)?, threads, cancel)
}

/// Stream the on-disk digest and structural checks from any seekable source.
pub fn check_integrity_reader(
    f: &mut (impl Read + std::io::Seek),
) -> Result<IntegrityReport, CryptoError> {
    check_integrity_reader_with_threads(f, 0)
}

/// Stream the on-disk digest and structural checks from any seekable source
/// using `threads` Reed-Solomon workers (`0` = auto).
pub fn check_integrity_reader_with_threads(
    f: &mut (impl Read + std::io::Seek),
    threads: usize,
) -> Result<IntegrityReport, CryptoError> {
    check_integrity_reader_with_threads_and_cancel(f, threads, None)
}

/// Stream the on-disk digest and structural checks from any seekable source
/// using `threads` Reed-Solomon workers (`0` = auto) and cooperative cancellation.
pub fn check_integrity_reader_with_threads_and_cancel(
    f: &mut (impl Read + std::io::Seek),
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<IntegrityReport, CryptoError> {
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let file_size = f.seek(std::io::SeekFrom::End(0))?;
    let rs = match crate::rs::probe_rs_header(f) {
        Ok(rs) => rs,
        Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
        Err(e) => return Err(e.into()),
    };
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    f.rewind()?;
    let mut hr = HashingReader::new(f);
    if rs {
        let mut repaired = 0;
        let fields =
            match crate::rs::Scan::new_with_options(&mut hr, file_size, threads, true, cancel) {
                Ok(mut scan) => {
                    let mut fields = scan_structure(&mut scan, cancel);
                    if is_cancelled(cancel) {
                        return Err(CryptoError::Cancelled);
                    }
                    // If `scan` already aborted on an OS I/O error during `scan_structure`,
                    // do not read further misaligned bytes or overwrite the original OS error.
                    if !scan.has_io_error() {
                        loop {
                            if is_cancelled(cancel) {
                                return Err(CryptoError::Cancelled);
                            }
                            match scan.next_block() {
                                Ok(true) => {}
                                Ok(false) => break,
                                Err(_) if is_cancelled(cancel) => {
                                    return Err(CryptoError::Cancelled);
                                }
                                Err(e) => {
                                    fields.0 = false;
                                    fields.2 = e.to_string();
                                    if e.kind() != io::ErrorKind::InvalidData {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    repaired = scan.report.repaired_bytes;
                    fields
                }
                Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
                Err(e) => (false, 0, e.to_string(), false, false, 0),
            };
        let (ok, version, msg, has_keyfile, has_recovery, chunk_count) = fields;
        let sha256_hex = hr.drain_and_finalize(cancel)?;
        return Ok(IntegrityReport {
            ok,
            version,
            file_size,
            message: format!("{msg}\nSHA-256: {sha256_hex}"),
            sha256_hex,
            sha256_only: false,
            has_reed_solomon: true,
            rs_repaired_bytes: repaired,
            has_keyfile,
            has_recovery,
            chunk_count,
        });
    }

    let mut magic = [0; 4];
    let sha256_only = match hr.read_exact(&mut magic) {
        Ok(()) => magic != crate::VAULT_MAGIC,
        Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => true,
        Err(e) => return Err(e.into()),
    };
    if sha256_only {
        let sha256_hex = hr.drain_and_finalize(cancel)?;
        return Ok(IntegrityReport {
            ok: true,
            has_reed_solomon: false,
            rs_repaired_bytes: 0,
            sha256_only: true,
            version: 0,
            file_size,
            message: format!("File size: {file_size} B\nSHA-256: {sha256_hex}"),
            sha256_hex,
            has_keyfile: false,
            has_recovery: false,
            chunk_count: 0,
        });
    }

    let (ok, version, summary_msg, has_keyfile, has_recovery, chunk_count) =
        scan_structure(&mut magic.as_slice().chain(&mut hr), cancel);
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }

    let sha256_hex = hr.drain_and_finalize(cancel)?;
    let full_message = format!("{summary_msg}\nSHA-256: {sha256_hex}");

    Ok(IntegrityReport {
        has_reed_solomon: false,
        rs_repaired_bytes: 0,
        sha256_only: false,
        ok,
        version,
        file_size,
        sha256_hex,
        message: full_message,
        has_keyfile,
        has_recovery,
        chunk_count,
    })
}

pub(crate) fn scan_structure(
    reader: &mut impl SkipRead,
    cancel: Option<&AtomicBool>,
) -> (bool, u8, String, bool, bool, u32) {
    if is_cancelled(cancel) {
        return (
            false,
            0,
            CryptoError::Cancelled.to_string(),
            false,
            false,
            0,
        );
    }
    match read_header_and_meta(reader) {
        Ok((hdr, _, hdr_len)) => {
            if let Err(err) = crate::header::check_key_slots(&hdr) {
                return (
                    false,
                    hdr.version,
                    format!("Damaged unlock data: {err}"),
                    hdr.has_keyfile(),
                    hdr.has_recovery(),
                    0,
                );
            }
            match scan_chunk_frames(reader, hdr.chunk_size, hdr_len, hdr.container_size, cancel) {
                Ok(chunks) => {
                    let container_note = match hdr.container_size {
                        Some(sz) => format!(", {} B container", sz),
                        None => String::new(),
                    };
                    (
                            true,
                            hdr.version,
                            format!(
                                "Structure valid (passwordless — AEAD ciphertext NOT authenticated; v{}, {}, {} KiB chunk, {chunks} chunk(s){container_note})",
                                hdr.version,
                                hdr.cipher,
                                hdr.chunk_size / 1024
                            ),
                            hdr.has_keyfile(),
                            hdr.has_recovery(),
                            chunks,
                        )
                }
                Err(msg) => (
                    false,
                    hdr.version,
                    msg,
                    hdr.has_keyfile(),
                    hdr.has_recovery(),
                    0,
                ),
            }
        }
        Err(CryptoError::UnsupportedVersion(v)) => (
            false,
            v,
            format!("Unsupported vault version: {v} (expected v{VAULT_VERSION})"),
            false,
            false,
            0,
        ),
        Err(err) => (false, 0, err.to_string(), false, false, 0),
    }
}

/// Parameters for O(1) header key rotation via [`rekey_stream`].
pub struct RekeyOptions<'a> {
    pub old_password: &'a [u8],
    pub new_password: &'a [u8],
    pub old_keyfile_hash: Option<&'a SecretKey>,
    pub new_keyfile_hash: Option<&'a SecretKey>,
    pub new_kdf: Option<KdfParams>,
}

/// O(1) key rotation: re-wrap the DEK under a new password without decrypting payload chunks.
pub fn rekey_stream(
    reader: &mut impl Read,
    writer: &mut impl Write,
    opts: &RekeyOptions<'_>,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    rekey_stream_with_policy(reader, writer, opts, false, cancel)
}

/// O(1) key rotation with explicit policy control for headers requesting expensive KDF parameters.
pub fn rekey_stream_with_policy<'a>(
    reader: &mut impl Read,
    writer: &mut impl Write,
    opts: &RekeyOptions<'_>,
    allow_expensive_kdf: impl Into<crate::header::KdfPolicy<'a>>,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }

    let unsupported = || {
        CryptoError::UnsupportedOperation(
        "in-place re-key is not available for this vault; decrypt and re-encrypt to change credentials".into(),
    )
    };
    let mut magic = [0; 4];
    if let Err(e) = reader.read_exact(&mut magic) {
        return Err(if e.kind() == io::ErrorKind::UnexpectedEof {
            unsupported()
        } else {
            e.into()
        });
    }
    if magic != crate::VAULT_MAGIC {
        return Err(unsupported());
    }
    let (mut header, enc_meta, _hdr_len) =
        read_header_and_meta(&mut magic.as_slice().chain(&mut *reader))?;
    if header.container_size.is_some() {
        return Err(unsupported());
    }
    let dek = crate::header::unlock_dek_with_policy(
        &header,
        Auth::Password {
            password: opts.old_password,
            keyfile_hash: opts.old_keyfile_hash,
        },
        allow_expensive_kdf,
    )?;

    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }

    let kdf = match opts.new_kdf {
        Some(explicit) => {
            explicit.validate()?;
            explicit
        }
        None => {
            let upgraded = header.kdf_params().for_rekey();
            upgraded.validate_for_encrypt()?;
            upgraded
        }
    };
    let payload_ctx = header.payload_context()?;
    let (hdr_kdf, new_slot, _kek) = build_password_slot_kdf_and_kek(
        &dek,
        opts.new_password,
        &kdf,
        opts.new_keyfile_hash,
        &payload_ctx,
    )?;

    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }

    header.kdf = hdr_kdf;
    header.password_slot = new_slot;
    if opts.new_keyfile_hash.is_some() {
        header.flags |= FLAG_HAS_KEYFILE;
    } else {
        header.flags &= !FLAG_HAS_KEYFILE;
    }

    validate_header(&header)?;
    write_header_and_meta(writer, &header, &enc_meta)?;

    // Validate every 5-byte chunk frame, final_flag == 1, and exact EOF while streaming
    // ciphertext untouched so truncated split volumes (e.g. missing tail `.00N` part) or
    // trailing unauthenticated bytes are rejected before committing.
    let max_chunk_size = header.chunk_size;
    let mut chunk_idx: u32 = 0;
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        if is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        let mut frame = [0u8; 5];
        reader.read_exact(&mut frame).map_err(|e| {
            if is_cancelled(cancel) {
                CryptoError::Cancelled
            } else if e.kind() == io::ErrorKind::UnexpectedEof {
                CryptoError::InvalidFormat("truncated chunk payload (missing final chunk)".into())
            } else {
                CryptoError::Io(e)
            }
        })?;
        let plain_len = u32::from_be_bytes(frame[..4].try_into().unwrap());
        if plain_len > max_chunk_size {
            return Err(CryptoError::InvalidFormat(format!(
                "chunk length {plain_len} exceeds header chunk_size {max_chunk_size}"
            )));
        }
        let final_flag = frame[4];
        if final_flag > 1 {
            return Err(CryptoError::InvalidFormat(format!(
                "invalid chunk final flag {final_flag}"
            )));
        }
        if plain_len == 0 && final_flag == 0 {
            return Err(CryptoError::InvalidFormat(
                "empty non-final chunk frame".into(),
            ));
        }
        writer.write_all(&frame).map_err(|e| {
            if is_cancelled(cancel) {
                CryptoError::Cancelled
            } else {
                CryptoError::Io(e)
            }
        })?;

        let mut remaining = (plain_len as u64) + (AES_TAG_SIZE as u64);
        while remaining > 0 {
            if is_cancelled(cancel) {
                return Err(CryptoError::Cancelled);
            }
            let want = (buf.len() as u64).min(remaining) as usize;
            let n = loop {
                match reader.read(&mut buf[..want]) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
                    Err(e) => return Err(CryptoError::Io(e)),
                }
            };
            if n == 0 {
                return Err(CryptoError::InvalidFormat(
                    "truncated chunk ciphertext/tag bytes".into(),
                ));
            }
            writer.write_all(&buf[..n]).map_err(|e| {
                if is_cancelled(cancel) {
                    CryptoError::Cancelled
                } else {
                    CryptoError::Io(e)
                }
            })?;
            remaining -= n as u64;
        }

        if final_flag == 1 {
            if is_cancelled(cancel) {
                return Err(CryptoError::Cancelled);
            }
            let mut trailing = [0u8; 1];
            let extra = loop {
                match reader.read(&mut trailing) {
                    Ok(n) => break n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) if is_cancelled(cancel) => return Err(CryptoError::Cancelled),
                    Err(e) => return Err(CryptoError::Io(e)),
                }
            };
            if extra != 0 {
                return Err(CryptoError::InvalidFormat(
                    "trailing unauthenticated bytes after final chunk".into(),
                ));
            }
            break;
        }

        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidFormat("chunk counter overflow".into()))?;
    }
    if is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    writer.flush().map_err(|e| {
        if is_cancelled(cancel) {
            CryptoError::Cancelled
        } else {
            CryptoError::Io(e)
        }
    })?;
    Ok(())
}

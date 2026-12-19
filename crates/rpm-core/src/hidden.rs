//! Container-padded plausible deniability (Hidden Vault) v5 engine.
//!
//! Security properties:
//! - Normal padded containers (`EncryptOptions { container_size_bytes: Some(N), .. }`)
//!   and containers holding a hidden compartment share the exact same public
//!   `VaultHeader` layout (`container_size` + `container_salt`, zero hidden flags).
//! - Hidden compartment headers, XOR-masked chunk frame prefixes, chunk payloads,
//!   and the trailing 108-byte AES-GCM mini-header are cryptographically
//!   indistinguishable from random `OsRng` padding bytes.
//! - Failed decryption yields the outer authentication error without revealing
//!   whether a hidden compartment exists.

use std::io::{self, Read, Seek, SeekFrom, Write};
use std::sync::atomic::AtomicBool;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::constants::{
    AES_NONCE_SIZE, AES_TAG_SIZE, HIDDEN_FLAG_COMPRESSED, HIDDEN_FLAG_HAS_KEYFILE,
    HIDDEN_KNOWN_FLAGS, HIDDEN_MAGIC, HIDDEN_MINI_HEADER_PLAIN_SIZE, HIDDEN_MINI_HEADER_WIRE_SIZE,
    HIDDEN_VERSION, MAX_CHUNK_SIZE, MAX_CONTAINER_SIZE, MAX_HEADER_SIZE, MIN_CHUNK_SIZE,
    MIN_CONTAINER_SIZE, SALT_SIZE, VAULT_VERSION,
};
use crate::error::CryptoError;
use crate::header::{
    decrypt_metadata, password_slot_aad, random_dek, read_header_and_meta, unlock_dek,
    unlock_dek_with_policy, unwrap_dek, Auth, VaultHeader, VaultMetadata,
};
use crate::kdf::{derive_hidden_kek, derive_stream_nonce_prefix, KdfParams};
use crate::mem::SecretKey;
use crate::pipeline::{decrypt_chunks_pipeline, encrypt_chunks_pipeline, FrameMaskMode};
use crate::vault::{
    encrypt_outer_stream_raw, write_random_padding, CountingWriter, EncryptOptions, EncryptSummary,
    VaultInfo,
};

#[derive(Clone, Debug)]
pub struct HiddenEncryptOptions {
    pub reed_solomon: bool,
    pub stealth: bool,
    pub kdf: KdfParams,
    pub chunk_size: u32,
    pub container_size_bytes: u64,
    pub decoy_recovery_key: Option<SecretKey>,
    pub decoy_keyfile_hash: Option<SecretKey>,
    pub decoy_compressed: bool,
    pub hidden_keyfile_hash: Option<SecretKey>,
    pub hidden_compressed: bool,
}

impl Default for HiddenEncryptOptions {
    fn default() -> Self {
        Self {
            reed_solomon: false,
            stealth: false,
            kdf: KdfParams::default(),
            chunk_size: crate::constants::DEFAULT_CHUNK_SIZE,
            container_size_bytes: MIN_CONTAINER_SIZE,
            decoy_recovery_key: None,
            decoy_keyfile_hash: None,
            decoy_compressed: true,
            hidden_keyfile_hash: None,
            hidden_compressed: true,
        }
    }
}

/// Zeroized cryptographic material retained briefly after encryption so the caller can
/// read back and AEAD-verify the written vault from disk (before wiping source files)
/// without re-running Argon2id.
pub struct EncryptVerificationMaterial {
    pub(crate) reed_solomon: bool,
    pub(crate) stealth: bool,
    pub(crate) chunk_size: u32,
    pub(crate) container_size: Option<u64>,
    pub(crate) outer_kek: SecretKey,
    pub(crate) outer_dek: SecretKey,
    pub(crate) recovery_key: Option<SecretKey>,
    pub(crate) has_keyfile: bool,
    pub(crate) expected_outer_bytes: u64,
    pub(crate) hidden: Option<HiddenVerificationMaterial>,
}

impl std::fmt::Debug for EncryptVerificationMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptVerificationMaterial")
            .field("reed_solomon", &self.reed_solomon)
            .field("stealth", &self.stealth)
            .field("chunk_size", &self.chunk_size)
            .field("container_size", &self.container_size)
            .field("has_keyfile", &self.has_keyfile)
            .field("has_recovery", &self.recovery_key.is_some())
            .field("has_hidden", &self.hidden.is_some())
            .finish()
    }
}

pub(crate) struct HiddenVerificationMaterial {
    pub(crate) mini_kek: SecretKey,
    pub(crate) hidden_dek: SecretKey,
    pub(crate) has_keyfile: bool,
    pub(crate) expected_hidden_bytes: u64,
}

pub(crate) fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone, Debug)]
pub struct HiddenEncryptSummary {
    pub decoy: EncryptSummary,
    pub hidden_bytes_encrypted: u64,
    pub hidden_chunks_written: u32,
    pub container_size: u64,
}

/// Authenticated outer or hidden vault handle produced by [`unlock_seekable`].
pub enum UnlockedVault {
    ReedSolomon {
        inner: Box<UnlockedVault>,
        repaired: u64,
    },
    Outer {
        header: VaultHeader,
        dek: SecretKey,
        metadata: VaultMetadata,
        hdr_len: u64,
    },
    Stealth {
        info: VaultInfo,
        dek: SecretKey,
        ctx: [u8; 32],
        payload_offset: u64,
    },
    Hidden {
        info: VaultInfo,
        hidden_dek: SecretKey,
        hidden_ctx: [u8; 32],
        chunk_size: u32,
        hidden_data_offset: u64,
        hidden_data_len: u64,
        encrypted_meta_len: u32,
    },
}

impl UnlockedVault {
    pub fn metadata(&self) -> &VaultMetadata {
        match self {
            Self::ReedSolomon { inner, .. } => inner.metadata(),
            Self::Outer { metadata, .. } => metadata,
            Self::Stealth { info, .. } | Self::Hidden { info, .. } => &info.metadata,
        }
    }

    pub fn is_compressed(&self) -> bool {
        match self {
            Self::ReedSolomon { inner, .. } => inner.is_compressed(),
            UnlockedVault::Outer { header, .. } => header.is_compressed(),
            Self::Stealth { info, .. } | Self::Hidden { info, .. } => info.compressed,
        }
    }

    pub fn is_hidden(&self) -> bool {
        match self {
            Self::ReedSolomon { inner, .. } => inner.is_hidden(),
            Self::Hidden { .. } => true,
            _ => false,
        }
    }

    pub fn chunk_size(&self) -> u32 {
        match self {
            Self::ReedSolomon { inner, .. } => inner.chunk_size(),
            Self::Outer { header, .. } => header.chunk_size,
            Self::Stealth { info, .. } => info.chunk_size,
            Self::Hidden { chunk_size, .. } => *chunk_size,
        }
    }

    pub fn vault_info(&self) -> VaultInfo {
        match self {
            Self::ReedSolomon { inner, repaired } => {
                let mut info = inner.vault_info();
                info.has_reed_solomon = true;
                info.rs_repaired_bytes = *repaired;
                info
            }
            UnlockedVault::Outer {
                header, metadata, ..
            } => VaultInfo {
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
                metadata: metadata.clone(),
            },
            Self::Stealth { info, .. } | Self::Hidden { info, .. } => info.clone(),
        }
    }
}

fn passwords_equal_ct(a: &[u8], b: &[u8]) -> bool {
    let mut da: [u8; 32] = Sha256::digest(a).into();
    let mut db: [u8; 32] = Sha256::digest(b).into();
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= da[i] ^ db[i];
    }
    da.zeroize();
    db.zeroize();
    diff == 0
}

fn mini_header_aad(
    container_size: u64,
    container_salt: &[u8; SALT_SIZE],
    has_keyfile: bool,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RPMV5-HIDDEN-MINI-HDR");
    h.update(container_size.to_be_bytes());
    h.update(container_salt);
    h.update([u8::from(has_keyfile)]);
    h.finalize().into()
}

fn hidden_payload_context(
    chunk_size: u32,
    compressed: bool,
    container_size: u64,
    container_salt: &[u8; SALT_SIZE],
    hidden_data_offset: u64,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RPMV5-HIDDEN-CTX");
    h.update(chunk_size.to_be_bytes());
    h.update([u8::from(compressed)]);
    h.update(container_size.to_be_bytes());
    h.update(container_salt);
    h.update(hidden_data_offset.to_be_bytes());
    h.finalize().into()
}

fn encode_mini_header(
    flags: u8,
    chunk_size: u32,
    encrypted_meta_len: u32,
    hidden_data_offset: u64,
    hidden_data_len: u64,
    hidden_dek: &SecretKey,
    hidden_meta_nonce: &[u8; AES_NONCE_SIZE],
) -> Zeroizing<[u8; HIDDEN_MINI_HEADER_PLAIN_SIZE]> {
    let mut buf = Zeroizing::new([0u8; HIDDEN_MINI_HEADER_PLAIN_SIZE]);
    buf[0..4].copy_from_slice(&HIDDEN_MAGIC);
    buf[4] = HIDDEN_VERSION;
    buf[5] = flags;
    buf[6..8].copy_from_slice(&[0u8; 2]);
    buf[8..12].copy_from_slice(&chunk_size.to_be_bytes());
    buf[12..16].copy_from_slice(&encrypted_meta_len.to_be_bytes());
    buf[16..24].copy_from_slice(&hidden_data_offset.to_be_bytes());
    buf[24..32].copy_from_slice(&hidden_data_len.to_be_bytes());
    buf[32..64].copy_from_slice(hidden_dek.as_bytes());
    buf[64..76].copy_from_slice(hidden_meta_nonce);
    buf[76..80].copy_from_slice(&[0u8; 4]);
    buf
}

struct DecodedMiniHeader {
    compressed: bool,
    has_keyfile: bool,
    chunk_size: u32,
    encrypted_meta_len: u32,
    hidden_data_offset: u64,
    hidden_data_len: u64,
    hidden_dek: SecretKey,
    hidden_meta_nonce: [u8; AES_NONCE_SIZE],
}

fn decode_mini_header(plain: &[u8]) -> Result<DecodedMiniHeader, CryptoError> {
    if plain.len() != HIDDEN_MINI_HEADER_PLAIN_SIZE {
        return Err(CryptoError::AuthenticationFailed);
    }
    if plain[0..4] != HIDDEN_MAGIC || plain[4] != HIDDEN_VERSION {
        return Err(CryptoError::AuthenticationFailed);
    }
    let flags = plain[5];
    if (flags & !HIDDEN_KNOWN_FLAGS) != 0 || plain[6..8] != [0u8; 2] || plain[76..80] != [0u8; 4] {
        return Err(CryptoError::AuthenticationFailed);
    }
    let chunk_size = u32::from_be_bytes(plain[8..12].try_into().unwrap());
    if !(MIN_CHUNK_SIZE..=MAX_CHUNK_SIZE).contains(&chunk_size) {
        return Err(CryptoError::AuthenticationFailed);
    }
    let encrypted_meta_len = u32::from_be_bytes(plain[12..16].try_into().unwrap());
    if (encrypted_meta_len as usize) < AES_TAG_SIZE
        || (encrypted_meta_len as usize) > MAX_HEADER_SIZE
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    let hidden_data_offset = u64::from_be_bytes(plain[16..24].try_into().unwrap());
    let hidden_data_len = u64::from_be_bytes(plain[24..32].try_into().unwrap());
    let hidden_dek = SecretKey::from_slice(&plain[32..64]).ok_or(CryptoError::CryptoFailure)?;
    let mut hidden_meta_nonce = [0u8; AES_NONCE_SIZE];
    hidden_meta_nonce.copy_from_slice(&plain[64..76]);

    Ok(DecodedMiniHeader {
        compressed: (flags & HIDDEN_FLAG_COMPRESSED) != 0,
        has_keyfile: (flags & HIDDEN_FLAG_HAS_KEYFILE) != 0,
        chunk_size,
        encrypted_meta_len,
        hidden_data_offset,
        hidden_data_len,
        hidden_dek,
        hidden_meta_nonce,
    })
}

fn choose_hidden_pre_pad(
    available_after_outer: u64,
    hidden_metadata: &VaultMetadata,
    hidden_meta_ct_len: u64,
    chunk_size: u32,
) -> u64 {
    let min_chunks = hidden_metadata
        .original_size
        .div_ceil(chunk_size as u64)
        .max(1);
    let tar_slack = (hidden_metadata.file_count.saturating_add(4)).saturating_mul(1024);
    let est_hidden = hidden_meta_ct_len
        .saturating_add(hidden_metadata.original_size)
        .saturating_add(tar_slack)
        .saturating_add(min_chunks.saturating_mul((5 + AES_TAG_SIZE) as u64));
    let slack = available_after_outer.saturating_sub(est_hidden);
    let cap = (slack / 4).min(64 * 1024);
    if cap < 64 {
        return 0;
    }
    let span = cap - 63;
    let mut rand_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut rand_bytes);
    64 + (u64::from_le_bytes(rand_bytes) % span)
}

/// Encrypt decoy (outer) and hidden compartments into one fixed-size padded
/// Vault v5 container with plausible deniability.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_stream<R1: Read, R2: Read, W: Write>(
    decoy_reader: &mut R1,
    hidden_reader: &mut R2,
    writer: &mut W,
    decoy_metadata: &VaultMetadata,
    hidden_metadata: &VaultMetadata,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    decoy_progress: impl FnMut(u64),
    hidden_progress: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<HiddenEncryptSummary, CryptoError> {
    encrypt_hidden_stream_with_threads(
        decoy_reader,
        hidden_reader,
        writer,
        decoy_metadata,
        hidden_metadata,
        decoy_password,
        hidden_password,
        opts,
        0,
        decoy_progress,
        hidden_progress,
        cancel,
    )
}

/// Encrypt decoy (outer) and hidden compartments using `threads` pipeline workers (`0` = auto).
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_stream_with_threads<R1: Read, R2: Read, W: Write>(
    decoy_reader: &mut R1,
    hidden_reader: &mut R2,
    writer: &mut W,
    decoy_metadata: &VaultMetadata,
    hidden_metadata: &VaultMetadata,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    decoy_progress: impl FnMut(u64),
    hidden_progress: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<HiddenEncryptSummary, CryptoError> {
    let (summary, _verify) = encrypt_hidden_stream_with_threads_for_verify(
        decoy_reader,
        hidden_reader,
        writer,
        decoy_metadata,
        hidden_metadata,
        decoy_password,
        hidden_password,
        opts,
        threads,
        decoy_progress,
        hidden_progress,
        cancel,
    )?;
    Ok(summary)
}

/// Encrypt decoy (outer) and hidden compartments and return zeroized verification material
/// for post-encryption disk readback AEAD verification without re-running Argon2id.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_stream_with_threads_for_verify<R1: Read, R2: Read, W: Write>(
    decoy_reader: &mut R1,
    hidden_reader: &mut R2,
    writer: &mut W,
    decoy_metadata: &VaultMetadata,
    hidden_metadata: &VaultMetadata,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    decoy_progress: impl FnMut(u64),
    hidden_progress: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(HiddenEncryptSummary, EncryptVerificationMaterial), CryptoError> {
    encrypt_hidden_stream_with_threads_for_verify_impl(
        decoy_reader,
        hidden_reader,
        writer,
        decoy_metadata,
        hidden_metadata,
        decoy_password,
        hidden_password,
        opts,
        false,
        threads,
        decoy_progress,
        hidden_progress,
        cancel,
    )
}

/// Test/integration-only Stealth KDF override entrypoint; production callers must use
/// [`encrypt_hidden_stream_with_threads`] / [`encrypt_hidden_stream_with_threads_for_verify`]
/// which enforce `STEALTH_KDF_PARAMS` (`INV-05`).
#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_stream_with_threads_for_verify_custom_stealth_kdf<
    R1: Read,
    R2: Read,
    W: Write,
>(
    decoy_reader: &mut R1,
    hidden_reader: &mut R2,
    writer: &mut W,
    decoy_metadata: &VaultMetadata,
    hidden_metadata: &VaultMetadata,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    decoy_progress: impl FnMut(u64),
    hidden_progress: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(HiddenEncryptSummary, EncryptVerificationMaterial), CryptoError> {
    encrypt_hidden_stream_with_threads_for_verify_impl(
        decoy_reader,
        hidden_reader,
        writer,
        decoy_metadata,
        hidden_metadata,
        decoy_password,
        hidden_password,
        opts,
        true,
        threads,
        decoy_progress,
        hidden_progress,
        cancel,
    )
}

#[doc(hidden)]
#[allow(clippy::too_many_arguments)]
pub fn encrypt_hidden_stream_with_threads_custom_stealth_kdf<R1: Read, R2: Read, W: Write>(
    decoy_reader: &mut R1,
    hidden_reader: &mut R2,
    writer: &mut W,
    decoy_metadata: &VaultMetadata,
    hidden_metadata: &VaultMetadata,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    threads: usize,
    decoy_progress: impl FnMut(u64),
    hidden_progress: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<HiddenEncryptSummary, CryptoError> {
    let (summary, _) = encrypt_hidden_stream_with_threads_for_verify_impl(
        decoy_reader,
        hidden_reader,
        writer,
        decoy_metadata,
        hidden_metadata,
        decoy_password,
        hidden_password,
        opts,
        true,
        threads,
        decoy_progress,
        hidden_progress,
        cancel,
    )?;
    Ok(summary)
}

#[allow(clippy::too_many_arguments)]
fn encrypt_hidden_stream_with_threads_for_verify_impl<R1: Read, R2: Read, W: Write>(
    decoy_reader: &mut R1,
    hidden_reader: &mut R2,
    writer: &mut W,
    decoy_metadata: &VaultMetadata,
    hidden_metadata: &VaultMetadata,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    allow_custom_stealth_kdf: bool,
    threads: usize,
    decoy_progress: impl FnMut(u64),
    hidden_progress: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(HiddenEncryptSummary, EncryptVerificationMaterial), CryptoError> {
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    if opts.reed_solomon {
        crate::rs::validate_mode(opts.stealth)?;
        let (aead_threads, rs_threads) =
            crate::pipeline::split_nested_threads(threads, opts.chunk_size);
        let mut rs = crate::RsEncoderWriter::with_threads(writer, rs_threads)?;
        let (summary, material) = encrypt_hidden_inner(
            decoy_reader,
            hidden_reader,
            &mut rs,
            decoy_metadata,
            hidden_metadata,
            decoy_password,
            hidden_password,
            opts,
            allow_custom_stealth_kdf,
            aead_threads,
            decoy_progress,
            hidden_progress,
            cancel,
        )?;
        if crate::vault::is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        rs.finish().map_err(|e| {
            if crate::vault::is_cancelled(cancel) {
                CryptoError::Cancelled
            } else {
                e.into()
            }
        })?;
        Ok((summary, material))
    } else {
        encrypt_hidden_inner(
            decoy_reader,
            hidden_reader,
            writer,
            decoy_metadata,
            hidden_metadata,
            decoy_password,
            hidden_password,
            opts,
            allow_custom_stealth_kdf,
            threads,
            decoy_progress,
            hidden_progress,
            cancel,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn encrypt_hidden_inner<R1: Read, R2: Read, W: Write>(
    decoy_reader: &mut R1,
    hidden_reader: &mut R2,
    writer: &mut W,
    decoy_metadata: &VaultMetadata,
    hidden_metadata: &VaultMetadata,
    decoy_password: &[u8],
    hidden_password: &[u8],
    opts: &HiddenEncryptOptions,
    allow_custom_stealth_kdf: bool,
    threads: usize,
    decoy_progress: impl FnMut(u64),
    hidden_progress: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<(HiddenEncryptSummary, EncryptVerificationMaterial), CryptoError> {
    if decoy_password.is_empty() || hidden_password.is_empty() {
        return Err(CryptoError::InvalidFormat(
            "decoy and hidden passwords cannot be empty".into(),
        ));
    }
    if passwords_equal_ct(decoy_password, hidden_password) {
        return Err(CryptoError::InvalidFormat(
            "decoy and hidden passwords must be different".into(),
        ));
    }
    if opts.chunk_size < MIN_CHUNK_SIZE || opts.chunk_size > MAX_CHUNK_SIZE {
        return Err(CryptoError::InvalidFormat(format!(
            "chunk_size {} outside [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]",
            opts.chunk_size
        )));
    }
    if !(MIN_CONTAINER_SIZE..=MAX_CONTAINER_SIZE).contains(&opts.container_size_bytes) {
        return Err(CryptoError::InvalidFormat(format!(
            "container_size {} outside [{MIN_CONTAINER_SIZE}, {MAX_CONTAINER_SIZE}]",
            opts.container_size_bytes
        )));
    }
    if opts.stealth && !allow_custom_stealth_kdf && opts.kdf != crate::STEALTH_KDF_PARAMS {
        return Err(CryptoError::InvalidFormat(
            "Stealth vaults require the fixed STEALTH_KDF_PARAMS profile (64 MiB / 3 iterations / 4 lanes)".into(),
        ));
    }
    opts.kdf.validate()?;

    let outer_opts = EncryptOptions {
        reed_solomon: false,
        stealth: opts.stealth,
        kdf: opts.kdf,
        chunk_size: opts.chunk_size,
        recovery_key: opts.decoy_recovery_key.clone(),
        keyfile_hash: opts.decoy_keyfile_hash.clone(),
        compressed: opts.decoy_compressed,
        container_size_bytes: Some(opts.container_size_bytes),
    };

    let mut cw = CountingWriter::new(writer);
    let outer_out = encrypt_outer_stream_raw(
        decoy_reader,
        &mut cw,
        decoy_metadata,
        decoy_password,
        &outer_opts,
        allow_custom_stealth_kdf,
        threads,
        decoy_progress,
        cancel,
    )?;
    let decoy_summary = outer_out.summary;
    let outer_kek = outer_out.outer_kek;
    let outer_dek = outer_out.outer_dek;
    let container_salt = outer_out
        .container_salt
        .ok_or_else(|| CryptoError::InvalidFormat("container_salt missing for container".into()))?;
    let hidden_end_limit = opts
        .container_size_bytes
        .saturating_sub(HIDDEN_MINI_HEADER_WIRE_SIZE as u64);

    let outer_end = cw.written;
    if outer_end >= hidden_end_limit {
        return Err(CryptoError::InvalidFormat(format!(
            "decoy compartment ({outer_end} bytes) leaves no room in {} byte container",
            opts.container_size_bytes
        )));
    }

    let hidden_meta_json = crate::header::metadata_json(hidden_metadata)?;
    let hidden_meta_ct_len = (hidden_meta_json.len() + AES_TAG_SIZE) as u64;
    let available_after_outer = hidden_end_limit - outer_end;
    let pre_pad = choose_hidden_pre_pad(
        available_after_outer,
        hidden_metadata,
        hidden_meta_ct_len,
        opts.chunk_size,
    );
    write_random_padding(&mut cw, pre_pad, cancel)?;

    let hidden_data_offset = cw.written;
    let hidden_dek = random_dek();
    let hidden_ctx = hidden_payload_context(
        opts.chunk_size,
        opts.hidden_compressed,
        opts.container_size_bytes,
        &container_salt,
        hidden_data_offset,
    );

    let mut hidden_meta_nonce = [0u8; AES_NONCE_SIZE];
    OsRng.fill_bytes(&mut hidden_meta_nonce);
    let hidden_cipher =
        Aes256Gcm::new_from_slice(hidden_dek.as_bytes()).map_err(|_| CryptoError::CryptoFailure)?;
    let enc_hidden_meta = hidden_cipher
        .encrypt(
            Nonce::from_slice(&hidden_meta_nonce),
            Payload {
                msg: &hidden_meta_json,
                aad: &hidden_ctx,
            },
        )
        .map_err(|_| CryptoError::CryptoFailure)?;

    if cw.written.saturating_add(enc_hidden_meta.len() as u64) > hidden_end_limit {
        return Err(CryptoError::InvalidFormat(format!(
            "decoy + hidden compartments exceed {} byte container capacity",
            opts.container_size_bytes
        )));
    }
    cw.write_all(&enc_hidden_meta)?;

    let stream_prefix = derive_stream_nonce_prefix(&hidden_dek, &hidden_ctx)?;
    let remaining_for_hidden = hidden_end_limit - cw.written;
    let (hidden_total_bytes, chunk_idx) = encrypt_chunks_pipeline(
        hidden_reader,
        &mut cw,
        &hidden_dek,
        &hidden_ctx,
        &stream_prefix,
        opts.chunk_size,
        FrameMaskMode::Hidden,
        Some((remaining_for_hidden, opts.container_size_bytes)),
        threads,
        hidden_progress,
        cancel,
    )?;

    let hidden_data_len = cw.written - hidden_data_offset;
    let trailing_pad = hidden_end_limit.saturating_sub(cw.written);
    write_random_padding(&mut cw, trailing_pad, cancel)?;

    let mut hidden_flags = 0u8;
    if opts.hidden_compressed {
        hidden_flags |= HIDDEN_FLAG_COMPRESSED;
    }
    if opts.hidden_keyfile_hash.is_some() {
        hidden_flags |= HIDDEN_FLAG_HAS_KEYFILE;
    }

    let mini_plain = encode_mini_header(
        hidden_flags,
        opts.chunk_size,
        crate::header::metadata_len(enc_hidden_meta.len())?,
        hidden_data_offset,
        hidden_data_len,
        &hidden_dek,
        &hidden_meta_nonce,
    );
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let mini_kek = derive_hidden_kek(
        hidden_password,
        &container_salt,
        &opts.kdf,
        opts.hidden_keyfile_hash.as_ref(),
    )?;
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let mini_aad = mini_header_aad(
        opts.container_size_bytes,
        &container_salt,
        opts.hidden_keyfile_hash.is_some(),
    );
    let mut mini_nonce = [0u8; AES_NONCE_SIZE];
    OsRng.fill_bytes(&mut mini_nonce);
    let mini_cipher =
        Aes256Gcm::new_from_slice(mini_kek.as_bytes()).map_err(|_| CryptoError::CryptoFailure)?;
    let mini_ct = mini_cipher
        .encrypt(
            Nonce::from_slice(&mini_nonce),
            Payload {
                msg: mini_plain.as_ref(),
                aad: &mini_aad,
            },
        )
        .map_err(|_| CryptoError::CryptoFailure)?;

    cw.write_all(&mini_nonce)?;
    cw.write_all(&mini_ct)?;
    cw.flush()?;

    let expected_outer_bytes = decoy_summary.bytes_encrypted;
    let material = EncryptVerificationMaterial {
        reed_solomon: opts.reed_solomon,
        stealth: opts.stealth,
        chunk_size: opts.chunk_size,
        container_size: Some(opts.container_size_bytes),
        outer_kek,
        outer_dek,
        recovery_key: opts.decoy_recovery_key.clone(),
        has_keyfile: opts.decoy_keyfile_hash.is_some(),
        expected_outer_bytes,
        hidden: Some(HiddenVerificationMaterial {
            mini_kek,
            hidden_dek,
            has_keyfile: opts.hidden_keyfile_hash.is_some(),
            expected_hidden_bytes: hidden_total_bytes,
        }),
    };
    Ok((
        HiddenEncryptSummary {
            decoy: decoy_summary,
            hidden_bytes_encrypted: hidden_total_bytes,
            hidden_chunks_written: chunk_idx,
            container_size: opts.container_size_bytes,
        },
        material,
    ))
}

pub(crate) struct HiddenContainer<'a> {
    pub salt: [u8; SALT_SIZE],
    pub size: u64,
    pub kdf: KdfParams,
    /// The public vault ID is available only for ordinary v5 containers.
    pub public_id: Option<&'a str>,
    pub min_offset: u64,
}

pub(crate) fn try_unlock_hidden<R: Read + Seek>(
    reader: &mut R,
    container: HiddenContainer<'_>,
    password: &[u8],
    keyfile_hash: Option<&SecretKey>,
    cancel: Option<&AtomicBool>,
) -> Result<UnlockedVault, CryptoError> {
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let container_size = container.size;
    let hdr_len = container.min_offset;
    if password.is_empty() || container_size < hdr_len + HIDDEN_MINI_HEADER_WIRE_SIZE as u64 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let container_salt = container.salt;

    let mini_offset = container_size - HIDDEN_MINI_HEADER_WIRE_SIZE as u64;
    reader.seek(SeekFrom::Start(mini_offset))?;
    let mut wire = [0u8; HIDDEN_MINI_HEADER_WIRE_SIZE];
    reader.read_exact(&mut wire).map_err(|e| {
        if crate::vault::is_cancelled(cancel) {
            CryptoError::Cancelled
        } else if e.kind() == io::ErrorKind::UnexpectedEof {
            CryptoError::AuthenticationFailed
        } else {
            CryptoError::Io(e)
        }
    })?;

    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let mini_kek = derive_hidden_kek(password, &container_salt, &container.kdf, keyfile_hash)?;
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let mini_aad = mini_header_aad(container_size, &container_salt, keyfile_hash.is_some());
    let mini_cipher =
        Aes256Gcm::new_from_slice(mini_kek.as_bytes()).map_err(|_| CryptoError::CryptoFailure)?;
    let mini_plain = Zeroizing::new(
        mini_cipher
            .decrypt(
                Nonce::from_slice(&wire[..AES_NONCE_SIZE]),
                Payload {
                    msg: &wire[AES_NONCE_SIZE..],
                    aad: &mini_aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );

    let decoded = decode_mini_header(&mini_plain)?;
    if decoded.has_keyfile != keyfile_hash.is_some() {
        return Err(CryptoError::AuthenticationFailed);
    }

    let hidden_end = decoded
        .hidden_data_offset
        .checked_add(decoded.hidden_data_len)
        .ok_or(CryptoError::AuthenticationFailed)?;
    let min_data_len = (decoded.encrypted_meta_len as u64) + 5 + (AES_TAG_SIZE as u64);
    if decoded.hidden_data_offset < hdr_len
        || decoded.hidden_data_len < min_data_len
        || hidden_end > mini_offset
    {
        return Err(CryptoError::AuthenticationFailed);
    }

    let hidden_ctx = hidden_payload_context(
        decoded.chunk_size,
        decoded.compressed,
        container_size,
        &container_salt,
        decoded.hidden_data_offset,
    );

    reader.seek(SeekFrom::Start(decoded.hidden_data_offset))?;
    let mut enc_meta = vec![0u8; decoded.encrypted_meta_len as usize];
    reader.read_exact(&mut enc_meta).map_err(|e| {
        if crate::vault::is_cancelled(cancel) {
            CryptoError::Cancelled
        } else if e.kind() == io::ErrorKind::UnexpectedEof {
            CryptoError::AuthenticationFailed
        } else {
            CryptoError::Io(e)
        }
    })?;

    let cipher = Aes256Gcm::new_from_slice(decoded.hidden_dek.as_bytes())
        .map_err(|_| CryptoError::CryptoFailure)?;
    let meta_plain = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&decoded.hidden_meta_nonce),
                Payload {
                    msg: &enc_meta,
                    aad: &hidden_ctx,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    let metadata: VaultMetadata = serde_json::from_slice(&meta_plain)
        .map_err(|e| CryptoError::InvalidFormat(format!("invalid hidden metadata JSON: {e}")))?;

    Ok(UnlockedVault::Hidden {
        info: VaultInfo {
            has_reed_solomon: false,
            rs_repaired_bytes: 0,
            is_stealth: container.public_id.is_none(),
            version: VAULT_VERSION,
            vault_id: container.public_id.map_or_else(
                || crate::stealth::id_string(&hidden_ctx[..16]),
                str::to_owned,
            ),
            cipher: crate::constants::CHUNKED_CIPHER_NAME.into(),
            chunk_size: decoded.chunk_size,
            has_recovery: false,
            has_keyfile: decoded.has_keyfile,
            compressed: decoded.compressed,
            argon_memory_kib: container.kdf.memory_kib,
            argon_iterations: container.kdf.iterations,
            argon_parallelism: container.kdf.parallelism,
            container_size: Some(container_size),
            is_hidden_compartment: true,
            metadata,
        },

        hidden_dek: decoded.hidden_dek,
        hidden_ctx,
        chunk_size: decoded.chunk_size,
        hidden_data_offset: decoded.hidden_data_offset,
        hidden_data_len: decoded.hidden_data_len,
        encrypted_meta_len: decoded.encrypted_meta_len,
    })
}

/// Transparently unlock either the outer compartment or (on a padded container)
/// a hidden compartment using seekable I/O, revealing zero existence clues on failure.
pub fn unlock_seekable<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
) -> Result<UnlockedVault, CryptoError> {
    unlock_seekable_with_kdf(reader, auth, &crate::STEALTH_KDF_PARAMS)
}

pub fn unlock_seekable_with_kdf<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
) -> Result<UnlockedVault, CryptoError> {
    unlock_seekable_with_kdf_and_threads(reader, auth, stealth_kdf, 0)
}

pub fn unlock_seekable_with_kdf_and_threads<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    threads: usize,
) -> Result<UnlockedVault, CryptoError> {
    unlock_seekable_with_kdf_threads_and_cancel(reader, auth, stealth_kdf, threads, None)
}

pub fn unlock_seekable_with_kdf_threads_and_cancel<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<UnlockedVault, CryptoError> {
    unlock_seekable_with_options(reader, auth, stealth_kdf, threads, false, cancel)
}

/// Transparently unlock a standard, padded, hidden, Stealth, or Reed-Solomon vault with
/// explicit policy control over expensive header KDF parameters (`allow_expensive_kdf`).
pub fn unlock_seekable_with_options<'a, R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    threads: usize,
    allow_expensive_kdf: impl Into<crate::header::KdfPolicy<'a>>,
    cancel: Option<&AtomicBool>,
) -> Result<UnlockedVault, CryptoError> {
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let has_rs = match crate::rs::probe_rs_header(reader) {
        Ok(v) => v,
        Err(_) if crate::vault::is_cancelled(cancel) => return Err(CryptoError::Cancelled),
        Err(e) => return Err(e.into()),
    };
    if has_rs {
        if crate::vault::is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        let mut rs = match crate::rs::BorrowedCancelRsReader::with_threads_and_cancel(
            reader, threads, cancel,
        ) {
            Ok(r) => r,
            Err(_) if crate::vault::is_cancelled(cancel) => return Err(CryptoError::Cancelled),
            Err(e) => return Err(e.into()),
        };
        let inner = unlock_inner(
            &mut rs,
            auth,
            stealth_kdf,
            true,
            allow_expensive_kdf,
            cancel,
        )?;
        Ok(UnlockedVault::ReedSolomon {
            inner: Box::new(inner),
            repaired: rs.repaired_bytes(),
        })
    } else {
        unlock_inner(
            reader,
            auth,
            stealth_kdf,
            false,
            allow_expensive_kdf,
            cancel,
        )
    }
}

fn unlock_inner<'a, R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    rs: bool,
    allow_expensive_kdf: impl Into<crate::header::KdfPolicy<'a>>,
    cancel: Option<&AtomicBool>,
) -> Result<UnlockedVault, CryptoError> {
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0; 4];
    reader.read_exact(&mut magic).map_err(|e| {
        if crate::vault::is_cancelled(cancel) {
            CryptoError::Cancelled
        } else {
            crate::stealth::map_eof(e)
        }
    })?;
    reader.seek(SeekFrom::Start(0))?;
    if magic != crate::VAULT_MAGIC {
        if rs {
            return Err(CryptoError::InvalidFormat(
                "expected RPMV inside Reed-Solomon envelope".into(),
            ));
        }
        return crate::stealth::unlock(reader, auth, stealth_kdf, cancel);
    }
    let (header, enc_meta, hdr_len) = match read_header_and_meta(reader) {
        Ok(v) => v,
        Err(_) if crate::vault::is_cancelled(cancel) => return Err(CryptoError::Cancelled),
        Err(e) => return Err(e),
    };
    let stream_len = reader.seek(SeekFrom::End(0))?;
    if let Some(target_size) = header.container_size {
        if stream_len != target_size {
            return Err(CryptoError::AuthenticationFailed);
        }
    }
    reader.seek(SeekFrom::Start(hdr_len))?;

    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    let outer_err = match unlock_dek_with_policy(&header, auth, allow_expensive_kdf) {
        Ok(dek) => {
            if crate::vault::is_cancelled(cancel) {
                return Err(CryptoError::Cancelled);
            }
            let metadata = decrypt_metadata(&dek, &header, &enc_meta)?;
            return Ok(UnlockedVault::Outer {
                header,
                dek,
                metadata,
                hdr_len,
            });
        }
        Err(err @ CryptoError::ExpensiveKdf { .. }) => return Err(err),
        Err(err) => err,
    };

    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    if let (
        Some(target_size),
        Auth::Password {
            password,
            keyfile_hash,
        },
    ) = (header.container_size, auth)
    {
        match try_unlock_hidden(
            reader,
            HiddenContainer {
                salt: header
                    .container_salt_bytes()?
                    .ok_or(CryptoError::AuthenticationFailed)?,
                size: target_size,
                kdf: header.kdf_params(),
                public_id: Some(&header.vault_id),
                min_offset: hdr_len,
            },
            password,
            keyfile_hash,
            cancel,
        ) {
            Ok(hidden) => return Ok(hidden),
            Err(CryptoError::Cancelled) => return Err(CryptoError::Cancelled),
            Err(_) => {}
        }
    }

    Err(outer_err)
}

/// Inspect a vault header/metadata transparently across standard, padded, and hidden vaults.
pub fn inspect_header_seekable<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
) -> Result<VaultInfo, CryptoError> {
    inspect_header_seekable_with_kdf(reader, auth, &crate::STEALTH_KDF_PARAMS)
}

pub fn inspect_header_seekable_with_kdf<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
) -> Result<VaultInfo, CryptoError> {
    inspect_header_seekable_with_kdf_and_threads(reader, auth, stealth_kdf, 0)
}

pub fn inspect_header_seekable_with_kdf_and_threads<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    threads: usize,
) -> Result<VaultInfo, CryptoError> {
    inspect_header_seekable_with_kdf_threads_and_cancel(reader, auth, stealth_kdf, threads, None)
}

pub fn inspect_header_seekable_with_kdf_threads_and_cancel<R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<VaultInfo, CryptoError> {
    inspect_header_seekable_with_options(reader, auth, stealth_kdf, threads, false, cancel)
}

pub fn inspect_header_seekable_with_options<'a, R: Read + Seek>(
    reader: &mut R,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    threads: usize,
    allow_expensive_kdf: impl Into<crate::header::KdfPolicy<'a>>,
    cancel: Option<&AtomicBool>,
) -> Result<VaultInfo, CryptoError> {
    Ok(unlock_seekable_with_options(
        reader,
        auth,
        stealth_kdf,
        threads,
        allow_expensive_kdf,
        cancel,
    )?
    .vault_info())
}

/// Decrypt the chunked payload of an already-unlocked outer or hidden compartment.
pub fn decrypt_unlocked_stream<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    unlocked: &UnlockedVault,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    decrypt_unlocked_stream_with_threads(reader, writer, unlocked, 0, progress_cb, cancel)
}

/// Decrypt the chunked payload of an already-unlocked vault using `threads` pipeline workers (`0` = auto).
pub fn decrypt_unlocked_stream_with_threads<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    unlocked: &UnlockedVault,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    if let UnlockedVault::ReedSolomon { inner, .. } = unlocked {
        let (aead_threads, rs_threads) =
            crate::pipeline::split_nested_threads(threads, inner.chunk_size());
        let mut rs = match crate::rs::BorrowedCancelRsReader::with_threads_and_cancel(
            reader, rs_threads, cancel,
        ) {
            Ok(r) => r,
            Err(_) if crate::vault::is_cancelled(cancel) => return Err(CryptoError::Cancelled),
            Err(e) => return Err(e.into()),
        };
        decrypt_inner(
            &mut rs,
            true,
            writer,
            inner,
            aead_threads,
            progress_cb,
            cancel,
        )
    } else {
        decrypt_inner(
            reader,
            false,
            writer,
            unlocked,
            threads,
            progress_cb,
            cancel,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_inner<R: Read + Seek, W: Write>(
    reader: &mut R,
    scan_padding: bool,
    writer: &mut W,
    unlocked: &UnlockedVault,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<u64, CryptoError> {
    let finish_padding = |reader: &mut R, left, target, cancel: Option<&AtomicBool>| {
        if scan_padding {
            return crate::vault::skip_exact(reader, left, cancel);
        }
        if crate::vault::is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        match reader.seek(SeekFrom::End(0)) {
            _ if crate::vault::is_cancelled(cancel) => Err(CryptoError::Cancelled),
            Ok(size) if size == target => Ok(()),
            Ok(_) => Err(CryptoError::AuthenticationFailed),
            Err(e) => Err(e.into()),
        }
    };
    match unlocked {
        UnlockedVault::ReedSolomon { .. } => Err(CryptoError::InvalidFormat(
            "nested Reed-Solomon envelope".into(),
        )),
        UnlockedVault::Outer {
            header,
            dek,
            hdr_len,
            ..
        } => {
            reader.seek(SeekFrom::Start(*hdr_len))?;
            crate::vault::decrypt_outer_chunks(
                reader,
                finish_padding,
                writer,
                header.chunk_size,
                header.container_size,
                *hdr_len,
                dek,
                header.payload_context()?,
                false,
                threads,
                progress_cb,
                cancel,
            )
        }
        UnlockedVault::Stealth {
            info,
            dek,
            ctx,
            payload_offset,
        } => {
            reader.seek(SeekFrom::Start(*payload_offset))?;
            crate::vault::decrypt_outer_chunks(
                reader,
                finish_padding,
                writer,
                info.chunk_size,
                info.container_size,
                *payload_offset,
                dek,
                *ctx,
                true,
                threads,
                progress_cb,
                cancel,
            )
        }
        UnlockedVault::Hidden {
            hidden_dek,
            hidden_ctx,
            chunk_size,
            hidden_data_offset,
            hidden_data_len,
            encrypted_meta_len,
            ..
        } => {
            let meta_bytes = *encrypted_meta_len as u64;
            let payload_len = hidden_data_len
                .checked_sub(meta_bytes)
                .ok_or(CryptoError::AuthenticationFailed)?;
            reader.seek(SeekFrom::Start(*hidden_data_offset + meta_bytes))?;
            let prefix = derive_stream_nonce_prefix(hidden_dek, hidden_ctx)?;

            let (total_bytes, _consumed) = decrypt_chunks_pipeline(
                reader,
                writer,
                hidden_dek,
                hidden_ctx,
                &prefix,
                *chunk_size,
                FrameMaskMode::Hidden,
                Some(payload_len),
                threads,
                progress_cb,
                cancel,
            )?;

            if crate::vault::is_cancelled(cancel) {
                return Err(CryptoError::Cancelled);
            }
            writer.flush().map_err(|e| {
                if crate::vault::is_cancelled(cancel) {
                    CryptoError::Cancelled
                } else {
                    e.into()
                }
            })?;
            Ok(total_bytes)
        }
    }
}

/// Transparently unlock and stream-decrypt a standard, padded, or hidden vault.
pub fn decrypt_stream_seekable<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth: Auth<'_>,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<VaultMetadata, CryptoError> {
    decrypt_stream_seekable_with_kdf_and_threads(
        reader,
        writer,
        auth,
        &crate::STEALTH_KDF_PARAMS,
        0,
        progress_cb,
        cancel,
    )
}

/// Transparently unlock and stream-decrypt using `threads` pipeline workers (`0` = auto).
pub fn decrypt_stream_seekable_with_threads<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth: Auth<'_>,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<VaultMetadata, CryptoError> {
    decrypt_stream_seekable_with_kdf_and_threads(
        reader,
        writer,
        auth,
        &crate::STEALTH_KDF_PARAMS,
        threads,
        progress_cb,
        cancel,
    )
}

pub fn decrypt_stream_seekable_with_kdf<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<VaultMetadata, CryptoError> {
    decrypt_stream_seekable_with_kdf_and_threads(
        reader,
        writer,
        auth,
        stealth_kdf,
        0,
        progress_cb,
        cancel,
    )
}

pub fn decrypt_stream_seekable_with_kdf_and_threads<R: Read + Seek, W: Write>(
    reader: &mut R,
    writer: &mut W,
    auth: Auth<'_>,
    stealth_kdf: &KdfParams,
    threads: usize,
    progress_cb: impl FnMut(u64),
    cancel: Option<&AtomicBool>,
) -> Result<VaultMetadata, CryptoError> {
    let unlocked =
        unlock_seekable_with_kdf_threads_and_cancel(reader, auth, stealth_kdf, threads, cancel)?;
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    decrypt_unlocked_stream_with_threads(reader, writer, &unlocked, threads, progress_cb, cancel)?;
    Ok(unlocked.metadata().clone())
}

/// Re-read a freshly written vault from `reader` and verify on-disk headers, key slots,
/// encrypted metadata, every AEAD chunk through the final frame, exact container size / EOF,
/// Reed-Solomon parity (requiring zero repaired bytes on a fresh write), and any hidden
/// compartment — without re-running Argon2id.
pub fn verify_encrypted_vault_reader<R: Read + Seek>(
    reader: &mut R,
    material: &EncryptVerificationMaterial,
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }
    if material.reed_solomon {
        let has_rs = match crate::rs::probe_rs_header(reader) {
            Ok(v) => v,
            Err(_) if crate::vault::is_cancelled(cancel) => return Err(CryptoError::Cancelled),
            Err(e) => return Err(e.into()),
        };
        if !has_rs {
            return Err(CryptoError::AuthenticationFailed);
        }
        let (aead_threads, rs_threads) =
            crate::pipeline::split_nested_threads(threads, material.chunk_size);
        let mut rs = match crate::rs::BorrowedCancelRsReader::with_threads_and_cancel(
            reader, rs_threads, cancel,
        ) {
            Ok(r) => r,
            Err(_) if crate::vault::is_cancelled(cancel) => return Err(CryptoError::Cancelled),
            Err(e) => return Err(e.into()),
        };
        verify_inner(&mut rs, material, aead_threads, cancel)?;
        if rs.repaired_bytes() > 0 {
            return Err(CryptoError::InvalidFormat(format!(
                "post-encryption verification detected {} corrupted byte(s) inside Reed-Solomon envelope",
                rs.repaired_bytes()
            )));
        }
        Ok(())
    } else {
        verify_inner(reader, material, threads, cancel)
    }
}

fn verify_inner<R: Read + Seek>(
    reader: &mut R,
    material: &EncryptVerificationMaterial,
    threads: usize,
    cancel: Option<&AtomicBool>,
) -> Result<(), CryptoError> {
    if crate::vault::is_cancelled(cancel) {
        return Err(CryptoError::Cancelled);
    }

    let (unlocked_outer, container_info) = if material.stealth {
        let (unlocked, salt, size) = crate::stealth::unlock_with_kek(
            reader,
            &material.outer_kek,
            &material.outer_dek,
            material.has_keyfile,
            material.recovery_key.as_ref(),
            cancel,
        )?;
        let container_info = match material.container_size {
            Some(expected_sz) => {
                if size != expected_sz {
                    return Err(CryptoError::AuthenticationFailed);
                }
                Some((
                    salt,
                    expected_sz,
                    (SALT_SIZE + 2 * (AES_NONCE_SIZE + 80 + AES_TAG_SIZE)) as u64,
                ))
            }
            None => None,
        };
        (unlocked, container_info)
    } else {
        reader.seek(SeekFrom::Start(0))?;
        let (header, enc_meta, hdr_len) = match read_header_and_meta(reader) {
            Ok(v) => v,
            Err(_) if crate::vault::is_cancelled(cancel) => return Err(CryptoError::Cancelled),
            Err(e) => return Err(e),
        };
        if header.has_keyfile() != material.has_keyfile
            || header.has_recovery() != material.recovery_key.is_some()
            || header.container_size != material.container_size
        {
            return Err(CryptoError::AuthenticationFailed);
        }
        let stream_len = reader.seek(SeekFrom::End(0))?;
        let container_info = if let Some(target_size) = header.container_size {
            if stream_len != target_size {
                return Err(CryptoError::AuthenticationFailed);
            }
            let salt = header
                .container_salt_bytes()?
                .ok_or(CryptoError::AuthenticationFailed)?;
            Some((salt, target_size, hdr_len))
        } else {
            None
        };

        let payload_ctx = header.payload_context()?;
        let salt = header.password_salt()?;
        let aad = password_slot_aad(
            &payload_ctx,
            &salt,
            &header.kdf_params(),
            material.has_keyfile,
        );
        let dek = unwrap_dek(&material.outer_kek, &header.password_slot, &aad)?;
        if !ct_bytes_eq(dek.as_bytes(), material.outer_dek.as_bytes()) {
            return Err(CryptoError::AuthenticationFailed);
        }
        if let Some(rk) = material.recovery_key.as_ref() {
            let rec_dek = unlock_dek(&header, Auth::RecoveryKey(rk))?;
            if !ct_bytes_eq(rec_dek.as_bytes(), material.outer_dek.as_bytes()) {
                return Err(CryptoError::AuthenticationFailed);
            }
        }
        let metadata = decrypt_metadata(&dek, &header, &enc_meta)?;
        (
            UnlockedVault::Outer {
                header,
                dek,
                metadata,
                hdr_len,
            },
            container_info,
        )
    };

    // Post-write verification must read back all padding, even without RS.
    let outer_bytes = decrypt_inner(
        reader,
        true,
        &mut io::sink(),
        &unlocked_outer,
        threads,
        |_| {},
        cancel,
    )?;
    if outer_bytes != material.expected_outer_bytes {
        return Err(CryptoError::AuthenticationFailed);
    }

    if let Some(hidden) = &material.hidden {
        if crate::vault::is_cancelled(cancel) {
            return Err(CryptoError::Cancelled);
        }
        let (container_salt, container_size, min_offset) =
            container_info.ok_or(CryptoError::AuthenticationFailed)?;
        if container_size < min_offset + HIDDEN_MINI_HEADER_WIRE_SIZE as u64 {
            return Err(CryptoError::AuthenticationFailed);
        }
        let mini_offset = container_size - HIDDEN_MINI_HEADER_WIRE_SIZE as u64;
        reader.seek(SeekFrom::Start(mini_offset))?;
        let mut wire = [0u8; HIDDEN_MINI_HEADER_WIRE_SIZE];
        reader.read_exact(&mut wire).map_err(|e| {
            if crate::vault::is_cancelled(cancel) {
                CryptoError::Cancelled
            } else if e.kind() == io::ErrorKind::UnexpectedEof {
                CryptoError::AuthenticationFailed
            } else {
                CryptoError::Io(e)
            }
        })?;

        let mini_aad = mini_header_aad(container_size, &container_salt, hidden.has_keyfile);
        let mini_cipher = Aes256Gcm::new_from_slice(hidden.mini_kek.as_bytes())
            .map_err(|_| CryptoError::CryptoFailure)?;
        let mini_plain = Zeroizing::new(
            mini_cipher
                .decrypt(
                    Nonce::from_slice(&wire[..AES_NONCE_SIZE]),
                    Payload {
                        msg: &wire[AES_NONCE_SIZE..],
                        aad: &mini_aad,
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?,
        );
        let decoded = decode_mini_header(&mini_plain)?;
        if decoded.has_keyfile != hidden.has_keyfile
            || !ct_bytes_eq(decoded.hidden_dek.as_bytes(), hidden.hidden_dek.as_bytes())
        {
            return Err(CryptoError::AuthenticationFailed);
        }
        let hidden_end = decoded
            .hidden_data_offset
            .checked_add(decoded.hidden_data_len)
            .ok_or(CryptoError::AuthenticationFailed)?;
        let min_data_len = (decoded.encrypted_meta_len as u64) + 5 + (AES_TAG_SIZE as u64);
        if decoded.hidden_data_offset < min_offset
            || decoded.hidden_data_len < min_data_len
            || hidden_end > mini_offset
        {
            return Err(CryptoError::AuthenticationFailed);
        }
        let hidden_ctx = hidden_payload_context(
            decoded.chunk_size,
            decoded.compressed,
            container_size,
            &container_salt,
            decoded.hidden_data_offset,
        );
        reader.seek(SeekFrom::Start(decoded.hidden_data_offset))?;
        let mut enc_meta = vec![0u8; decoded.encrypted_meta_len as usize];
        reader.read_exact(&mut enc_meta).map_err(|e| {
            if crate::vault::is_cancelled(cancel) {
                CryptoError::Cancelled
            } else if e.kind() == io::ErrorKind::UnexpectedEof {
                CryptoError::AuthenticationFailed
            } else {
                CryptoError::Io(e)
            }
        })?;
        let cipher = Aes256Gcm::new_from_slice(decoded.hidden_dek.as_bytes())
            .map_err(|_| CryptoError::CryptoFailure)?;
        let meta_plain = Zeroizing::new(
            cipher
                .decrypt(
                    Nonce::from_slice(&decoded.hidden_meta_nonce),
                    Payload {
                        msg: &enc_meta,
                        aad: &hidden_ctx,
                    },
                )
                .map_err(|_| CryptoError::AuthenticationFailed)?,
        );
        let metadata: VaultMetadata = serde_json::from_slice(&meta_plain).map_err(|e| {
            CryptoError::InvalidFormat(format!("invalid hidden metadata JSON: {e}"))
        })?;

        let unlocked_hidden = UnlockedVault::Hidden {
            info: VaultInfo {
                has_reed_solomon: material.reed_solomon,
                rs_repaired_bytes: 0,
                is_stealth: material.stealth,
                version: VAULT_VERSION,
                vault_id: crate::stealth::id_string(&hidden_ctx[..16]),
                cipher: crate::constants::CHUNKED_CIPHER_NAME.into(),
                chunk_size: decoded.chunk_size,
                has_recovery: false,
                has_keyfile: decoded.has_keyfile,
                compressed: decoded.compressed,
                argon_memory_kib: 0,
                argon_iterations: 0,
                argon_parallelism: 0,
                container_size: Some(container_size),
                is_hidden_compartment: true,
                metadata,
            },
            hidden_dek: decoded.hidden_dek,
            hidden_ctx,
            chunk_size: decoded.chunk_size,
            hidden_data_offset: decoded.hidden_data_offset,
            hidden_data_len: decoded.hidden_data_len,
            encrypted_meta_len: decoded.encrypted_meta_len,
        };
        let hidden_bytes = decrypt_inner(
            reader,
            true,
            &mut io::sink(),
            &unlocked_hidden,
            threads,
            |_| {},
            cancel,
        )?;
        if hidden_bytes != hidden.expected_hidden_bytes {
            return Err(CryptoError::AuthenticationFailed);
        }
    }

    Ok(())
}

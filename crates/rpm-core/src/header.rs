//! Vault Format v5 header serialization, AAD construction, and key-slot unwrapping.

use std::io::{Read, Write};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::constants::{
    AES_KEY_SIZE, AES_NONCE_SIZE, AES_TAG_SIZE, ALL_KNOWN_FLAGS, CHUNKED_CIPHER_NAME,
    FLAG_COMPRESSED, FLAG_HAS_KEYFILE, FLAG_HAS_RECOVERY, KDF_NAME, MAX_CHUNK_SIZE,
    MAX_CONTAINER_SIZE, MAX_HEADER_SIZE, MIN_CHUNK_SIZE, MIN_CONTAINER_SIZE, SALT_SIZE,
    VAULT_MAGIC, VAULT_VERSION,
};
use crate::error::CryptoError;
use crate::kdf::{derive_kek, derive_recovery_kek, KdfParams};
use crate::mem::SecretKey;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileManifestEntry {
    pub path: String,
    pub size: u64,
    #[serde(default)]
    pub modified_unix: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultMetadata {
    pub filename: String,
    pub source_type: String,
    pub original_size: u64,
    pub file_count: u64,
    pub created_at: String,
    pub compressed: bool,
    #[serde(default)]
    pub files: Vec<FileManifestEntry>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HeaderKdf {
    pub algorithm: String,
    pub salt: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeySlot {
    pub nonce: String,
    pub wrapped_dek: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecoverySlot {
    pub salt: String,
    pub nonce: String,
    pub wrapped_dek: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultHeader {
    pub version: u8,
    pub vault_id: String,
    pub cipher: String,
    pub chunk_size: u32,
    pub flags: u8,
    pub kdf: HeaderKdf,
    pub password_slot: KeySlot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_slot: Option<RecoverySlot>,
    pub meta_nonce: String,
    pub encrypted_meta_len: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_salt: Option<String>,
}

impl VaultHeader {
    pub fn has_recovery(&self) -> bool {
        (self.flags & FLAG_HAS_RECOVERY) != 0 && self.recovery_slot.is_some()
    }

    pub fn has_keyfile(&self) -> bool {
        (self.flags & FLAG_HAS_KEYFILE) != 0
    }

    pub fn is_compressed(&self) -> bool {
        (self.flags & FLAG_COMPRESSED) != 0
    }

    pub fn kdf_params(&self) -> KdfParams {
        KdfParams {
            memory_kib: self.kdf.memory_kib,
            iterations: self.kdf.iterations,
            parallelism: self.kdf.parallelism,
        }
    }

    pub fn password_salt(&self) -> Result<[u8; SALT_SIZE], CryptoError> {
        decode_fixed::<SALT_SIZE>(&self.kdf.salt, "kdf.salt")
    }

    pub fn container_salt_bytes(&self) -> Result<Option<[u8; SALT_SIZE]>, CryptoError> {
        match (&self.container_size, &self.container_salt) {
            (Some(_), Some(b64)) => Ok(Some(decode_fixed::<SALT_SIZE>(b64, "container_salt")?)),
            (None, None) => Ok(None),
            _ => Err(CryptoError::InvalidFormat(
                "header container_size inconsistent with container_salt".into(),
            )),
        }
    }

    pub fn payload_context(&self) -> Result<[u8; 32], CryptoError> {
        let container_salt = self.container_salt_bytes()?;
        Ok(payload_context_with_container(
            self.version,
            &self.cipher,
            self.chunk_size,
            self.is_compressed(),
            &self.vault_id,
            self.container_size,
            container_salt.as_ref(),
        ))
    }
}

pub fn decode_fixed<const N: usize>(b64: &str, field: &str) -> Result<[u8; N], CryptoError> {
    let raw = B64
        .decode(b64)
        .map_err(|_| CryptoError::InvalidFormat(format!("invalid base64 in {field}")))?;
    raw.try_into()
        .map_err(|_| CryptoError::InvalidFormat(format!("invalid length for {field}")))
}

/// Cryptographic domain context binding all immutable Vault v5 payload
/// parameters (`version`, `cipher`, `chunk_size`, `compressed`, `vault_id`) to
/// metadata, key slots, stream nonce prefix, and every chunk AAD.
pub fn payload_context(
    version: u8,
    cipher: &str,
    chunk_size: u32,
    compressed: bool,
    vault_id: &str,
) -> [u8; 32] {
    payload_context_with_container(
        version, cipher, chunk_size, compressed, vault_id, None, None,
    )
}

/// Container-aware domain context. Identical to [`payload_context`] when
/// `container_size` / `container_salt` are `None` for backwards compatibility.
pub fn payload_context_with_container(
    version: u8,
    cipher: &str,
    chunk_size: u32,
    compressed: bool,
    vault_id: &str,
    container_size: Option<u64>,
    container_salt: Option<&[u8; SALT_SIZE]>,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RPMV5-CTX");
    h.update([version]);
    h.update((cipher.len() as u32).to_be_bytes());
    h.update(cipher.as_bytes());
    h.update(chunk_size.to_be_bytes());
    h.update([u8::from(compressed)]);
    h.update(vault_id.as_bytes());
    if let (Some(sz), Some(csalt)) = (container_size, container_salt) {
        h.update(b"RPMV5-CONTAINER");
        h.update(sz.to_be_bytes());
        h.update(csalt);
    }
    h.finalize().into()
}

pub fn password_slot_aad(
    payload_ctx: &[u8; 32],
    salt: &[u8; SALT_SIZE],
    kdf: &KdfParams,
    has_keyfile: bool,
) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RPMV5-PW-SLOT");
    h.update(payload_ctx);
    h.update(salt);
    h.update(kdf.memory_kib.to_be_bytes());
    h.update(kdf.iterations.to_be_bytes());
    h.update(kdf.parallelism.to_be_bytes());
    h.update([u8::from(has_keyfile)]);
    h.finalize().into()
}

pub fn recovery_slot_aad(payload_ctx: &[u8; 32], rec_salt: &[u8; SALT_SIZE]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"RPMV5-REC-SLOT");
    h.update(payload_ctx);
    h.update(rec_salt);
    h.finalize().into()
}

pub fn wrap_dek(kek: &SecretKey, dek: &SecretKey, aad: &[u8]) -> Result<KeySlot, CryptoError> {
    let mut nonce_bytes = [0u8; AES_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher =
        Aes256Gcm::new_from_slice(kek.as_bytes()).map_err(|_| CryptoError::CryptoFailure)?;
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: dek.as_bytes(),
                aad,
            },
        )
        .map_err(|_| CryptoError::CryptoFailure)?;
    Ok(KeySlot {
        nonce: B64.encode(nonce_bytes),
        wrapped_dek: B64.encode(ct),
    })
}

pub fn unwrap_dek(kek: &SecretKey, slot: &KeySlot, aad: &[u8]) -> Result<SecretKey, CryptoError> {
    let nonce = decode_fixed::<AES_NONCE_SIZE>(&slot.nonce, "slot.nonce")?;
    let wrapped = B64
        .decode(&slot.wrapped_dek)
        .map_err(|_| CryptoError::InvalidFormat("invalid wrapped_dek base64".into()))?;
    let cipher =
        Aes256Gcm::new_from_slice(kek.as_bytes()).map_err(|_| CryptoError::CryptoFailure)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &wrapped, aad })
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    SecretKey::from_slice(&plain).ok_or(CryptoError::AuthenticationFailed)
}

pub(crate) fn build_password_slot_kdf_and_kek(
    dek: &SecretKey,
    password: &[u8],
    kdf: &KdfParams,
    keyfile_hash: Option<&SecretKey>,
    payload_ctx: &[u8; 32],
) -> Result<(HeaderKdf, KeySlot, SecretKey), CryptoError> {
    let mut salt = Zeroizing::new([0u8; SALT_SIZE]);
    OsRng.fill_bytes(salt.as_mut());
    let kek = derive_kek(password, &salt, kdf, keyfile_hash)?;
    let aad = password_slot_aad(payload_ctx, &salt, kdf, keyfile_hash.is_some());
    let slot = wrap_dek(&kek, dek, &aad)?;
    let hdr_kdf = HeaderKdf {
        algorithm: KDF_NAME.to_string(),
        salt: B64.encode(*salt),
        memory_kib: kdf.memory_kib,
        iterations: kdf.iterations,
        parallelism: kdf.parallelism,
    };
    Ok((hdr_kdf, slot, kek))
}

pub fn build_password_slot_and_kdf(
    dek: &SecretKey,
    password: &[u8],
    kdf: &KdfParams,
    keyfile_hash: Option<&SecretKey>,
    payload_ctx: &[u8; 32],
) -> Result<(HeaderKdf, KeySlot), CryptoError> {
    let (hdr_kdf, slot, _kek) =
        build_password_slot_kdf_and_kek(dek, password, kdf, keyfile_hash, payload_ctx)?;
    Ok((hdr_kdf, slot))
}

pub fn build_recovery_slot(
    dek: &SecretKey,
    recovery_entropy: &SecretKey,
    payload_ctx: &[u8; 32],
) -> Result<RecoverySlot, CryptoError> {
    let mut rec_salt = Zeroizing::new([0u8; SALT_SIZE]);
    OsRng.fill_bytes(rec_salt.as_mut());
    let rec_kek = derive_recovery_kek(recovery_entropy, &rec_salt)?;
    let aad = recovery_slot_aad(payload_ctx, &rec_salt);
    let slot = wrap_dek(&rec_kek, dek, &aad)?;
    Ok(RecoverySlot {
        salt: B64.encode(*rec_salt),
        nonce: slot.nonce,
        wrapped_dek: slot.wrapped_dek,
    })
}

fn metadata_limit() -> CryptoError {
    CryptoError::InvalidFormat("Vault metadata exceeds 1 MiB. Split the input into smaller sets. / Kasa üst verisi 1 MiB sınırını aşıyor. Kaynakları daha küçük gruplara ayırın.".into())
}

pub(crate) fn metadata_len(len: usize) -> Result<u32, CryptoError> {
    if !(AES_TAG_SIZE..=MAX_HEADER_SIZE).contains(&len) {
        return Err(metadata_limit());
    }
    u32::try_from(len).map_err(|_| metadata_limit())
}

// Bound every write and scrub the old allocation on growth, leaving room for the tag.
pub(crate) fn metadata_json(metadata: &VaultMetadata) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    struct Bounded(Zeroizing<Vec<u8>>);
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > MAX_HEADER_SIZE - AES_TAG_SIZE - self.0.len() {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            let needed = self.0.len() + bytes.len() + AES_TAG_SIZE;
            if needed > self.0.capacity() {
                let mut larger = Zeroizing::new(Vec::with_capacity(
                    needed.max(self.0.capacity() * 2).min(MAX_HEADER_SIZE),
                ));
                larger.extend_from_slice(&self.0);
                self.0 = larger;
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = Bounded(Zeroizing::new(Vec::with_capacity(
        (256 + metadata.files.len().saturating_mul(96).min(MAX_HEADER_SIZE)).min(MAX_HEADER_SIZE),
    )));
    serde_json::to_writer(&mut out, metadata).map_err(|_| metadata_limit())?;
    Ok(out.0)
}

pub fn encrypt_metadata(
    dek: &SecretKey,
    metadata: &VaultMetadata,
    payload_ctx: &[u8; 32],
) -> Result<([u8; AES_NONCE_SIZE], Vec<u8>), CryptoError> {
    let mut meta_json = metadata_json(metadata)?;
    let mut nonce = [0u8; AES_NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    let cipher =
        Aes256Gcm::new_from_slice(dek.as_bytes()).map_err(|_| CryptoError::CryptoFailure)?;
    cipher
        .encrypt_in_place(Nonce::from_slice(&nonce), payload_ctx, &mut *meta_json)
        .map_err(|_| CryptoError::CryptoFailure)?;
    Ok((nonce, std::mem::take(&mut *meta_json)))
}

pub fn decrypt_metadata(
    dek: &SecretKey,
    header: &VaultHeader,
    encrypted_meta: &[u8],
) -> Result<VaultMetadata, CryptoError> {
    let nonce = decode_fixed::<AES_NONCE_SIZE>(&header.meta_nonce, "meta_nonce")?;
    let payload_ctx = header.payload_context()?;
    let cipher =
        Aes256Gcm::new_from_slice(dek.as_bytes()).map_err(|_| CryptoError::CryptoFailure)?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: encrypted_meta,
                    aad: &payload_ctx,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    serde_json::from_slice(&plain)
        .map_err(|e| CryptoError::InvalidFormat(format!("invalid metadata JSON: {e}")))
}

pub fn write_header_and_meta(
    writer: &mut impl Write,
    header: &VaultHeader,
    encrypted_meta: &[u8],
) -> Result<(), CryptoError> {
    validate_header(header)?;
    if metadata_len(encrypted_meta.len())? != header.encrypted_meta_len {
        return Err(CryptoError::InvalidFormat(
            "encrypted_meta_len mismatch / üst veri boyutu uyuşmuyor".into(),
        ));
    }
    let json_bytes =
        serde_json::to_vec(header).map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
    if json_bytes.len() > MAX_HEADER_SIZE {
        return Err(CryptoError::InvalidFormat(
            "header exceeds maximum allowed size".into(),
        ));
    }
    let header_len = u32::try_from(json_bytes.len()).map_err(|_| metadata_limit())?;
    writer.write_all(&VAULT_MAGIC)?;
    writer.write_all(&[VAULT_VERSION])?;
    writer.write_all(&header_len.to_be_bytes())?;
    writer.write_all(&json_bytes)?;
    writer.write_all(encrypted_meta)?;
    Ok(())
}

fn read_exact_header(reader: &mut impl Read, buf: &mut [u8], msg: &str) -> Result<(), CryptoError> {
    reader.read_exact(buf).map_err(|e| {
        if e.kind() == std::io::ErrorKind::UnexpectedEof {
            CryptoError::InvalidFormat(msg.into())
        } else {
            CryptoError::Io(e)
        }
    })
}

pub fn read_header_and_meta(
    reader: &mut impl Read,
) -> Result<(VaultHeader, Vec<u8>, u64), CryptoError> {
    let mut magic = [0u8; 4];
    read_exact_header(reader, &mut magic, "file too short for vault header")?;
    if magic != VAULT_MAGIC {
        return Err(CryptoError::InvalidFormat("invalid magic bytes".into()));
    }

    let mut ver = [0u8; 1];
    read_exact_header(reader, &mut ver, "truncated vault version")?;
    if ver[0] != VAULT_VERSION {
        return Err(CryptoError::UnsupportedVersion(ver[0]));
    }

    let mut len_buf = [0u8; 4];
    read_exact_header(reader, &mut len_buf, "truncated vault header length")?;
    let hlen = u32::from_be_bytes(len_buf) as usize;
    if hlen == 0 || hlen > MAX_HEADER_SIZE {
        return Err(CryptoError::InvalidFormat(format!(
            "invalid header length {hlen}"
        )));
    }

    let mut hdr_bytes = vec![0u8; hlen];
    read_exact_header(reader, &mut hdr_bytes, "truncated vault header JSON")?;
    let header: VaultHeader = serde_json::from_slice(&hdr_bytes)
        .map_err(|e| CryptoError::InvalidFormat(format!("corrupt header JSON: {e}")))?;

    validate_header(&header)?;

    let mlen = header.encrypted_meta_len as usize;
    let mut enc_meta = vec![0u8; mlen];
    read_exact_header(reader, &mut enc_meta, "truncated encrypted metadata block")?;
    let total_header_bytes = 4 + 1 + 4 + (hlen as u64) + (mlen as u64);
    Ok((header, enc_meta, total_header_bytes))
}

pub fn validate_header(header: &VaultHeader) -> Result<(), CryptoError> {
    if header.version != VAULT_VERSION {
        return Err(CryptoError::UnsupportedVersion(header.version));
    }
    if header.cipher != CHUNKED_CIPHER_NAME {
        return Err(CryptoError::InvalidFormat(format!(
            "unsupported cipher: {}",
            header.cipher
        )));
    }
    if (header.flags & !ALL_KNOWN_FLAGS) != 0 {
        return Err(CryptoError::InvalidFormat(format!(
            "unsupported header flags: {:#x}",
            header.flags
        )));
    }
    let has_recovery_flag = (header.flags & FLAG_HAS_RECOVERY) != 0;
    if has_recovery_flag != header.recovery_slot.is_some() {
        return Err(CryptoError::InvalidFormat(
            "header recovery flag inconsistent with recovery_slot".into(),
        ));
    }
    if header.kdf.algorithm != KDF_NAME {
        return Err(CryptoError::InvalidFormat(format!(
            "unsupported KDF: {}",
            header.kdf.algorithm
        )));
    }
    header.kdf_params().validate()?;
    if header.chunk_size < MIN_CHUNK_SIZE || header.chunk_size > MAX_CHUNK_SIZE {
        return Err(CryptoError::InvalidFormat(format!(
            "chunk_size {} outside [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]",
            header.chunk_size
        )));
    }
    metadata_len(header.encrypted_meta_len as usize)?;
    if !(16..=128).contains(&header.vault_id.len())
        || !header
            .vault_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CryptoError::InvalidFormat("invalid vault_id".into()));
    }
    if let Some(sz) = header.container_size {
        if !(MIN_CONTAINER_SIZE..=MAX_CONTAINER_SIZE).contains(&sz) {
            return Err(CryptoError::InvalidFormat(format!(
                "container_size {sz} outside [{MIN_CONTAINER_SIZE}, {MAX_CONTAINER_SIZE}]"
            )));
        }
    }
    let _ = header.container_salt_bytes()?;
    Ok(())
}

/// Find key slots that can never be unwrapped, without any credentials.
/// This is not part of [`validate_header`]: one damaged slot must not stop the other from
/// opening the vault.
pub(crate) fn check_key_slots(header: &VaultHeader) -> Result<(), CryptoError> {
    const WRAPPED: usize = AES_KEY_SIZE + AES_TAG_SIZE;
    decode_fixed::<SALT_SIZE>(&header.kdf.salt, "kdf.salt")?;
    decode_fixed::<AES_NONCE_SIZE>(&header.password_slot.nonce, "password_slot.nonce")?;
    decode_fixed::<WRAPPED>(
        &header.password_slot.wrapped_dek,
        "password_slot.wrapped_dek",
    )?;
    if let Some(slot) = &header.recovery_slot {
        decode_fixed::<SALT_SIZE>(&slot.salt, "recovery_slot.salt")?;
        decode_fixed::<AES_NONCE_SIZE>(&slot.nonce, "recovery_slot.nonce")?;
        decode_fixed::<WRAPPED>(&slot.wrapped_dek, "recovery_slot.wrapped_dek")?;
    }
    decode_fixed::<AES_NONCE_SIZE>(&header.meta_nonce, "meta_nonce")?;
    Ok(())
}

pub fn random_dek() -> SecretKey {
    let mut raw = Zeroizing::new([0u8; AES_KEY_SIZE]);
    OsRng.fill_bytes(raw.as_mut());
    SecretKey::new(*raw)
}

pub fn random_vault_id() -> String {
    let mut raw = [0u8; 16];
    OsRng.fill_bytes(&mut raw);
    crate::stealth::id_string(&raw)
}

#[derive(Clone, Copy)]
pub enum Auth<'a> {
    Password {
        password: &'a [u8],
        keyfile_hash: Option<&'a SecretKey>,
    },
    RecoveryKey(&'a SecretKey),
}

/// One interactive approval, bound to the actual v5 header used for derivation.
/// Keep a separate instance per input. A refusal records a request, never a grant.
#[derive(Debug, Default)]
pub struct KdfConsent {
    approved: Option<[u8; 32]>,
    pending: std::cell::Cell<Option<[u8; 32]>>,
}
impl KdfConsent {
    pub fn pending(&self) -> bool {
        self.pending.get().is_some()
    }
    pub fn confirm(&mut self) {
        if let Some(header) = self.pending.take() {
            self.approved = Some(header)
        }
    }
}
#[derive(Clone, Copy)]
pub enum KdfPolicy<'a> {
    Explicit(bool),
    Interactive(&'a KdfConsent),
}
impl From<bool> for KdfPolicy<'_> {
    fn from(value: bool) -> Self {
        Self::Explicit(value)
    }
}
impl KdfPolicy<'_> {
    /// Check the authenticated source header before deriving a password key
    /// after recovery unlock. Interactive consent is bound to this header.
    pub fn check_header(self, header: &VaultHeader) -> Result<(), CryptoError> {
        header
            .kdf_params()
            .check_unconfirmed_limits(header.container_size.is_some(), self.allows(header)?)
    }

    fn allows(self, header: &VaultHeader) -> Result<bool, CryptoError> {
        match self {
            Self::Explicit(allowed) => Ok(allowed),
            Self::Interactive(consent) => {
                if !header.kdf_params().exceeds_unconfirmed_limits() {
                    return Ok(false);
                }
                let mut hash = Sha256::new();
                serde_json::to_writer(&mut hash, header)
                    .map_err(|e| CryptoError::InvalidFormat(e.to_string()))?;
                let digest: [u8; 32] = hash.finalize().into();
                let allowed = consent.approved == Some(digest);
                if !allowed {
                    consent.pending.set(Some(digest));
                }
                Ok(allowed)
            }
        }
    }
}

pub fn unlock_dek(header: &VaultHeader, auth: Auth<'_>) -> Result<SecretKey, CryptoError> {
    unlock_dek_with_policy(header, auth, false)
}

pub fn unlock_dek_with_policy<'a>(
    header: &VaultHeader,
    auth: Auth<'_>,
    allow_expensive_kdf: impl Into<crate::header::KdfPolicy<'a>>,
) -> Result<SecretKey, CryptoError> {
    let payload_ctx = header.payload_context()?;
    match auth {
        Auth::Password {
            password,
            keyfile_hash,
        } => {
            let kdf = header.kdf_params();
            allow_expensive_kdf.into().check_header(header)?;
            if header.has_keyfile() && keyfile_hash.is_none() {
                return Err(CryptoError::KeyfileRequired);
            }
            if !header.has_keyfile() && keyfile_hash.is_some() {
                return Err(CryptoError::AuthenticationFailed);
            }
            let salt = header.password_salt()?;
            let kek = derive_kek(password, &salt, &kdf, keyfile_hash)?;
            let aad = password_slot_aad(&payload_ctx, &salt, &kdf, header.has_keyfile());
            unwrap_dek(&kek, &header.password_slot, &aad)
        }
        Auth::RecoveryKey(entropy) => {
            let rec_slot = header.recovery_slot.as_ref().ok_or_else(|| {
                CryptoError::InvalidFormat("this vault has no recovery slot".into())
            })?;
            let rec_salt = decode_fixed::<SALT_SIZE>(&rec_slot.salt, "recovery_slot.salt")?;
            let rec_kek = derive_recovery_kek(entropy, &rec_salt)?;
            let aad = recovery_slot_aad(&payload_ctx, &rec_salt);
            let slot = KeySlot {
                nonce: rec_slot.nonce.clone(),
                wrapped_dek: rec_slot.wrapped_dek.clone(),
            };
            unwrap_dek(&rec_kek, &slot, &aad)
        }
    }
}

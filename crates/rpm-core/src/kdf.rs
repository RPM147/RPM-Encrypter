//! Argon2id + HKDF-SHA256 key derivation and streaming keyfile hashing.

use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::constants::{
    DEFAULT_ARGON_ITERATIONS, DEFAULT_ARGON_MEMORY_KIB, DEFAULT_ARGON_PARALLELISM, SALT_SIZE,
};
use crate::error::CryptoError;
use crate::mem::SecretKey;

/// Default unconfirmed Argon2id ceiling when unlocking untrusted vault headers (DoS protection).
/// Parameters above these bounds (up to the format ceiling of 4 GiB / 64 / 64) require explicit
/// caller opt-in (`--allow-expensive-kdf` in CLI or confirmation dialog in GUI).
pub const UNCONFIRMED_MAX_KDF_MEMORY_KIB: u32 = 1024 * 1024; // 1 GiB
pub const UNCONFIRMED_MAX_KDF_ITERATIONS: u32 = 16;
pub const UNCONFIRMED_MAX_KDF_PARALLELISM: u32 = 16;

/// OWASP minimum recommended Argon2id baseline for creating new vaults / rekeying (`19 MiB / 2 / 1`).
/// Decryption keeps `8 MiB / 1 / 1` acceptance for legacy vaults and fast integration tests.
pub const MIN_ENCRYPT_KDF_MEMORY_KIB: u32 = 19 * 1024; // 19 MiB
pub const MIN_ENCRYPT_KDF_ITERATIONS: u32 = 2;
pub const MIN_ENCRYPT_KDF_PARALLELISM: u32 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::owasp_default()
    }
}

impl KdfParams {
    pub const fn owasp_default() -> Self {
        Self {
            memory_kib: DEFAULT_ARGON_MEMORY_KIB,
            iterations: DEFAULT_ARGON_ITERATIONS,
            parallelism: DEFAULT_ARGON_PARALLELISM,
        }
    }

    /// Preserve stronger legacy settings when rotating a password without an override.
    pub fn for_rekey(self) -> Self {
        Self {
            memory_kib: self.memory_kib.max(MIN_ENCRYPT_KDF_MEMORY_KIB),
            iterations: self.iterations.max(MIN_ENCRYPT_KDF_ITERATIONS),
            parallelism: self.parallelism.max(MIN_ENCRYPT_KDF_PARALLELISM),
        }
    }

    pub fn fast_test() -> Self {
        Self {
            memory_kib: 8192,
            iterations: 1,
            parallelism: 1,
        }
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if !(8192..=4 * 1024 * 1024).contains(&self.memory_kib) {
            return Err(CryptoError::InvalidFormat(format!(
                "invalid Argon2 memory_kib: {}",
                self.memory_kib
            )));
        }
        if !(1..=64).contains(&self.iterations) {
            return Err(CryptoError::InvalidFormat(format!(
                "invalid Argon2 iterations: {}",
                self.iterations
            )));
        }
        if !(1..=64).contains(&self.parallelism) {
            return Err(CryptoError::InvalidFormat(format!(
                "invalid Argon2 parallelism: {}",
                self.parallelism
            )));
        }
        if self.memory_kib < 8 * self.parallelism {
            return Err(CryptoError::InvalidFormat(format!(
                "Argon2 memory_kib ({}) must be at least 8 * parallelism ({})",
                self.memory_kib,
                8 * self.parallelism
            )));
        }
        Ok(())
    }

    /// Enforce OWASP minimum Argon2id floor (`19 MiB` RAM, `2` iterations, `1` lane)
    /// for creating or rekeying production vaults.
    pub fn validate_for_encrypt(&self) -> Result<(), CryptoError> {
        self.validate()?;
        if self.memory_kib < MIN_ENCRYPT_KDF_MEMORY_KIB {
            return Err(CryptoError::InvalidFormat(format!(
                "Argon2 memory_kib ({}) is below OWASP encryption minimum ({MIN_ENCRYPT_KDF_MEMORY_KIB} KiB)",
                self.memory_kib
            )));
        }
        if self.iterations < MIN_ENCRYPT_KDF_ITERATIONS {
            return Err(CryptoError::InvalidFormat(format!(
                "Argon2 iterations ({}) is below OWASP encryption minimum ({MIN_ENCRYPT_KDF_ITERATIONS})",
                self.iterations
            )));
        }
        if self.parallelism < MIN_ENCRYPT_KDF_PARALLELISM {
            return Err(CryptoError::InvalidFormat(format!(
                "Argon2 parallelism ({}) is below minimum ({MIN_ENCRYPT_KDF_PARALLELISM})",
                self.parallelism
            )));
        }
        Ok(())
    }

    /// Returns `true` when this KDF profile exceeds the default unconfirmed unlock ceiling
    /// (`1 GiB` RAM, `16` iterations, `16` lanes).
    pub const fn exceeds_unconfirmed_limits(&self) -> bool {
        self.memory_kib > UNCONFIRMED_MAX_KDF_MEMORY_KIB
            || self.iterations > UNCONFIRMED_MAX_KDF_ITERATIONS
            || self.parallelism > UNCONFIRMED_MAX_KDF_PARALLELISM
    }

    /// Validate format bounds and enforce the unconfirmed KDF DoS ceiling unless
    /// `allow_expensive` is `true`.
    pub fn check_unconfirmed_limits(
        &self,
        is_padded: bool,
        allow_expensive: bool,
    ) -> Result<(), CryptoError> {
        self.validate()?;
        if !allow_expensive && self.exceeds_unconfirmed_limits() {
            return Err(CryptoError::ExpensiveKdf {
                memory_kib: self.memory_kib,
                iterations: self.iterations,
                parallelism: self.parallelism,
                is_padded,
            });
        }
        Ok(())
    }
}

pub const MIN_KDF_BENCHMARK_TARGET_MS: u64 = 200;
pub const DEFAULT_KDF_BENCHMARK_TARGET_MS: u64 = 1000;
pub const MAX_KDF_BENCHMARK_TARGET_MS: u64 = 10_000;
pub const KDF_MEMORY_STEPS_KIB: [u32; 6] = [19_456, 32_768, 65_536, 131_072, 262_144, 524_288];

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct KdfBenchmarkResult {
    pub recommended: KdfParams,
    pub target_ms: u64,
    pub measured_ms: u64,
    pub probe_ms: u64,
    pub stealth_fixed: bool,
}

const PROBE: KdfParams = KdfParams {
    memory_kib: 32_768,
    iterations: 2,
    parallelism: DEFAULT_ARGON_PARALLELISM,
};

// Estimate the affordable KiB-passes, spending them on memory before extra passes.
fn benchmark_params(target_ms: u64, probe_ms: u64) -> KdfParams {
    let budget = target_ms * u64::from(PROBE.memory_kib * PROBE.iterations) / probe_ms.max(1);
    let memory_kib = KDF_MEMORY_STEPS_KIB
        .into_iter()
        .rev()
        .find(|&m| u64::from(m * MIN_ENCRYPT_KDF_ITERATIONS) <= budget)
        .unwrap_or(MIN_ENCRYPT_KDF_MEMORY_KIB);
    KdfParams {
        memory_kib,
        iterations: (budget / u64::from(memory_kib)).clamp(2, 12) as u32,
        ..PROBE
    }
}

/// Measure a standard vault profile. Stealth always uses its fixed profile.
/// Cancellation is observed between complete Argon2 invocations.
pub fn autotune_kdf_params(
    target_ms: u64,
    cancel: Option<&AtomicBool>,
) -> Result<KdfBenchmarkResult, CryptoError> {
    let target_ms = target_ms.clamp(MIN_KDF_BENCHMARK_TARGET_MS, MAX_KDF_BENCHMARK_TARGET_MS);
    let check_cancel = || {
        if cancel.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            Err(CryptoError::Cancelled)
        } else {
            Ok(())
        }
    };
    let password = Zeroizing::new([42u8; 32]);
    let measure = |params: &KdfParams| -> Result<u64, CryptoError> {
        check_cancel()?;
        let mut salt = [0; SALT_SIZE];
        OsRng.fill_bytes(&mut salt);
        let start = Instant::now();
        let _key = derive_kek(&password[..], &salt, params, None)?;
        let elapsed = start.elapsed().as_millis() as u64;
        check_cancel()?;
        Ok(elapsed)
    };
    let probe_ms = measure(&PROBE)?;
    let recommended = benchmark_params(target_ms, probe_ms);
    recommended.validate_for_encrypt()?;
    recommended.check_unconfirmed_limits(false, false)?;
    let measured_ms = measure(&recommended)?;
    Ok(KdfBenchmarkResult {
        recommended,
        target_ms,
        measured_ms,
        probe_ms,
        stealth_fixed: true,
    })
}

/// Stream any keyfile of arbitrary size through SHA-256 without buffering the file.
pub fn hash_keyfile_reader(reader: &mut impl Read) -> Result<SecretKey, CryptoError> {
    let mut hasher = Sha256::new();
    let mut buf = Zeroizing::new([0u8; 64 * 1024]);
    let mut total = 0usize;
    loop {
        let n = reader.read(&mut buf[..])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n;
    }
    if total == 0 {
        return Err(CryptoError::InvalidFormat("keyfile cannot be empty".into()));
    }
    let mut digest: [u8; 32] = hasher.finalize().into();
    let key = SecretKey::new(digest);
    digest.zeroize();
    Ok(key)
}

fn derive_kek_with_domain(
    password: &[u8],
    salt: &[u8; SALT_SIZE],
    params: &KdfParams,
    keyfile_hash: Option<&SecretKey>,
    hkdf_info: &[u8],
) -> Result<SecretKey, CryptoError> {
    params.validate()?;
    if password.is_empty() {
        return Err(CryptoError::InvalidFormat(
            "password cannot be empty".into(),
        ));
    }

    let argon_params = Params::new(
        params.memory_kib,
        params.iterations,
        params.parallelism,
        Some(32),
    )
    .map_err(|e| CryptoError::InvalidFormat(format!("invalid Argon2 params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);

    let mut raw = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, raw.as_mut())
        .map_err(|_| CryptoError::CryptoFailure)?;
    let raw_key = SecretKey::new(*raw);

    let hk_salt = keyfile_hash.map(|k| k.as_bytes().as_slice()).unwrap_or(&[]);
    let hk = Hkdf::<Sha256>::new(Some(hk_salt), raw_key.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(hkdf_info, out.as_mut())
        .map_err(|_| CryptoError::CryptoFailure)?;
    Ok(SecretKey::new(*out))
}

/// Derive a 32-byte KEK from `password`, `salt`, and optional `keyfile_hash`.
pub fn derive_kek(
    password: &[u8],
    salt: &[u8; SALT_SIZE],
    params: &KdfParams,
    keyfile_hash: Option<&SecretKey>,
) -> Result<SecretKey, CryptoError> {
    derive_kek_with_domain(password, salt, params, keyfile_hash, b"rpm-v5-kek")
}

/// Derive a domain-separated 32-byte KEK for opening a hidden compartment
/// using the outer container's `container_salt`.
pub fn derive_hidden_kek(
    password: &[u8],
    container_salt: &[u8; SALT_SIZE],
    params: &KdfParams,
    keyfile_hash: Option<&SecretKey>,
) -> Result<SecretKey, CryptoError> {
    let mut h = Sha256::new();
    h.update(b"RPMV5-HIDDEN-ARGON-SALT");
    h.update(container_salt);
    let mut derived_salt: [u8; SALT_SIZE] = h.finalize().into();
    let res = derive_kek_with_domain(
        password,
        &derived_salt,
        params,
        keyfile_hash,
        b"rpm-v5-hidden-kek",
    );
    derived_salt.zeroize();
    res
}

/// Derive a 32-byte recovery KEK from 32-byte BIP-39 entropy.
pub fn derive_recovery_kek(
    entropy: &SecretKey,
    salt: &[u8; SALT_SIZE],
) -> Result<SecretKey, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), entropy.as_bytes());
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(b"rpm-v5-recovery-kek", out.as_mut())
        .map_err(|_| CryptoError::CryptoFailure)?;
    Ok(SecretKey::new(*out))
}

/// Derive the immutable 7-byte AES-GCM chunk stream nonce prefix for a vault.
pub fn derive_stream_nonce_prefix(
    dek: &SecretKey,
    payload_ctx: &[u8; 32],
) -> Result<[u8; 7], CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(payload_ctx), dek.as_bytes());
    let mut prefix = [0u8; 7];
    hk.expand(b"rpm-v5-stream-nonce", &mut prefix)
        .map_err(|_| CryptoError::CryptoFailure)?;
    Ok(prefix)
}

/// Derive a 5-byte XOR mask for hidden chunk frame headers (`plain_len || final_flag`)
/// so hidden payload chunks remain indistinguishable from random container padding.
pub fn derive_hidden_frame_mask(
    dek: &SecretKey,
    hidden_ctx: &[u8; 32],
    chunk_idx: u32,
) -> Result<[u8; 5], CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(hidden_ctx), dek.as_bytes());
    expand_hidden_mask(&hk, chunk_idx)
}
pub(crate) fn expand_hidden_mask(
    hk: &Hkdf<Sha256>,
    chunk_idx: u32,
) -> Result<[u8; 5], CryptoError> {
    let mut info = [0u8; 28];
    info[..24].copy_from_slice(b"rpm-v5-hidden-frame-mask");
    info[24..28].copy_from_slice(&chunk_idx.to_be_bytes());
    let mut mask = [0u8; 5];
    hk.expand(&info, &mut mask)
        .map_err(|_| CryptoError::CryptoFailure)?;
    Ok(mask)
}

pub fn derive_stealth_kek(
    password: &[u8],
    salt: &[u8; SALT_SIZE],
    params: &KdfParams,
    keyfile_hash: Option<&SecretKey>,
) -> Result<SecretKey, CryptoError> {
    let mut argon_salt: [u8; SALT_SIZE] = Sha256::new()
        .chain_update(b"RPMV5-STEALTH-ARGON-SALT")
        .chain_update(salt)
        .finalize()
        .into();
    let res = derive_kek_with_domain(
        password,
        &argon_salt,
        params,
        keyfile_hash,
        b"rpm-v5-stealth-kek",
    );
    argon_salt.zeroize();
    res
}

pub fn derive_stealth_recovery_kek(
    entropy: &SecretKey,
    salt: &[u8; SALT_SIZE],
) -> Result<SecretKey, CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(salt), entropy.as_bytes());
    let mut key = Zeroizing::new([0; 32]);
    hk.expand(b"rpm-v5-stealth-recovery-kek", key.as_mut())
        .map_err(|_| CryptoError::CryptoFailure)?;
    Ok(SecretKey::new(*key))
}

pub fn derive_stealth_frame_mask(
    dek: &SecretKey,
    ctx: &[u8; 32],
    index: u32,
) -> Result<[u8; 5], CryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(ctx), dek.as_bytes());
    expand_stealth_mask(&hk, index)
}
pub(crate) fn expand_stealth_mask(hk: &Hkdf<Sha256>, index: u32) -> Result<[u8; 5], CryptoError> {
    let mut mask = [0; 5];
    hk.expand_multi_info(
        &[b"rpm-v5-stealth-frame-mask", &index.to_be_bytes()],
        &mut mask,
    )
    .map_err(|_| CryptoError::CryptoFailure)?;
    Ok(mask)
}

#[cfg(test)]
mod benchmark_tests {
    use super::*;

    #[test]
    fn benchmark_bounds_and_cancel() {
        assert!(matches!(
            autotune_kdf_params(u64::MAX, Some(&AtomicBool::new(true))),
            Err(CryptoError::Cancelled)
        ));
        let result = autotune_kdf_params(0, None).unwrap();
        assert_eq!(result.target_ms, MIN_KDF_BENCHMARK_TARGET_MS);
        assert!(result.stealth_fixed && result.measured_ms > 0 && result.probe_ms > 0);
        assert!(result.recommended.validate_for_encrypt().is_ok());
        assert!(!result.recommended.exceeds_unconfirmed_limits());
        assert_eq!(result.recommended.parallelism, 4);
        assert!(KDF_MEMORY_STEPS_KIB.contains(&result.recommended.memory_kib));
        assert_eq!(benchmark_params(200, 500).memory_kib, 19_456);
        assert_eq!(benchmark_params(200, 100).memory_kib, 65_536);
        assert_eq!(
            benchmark_params(10_000, 0),
            KdfParams {
                memory_kib: 524_288,
                iterations: 12,
                parallelism: 4
            }
        );
    }
}

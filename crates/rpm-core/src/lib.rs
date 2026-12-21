//! Pure-Rust Vault Format v5 cryptographic engine.

pub mod constants;
pub mod diff;
pub mod error;
pub mod header;
pub mod hidden;
pub mod kdf;
pub mod mem;
pub mod pipeline;
pub mod recovery;
pub mod rs;
pub mod shamir;
pub use shamir::*;
mod stealth;
pub use pipeline::{default_pipeline_threads, resolve_pipeline_threads, MAX_PIPELINE_THREADS};
pub use rs::{
    probe_rs_header, repair_vault_stream, repair_vault_stream_with_threads, RepairReport,
    RsEncoderWriter, RsSeekableReader,
};
pub mod vault;

pub use constants::{
    MAX_CONTAINER_SIZE, MIN_CONTAINER_SIZE, STEALTH_KDF_PARAMS, VAULT_MAGIC, VAULT_VERSION,
};
pub use diff::{diff_metadata, diff_metadata_with_options, ChangedEntry, DiffOptions, VaultDiff};
pub use error::CryptoError;
pub use header::{Auth, FileManifestEntry, VaultHeader, VaultMetadata};
pub use hidden::{
    decrypt_stream_seekable, decrypt_stream_seekable_with_kdf,
    decrypt_stream_seekable_with_kdf_and_threads, decrypt_stream_seekable_with_threads,
    decrypt_unlocked_stream, decrypt_unlocked_stream_with_threads, encrypt_hidden_stream,
    encrypt_hidden_stream_with_threads, encrypt_hidden_stream_with_threads_custom_stealth_kdf,
    encrypt_hidden_stream_with_threads_for_verify,
    encrypt_hidden_stream_with_threads_for_verify_custom_stealth_kdf, inspect_header_seekable,
    inspect_header_seekable_with_kdf, inspect_header_seekable_with_kdf_and_threads,
    inspect_header_seekable_with_kdf_threads_and_cancel, inspect_header_seekable_with_options,
    unlock_seekable, unlock_seekable_with_kdf, unlock_seekable_with_kdf_and_threads,
    unlock_seekable_with_kdf_threads_and_cancel, unlock_seekable_with_options,
    verify_encrypted_vault_reader, EncryptVerificationMaterial, HiddenEncryptOptions,
    HiddenEncryptSummary, UnlockedVault,
};
pub use kdf::{
    autotune_kdf_params, hash_keyfile_reader, KdfBenchmarkResult, KdfParams,
    DEFAULT_KDF_BENCHMARK_TARGET_MS, KDF_MEMORY_STEPS_KIB, MAX_KDF_BENCHMARK_TARGET_MS,
    MIN_ENCRYPT_KDF_ITERATIONS, MIN_ENCRYPT_KDF_MEMORY_KIB, MIN_ENCRYPT_KDF_PARALLELISM,
    MIN_KDF_BENCHMARK_TARGET_MS, UNCONFIRMED_MAX_KDF_ITERATIONS, UNCONFIRMED_MAX_KDF_MEMORY_KIB,
    UNCONFIRMED_MAX_KDF_PARALLELISM,
};
pub use mem::{SecretBuf, SecretKey};
pub use recovery::{
    diceware_entropy_bits, entropy_to_mnemonic, generate_diceware_passphrase,
    generate_recovery_entropy, mnemonic_to_entropy, parse_recovery_secret, DEFAULT_DICEWARE_WORDS,
    MAX_DICEWARE_WORDS, MIN_DICEWARE_WORDS,
};
pub use vault::{
    check_integrity, check_integrity_reader, check_integrity_reader_with_threads,
    check_integrity_reader_with_threads_and_cancel, check_integrity_with_threads,
    check_integrity_with_threads_and_cancel, decrypt_chunks_with_key, decrypt_chunks_with_key_at,
    decrypt_stream, decrypt_stream_with_threads, encrypt_stream, encrypt_stream_with_threads,
    encrypt_stream_with_threads_custom_stealth_kdf, encrypt_stream_with_threads_for_verify,
    encrypt_stream_with_threads_for_verify_custom_stealth_kdf, inspect_header, rekey_stream,
    rekey_stream_with_policy, EncryptOptions, EncryptSummary, IntegrityReport, RekeyOptions,
    VaultInfo,
};

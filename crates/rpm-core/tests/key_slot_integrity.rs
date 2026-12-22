//! A damaged key slot is reported by the passwordless check, and never locks out the other slot.
use rpm_core::{unlock_seekable, Auth, EncryptOptions, KdfParams};
use std::io::Cursor;

#[test]
fn damaged_slots_fail_the_structure_check_but_keep_the_other_slot_usable() {
    let recovery = rpm_core::generate_recovery_entropy();
    let opts = EncryptOptions {
        kdf: KdfParams::fast_test(),
        recovery_key: Some(recovery.clone()),
        compressed: false,
        ..Default::default()
    };
    let meta = rpm_core::VaultMetadata {
        filename: "a".into(),
        source_type: "file".into(),
        original_size: 4,
        file_count: 1,
        created_at: "2026-01-01T00:00:00Z".into(),
        compressed: false,
        files: Vec::new(),
    };
    let mut vault = Vec::new();
    rpm_core::encrypt_stream(
        &mut &b"data"[..],
        &mut vault,
        &meta,
        b"pw",
        &opts,
        |_| {},
        None,
    )
    .unwrap();
    let password = || Auth::Password {
        password: b"pw",
        keyfile_hash: None,
    };
    let check = |bytes: &[u8]| rpm_core::check_integrity_reader(&mut Cursor::new(bytes)).unwrap();
    assert!(check(&vault).ok);

    let header_len = u32::from_be_bytes(vault[5..9].try_into().unwrap()) as usize;
    let header: serde_json::Value = serde_json::from_slice(&vault[9..9 + header_len]).unwrap();
    for (slot, password_opens) in [("password_slot", false), ("recovery_slot", true)] {
        let wrapped = header[slot]["wrapped_dek"].as_str().unwrap().as_bytes();
        let at = vault
            .windows(wrapped.len())
            .position(|w| w == wrapped)
            .unwrap();
        let mut damaged = vault.clone();
        damaged[at] = b'!';
        let report = check(&damaged);
        assert!(!report.ok && report.message.contains(slot), "{report:?}");
        let opens = |auth| unlock_seekable(&mut Cursor::new(&damaged[..]), auth).is_ok();
        assert_eq!(opens(password()), password_opens);
        assert_eq!(opens(Auth::RecoveryKey(&recovery)), !password_opens);
    }
}

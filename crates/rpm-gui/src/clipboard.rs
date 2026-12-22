//! Security-hardened OS clipboard helpers for copied passwords and recovery phrases.
//!
//! - Uses `arboard` directly so Windows secrets are tagged with clipboard history,
//!   cloud-sync, and monitor exclusion formats (`CanIncludeInClipboardHistory = 0`,
//!   `CanUploadToCloudClipboard = 0`, `ExcludeClipboardContentFromMonitorProcessing`).
//! - Verifies the clipboard's SHA-256 digest before clearing so anything the user
//!   copied in the meantime is never clobbered.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ClearClipboardOutcome {
    /// Clipboard still held the copied secret and was cleared.
    Cleared,
    /// Clipboard content changed (or was already empty/non-text); left untouched.
    ChangedByUser,
    /// The clipboard could not be opened or cleared. It may still hold the secret.
    Unavailable,
}

/// Compute a zeroized SHA-256 digest of a copied secret for later equality checks
/// without retaining the plaintext secret in application state.
pub fn secret_digest(secret: &str) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(Sha256::digest(secret.as_bytes()).into())
}

pub fn digests_equal_ct(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure decision helper: return `true` only when the current clipboard text hashes
/// to the exact secret digest recorded at copy time.
pub fn should_clear_clipboard(current_text: Option<&str>, expected_hash: &[u8; 32]) -> bool {
    let Some(text) = current_text else {
        return false;
    };
    let current_hash = secret_digest(text);
    digests_equal_ct(&current_hash, expected_hash)
}

/// Write a secret to the OS clipboard with platform-native exclusion flags on Windows.
pub fn copy_secret_to_os_clipboard(secret: &str) -> Result<(), String> {
    let mut clipboard = arboard::Clipboard::new().map_err(|e| e.to_string())?;
    #[cfg(windows)]
    {
        use arboard::SetExtWindows;
        clipboard
            .set()
            .exclude_from_history()
            .exclude_from_cloud()
            .exclude_from_monitoring()
            .text(secret.to_owned())
            .map_err(|e| e.to_string())
    }
    #[cfg(not(windows))]
    {
        clipboard
            .set_text(secret.to_owned())
            .map_err(|e| e.to_string())
    }
}

/// Clear the OS clipboard ONLY if its current text still matches `expected_hash`.
pub fn clear_os_clipboard_if_matches(expected_hash: &[u8; 32]) -> ClearClipboardOutcome {
    let Ok(mut clipboard) = arboard::Clipboard::new() else {
        return ClearClipboardOutcome::Unavailable;
    };
    match clipboard.get_text() {
        Ok(current) => {
            let current = Zeroizing::new(current);
            if should_clear_clipboard(Some(current.as_str()), expected_hash) {
                if clipboard.clear().is_ok() || clipboard.set_text(String::new()).is_ok() {
                    ClearClipboardOutcome::Cleared
                } else {
                    ClearClipboardOutcome::Unavailable
                }
            } else {
                ClearClipboardOutcome::ChangedByUser
            }
        }
        Err(arboard::Error::ContentNotAvailable) => ClearClipboardOutcome::ChangedByUser,
        Err(_) => ClearClipboardOutcome::Unavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn should_clear_only_when_clipboard_still_matches_copied_secret() {
        let secret = "CorrectHorseBatteryStaple!42";
        let hash = secret_digest(secret);
        assert!(should_clear_clipboard(Some(secret), &hash));
        assert!(!should_clear_clipboard(
            Some("user copied something else"),
            &hash
        ));
        assert!(!should_clear_clipboard(Some(""), &hash));
        assert!(!should_clear_clipboard(None, &hash));
    }
}

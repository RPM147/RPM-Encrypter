//! Passwords that open an existing vault.
use super::{read_piped_secret, read_secret_line};
use rpm_core::{Auth, CryptoError, KdfParams, SecretKey};
use std::io::{BufRead, Write};
use std::path::Path;
use zeroize::Zeroizing;

/// Windows PowerShell can put this invisible character in front of piped text.
pub(super) const MARK: char = '\u{feff}';

pub(super) struct VaultPassword {
    text: Zeroizing<String>,
    had_mark: bool,
}

impl VaultPassword {
    pub fn read(prompt: &str, from_stdin: bool, stdin: &mut impl BufRead) -> Result<Self, String> {
        let (text, had_mark) = if from_stdin {
            read_piped_secret(stdin)?
        } else {
            (read_secret_line(prompt, false, false, stdin)?, false)
        };
        Ok(Self { text, had_mark })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The password for this vault. Versions before 4.10.4 made the mark part of a new
    /// password, so a vault that does not open without it is tried once more with it.
    pub fn for_vault(
        &self,
        vault: &Path,
        keyfile_hash: Option<&SecretKey>,
        kdf: &KdfParams,
        allow_expensive_kdf: bool,
        stderr: &mut impl Write,
    ) -> Zeroizing<String> {
        if !self.had_mark {
            return self.text.clone();
        }
        let opens = |password: &str| {
            let mut reader = rpm_storage::open_vault_reader(vault).ok()?;
            let auth = Auth::Password {
                password: password.as_bytes(),
                keyfile_hash,
            };
            match rpm_core::unlock_seekable_with_options(
                &mut reader,
                auth,
                kdf,
                0,
                allow_expensive_kdf,
                None,
            ) {
                Ok(_) => Some(true),
                Err(CryptoError::AuthenticationFailed) => Some(false),
                // The command itself reports any other problem.
                Err(_) => None,
            }
        };
        if opens(&self.text) == Some(false) {
            let mut marked =
                Zeroizing::new(String::with_capacity(MARK.len_utf8() + self.text.len()));
            marked.push(MARK);
            marked.push_str(&self.text);
            if opens(&marked) == Some(true) {
                let _ = writeln!(
                    stderr,
                    "Note: the password of {} begins with an invisible byte order mark that PowerShell added when it was set. It cannot be typed by hand. Set the password again with rekey, or encrypt again if rekey is not available.",
                    vault.display()
                );
                return marked;
            }
        }
        self.text.clone()
    }
}

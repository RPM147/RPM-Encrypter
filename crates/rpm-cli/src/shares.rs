use super::*;
use rpm_core::{
    combine_recovery_shares, decode_recovery_share, encode_recovery_share,
    looks_like_recovery_share, parse_recovery_secret, split_recovery_entropy, RecoveryShare,
};
use rpm_storage::{
    suggested_recovery_share_filename, write_recovery_share_card_html,
    write_recovery_share_card_html_new, RecoveryShareCardInfo,
};

#[derive(Subcommand, Debug)]
pub enum RecoveryShares {
    /// Divide a 24-word phrase. With no directories, print one share per line.
    Split {
        #[arg(long, value_parser = clap::value_parser!(u8).range(2..=255))]
        threshold: u8,
        #[arg(long, value_parser = clap::value_parser!(u8).range(2..=255))]
        shares: u8,
        #[arg(long)]
        out_dir: Option<PathBuf>,
        #[arg(long)]
        sheet_dir: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = RecoverySheetLang::En)]
        lang: RecoverySheetLang,
        #[arg(long)]
        vault_name: Option<String>,
        #[arg(long)]
        has_keyfile: bool,
        #[arg(long)]
        recovery_stdin: bool,
        #[arg(long)]
        force: bool,
    },
    /// Reconstruct a phrase from distinct shares of one set.
    Combine {
        /// Read all shares, one per line, until EOF.
        #[arg(long)]
        shares_stdin: bool,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        force: bool,
    },
}

fn validate(m: u8, n: u8) -> Result<(u8, u8), String> {
    if m < 2 || m > n {
        Err("expected 2 <= threshold <= shares <= 255".into())
    } else {
        Ok((m, n))
    }
}
pub(super) fn ratio(s: &str) -> Result<(u8, u8), String> {
    let err = "expected M/N with 2 <= M <= N <= 255";
    let (m, n) = s.split_once('/').ok_or(err)?;
    let number = |s: &str| {
        s.parse::<u8>()
            .ok()
            .filter(|n| n.to_string() == s)
            .ok_or(err)
    };
    validate(number(m)?, number(n)?)
}

pub(super) struct Plan<'a> {
    label: Option<&'a str>,
    total: u8,
    files: Vec<(u8, bool, PathBuf)>,
}
impl<'a> Plan<'a> {
    pub fn new(
        label: Option<&'a str>,
        total: u8,
        text: Option<&Path>,
        html: Option<&Path>,
    ) -> Self {
        let mut files = Vec::new();
        for (dir, card, ext) in [(text, false, "txt"), (html, true, "html")] {
            if let Some(dir) = dir {
                for i in 1..=total {
                    files.push((
                        i,
                        card,
                        dir.join(suggested_recovery_share_filename(label, i, total, ext)),
                    ));
                }
            }
        }
        Self {
            label,
            total,
            files,
        }
    }
    pub fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.files.iter().map(|f| &f.2)
    }
    pub fn prepare(&self, force: bool) -> Result<(), String> {
        let mut dirs = HashSet::new();
        let mut probed = HashSet::new();
        let mut seen = HashSet::new();
        for path in self.paths() {
            if !seen.insert(path_dedup_key(path)) {
                return Err("overlapping share files".into());
            }
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .ok_or("empty share directory")?;
            if dirs.insert(parent) && self.paths().any(|file| path_is_within_dir(parent, file)) {
                return Err("share directory overlaps a planned share file".into());
            }
            validate_recovery_target_once("recovery share", path, force, &mut probed)?;
        }
        Ok(())
    }
    pub fn publish(
        &self,
        shares: &[RecoveryShare],
        has_keyfile: bool,
        language: AppLanguage,
        force: bool,
        stdout: &mut impl Write,
    ) -> Result<(), StorageError> {
        debug_assert_eq!(shares.len(), self.total as usize);
        if self.files.is_empty() {
            for share in shares {
                writeln!(stdout, "{}", encode_recovery_share(share).as_str())?;
            }
            stdout.flush()?;
        }
        for (i, card, path) in &self.files {
            let share = &shares[*i as usize - 1];
            if *card {
                let info = RecoveryShareCardInfo {
                    share,
                    vault_label: self.label,
                    created_at_utc: None,
                    has_keyfile,
                    language,
                };
                if force {
                    write_recovery_share_card_html(path, &info)?;
                } else {
                    write_recovery_share_card_html_new(path, &info)?;
                }
            } else {
                write_recovery_text_file(path, &encode_recovery_share(share), force)?;
            }
        }
        Ok(())
    }
}

fn next_line(stdin: &mut impl BufRead) -> Result<Option<Zeroizing<String>>, StorageError> {
    let _waiting = super::interrupt::SecretInput::begin();
    let mut line = Zeroizing::new(String::with_capacity(256));
    loop {
        if stdin.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        if !line
            .trim_start()
            .trim_start_matches('\u{feff}')
            .trim()
            .is_empty()
        {
            return Ok(Some(line));
        }
        line.zeroize();
    }
}

fn prompt(
    label: &str,
    piped: bool,
    stdin: &mut impl BufRead,
) -> Result<Zeroizing<String>, StorageError> {
    if piped {
        return next_line(stdin)?.ok_or_else(|| {
            CryptoError::InvalidFormat("empty recovery input from stdin".into()).into()
        });
    }
    read_secret_line(label, false, false, stdin)
        .map_err(|msg| std::io::Error::new(std::io::ErrorKind::InvalidInput, msg).into())
}

fn append_shares(shares: &mut Vec<RecoveryShare>, line: &str) -> Result<(), StorageError> {
    for part in line.split([',', ';']) {
        if shares.len() == rpm_core::SHAMIR_MAX_SHARES as usize {
            return Err(StorageError::LimitExceeded("too many shares".into()));
        }
        shares.push(decode_recovery_share(part)?);
    }
    Ok(())
}

fn read_shares(
    first: Option<&str>,
    piped: bool,
    vault: Option<&str>,
    stdin: &mut impl BufRead,
) -> Result<SecretKey, StorageError> {
    let mut shares = Vec::with_capacity(rpm_core::SHAMIR_MAX_SHARES as usize);
    if let Some(first) = first {
        append_shares(&mut shares, first)?;
    }
    if piped {
        // Diff owns exactly one line per vault, including all shares for that vault.
        if vault.is_none() {
            while let Some(line) = next_line(stdin)? {
                append_shares(&mut shares, &line)?;
            }
        }
    } else {
        if shares.is_empty() {
            append_shares(&mut shares, &prompt("Share 1: ", false, stdin)?)?;
        }
        let prefix = vault
            .map(|label| format!("Vault {label} "))
            .unwrap_or_default();
        let m = shares[0].threshold as usize;
        while shares.len() < m {
            let line = prompt(
                &format!("{prefix}Share {}/{m}: ", shares.len() + 1),
                false,
                stdin,
            )?;
            append_shares(&mut shares, &line)?;
        }
    }
    Ok(combine_recovery_shares(&shares)?)
}

pub(super) fn unlock(
    first: &str,
    piped: bool,
    vault: Option<&str>,
    stdin: &mut impl BufRead,
) -> Result<SecretKey, StorageError> {
    if !looks_like_recovery_share(first) {
        return Ok(parse_recovery_secret(first)?);
    }
    read_shares(Some(first), piped, vault, stdin)
}

pub(super) fn read_recovery_key(
    piped: bool,
    stdin: &mut impl BufRead,
) -> Result<SecretKey, StorageError> {
    let first = prompt("24-word recovery phrase or Share 1: ", piped, stdin)?;
    unlock(&first, piped, None, stdin)
}

impl RecoveryShares {
    pub(super) fn run(
        self,
        stdin: &mut impl BufRead,
        stdout: &mut impl Write,
    ) -> Result<(), StorageError> {
        match self {
            Self::Split {
                threshold,
                shares,
                out_dir,
                sheet_dir,
                lang,
                vault_name,
                has_keyfile,
                recovery_stdin,
                force,
            } => {
                validate(threshold, shares).map_err(CryptoError::InvalidFormat)?;
                let plan = Plan::new(
                    vault_name.as_deref(),
                    shares,
                    out_dir.as_deref(),
                    sheet_dir.as_deref(),
                );
                plan.prepare(force).map_err(StorageError::InvalidPath)?;
                let phrase = prompt("24-word recovery phrase: ", recovery_stdin, stdin)?;
                let key = mnemonic_to_entropy(phrase.trim_start().trim_start_matches('\u{feff}'))?;
                plan.publish(
                    &split_recovery_entropy(&key, threshold, shares)?,
                    has_keyfile,
                    lang.into(),
                    force,
                    stdout,
                )
            }
            Self::Combine {
                shares_stdin,
                out,
                force,
            } => {
                if let Some(path) = &out {
                    validate_recovery_target("--out", path, force)
                        .map_err(StorageError::InvalidPath)?;
                }
                let phrase = entropy_to_mnemonic(&read_shares(None, shares_stdin, None, stdin)?)?;
                if let Some(path) = out {
                    write_recovery_text_file(&path, &phrase, force)?;
                } else {
                    writeln!(stdout, "{}", phrase.as_str())?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_accepts_pasted_shares_without_consuming_another_secret() {
        let key = generate_recovery_entropy();
        let shares = split_recovery_entropy(&key, 2, 3).unwrap();
        for separator in [',', ';'] {
            let mut first = Zeroizing::new(String::with_capacity(200));
            first.push_str(&encode_recovery_share(&shares[1]));
            first.push(separator);
            first.push_str(&encode_recovery_share(&shares[0]));
            for piped in [true, false] {
                let mut stdin = std::io::Cursor::new(b"next\n");
                let recovered = unlock(&first, piped, Some("A"), &mut stdin).unwrap();
                assert!(recovered.as_bytes() == key.as_bytes());
                assert_eq!(stdin.position(), 0);
            }
        }
    }
}

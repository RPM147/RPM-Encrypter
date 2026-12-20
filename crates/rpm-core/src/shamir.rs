#![forbid(unsafe_code)]
//! Threshold sharing of recovery entropy only. Checksums detect transcription
//! errors, not malicious substitutions. No verifier for the secret is stored.
use crate::{CryptoError, SecretKey};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const SHAMIR_SHARE_VERSION: u8 = 1;
pub const SHAMIR_MIN_THRESHOLD: u8 = 2;
pub const SHAMIR_MAX_SHARES: u8 = 255;

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    p
}

fn gf_inv(mut a: u8) -> u8 {
    let mut result = 1;
    for _ in 0..7 {
        a = gf_mul(a, a);
        result = gf_mul(result, a);
    }
    result
}

fn ct_eq<const N: usize>(a: &[u8; N], b: &[u8; N]) -> bool {
    let mut diff = 0;
    for i in 0..N {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    diff == 0
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryShare {
    pub version: u8,
    pub set_id: [u8; 4],
    pub threshold: u8,
    pub total: u8,
    pub index: u8,
    pub value: [u8; 32],
}
impl RecoveryShare {
    pub fn set_id_hex(&self) -> String {
        format!("{:08X}", u32::from_be_bytes(self.set_id))
    }
    fn group(&self) -> (u8, [u8; 4], u8, u8) {
        (self.version, self.set_id, self.threshold, self.total)
    }
    /// Validate the public share header before serialization.
    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.version != SHAMIR_SHARE_VERSION || !(1..=self.total).contains(&self.index) {
            return Err(invalid("invalid share version or index"));
        }
        validate_threshold(self.threshold, self.total)
    }
}
impl fmt::Debug for RecoveryShare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryShare")
            .field("group", &self.group())
            .field("index", &self.index)
            .field("value", &"[REDACTED]")
            .finish()
    }
}
impl PartialEq for RecoveryShare {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.value, &other.value)
            && self.index == other.index
            && self.group() == other.group()
    }
}
impl Eq for RecoveryShare {}
fn invalid(reason: &str) -> CryptoError {
    CryptoError::InvalidFormat(reason.into())
}
fn validate_threshold(m: u8, n: u8) -> Result<(), CryptoError> {
    if m < SHAMIR_MIN_THRESHOLD || m > n {
        return Err(invalid("expected 2 <= threshold <= shares <= 255"));
    }
    Ok(())
}
fn checksum(payload: &[u8]) -> Zeroizing<[u8; 5]> {
    let mut digest = Sha256::new()
        .chain_update(b"RPM-SHAMIR-SHARE-V1")
        .chain_update(payload)
        .finalize();
    let mut out = Zeroizing::new([0; 5]);
    out.copy_from_slice(&digest[..5]);
    digest.as_mut_slice().zeroize();
    out
}
pub fn encode_recovery_share(s: &RecoveryShare) -> Zeroizing<String> {
    debug_assert!(s.validate().is_ok());
    let mut raw = Zeroizing::new([0u8; 45]);
    raw[0] = s.version;
    raw[1..5].copy_from_slice(&s.set_id);
    raw[5..8].copy_from_slice(&[s.threshold, s.total, s.index]);
    raw[8..40].copy_from_slice(&s.value);
    let check = checksum(&raw[..40]);
    raw[40..].copy_from_slice(&*check);
    let mut out = Zeroizing::new(String::with_capacity(96));
    out.push_str("RPM-S1");
    for i in 0..72 {
        if i % 4 == 0 {
            out.push('-');
        }
        let mut v = 0;
        for j in i * 5..i * 5 + 5 {
            v = (v << 1) | ((raw[j / 8] >> (7 - j % 8)) & 1);
        }
        // Values 26..31 map to 2..7. Select the ASCII offset without a lookup.
        let letter = 0u8.wrapping_sub(u8::from(v < 26));
        let offset = (b'A' & letter) | ((b'2' - 26) & !letter);
        out.push(char::from(v + offset));
        v.zeroize();
    }
    out
}
fn normalized(s: &str) -> impl Iterator<Item = char> + '_ {
    s.trim_start()
        .trim_start_matches('\u{feff}')
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .map(|c| c.to_ascii_uppercase())
}
pub fn looks_like_recovery_share(line: &str) -> bool {
    normalized(line).take(5).eq("RPMS1".chars())
}
pub fn decode_recovery_share(encoded: &str) -> Result<RecoveryShare, CryptoError> {
    let mut chars = normalized(encoded);
    if !chars.by_ref().take(5).eq("RPMS1".chars()) {
        return Err(invalid(
            "expected RPM-S1 share (do not mix shares and words)",
        ));
    }
    let mut raw = Zeroizing::new([0u8; 45]);
    for i in 0..72 {
        let v = match chars.next() {
            Some(c @ 'A'..='Z') => c as u8 - b'A',
            Some(c @ '2'..='7') => c as u8 - b'2' + 26,
            _ => return Err(invalid("invalid share length or Base32 character")),
        };
        for k in 0..5 {
            let j = i * 5 + k;
            raw[j / 8] |= ((v >> (4 - k)) & 1) << (7 - j % 8);
        }
    }
    if chars.next().is_some() || !ct_eq(&checksum(&raw[..40]), raw[40..].try_into().unwrap()) {
        return Err(invalid("invalid share length or checksum"));
    }
    let s = RecoveryShare {
        version: raw[0],
        set_id: raw[1..5].try_into().unwrap(),
        threshold: raw[5],
        total: raw[6],
        index: raw[7],
        value: raw[8..40].try_into().unwrap(),
    };
    s.validate()?;
    Ok(s)
}

pub fn split_recovery_entropy(
    secret: &SecretKey,
    threshold: u8,
    total: u8,
) -> Result<Vec<RecoveryShare>, CryptoError> {
    validate_threshold(threshold, total)?;
    let mut set_id = [0; 4];
    OsRng.fill_bytes(&mut set_id);
    let mut coeff = Zeroizing::new(vec![0; (threshold as usize - 1) * 32]);
    OsRng.fill_bytes(&mut coeff);
    let mut shares = Vec::with_capacity(total as usize);
    for index in 1..=total {
        shares.push(RecoveryShare {
            version: SHAMIR_SHARE_VERSION,
            set_id,
            threshold,
            total,
            index,
            value: [0; 32],
        });
        let y = &mut shares.last_mut().unwrap().value;
        for row in coeff.as_chunks::<32>().0.iter().rev() {
            for (v, &a) in y.iter_mut().zip(row) {
                *v = gf_mul(*v, index) ^ a;
            }
        }
        for (v, &a) in y.iter_mut().zip(secret.as_bytes()) {
            *v = gf_mul(*v, index) ^ a;
        }
    }
    Ok(shares)
}

// Lagrange weights depend only on public indices.
fn evaluate(base: &[RecoveryShare], x: u8) -> Zeroizing<[u8; 32]> {
    let mut y = Zeroizing::new([0; 32]);
    for s in base {
        let (mut num, mut den) = (1, 1);
        for t in base {
            if t.index != s.index {
                num = gf_mul(num, x ^ t.index);
                den = gf_mul(den, s.index ^ t.index);
            }
        }
        let weight = gf_mul(num, gf_inv(den));
        for (v, &b) in y.iter_mut().zip(&s.value) {
            *v ^= gf_mul(weight, b);
        }
    }
    y
}
pub fn combine_recovery_shares(shares: &[RecoveryShare]) -> Result<SecretKey, CryptoError> {
    let first = shares
        .first()
        .ok_or_else(|| invalid("no recovery shares provided"))?;
    let mut seen = [false; 256];
    for s in shares {
        s.validate()?;
        if s.group() != first.group() {
            return Err(invalid("shares belong to different sets or thresholds"));
        }
        if std::mem::replace(&mut seen[s.index as usize], true) {
            return Err(invalid("duplicate share index"));
        }
    }
    let m = first.threshold as usize;
    if shares.len() < m {
        return Err(invalid(&format!(
            "{m} shares required, {} provided",
            shares.len()
        )));
    }
    let (base, extra) = shares.split_at(m);
    let mut valid = true;
    for s in extra {
        valid &= ct_eq(&evaluate(base, s.index), &s.value);
    }
    if !valid {
        return Err(invalid("inconsistent extra recovery share"));
    }
    Ok(SecretKey::from_slice(evaluate(base, 0).as_slice()).expect("32-byte key"))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field() {
        assert_eq!(gf_inv(0), 0);
        for a in 0..=255u8 {
            if a != 0 {
                assert_eq!(gf_mul(a, gf_inv(a)), 1);
            }
            let products: [u8; 256] = std::array::from_fn(|b| gf_mul(a, b as u8));
            for b in 0..256 {
                let mut p = 0u16;
                for i in 0..8 {
                    if b & (1 << i) != 0 {
                        p ^= (a as u16) << i;
                    }
                }
                for i in (0..7).rev() {
                    if p & (256 << i) != 0 {
                        p ^= 0x11b << i;
                    }
                }
                assert_eq!(products[b], p as u8);
                for c in 0..256 {
                    assert_eq!(products[b ^ c], products[b] ^ products[c]);
                }
            }
        }
    }
    #[test]
    fn subsets() {
        let secret = crate::generate_recovery_entropy();
        for (m, n) in [(2, 2), (2, 3), (3, 5), (5, 8), (16, 16)] {
            let shares = split_recovery_entropy(&secret, m, n).unwrap();
            assert!(combine_recovery_shares(&shares[..m as usize - 1]).is_err());
            for mask in 0u32..1 << n {
                if mask.count_ones() != m as u32 {
                    continue;
                }
                let selected: Vec<_> = shares
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| mask & (1 << i) != 0)
                    .map(|(_, s)| s.clone())
                    .collect();
                assert!(
                    combine_recovery_shares(&selected).unwrap().as_bytes() == secret.as_bytes()
                );
            }
        }
    }
    #[test]
    fn fixed_wire_vector_and_boundaries() {
        // Independently encoded with RFC 4648 Base32 and SHA-256.
        let fixture="RPM-S1-AEJD-JK6N-AIBQ-CAAB-AIBQ-IBIG-A4EA-SCQL-BQGQ-4DYQ-CEJB-GFAV-CYLR-QGI2-DMOB-2HQ7-FHAG-M6YO";
        let s = decode_recovery_share(fixture).unwrap();
        assert_eq!(s.set_id_hex(), "1234ABCD");
        assert_eq!(s.group(), (1, [0x12, 0x34, 0xab, 0xcd], 2, 3));
        assert_eq!(s.index, 1);
        assert!(s.value == std::array::from_fn(|i| i as u8));
        assert!(encode_recovery_share(&s).as_str() == fixture);
        let key = crate::generate_recovery_entropy();
        assert!(split_recovery_entropy(&key, 1, 2).is_err());
        assert!(split_recovery_entropy(&key, 3, 2).is_err());
        assert!(combine_recovery_shares(&[]).is_err());
        let shares = split_recovery_entropy(&key, 255, 255).unwrap();
        assert!(combine_recovery_shares(&shares).unwrap().as_bytes() == key.as_bytes());
    }

    #[test]
    fn bom_prefixed_recovery_files() {
        let key = crate::generate_recovery_entropy();
        let mut input = Zeroizing::new(String::with_capacity(256));
        input.push('\u{feff}');
        input.push_str(&crate::entropy_to_mnemonic(&key).unwrap());
        assert!(crate::parse_recovery_secret(&input).unwrap().as_bytes() == key.as_bytes());
        input.zeroize();
        for share in split_recovery_entropy(&key, 2, 2).unwrap() {
            let mut line = Zeroizing::new(String::with_capacity(100));
            line.push('\u{feff}');
            line.push_str(&encode_recovery_share(&share));
            assert!(looks_like_recovery_share(&line));
            assert_eq!(decode_recovery_share(&line).unwrap(), share);
            input.push_str(&line);
            input.push_str("\r\n");
        }
        assert!(crate::parse_recovery_secret(&input).unwrap().as_bytes() == key.as_bytes());
    }

    #[test]
    fn wire_and_validation() {
        let key = crate::generate_recovery_entropy();
        let shares = split_recovery_entropy(&key, 2, 3).unwrap();
        let s = &shares[0];
        let text = encode_recovery_share(s);
        assert_eq!(text.len(), 96);
        assert_eq!(
            decode_recovery_share(&text.to_lowercase().replace('-', " \t")).unwrap(),
            *s
        );
        assert!(format!("{s:?}").contains("REDACTED"));
        for i in 7..96 {
            if text.as_bytes()[i] == b'-' {
                continue;
            }
            let mut bad = text.clone();
            bad.replace_range(i..=i, if text.as_bytes()[i] == b'A' { "B" } else { "A" });
            assert!(decode_recovery_share(&bad).is_err());
        }
        let mut input = Zeroizing::new(String::with_capacity(300));
        for s in &shares {
            input.push_str(&encode_recovery_share(s));
            input.push('\n');
        }
        assert!(crate::parse_recovery_secret(&input).unwrap().as_bytes() == key.as_bytes());
        input.push_str("words");
        assert!(crate::parse_recovery_secret(&input).is_err());
        for change in 0..7 {
            let mut bad = shares.clone();
            match change {
                0 => bad[1].set_id[1] ^= 1,
                1 => bad[1].threshold = 3,
                2 => bad[1].total = 4,
                3 => bad[1].index = 1,
                4 => bad[2].value[0] ^= 1,
                5 => bad[0].version = 2,
                _ => bad[1].index = 0,
            }
            assert!(combine_recovery_shares(&bad).is_err());
        }
    }
}

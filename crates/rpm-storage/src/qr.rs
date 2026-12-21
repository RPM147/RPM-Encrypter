#![forbid(unsafe_code)]
//! Offline QR Model 2, versions 1 through 10, error correction level M.
use crate::StorageError;
use std::fmt::Write;
use zeroize::Zeroizing;
type Bytes = Zeroizing<Vec<u8>>;
const ALPHA: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
// Data codewords, blocks, parity per block, alignment centers. Longer
// blocks come last when data is not evenly divisible (versions 8..10).
const LEVEL_M: [(usize, usize, usize, &[usize]); 10] = [
    (16, 1, 10, &[]),
    (28, 1, 16, &[6, 18]),
    (44, 1, 26, &[6, 22]),
    (64, 2, 18, &[6, 26]),
    (86, 2, 24, &[6, 30]),
    (108, 4, 16, &[6, 34]),
    (124, 4, 18, &[6, 22, 38]),
    (154, 4, 22, &[6, 24, 42]),
    (182, 5, 22, &[6, 26, 46]),
    (216, 5, 26, &[6, 28, 50]),
];
fn push(bits: &mut Bytes, value: usize, width: usize) {
    for i in (0..width).rev() {
        bits.push(((value >> i) & 1) as u8);
    }
}
fn alpha(b: u8) -> Option<usize> {
    ALPHA.iter().position(|&c| c == b)
}
fn count_bits(alnum: bool, v: usize) -> usize {
    match (alnum, v < 10) {
        (true, true) => 9,
        (true, false) => 11,
        (false, true) => 8,
        (false, false) => 16,
    }
}
fn encode(data: &[u8]) -> Result<(usize, Bytes), StorageError> {
    let oversized = || StorageError::LimitExceeded("QR payload exceeds version 10-M".into());
    if data.len() > 311 {
        return Err(oversized());
    }
    let alnum = data.iter().all(|&b| alpha(b).is_some());
    let size = if alnum {
        11 * (data.len() / 2) + 6 * (data.len() % 2)
    } else {
        8 * data.len()
    };
    let v = (1..=10)
        .find(|&v| 4 + count_bits(alnum, v) + size <= LEVEL_M[v - 1].0 * 8)
        .ok_or_else(oversized)?;
    let capacity = LEVEL_M[v - 1].0 * 8;
    let mut bits = Zeroizing::new(Vec::with_capacity(capacity));
    push(&mut bits, if alnum { 2 } else { 4 }, 4);
    push(&mut bits, data.len(), count_bits(alnum, v));
    if alnum {
        for pair in data.chunks(2) {
            let a = alpha(pair[0]).unwrap();
            if pair.len() == 2 {
                push(&mut bits, 45 * a + alpha(pair[1]).unwrap(), 11);
            } else {
                push(&mut bits, a, 6);
            }
        }
    } else {
        for &b in data {
            push(&mut bits, b as usize, 8);
        }
    }
    let end = (bits.len() + 4).min(capacity).next_multiple_of(8);
    bits.resize(end, 0);
    let mut pad = 0xec;
    while bits.len() < capacity {
        push(&mut bits, pad, 8);
        pad ^= 0xfd;
    }
    let words = Zeroizing::new(
        bits.as_chunks::<8>()
            .0
            .iter()
            .map(|chunk| chunk.iter().fold(0u8, |a, &b| (a << 1) | b))
            .collect::<Vec<_>>(),
    );
    Ok((v, interleave(&words, v)))
}

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0;
    for _ in 0..8 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1d & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    p
}
fn interleave(data: &[u8], v: usize) -> Bytes {
    let (len, n, e, _) = LEVEL_M[v - 1];
    let mut generator = vec![0; e];
    generator[e - 1] = 1;
    let mut root = 1;
    for _ in 0..e {
        for i in 0..e {
            generator[i] = mul(generator[i], root) ^ generator.get(i + 1).copied().unwrap_or(0);
        }
        root = mul(root, 2);
    }
    let mut parity = Zeroizing::new(vec![0; n * e]);
    let mut offset = 0;
    let mut blocks = Vec::with_capacity(n);
    for (i, rem) in parity.chunks_mut(e).enumerate() {
        let size = len / n + usize::from(i >= n - len % n);
        let block = &data[offset..offset + size];
        offset += size;
        blocks.push(block);
        for &byte in block {
            let factor = byte ^ rem[0];
            rem.rotate_left(1);
            rem[e - 1] = 0;
            for (r, &g) in rem.iter_mut().zip(&generator) {
                *r ^= mul(g, factor);
            }
        }
    }
    let mut bits = Zeroizing::new(Vec::with_capacity((len + n * e) * 8));
    for i in 0..len.div_ceil(n) {
        for block in &blocks {
            if let Some(&b) = block.get(i) {
                push(&mut bits, b as usize, 8);
            }
        }
    }
    for i in 0..e {
        for rem in parity.chunks(e) {
            push(&mut bits, rem[i] as usize, 8);
        }
    }
    bits
}

fn bch(value: usize, width: usize, poly: usize) -> usize {
    let mut r = value;
    for _ in 0..width {
        r <<= 1;
        if r & (1 << width) != 0 {
            r ^= poly;
        }
    }
    (value << width) | r
}
fn mask(id: usize, x: usize, y: usize) -> bool {
    match id {
        0 => (x + y).is_multiple_of(2),
        1 => y.is_multiple_of(2),
        2 => x.is_multiple_of(3),
        3 => (x + y).is_multiple_of(3),
        4 => (y / 2 + x / 3).is_multiple_of(2),
        5 => x * y % 2 + x * y % 3 == 0,
        6 => (x * y % 2 + x * y % 3).is_multiple_of(2),
        _ => ((x + y) % 2 + x * y % 3).is_multiple_of(2),
    }
}

const FREE: u8 = 2;
#[derive(Clone)]
struct Matrix {
    n: usize,
    cells: Bytes,
}
impl Matrix {
    fn get(&self, x: usize, y: usize) -> u8 {
        self.cells[y * self.n + x]
    }
    fn set(&mut self, x: usize, y: usize, b: bool) {
        self.cells[y * self.n + x] = u8::from(b);
    }
    fn format(&mut self, id: usize) {
        let n = self.n;
        let bits = bch(id, 10, 0x537) ^ 0x5412;
        for i in 0..15 {
            let bit = bits & (1 << i) != 0;
            match i {
                0..=5 => self.set(8, i, bit),
                6 => self.set(8, 7, bit),
                7 => self.set(8, 8, bit),
                8 => self.set(7, 8, bit),
                _ => self.set(14 - i, 8, bit),
            }
            if i < 8 {
                self.set(n - 1 - i, 8, bit);
            } else {
                self.set(8, n - 15 + i, bit);
            }
        }
        self.set(8, n - 8, true);
    }
    fn template(v: usize) -> Self {
        let n = 17 + 4 * v;
        let mut m = Self {
            n,
            cells: Zeroizing::new(vec![FREE; n * n]),
        };
        for i in 0..n {
            m.set(6, i, i.is_multiple_of(2));
            m.set(i, 6, i.is_multiple_of(2));
        }
        for (cx, cy) in [(3usize, 3usize), (n - 4, 3), (3, n - 4)] {
            for y in cy.saturating_sub(4)..=(cy + 4).min(n - 1) {
                for x in cx.saturating_sub(4)..=(cx + 4).min(n - 1) {
                    let d = x.abs_diff(cx).max(y.abs_diff(cy));
                    m.set(x, y, d != 2 && d != 4);
                }
            }
        }
        let centers = LEVEL_M[v - 1].3;
        for &cx in centers {
            for &cy in centers {
                if (cx == 6 && (cy == 6 || cy == n - 7)) || (cy == 6 && cx == n - 7) {
                    continue;
                }
                for y in cy - 2..=cy + 2 {
                    for x in cx - 2..=cx + 2 {
                        m.set(x, y, x.abs_diff(cx).max(y.abs_diff(cy)) != 1);
                    }
                }
            }
        }
        if v >= 7 {
            let bits = bch(v, 12, 0x1f25);
            for i in 0..18 {
                let (x, y) = (n - 11 + i % 3, i / 3);
                m.set(x, y, bits & (1 << i) != 0);
                m.set(y, x, bits & (1 << i) != 0);
            }
        }
        m.format(0);
        m
    }
    fn build(data: &str) -> Result<Self, StorageError> {
        let (v, bits) = encode(data.as_bytes())?;
        let base = Self::template(v);
        let n = base.n;
        let mut coords = Vec::new();
        let mut right = n - 1;
        let mut upward = true;
        while right > 0 {
            if right == 6 {
                right -= 1;
            }
            for i in 0..n {
                let y = if upward { n - 1 - i } else { i };
                for x in [right, right - 1] {
                    if base.get(x, y) == FREE {
                        coords.push((x, y));
                    }
                }
            }
            upward = !upward;
            right = right.saturating_sub(2);
        }
        debug_assert!((bits.len()..bits.len() + 8).contains(&coords.len()));
        Ok((0..8)
            .map(|id| {
                let mut m = base.clone();
                m.format(id);
                for (i, &(x, y)) in coords.iter().enumerate() {
                    m.set(x, y, (bits.get(i) == Some(&1)) ^ mask(id, x, y));
                }
                m
            })
            .min_by_key(Self::penalty)
            .unwrap())
    }
    fn penalty(&self) -> usize {
        let n = self.n;
        let mut score = 0;
        // N1 and N3. Include the light border for finder-like run detection.
        let mut runs = Zeroizing::new(Vec::<usize>::with_capacity(n + 2));
        for i in 0..n {
            for vertical in [false, true] {
                runs.clear();
                runs.push(0);
                for j in 0..n {
                    let b = if vertical {
                        self.get(i, j)
                    } else {
                        self.get(j, i)
                    };
                    if runs.len() % 2 == b as usize {
                        runs.push(0);
                    }
                    *runs.last_mut().unwrap() += 1;
                }
                for &len in runs.iter() {
                    if len >= 5 {
                        score += len - 2;
                    }
                }
                if runs.len().is_multiple_of(2) {
                    runs.push(0);
                }
                runs[0] += n;
                *runs.last_mut().unwrap() += n;
                for r in runs.windows(7).step_by(2) {
                    let a = r[1];
                    if r[2..6] == [a, 3 * a, a, a] {
                        score += 40 * usize::from(r[0] >= 4 * a && r[6] >= a);
                        score += 40 * usize::from(r[6] >= 4 * a && r[0] >= a);
                    }
                }
            }
        }
        // N2 and N4
        for y in 1..n {
            for x in 1..n {
                let b = self.get(x, y);
                if b == self.get(x - 1, y) && b == self.get(x, y - 1) && b == self.get(x - 1, y - 1)
                {
                    score += 3;
                }
            }
        }
        let dark = self.cells.iter().filter(|&&b| b == 1).count();
        score + 10 * ((20 * dark).abs_diff(10 * n * n) / (n * n))
    }
}

pub fn render_qr_svg(data: &str, aria_label: &str) -> Result<Zeroizing<String>, StorageError> {
    svg(data, aria_label, true)
}

pub(crate) fn svg(
    data: &str,
    aria_label: &str,
    standalone: bool,
) -> Result<Zeroizing<String>, StorageError> {
    // The HTML parser provides the namespace for inline SVG.
    let namespace = if standalone {
        r#" xmlns="http://www.w3.org/2000/svg""#
    } else {
        ""
    };
    let m = Matrix::build(data)?;
    let dim = m.n + 8;
    let clean:String=aria_label.chars().filter(|c|matches!(c, '\t'|'\n'|'\r'|' '..='\u{d7ff}'|'\u{e000}'..='\u{fffd}'|'\u{10000}'..='\u{10ffff}')).collect();
    let label = super::recovery_sheet::escape_html(&clean);
    let mut svg = Zeroizing::new(String::with_capacity(m.n * m.n * 16 + 256 + label.len()));
    write!(svg,r#"<svg{namespace} viewBox="0 0 {dim} {dim}" shape-rendering="crispEdges" role="img" aria-label="{label}">"#).unwrap();
    if standalone {
        write!(svg, r#"<rect width="{dim}" height="{dim}" fill="white"/>"#).unwrap();
    }
    svg.push_str(r#"<path fill="black" d=""#);
    for y in 0..m.n {
        let mut x = 0;
        while x < m.n {
            if m.get(x, y) == 0 {
                x += 1;
                continue;
            }
            let start = x;
            while x < m.n && m.get(x, y) == 1 {
                x += 1;
            }
            let len = x - start;
            write!(svg, "M{} {}h{len}v1h-{len}z", start + 4, y + 4).unwrap();
        }
    }
    svg.push_str("\"/></svg>");
    Ok(svg)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    fn polynomial_check(mut word: usize, poly: usize) {
        while word >= poly.next_power_of_two() / 2 {
            word ^= poly << (poly.leading_zeros() - word.leading_zeros());
        }
        assert_eq!(word, 0);
    }
    fn decode(q: &Matrix) -> Bytes {
        let n = q.n;
        let v = (n - 17) / 4;
        let (len, blocks, ecc, centers) = LEVEL_M[v - 1];
        let mut reserved = vec![false; n * n];
        let mut read = |x: usize, y: usize| {
            reserved[y * n + x] = true;
            q.get(x, y) as usize
        };
        for (x, y) in [(0, 0), (0, n - 7), (n - 7, 0)] {
            for j in y.saturating_sub(1)..(y + 8).min(n) {
                for i in x.saturating_sub(1)..(x + 8).min(n) {
                    let r = i.abs_diff(x + 3).max(j.abs_diff(y + 3));
                    assert_eq!(read(i, j), usize::from(r <= 1 || r == 3));
                }
            }
        }
        for i in 8..n - 8 {
            assert_eq!(read(i, 6), 1 - i % 2);
            assert_eq!(read(6, i), 1 - i % 2);
        }
        for &y in centers {
            for &x in centers {
                if (y == 6 && (x == 6 || x == n - 7)) || (x == 6 && y == n - 7) {
                    continue;
                }
                for (j, row) in [31, 17, 21, 17, 31].iter().enumerate() {
                    assert_eq!(
                        (0..5).fold(0, |r, i| r * 2 + read(x + i - 2, y + j - 2)),
                        *row
                    );
                }
            }
        }
        assert_eq!(read(8, n - 8), 1);
        let a = (0..=7)
            .filter(|&x| x != 6)
            .map(|x| (x, 8))
            .chain((0..=8).rev().filter(|&y| y != 6).map(|y| (8, y)))
            .fold(0, |r, (x, y)| r * 2 + read(x, y));
        let b = (n - 7..n)
            .rev()
            .map(|y| (8, y))
            .chain((n - 8..n).map(|x| (x, 8)))
            .fold(0, |r, (x, y)| r * 2 + read(x, y));
        assert_eq!(a, b);
        let format = a ^ 0x5412;
        polynomial_check(format, 0x537);
        let id = format >> 10;
        assert!(id < 8);
        if v >= 7 {
            for transpose in [false, true] {
                let mut word = 0;
                for y in (0..6).rev() {
                    for x in (n - 11..n - 8).rev() {
                        word = word * 2 + if transpose { read(y, x) } else { read(x, y) };
                    }
                }
                polynomial_check(word, 0x1f25);
                assert_eq!(word >> 12, v);
            }
        }
        let mut stream = Zeroizing::new(Vec::with_capacity(n * n));
        for (stripe, right) in (1..n).rev().filter(|&x| x != 6).step_by(2).enumerate() {
            for row in 0..n {
                let y = if stripe.is_multiple_of(2) {
                    n - 1 - row
                } else {
                    row
                };
                for x in [right, right - 1] {
                    if !reserved[y * n + x] {
                        stream.push(q.get(x, y) ^ u8::from(mask(id, x, y)));
                    }
                }
            }
        }
        assert_eq!(stream.len() / 8, len + blocks * ecc);
        assert!(stream[(len + blocks * ecc) * 8..].iter().all(|&b| b == 0));
        let mut words = stream
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| c.iter().fold(0u8, |a, &b| a * 2 + b));
        let mut rows: Vec<Bytes> = (0..blocks)
            .map(|_| Zeroizing::new(Vec::with_capacity(100)))
            .collect();

        for i in 0..len {
            let r = if i >= len - len % blocks {
                blocks - len % blocks + i % blocks
            } else {
                i % blocks
            };
            rows[r].push(words.next().unwrap());
        }
        for (i, w) in words.enumerate() {
            rows[i % blocks].push(w);
        }
        let mut bits = Zeroizing::new(Vec::with_capacity(len * 8));
        for row in rows {
            let mut root = 1;
            for _ in 0..ecc {
                assert_eq!(row.iter().fold(0u8, |a, &b| mul(a, root) ^ b), 0);
                root = mul(root, 2);
            }
            for &b in &row[..row.len() - ecc] {
                push(&mut bits, b as usize, 8);
            }
        }
        let mut iter = bits.iter();
        let mut take = |k: usize| (0..k).fold(0, |a, _| a * 2 + *iter.next().unwrap() as usize);
        let mode = take(4);
        let count = take(count_bits(mode == 2, v));
        let mut result = Zeroizing::new(Vec::with_capacity(count));
        if mode == 2 {
            for _ in 0..count / 2 {
                let p = take(11);
                result.extend([ALPHA[p / 45], ALPHA[p % 45]]);
            }
            if !count.is_multiple_of(2) {
                result.push(ALPHA[take(6)]);
            }
        } else {
            assert_eq!(mode, 4);
            for _ in 0..count {
                result.push(take(8) as u8);
            }
        }
        result
    }
    pub(crate) fn round_trip(data: &str) -> Bytes {
        decode(&Matrix::build(data).unwrap())
    }

    fn check(s: &str, v: usize) {
        let q = Matrix::build(s).unwrap();
        assert_eq!(q.n, 17 + 4 * v);
        assert!(decode(&q).as_slice() == s.as_bytes());
    }
    #[test]
    fn svg_background_and_xml_label() {
        let label = "A\0\x08\x0b\x0c\x0e\x1f\u{ffff}<&B";
        let standalone = render_qr_svg("HELLO", label).unwrap();
        assert!(standalone.contains(
            r#"aria-label="A&lt;&amp;B"><rect width="29" height="29" fill="white"/><path"#
        ));
        assert!(!svg("HELLO", label, false).unwrap().contains("<rect"));
    }

    #[test]
    fn matrix_round_trip() {
        check("HELLO WORLD", 1);
        let shares =
            rpm_core::split_recovery_entropy(&rpm_core::generate_recovery_entropy(), 2, 3).unwrap();
        check(&rpm_core::encode_recovery_share(&shares[0]), 5);
        for (i, len) in [14, 26, 42, 62, 84, 106, 122, 152, 180, 213]
            .into_iter()
            .enumerate()
        {
            check(&"a".repeat(len), i + 1);
        }
        check(&"A".repeat(311), 10);
        assert!(Matrix::build(&"x".repeat(214)).is_err());
        let svg = render_qr_svg("HELLO WORLD", "\"<&").unwrap();
        assert!(svg.contains("0 0 29 29") && svg.contains("&quot;&lt;&amp;"));
    }
}

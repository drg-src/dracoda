//! Share text `dracoda1` and the share file.
//!
//! `dracoda1-<keyset_id 32 hex>-<fp 32 hex>-<k>-<x>-<g1>-...-<g8>-<check 8 hex>`: each group is 4 data bytes as
//! 8 hex plus a 2-hex group check, so a typo from paper is found in its group; the line check catches
//! accidents, not lies (lies are the keyset commitments' job).

use crate::prim::{decimal, hex, sha256, unhex};
use crate::shamir::LEN;
use zeroize::{Zeroize, Zeroizing};

/// Longest accepted share line in bytes after trimming (the longest real one is 179).
pub const MAX_LINE: usize = 200;
/// Largest accepted share file in bytes.
pub const MAX_FILE: usize = 4096;

/// One parsed share line.
pub struct ShareLine {
    pub keyset_id: [u8; 16],
    pub fp: [u8; 16],
    pub k: u8,
    pub x: u8,
    pub data: Zeroizing<[u8; LEN]>,
}

/// Why a share line or share file was refused (all exit 2).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ShareError {
    TooLong,
    NotAscii,
    /// Whitespace other than the trimmed ends.
    Whitespace,
    /// "hive1" (the study format) or "hive2" (the pre-1.0 format): refused by name, never imported.
    OldFormat,
    UnknownVersion,
    FieldCount,
    BadKeysetId,
    BadFp,
    BadK,
    BadX,
    /// Group i (1..8) is not 10 lowercase hex characters.
    BadGroupForm(u8),
    BadCheckForm,
    /// Group i (1..8) failed its check: a typo in that group.
    GroupCheck(u8),
    /// All 8 group checks failed: a head field (id, fp, k, x) is mistyped.
    HeadMistyped,
    /// Groups good, line check bad: the check field is mistyped.
    LineCheck,
    FileTooLarge,
    FileNotAscii,
    FileCarriageReturn,
    NoShareLine,
    TwoShareLines,
    /// A line that is neither the share nor a sheet line (`#` or `# ...`); 1-based line number.
    StrayLine(usize),
}

impl std::fmt::Display for ShareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use ShareError::*;
        match self {
            TooLong => write!(f, "the share line is longer than {MAX_LINE} bytes"),
            NotAscii => f.write_str("the share line has a non-ASCII byte"),
            Whitespace => f.write_str("the share line has whitespace inside it"),
            OldFormat => f.write_str("this is a hive1 or hive2 share from an earlier format (those are never imported)"),
            UnknownVersion => f.write_str("the share does not start with dracoda1"),
            FieldCount => f.write_str("the share has the wrong number of fields"),
            BadKeysetId => f.write_str("the keyset id field is not 32 lowercase hex characters"),
            BadFp => f.write_str("the fingerprint field is not 32 lowercase hex characters"),
            BadK => f.write_str("k is not a number from 2 to 255 without a leading zero"),
            BadX => f.write_str("x is not a number from 1 to 255 without a leading zero"),
            BadGroupForm(i) => write!(f, "group {i} is not 10 lowercase hex characters"),
            BadCheckForm => f.write_str("the check field is not 8 lowercase hex characters"),
            GroupCheck(i) => write!(f, "group {i} has a typo (its check does not match)"),
            HeadMistyped => f.write_str("every group check fails, so the keyset id, fingerprint, k or x is mistyped"),
            LineCheck => f.write_str("the groups are right but the line check is not, so the check field is mistyped"),
            FileTooLarge => write!(f, "the share file is larger than {MAX_FILE} bytes"),
            FileNotAscii => f.write_str("the share file has a non-ASCII byte"),
            FileCarriageReturn => f.write_str("the share file has a carriage return (LF line endings only)"),
            NoShareLine => f.write_str("the share file has no line starting with dracoda1-"),
            TwoShareLines => f.write_str("the share file has more than one line starting with dracoda1-"),
            StrayLine(n) => write!(f, "line {n} of the share file is neither the share nor a sheet line starting with '# '"),
        }
    }
}

impl std::error::Error for ShareError {}

fn group_check(head: &[u8], i: u8, data: &[u8]) -> u8 {
    sha256(&[b"dracoda1/group", head, &[i], data])[0]
}

fn line_check(before_last_dash: &[u8]) -> [u8; 4] {
    let d = sha256(&[b"dracoda1/line", before_last_dash]);
    [d[0], d[1], d[2], d[3]]
}

/// The share line for `s` (wiped on drop: it carries the share data).
pub fn format(s: &ShareLine) -> Zeroizing<String> {
    let head = format!("dracoda1-{}-{}-{}-{}-", hex(&s.keyset_id), hex(&s.fp), s.k, s.x);
    let mut line = Zeroizing::new(String::with_capacity(MAX_LINE));
    line.push_str(&head);
    for i in 0..8u8 {
        let d = &s.data[usize::from(i) * 4..usize::from(i) * 4 + 4];
        let mut g = hex(d);
        line.push_str(&g);
        g.zeroize();
        line.push_str(&hex(&[group_check(head.as_bytes(), i + 1, d)]));
        line.push('-');
    }
    let body_len = line.len() - 1;
    let c = line_check(&line.as_bytes()[..body_len]);
    line.push_str(&hex(&c));
    line
}

/// Parse one share line. Leading and trailing ASCII " \t\r\n" are removed first.
pub fn parse(raw: &str) -> Result<ShareLine, ShareError> {
    let line = raw.trim_matches(|c| matches!(c, ' ' | '\t' | '\r' | '\n'));
    if line.len() > MAX_LINE {
        return Err(ShareError::TooLong);
    }
    if !line.is_ascii() {
        return Err(ShareError::NotAscii);
    }
    if line.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
        return Err(ShareError::Whitespace);
    }
    let f: Vec<&str> = line.split('-').collect();
    match f[0] {
        "dracoda1" => {}
        "hive1" | "hive2" => return Err(ShareError::OldFormat),
        _ => return Err(ShareError::UnknownVersion),
    }
    if f.len() != 14 {
        return Err(ShareError::FieldCount);
    }
    let keyset_id = unhex::<16>(f[1]).ok_or(ShareError::BadKeysetId)?;
    let fp = unhex::<16>(f[2]).ok_or(ShareError::BadFp)?;
    let k = decimal(f[3], 3, 255).filter(|&v| v >= 2).ok_or(ShareError::BadK)? as u8;
    let x = decimal(f[4], 3, 255).ok_or(ShareError::BadX)? as u8;
    let mut data = Zeroizing::new([0u8; LEN]);
    let mut checks = [0u8; 8];
    for i in 0..8 {
        let g = f[5 + i];
        let bad = || ShareError::BadGroupForm(i as u8 + 1);
        if g.len() != 10 {
            return Err(bad());
        }
        let d = unhex::<4>(&g[..8]).ok_or_else(bad)?;
        let c = unhex::<1>(&g[8..]).ok_or_else(bad)?;
        data[i * 4..i * 4 + 4].copy_from_slice(&d);
        checks[i] = c[0];
    }
    let check = unhex::<4>(f[13]).ok_or(ShareError::BadCheckForm)?;
    let head_len = f[..5].iter().map(|s| s.len() + 1).sum::<usize>();
    let head = &line.as_bytes()[..head_len];
    let bad: Vec<u8> = (0..8u8)
        .filter(|&i| group_check(head, i + 1, &data[usize::from(i) * 4..usize::from(i) * 4 + 4]) != checks[usize::from(i)])
        .map(|i| i + 1)
        .collect();
    if bad.len() == 8 {
        return Err(ShareError::HeadMistyped);
    }
    if let Some(&i) = bad.first() {
        return Err(ShareError::GroupCheck(i));
    }
    let before_last = &line.as_bytes()[..line.len() - 9];
    if line_check(before_last) != check {
        return Err(ShareError::LineCheck);
    }
    Ok(ShareLine { keyset_id, fp, k, x, data })
}

/// Parse a share file: at most 4 KiB of ASCII with LF endings, exactly one `dracoda1-` line, every other line
/// exactly `#` or starting with `# `. The sheet is never read for values. A hive1 or hive2 line is refused by
/// name.
pub fn parse_file(bytes: &[u8]) -> Result<ShareLine, ShareError> {
    if bytes.len() > MAX_FILE {
        return Err(ShareError::FileTooLarge);
    }
    if !bytes.is_ascii() {
        return Err(ShareError::FileNotAscii);
    }
    if bytes.contains(&b'\r') {
        return Err(ShareError::FileCarriageReturn);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ShareError::FileNotAscii)?;
    let body = text.strip_suffix('\n').unwrap_or(text);
    let mut share = None;
    for (n, l) in body.split('\n').enumerate() {
        if l.starts_with("hive1-") || l.starts_with("hive2-") {
            return Err(ShareError::OldFormat);
        }
        if l.starts_with("dracoda1-") {
            if share.is_some() {
                return Err(ShareError::TwoShareLines);
            }
            share = Some(l);
        } else if !(l == "#" || l.starts_with("# ")) {
            return Err(ShareError::StrayLine(n + 1));
        }
    }
    parse(share.ok_or(ShareError::NoShareLine)?)
}

//! Keyset file `dracoda-keyset 1`.
//!
//! Canonical by construction: the parser reads every field, re-serializes, and refuses anything that is not
//! byte-identical. It recomputes `rest` from the core bytes and the fingerprint from keyset_id, pk and rest,
//! and refuses a file whose `fp` line differs, so an edited core makes every genuine share fail its fp check
//! instead of blaming a guard.

use crate::kem::{Kem, PK_LEN};
use crate::prim::{decimal, hex, hmac, sha256, unhex};

/// Largest accepted keyset file in bytes.
pub const MAX_FILE: usize = 64 * 1024;
/// Largest epoch.
pub const MAX_EPOCH: u32 = (1 << 31) - 1;
/// Most policy lines in a keyset.
pub const MAX_POLICY: usize = 16;
/// The first line of every keyset file.
pub const HEADER_LINE: &str = "dracoda-keyset 1";

/// A parsed or built keyset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Keyset {
    pub keyset_id: [u8; 16],
    pub epoch: u32,
    pub prev: Option<[u8; 16]>,
    pub k: u8,
    pub n: u8,
    pub kem: Kem,
    /// `policy <name> <value>` entries, sorted bytewise by name, names unique. 1.0 defines none.
    pub policy: Vec<(String, String)>,
    pub pk: Box<[u8; PK_LEN]>,
    /// commit_x for x = 1..n, in order.
    pub commits: Vec<[u8; 32]>,
    /// SHA-256("dracoda1/core" || core): computed, never a line of the file; copied into every sealed header.
    pub rest: [u8; 32],
    pub fp: [u8; 16],
    /// Label text for x = 1..n ("" for none).
    pub labels: Vec<String>,
    pub tag: [u8; 32],
}

/// Why a keyset file was refused.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum KeysetError {
    TooLarge,
    NotAscii,
    /// Not canonical: a missing, extra, reordered or malformed line, or any byte that differs from the
    /// canonical form. The number is the 1-based line where reading stopped.
    Form(usize),
    /// k and n out of 2 <= k <= n <= 255.
    Parameters,
    /// The `kem` line names no row of the kem table.
    UnknownKem,
    /// The fp line differs from the fingerprint recomputed from keyset_id, pk and the core.
    FpMismatch,
    /// A hive-keyset file: an older format that is never imported.
    OldFormat,
}

impl std::fmt::Display for KeysetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeysetError::TooLarge => write!(f, "the keyset file is larger than {MAX_FILE} bytes"),
            KeysetError::NotAscii => f.write_str("the keyset file has a non-ASCII byte"),
            KeysetError::Form(l) => write!(f, "the keyset file is not in its canonical form (line {l})"),
            KeysetError::Parameters => f.write_str("the keyset's k and n are not 2 <= k <= n <= 255"),
            KeysetError::UnknownKem => f.write_str("the keyset's kem line names a KEM this version does not know"),
            KeysetError::FpMismatch => f.write_str("the keyset's fingerprint line does not match its contents, so the keyset was changed"),
            KeysetError::OldFormat => f.write_str("this is a hive-keyset file from an earlier format (those are never imported)"),
        }
    }
}

impl std::error::Error for KeysetError {}

/// commit_x = SHA-256("dracoda1/share" || keyset_id || x || share data).
pub fn commit(keyset_id: &[u8; 16], x: u8, data: &[u8; 32]) -> [u8; 32] {
    sha256(&[b"dracoda1/share", keyset_id, &[x], data])
}

/// Is `s` a policy name: `[a-z][a-z0-9-]{0,31}`.
pub fn policy_name_ok(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=32).contains(&b.len()) && b[0].is_ascii_lowercase() && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Is `s` a policy value: `[a-z0-9-]{1,32}`.
pub fn policy_value_ok(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// Are these policy entries valid: at most 16, each name and value in form, names strictly increasing
/// bytewise (so sorted and unique).
pub fn policy_ok(p: &[(String, String)]) -> bool {
    p.len() <= MAX_POLICY
        && p.iter().all(|(n, v)| policy_name_ok(n) && policy_value_ok(v))
        && p.windows(2).all(|w| w[0].0.as_bytes() < w[1].0.as_bytes())
}

/// The core bytes: the lines from the header line through the last commit line, LF included.
#[allow(clippy::too_many_arguments)]
pub fn core_bytes(keyset_id: &[u8; 16], epoch: u32, prev: Option<&[u8; 16]>, k: u8, n: u8, kem: Kem, policy: &[(String, String)], pk: &[u8; PK_LEN], commits: &[[u8; 32]]) -> Vec<u8> {
    let mut s = String::with_capacity(2_700 + policy.len() * 74 + commits.len() * 75);
    s.push_str(HEADER_LINE);
    s.push('\n');
    s.push_str(&format!("keyset_id {}\n", hex(keyset_id)));
    s.push_str(&format!("epoch {epoch}\n"));
    s.push_str(&format!("prev {}\n", prev.map_or_else(|| "none".to_string(), |p| hex(p))));
    s.push_str(&format!("k {k}\nn {n}\n"));
    s.push_str(&format!("kem {}\n", kem.name()));
    for (name, value) in policy {
        s.push_str(&format!("policy {name} {value}\n"));
    }
    s.push_str(&format!("pk {}\n", hex(pk)));
    for (i, c) in commits.iter().enumerate() {
        s.push_str(&format!("commit {} {}\n", i + 1, hex(c)));
    }
    s.into_bytes()
}

/// rest = SHA-256("dracoda1/core" || core).
pub fn rest_of(core: &[u8]) -> [u8; 32] {
    sha256(&[b"dracoda1/core", core])
}

/// fp = SHA-256("dracoda1/fp" || keyset_id || pk || rest)[0..16].
pub fn fp_of(keyset_id: &[u8; 16], pk: &[u8; PK_LEN], rest: &[u8; 32]) -> [u8; 16] {
    let d = sha256(&[b"dracoda1/fp", keyset_id, pk, rest]);
    let mut fp = [0u8; 16];
    fp.copy_from_slice(&d[..16]);
    fp
}

fn label_line(x: usize, text: &str) -> String {
    if text.is_empty() { format!("label {x}\n") } else { format!("label {x} {text}\n") }
}

/// Is `t` a valid label text: empty, or 1..64 printable ASCII bytes not starting or ending with a space.
pub fn label_ok(t: &str) -> bool {
    t.is_empty()
        || (t.len() <= 64 && t.bytes().all(|b| (0x20..=0x7e).contains(&b)) && !t.starts_with(' ') && !t.ends_with(' '))
}

impl Keyset {
    /// The core bytes of this keyset.
    pub fn core(&self) -> Vec<u8> {
        core_bytes(&self.keyset_id, self.epoch, self.prev.as_ref(), self.k, self.n, self.kem, &self.policy, &self.pk, &self.commits)
    }

    /// The bytes the tag covers: core, the fp line, every label line.
    pub fn tag_input(&self) -> Vec<u8> {
        let mut v = self.core();
        v.extend_from_slice(format!("fp {}\n", hex(&self.fp)).as_bytes());
        for (i, t) in self.labels.iter().enumerate() {
            v.extend_from_slice(label_line(i + 1, t).as_bytes());
        }
        v
    }

    /// Build a keyset: rest from the core, fp from keyset_id, pk and rest, tag under `k_tag`. Panics on
    /// inconsistent inputs (caller bug).
    #[allow(clippy::too_many_arguments)]
    pub fn build(keyset_id: [u8; 16], epoch: u32, prev: Option<[u8; 16]>, k: u8, n: u8, kem: Kem, policy: Vec<(String, String)>, pk: Box<[u8; PK_LEN]>, commits: Vec<[u8; 32]>, labels: Vec<String>, k_tag: &[u8; 32]) -> Keyset {
        assert!(2 <= k && k <= n && commits.len() == usize::from(n) && labels.len() == usize::from(n));
        assert!((1..=MAX_EPOCH).contains(&epoch) && labels.iter().all(|t| label_ok(t)) && policy_ok(&policy));
        let mut ks = Keyset { keyset_id, epoch, prev, k, n, kem, policy, pk, commits, rest: [0; 32], fp: [0; 16], labels, tag: [0; 32] };
        ks.rest = rest_of(&ks.core());
        ks.fp = fp_of(&ks.keyset_id, &ks.pk, &ks.rest);
        ks.tag = hmac(k_tag, &[&ks.tag_input()]);
        ks
    }

    /// The canonical file text.
    pub fn serialize(&self) -> String {
        let mut s = String::from_utf8(self.tag_input()).expect("ASCII");
        s.push_str(&format!("tag {}\n", hex(&self.tag)));
        s
    }

    /// Does the tag verify under `k_tag` (constant-time)?
    pub fn tag_ok(&self, k_tag: &[u8; 32]) -> bool {
        crate::prim::ct_eq(&hmac(k_tag, &[&self.tag_input()]), &self.tag)
    }

    /// The policy names this version does not know (all of them in 1.0: it defines no entries). The read side
    /// warns about each and goes on; seal, rotate and show-words refuse.
    pub fn unknown_policy(&self) -> Vec<&str> {
        self.policy.iter().map(|(n, _)| n.as_str()).collect()
    }
}

/// The keyset lines and how many have been read (after a read, `i` is the 1-based number of that line).
struct Lines<'a> {
    lines: Vec<&'a str>,
    i: usize,
}

impl<'a> Lines<'a> {
    /// The next line with `want` stripped, and its 1-based number; a missing line or another start is a form
    /// error at that line.
    fn next(&mut self, want: &str) -> Result<(&'a str, usize), KeysetError> {
        let l = *self.lines.get(self.i).ok_or(KeysetError::Form(self.i + 1))?;
        self.i += 1;
        l.strip_prefix(want).map(|r| (r, self.i)).ok_or(KeysetError::Form(self.i))
    }

    /// Does the next line start with `p`?
    fn peek_starts(&self, p: &str) -> bool {
        self.lines.get(self.i).is_some_and(|l| l.starts_with(p))
    }
}

/// Parse a keyset file: canonical form, rest and fp recomputed.
pub fn parse(bytes: &[u8]) -> Result<Keyset, KeysetError> {
    if bytes.len() > MAX_FILE {
        return Err(KeysetError::TooLarge);
    }
    if !bytes.is_ascii() {
        return Err(KeysetError::NotAscii);
    }
    if bytes.starts_with(b"hive-keyset ") {
        return Err(KeysetError::OldFormat);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| KeysetError::NotAscii)?;
    let body = text.strip_suffix('\n').ok_or(KeysetError::Form(0))?;
    let mut r = Lines { lines: body.split('\n').collect(), i: 0 };
    let mut next = |want: &str| r.next(want);
    let (h, _) = next(HEADER_LINE)?;
    if !h.is_empty() {
        return Err(KeysetError::Form(1));
    }
    let (v, l) = next("keyset_id ")?;
    let keyset_id = unhex::<16>(v).ok_or(KeysetError::Form(l))?;
    let (v, l) = next("epoch ")?;
    let epoch = decimal(v, 10, u64::from(MAX_EPOCH)).ok_or(KeysetError::Form(l))? as u32;
    let prev = match next("prev ")? {
        ("none", _) => None,
        (h, l) => Some(unhex::<16>(h).ok_or(KeysetError::Form(l))?),
    };
    let (v, l) = next("k ")?;
    let k = decimal(v, 3, 255).ok_or(KeysetError::Form(l))? as u8;
    let (v, l) = next("n ")?;
    let n = decimal(v, 3, 255).ok_or(KeysetError::Form(l))? as u8;
    if k < 2 || n < k {
        return Err(KeysetError::Parameters);
    }
    let (v, _) = next("kem ")?;
    let kem = Kem::from_name(v).ok_or(KeysetError::UnknownKem)?;
    let mut policy: Vec<(String, String)> = Vec::new();
    while r.peek_starts("policy ") {
        let (v, l) = r.next("policy ")?;
        let (name, value) = v.split_once(' ').ok_or(KeysetError::Form(l))?;
        policy.push((name.to_string(), value.to_string()));
        if !policy_ok(&policy) {
            return Err(KeysetError::Form(l));
        }
    }
    let mut next = |want: &str| r.next(want);
    debug_assert!(kem.pk_len() == PK_LEN);
    let (v, l) = next("pk ")?;
    let pk = Box::new(unhex::<PK_LEN>(v).ok_or(KeysetError::Form(l))?);
    let mut commits = Vec::with_capacity(usize::from(n));
    for x in 1..=usize::from(n) {
        let (v, l) = next(&format!("commit {x} "))?;
        commits.push(unhex::<32>(v).ok_or(KeysetError::Form(l))?);
    }
    let (v, l) = next("fp ")?;
    let fp = unhex::<16>(v).ok_or(KeysetError::Form(l))?;
    let mut labels = Vec::with_capacity(usize::from(n));
    for x in 1..=usize::from(n) {
        let (v, l) = next(&format!("label {x}"))?;
        let t = match v.strip_prefix(' ') {
            None if v.is_empty() => "",
            Some(t) if !t.is_empty() && label_ok(t) => t,
            _ => return Err(KeysetError::Form(l)),
        };
        labels.push(t.to_string());
    }
    let (v, l) = next("tag ")?;
    let tag = unhex::<32>(v).ok_or(KeysetError::Form(l))?;
    if r.i != r.lines.len() {
        return Err(KeysetError::Form(r.i + 1));
    }
    let mut ks = Keyset { keyset_id, epoch, prev, k, n, kem, policy, pk, commits, rest: [0; 32], fp, labels, tag };
    if ks.serialize().as_bytes() != bytes {
        return Err(KeysetError::Form(0));
    }
    ks.rest = rest_of(&ks.core());
    if fp_of(&ks.keyset_id, &ks.pk, &ks.rest) != ks.fp {
        return Err(KeysetError::FpMismatch);
    }
    Ok(ks)
}

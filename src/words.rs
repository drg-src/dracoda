//! Share words, the paper form of a share (FORMAT.md): used by type-share, sheet and show-words.
//!
//! B = x || data (33 bytes, 264 bits, MSB first) becomes 24 data words of 11 bits from the BIP-39 English list, in
//! 3 groups of 8, each group followed by a check word: the first 11 bits of SHA-256("dracoda1/words" || keyset_id ||
//! x || g || bits_g), x and g one byte each, bits_g the group's 11 bytes. Decoding takes a whole list word, or its
//! first 4 or more letters, ASCII case-folded. Errors name the group or the
//! word position, never a word. These are not a wallet seed and not BIP-39 compatible: only the list is shared.

use crate::prim::{ct_eq, hex, sha256};
use zeroize::Zeroizing;

/// The BIP-39 English list (tests/vectors/bip39-english.txt; MIT, see THIRD-PARTY-NOTICES).
const LIST_TEXT: &str = include_str!("../tests/vectors/bip39-english.txt");
/// sha256 of that file, pinned (a test recomputes it).
pub const LIST_SHA256: &str = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda";
/// Words per share: 3 groups of 8 data words and 1 check word.
pub const WORDS: usize = 27;
const LABEL: &[u8] = b"dracoda1/words";

/// Why a word list was refused. Positions are 1-based over the 27 words.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum WordsError {
    /// Not 27 words.
    Count(usize),
    /// The word at this position is not a list word or a 4-letter start of one (or holds a non-letter).
    NotAWord(usize),
    /// The data words give x = 0.
    XZero,
    /// The check word failed in these groups (1..3); all three point to word 1 (it holds x), another paper, or a
    /// word wrong in every group.
    Check(Vec<u8>),
    /// The x typed from the paper differs from the x in the words.
    TypedX,
    /// k, x or data out of range when encoding.
    Input,
}

impl std::fmt::Display for WordsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WordsError::Count(n) => write!(f, "{n} words, but a share has {WORDS}"),
            WordsError::NotAWord(p) => write!(f, "word {p} (group {}, place {}) is not a list word or the 4-letter start of one", (p - 1) / 9 + 1, (p - 1) % 9 + 1),
            WordsError::XZero => f.write_str("word 1 gives x = 0, which no share has. Word 1 holds x, so check it against the paper"),
            WordsError::Check(gs) if gs.len() == 3 => f.write_str("the check word is wrong in all three groups. Word 1 is wrong (it holds x, which every check covers), this is another paper, or a word is wrong in every group"),
            WordsError::Check(gs) => write!(f, "the check word is wrong in group {}", gs.iter().map(u8::to_string).collect::<Vec<_>>().join(" and ")),
            WordsError::TypedX => f.write_str("word 1 or the typed x is wrong (word 1 holds x, and it differs from the typed x)"),
            WordsError::Input => f.write_str("x must be 1..255"),
        }
    }
}

impl std::error::Error for WordsError {}

fn list() -> impl Iterator<Item = &'static str> {
    LIST_TEXT.lines()
}

/// The list word with index `i` (0..2047).
pub fn word(i: u16) -> &'static str {
    list().nth(usize::from(i)).unwrap_or("")
}

fn bits11(b: &[u8; 33], start: usize) -> u16 {
    let mut v = 0u16;
    for k in 0..11 {
        let bit = start + k;
        v = (v << 1) | u16::from((b[bit / 8] >> (7 - bit % 8)) & 1);
    }
    v
}

fn check_word(keyset_id: &[u8; 16], x: u8, g: u8, group: &[u8]) -> u16 {
    let d = sha256(&[LABEL, keyset_id, &[x, g], group]);
    (u16::from(d[0]) << 3) | u16::from(d[1] >> 5)
}

/// The 27 word indices of a share (wiped on drop: they are the share).
pub fn encode(keyset_id: &[u8; 16], x: u8, data: &[u8; 32]) -> Result<Zeroizing<Vec<u16>>, WordsError> {
    if x == 0 {
        return Err(WordsError::Input);
    }
    let mut b = Zeroizing::new([0u8; 33]);
    b[0] = x;
    b[1..].copy_from_slice(data);
    let mut out = Zeroizing::new(Vec::with_capacity(WORDS));
    for g in 1..=3u8 {
        let base = 88 * usize::from(g - 1);
        for i in 0..8 {
            out.push(bits11(&b, base + 11 * i));
        }
        let lo = 11 * usize::from(g - 1);
        out.push(check_word(keyset_id, x, g, &b[lo..lo + 11]));
    }
    Ok(out)
}

/// The check of group g (1..3) from at least the first 9g typed words (word 1 holds x, which every check covers):
/// Ok(true) when the group's check word matches. A token that is not a list word is named by its place.
pub fn group_matches(keyset_id: &[u8; 16], tokens: &[&str], g: u8) -> Result<bool, WordsError> {
    let n = 9 * usize::from(g);
    if g == 0 || g > 3 || tokens.len() < n {
        return Err(WordsError::Count(tokens.len()));
    }
    let mut idx = Zeroizing::new(Vec::with_capacity(n));
    for (p, t) in tokens[..n].iter().enumerate() {
        idx.push(token_index(t).ok_or(WordsError::NotAWord(p + 1))?);
    }
    let mut b = Zeroizing::new([0u8; 33]);
    let mut bit = 0usize;
    for gg in 0..usize::from(g) {
        for &i in &idx[9 * gg..9 * gg + 8] {
            for k in (0..11).rev() {
                if (i >> k) & 1 == 1 {
                    b[bit / 8] |= 1 << (7 - bit % 8);
                }
                bit += 1;
            }
        }
    }
    let x = b[0];
    if b[0] == 0 {
        return Err(WordsError::XZero);
    }
    let lo = 11 * usize::from(g - 1);
    Ok(idx[n - 1] == check_word(keyset_id, x, g, &b[lo..lo + 11]))
}

/// The list word a typed token stands for (type-share echoes each group with it), or None when the token is not a
/// list word or the 4-letter start of one.
pub fn canonical(token: &str) -> Option<&'static str> {
    token_index(token).map(word)
}

/// `t` starts `w`, ASCII case ignored (bytes, so no slice can split a character).
fn starts_folded(w: &[u8], t: &[u8]) -> bool {
    w.len() >= t.len() && w[..t.len()].eq_ignore_ascii_case(t)
}

/// The list index of one typed word: a whole list word, or 4 or more letters that start exactly one list word
/// (the list is unique in its first 4 letters). ASCII letters only, case-folded. It compares in place and makes no
/// copy of the typed word (a copy would be an unwiped piece of the share).
fn token_index(token: &str) -> Option<u16> {
    let t = token.as_bytes();
    if t.is_empty() || !t.iter().all(u8::is_ascii_alphabetic) {
        return None;
    }
    let mut hit = None;
    for (i, w) in list().enumerate() {
        let w = w.as_bytes();
        if starts_folded(w, t) && (t.len() >= 4 || w.len() == t.len()) {
            if hit.is_some() {
                return None;
            }
            hit = u16::try_from(i).ok();
        }
    }
    hit
}

/// One published vector (tests/vectors/words-dracoda1.txt, case pattern-x7; PUBLISHED-TEST-KEY-NOT-SECRET) for
/// the check before any word is shown.
const KAT_ID: [u8; 16] = [0xa5; 16];
const KAT_X: u8 = 7;
const KAT_WORDS: &str = "also spot notable regret pizza coffee harvest ensure grain fog spot notable regret promote tiger audit journey chase sense bulk valley maple destroy tiger audit journey connect";

fn kat_data() -> [u8; 32] {
    let mut d = [0x5a; 32];
    d[16..].fill(0xc3);
    d
}

/// Before any word is shown, the encoder and the list in this build are checked: the list's sha256 and
/// length, one published vector encoded to its words, and those words decoded back to the same x and data.
/// Err names the part that failed (show-words exits 3, no word shown). The self-test covers the primitives,
/// not this.
pub fn self_check() -> Result<(), &'static str> {
    self_check_on(LIST_TEXT, KAT_WORDS)
}

fn self_check_on(list_text: &str, kat_words: &str) -> Result<(), &'static str> {
    if hex(&sha256(&[list_text.as_bytes()])) != LIST_SHA256 || list_text.lines().count() != 2048 {
        return Err("the word list in this build is not the pinned list");
    }
    let data = kat_data();
    let want: Vec<&str> = kat_words.split(' ').collect();
    let idx = encode(&KAT_ID, KAT_X, &data).map_err(|_| "the word encoder failed a published vector")?;
    if want.len() != WORDS || idx.len() != WORDS || idx.iter().zip(&want).any(|(&i, w)| word(i) != *w) {
        return Err("the word encoder failed a published vector");
    }
    match decode(&KAT_ID, &want, Some(KAT_X)) {
        Ok((x, back)) if x == KAT_X && ct_eq(&back[..], &data) => Ok(()),
        _ => Err("the word decoder failed a published vector"),
    }
}

/// x and the share data from 27 typed words, checked group by group; `typed_x` (from the paper) is a cross-check.
pub fn decode(keyset_id: &[u8; 16], tokens: &[&str], typed_x: Option<u8>) -> Result<(u8, Zeroizing<[u8; 32]>), WordsError> {
    if tokens.len() != WORDS {
        return Err(WordsError::Count(tokens.len()));
    }
    let mut idx = Zeroizing::new(Vec::with_capacity(WORDS));
    for (p, t) in tokens.iter().enumerate() {
        idx.push(token_index(t).ok_or(WordsError::NotAWord(p + 1))?);
    }
    let mut b = Zeroizing::new([0u8; 33]);
    let mut bit = 0usize;
    for g in 0..3 {
        for &i in &idx[9 * g..9 * g + 8] {
            for k in (0..11).rev() {
                if (i >> k) & 1 == 1 {
                    b[bit / 8] |= 1 << (7 - bit % 8);
                }
                bit += 1;
            }
        }
    }
    let x = b[0];
    if typed_x.is_some_and(|t| t != x) {
        return Err(WordsError::TypedX);
    }
    if x == 0 {
        return Err(WordsError::XZero);
    }
    let bad: Vec<u8> = (1..=3u8).filter(|&g| {
        let lo = 11 * usize::from(g - 1);
        idx[9 * usize::from(g) - 1] != check_word(keyset_id, x, g, &b[lo..lo + 11])
    }).collect();
    if !bad.is_empty() {
        return Err(WordsError::Check(bad));
    }
    let mut data = Zeroizing::new([0u8; 32]);
    data.copy_from_slice(&b[1..]);
    Ok((x, data))
}

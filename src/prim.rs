//! Hash, MAC and key derivation, and the strict hex used by every text format.
//!
//! Every HKDF call has no salt (RFC 5869 then uses 32 zero bytes) and puts the ids into `info` behind a
//! distinct label with fixed-length fields, so no two derivations share an input.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// SHA-256 over the concatenation of `parts`.
pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

/// HMAC-SHA256 over the concatenation of `parts`.
pub fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// HKDF-SHA256 with no salt, `info` = the concatenation of `info_parts`, 32 bytes out.
pub fn hkdf32(ikm: &[u8], info_parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand_multi_info(info_parts, out.as_mut()).expect("32 bytes is a valid HKDF length");
    out
}

/// Constant-time equality of two byte strings (length is not secret).
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// The X-Wing seed for a keyset.
pub fn derive_seed(kek: &[u8; 32], keyset_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    hkdf32(kek, &[b"dracoda1/xwing-seed", keyset_id])
}

/// The keyset tag key.
pub fn derive_tag_key(kek: &[u8; 32], keyset_id: &[u8; 16]) -> Zeroizing<[u8; 32]> {
    hkdf32(kek, &[b"dracoda1/tag", keyset_id])
}

/// The DEK wrap key from the KEM shared secret and the header from magic through file_id (112
/// bytes for kem_id 1).
pub fn derive_wrap_key(ss: &[u8; 32], prefix: &[u8; 112]) -> Zeroizing<[u8; 32]> {
    hkdf32(ss, &[b"dracoda1/wrap", prefix])
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(D[usize::from(b >> 4)]));
        s.push(char::from(D[usize::from(b & 15)]));
    }
    s
}

/// Strict hex: lowercase only, exactly `N` bytes. Anything else is None.
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != 2 * N {
        return None;
    }
    let nib = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for i in 0..N {
        out[i] = (nib(b[2 * i])? << 4) | nib(b[2 * i + 1])?;
    }
    Some(out)
}

/// A decimal in `[1-9][0-9]{0,max_digits-1}`, at most `max`. No sign, no leading zero, ASCII digits only.
pub fn decimal(s: &str, max_digits: usize, max: u64) -> Option<u64> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > max_digits || !(b'1'..=b'9').contains(&b[0]) || !b.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut v: u64 = 0;
    for c in b {
        v = v * 10 + u64::from(c - b'0');
    }
    (v <= max).then_some(v)
}

//! Shamir secret sharing of a 32-byte key over GF(2^8).
//!
//! Byte b of the key is the constant term of its own polynomial of degree k-1; share x holds the 32 values at
//! x (x = 1..n, never 0: the value at 0 is the key). Any k shares fix every polynomial; fewer than k shares
//! alone say nothing about the key. Secret buffers are wiped when dropped (best effort: copies made by moves
//! or by the operating system are out of reach).

use crate::gf256::{inv, mul};
use crate::rng::{self, RngError};
use zeroize::Zeroizing;

/// The key and share length in bytes.
pub const LEN: usize = 32;

/// One share: its point x (1..=255) and its 32 data bytes.
pub struct Share {
    pub x: u8,
    pub data: Zeroizing<[u8; LEN]>,
}

/// Why a split or an interpolation was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum ShamirError {
    /// k < 2, n < k, or the coefficient rows do not match k.
    BadParameters,
    /// A share at x = 0 (that value would be the key itself).
    ZeroX,
    /// Two shares at the same x (without this refusal they would silently give a wrong key).
    RepeatedX,
    /// No shares, or fewer than needed.
    TooFew,
    /// The operating system gave no randomness.
    Rng,
}

impl From<RngError> for ShamirError {
    fn from(_: RngError) -> Self {
        ShamirError::Rng
    }
}

/// Split `key` into n shares with threshold k = rest.len() + 1, using the given coefficient rows (row i holds
/// coefficient i+1 of every byte's polynomial). Pure: the caller supplies the randomness. Known-answer tests
/// use this; the production path is `split`.
pub fn split_with(key: &[u8; LEN], rest: &[Zeroizing<[u8; LEN]>], n: u8) -> Result<Vec<Share>, ShamirError> {
    let k = rest.len() + 1;
    if k < 2 || usize::from(n) < k {
        return Err(ShamirError::BadParameters);
    }
    let mut shares = Vec::with_capacity(usize::from(n));
    for x in 1..=n {
        let mut data = Zeroizing::new([0u8; LEN]);
        for b in 0..LEN {
            let mut acc = 0u8;
            for row in rest.iter().rev() {
                acc = mul(acc, x) ^ row[b];
            }
            data[b] = mul(acc, x) ^ key[b];
        }
        shares.push(Share { x, data });
    }
    Ok(shares)
}

/// Split `key` into n shares, any k of which rebuild it; the k-1 coefficient rows come from the OS CSPRNG.
pub fn split(key: &[u8; LEN], k: u8, n: u8) -> Result<Vec<Share>, ShamirError> {
    if k < 2 || n < k {
        return Err(ShamirError::BadParameters);
    }
    let mut rest = Vec::with_capacity(usize::from(k) - 1);
    for _ in 1..k {
        let mut row = Zeroizing::new([0u8; LEN]);
        rng::fill(row.as_mut())?;
        rest.push(row);
    }
    split_with(key, &rest, n)
}

/// The value at `t` of the polynomials through the given shares (Lagrange). t = 0 gives the key. Refuses an
/// empty list, x = 0 and repeated x before any division, so the inverse of zero is never taken.
pub fn interpolate(shares: &[&Share], t: u8) -> Result<Zeroizing<[u8; LEN]>, ShamirError> {
    if shares.is_empty() {
        return Err(ShamirError::TooFew);
    }
    for (i, s) in shares.iter().enumerate() {
        if s.x == 0 {
            return Err(ShamirError::ZeroX);
        }
        if shares[..i].iter().any(|o| o.x == s.x) {
            return Err(ShamirError::RepeatedX);
        }
    }
    let mut out = Zeroizing::new([0u8; LEN]);
    for (i, si) in shares.iter().enumerate() {
        let mut num = 1u8;
        let mut den = 1u8;
        for (j, sj) in shares.iter().enumerate() {
            if i != j {
                num = mul(num, t ^ sj.x);
                den = mul(den, si.x ^ sj.x);
            }
        }
        let w = mul(num, inv(den));
        for b in 0..LEN {
            out[b] ^= mul(w, si.data[b]);
        }
    }
    Ok(out)
}

/// The key from the first k shares (by x), plus the x values of any further shares that do not lie on the
/// same polynomials (empty when all agree; the caller refuses a non-empty list). Refuses k < 2, fewer than k
/// shares, x = 0 and repeated x.
pub fn combine(shares: &[&Share], k: u8) -> Result<(Zeroizing<[u8; LEN]>, Vec<u8>), ShamirError> {
    if k < 2 {
        return Err(ShamirError::BadParameters);
    }
    let mut sorted: Vec<&Share> = shares.to_vec();
    sorted.sort_by_key(|s| s.x);
    if sorted.len() < usize::from(k) {
        return Err(ShamirError::TooFew);
    }
    let (base, extra) = sorted.split_at(usize::from(k));
    let key = interpolate(base, 0)?;
    let mut disagree = Vec::new();
    for s in extra {
        if base.iter().any(|b| b.x == s.x) || extra.iter().filter(|e| e.x == s.x).count() > 1 {
            return Err(ShamirError::RepeatedX);
        }
        if s.x == 0 {
            return Err(ShamirError::ZeroX);
        }
        if *interpolate(base, s.x)? != *s.data {
            disagree.push(s.x);
        }
    }
    Ok((key, disagree))
}

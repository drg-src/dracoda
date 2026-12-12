//! Combine, init's key ceremony core, and keyset rebuild. Pure: no files.
//!
//! Every error carries its exit code: 2 refused input, 4 authentication failure (a commitment, the public key
//! rebuilt from the key, the tag, the fingerprint anchor).

use crate::kem::{self, Kem, PK_LEN};
use crate::keyset::{self, Keyset};
use crate::prim::{ct_eq, derive_seed, derive_tag_key, hex};
use crate::rng;
use crate::seal::Header;
use crate::shamir::{self, Share, LEN};
use crate::share::ShareLine;
use zeroize::Zeroizing;

/// Why a combine, a ceremony or a rebuild was refused.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum CombineError {
    /// `--expect-fp` differs from the keyset's fingerprint.
    ExpectFp,
    /// The share at x belongs to another keyset (id differs).
    ShareKeyset(u8),
    /// The share at x carries another fingerprint.
    ShareFp(u8),
    /// The share at x has another k.
    ShareK(u8),
    /// x is outside 1..n.
    ShareX(u8),
    /// Two shares at the same x.
    RepeatedX(u8),
    TooFew { have: usize, need: u8 },
    TooMany { have: usize, n: u8 },
    /// commit_x differs: the share at x is forged or damaged (exit 4).
    Commit(u8),
    /// An extra share does not lie on the polynomial of the first k (exit 4).
    Disagree(u8),
    /// The public key rebuilt from the combined key differs from the keyset's (exit 4).
    PkMismatch,
    /// The keyset tag does not verify (exit 4).
    Tag,
    /// rebuild-keyset: the rebuilt fingerprint differs from `--expect-fp` or from the shares' (exit 4).
    RebuiltFp { exactly_k: bool },
    /// init: the self-check found a key that does not rebuild the public key (exit 4).
    SelfCheck,
    /// init and rotate begin: the new key pair does not round-trip (encapsulate, then decapsulate; exit 4).
    RoundTrip,
    /// recover: the share at x belongs to another keyset than the sealed file.
    FileShareKeyset(u8),
    /// recover: the share at x has a different fingerprint than the sealed file.
    FileShareFp(u8),
    /// recover: the share at x has a different k than the first share given.
    MixedK(u8),
    /// recover: the fingerprint rebuilt from the shares' key differs from the file's (exit 4).
    NotGenuine { exactly_k: bool },
    /// recover: more than k shares, and these x values are off the polynomial of k shares whose key rebuilds the
    /// file's fingerprint, with at most (m - k) / 2 of the m shares off, so the answer is the only one (exit 4).
    Forged(Vec<u8>),
    /// recover: file and shares agree, `--expect-fp` (the paper) differs (exit 4).
    PaperFp,
    /// recover: more than k shares that disagree, and no tried k-subset both rebuilds the file's fingerprint and
    /// leaves at most (m - k) / 2 of the m shares off, so no share can be named (exit 4).
    Unnamed,
    /// k, n, epoch or labels out of range (exit 2).
    Parameters,
    /// The operating system gave no randomness (exit 3).
    Rng,
}

impl CombineError {
    pub fn exit_code(&self) -> u8 {
        use CombineError::*;
        match self {
            Commit(_) | Disagree(_) | PkMismatch | Tag | RebuiltFp { .. } | SelfCheck | RoundTrip | NotGenuine { .. } | Forged(_) | PaperFp | Unnamed => 4,
            Rng => 3,
            _ => 2,
        }
    }
}

impl std::fmt::Display for CombineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use CombineError::*;
        match self {
            ExpectFp => f.write_str("this keyset's fingerprint does not match --expect-fp. It is the wrong keyset, or someone swapped it"),
            ShareKeyset(x) => write!(f, "share x={x} belongs to another keyset"),
            ShareFp(x) => write!(f, "share x={x} has a different fingerprint than the keyset"),
            ShareK(x) => write!(f, "share x={x} has a different k than the keyset"),
            ShareX(x) => write!(f, "share x={x} is outside 1..n of this keyset"),
            RepeatedX(x) => write!(f, "share x={x} was given twice"),
            TooFew { have, need } => write!(f, "{have} shares given, {need} needed"),
            TooMany { have, n } => write!(f, "{have} shares given, but the keyset has only {n}"),
            Commit(x) => write!(f, "share x={x} does not match its commitment in the keyset, so it is forged or damaged. Nothing was written"),
            Disagree(x) => write!(f, "share x={x} does not lie on the same polynomial as the others, so it is wrong"),
            PkMismatch => f.write_str("the combined key does not rebuild the keyset's public key. Nothing was written"),
            Tag => f.write_str("the keyset tag does not verify, so a label or the keyset was changed"),
            RebuiltFp { exactly_k } => {
                f.write_str("the rebuilt fingerprint does not match. Check --n, --epoch, --prev, --kem and --policy against a recovery sheet")?;
                if *exactly_k { f.write_str(", or one of these shares is wrong. Try another set of k") } else { Ok(()) }
            }
            SelfCheck => f.write_str("init self-check failed: the shares do not rebuild the key behind the public key. Nothing was written"),
            RoundTrip => f.write_str("key-pair check failed: a test encapsulation to the new public key did not round-trip (refused, or a different secret on decapsulation). Nothing was written"),
            FileShareKeyset(x) => write!(f, "share x={x} belongs to another keyset than the sealed file"),
            FileShareFp(x) => write!(f, "share x={x} has a different fingerprint than the sealed file"),
            MixedK(x) => write!(f, "share x={x} has a different k than the first share given"),
            NotGenuine { exactly_k } => {
                f.write_str("the shares are not genuine for this file, or the file's header was changed. Check with rebuild-keyset and your paper")?;
                if *exactly_k {
                    f.write_str(". With exactly k shares, a wrong share cannot be named. Give two more genuine shares to name one")?;
                }
                f.write_str(". Nothing was written")
            }
            Forged(xs) => {
                let names: Vec<String> = xs.iter().map(|x| format!("x={x}")).collect();
                write!(f, "share {} does not lie on the polynomial of the shares that rebuild this file's fingerprint, so it is forged or damaged (it can be named because more than k shares were given and enough of them agree on one answer). Nothing was written. Run recover again without it", names.join(", "))
            }
            PaperFp => f.write_str("the file and the shares match each other, but not the fingerprint on your paper. Nothing was written"),
            Unnamed => write!(f, "more than k shares were given and they disagree, but no share can be named for certain. No set of k of them (at most {NAME_TRIES} sets tried) rebuilds this file's fingerprint while leaving few enough of the others out. Too few may be genuine, too many may be wrong (naming w wrong shares needs at least k + 2w shares), or the search stopped at its limit (give the shares you trust most first). With exactly k shares, recover also checks the header. Nothing was written"),
            Parameters => f.write_str("k, n, epoch or a label is out of range"),
            Rng => f.write_str("the operating system could not supply random bytes"),
        }
    }
}

impl std::error::Error for CombineError {}

/// The header check: does this sealed header belong to this keyset (kem, keyset_id, fp, epoch and rest)? Err names
/// what the file needs (exit 2), before any share is read.
pub fn header_matches(h: &Header, ks: &Keyset) -> Result<(), String> {
    const NO: &str = "the file's header does not match this keyset";
    if h.kem != ks.kem {
        return Err(format!("{NO}: the file names KEM id {}, but the keyset uses {} (id {})", h.kem.id(), ks.kem.name(), ks.kem.id()));
    }
    if h.keyset_id != ks.keyset_id || h.fp != ks.fp || h.epoch != ks.epoch {
        return Err(format!("{NO}: this file was sealed for keyset {} epoch {} (fingerprint {}), but the given keyset is {} epoch {}", hex(&h.keyset_id), h.epoch, hex(&h.fp), hex(&ks.keyset_id), ks.epoch));
    }
    if !ct_eq(&h.rest, &ks.rest) {
        return Err(format!("{NO}: same keyset id, epoch and fingerprint, but the header's core hash differs (the header was changed)"));
    }
    Ok(())
}

fn to_share(s: &ShareLine) -> Share {
    Share { x: s.x, data: Zeroizing::new(*s.data) }
}

/// The public key for a KEK and keyset id.
pub fn public_key_for(kek: &[u8; LEN], keyset_id: &[u8; 16]) -> Box<[u8; PK_LEN]> {
    Box::new(kem::public_key(&derive_seed(kek, keyset_id)))
}

/// Combine: the expected fingerprint, every share's fields against the keyset, the commitments, interpolation,
/// the public key rebuilt from the KEK, then the tag. Returns the KEK.
pub fn combine(ks: &Keyset, shares: &[ShareLine], expect_fp: Option<&[u8; 16]>) -> Result<Zeroizing<[u8; LEN]>, CombineError> {
    if let Some(e) = expect_fp {
        if e != &ks.fp {
            return Err(CombineError::ExpectFp);
        }
    }
    for (i, s) in shares.iter().enumerate() {
        if s.keyset_id != ks.keyset_id {
            return Err(CombineError::ShareKeyset(s.x));
        }
        if s.fp != ks.fp {
            return Err(CombineError::ShareFp(s.x));
        }
        if s.k != ks.k {
            return Err(CombineError::ShareK(s.x));
        }
        if s.x == 0 || s.x > ks.n {
            return Err(CombineError::ShareX(s.x));
        }
        if shares[..i].iter().any(|o| o.x == s.x) {
            return Err(CombineError::RepeatedX(s.x));
        }
    }
    if shares.len() < usize::from(ks.k) {
        return Err(CombineError::TooFew { have: shares.len(), need: ks.k });
    }
    if shares.len() > usize::from(ks.n) {
        return Err(CombineError::TooMany { have: shares.len(), n: ks.n });
    }
    for s in shares {
        let c = keyset::commit(&ks.keyset_id, s.x, &s.data);
        if !ct_eq(&c, &ks.commits[usize::from(s.x) - 1]) {
            return Err(CombineError::Commit(s.x));
        }
    }
    let owned: Vec<Share> = shares.iter().map(to_share).collect();
    let refs: Vec<&Share> = owned.iter().collect();
    let (kek, disagree) = shamir::combine(&refs, ks.k).map_err(|_| CombineError::Parameters)?;
    if let Some(&x) = disagree.first() {
        return Err(CombineError::Disagree(x));
    }
    if !ct_eq(&public_key_for(&kek, &ks.keyset_id)[..], &ks.pk[..]) {
        return Err(CombineError::PkMismatch);
    }
    if !ks.tag_ok(&derive_tag_key(&kek, &ks.keyset_id)) {
        return Err(CombineError::Tag);
    }
    Ok(kek)
}

/// The most k-share subsets recover tries, when more than k shares disagree, to name the wrong ones (each try
/// derives a public key).
pub const NAME_TRIES: usize = 1000;

/// recover, without a keyset: the shares against the sealed file's header, the KEK by
/// interpolation, and the fingerprint rebuilt from the KEK's public key and the header's rest. A match needs
/// the genuine KEK (pk is behind the fingerprint, up to a 2^128 search); a match with `expect_fp` (the paper)
/// also rules out a file whose header and shares were made up together.
pub fn recover(h: &Header, shares: &[ShareLine], expect_fp: Option<&[u8; 16]>) -> Result<Zeroizing<[u8; LEN]>, CombineError> {
    let Some(first) = shares.first() else {
        return Err(CombineError::TooFew { have: 0, need: 2 });
    };
    let k = first.k;
    for (i, s) in shares.iter().enumerate() {
        if s.keyset_id != h.keyset_id {
            return Err(CombineError::FileShareKeyset(s.x));
        }
        if s.fp != h.fp {
            return Err(CombineError::FileShareFp(s.x));
        }
        if s.k != k {
            return Err(CombineError::MixedK(s.x));
        }
        if shares[..i].iter().any(|o| o.x == s.x) {
            return Err(CombineError::RepeatedX(s.x));
        }
    }
    if shares.len() < usize::from(k) {
        return Err(CombineError::TooFew { have: shares.len(), need: k });
    }
    let owned: Vec<Share> = shares.iter().map(to_share).collect();
    let refs: Vec<&Share> = owned.iter().collect();
    let genuine = |kek: &[u8; LEN]| ct_eq(&keyset::fp_of(&h.keyset_id, &public_key_for(kek, &h.keyset_id), &h.rest), &h.fp);
    let (kek, disagree) = shamir::combine(&refs, k).map_err(|_| CombineError::Parameters)?;
    if !disagree.is_empty() {
        drop(kek);
        return Err(match name_wrong(&refs, k, &genuine) {
            Some(xs) if !xs.is_empty() => CombineError::Forged(xs),
            _ => CombineError::Unnamed,
        });
    }
    if !genuine(&kek) {
        return Err(CombineError::NotGenuine { exactly_k: shares.len() == usize::from(k) });
    }
    if let Some(e) = expect_fp {
        if !ct_eq(e, &h.fp) {
            return Err(CombineError::PaperFp);
        }
    }
    Ok(kek)
}

/// The x values of the shares off the polynomial of the first k-subset (in index order, at most NAME_TRIES
/// subsets) whose key passes `genuine` and leaves at most (m - k) / 2 of the m shares off; None when no tried
/// subset does. The bound is what makes a name safe: two wrong shares whose errors cancel at x = 0 rebuild the true
/// key from a wrong polynomial, and that polynomial would blame genuine shares. A polynomial with at most (m - k) / 2
/// shares off is the true one unless at least (m - k) / 2 + 2 of the shares were made wrong together (two distinct
/// polynomials of degree k - 1 that meet at x = 0 share at most k - 2 other points).
fn name_wrong(refs: &[&Share], k: u8, genuine: &dyn Fn(&[u8; LEN]) -> bool) -> Option<Vec<u8>> {
    let m = refs.len();
    let k = usize::from(k);
    if k == 0 || k > m {
        return None;
    }
    let mut idx: Vec<usize> = (0..k).collect();
    for _ in 0..NAME_TRIES {
        let base: Vec<&Share> = idx.iter().map(|&i| refs[i]).collect();
        if let Ok(key) = shamir::interpolate(&base, 0) {
            if genuine(&key) {
                let mut off = Vec::new();
                for (j, s) in refs.iter().enumerate() {
                    if idx.contains(&j) {
                        continue;
                    }
                    let on = shamir::interpolate(&base, s.x).map(|v| ct_eq(&v[..], &s.data[..])).unwrap_or(false);
                    if !on {
                        off.push(s.x);
                    }
                }
                if 2 * off.len() <= m - k {
                    return Some(off);
                }
            }
        }
        let mut i = k;
        loop {
            if i == 0 {
                return None;
            }
            i -= 1;
            if idx[i] < m - k + i {
                break;
            }
        }
        idx[i] += 1;
        for j in i + 1..k {
            idx[j] = idx[j - 1] + 1;
        }
    }
    None
}









/// A finished ceremony: the keyset and every share line, x = 1..n.
pub struct Made {
    pub keyset: Keyset,
    pub shares: Vec<ShareLine>,
}

fn binom_at_most(n: u8, k: u8, cap: u64) -> Option<u64> {
    let mut c: u64 = 1;
    for i in 0..u64::from(k) {
        c = c * (u64::from(n) - i) / (i + 1);
        if c > cap {
            return None;
        }
    }
    Some(c)
}

fn subsets(n: u8, k: u8) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut cur: Vec<u8> = (1..=k).collect();
    loop {
        out.push(cur.clone());
        let mut i = usize::from(k);
        while i > 0 && cur[i - 1] == n - k + i as u8 {
            i -= 1;
        }
        if i == 0 {
            return out;
        }
        cur[i - 1] += 1;
        for j in i..usize::from(k) {
            cur[j] = cur[j - 1] + 1;
        }
    }
}

/// The ceremony core with explicit randomness (Appendix A and tests use this; `make` draws from the OS).
/// Includes the self-check (shares rebuild the key) and the key-pair round trip (with `eseed`, a fresh random value
/// from `make`, a fixed one in Appendix A and tests) before anything is returned for writing.
#[allow(clippy::too_many_arguments)]
pub fn make_with(kek: &[u8; LEN], keyset_id: [u8; 16], epoch: u32, prev: Option<[u8; 16]>, k: u8, n: u8, rest: &[Zeroizing<[u8; LEN]>], labels: Vec<String>, eseed: &Zeroizing<[u8; 64]>) -> Result<Made, CombineError> {
    if k < 2 || n < k || rest.len() != usize::from(k) - 1 || labels.len() != usize::from(n) || !(1..=keyset::MAX_EPOCH).contains(&epoch) || !labels.iter().all(|t| keyset::label_ok(t)) {
        return Err(CombineError::Parameters);
    }
    let parts = shamir::split_with(kek, rest, n).map_err(|_| CombineError::Parameters)?;
    #[allow(unused_mut)]
    let mut pk = public_key_for(kek, &keyset_id);




    let commits: Vec<[u8; 32]> = parts.iter().map(|s| keyset::commit(&keyset_id, s.x, &s.data)).collect();
    let ks = Keyset::build(keyset_id, epoch, prev, k, n, Kem::XwingD11, Vec::new(), pk, commits, labels, &derive_tag_key(kek, &keyset_id));
    self_check(&ks, &parts)?;
    round_trip(kek, &ks, eseed)?;
    let shares = parts
        .into_iter()
        .map(|s| ShareLine { keyset_id, fp: ks.fp, k, x: s.x, data: s.data })
        .collect();
    Ok(Made { keyset: ks, shares })
}

/// The key-pair round trip: encapsulate to the new public key with `eseed`, decapsulate with the seed from the KEK and compare the
/// two secrets in constant time; both are wiped on drop. Any refusal or difference is RoundTrip (exit 4).
fn round_trip(kek: &[u8; LEN], ks: &Keyset, eseed: &Zeroizing<[u8; 64]>) -> Result<(), CombineError> {
    let (ct, ss) = kem::encapsulate(&ks.pk, eseed).map_err(|_| CombineError::RoundTrip)?;
    #[allow(unused_mut)]
    let mut back = kem::decapsulate(&derive_seed(kek, &ks.keyset_id), &ct).map_err(|_| CombineError::RoundTrip)?;




    if !ct_eq(&ss[..], &back[..]) {
        return Err(CombineError::RoundTrip);
    }
    Ok(())
}

/// The self-check: interpolate from shares 1..k and n-k+1..n (every k-subset when C(n, k) <= 1,000), rebuild the
/// public key from each result and compare; check every commitment.
fn self_check(ks: &Keyset, parts: &[Share]) -> Result<(), CombineError> {
    for s in parts {
        if !ct_eq(&keyset::commit(&ks.keyset_id, s.x, &s.data), &ks.commits[usize::from(s.x) - 1]) {
            return Err(CombineError::SelfCheck);
        }
    }
    let sets: Vec<Vec<u8>> = if binom_at_most(ks.n, ks.k, 1_000).is_some() {
        subsets(ks.n, ks.k)
    } else {
        vec![(1..=ks.k).collect(), (ks.n - ks.k + 1..=ks.n).collect()]
    };
    for set in sets {
        let pick: Vec<&Share> = set.iter().map(|&x| &parts[usize::from(x) - 1]).collect();
        let kek = shamir::interpolate(&pick, 0).map_err(|_| CombineError::SelfCheck)?;
        if !ct_eq(&public_key_for(&kek, &ks.keyset_id)[..], &ks.pk[..]) {
            return Err(CombineError::SelfCheck);
        }
    }
    Ok(())
}

/// The production ceremony core: KEK, keyset id and coefficients from the OS CSPRNG.
pub fn make(k: u8, n: u8, labels: Vec<String>, epoch: u32, prev: Option<[u8; 16]>) -> Result<Made, CombineError> {
    if k < 2 || n < k {
        return Err(CombineError::Parameters);
    }
    let mut kek = Zeroizing::new([0u8; LEN]);
    rng::fill(kek.as_mut()).map_err(|_| CombineError::Rng)?;
    let mut keyset_id = [0u8; 16];
    rng::fill(&mut keyset_id).map_err(|_| CombineError::Rng)?;
    let mut rest = Vec::with_capacity(usize::from(k) - 1);
    for _ in 1..k {
        let mut row = Zeroizing::new([0u8; LEN]);
        rng::fill(row.as_mut()).map_err(|_| CombineError::Rng)?;
        rest.push(row);
    }
    let mut eseed = Zeroizing::new([0u8; 64]);
    rng::fill(eseed.as_mut()).map_err(|_| CombineError::Rng)?;
    make_with(&kek, keyset_id, epoch, prev, k, n, &rest, labels, &eseed)
}

/// rebuild-keyset: rebuild a lost keyset from k or more shares, with the kem and policy lines from the sheet,
/// anchored on the typed `expect_fp`. Returns the keyset (labels empty) and the KEK (for `--check-sealed`).
#[allow(clippy::too_many_arguments)]
pub fn rebuild(k: u8, n: u8, epoch: u32, prev: Option<[u8; 16]>, kem: Kem, policy: &[(String, String)], expect_fp: &[u8; 16], shares: &[ShareLine]) -> Result<(Keyset, Zeroizing<[u8; LEN]>), CombineError> {
    if k < 2 || n < k || !(1..=keyset::MAX_EPOCH).contains(&epoch) || !keyset::policy_ok(policy) {
        return Err(CombineError::Parameters);
    }
    let first = shares.first().ok_or(CombineError::TooFew { have: 0, need: k })?;
    for (i, s) in shares.iter().enumerate() {
        if s.keyset_id != first.keyset_id {
            return Err(CombineError::ShareKeyset(s.x));
        }
        if s.fp != first.fp {
            return Err(CombineError::ShareFp(s.x));
        }
        if s.k != k {
            return Err(CombineError::ShareK(s.x));
        }
        if s.x == 0 || s.x > n {
            return Err(CombineError::ShareX(s.x));
        }
        if shares[..i].iter().any(|o| o.x == s.x) {
            return Err(CombineError::RepeatedX(s.x));
        }
    }
    if shares.len() < usize::from(k) {
        return Err(CombineError::TooFew { have: shares.len(), need: k });
    }
    let owned: Vec<Share> = shares.iter().map(to_share).collect();
    let refs: Vec<&Share> = owned.iter().collect();
    let (kek, disagree) = shamir::combine(&refs, k).map_err(|_| CombineError::Parameters)?;
    if let Some(&x) = disagree.first() {
        return Err(CombineError::Disagree(x));
    }
    let mut sorted = refs.clone();
    sorted.sort_by_key(|s| s.x);
    let base = &sorted[..usize::from(k)];
    let mut commits = Vec::with_capacity(usize::from(n));
    for x in 1..=n {
        let d = shamir::interpolate(base, x).map_err(|_| CombineError::Parameters)?;
        commits.push(keyset::commit(&first.keyset_id, x, &d));
    }
    let ks = Keyset::build(first.keyset_id, epoch, prev, k, n, kem, policy.to_vec(), public_key_for(&kek, &first.keyset_id), commits, vec![String::new(); usize::from(n)], &derive_tag_key(&kek, &first.keyset_id));
    if &ks.fp != expect_fp || ks.fp != first.fp {
        return Err(CombineError::RebuiltFp { exactly_k: shares.len() == usize::from(k) });
    }
    Ok((ks, kek))
}

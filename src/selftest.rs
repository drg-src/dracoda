//! The self-test: compiled-in known answers, each from a data file the cargo tests share
//! (tests/vectors/kat/, the X-Wing draft -11 vectors and the frozen Appendix A), checked before a command acts.
//! No randomness, no file, no log; its own catch_unwind, so a panic counts as a failure; no unwrap on vector data.
//! It shows that this build computes these primitives as their sources say, on short inputs, on this machine and on
//! the backend the CPU picks; it is not a FIPS or power-on self-test and says nothing about side channels.

use crate::combine;
use crate::gf256;
use crate::kem;
use crate::prim::{ct_eq, hmac, sha256};
use crate::share;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// The data files, by item (each one is also read by the cargo tests).
pub(crate) struct Kat<'a> {
    pub sha: &'a str,
    pub hmac: &'a str,
    pub hkdf: &'a str,
    pub gf: &'a str,
    pub aead_282: &'a str,
    pub aead_a5: &'a str,
    pub xwing: &'a str,
    pub appx: &'a str,
}

const COMPILED: Kat<'static> = Kat {
    sha: include_str!("../tests/vectors/kat/sha256-nist-abc.txt"),
    hmac: include_str!("../tests/vectors/kat/hmac-sha256-rfc4231-case1.txt"),
    hkdf: include_str!("../tests/vectors/kat/hkdf-sha256-rfc5869-case1.txt"),
    gf: include_str!("../tests/vectors/kat/gf256-fips197-4-2.txt"),
    aead_282: include_str!("../tests/vectors/kat/chacha20poly1305-rfc8439-2-8-2.txt"),
    aead_a5: include_str!("../tests/vectors/kat/chacha20poly1305-rfc8439-a5.txt"),
    xwing: include_str!("../tests/vectors/xwing-draft-11.json"),
    appx: include_str!("../tests/vectors/appendix-a.txt"),
};

/// Run every known answer of this build; Err names the first item that failed.
pub fn run() -> Result<(), String> {
    run_on(&COMPILED)
}

/// The checks on `k`, inside the panic guard (the tests run changed data through this same path).
fn run_on(k: &Kat) -> Result<(), String> {
    guarded(|| checks(k))
}














/// A panic inside the checks is a failure, never an abort of the command.
fn guarded(f: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(_) => Err("a known-answer check panicked".into()),
    }
}

fn hexval(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

/// The value of `name` in a `name hex` data file (lines starting with `#` are comments; the first match counts).
fn field(item: &str, text: &str, name: &str) -> Result<Vec<u8>, String> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')))
        .and_then(hexval)
        .ok_or_else(|| format!("{item}: data field {name} missing or not hex"))
}

fn fixed<const N: usize>(item: &str, v: Vec<u8>) -> Result<[u8; N], String> {
    v.try_into().map_err(|_| format!("{item}: a data field has the wrong length"))
}

/// A string field of the first object in the X-Wing vector list.
fn xwing_field(json: &str, name: &str) -> Result<Vec<u8>, String> {
    let first = json.split('}').next().unwrap_or("");
    let key = format!("\"{name}\": \"");
    let at = first.find(&key).ok_or_else(|| format!("X-Wing vector 1: no {name}"))? + key.len();
    let end = first[at..].find('"').ok_or_else(|| format!("X-Wing vector 1: {name} not closed"))?;
    hexval(&first[at..at + end]).ok_or_else(|| format!("X-Wing vector 1: {name} not hex"))
}

fn check(item: &str, ok: bool) -> Result<(), String> {
    if ok { Ok(()) } else { Err(format!("{item}: the result differs from the known answer")) }
}

fn aead(item: &str, text: &str) -> Result<(), String> {
    let key: [u8; 32] = fixed(item, field(item, text, "key")?)?;
    let nonce = Nonce::from(fixed::<12>(item, field(item, text, "nonce")?)?);
    let aad = field(item, text, "aad")?;
    let pt = field(item, text, "plaintext")?;
    let ct = field(item, text, "ciphertext")?;
    let tag = Tag::from(fixed::<16>(item, field(item, text, "tag")?)?);
    let c = ChaCha20Poly1305::new(&Key::from(key));
    let mut buf = pt.clone();
    let t = c.encrypt_inout_detached(&nonce, &aad, buf.as_mut_slice().into()).map_err(|_| format!("{item}: encryption refused"))?;
    check(&format!("{item} encryption"), ct_eq(&buf, &ct) && ct_eq(&t, &tag))?;
    let mut back = ct.clone();
    let opened = c.decrypt_inout_detached(&nonce, &aad, back.as_mut_slice().into(), &tag).is_ok();




    check(&format!("{item} decryption"), opened && ct_eq(&back, &pt))?;
    let mut bad = tag;
    bad[0] ^= 1;




    let mut again = ct;
    check(&format!("{item} tag refusal"), c.decrypt_inout_detached(&nonce, &aad, again.as_mut_slice().into(), &bad).is_err())
}

fn checks(k: &Kat) -> Result<(), String> {
    let it = "SHA-256 abc";
    check(it, ct_eq(&sha256(&[&field(it, k.sha, "message")?]), &field(it, k.sha, "digest")?))?;

    let it = "HMAC-SHA-256 RFC 4231 case 1";
    check(it, ct_eq(&hmac(&field(it, k.hmac, "key")?, &[&field(it, k.hmac, "data")?]), &field(it, k.hmac, "mac")?))?;

    let it = "HKDF-SHA-256 RFC 5869 case 1";
    let want = field(it, k.hkdf, "okm")?;
    let mut okm = vec![0u8; want.len()];
    Hkdf::<Sha256>::new(Some(&field(it, k.hkdf, "salt")?), &field(it, k.hkdf, "ikm")?)
        .expand(&field(it, k.hkdf, "info")?, &mut okm)
        .map_err(|_| format!("{it}: expand refused"))?;
    check(it, ct_eq(&okm, &want))?;

    let it = "GF(2^8) FIPS 197 4.2";
    let (a, b, p) = (fixed::<1>(it, field(it, k.gf, "a")?)?, fixed::<1>(it, field(it, k.gf, "b")?)?, fixed::<1>(it, field(it, k.gf, "product")?)?);
    check(it, gf256::mul(a[0], b[0]) == p[0])?;

    aead("ChaCha20-Poly1305 RFC 8439 2.8.2", k.aead_282)?;
    aead("ChaCha20-Poly1305 RFC 8439 A.5", k.aead_a5)?;

    let it = "X-Wing draft -11 vector 1";
    let seed: [u8; 32] = fixed(it, xwing_field(k.xwing, "seed")?)?;
    let pk = kem::public_key(&seed);
    check(&format!("{it} key from seed"), ct_eq(&pk, &xwing_field(k.xwing, "pk")?))?;
    let eseed = Zeroizing::new(fixed::<64>(it, xwing_field(k.xwing, "eseed")?)?);
    let (ct, ss) = kem::encapsulate(&pk, &eseed).map_err(|_| format!("{it}: encapsulation refused"))?;
    let want_ss = xwing_field(k.xwing, "ss")?;
    check(&format!("{it} encapsulation"), ct_eq(&ct, &xwing_field(k.xwing, "ct")?) && ct_eq(&ss[..], &want_ss))?;
    #[allow(unused_mut)]
    let mut ss2 = kem::decapsulate(&seed, &ct).map_err(|_| format!("{it}: decapsulation refused"))?;




    check(&format!("{it} decapsulation"), ct_eq(&ss2[..], &want_ss))?;

    let it = "Appendix A make";
    let kek: [u8; 32] = fixed(it, field(it, k.appx, "kek")?)?;
    let keyset_id: [u8; 16] = fixed(it, field(it, k.appx, "keyset_id")?)?;
    let rows = vec![
        Zeroizing::new(fixed::<32>(it, field(it, k.appx, "coefficient_row_1")?)?),
        Zeroizing::new(fixed::<32>(it, field(it, k.appx, "coefficient_row_2")?)?),
    ];
    let labels = vec!["Alice".to_string(), String::new(), String::new(), String::new(), String::new()];
    let made = combine::make_with(&kek, keyset_id, 1, None, 3, 5, &rows, labels, &Zeroizing::new([0x47; 64])).map_err(|_| format!("{it}: make refused"))?;
    check(&format!("{it} fp"), ct_eq(&made.keyset.fp, &field(it, k.appx, "fp")?))?;
    let line = k.appx.lines().find_map(|l| l.strip_prefix("share_1 ")).ok_or_else(|| format!("{it}: no share_1"))?;
    let first = made.shares.first().ok_or_else(|| format!("{it}: no share"))?;
    check(&format!("{it} share 1"), ct_eq(share::format(first).as_bytes(), line.as_bytes()))
}

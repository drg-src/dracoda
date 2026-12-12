//! Sealed file DRACODAS 1: header, DEK wrap through X-Wing,
//! and the chunk stream.
//!
//! Pure functions over byte slices and Read/Write; files, temp names and exit codes are the command layer's.
//! Chunk i = ChaCha20-Poly1305 under the DEK, nonce = i (11 bytes, big-endian) || last flag, AD =
//! SHA-256("dracoda1/chunk" || magic || aead_id || chunk_log2 || file_id). The flag is implied by position and
//! every chunk is decrypted exactly once.

use crate::kem::{self, Kem, CT_LEN, ENC_RAND_LEN, PK_LEN, SEED_LEN};
use crate::prim::{ct_eq, derive_wrap_key, sha256};
use sha2::{Digest, Sha256};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, Tag};
use std::io::{Read, Write};
use zeroize::{Zeroize, Zeroizing};

pub const MAGIC: &[u8; 8] = b"DRACODAS";
pub const VERSION: u8 = 1;
pub const AEAD_ID: u8 = 1;
pub const CHUNK_LOG2: u8 = 16;
pub const CHUNK: usize = 1 << 16;
pub const TAG_LEN: usize = 16;
/// Header bytes from magic through file_id: the wrap key's info.
pub const PREFIX_LEN: usize = 112;
/// Header length for kem_id 1: prefix, ciphertext, wrapped DEK.
pub const HEADER_LEN: usize = PREFIX_LEN + CT_LEN + 48;
/// At most 2^32 chunks per file.
pub const MAX_CHUNKS: u64 = 1 << 32;

/// A parsed header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub kem: Kem,
    pub keyset_id: [u8; 16],
    pub fp: [u8; 16],
    /// The keyset's rest, copied by seal and checked by every reader that holds a keyset.
    pub rest: [u8; 32],
    pub epoch: u32,
    pub file_id: [u8; 32],
    pub ct: Box<[u8; CT_LEN]>,
    pub wrapped: [u8; 48],
}

/// Why sealing or opening failed.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum SealError {
    /// A fixed header field (magic, version, kem_id, aead_id, chunk_log2) is not ours, or the input is
    /// shorter than a header (exit 2).
    Header(&'static str),
    /// The public key failed its checks (exit 2).
    BadPublicKey,
    /// A tag failed, the KEM refused, or the body is cut or extended (exit 4).
    Auth,
    /// More than 2^32 chunks (exit 2).
    TooLarge,
    /// Reading or writing failed (exit 3).
    Io,
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::Header(what) => write!(f, "not a Dracoda sealed file this version can read: {what}"),
            SealError::BadPublicKey => f.write_str("the keyset's public key is not a valid X-Wing key"),
            SealError::Auth => f.write_str("the sealed file failed authentication. It was changed or cut short, or it was sealed for another key"),
            SealError::TooLarge => f.write_str("the input is larger than the 2^32-chunk limit (256 TiB)"),
            SealError::Io => f.write_str("reading or writing failed"),
        }
    }
}

impl std::error::Error for SealError {}

impl Header {
    /// Bytes 0..112: the fixed fields, ids, fp, rest, epoch and file_id (the wrap key's info).
    pub fn prefix(&self) -> [u8; PREFIX_LEN] {
        let mut p = [0u8; PREFIX_LEN];
        p[..8].copy_from_slice(MAGIC);
        p[8] = VERSION;
        p[9] = self.kem.id();
        p[10] = AEAD_ID;
        p[11] = CHUNK_LOG2;
        p[12..28].copy_from_slice(&self.keyset_id);
        p[28..44].copy_from_slice(&self.fp);
        p[44..76].copy_from_slice(&self.rest);
        p[76..80].copy_from_slice(&self.epoch.to_be_bytes());
        p[80..112].copy_from_slice(&self.file_id);
        p
    }

    /// The 1,280 header bytes.
    pub fn to_bytes(&self) -> Box<[u8; HEADER_LEN]> {
        let mut b = Box::new([0u8; HEADER_LEN]);
        b[..PREFIX_LEN].copy_from_slice(&self.prefix());
        b[PREFIX_LEN..PREFIX_LEN + CT_LEN].copy_from_slice(&self.ct[..]);
        b[PREFIX_LEN + CT_LEN..].copy_from_slice(&self.wrapped);
        b
    }

    /// The chunk AD: magic, aead_id, chunk_log2 and file_id only.
    pub fn chunk_ad(&self) -> [u8; 32] {
        sha256(&[b"dracoda1/chunk", MAGIC, &[AEAD_ID, CHUNK_LOG2], &self.file_id])
    }
}

/// Parse a header; refuses any fixed field that is not ours. A HIVESEAL file is refused by name.
pub fn parse_header(b: &[u8]) -> Result<Header, SealError> {
    if b.starts_with(b"HIVESEAL") {
        return Err(SealError::Header("a HIVESEAL file from an earlier format (those are never imported)"));
    }
    if b.len() < HEADER_LEN {
        return Err(SealError::Header("shorter than a header"));
    }
    if &b[..8] != MAGIC {
        return Err(SealError::Header("no DRACODAS magic"));
    }
    if b[8] != VERSION {
        return Err(SealError::Header("unknown version"));
    }
    let Some(kem) = Kem::from_id(b[9]) else {
        return Err(SealError::Header("unknown KEM"));
    };
    if b[10] != AEAD_ID {
        return Err(SealError::Header("unknown cipher"));
    }
    if b[11] != CHUNK_LOG2 {
        return Err(SealError::Header("unknown chunk size"));
    }
    let a = |r: std::ops::Range<usize>| -> &[u8] { &b[r] };
    let mut ct = Box::new([0u8; CT_LEN]);
    ct.copy_from_slice(a(PREFIX_LEN..PREFIX_LEN + CT_LEN));
    Ok(Header {
        kem,
        keyset_id: a(12..28).try_into().unwrap(),
        fp: a(28..44).try_into().unwrap(),
        rest: a(44..76).try_into().unwrap(),
        epoch: u32::from_be_bytes(a(76..80).try_into().unwrap()),
        file_id: a(80..PREFIX_LEN).try_into().unwrap(),
        ct,
        wrapped: a(PREFIX_LEN + CT_LEN..HEADER_LEN).try_into().unwrap(),
    })
}

fn aead(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*key))
}

fn enc(c: &ChaCha20Poly1305, n: &Nonce, ad: &[u8], buf: &mut [u8]) -> Result<Tag, SealError> {
    c.encrypt_inout_detached(n, ad, buf.into()).map_err(|_| SealError::Auth)
}

fn dec(c: &ChaCha20Poly1305, n: &Nonce, ad: &[u8], buf: &mut [u8], tag: &Tag) -> Result<(), SealError> {
    c.decrypt_inout_detached(n, ad, buf.into(), tag).map_err(|_| SealError::Auth)
}

/// The keyset fields a sealed header carries: seal copies them from the keyset, a rotate re-wrap from the
/// new keyset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keyed {
    pub kem: Kem,
    pub keyset_id: [u8; 16],
    pub fp: [u8; 16],
    pub rest: [u8; 32],
    pub epoch: u32,
}

impl Keyed {
    /// The header fields of `ks`.
    pub fn of(ks: &crate::keyset::Keyset) -> Keyed {
        Keyed { kem: ks.kem, keyset_id: ks.keyset_id, fp: ks.fp, rest: ks.rest, epoch: ks.epoch }
    }
}

/// Wrap `dek` for `pk` with fresh encapsulation randomness `eseed` (pure; the caller draws `eseed` from the
/// rng module). Every wrap is a new encapsulation, so the zero nonce never meets a key twice.
#[allow(clippy::too_many_arguments)]
pub fn wrap_dek(pk: &[u8; PK_LEN], eseed: &Zeroizing<[u8; ENC_RAND_LEN]>, ks: &Keyed, file_id: [u8; 32], dek: &[u8; 32]) -> Result<Header, SealError> {
    let (ct, ss) = kem::encapsulate(pk, eseed).map_err(|_| SealError::BadPublicKey)?;
    let mut h = Header { kem: ks.kem, keyset_id: ks.keyset_id, fp: ks.fp, rest: ks.rest, epoch: ks.epoch, file_id, ct: Box::new(ct), wrapped: [0; 48] };
    let k_wrap = derive_wrap_key(&ss, &h.prefix());
    let ad = h.to_bytes();
    let mut buf = Zeroizing::new(*dek);
    let tag = enc(&aead(&k_wrap), &Nonce::default(), &ad[..PREFIX_LEN + CT_LEN], buf.as_mut())?;
    h.wrapped[..32].copy_from_slice(buf.as_ref());
    h.wrapped[32..].copy_from_slice(&tag);
    Ok(h)
}

/// Unwrap the DEK with the key from `seed`; any failure is Auth (exit 4).
pub fn unwrap_dek(seed: &[u8; SEED_LEN], h: &Header) -> Result<Zeroizing<[u8; 32]>, SealError> {
    let ss = kem::decapsulate(seed, &h.ct).map_err(|_| SealError::Auth)?;
    let k_wrap = derive_wrap_key(&ss, &h.prefix());
    let ad = h.to_bytes();
    let mut dek = Zeroizing::new([0u8; 32]);
    dek.copy_from_slice(&h.wrapped[..32]);
    let tag = Tag::try_from(&h.wrapped[32..]).map_err(|_| SealError::Auth)?;
    dec(&aead(&k_wrap), &Nonce::default(), &ad[..PREFIX_LEN + CT_LEN], dek.as_mut(), &tag)?;
    Ok(dek)
}

fn nonce(i: u64, last: bool) -> Nonce {
    let mut n = [0u8; 12];
    n[3..11].copy_from_slice(&i.to_be_bytes());
    n[11] = u8::from(last);
    Nonce::from(n)
}

/// Read until `buf` is full or the input ends; returns the count.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize, SealError> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return Err(SealError::Io),
        }
    }
    Ok(n)
}

/// Encrypt the whole of `input` to `out` under `dek` (body only; the header is written by the caller).
pub fn seal_body<R: Read, W: Write>(dek: &[u8; 32], h: &Header, input: &mut R, out: &mut W) -> Result<u64, SealError> {
    seal_body_capped(dek, h, input, out, MAX_CHUNKS)
}

fn seal_body_capped<R: Read, W: Write>(dek: &[u8; 32], h: &Header, input: &mut R, out: &mut W, cap: u64) -> Result<u64, SealError> {
    let c = aead(dek);
    let ad = h.chunk_ad();
    let mut cur = Zeroizing::new(vec![0u8; CHUNK]);
    let mut nxt = Zeroizing::new(vec![0u8; CHUNK]);
    let mut n = read_full(input, &mut cur)?;
    let mut i: u64 = 0;
    loop {
        if i >= cap {
            return Err(SealError::TooLarge);
        }
        let (last, m) = if n == CHUNK { let m = read_full(input, &mut nxt)?; (m == 0, m) } else { (true, 0) };
        let tag = enc(&c, &nonce(i, last), &ad, &mut cur[..n])?;
        out.write_all(&cur[..n]).map_err(|_| SealError::Io)?;
        out.write_all(&tag).map_err(|_| SealError::Io)?;
        i += 1;
        if last {
            return Ok(i);
        }
        std::mem::swap(&mut cur, &mut nxt);
        n = m;
    }
}

/// Decrypt the body in `input` (after the header) to `out` under `dek`. Plaintext of a chunk is written only
/// after its tag verified; the caller keeps `out` in a temp file until this returns Ok.
pub fn open_body<R: Read, W: Write>(dek: &[u8; 32], h: &Header, input: &mut R, out: &mut W) -> Result<u64, SealError> {
    let c = aead(dek);
    let ad = h.chunk_ad();
    let full = CHUNK + TAG_LEN;
    let mut buf = Zeroizing::new(vec![0u8; full + 1]);
    let mut have = 0usize;
    let mut i: u64 = 0;
    loop {
        if i >= MAX_CHUNKS {
            return Err(SealError::Auth);
        }
        have += read_full(input, &mut buf[have..full])?;
        let last = if have < full {
            true
        } else {
            read_full(input, &mut buf[full..full + 1])? == 0
        };
        if have < TAG_LEN || (last && have == TAG_LEN && i != 0) {
            return Err(SealError::Auth);
        }
        let body = have - TAG_LEN;
        let tag = Tag::try_from(&buf[body..have]).map_err(|_| SealError::Auth)?;
        dec(&c, &nonce(i, last), &ad, &mut buf[..body], &tag)?;
        out.write_all(&buf[..body]).map_err(|_| SealError::Io)?;
        buf[..body].zeroize();
        i += 1;
        if last {
            return Ok(i);
        }
        buf[0] = buf[full];
        have = 1;
    }
}

/// A reader that hashes what it passes on (the plaintext seal reads, for the read-back check; the digest is never printed or logged).
pub struct HashingReader<'a, R: Read> {
    inner: &'a mut R,
    h: Sha256,
    n: u64,
}

impl<'a, R: Read> HashingReader<'a, R> {
    pub fn new(inner: &'a mut R) -> Self {
        HashingReader { inner, h: Sha256::new(), n: 0 }
    }

    /// The number of bytes read so far (an empty standard input is refused; a chunk count cannot tell 0 from 1).
    pub fn bytes_read(&self) -> u64 {
        self.n
    }

    /// The SHA-256 of everything read so far, in a wiped-on-drop buffer.
    pub fn finish(self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.h.finalize().into())
    }
}

impl<R: Read> Read for HashingReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.h.update(&buf[..n]);
        self.n += n as u64;
        Ok(n)
    }
}

/// A writer that only hashes (the read-back's plaintext goes nowhere else).
struct HashSink(Sha256);

impl Write for HashSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}














/// The read-back check: read a just-sealed file back from `r` and check it against what seal wrote, before the
/// temp file is committed: the header bytes (constant time); the parsed header's fields against the keyset (rest
/// included); a re-encapsulation with the same `eseed` must give the same ciphertext; the data key unwrapped with
/// the key derived from the file's own header must equal `dek`; the body, decrypted into a hash sink, must hash to
/// `plain_hash`. Err names the step that differed (exit 3 at the caller). It proves the file decrypts with what
/// seal held; only `drill --check-sealed` with k shares proves the key leg.
#[allow(clippy::too_many_arguments)]
pub fn read_back<R: Read>(r: &mut R, written: &Header, ks: &Keyed, pk: &[u8; PK_LEN], eseed: &Zeroizing<[u8; ENC_RAND_LEN]>, dek: &[u8; 32], plain_hash: &[u8; 32]) -> Result<(), &'static str> {
    let mut hb = vec![0u8; HEADER_LEN];
    let n = read_full(r, &mut hb).map_err(|_| "reading the header")?;
    if n != HEADER_LEN || !ct_eq(&hb, &written.to_bytes()[..]) {
        return Err("header bytes");
    }
    let parsed = parse_header(&hb).map_err(|_| "header parse")?;
    #[allow(unused_mut)]
    let mut want_rest = ks.rest;




    if parsed.kem != ks.kem || parsed.keyset_id != ks.keyset_id || parsed.fp != ks.fp || parsed.epoch != ks.epoch || !ct_eq(&parsed.rest, &want_rest) {
        return Err("header fields");
    }
    #[allow(unused_mut)]
    let (mut ct, ss) = kem::encapsulate(pk, eseed).map_err(|_| "re-encapsulation")?;




    if !ct_eq(&ct, &parsed.ct[..]) {
        return Err("ciphertext");
    }
    let k_wrap = derive_wrap_key(&ss, &parsed.prefix());
    let mut dek2 = Zeroizing::new([0u8; 32]);
    dek2.copy_from_slice(&parsed.wrapped[..32]);
    let tag = Tag::try_from(&parsed.wrapped[32..]).map_err(|_| "data key")?;
    dec(&aead(&k_wrap), &Nonce::default(), &hb[..PREFIX_LEN + CT_LEN], dek2.as_mut(), &tag).map_err(|_| "data key")?;




    if !ct_eq(&dek2[..], dek) {
        return Err("data key");
    }
    let mut sink = HashSink(Sha256::new());
    open_body(&dek2, &parsed, r, &mut sink).map_err(|_| "body")?;
    #[allow(unused_mut)]
    let mut got: Zeroizing<[u8; 32]> = Zeroizing::new(sink.0.finalize().into());




    if !ct_eq(&got[..], plain_hash) {
        return Err("body hash");
    }
    Ok(())
}

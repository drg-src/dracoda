//! Rotate and reshare: file-decided states, the keyset swap, and the per-file
//! re-wrap that is verified from disk before it replaces anything. The command line is in cli.rs.
//!
//! A sealed file always names its keyset in its header, and every file is replaced by one rename, so a file is
//! either old (opens with the archived old keyset) or new; `finish` can run again at any time (it is the resume).

use crate::combine::header_matches;
use crate::fsio::{self, Fail, TempFile};
use crate::keyset::{self, Keyset};
use crate::prim::ct_eq;
use crate::rng;
use crate::seal::{self, SealError, HEADER_LEN};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;















/// `<path>.epoch<E>.old`, the archived keyset of epoch E.
pub fn old_path(path: &Path, epoch: u32) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".epoch{epoch}.old"));
    PathBuf::from(s)
}

/// Is this the name of an archived (revoked) keyset, `*.epoch<digits>.old`?
pub fn is_old_name(p: &Path) -> bool {
    let Some(name) = p.file_name().and_then(|n| n.to_str()) else { return false };
    let Some(stem) = name.strip_suffix(".old") else { return false };
    match stem.rsplit_once(".epoch") {
        Some((_, d)) => !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// Read and parse a keyset that must not be a symbolic link; returns it with its exact bytes.
pub fn read_keyset_nolink(what: &str, p: &Path) -> Result<(Keyset, Vec<u8>), Fail> {
    let m = fs::symlink_metadata(p).map_err(|e| Fail::refused(format!("{what} {}: {e}", p.display())))?;
    if m.file_type().is_symlink() {
        return Err(Fail::refused(format!("{what} {} is a symbolic link", p.display())));
    }
    let b = fsio::read_capped(what, p, keyset::MAX_FILE as u64)?;
    let ks = keyset::parse(&b).map_err(|e| Fail::refused(format!("{what} {}: {e}", p.display())))?;
    Ok((ks, b.to_vec()))
}

/// The fingerprint of the archived previous keyset, if `<path>.epoch<E-1>.old` is it (for the "already
/// swapped" message of a begin given the old fingerprint).
pub fn previous_fp(path: &Path, ks: &Keyset) -> Option<[u8; 16]> {
    let prev = ks.prev?;
    let (old, _) = read_keyset_nolink("archived keyset", &old_path(path, ks.epoch.checked_sub(1)?)).ok()?;
    (old.keyset_id == prev).then_some(old.fp)
}

/// Before a swap, `<path>.epoch<E>.old` must be absent, or byte-identical to the keyset (a begin that stopped before
/// its swap), and never a link.
pub fn check_old_slot(slot: &Path, old_bytes: &[u8]) -> Result<(), Fail> {
    match fs::symlink_metadata(slot) {
        Err(_) => Ok(()),
        Ok(m) if m.file_type().is_symlink() => Err(Fail::refused(format!("{} is a symbolic link", slot.display()))),
        Ok(_) => {
            let cur = fsio::read_capped("archived keyset", slot, keyset::MAX_FILE as u64)?;
            if cur.as_slice() == old_bytes {
                Ok(())
            } else {
                Err(Fail::refused(format!("{} exists and is not a copy of this keyset (there is a different file there)", slot.display())))
            }
        }
    }
}

/// How a swap failed: before or after the new keyset was renamed into place.
pub struct SwapFail {
    pub renamed: bool,
    pub fail: Fail,
}

/// Archive the old keyset's verified bytes as `<path>.epoch<E>.old`, then write the new keyset's bytes over
/// `<path>` (temp rule). Both are written from memory, never from a file read again.
pub fn swap(path: &Path, old_bytes: &[u8], old_epoch: u32, new_bytes: &[u8]) -> Result<(), SwapFail> {
    let slot = old_path(path, old_epoch);
    let early = |fail| SwapFail { renamed: false, fail };
    check_old_slot(&slot, old_bytes).map_err(early)?;
    if fs::symlink_metadata(&slot).is_err() {
        fsio::write_no_replace(&slot, old_bytes).map_err(|w| early(w.fail))?;
    }




    let mut t = TempFile::create_in(&fsio::parent_dir(path)).map_err(early)?;
    t.write_all(new_bytes).map_err(|e| early(Fail::io(format!("cannot write the new keyset: {e}"))))?;








    let now = fsio::read_capped("--keyset", path, keyset::MAX_FILE as u64).map_err(early)?;
    if fs::symlink_metadata(path).map(|m| m.file_type().is_symlink()).unwrap_or(true) || now.as_slice() != old_bytes {
        return Err(early(Fail::refused(format!("the keyset at {} changed while this begin ran (another begin or writer?). Nothing was swapped. The archive {} holds the old keyset's bytes and stays (a later begin accepts it)", path.display(), slot.display()))));
    }
    if fs::symlink_metadata(&slot).is_err() {
        return Err(early(Fail::refused(format!("the archive {} disappeared while this begin ran. Nothing was swapped", slot.display()))));
    }
    check_old_slot(&slot, old_bytes).map_err(early)?;
    t.commit(path).map_err(|w| SwapFail { renamed: w.in_place, fail: w.fail })
}

/// The pair finish works on: the new keyset at `<path>` and the archived old one, with the links between them
/// checked.
pub struct Pair {
    pub old: Keyset,
    pub new: Keyset,
}

pub fn load_pair(path: &Path) -> Result<Pair, Fail> {
    let (new, _) = read_keyset_nolink("--keyset", path)?;
    let nothing = || Fail::refused(format!("no rotation to finish at {}: the keyset there has no archived previous keyset", path.display()));
    let prev = new.prev.ok_or_else(nothing)?;
    if new.epoch < 2 {
        return Err(nothing());
    }
    let slot = old_path(path, new.epoch - 1);
    if fs::symlink_metadata(&slot).is_err() {
        return Err(nothing());
    }
    let (old, _) = read_keyset_nolink("archived keyset", &slot)?;
    if old.epoch != new.epoch - 1 || old.keyset_id != prev || old.keyset_id == new.keyset_id {
        return Err(Fail::refused(format!("{} does not belong to the keyset at {} (epoch, prev or id do not match)", slot.display(), path.display())));
    }
    Ok(Pair { old, new })
}

/// The keys finish needs (seeds already derived from k shares each).
pub struct Keys<'a> {
    pub old: &'a Keyset,
    pub old_seed: &'a [u8; 32],
    pub new: &'a Keyset,
    pub new_seed: &'a [u8; 32],
}

/// What happened to one file.
#[derive(Debug, PartialEq, Eq)]
pub enum Done {
    Rewrapped,
    AlreadyNew,
    /// Renamed into place, but the folder flush failed (counted as re-wrapped; the run ends with exit 3).
    RewrappedUnflushed(String),
    /// Already new, but its folder could not be flushed, so the earlier rename may not be durable yet (counted
    /// as already new; the run ends with exit 3).
    AlreadyNewUnflushed(String),
}

fn seal_fail(p: &Path, e: SealError) -> Fail {
    let code = match e {
        SealError::Auth => 4,
        SealError::Io => 3,
        _ => 2,
    };
    Fail { code, msg: format!("{}: {e}", p.display()) }
}

fn read_header(f: &mut File, p: &Path) -> Result<seal::Header, Fail> {
    let mut hb = vec![0u8; HEADER_LEN];
    let mut n = 0;
    while n < HEADER_LEN {
        match f.read(&mut hb[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Fail::io(format!("{}: {e}", p.display()))),
        }
    }
    seal::parse_header(&hb[..n]).map_err(|e| seal_fail(p, e))
}

/// The header check for finish, before any share is read: the header of `p` names the new or the old keyset (exit 2
/// naming the file otherwise). Opened like rewrap_file (no link, no blocking), which checks again later.
pub fn header_names_pair(p: &Path, old: &Keyset, new: &Keyset) -> Result<(), Fail> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| Fail::io(format!("{}: {e}", p.display())))?;
    let h = read_header(&mut f, p)?;
    if header_matches(&h, new).is_ok() {
        return Ok(());
    }
    header_matches(&h, old).map_err(|why| Fail::refused(format!("{}: names neither keyset: {why}", p.display())))
}

/// The (device, inode) of a regular file that is not a link.
pub fn plain_file_id(p: &Path) -> Result<(u64, u64), Fail> {
    let m = fs::symlink_metadata(p).map_err(|e| Fail::io(format!("{}: {e}", p.display())))?;
    if m.file_type().is_symlink() {
        return Err(Fail::refused(format!("{} is a symbolic link, so give the file itself", p.display())));
    }
    if !m.is_file() {
        return Err(Fail::refused(format!("{} is not a regular file", p.display())));
    }
    Ok((m.dev(), m.ino()))
}

/// Re-wrap one sealed file to the new keyset, or check that it already is.
pub fn rewrap_file(p: &Path, k: &Keys) -> Result<Done, Fail> {
    let id = plain_file_id(p)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| Fail::io(format!("{}: {e}", p.display())))?;
    let m = f.metadata().map_err(|e| Fail::io(format!("{}: {e}", p.display())))?;
    if (m.dev(), m.ino()) != id {
        return Err(Fail::refused(format!("{} changed while it was opened", p.display())));
    }
    let h = read_header(&mut f, p)?;
    if header_matches(&h, k.new).is_ok() {
        seal::unwrap_dek(k.new_seed, &h).map_err(|_| Fail::auth(format!("{}: names the new keyset but does not open under it", p.display())))?;
        if let Err(e) = fsio::flush_dir(&fsio::parent_dir(p)) {
            return Ok(Done::AlreadyNewUnflushed(e.msg));
        }
        return Ok(Done::AlreadyNew);
    }
    header_matches(&h, k.old).map_err(|why| Fail::refused(format!("{}: names neither keyset: {why}", p.display())))?;
    let dek = seal::unwrap_dek(k.old_seed, &h).map_err(|_| Fail::auth(format!("{}: does not open under the old key", p.display())))?;
    let mut eseed = Zeroizing::new([0u8; 64]);
    rng::fill(eseed.as_mut_slice()).map_err(|_| Fail::io("the operating system could not supply random bytes"))?;
    let nh = seal::wrap_dek(&k.new.pk, &eseed, &seal::Keyed::of(k.new), h.file_id, &dek).map_err(|e| seal_fail(p, e))?;
    let mut t = TempFile::create_in(&fsio::parent_dir(p))?;
    let tuid = t.file().metadata().map_err(|e| Fail::io(format!("temp file: {e}")))?.uid();
    if tuid != m.uid() {
        return Err(Fail::refused(format!("{} is owned by another user, so rotate leaves it alone", p.display())));
    }
    {
        let mut w = BufWriter::new(&mut t);
        w.write_all(&nh.to_bytes()[..]).map_err(|e| Fail::io(format!("{}: temp write: {e}", p.display())))?;
        std::io::copy(&mut f, &mut w).map_err(|e| Fail::io(format!("{}: copy: {e}", p.display())))?;
        w.flush().map_err(|e| Fail::io(format!("{}: temp write: {e}", p.display())))?;
    }
    t.file().sync_all().map_err(|e| Fail::io(format!("{}: temp flush: {e}", p.display())))?;


    verify_temp(t.path(), p, k, &dek)?;
    if plain_file_id(p).ok() != Some(id) {
        return Err(Fail::refused(format!("{} was replaced by another writer during the rotation, so it was left alone", p.display())));
    }





    match t.commit(p) {
        Ok(()) => Ok(Done::Rewrapped),
        Err(w) if w.in_place => Ok(Done::RewrappedUnflushed(w.fail.msg)),
        Err(w) => Err(w.fail),
    }
}




















/// The temp file itself, read back from disk, must open under the new key in full.
fn verify_temp(tp: &Path, p: &Path, k: &Keys, dek: &[u8; 32]) -> Result<(), Fail> {
    let bad = |what: &str| Fail::auth(format!("{}: the re-wrapped copy failed its check ({what}). The original was left as it was", p.display()));
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(tp)
        .map_err(|e| Fail::io(format!("{}: read back: {e}", p.display())))?;
    let h2 = read_header(&mut f, p).map_err(|_| bad("header"))?;
    header_matches(&h2, k.new).map_err(|_| bad("header names another keyset"))?;
    let d2 = seal::unwrap_dek(k.new_seed, &h2).map_err(|_| bad("data key"))?;
    if !ct_eq(&d2[..], &dek[..]) {
        return Err(bad("data key differs"));
    }
    seal::open_body(&d2, &h2, &mut f, &mut std::io::sink()).map_err(|_| bad("body"))?;
    Ok(())
}

//! File handling for the commands: capped reads of regular files, output checks
//! by device and inode, and the temp-file guard (O_CREAT|O_EXCL|O_NOFOLLOW, mode 0600, fsync, rename, folder
//! fsync; removed on drop unless committed). Linux only.

use crate::prim::hex;
use crate::rng;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

/// A refusal or failure with its exit code and message.
#[derive(Debug, PartialEq, Eq)]
pub struct Fail {
    pub code: u8,
    pub msg: String,
}

impl Fail {
    pub fn refused(msg: impl Into<String>) -> Fail {
        Fail { code: 2, msg: msg.into() }
    }
    pub fn io(msg: impl Into<String>) -> Fail {
        Fail { code: 3, msg: msg.into() }
    }
    pub fn auth(msg: impl Into<String>) -> Fail {
        Fail { code: 4, msg: msg.into() }
    }
}

/// A path argument: not empty, no NUL, no ".." component (the tool never climbs out of a given folder).
pub fn path_arg(flag: &str, s: &str) -> Result<PathBuf, Fail> {
    if s.is_empty() || s.contains('\0') {
        return Err(Fail::refused(format!("{flag}: empty path")));
    }
    if s == "-" {
        return Err(Fail::refused(format!("{flag}: '-' means standard input only for seal --in and standard output only for open --out and recover --out. Use ./- for a file named -")));
    }
    let p = PathBuf::from(s);
    if p.components().any(|c| c == Component::ParentDir) {
        return Err(Fail::refused(format!("{flag}: a path with '..' is refused, so give the folder directly")));
    }
    Ok(p)
}

/// The folder a path lives in ("." for a bare name).
pub fn parent_dir(p: &Path) -> PathBuf {
    match p.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// An exclusive lock on the folder that holds `keyset` (std `File::try_lock`, flock on Linux), held for as long
/// as the returned handle lives. rotate begin and rotate finish take it first, so two of them on one keyset can
/// never both pass the swap's check-then-rename (without the lock, two concurrent begins could both exit 0). The kernel drops the lock when the process ends, even on SIGKILL, so a crash leaves
/// no stale lock (probed with two racing processes). Write side only: no read-side
/// command takes it.
pub fn lock_keyset_folder(keyset: &Path) -> Result<File, Fail> {
    let dir = parent_dir(keyset);
    let h = File::open(&dir).map_err(|e| Fail::io(format!("cannot open the keyset's folder {} to lock it: {e}", dir.display())))?;
    match h.try_lock() {
        Ok(()) => Ok(h),
        Err(fs::TryLockError::WouldBlock) => Err(Fail::refused(format!(
            "another dracoda rotate is running on a keyset in {} (its folder is locked). Wait until it has ended, then run this again",
            dir.display()
        ))),
        Err(fs::TryLockError::Error(e)) => Err(Fail::io(format!("cannot lock the keyset's folder {}: {e}", dir.display()))),
    }
}

/// (device, inode) of a path, following links; None if it cannot be stat'ed.
pub fn file_id(p: &Path) -> Option<(u64, u64)> {
    fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

/// A write that failed, and whether its target was already in place (renamed or linked, with only a later step
/// missing). When `in_place` is true the caller must treat the file as written; `id` is then the
/// file's (device, inode), taken from the temp file's handle before the move, never by a second stat
/// (as on FAT).
#[derive(Debug, PartialEq, Eq)]
pub struct WriteFail {
    pub fail: Fail,
    pub in_place: bool,
    pub id: Option<(u64, u64)>,
}

impl From<Fail> for WriteFail {
    fn from(fail: Fail) -> WriteFail {
        WriteFail { fail, in_place: false, id: None }
    }
}

fn placed(id: (u64, u64)) -> impl Fn(Fail) -> WriteFail {
    move |fail| WriteFail { fail, in_place: true, id: Some(id) }
}

/// Open an input that must be a regular file. The type is checked on the path first and again on the open
/// handle; the open uses O_NONBLOCK, so a FIFO swapped in between cannot block the open. The flag
/// has no effect on reads of a regular file.
pub fn open_input(flag: &str, p: &Path) -> Result<(File, Metadata), Fail> {
    match fs::metadata(p) {
        Ok(m) if !m.is_file() => return Err(Fail::refused(format!("{flag}: {} is not a regular file", p.display()))),
        Ok(_) => {}
        Err(e) => return Err(Fail::io(format!("{flag}: cannot open {}: {e}", p.display()))),
    }
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(p)
        .map_err(|e| Fail::io(format!("{flag}: cannot open {}: {e}", p.display())))?;
    let m = f.metadata().map_err(|e| Fail::io(format!("{flag}: cannot read {}: {e}", p.display())))?;
    if !m.is_file() {
        return Err(Fail::refused(format!("{flag}: {} is not a regular file", p.display())));
    }
    Ok((f, m))
}

/// Read a whole regular file of at most `cap` bytes (wiped on drop).
pub fn read_capped(flag: &str, p: &Path, cap: u64) -> Result<Zeroizing<Vec<u8>>, Fail> {
    read_capped_id(flag, p, cap).map(|(b, _)| b)
}

/// read_capped, plus the (device, inode) of the handle that was read (never a second stat of the path).
pub fn read_capped_id(flag: &str, p: &Path, cap: u64) -> Result<(Zeroizing<Vec<u8>>, (u64, u64)), Fail> {
    let (f, m) = open_input(flag, p)?;
    let id = (m.dev(), m.ino());
    if m.len() > cap {
        return Err(Fail::refused(format!("{flag}: {} is larger than {cap} bytes", p.display())));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(cap as usize + 1));
    f.take(cap + 1).read_to_end(&mut buf).map_err(|e| Fail::io(format!("{flag}: cannot read {}: {e}", p.display())))?;
    if buf.len() as u64 > cap {
        return Err(Fail::refused(format!("{flag}: {} is larger than {cap} bytes", p.display())));
    }
    Ok((buf, id))
}

/// Output rules: refused if it exists (unless `overwrite`), and always if it is one of the inputs (judged by
/// device and inode, never by the path string).
pub fn check_output(flag: &str, out: &Path, overwrite: bool, inputs: &[&Path]) -> Result<(), Fail> {
    if let Ok(m) = fs::symlink_metadata(out) {
        if m.file_type().is_symlink() {
            return Err(Fail::refused(format!("{flag}: {} is a symbolic link", out.display())));
        }
        if !overwrite {
            return Err(Fail::refused(format!("{flag}: {} already exists (add --overwrite to replace it)", out.display())));
        }
        if !m.is_file() {
            return Err(Fail::refused(format!("{flag}: {} is not a regular file", out.display())));
        }
        let id = (m.dev(), m.ino());
        if inputs.iter().any(|i| file_id(i) == Some(id)) {
            return Err(Fail::refused(format!("{flag}: {} is also an input", out.display())));
        }
    }
    let d = parent_dir(out);
    if !fs::metadata(&d).map(|m| m.is_dir()).unwrap_or(false) {
        return Err(Fail::io(format!("{flag}: the folder {} does not exist", d.display())));
    }
    Ok(())
}

/// A temp file next to its target; removed on drop unless committed.
pub struct TempFile {
    path: PathBuf,
    dir: PathBuf,
    file: Option<File>,
    committed: bool,
}

impl TempFile {
    /// Create `.dracoda-tmp-<16 hex>` in `dir` with O_CREAT|O_EXCL|O_NOFOLLOW and mode 0600.
    pub fn create_in(dir: &Path) -> Result<TempFile, Fail> {
        let mut r = [0u8; 8];
        rng::fill(&mut r).map_err(|_| Fail::io("the operating system could not supply random bytes"))?;
        let path = dir.join(format!(".dracoda-tmp-{}", hex(&r)));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| Fail::io(format!("cannot create a temp file in {}: {e}", dir.display())))?;
        Ok(TempFile { path, dir: dir.to_path_buf(), file: Some(file), committed: false })
    }

    pub fn file(&mut self) -> &mut File {
        self.file.as_mut().expect("open until commit")
    }

    /// The temp file's own path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// (device, inode) of the temp file; a rename or a hard link keeps it.
    pub fn id(&mut self) -> Result<(u64, u64), Fail> {
        let m = self.file().metadata().map_err(|e| Fail::io(format!("cannot read {}: {e}", self.path.display())))?;
        Ok((m.dev(), m.ino()))
    }

    /// fsync the file, rename it over `target`, fsync the folder. A failed folder flush after the rename comes
    /// back with `in_place: true`: the target was already replaced.
    pub fn commit(mut self, target: &Path) -> Result<(), WriteFail> {
        let id = self.id()?;
        let f = self.file.take().expect("open until commit");
        f.sync_all().map_err(|e| Fail::io(format!("cannot flush {}: {e}", self.path.display())))?;
        drop(f);
        fs::rename(&self.path, target).map_err(|e| Fail::io(format!("cannot move the result to {}: {e}", target.display())))?;
        self.committed = true;
        flush_dir(&self.dir).map_err(placed(id))
    }

    /// fsync the file and give it the name `target`, which must not exist, and return its (device, inode): a
    /// hard link, which fails if the target exists, so nothing created meanwhile is replaced. Then the temp name
    /// is removed, checked, and the folder flushed. Where the file
    /// system has no hard links (FAT), a check and a rename are used; the README says so.
    pub fn commit_no_replace(mut self, target: &Path) -> Result<(u64, u64), WriteFail> {
        let id = self.id()?;
        self.file().sync_all().map_err(|e| Fail::io(format!("cannot flush {}: {e}", self.path.display())))?;
        match link(&self.path, target) {
            Ok(()) => {
                self.committed = true;
                drop(self.file.take());
                remove_name(&self.path).map_err(placed(id))?;
                flush_dir(&self.dir).map_err(placed(id))?;
                Ok(id)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Fail::refused(format!("{} exists", target.display())).into()),
            Err(_) => {
                if fs::symlink_metadata(target).is_ok() {
                    return Err(Fail::refused(format!("{} exists", target.display())).into());
                }
                self.commit(target)?;
                Ok(id)
            }
        }
    }
}






#[cfg(not(test))]
fn fault_link(_mode: u8) -> bool {
    false
}

fn link(from: &Path, to: &Path) -> std::io::Result<()> {
    if fault_link(1) {
        return Err(std::io::Error::other("test fault: no hard links here"));
    }
    fs::hard_link(from, to)
}

fn remove_name(temp: &Path) -> Result<(), Fail> {
    let r = if fault_link(3) { Err(std::io::Error::other("test fault")) } else { fs::remove_file(temp) };
    r.map_err(|e| Fail::io(format!("the temp name {} (same bytes) could not be removed: {e}. Delete it yourself", temp.display())))
}

pub(crate) fn flush_dir(dir: &Path) -> Result<(), Fail> {








    File::open(dir).and_then(|d| d.sync_all()).map_err(|e| Fail::io(format!("cannot flush the folder {}: {e}", dir.display())))
}

/// Write `bytes` to a new file at `path` that must not exist, and return its (device, inode): a hard link from
/// a fsynced temp file, which fails if the target exists, so nothing created meanwhile is replaced.
/// Where the file system has no hard links (FAT), it falls back to a check and a rename; the README says so.
pub fn write_no_replace(path: &Path, bytes: &[u8]) -> Result<(u64, u64), WriteFail> {
    if !fault_link(2) && fs::symlink_metadata(path).is_ok() {
        return Err(Fail::refused(format!("{} exists", path.display())).into());
    }
    let mut t = TempFile::create_in(&parent_dir(path))?;
    t.write_all(bytes).map_err(|e| Fail::io(format!("cannot write {}: {e}", path.display())))?;
    t.commit_no_replace(path)
}

impl Write for TempFile {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.file().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.file().flush()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.committed {
            drop(self.file.take());
            let _ = fs::remove_file(&self.path);
        }
    }
}

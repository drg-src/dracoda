//! Standard input and output as data streams: `seal --in -` and `open --out -`.
//!
//! main describes fd 0, 1 and 2 once, before anything is read, from dups of the descriptors themselves; the
//! plaintext then goes only through those dup'd handles, never through std's buffered Stdout or StdinLock (std's
//! Stdout keeps a partial last line after write_all returns Ok, and StdinLock reads 8 KiB ahead into a buffer
//! nobody wipes; both probed 2026-12-08). The description and the use are one open file description.

use crate::fsio::Fail;
use std::fs::File;
use crate::seal::{self, Header, SealError};
use std::io::{IsTerminal, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use zeroize::Zeroizing;

/// The most plaintext `open --out -` writes: one chunk, held in a wiped buffer until every tag passed.
pub const STDOUT_CAP: usize = 64 * 1024;

/// What a standard stream is, from the file type of its descriptor (fstat); a socket is local when its address
/// family is AF_UNIX (std's UnixStream::local_addr is Ok only then).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamKind {
    File,
    Fifo,
    UnixSocket,
    OtherSocket,
    CharDev,
    Other,
}

/// One standard stream: its dup'd handle (None when the dup or fstat failed), kind, (device, inode), whether it
/// is a terminal, and for a character device the device number it stands for (st_rdev; show-words compares it with the
/// controlling terminal).
#[derive(Debug)]
pub struct Stream {
    pub handle: Option<File>,
    pub kind: StreamKind,
    pub id: Option<(u64, u64)>,
    pub terminal: bool,
    pub rdev: Option<u64>,
}

impl Stream {
    /// Describe a descriptor from the handle itself; a failure gives kind Other and no handle or id, which every
    /// `-` path refuses.
    pub fn describe(fd: Option<OwnedFd>) -> Stream {
        let unknown = Stream { handle: None, kind: StreamKind::Other, id: None, terminal: false, rdev: None };
        let Some(fd) = fd else { return unknown };
        let Ok(probe) = fd.try_clone() else { return unknown };
        let f = File::from(fd);
        let Ok(m) = f.metadata() else { return unknown };
        let ft = m.file_type();
        let kind = if ft.is_file() {
            StreamKind::File
        } else if ft.is_fifo() {
            StreamKind::Fifo
        } else if ft.is_socket() {
            if UnixStream::from(probe).local_addr().is_ok() { StreamKind::UnixSocket } else { StreamKind::OtherSocket }
        } else if ft.is_char_device() {
            StreamKind::CharDev
        } else {
            StreamKind::Other
        };
        let terminal = f.is_terminal();
        let rdev = if kind == StreamKind::CharDev { Some(m.rdev()) } else { None };
        Stream { handle: Some(f), kind, id: Some((m.dev(), m.ino())), terminal, rdev }
    }







    /// No stream (tests that never use `-`).
    pub fn none() -> Stream {
        Stream { handle: None, kind: StreamKind::Other, id: None, terminal: false, rdev: None }
    }
}

/// The three standard streams as main found them.
#[derive(Debug)]
pub struct Streams {
    pub stdin: Stream,
    pub stdout: Stream,
    /// (device, inode) of standard error, to refuse `open --out -` when notes would mix into the plaintext.
    pub stderr_id: Option<(u64, u64)>,
    /// The device number of this process's controlling terminal (tty_nr of /proc/self/stat): Some(0) with no
    /// controlling terminal, None when it could not be read. Words go only to this terminal.
    pub ctty: Option<u64>,
}

/// tty_nr, field 7 of /proc/self/stat, read after the last ")" (the command name may hold spaces and brackets).
/// It encodes major and minor the way st_rdev does for majors below 4096 (checked on a pty in WSL).
pub fn controlling_tty() -> Option<u64> {
    let mut raw = Vec::with_capacity(1024);
    File::open("/proc/self/stat").ok()?.take(4096).read_to_end(&mut raw).ok()?;
    tty_nr_of(&raw)
}

/// tty_nr from the text of a /proc/<pid>/stat file.
pub fn tty_nr_of(raw: &[u8]) -> Option<u64> {
    let close = raw.iter().rposition(|&b| b == b')')?;
    let rest = std::str::from_utf8(raw.get(close + 1..)?).ok()?;
    let field = rest.split_ascii_whitespace().nth(4)?;
    let v: i64 = field.parse().ok()?;
    u64::try_from(v).ok()
}

impl Streams {
    /// The process's own fd 0, 1 and 2, described once (main calls this before anything is read).
    pub fn real() -> Streams {
        let stderr_id = std::io::stderr().as_fd().try_clone_to_owned().ok().and_then(|fd| File::from(fd).metadata().ok()).map(|m| (m.dev(), m.ino()));
        Streams {
            stdin: Stream::describe(std::io::stdin().as_fd().try_clone_to_owned().ok()),
            stdout: Stream::describe(std::io::stdout().as_fd().try_clone_to_owned().ok()),
            stderr_id,
            ctty: controlling_tty(),
        }
    }

    /// No streams (tests that never use `-`).
    pub fn none() -> Streams {
        Streams { stdin: Stream::none(), stdout: Stream::none(), stderr_id: None, ctty: None }
    }

    /// Is `s` this process's controlling terminal: a terminal with a handle and an id whose device number equals
    /// tty_nr, and tty_nr is not 0? A pipe, a file, another terminal of the same user (`>/dev/pts/N`) or a process
    /// without a controlling terminal is not. It cannot tell whether that terminal is recorded or remote.
    pub fn is_ctty(&self, s: &Stream) -> bool {
        s.terminal && s.handle.is_some() && s.id.is_some() && matches!((s.rdev, self.ctty), (Some(r), Some(c)) if c != 0 && r == c)
    }

    /// show-words: the stdin and stdout handles, or why it is refused (exit 2). Both must be one and the
    /// same terminal, and that terminal this session's controlling terminal; checked before any file is read.
    pub fn terminal_for_words(&self) -> Result<(&File, &File), Fail> {
        const TAIL: &str = "show-words prints the share's words only to this session's own terminal";
        let (i, o) = (&self.stdin, &self.stdout);
        if !o.terminal {
            return Err(Fail::refused(format!("standard output is not a terminal (a pipe, a file or a device). {TAIL}")));
        }
        if !i.terminal {
            return Err(Fail::refused(format!("standard input is not a terminal: the group numbers are typed, never piped in. {TAIL}")));
        }
        let (Some(hi), Some(ho), Some(ii), Some(io)) = (&i.handle, &o.handle, i.id, o.id) else {
            return Err(Fail::refused(format!("standard input or output cannot be identified. {TAIL}")));
        };
        if ii != io {
            return Err(Fail::refused(format!("standard input and standard output are different terminals. {TAIL}")));
        }
        if !(self.is_ctty(i) && self.is_ctty(o)) {
            return Err(Fail::refused(format!("this terminal is not the controlling terminal of this session (or that could not be read). {TAIL}")));
        }
        Ok((hi, ho))
    }

    /// type-share --show-words: the stdout handle when it is this session's controlling terminal (exit 2
    /// otherwise). Standard input may still be a pipe.
    pub fn stdout_for_words(&self) -> Result<&File, Fail> {
        match (&self.stdout.handle, self.is_ctty(&self.stdout)) {
            (Some(h), true) => Ok(h),
            _ => Err(Fail::refused("--show-words prints the share's words, and only to this session's own terminal. Standard output is not that terminal")),
        }
    }

    /// type-share: the stdin handle for typed words, or why it is refused (exit 2). A terminal is the usual
    /// case; a pipe, a socket or a regular file also work. The caller reads it unbuffered, so no copy of the words
    /// stays in a library buffer.
    pub fn stdin_for_words(&self) -> Result<&File, Fail> {
        let s = &self.stdin;
        let Some(h) = &s.handle else {
            return Err(Fail::refused("type-share: standard input cannot be identified"));
        };
        match (s.terminal, s.kind) {
            (true, _) | (false, StreamKind::File | StreamKind::Fifo | StreamKind::UnixSocket) => Ok(h),
            (false, StreamKind::OtherSocket) => Err(Fail::refused("type-share: standard input is a network socket. Type the words, or pipe them in from this computer")),
            (false, StreamKind::CharDev) => Err(Fail::refused("type-share: standard input is a character device (such as /dev/null). Type the words, or pipe them in")),
            (false, StreamKind::Other) => Err(Fail::refused("type-share: standard input is of a kind dracoda cannot identify")),
        }
    }

    /// `seal --in -`: the stdin handle, or why it is refused (exit 2). `others` are the (device, inode) of files
    /// the command writes or reads by path; stdin equal to one of them is refused.
    pub fn stdin_for_seal(&self, others: &[Option<(u64, u64)>]) -> Result<&File, Fail> {
        let s = &self.stdin;
        if s.terminal {
            return Err(Fail::refused("--in -: standard input is a terminal. Pipe the data in (for example: producer | dracoda seal ... --in -)"));
        }
        let kind_ok = matches!(s.kind, StreamKind::File | StreamKind::Fifo | StreamKind::UnixSocket | StreamKind::OtherSocket);
        if !kind_ok {
            let what = if s.kind == StreamKind::CharDev { "a character device (such as /dev/null or /dev/zero)" } else { "of a kind dracoda cannot identify" };
            return Err(Fail::refused(format!("--in -: standard input is {what}. seal reads standard input only from a file, a pipe or a socket")));
        }
        let (Some(h), Some(id)) = (&s.handle, s.id) else {
            return Err(Fail::refused("--in -: standard input cannot be identified"));
        };
        if others.contains(&Some(id)) {
            return Err(Fail::refused("--in -: standard input is the same file as --out or --keyset"));
        }
        Ok(h)
    }

    /// `open --out -` (and recover later): the stdout handle, or why it is refused (exit 2). Only a pipe or a
    /// local (AF_UNIX) socket: never a terminal, a regular file, a device or a network socket.
    pub fn stdout_for_plaintext(&self, overwrite: bool) -> Result<&File, Fail> {
        if overwrite {
            return Err(Fail::refused("--overwrite does not go with --out -, because standard output is never a file dracoda replaces"));
        }
        let s = &self.stdout;
        let why = match (s.terminal, s.kind) {
            (true, _) => Some("a terminal, where the plaintext would show on the screen"),
            (false, StreamKind::Fifo | StreamKind::UnixSocket) => None,
            (false, StreamKind::File) => Some("a regular file (use --out PATH, which writes through a temp file)"),
            (false, StreamKind::CharDev) => Some("a character device (such as /dev/null)"),
            (false, StreamKind::OtherSocket) => Some("a network socket, so the plaintext would leave this computer unencrypted"),
            (false, StreamKind::Other) => Some("of a kind dracoda cannot identify"),
        };
        if let Some(why) = why {
            return Err(Fail::refused(format!("--out -: standard output is {why}. --out - writes only to a pipe or a local socket")));
        }
        let (Some(h), Some(id)) = (&s.handle, s.id) else {
            return Err(Fail::refused("--out -: standard output cannot be identified"));
        };
        let Some(err_id) = self.stderr_id else {
            return Err(Fail::refused("--out -: standard error is closed or cannot be identified. Give it a file or a terminal"));
        };
        if err_id == id {
            return Err(Fail::refused("--out -: standard error goes to the same place as the plaintext (2>&1). Send it somewhere else"));
        }
        Ok(h)
    }
}

/// The plaintext for standard output: a wiped buffer with room for STDOUT_CAP bytes from the start (so it never
/// moves and leaves no copy), refusing a write past the cap before copying anything.
pub struct CappedBuf {
    buf: Zeroizing<Vec<u8>>,
    pub over: bool,
}

impl CappedBuf {
    pub fn new() -> CappedBuf {
        CappedBuf { buf: Zeroizing::new(Vec::with_capacity(STDOUT_CAP)), over: false }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.buf
    }
}

impl Default for CappedBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Write for CappedBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.buf.len() + b.len() > STDOUT_CAP {
            self.over = true;
            return Err(std::io::Error::other("more than 64 KiB"));
        }
        self.buf.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The message for a plaintext above the cap (exit 2, nothing written).
pub const OVER_CAP: &str = "the plaintext is larger than 64 KiB, and --out - takes at most 64 KiB. Nothing was written";

/// The body opened into the wiped 64 KiB buffer and written to `to` in one write, only after every tag passed
/// (open --out - and recover --out -). A body past the cap is OVER_CAP (exit 2), any other failure of the open is
/// `fail(e)`; either way nothing is written. Returns the number of bytes written.
pub fn open_to_stdout<R: Read>(dek: &[u8; 32], h: &Header, input: &mut R, to: &File, fail: &dyn Fn(SealError) -> Fail) -> Result<usize, Fail> {
    let mut plain = CappedBuf::new();
    if let Err(e) = seal::open_body(dek, h, input, &mut plain) {
        return Err(if plain.over { Fail::refused(OVER_CAP) } else { fail(e) });
    }
    emit(to, plain.bytes())?;
    Ok(plain.bytes().len())
}

/// Words or screen text for the terminal: one write_all on the dup'd handle, no library buffer. Any
/// error is exit 3.
pub fn to_terminal(mut out: &File, b: &[u8]) -> Result<(), Fail> {
    out.write_all(b).map_err(|e| Fail::io(format!("writing to the terminal failed: {e}")))
}

/// Write the finished plaintext to standard output in one write_all on the dup'd handle (no buffer, no flush
/// step). Any error is exit 3: the reader may already hold part of it.
fn emit(mut out: &File, plain: &[u8]) -> Result<(), Fail> {
    out.write_all(plain).map_err(|e| Fail::io(format!("writing the plaintext to standard output failed: {e}. The reader may hold part of the plaintext")))
}

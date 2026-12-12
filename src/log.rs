//! The action log: JSON lines at `$XDG_DATA_HOME/dracoda/log.jsonl` (default
//! `~/.local/share/dracoda/log.jsonl`), folder 0700, file 0600, opened with O_APPEND|O_NOFOLLOW before the command
//! acts. Fields: ts, event, keyset_id, epoch, xs, outcome, code. Never share data, commitments, labels, paths
//! or file names. Every value is from a fixed set, hex or a number, so the JSON needs no escaping.

use crate::fsio::Fail;
use crate::prim::{hex, sha256};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The longest log line read back (a dracoda line is about 300 bytes; a longer one is not ours).
pub const MAX_LINE: usize = 64 * 1024;

/// How long an append or a check waits for another run's lock on the log file before it gives up.
pub const LOCK_WAIT: Duration = Duration::from_secs(2);

/// The open log, or none for `--no-log`.
pub struct Log {
    file: Option<File>,
    /// Why the last append failed, for the exit-5 message.
    last_error: Option<String>,
}

/// One log line.
pub struct Event<'a> {
    pub event: &'static str,
    pub keyset_id: Option<[u8; 16]>,
    pub epoch: Option<u32>,
    pub xs: &'a [u8],
    pub outcome: &'static str,
    pub code: u8,
    /// The self-test failed on this (read-side) run: the line says "selftest":"fail".
    pub selftest_failed: bool,
}

/// What drill's check of the chain found. Line numbers count from 1.
#[derive(Debug, PartialEq, Eq)]
pub struct Chain {
    /// Lines read (a torn last line included).
    pub lines: usize,
    /// Lines before the first line that carries `prev` (written before log v2): not checked.
    pub before: usize,
    /// The first SHOWN lines whose `prev` is not the hash of the line before, or that carry no `prev` after the
    /// chain began; `breaks_total` counts them all.
    pub breaks: Vec<usize>,
    pub breaks_total: usize,
    /// The first SHOWN lines that are not complete (a crash mid-write), last line included; `torn_total` counts all.
    pub torn: Vec<usize>,
    pub torn_total: usize,
    /// Lines that carry `prev` (zero: nothing was checked).
    pub chained: usize,
    /// The hash the next line will carry as `prev` (the head before the caller's own line).
    pub head: [u8; 32],
    /// The head the caller asked about appears as the hash of some line.
    pub head_found: Option<bool>,
    /// The check stopped at this line: longer than MAX_LINE, not a dracoda log.
    pub stopped_at: Option<usize>,
}

/// How many line numbers of breaks and torn lines a check keeps (a hostile log must not exhaust memory).
pub const SHOWN: usize = 10;

/// The exclusive lock on the log file, released when dropped. flock belongs to the open file description, and
/// the log stays open for the whole run, so the lock is released explicitly rather than by closing the file.
struct Held<'a>(&'a File);

impl<'a> Held<'a> {
    fn take(f: &'a File) -> Result<Held<'a>, String> {
        let start = Instant::now();
        loop {
            match f.try_lock() {
                Ok(()) => return Ok(Held(f)),
                Err(fs::TryLockError::WouldBlock) => {
                    if start.elapsed() >= LOCK_WAIT {
                        return Err("the log is locked by another dracoda run".to_string());
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(fs::TryLockError::Error(e)) => return Err(format!("cannot lock the log: {e}")),
            }
        }
    }
}

impl Drop for Held<'_> {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

/// The log folder from the environment (a path only; it changes no cryptographic step).
pub fn default_dir() -> Result<PathBuf, Fail> {
    if let Some(x) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(x);
        if p.is_absolute() {
            return Ok(p.join("dracoda"));
        }
    }
    let home = std::env::var_os("HOME").filter(|v| !v.is_empty()).ok_or_else(|| Fail::io("HOME is not set, so the log folder is unknown. Run with --no-log to go without a log"))?;
    Ok(PathBuf::from(home).join(".local/share/dracoda"))
}

impl Log {
    /// No log (`--no-log`).
    pub fn off() -> Log {
        Log { file: None, last_error: None }
    }

    /// Open (create if needed) the log in `dir`, before the command acts.
    pub fn open_in(dir: &Path) -> Result<Log, Fail> {
        let hint = ". Run with --no-log to go without a log";
        if fs::symlink_metadata(dir).is_err() {
            DirBuilder::new().recursive(true).mode(0o700).create(dir).map_err(|e| Fail::io(format!("cannot create the log folder {}: {e}{hint}", dir.display())))?;
        }
        let m = fs::symlink_metadata(dir).map_err(|e| Fail::io(format!("cannot read the log folder {}: {e}{hint}", dir.display())))?;
        if !m.is_dir() {
            return Err(Fail::io(format!("the log folder {} is not a folder (or is a link){hint}", dir.display())));
        }
        let me = own_uid().map_err(|e| Fail::io(format!("{e}{hint}")))?;
        if m.mode() & 0o077 != 0 || m.uid() != me {
            return Err(Fail::io(format!("the log folder {} must be yours with mode 0700 (it has {:o}){hint}", dir.display(), m.mode() & 0o777)));
        }
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join("log.jsonl"))
            .map_err(|e| Fail::io(format!("cannot open the log in {}: {e}{hint}", dir.display())))?;
        let fm = file.metadata().map_err(|e| Fail::io(format!("cannot read the log in {}: {e}{hint}", dir.display())))?;
        if !fm.is_file() || fm.mode() & 0o077 != 0 || fm.uid() != me {
            return Err(Fail::io(format!("the log file in {} must be a regular file of yours with mode 0600 (it has {:o}){hint}", dir.display(), fm.mode() & 0o777)));
        }
        Ok(Log { file: Some(file), last_error: None })
    }







    pub fn is_on(&self) -> bool {
        self.file.is_some()
    }

    /// Append one line; false if the append failed (the caller turns a would-be 0 into 5).
    pub fn record(&mut self, ev: &Event) -> bool {
        let r = match self.file.as_ref() {
            None => Ok(()),
            Some(f) => append(f, ev, &utc_now()),
        };
        self.last_error = r.err();
        self.last_error.is_none()
    }

    /// Why the last append failed (None after a good one).
    pub fn last_error(&self) -> Option<&str> {
        self.last_error.as_deref()
    }

    /// Check the chain from the first line, under the lock; `want` is a head from paper (`--log-head`).
    /// None with the log off.
    pub fn check(&self, want: Option<&[u8; 32]>) -> Option<Result<Chain, String>> {
        self.file.as_ref().map(|f| {
            let _held = Held::take(f)?;
            check_chain(f, want)
        })
    }
}

/// Append: under the lock, read the last line, chain to it, and write the new line (with a leading `\n`
/// when the last line is torn) in one write_all, then sync.
fn append(f: &File, ev: &Event, ts: &str) -> Result<(), String> {
    let _held = Held::take(f)?;
    let last = last_line(f)?;
    let mut buf = String::with_capacity(400);
    let prev = if last.is_empty() {
        [0u8; 32]
    } else if last.ends_with(b"\n") {
        sha256(&[&last])
    } else {
        buf.push('\n');
        sha256(&[&last, b"\n"])
    };
    buf.push_str(&line(ev, ts, &prev));
    let mut w = f;
    w.write_all(buf.as_bytes()).map_err(|e| format!("cannot write the log: {e}"))?;
    f.sync_data().map_err(|e| format!("cannot write the log: {e}"))
}

/// The last line of the log with its `\n` if it has one (empty for an empty log), read backwards from the end in
/// 4 KiB steps; a line longer than MAX_LINE (its `\n` included) is refused.
fn last_line(f: &File) -> Result<Vec<u8>, String> {
    const LONG: &str = "the log's last line is longer than 64 KiB, so it is not a dracoda log line";
    let mut r = f;
    let len = r.seek(SeekFrom::End(0)).map_err(|e| format!("cannot read the log: {e}"))?;
    let mut tail: Vec<u8> = Vec::new();
    let mut pos = len;
    while pos > 0 {
        let step = pos.min(4096);
        pos -= step;
        let mut chunk = vec![0u8; step as usize];
        r.seek(SeekFrom::Start(pos)).and_then(|_| r.read_exact(&mut chunk)).map_err(|e| format!("cannot read the log: {e}"))?;
        chunk.extend_from_slice(&tail);
        tail = chunk;
        let body = tail.strip_suffix(b"\n").unwrap_or(&tail);
        if let Some(i) = body.iter().rposition(|&b| b == b'\n') {
            tail.drain(..=i);
            break;
        }
        if tail.len() > MAX_LINE {
            return Err(LONG.to_string());
        }
    }
    if tail.len() > MAX_LINE {
        return Err(LONG.to_string());
    }
    Ok(tail)
}

/// The `prev` field at the end of a line (`,"prev":"<64 hex>"}` then `\n`), if it has one.
fn prev_of(line: &[u8]) -> Option<[u8; 32]> {
    let b = line.strip_suffix(b"\n")?.strip_suffix(b"\"}")?;
    let (head, h) = b.split_at(b.len().checked_sub(64)?);
    head.strip_suffix(b",\"prev\":\"")?;
    crate::prim::unhex::<32>(std::str::from_utf8(h).ok()?)
}

/// A complete dracoda line: starts with the ts field and ends with `}` and `\n`.
fn complete(line: &[u8]) -> bool {
    line.starts_with(b"{\"ts\":\"") && line.ends_with(b"}\n")
}

/// Count a finding, keeping the first SHOWN line numbers.
fn note(list: &mut Vec<usize>, total: &mut usize, n: usize) {
    *total += 1;
    if list.len() < SHOWN {
        list.push(n);
    }
}

/// Read the log from the start and check every link. The caller holds the lock.
fn check_chain(f: &File, want: Option<&[u8; 32]>) -> Result<Chain, String> {
    let mut r = f;
    r.seek(SeekFrom::Start(0)).map_err(|e| format!("cannot read the log: {e}"))?;
    let mut rd = BufReader::new(r);
    let mut c = Chain { lines: 0, before: 0, breaks: Vec::new(), breaks_total: 0, torn: Vec::new(), torn_total: 0, chained: 0, head: [0u8; 32], head_found: want.map(|_| false), stopped_at: None };
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = (&mut rd).take(MAX_LINE as u64 + 1).read_until(b'\n', &mut line).map_err(|e| format!("cannot read the log: {e}"))?;
        if n == 0 {
            break;
        }
        c.lines += 1;
        if line.len() > MAX_LINE {
            c.stopped_at = Some(c.lines);
            break;
        }
        let probe: Vec<u8> = if line.ends_with(b"\n") { line.clone() } else { [&line[..], b"\n"].concat() };
        let torn = !line.ends_with(b"\n") || !complete(&probe);
        if torn {
            note(&mut c.torn, &mut c.torn_total, c.lines);
        }
        match prev_of(&probe) {
            Some(p) if complete(&probe) => {
                c.chained += 1;
                if p != c.head {
                    note(&mut c.breaks, &mut c.breaks_total, c.lines);
                }
            }
            _ if torn => {}
            _ if c.chained > 0 => note(&mut c.breaks, &mut c.breaks_total, c.lines),
            _ => c.before += 1,
        }
        c.head = sha256(&[&probe]);
        if want == Some(&c.head) {
            c.head_found = Some(true);
        }
    }
    Ok(c)
}

/// The file-system user id of this process (the one that owns the files it creates), without unsafe code: the
/// fourth number of the `Uid:` line in /proc/self/status. Not the owner of /proc/self, which turns to root when a
/// process is made non-dumpable.
fn own_uid() -> Result<u32, String> {
    let text = fs::read_to_string("/proc/self/status").map_err(|e| format!("cannot tell which user runs dracoda (/proc/self/status: {e})"))?;
    fs_uid(&text).ok_or_else(|| "cannot tell which user runs dracoda (no Uid line in /proc/self/status)".to_string())
}

fn fs_uid(status: &str) -> Option<u32> {
    let line = status.lines().find_map(|l| l.strip_prefix("Uid:"))?;
    let ids: Vec<&str> = line.split_whitespace().collect();
    if ids.len() != 4 {
        return None;
    }
    ids[3].parse().ok()
}

fn line(ev: &Event, ts: &str, prev: &[u8; 32]) -> String {
    let id = ev.keyset_id.map_or_else(|| "null".to_string(), |k| format!("\"{}\"", hex(&k)));
    let epoch = ev.epoch.map_or_else(|| "null".to_string(), |e| e.to_string());
    let xs: Vec<String> = ev.xs.iter().map(u8::to_string).collect();
    format!(
        "{{\"ts\":\"{ts}\",\"event\":\"{}\",\"keyset_id\":{id},\"epoch\":{epoch},\"xs\":[{}],\"outcome\":\"{}\",\"code\":{},\"selftest\":\"{}\",\"prev\":\"{}\"}}\n",
        ev.event,
        xs.join(","),
        ev.outcome,
        ev.code,
        if ev.selftest_failed { "fail" } else { "pass" },
        hex(prev)
    )
}

/// UTC time as "YYYY-MM-DDTHH:MM:SSZ" (civil-from-days, proleptic Gregorian).
pub fn utc_now() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    utc(secs)
}

fn utc(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

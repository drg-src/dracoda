//! The command line: init, verify-share, drill, seal, open, rebuild-keyset.
//!
//! Exit codes: 0 done; 2 refused input or usage; 3 read or write failure; 4 authentication failure; 5 done,
//! but the log line could not be written; 6 done, but this build failed its self-test. Flags are exact (no abbreviations, `--flag value` only), numbers are
//! `[1-9][0-9]*` in range, hex is lowercase at its exact length, and no flag skips a check.

use crate::combine::{self, CombineError};
use crate::fsio::{self, Fail, TempFile, WriteFail};
use crate::kem::Kem;
use crate::keyset::{self, Keyset};
use crate::log::{self, Event, Log};
use crate::prim::{ct_eq, decimal, derive_seed, hex, unhex};
use crate::rng;
use crate::rotate;
use crate::selftest;
use crate::seal::{self, SealError, HEADER_LEN};
use crate::share::{self, ShareLine};
use crate::stdio::{self, Streams};
use crate::ui::{self, terminal_safe, Class, Part, Safe, Themes};
use crate::words;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const USAGE: &str = "\
dracoda - post-quantum split-key encryption

Set up:
  dracoda init --k K --n N --keyset PATH --share x=PATH ... [--label x=TEXT ...] [--no-log]
  dracoda verify-share --keyset PATH --share PATH [--expect-fp FP] [--no-log]
  dracoda drill --keyset PATH --share PATH ... [--expect-fp FP] [--check-sealed FILE] [--log-head HEAD] [--no-log]

Use:
  dracoda seal --keyset PATH --expect-fp FP --in PATH|- --out PATH [--overwrite] [--no-log]
  dracoda open --keyset PATH --share PATH ... [--expect-fp FP] --in PATH --out PATH|- [--overwrite] [--no-log]

Recover:
  dracoda recover --share PATH ... [--expect-fp FP] --in PATH --out PATH|- [--overwrite] [--no-log]
  dracoda type-share (--keyset PATH | --sealed FILE --k K | --other-share PATH) [--x X] [--show-words] --out PATH [--overwrite] [--no-log]
  dracoda sheet --keyset PATH --x X [--no-log]
  dracoda show-words --keyset PATH --share PATH [--expect-fp FP] [--no-log]
  dracoda rebuild-keyset --k K --n N --epoch E --prev none|ID [--kem NAME] [--policy NAME=VALUE ...] --expect-fp FP --share PATH ... [--check-sealed FILE] --keyset OUT [--overwrite] [--no-log]

Rotate:
  dracoda rotate begin --keyset PATH --expect-fp FP --share PATH ... --new-share x=PATH ... [--k K] [--n N] [--label x=TEXT ...] [--no-log]
  dracoda rotate finish --keyset PATH --expect-fp OLD_FP --share PATH ... --new-expect-fp NEW_FP --new-share PATH ... --rewrap FILE ... [--no-log]

Every command also takes --no-color for plain text (NO_COLOR=1, TERM=dumb or a pipe do the same).
dracoda COMMAND --help shows the lines for one command.

Exit codes: 0 done, 2 refused, 3 read or write failure, 4 authentication failure, 5 done but not logged, 6 done but this build failed its self-test.
";

/// A bare `dracoda` (no arguments): the four commands of a first use, on standard error with exit 2 as before (to a
/// script a bare run is still a usage error). `dracoda --help` prints every command.
const GUIDE: &str = "\
dracoda - post-quantum split-key encryption

Getting started with 2 of 3 shares (init and seal print the next commands for you, with your paths filled in):
  1. Make a keyset and 3 shares, each share on its own medium, and write the fingerprint on paper:
       dracoda init --k 2 --n 3 --keyset KEYSET --share 1=SHARE1 --share 2=SHARE2 --share 3=SHARE3
  2. Check that 2 shares rebuild the key:
       dracoda drill --keyset KEYSET --share SHARE1 --share SHARE2 --expect-fp FP
  3. Seal a file:
       dracoda seal --keyset KEYSET --expect-fp FP --in FILE --out FILE.sealed
  4. Open it with any 2 shares:
       dracoda open --keyset KEYSET --share SHARE1 --share SHARE3 --expect-fp FP --in FILE.sealed --out FILE.opened

dracoda --help lists every command and flag. The README's Quick start walks through it step by step.
";

/// The guide without its identity line and the blank line under it: what a terminal shows under the logo.
fn guide_body() -> &'static str {
    GUIDE.split_once("\n\n").map_or(GUIDE, |(_, body)| body)
}

/// A character a copy from the terminal can drop or change: the default-ignorable code points (soft hyphen, zero
/// width and joiner marks, invisible operators, variation selectors, fillers, tags) and every white space but the
/// plain space. The list follows Unicode's Default_Ignorable_Code_Point, written out by hand;
/// it is not generated from the Unicode data files.
fn copy_drops(c: char) -> bool {
    (c.is_whitespace() && c != ' ')
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fff8}' | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

/// A value for a printed command: in single quotes (a ' written as '\''), so a copy into a shell passes it as one
/// word, and with ./ in front when it starts with '-' (init takes `x=--name`, but a flag's value may not start
/// with "--"); the placeholder instead (and `fell_back` set) when the text holds a character the terminal would
/// act on (Safe::new would print it escaped) or one a copy can drop: the copied command would name another path.
fn paste(p: &Path, placeholder: &str, fell_back: &mut bool) -> String {
    let s = p.to_string_lossy();
    if terminal_safe(&s) != s || s.chars().any(copy_drops) {
        *fell_back = true;
        return placeholder.to_string();
    }
    let dot = if s.starts_with('-') { "./" } else { "" };
    format!("'{dot}{}'", s.replace('\'', "'\\''"))
}

/// The note under printed commands when a path in them is relative: they work only from the folder the run used.
const FROM_HERE: &str = "these paths are relative, so run the commands from this folder";

/// After init: drill with the first k shares, then seal, with this keyset's path and fingerprint filled in.
fn init_next(keyset: &Path, shares: &[PathBuf], fp: &[u8], k: u8) -> Vec<(Class, String)> {
    let first = &shares[..usize::from(k).min(shares.len())];
    let mut fell = false;
    let ks = paste(keyset, "KEYSET", &mut fell);
    let fp = hex(fp);
    let which = if k == 2 { "1 and 2".to_string() } else { format!("1 to {k}") };
    let list: String = first.iter().map(|p| format!(" --share {}", paste(p, "SHARE", &mut fell))).collect();
    let mut v = vec![
        (Class::Heading, "next steps:".to_string()),
        (Class::Fact, format!("  1. connect the media of shares {which} and check that {k} shares rebuild the key:")),
        (Class::Key, format!("       dracoda drill --keyset {ks}{list} --expect-fp {fp}")),
        (Class::Fact, "  2. seal a file (put your file in place of FILE):".to_string()),
        (Class::Key, format!("       dracoda seal --keyset {ks} --expect-fp {fp} --in FILE --out FILE.sealed")),
        (Class::Fact, "  keep the fingerprint where nobody who can change the keyset can change it too".to_string()),
    ];
    if std::iter::once(keyset).chain(first.iter().map(PathBuf::as_path)).any(Path::is_relative) {
        v.push((Class::Note, format!("note: {FROM_HERE}")));
    }
    if fell {
        v.push((Class::Note, "note: KEYSET or SHARE stands for a path that is not safe to show here, so type it in yourself".to_string()));
    }
    v
}

/// After seal: the open command for this file, a placeholder for each of the k shares.
fn seal_next(keyset: &Path, sealed: &Path, fp: &[u8], k: u8) -> Vec<(Class, String)> {
    let list = " --share SHARE".repeat(usize::from(k));
    let mut fell = false;
    let (ks, sl) = (paste(keyset, "KEYSET", &mut fell), paste(sealed, "SEALED", &mut fell));
    let mut v = vec![
        (Class::Heading, "next step:".to_string()),
        (Class::Fact, format!("  open it with any {k} of the shares (a share file for each SHARE, the new file's name for OPENED):")),
        (Class::Key, format!("       dracoda open --keyset {ks}{list} --expect-fp {} --in {sl} --out OPENED", hex(fp))),
    ];
    if keyset.is_relative() || sealed.is_relative() {
        v.push((Class::Note, format!("note: {FROM_HERE}")));
    }
    if fell {
        v.push((Class::Note, "note: KEYSET or SEALED stands for a path that is not safe to show here, so type it in yourself".to_string()));
    }
    v
}

/// The log opener: `--no-log` gives Log::off; otherwise the default folder.
pub type LogOpener<'a> = &'a dyn Fn(bool) -> Result<Log, Fail>;

/// What a command does when a process guard failed: the write side refuses with exit 3
/// before it reads or writes anything; the read side warns and runs, so no guard ever blocks a recovery.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Write,
    Read,
}

/// Every command word of the dispatcher with its side, in the dispatcher's order (a test pins that the two agree,
/// so a new command word cannot go without a row).
pub const COMMANDS: &[(&str, Side)] = &[
    ("init", Side::Write),
    ("verify-share", Side::Read),
    ("drill", Side::Read),
    ("seal", Side::Write),
    ("open", Side::Read),
    ("recover", Side::Read),
    ("type-share", Side::Read),
    ("sheet", Side::Read),
    ("show-words", Side::Write),
    ("rebuild-keyset", Side::Read),
    ("rotate", Side::Write),
];

fn side(cmd: &str) -> Option<Side> {
    COMMANDS.iter().find(|(w, _)| *w == cmd).map(|(_, s)| *s)
}

/// The self-test the command layer runs: the compiled-in known answers in production, a stub in tests.
pub type SelfTest<'a> = &'a dyn Fn() -> Result<(), String>;

/// Production entry: the real log folder, the hardening result from main, the memory lock result and the
/// compiled-in self-test.
#[allow(clippy::too_many_arguments)]
pub fn run(args: Vec<OsString>, input: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write, hardening: Result<(), String>, memlock: Result<(), String>, streams: Streams, themes: Themes) -> u8 {
    let opener = |no_log: bool| if no_log { Ok(Log::off()) } else { Log::open_in(&log::default_dir()?) };
    run_locked(args, input, out, err, &opener, &hardening, &memlock, &selftest::run, &streams, themes)
}

/// The text every refusal (exit 2 or 4) carries on the read side when the self-test failed.
const SELFTEST_VERDICT: &str = ". This build failed its self-test, so this answer may be wrong. Check on another computer before you act on it";

/// Entry with an injectable log opener (tests pass a log whose writes fail, for exit 5), hardening result and
/// self-test; the memory lock counts as on; plain output.
#[allow(clippy::too_many_arguments)]
pub fn run_with(args: Vec<OsString>, input: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write, opener: LogOpener, hardening: &Result<(), String>, selftest: SelfTest, streams: &Streams) -> u8 {
    run_locked(args, input, out, err, opener, hardening, &Ok(()), selftest, streams, Themes::PLAIN)
}

/// The whole entry, with the memory lock result and the terminal look injectable too.
#[allow(clippy::too_many_arguments)]
pub fn run_locked(args: Vec<OsString>, input: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write, opener: LogOpener, hardening: &Result<(), String>, memlock: &Result<(), String>, selftest: SelfTest, streams: &Streams, themes: Themes) -> u8 {
    let mut strs = Vec::with_capacity(args.len());
    for a in args {
        match a.into_string() {
            Ok(s) => strs.push(s),
            Err(_) => {
                ui::emit(err, themes.err, Class::Refused(2), &Safe::new("dracoda: an argument is not valid text"));
                return 2;
            }
        }
    }
    let Some(cmd) = strs.first().cloned() else {
        ui::clear_screen(err, themes.err);
        ui::reveal(err, themes.err, ui::MARK);
        let guide: &'static str = if themes.err.color { guide_body() } else { GUIDE };
        ui::deco(err, themes.err, &[ui::SPACER]);
        ui::emit_block(err, themes.err, guide);
        ui::deco(err, themes.err, &[ui::SPACER]);
        ui::deco(err, themes.err, ui::CREDIT);
        return 2;
    };
    if cmd == "--help" && strs.len() == 1 {
        ui::emit_block(out, themes.out, USAGE);
        return 0;
    }
    if cmd == "--version" && strs.len() == 1 {
        let say = |out: &mut dyn Write, class: Class, s: &str| ui::emit(out, themes.out, class, &Safe::new(s));
        say(out, Class::Heading, &format!("dracoda {}", env!("CARGO_PKG_VERSION")));
        for (i, t) in ui::CREDIT_TEXT.iter().enumerate() {
            say(out, Class::Credit(i as u8), t);
        }
        ui::deco(out, themes.out, &[ui::SPACER]);
        match hardening {
            Ok(()) => say(out, Class::Fact, "  hardening: core dumps off, same-user attach blocked"),
            Err(why) => say(out, Class::Warn, &format!("  hardening: FAILED, core dumps and same-user attach could not be blocked ({why})")),
        };
        match memlock {
            Ok(()) => say(out, Class::Fact, "memory lock: on (kept out of this system's swap, but not out of hibernation, a virtual machine host or other programs)"),
            Err(why) => say(out, Class::Warn, &format!("memory lock: OFF ({why}). Key material could end up in swap, so turn swap off or encrypt it")),
        };
        return match selftest() {
            Ok(()) => {
                say(out, Class::Fact, "  self-test: passed (known answers of SHA-256, HMAC, HKDF, GF(2^8), ChaCha20-Poly1305, X-Wing, Appendix A)");
                0
            }
            Err(why) => {
                say(out, Class::Warn, &format!("  self-test: FAILED ({why}). Check every result on another computer"));
                6
            }
        };
    }
    if (2..=3).contains(&strs.len()) && strs.last().is_some_and(|l| l == "--help") && !strs[..strs.len() - 1].iter().any(|w| w.starts_with('-')) {
        let prefix = format!("  dracoda {} ", strs[..strs.len() - 1].join(" "));
        let lines: Vec<&str> = USAGE.lines().filter(|l| l.starts_with(&prefix)).collect();
        if !lines.is_empty() {
            for l in lines {
                ui::emit(out, themes.out, Class::Fact, &Safe::new(l.trim_start()));
            }
            ui::emit(out, themes.out, Class::Fact, &Safe::new(USAGE.lines().find(|l| l.starts_with("Exit codes:")).unwrap_or_default()));
            return 0;
        }
    }
    let rest = &strs[1..];
    let mut ctx = Ctx { out, err, log: Log::off(), event: "usage", keyset_id: None, epoch: None, xs: Vec::new(), mode_warned: Vec::new(), stray_noted: Vec::new(), selftest_failed: false, notes_to_err: false, themes, standing: ui::Standing::default(), bar: ui::Bar::off(), warned: false };
    let Some(cmd_side) = side(&cmd) else {
        return ctx.finish(Err(Fail::refused(format!("unknown command {cmd:?} (dracoda --help lists them)"))));
    };
    if cmd == "init" || (cmd == "rotate" && rest.first().is_some_and(|w| w == "begin")) {
        ui::clear_screen(ctx.out, themes.out);
    }
    if let Err(why) = hardening {
        match cmd_side {
            Side::Write => {
                return ctx.finish(Err(Fail::io(format!(
                    "core dumps and same-user attach could not be blocked ({why}). {cmd} does not run without that protection, and nothing was read or written"
                ))));
            }
            Side::Read => {
                ctx.standing.hardening = true;
                ctx.err_line(Class::Warn, &format!("dracoda: warning: core dumps and same-user attach could not be blocked ({why})"));
            }
        }
    }
    if let Err(why) = memlock {
        ctx.standing.memlock = true;
        ctx.err_line(Class::Warn, &format!("dracoda: warning: memory not locked ({why})"));
        ctx.err_line(Class::WarnMore, "dracoda: key material could end up in swap. Turn swap off or encrypt it (check with swapon --show).");
    }
    if let Err(why) = selftest() {
        match cmd_side {
            Side::Write => {
                return ctx.finish(Err(Fail::io(format!("this build failed its self-test ({why}), so {cmd} does not run. Nothing was read or written"))));
            }
            Side::Read => {
                ctx.err_line(Class::Warn, &format!("dracoda: warning: this build failed its self-test ({why})"));
                ctx.err_line(Class::WarnMore, "dracoda: check every result on another computer before you act on it.");
                ctx.selftest_failed = true;
            }
        }
    }
    if cmd == "type-share" || cmd == "show-words" {
        ctx.themes = Themes::PLAIN;
    }
    let r = match cmd.as_str() {
        "init" => cmd_init(&mut ctx, rest, input, opener),
        "verify-share" => cmd_verify_share(&mut ctx, rest, opener),
        "drill" => cmd_drill(&mut ctx, rest, opener),
        "seal" => cmd_seal(&mut ctx, rest, opener, streams),
        "open" => cmd_open(&mut ctx, rest, opener, streams),
        "recover" => cmd_recover(&mut ctx, rest, opener, streams),
        "type-share" => cmd_type_share(&mut ctx, rest, opener, streams),
        "sheet" => cmd_sheet(&mut ctx, rest, opener),
        "show-words" => cmd_show_words(&mut ctx, rest, opener, streams),
        "rebuild-keyset" => cmd_rebuild(&mut ctx, rest, opener),
        "rotate" => cmd_rotate(&mut ctx, rest, input, opener),
        other => Err(Fail::refused(format!("unknown command {other:?} (dracoda --help lists them)"))),
    };
    ctx.themes = themes;
    ctx.finish(r)
}

struct Ctx<'a> {
    out: &'a mut dyn Write,
    err: &'a mut dyn Write,
    log: Log,
    event: &'static str,
    keyset_id: Option<[u8; 16]>,
    epoch: Option<u32>,
    xs: Vec<u8>,
    /// Devices already named by a mode warning in this run.
    mode_warned: Vec<u64>,
    /// Folders already checked for stray temp files in this run.
    stray_noted: Vec<PathBuf>,
    /// The self-test failed on a read-side command: exit 0 or 5 becomes 6, refusals say so.
    selftest_failed: bool,
    /// Standard output carries plaintext in this run (`--out -`): every note goes to standard error.
    notes_to_err: bool,
    /// The look of each stream (plain unless main found a terminal; plain inside type-share and show-words).
    themes: Themes,
    /// The guard warnings of this run, repeated in one block above the result chip.
    standing: ui::Standing,
    /// The progress line on standard error (styled mode only), cleared before any other write.
    bar: ui::Bar,
    /// A warning line was printed in this run: exit 0 then ends on the amber chip, never on cyan DONE.
    warned: bool,
}

impl Drop for Ctx<'_> {
    /// On unwind too: a visible bar line is cleared, so the panic line starts on a clean line.
    fn drop(&mut self) {
        self.bar.clear(&mut *self.err);
    }
}








impl Ctx<'_> {
    /// One line on standard output (standard error under `--out -`), in its class; escaped by Safe::new.
    fn emit(&mut self, class: Class, s: &str) {
        self.line(class, &[Part::text(s)]);
    }

    /// One line of parts: the one path of every command line: the bar is cleared,
    /// a warning turns the result chip amber, and under `--out -` the line goes to standard error.
    fn line(&mut self, class: Class, parts: &[Part]) {
        self.line_lead(class, "", parts);
    }

    /// A line under a share prompt: the indent in front of the chip.
    fn line_under(&mut self, class: Class, parts: &[Part]) {
        self.line_lead(class, ui::INDENT, parts);
    }

    fn line_lead(&mut self, class: Class, lead: &'static str, parts: &[Part]) {
        self.bar.clear(&mut *self.err);
        self.warned |= matches!(class, Class::Warn | Class::WarnMore);
        let (w, theme): (&mut dyn Write, _) = if self.notes_to_err { (&mut *self.err, self.themes.err) } else { (&mut *self.out, self.themes.out) };
        ui::emit_parts(w, theme, class, lead, parts);
    }

    /// A blank spacing line (styled mode only) where the lines go.
    fn spacer(&mut self) {
        self.bar.clear(&mut *self.err);
        let (w, theme): (&mut dyn Write, _) = if self.notes_to_err { (&mut *self.err, self.themes.err) } else { (&mut *self.out, self.themes.out) };
        ui::deco(w, theme, &[ui::SPACER]);
    }

    fn say(&mut self, s: &str) {
        self.emit(Class::Fact, s);
    }

    fn say_warn(&mut self, s: &str) {
        self.emit(Class::Warn, s);
    }

    fn say_note(&mut self, s: &str) {
        self.emit(Class::Note, s);
    }

    /// Several lines, each in its class, after a spacing line (the next-step commands after init and seal).
    fn lines(&mut self, v: Vec<(Class, String)>) {
        self.spacer();
        for (class, s) in v {
            self.emit(class, &s);
        }
    }

    /// Motion only when standard error is styled (never in type-share or show-words: their look is plain).
    fn motion(&self) -> bool {
        self.themes.err.color
    }

    /// One line on standard error.
    fn err_line(&mut self, class: Class, s: &str) {
        self.bar.clear(&mut *self.err);
        self.warned |= matches!(class, Class::Warn | Class::WarnMore);
        ui::emit(&mut *self.err, self.themes.err, class, &Safe::new(s));
    }

    /// A step header after a spacing line (styled mode only; constants) where the step's lines go.
    fn step(&mut self, header: &'static str) {
        self.spacer();
        let (w, theme): (&mut dyn Write, _) = if self.notes_to_err { (&mut *self.err, self.themes.err) } else { (&mut *self.out, self.themes.out) };
        ui::step(w, theme, header);
    }

    /// One decoration line (styled mode only; a constant) where the lines go.
    fn frame(&mut self, line: &'static str) {
        self.bar.clear(&mut *self.err);
        let (w, theme): (&mut dyn Write, _) = if self.notes_to_err { (&mut *self.err, self.themes.err) } else { (&mut *self.out, self.themes.out) };
        ui::deco(w, theme, &[line]);
    }

    /// The fingerprint card: the fingerprint as scripts read it (`head` is "fingerprint " or
    /// "new fingerprint "), the grouped form, and the instruction to put it on paper; in a thin frame when styled.
    fn card(&mut self, head: &str, fp: &[u8]) {
        self.frame(ui::CARD_TOP);
        self.line(Class::Card, &[Part::text(head), Part::hex(fp)]);
        self.line(Class::Card, &[Part::text("to copy by hand: "), Part::grouped(fp)]);
        self.line(Class::Card, &[Part::text("Write it on paper and give a copy to every guard.")]);
        self.frame(ui::CARD_BOTTOM);
    }

    /// The summary block at the end of init and rotate begin: a heading, then aligned label and
    /// value lines, indented, so no line starts with "fingerprint " (scripts read that line).
    fn summary(&mut self, rows: Vec<(&'static str, Vec<Part>)>) {
        self.spacer();
        self.emit(Class::Heading, "summary:");
        for (label, mut parts) in rows {
            let mut v = vec![Part::text(&format!("  {label:<13}"))];
            v.append(&mut parts);
            self.line(Class::Fact, &v);
        }
    }

    /// After a file is written: dracoda creates it with mode 0600, but a file system that keeps no Linux permissions
    /// (a Windows drive seen from WSL, a FAT or exFAT stick) shows it readable by others. Say so once per file
    /// system; never refuse, since such sticks are the usual media.
    fn note_mode(&mut self, p: &Path) {
        self.note_mode_lead(p, "");
    }

    /// note_mode under a share prompt: indented.
    fn note_mode_under(&mut self, p: &Path) {
        self.note_mode_lead(p, ui::INDENT);
    }

    fn note_mode_lead(&mut self, p: &Path, lead: &'static str) {





        let Ok(m) = fs::metadata(p) else { return };
        if m.mode() & 0o077 == 0 || self.mode_warned.contains(&m.dev()) {
            return;
        }
        self.mode_warned.push(m.dev());
        let mode = format!("{:o}", m.mode() & 0o777);
        self.line_lead(Class::Warn, lead, &[Part::text("warning: "), Part::path(p), Part::text(&format!(": this medium does not keep Linux file permissions (it shows mode {mode})"))]);
        self.line_lead(Class::WarnMore, lead, &[Part::text("    Whoever can read this medium can read the file, and dracoda cannot change that")]);
        self.line_lead(Class::WarnMore, lead, &[Part::text("    (README: What it does not do).")]);
    }

    /// Before writing into a folder: name temp files an interrupted run left there. dracoda never uses or removes
    /// them (it cannot tell whose they are), and one left by an interrupted `open` can hold plaintext. Once per
    /// folder per run.
    fn note_stray(&mut self, dir: &Path) {
        if self.stray_noted.iter().any(|d| d == dir) {
            return;
        }
        self.stray_noted.push(dir.to_path_buf());
        let Ok(it) = fs::read_dir(dir) else { return };
        let n = it.filter_map(Result::ok).filter(|e| e.file_name().to_string_lossy().starts_with(".dracoda-tmp-")).count();
        if n > 0 {
            self.line(Class::Note, &[Part::text("note: "), Part::path(dir), Part::text(" has "), Part::count(n as u64), Part::text(" leftover .dracoda-tmp-* file(s) from a run that stopped early or is still going")]);
            self.say("    Delete them once no dracoda is running. One may hold plaintext or a share, and deleting does not");
            self.say("    wipe it from the disk (README: What it does not do).");
        }
    }

    fn finish(&mut self, r: Result<(), Fail>) -> u8 {
        self.bar.clear(&mut *self.err);
        let (outcome, code) = match &r {
            Ok(()) => ("ok", 0u8),
            Err(f) => (match f.code { 2 => "refused", 3 => "io", 4 => "auth", _ => "error" }, f.code),
        };
        if let Err(f) = &r {
            let verdict = if self.selftest_failed && (f.code == 2 || f.code == 4) { SELFTEST_VERDICT } else { "" };
            self.err_line(Class::Refused(f.code), &format!("dracoda: {}{verdict}", f.msg));
        }
        let logged_code = if self.selftest_failed && code == 0 { 6 } else { code };
        let logged = self.log.record(&Event { event: self.event, keyset_id: self.keyset_id, epoch: self.epoch, xs: &self.xs, outcome, code: logged_code, selftest_failed: self.selftest_failed });
        let mut code = code;
        if code == 0 && !logged {
            let why = self.log.last_error().map(|e| format!(": {e}")).unwrap_or_default();
            self.err_line(Class::Warn, &format!("dracoda: warning: done, but the log line could not be written{why} (exit 5)"));
            code = 5;
        }
        if self.selftest_failed && (code == 0 || code == 5) {
            self.err_line(Class::Warn, "dracoda: done, but this build failed its self-test. Check the result on another computer (exit 6)");
            code = 6;
        }
        self.standing.selftest = self.selftest_failed;
        ui::deco(self.err, self.themes.err, &[ui::SPACER]);
        ui::deco(self.err, self.themes.err, &self.standing.lines());
        ui::deco(self.err, self.themes.err, &[ui::final_chip(code, self.warned)]);
        code
    }

    /// Drill's check of the log chain, before its own line. Every finding is a note or a warning, never a
    /// refusal, and the exit code does not change.
    fn log_report(&mut self, paper: Option<&[u8; 32]>) {
        let c = match self.log.check(paper) {
            None => return,
            Some(Err(e)) => {
                self.say_warn(&format!("warning: the log chain could not be checked: {e}"));
                return;
            }
            Some(Ok(c)) => c,
        };
        if let Some(n) = c.stopped_at {
            self.say_warn(&format!("warning: log line {n} is longer than 64 KiB, so it is not a dracoda log line. The check stopped there"));
        }
        if c.torn_total > 0 {
            let more = if c.torn_total > c.torn.len() { format!(" and {} more", c.torn_total - c.torn.len()) } else { String::new() };
            let list: Vec<String> = c.torn.iter().map(usize::to_string).collect();
            self.say_warn(&format!("warning: log line {}{more} is torn (a crash cut it off while it was written)", list.join(", ")));
        }
        match c.breaks.first() {
            Some(first) => self.say_warn(&format!("warning: the log chain breaks at line {first} ({} place(s)). Lines were edited, removed or inserted", c.breaks_total)),
            None if c.stopped_at.is_none() && c.chained == 0 => self.say(&format!("log chain   no chained lines yet ({} lines), so there was nothing to check", c.lines)),
            None if c.stopped_at.is_none() => {
                let older = if c.before > 0 { format!(", and the {} older lines before the chain are not checked", c.before) } else { String::new() };
                self.say(&format!("log chain   intact ({} lines{older})", c.lines));
                self.say("            This catches accidents and simple edits. A careful rewrite only shows against a log head on");
                self.say("            paper, and lines added after your newest paper head are not covered (README: The log).");
            }
            None => {}
        }
        if c.stopped_at.is_some() {
            self.say("log head    none, because the check stopped before the end of the log");
            return;
        }
        if c.lines == 0 {
            self.say("log head    none yet, because the log is empty");
            return;
        }
        self.line(Class::Key, &[Part::text("log head    "), Part::hex(&c.head)]);
        self.say("            This head is from before this drill's own line. Write it on paper with today's date.");
        self.say("            Next time, give it to drill --log-head to check the log.");
        match c.head_found {
            Some(true) => self.say("            The log head from your paper is in this log."),
            Some(false) => {
                self.say_warn("warning: the log head from your paper is not in this log");
                self.emit(Class::WarnMore, "    The log was rewritten, replaced or cut, or this is a different log.");
            }
            None => {}
        }
    }

    /// Open the log before the command acts; with `--no-log`, say that this run is not logged.
    fn open_log(&mut self, opener: LogOpener, no_log: bool) -> Result<(), Fail> {
        self.log = opener(no_log)?;
        if no_log {
            self.err_line(Class::Note, "dracoda: log off for this run");
        }
        Ok(())
    }

    fn note_keyset(&mut self, ks: &Keyset) {
        self.keyset_id = Some(ks.keyset_id);
        self.epoch = Some(ks.epoch);
    }

    /// Read side: an unknown policy entry is kept in the core (so the fingerprint stays reproducible) and
    /// named in a warning; the command goes on.
    fn policy_warn(&mut self, ks: &Keyset) {
        for name in ks.unknown_policy() {
            self.say_warn(&format!("warning: the keyset has a policy entry this version does not know ({name})"));
            self.emit(Class::WarnMore, "    It stays in the keyset, but this version does not apply it.");
        }
    }
}

/// Write side: seal, rotate and show-words refuse a keyset with a policy entry this version does not know (exit 2).
fn refuse_unknown_policy(ks: &Keyset, what: &str) -> Result<(), Fail> {
    let names = ks.unknown_policy();
    if names.is_empty() {
        return Ok(());
    }
    Err(Fail::refused(format!("{what} has policy entries this version does not know ({}). {} will not act under a policy it cannot apply, so use a version that knows them", names.join(", "), "dracoda")))
}

/// Parsed flags of one command.
struct Flags {
    vals: Vec<(&'static str, String)>,
    switches: Vec<&'static str>,
}

fn parse_flags(args: &[String], values: &[&'static str], repeat: &[&'static str], switches: &[&'static str]) -> Result<Flags, Fail> {
    let mut f = Flags { vals: Vec::new(), switches: Vec::new() };
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(&s) = switches.iter().find(|&&s| s == a) {
            if f.switches.contains(&s) {
                return Err(Fail::refused(format!("{s} given twice")));
            }
            f.switches.push(s);
            i += 1;
        } else if let Some(&v) = values.iter().chain(repeat.iter()).find(|&&v| v == a) {
            let val = args.get(i + 1).ok_or_else(|| Fail::refused(format!("{v} needs a value")))?;
            if val.starts_with("--") {
                return Err(Fail::refused(format!("{v} needs a value, got the flag-like {val:?}")));
            }
            if !repeat.contains(&v) && f.vals.iter().any(|(k, _)| *k == v) {
                return Err(Fail::refused(format!("{v} given twice")));
            }
            f.vals.push((v, val.clone()));
            i += 2;
        } else if a.starts_with("--") {
            return Err(Fail::refused(format!("unknown flag {a:?} (flags are never abbreviated)")));
        } else {
            return Err(Fail::refused(format!("unexpected argument {a:?}")));
        }
    }
    Ok(f)
}

impl Flags {
    fn one(&self, k: &str) -> Option<&str> {
        self.vals.iter().find(|(f, _)| *f == k).map(|(_, v)| v.as_str())
    }
    fn req(&self, k: &str) -> Result<&str, Fail> {
        self.one(k).ok_or_else(|| Fail::refused(format!("{k} is required")))
    }
    fn many(&self, k: &str) -> Vec<&str> {
        self.vals.iter().filter(|(f, _)| *f == k).map(|(_, v)| v.as_str()).collect()
    }
    fn has(&self, s: &str) -> bool {
        self.switches.contains(&s)
    }
    fn path(&self, k: &str) -> Result<PathBuf, Fail> {
        fsio::path_arg(k, self.req(k)?)
    }
    fn opt_path(&self, k: &str) -> Result<Option<PathBuf>, Fail> {
        self.one(k).map(|v| fsio::path_arg(k, v)).transpose()
    }
}

fn small(flag: &str, s: &str) -> Result<u8, Fail> {
    decimal(s, 3, 255).map(|v| v as u8).ok_or_else(|| Fail::refused(format!("{flag}: a number from 1 to 255 without a leading zero")))
}

fn fp_arg(flag: &str, s: &str) -> Result<[u8; 16], Fail> {
    unhex::<16>(s).ok_or_else(|| Fail::refused(format!("{flag}: 32 lowercase hex characters, no spaces")))
}

fn read_keyset(p: &Path) -> Result<Keyset, Fail> {
    read_keyset_id(p).map(|(k, _)| k)
}

/// The keyset and the (device, inode) of the handle it was read from (compared with standard input).
fn read_keyset_id(p: &Path) -> Result<(Keyset, (u64, u64)), Fail> {
    let (b, id) = fsio::read_capped_id("--keyset", p, keyset::MAX_FILE as u64)?;
    let ks = keyset::parse(&b).map_err(|e| Fail::refused(format!("--keyset {}: {e}", p.display())))?;
    Ok((ks, id))
}

fn read_share(p: &Path) -> Result<ShareLine, Fail> {
    let b = fsio::read_capped("--share", p, share::MAX_FILE as u64)?;
    share::parse_file(&b).map_err(|e| Fail::refused(format!("--share {}: {e}", p.display())))
}

fn read_shares(f: &Flags) -> Result<Vec<ShareLine>, Fail> {
    let paths = f.many("--share");
    if paths.is_empty() {
        return Err(Fail::refused("--share is required"));
    }
    paths.iter().map(|p| read_share(&fsio::path_arg("--share", p)?)).collect()
}

fn combine_fail(e: CombineError) -> Fail {
    Fail { code: e.exit_code(), msg: e.to_string() }
}

fn seal_fail(e: SealError) -> Fail {
    let code = match e {
        SealError::Auth => 4,
        SealError::Io => 3,
        _ => 2,
    };
    Fail { code, msg: e.to_string() }
}

fn expect_fp(ks: &Keyset, f: &Flags) -> Result<(), Fail> {
    if let Some(e) = f.one("--expect-fp") {
        if fp_arg("--expect-fp", e)? != ks.fp {
            return Err(combine_fail(CombineError::ExpectFp));
        }
    }
    Ok(())
}

/// The parsed header of the `--check-sealed` file (drill and rebuild-keyset), read before any share.
fn sealed_header(file: &Path) -> Result<seal::Header, Fail> {
    let (mut fh, _) = fsio::open_input("--check-sealed", file)?;
    let mut hb = vec![0u8; HEADER_LEN];
    let n = read_up_to(&mut fh, &mut hb)?;
    seal::parse_header(&hb[..n]).map_err(seal_fail)
}

/// After the combine: the header check against the keyset (again, for rebuild-keyset the first full check), then the
/// unwrap: does the file open under `kek`?
fn check_sealed(h: &seal::Header, ks: &Keyset, kek: &[u8; 32]) -> Result<(), Fail> {
    combine::header_matches(h, ks).map_err(Fail::refused)?;
    seal::unwrap_dek(&derive_seed(kek, &ks.keyset_id), h).map_err(|_| Fail::auth("--check-sealed: the key does not open that file's data key"))?;
    Ok(())
}

fn read_up_to<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize, Fail> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Fail::io(format!("read failed: {e}"))),
        }
    }
    Ok(n)
}

fn grouped(fp: &[u8; 16]) -> String {
    let h = hex(fp);
    h.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" ")
}

/// A failed write whose file is in place anyway (only the folder flush failed) says so.
fn write_fail(path: &Path, w: WriteFail) -> Fail {
    if w.in_place {
        Fail { code: w.fail.code, msg: format!("{} was written, but {}. It may not survive a power cut", path.display(), w.fail.msg) }
    } else {
        w.fail
    }
}

/// Write a whole small file: never replacing anything unless `overwrite` (then through a temp file and rename).
fn write_out(path: &Path, bytes: &[u8], overwrite: bool) -> Result<(), Fail> {
    if !overwrite {
        return fsio::write_no_replace(path, bytes).map(|_| ()).map_err(|w| write_fail(path, w));
    }
    let mut t = TempFile::create_in(&fsio::parent_dir(path))?;
    t.write_all(bytes).map_err(|e| Fail::io(format!("cannot write {}: {e}", path.display())))?;
    t.commit(path).map_err(|w| write_fail(path, w))
}

/// Give a finished temp file its output name: replacing only with `--overwrite`; otherwise a hard link that
/// fails if a file appeared at the path while the command ran.
fn commit_out(t: TempFile, path: &Path, overwrite: bool) -> Result<(), Fail> {
    if overwrite {
        t.commit(path).map_err(|w| write_fail(path, w))
    } else {
        t.commit_no_replace(path).map(|_| ()).map_err(|w| write_fail(path, w))
    }
}

/// Every `--share` path, checked as a path argument.
fn share_paths(f: &Flags) -> Result<Vec<PathBuf>, Fail> {
    f.many("--share").iter().map(|p| fsio::path_arg("--share", p)).collect()
}

/// A file init wrote, kept so the folder rule and the rollback act only on that exact file, never on whatever
/// is at its path later (another medium mounted at the same place).
struct Written {
    x: Option<u8>,
    path: PathBuf,
    id: (u64, u64),
    bytes: Zeroizing<Vec<u8>>,
}

impl Written {
    /// Is the file at `path` still the one this run wrote: the same device, inode and bytes? The bytes count
    /// too because inode numbers can repeat across removable media.
    fn still_here(&self) -> bool {
        match fs::symlink_metadata(&self.path) {
            Ok(m) if m.is_file() && (m.dev(), m.ino()) == self.id => {}
            _ => return false,
        }
        fsio::read_capped("init", &self.path, keyset::MAX_FILE as u64).is_ok_and(|b| ct_eq(&b, &self.bytes))
    }

    /// For the folder rule only, where refusing is the safe side: the recorded bytes are still at the recorded
    /// path, whatever its inode (FAT can renumber inodes).
    fn bytes_here(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|m| m.is_file())
            && fsio::read_capped("init", &self.path, keyset::MAX_FILE as u64).map(|b| ct_eq(&b, &self.bytes)).unwrap_or(false)
    }

    fn name(&self) -> String {
        match self.x {
            Some(x) => format!("x={x} {}", self.path.display()),
            None => format!("keyset {}", self.path.display()),
        }
    }
}

/// k == n leaves no spare: losing any one share loses every file sealed under the keyset for good. It needs a typed
/// yes before anything is made or written.
fn confirm_k_equals_n(ctx: &mut Ctx, input: &mut dyn BufRead, k: u8, n: u8) -> Result<(), Fail> {
    if k != n {
        return Ok(());
    }
    ctx.say_warn(&format!("{k} of {n} leaves no spare share. If you lose one, every sealed file is gone for good"));
    ctx.emit(Class::WarnMore, "    Type yes and press Enter to go on.");
    let mut ans = String::new();
    input.read_line(&mut ans).map_err(|e| Fail::io(format!("standard input: {e}")))?;
    if ans.trim_end_matches(['\r', '\n']) == "yes" {
        return Ok(());
    }
    Err(Fail::refused(format!("{k} of {n} was not confirmed, so no share or keyset was written")))
}

/// Write one init file and record it; a file left in place by a failed folder flush is recorded too, so the
/// rollback can remove it.
fn write_recorded(written: &mut Vec<Written>, x: Option<u8>, path: &Path, bytes: Zeroizing<Vec<u8>>) -> Result<(), Fail> {
    match fsio::write_no_replace(path, &bytes) {
        Ok(id) => {
            written.push(Written { x, path: path.to_path_buf(), id, bytes });
            Ok(())
        }
        Err(w) => {
            if let (true, Some(id)) = (w.in_place, w.id) {
                written.push(Written { x, path: path.to_path_buf(), id, bytes });
            }
            Err(write_fail(path, w))
        }
    }
}

fn sheet(ks: &Keyset, x: u8, line: &str) -> Zeroizing<String> {
    let label = &ks.labels[usize::from(x) - 1];
    let prev = ks.prev.map_or_else(|| "none".to_string(), |p| hex(&p));
    let mut s = Zeroizing::new(String::with_capacity(share::MAX_FILE));
    let room = s.capacity();
    s.push_str("# Dracoda share (dracoda1), no outside cryptographic review yet.\n");
    s.push_str(&format!("# share x={x} of n={}; any k={} of them rebuild the key; fewer reveal nothing about it.\n", ks.n, ks.k));
    if !label.is_empty() {
        s.push_str(&format!("# label: {label}\n"));
    }
    s.push_str(&format!("# keyset_id {}\n# fingerprint {}\n# epoch {}  prev {prev}\n", hex(&ks.keyset_id), hex(&ks.fp), ks.epoch));
    s.push_str(&format!("# kem {}\n", ks.kem.name()));
    let mut pol = String::new();
    for (name, value) in &ks.policy {
        s.push_str(&format!("# policy {name} {value}\n"));
        pol.push_str(&format!(" --policy {name}={value}"));
    }
    s.push_str("# Write the fingerprint by hand on paper too: rebuilding a lost keyset needs it typed in.\n");
    s.push_str(&format!(
        "# Lost keyset: dracoda rebuild-keyset --k {} --n {} --epoch {} --prev {prev} --kem {}{pol} --expect-fp <fingerprint> --share <file> ... --keyset <new path>\n",
        ks.k, ks.n, ks.epoch, ks.kem.name()
    ));
    s.push_str("# Keep this file away from the other shares: shares stored together defeat the scheme.\n");
    s.push_str(line);
    s.push('\n');
    debug_assert_eq!(s.capacity(), room, "the sheet buffer was moved");
    s
}







/// Write the shares of `made` one at a time: prompt, the per-share folder rules at write time
/// (a write that never replaces, and a read-back from the medium compared with the share
/// in memory. Every file written is recorded in `written` for the rollback.
fn write_shares(ctx: &mut Ctx, made: &combine::Made, paths: &[PathBuf], keyset_dir: Option<(u64, u64)>, input: &mut dyn BufRead, written: &mut Vec<Written>) -> Result<(), Fail> {
    let n = made.shares.len();
    for (i, line) in made.shares.iter().enumerate() {
        let x = (i + 1) as u8;
        let p = &paths[i];
        ctx.spacer();
        ctx.line(Class::Fact, &[Part::text("Share "), Part::count(u64::from(x)), Part::text(" of "), Part::count(n as u64), Part::text(" -> "), Part::path(p), Part::text(". Connect its medium and press Enter.")]);
        let mut ack = String::new();
        if input.read_line(&mut ack).map_err(|e| Fail::io(format!("standard input: {e}")))? == 0 {
            return Err(Fail::refused(format!("input ended before share {x} was confirmed")));
        }
        let dir = fsio::file_id(&fsio::parent_dir(p)).ok_or_else(|| Fail::io(format!("the folder of {} is not reachable", p.display())))?;
        if Some(dir) == keyset_dir {
            return Err(Fail::refused(format!("share {x} would be in the keyset's folder")));
        }
        if written.iter().any(|w| w.bytes_here() && fsio::file_id(&fsio::parent_dir(&w.path)) == Some(dir)) {
            return Err(Fail::refused(format!("share {x} would be in the same folder as a share written in this run")));
        }
        if let Some(w) = written.iter().find(|w| w.x.is_some() && w.bytes_here() && fsio::file_id(&fsio::parent_dir(&w.path)).is_some_and(|d| d.0 == dir.0)) {
            let y = w.x.expect("filtered above");
            ctx.line_under(Class::Warn, &[Part::text("warning: share "), Part::count(u64::from(x)), Part::text(" ("), Part::path(p), Part::text(") is on the same file system as share "), Part::count(u64::from(y)), Part::text(" ("), Part::path(&w.path), Part::text(")")]);
            ctx.line_under(Class::WarnMore, &[Part::text("    If that medium is lost or taken, both shares go with it. Start again with separate media")]);
            ctx.line_under(Class::WarnMore, &[Part::text("    before you seal anything (README: First use).")]);
        }
        let text = sheet(&made.keyset, x, &share::format(line));
        write_recorded(written, Some(x), p, Zeroizing::new(text.as_bytes().to_vec()))?;





        let back_ok = match read_share(p) {
            Ok(back) => back.x == line.x && back.k == line.k && back.keyset_id == line.keyset_id && back.fp == line.fp && ct_eq(&back.data[..], &line.data[..]),
            Err(_) => false,
        };
        if !back_ok {
            let w = written.pop().expect("recorded just above");
            let same = fs::symlink_metadata(&w.path).is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == w.id);
            let gone = same && fs::remove_file(&w.path).is_ok();
            let what = if gone { "that file was removed" } else { "that file could not be removed: delete it" };
            return Err(Fail::io(format!("share {x} at {} was read back, and it differs from what was written ({what})", w.path.display())));
        }
        ctx.line_under(Class::Fact, &[Part::text("share "), Part::count(u64::from(x)), Part::text(" written and read back (from the system's cache)")]);
        ctx.note_mode_under(p);
    }
    Ok(())
}

/// Remove the files a failed run wrote, only where the file at the path is still the one written (same device,
/// inode and bytes); name every file that was or was not removed by x and path.
fn rollback(written: &[Written], e: Fail) -> Fail {
    let (mut removed, mut kept) = (Vec::new(), Vec::new());
    for w in written {
        if w.still_here() && fs::remove_file(&w.path).is_ok() {
            removed.push(w.name());
        } else {
            kept.push(w.name());
        }
    }
    let mut msg = e.msg;
    if written.is_empty() {
        msg.push_str(". Nothing was written");
    }
    if !removed.is_empty() {
        msg.push_str(&format!(". Removed (deleting does not wipe a file from the disk): {}", removed.join(", ")));
    }
    if !kept.is_empty() {
        msg.push_str(&format!(". NOT removed (its medium is not connected, or the file there is not the one this run wrote): {}", kept.join(", ")));
    }
    Fail { code: e.code, msg }
}

fn cmd_init(ctx: &mut Ctx, args: &[String], input: &mut dyn BufRead, opener: LogOpener) -> Result<(), Fail> {
    ctx.event = "init";
    let f = parse_flags(args, &["--k", "--n", "--keyset"], &["--share", "--label"], &["--no-log"])?;
    let k = small("--k", f.req("--k")?)?;
    let n = small("--n", f.req("--n")?)?;
    if k < 2 || n < k {
        return Err(Fail::refused("--k and --n: 2 <= k <= n <= 255"));
    }
    let keyset_path = f.path("--keyset")?;
    fsio::check_output("--keyset", &keyset_path, false, &[])?;
    let mut paths: Vec<Option<PathBuf>> = vec![None; usize::from(n)];
    for s in f.many("--share") {
        let (x, p) = s.split_once('=').ok_or_else(|| Fail::refused("--share: x=PATH"))?;
        let x = small("--share", x)?;
        if x > n {
            return Err(Fail::refused(format!("--share: x={x} is above n={n}")));
        }
        let p = fsio::path_arg("--share", p)?;
        if paths[usize::from(x) - 1].replace(p).is_some() {
            return Err(Fail::refused(format!("--share: x={x} given twice")));
        }
    }
    if let Some(i) = paths.iter().position(Option::is_none) {
        return Err(Fail::refused(format!("--share: x={} is missing (every x from 1 to n needs one)", i + 1)));
    }
    let mut labels = vec![String::new(); usize::from(n)];
    for l in f.many("--label") {
        let (x, t) = l.split_once('=').ok_or_else(|| Fail::refused("--label: x=TEXT"))?;
        let x = small("--label", x)?;
        if x > n || !labels[usize::from(x) - 1].is_empty() || t.is_empty() || !keyset::label_ok(t) {
            return Err(Fail::refused(format!("--label x={x}: 1 to 64 printable ASCII characters, no space at either end, once per x")));
        }
        labels[usize::from(x) - 1] = t.to_string();
    }
    ctx.open_log(opener, f.has("--no-log"))?;
    ctx.line(Class::Fact, &[Part::text("Making a "), Part::count(u64::from(k)), Part::text("-of-"), Part::count(u64::from(n)), Part::text(" keyset: "), Part::count(u64::from(n)), Part::text(" shares, and any "), Part::count(u64::from(k)), Part::text(" of them open your files. Connect each medium when dracoda asks for it.")]);
    confirm_k_equals_n(ctx, input, k, n)?;
    ctx.step(ui::STEP_INIT_1);
    let made = combine::make(k, n, labels, 1, None).map_err(combine_fail)?;
    ctx.note_keyset(&made.keyset);
    ctx.card("fingerprint ", &made.keyset.fp);
    let keyset_dir = fsio::file_id(&fsio::parent_dir(&keyset_path));
    let paths: Vec<PathBuf> = paths.into_iter().map(|p| p.expect("checked above")).collect();
    let mut written: Vec<Written> = Vec::new();
    ctx.step(ui::STEP_INIT_2);
    let r = write_shares(ctx, &made, &paths, keyset_dir, input, &mut written).and_then(|()| {
        ctx.step(ui::STEP_INIT_3);
        write_recorded(&mut written, None, &keyset_path, Zeroizing::new(made.keyset.serialize().into_bytes()))
    });
    if let Err(e) = r {
        return Err(rollback(&written, e));
    }
    ctx.xs = (1..=n).collect();
    ctx.note_mode(&keyset_path);
    ctx.line(Class::Fact, &[Part::text("keyset written to "), Part::path(&keyset_path)]);
    ctx.summary(vec![
        ("keyset", vec![Part::path(&keyset_path)]),
        ("threshold", vec![Part::text("any "), Part::count(u64::from(k)), Part::text(" of "), Part::count(u64::from(n)), Part::text(" shares rebuild the key")]),
        ("shares", vec![Part::text("all "), Part::count(u64::from(n)), Part::text(" written and read back (from the system's cache)")]),
        ("fingerprint", vec![Part::grouped(&made.keyset.fp)]),
    ]);
    ctx.lines(init_next(&keyset_path, &paths, &made.keyset.fp, k));
    Ok(())
}

/// One share against its keyset, in this order: keyset_id, fp, k, x in 1..n, then the commitment (verify-share and
/// show-words). combine.rs checks a set of shares in another order (every head first, then repeated x, then
/// the commitments), so it stays separate. A commitment mismatch is exit 4, the others exit 2.
fn share_vs_keyset(ks: &Keyset, s: &ShareLine) -> Result<(), Fail> {
    let e = if s.keyset_id != ks.keyset_id {
        Some(CombineError::ShareKeyset(s.x))
    } else if s.fp != ks.fp {
        Some(CombineError::ShareFp(s.x))
    } else if s.k != ks.k {
        Some(CombineError::ShareK(s.x))
    } else if s.x == 0 || s.x > ks.n {
        Some(CombineError::ShareX(s.x))
    } else if !ct_eq(&keyset::commit(&ks.keyset_id, s.x, &s.data), &ks.commits[usize::from(s.x) - 1]) {
        Some(CombineError::Commit(s.x))
    } else {
        None
    };
    match e {
        Some(e) => Err(combine_fail(e)),
        None => Ok(()),
    }
}

fn cmd_verify_share(ctx: &mut Ctx, args: &[String], opener: LogOpener) -> Result<(), Fail> {
    ctx.event = "verify-share";
    let f = parse_flags(args, &["--keyset", "--share", "--expect-fp"], &[], &["--no-log"])?;
    let ks_path = f.path("--keyset")?;
    let sh_path = f.path("--share")?;
    ctx.open_log(opener, f.has("--no-log"))?;
    let ks = read_keyset(&ks_path)?;
    ctx.note_keyset(&ks);
    ctx.policy_warn(&ks);
    expect_fp(&ks, &f)?;
    let s = read_share(&sh_path)?;
    share_vs_keyset(&ks, &s)?;
    ctx.xs = vec![s.x];
    let label = &ks.labels[usize::from(s.x) - 1];
    ctx.line(Class::Fact, &[Part::text("keyset_id   "), Part::hex(&ks.keyset_id)]);
    ctx.line(Class::Fact, &[Part::text("fingerprint "), Part::hex(&ks.fp)]);
    ctx.line(Class::Fact, &[Part::text("threshold   "), Part::count(u64::from(ks.k)), Part::text(" of "), Part::count(u64::from(ks.n))]);
    let named = if label.is_empty() { " (no label)".to_string() } else { format!(" (label {label})") };
    ctx.line(Class::Fact, &[Part::text("share       "), Part::count(u64::from(s.x)), Part::text(&named)]);
    ctx.line(Class::Fact, &[Part::text("result      share "), Part::count(u64::from(s.x)), Part::text(" matches")]);
    if f.one("--expect-fp").is_none() {
        ctx.say_note("note: without --expect-fp, this does not show that the keyset itself is the real one");
    }
    Ok(())
}

fn cmd_drill(ctx: &mut Ctx, args: &[String], opener: LogOpener) -> Result<(), Fail> {
    ctx.event = "drill";
    let f = parse_flags(args, &["--keyset", "--expect-fp", "--check-sealed", "--log-head"], &["--share"], &["--no-log"])?;
    let ks_path = f.path("--keyset")?;
    let check = f.opt_path("--check-sealed")?;
    let paper_head = f.one("--log-head").map(|h| unhex::<32>(h).ok_or_else(|| Fail::refused("--log-head: 64 lowercase hex characters, no spaces"))).transpose()?;
    if paper_head.is_some() && f.has("--no-log") {
        return Err(Fail::refused("--log-head checks the log, so it does not go with --no-log"));
    }
    ctx.open_log(opener, f.has("--no-log"))?;
    ctx.log_report(paper_head.as_ref());
    let ks = read_keyset(&ks_path)?;
    ctx.note_keyset(&ks);
    ctx.policy_warn(&ks);
    expect_fp(&ks, &f)?;
    let pre = match &check {
        Some(c) => {
            let h = sealed_header(c)?;
            combine::header_matches(&h, &ks).map_err(Fail::refused)?;
            Some(h)
        }
        None => None,
    };
    let shares = read_shares(&f)?;
    ctx.xs = shares.iter().map(|s| s.x).collect();
    let kek = combine::combine(&ks, &shares, None).map_err(combine_fail)?;
    if let (Some(c), Some(h)) = (&check, &pre) {
        check_sealed(h, &ks, &kek)?;
        ctx.line(Class::Fact, &[Part::text("checked     "), Part::path(c), Part::text(" opens under this key")]);
    }
    ctx.line(Class::Fact, &[Part::text("fingerprint "), Part::hex(&ks.fp)]);
    ctx.line(Class::Fact, &[Part::text("result      drill passed: these "), Part::count(shares.len() as u64), Part::text(" shares rebuild the key, and it matches the keyset")]);
    Ok(())
}

fn cmd_seal(ctx: &mut Ctx, args: &[String], opener: LogOpener, streams: &Streams) -> Result<(), Fail> {
    ctx.event = "seal";
    let f = parse_flags(args, &["--keyset", "--expect-fp", "--in", "--out"], &[], &["--overwrite", "--no-log"])?;
    let ks_path = f.path("--keyset")?;
    let want = fp_arg("--expect-fp", f.req("--expect-fp")?)?;
    if rotate::is_old_name(&ks_path) {
        return Err(Fail::refused("--keyset names an archived (revoked) keyset (*.epochN.old). Seal to the current keyset (this check only catches mistakes and is not a security boundary)"));
    }
    let from_stdin = f.req("--in")? == "-";
    let in_path = if from_stdin { None } else { Some(f.path("--in")?) };
    let out_path = f.path("--out")?;
    let mut inputs: Vec<&Path> = vec![&ks_path];
    inputs.extend(in_path.as_deref());
    fsio::check_output("--out", &out_path, f.has("--overwrite"), &inputs)?;
    let stdin = if from_stdin { Some(streams.stdin_for_seal(&[fsio::file_id(&out_path)])?) } else { None };
    ctx.open_log(opener, f.has("--no-log"))?;
    let (ks, ks_id) = read_keyset_id(&ks_path)?;
    ctx.note_keyset(&ks);
    if want != ks.fp {
        return Err(combine_fail(CombineError::ExpectFp));
    }
    refuse_unknown_policy(&ks, "--keyset")?;
    if from_stdin && streams.stdin.id == Some(ks_id) {
        return Err(Fail::refused("--in -: standard input is the same file as --keyset"));
    }
    let mut input: Box<dyn Read + '_> = match (stdin, &in_path) {
        (Some(h), _) => Box::new(h),
        (None, Some(p)) => Box::new(fsio::open_input("--in", p)?.0),
        (None, None) => return Err(Fail::refused("--in is required")),
    };
    let mut dek = Zeroizing::new([0u8; 32]);
    let mut file_id = [0u8; 32];
    let mut eseed = Zeroizing::new([0u8; 64]);
    for b in [dek.as_mut_slice(), &mut file_id, eseed.as_mut_slice()] {
        rng::fill(b).map_err(|_| Fail::io("the operating system could not supply random bytes"))?;
    }
    let h = seal::wrap_dek(&ks.pk, &eseed, &seal::Keyed::of(&ks), file_id, &dek).map_err(seal_fail)?;
    ctx.note_stray(&fsio::parent_dir(&out_path));
    let mut t = TempFile::create_in(&fsio::parent_dir(&out_path))?;
    t.write_all(&h.to_bytes()[..]).map_err(|e| Fail::io(format!("cannot write: {e}")))?;
    let total = in_path.as_deref().and_then(|p| fs::metadata(p).ok()).filter(|m| m.is_file()).map(|m| m.len());
    let on = ctx.motion();
    ctx.bar.start(&mut *ctx.err, on, ui::BAR_SEAL, total);
    let mut counted = ui::CountingRead { inner: &mut input, bar: &mut ctx.bar, w: &mut *ctx.err };
    let mut hashing = seal::HashingReader::new(&mut counted);
    seal::seal_body(&dek, &h, &mut hashing, &mut t).map_err(seal_fail)?;
    let read = hashing.bytes_read();
    let plain_hash = hashing.finish();
    ctx.bar.finish(&mut *ctx.err);
    if from_stdin && read == 0 {
        return Err(Fail::refused(format!("--in -: standard input gave 0 bytes. seal refuses an empty standard input (a file given by path may be empty), and nothing was written to {}", out_path.display())));
    }
    t.file().sync_all().map_err(|e| Fail::io(format!("cannot flush the sealed file before its read-back: {e}")))?;
    let id = t.id()?;


    let rb_fail = |what: &str| Fail::io(format!("seal read its output back and it did not match ({what}). Nothing was written to {}", out_path.display()));
    let reopen_fail = |e: std::io::Error| Fail::io(format!("cannot reopen the sealed temp file for its read-back: {e}. Nothing was written to {}", out_path.display()));
    let mut back = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(t.path()).map_err(reopen_fail)?
    };
    let m = back.metadata().map_err(reopen_fail)?;
    if (m.dev(), m.ino()) != id {
        return Err(rb_fail("file identity"));
    }
    ctx.bar.start(&mut *ctx.err, on, ui::BAR_CHECK, Some(m.len()));
    let mut counted = ui::CountingRead { inner: &mut back, bar: &mut ctx.bar, w: &mut *ctx.err };
    seal::read_back(&mut counted, &h, &seal::Keyed::of(&ks), &ks.pk, &eseed, &dek, &plain_hash).map_err(rb_fail)?;
    ctx.bar.finish(&mut *ctx.err);
    drop(back);
    drop(eseed);
    commit_out(t, &out_path, f.has("--overwrite"))?;
    if from_stdin {
        ctx.line(Class::Fact, &[Part::text("sealed "), Part::count(read), Part::text(" bytes from standard input to "), Part::path(&out_path)]);
    } else {
        ctx.line(Class::Fact, &[Part::text("sealed to "), Part::path(&out_path)]);
    }
    ctx.line(Class::Fact, &[Part::text("keyset_id   "), Part::hex(&ks.keyset_id)]);
    ctx.line(Class::Fact, &[Part::text("fingerprint "), Part::hex(&ks.fp)]);
    if from_stdin {
        ctx.say_note("note: seal cannot tell whether the program writing to standard input finished");
        ctx.say("    Check its exit code (set -o pipefail).");
    }
    ctx.note_mode(&out_path);
    ctx.lines(seal_next(&ks_path, &out_path, &ks.fp, ks.k));
    Ok(())
}



























fn cmd_open(ctx: &mut Ctx, args: &[String], opener: LogOpener, streams: &Streams) -> Result<(), Fail> {
    ctx.event = "open";
    let f = parse_flags(args, &["--keyset", "--expect-fp", "--in", "--out"], &["--share"], &["--overwrite", "--no-log"])?;
    let ks_path = f.path("--keyset")?;
    let in_path = f.path("--in")?;
    let (out_path, stdout) = plaintext_target(ctx, &f, streams)?;
    let shares_in = share_paths(&f)?;
    if let Some(op) = &out_path {
        let mut inputs: Vec<&Path> = vec![&in_path, &ks_path];
        inputs.extend(shares_in.iter().map(PathBuf::as_path));
        fsio::check_output("--out", op, f.has("--overwrite"), &inputs)?;
    }
    ctx.open_log(opener, f.has("--no-log"))?;
    let ks = read_keyset(&ks_path)?;
    ctx.note_keyset(&ks);
    ctx.policy_warn(&ks);
    expect_fp(&ks, &f)?;
    let (mut input, h) = open_sealed(&in_path, stdout.is_some())?;
    combine::header_matches(&h, &ks).map_err(Fail::refused)?;
    let shares = read_shares(&f)?;
    ctx.xs = shares.iter().map(|s| s.x).collect();
    let kek = combine::combine(&ks, &shares, None).map_err(combine_fail)?;
    ctx.line(Class::Fact, &[Part::text("fingerprint "), Part::hex(&ks.fp)]);
    let dek = seal::unwrap_dek(&derive_seed(&kek, &ks.keyset_id), &h).map_err(seal_fail)?;
    drop(kek);
    deliver(ctx, &dek, &h, &mut input, out_path, stdout, f.has("--overwrite"), ("opened", ""))
}

/// For open and recover: `--out -` is standard output (a pipe or a local socket), checked before the log opens
/// and before any share is read; from then on every note goes to standard error. Otherwise `--out` is a path.
fn plaintext_target<'s>(ctx: &mut Ctx<'_>, f: &Flags, streams: &'s Streams) -> Result<(Option<PathBuf>, Option<&'s fs::File>), Fail> {
    let to_stdout = f.req("--out")? == "-";
    let stdout = if to_stdout { Some(streams.stdout_for_plaintext(f.has("--overwrite"))?) } else { None };
    ctx.notes_to_err = to_stdout;
    let out_path = if to_stdout { None } else { Some(f.path("--out")?) };
    Ok((out_path, stdout))
}

/// The sealed file and its parsed header, read before any share. Under `--out -` the file holds at most
/// one 64 KiB chunk; a longer one is refused by its size first.
fn open_sealed(in_path: &Path, to_stdout: bool) -> Result<(fs::File, seal::Header), Fail> {
    let (mut input, in_meta) = fsio::open_input("--in", in_path)?;
    if to_stdout && in_meta.len() > (HEADER_LEN + stdio::STDOUT_CAP + seal::TAG_LEN) as u64 {
        return Err(Fail::refused(stdio::OVER_CAP));
    }
    let mut hb = vec![0u8; HEADER_LEN];
    let got = read_up_to(&mut input, &mut hb)?;
    let h = seal::parse_header(&hb[..got]).map_err(seal_fail)?;
    Ok((input, h))
}

/// The body under open's output rules (recover reuses them): to standard output through a wiped
/// 64 KiB buffer, written only after every tag passed, or through a temp file in the target's folder that
/// is committed only after the last tag. `done` turns where the plaintext went into the success line.
#[allow(clippy::too_many_arguments)]
fn deliver(ctx: &mut Ctx<'_>, dek: &[u8; 32], h: &seal::Header, input: &mut fs::File, out_path: Option<PathBuf>, stdout: Option<&fs::File>, overwrite: bool, done: (&str, &str)) -> Result<(), Fail> {
    let (verb, tail) = done;
    let Some(out_path) = out_path else {
        let to = stdout.ok_or_else(|| Fail::refused("--out -: standard output cannot be identified"))?;
        let n = stdio::open_to_stdout(dek, h, input, to, &seal_fail)?;
        ctx.line(Class::Fact, &[Part::text(&format!("{verb} ")), Part::count(n as u64), Part::text(" bytes to standard output"), Part::text(tail)]);
        return Ok(());
    };
    ctx.note_stray(&fsio::parent_dir(&out_path));
    let mut t = TempFile::create_in(&fsio::parent_dir(&out_path))?;
    let total = input.metadata().ok().filter(|m| m.is_file()).map(|m| plaintext_len(m.len()));
    let on = ctx.motion();
    ctx.bar.start(&mut *ctx.err, on, ui::BAR_OPEN, total);
    let mut counted = ui::CountingWrite { inner: &mut t, bar: &mut ctx.bar, w: &mut *ctx.err };
    seal::open_body(dek, h, input, &mut counted).map_err(seal_fail)?;
    ctx.bar.finish(&mut *ctx.err);
    commit_out(t, &out_path, overwrite)?;
    ctx.line(Class::Fact, &[Part::text(&format!("{verb} to ")), Part::path(&out_path), Part::text(tail)]);
    ctx.note_mode(&out_path);
    Ok(())
}

/// The plaintext size a sealed file of `len` bytes holds (header, then chunks of up to 64 KiB, each with its tag);
/// only the bar uses it.
fn plaintext_len(len: u64) -> u64 {
    let body = len.saturating_sub(HEADER_LEN as u64);
    let per = (seal::CHUNK + seal::TAG_LEN) as u64;
    body.saturating_sub(body.div_ceil(per).max(1) * seal::TAG_LEN as u64)
}

/// recover: the sealed file and k or more shares, without the keyset. The shares are checked against the file's
/// header; the fingerprint rebuilt from the shares' key must equal the header's, and the paper's when
/// `--expect-fp` is given. Writes plaintext only, never a keyset.
fn cmd_recover(ctx: &mut Ctx, args: &[String], opener: LogOpener, streams: &Streams) -> Result<(), Fail> {
    ctx.event = "recover";
    let f = parse_flags(args, &["--expect-fp", "--in", "--out"], &["--share"], &["--overwrite", "--no-log"])?;
    let in_path = f.path("--in")?;
    let paper = f.one("--expect-fp").map(|e| fp_arg("--expect-fp", e)).transpose()?;
    let (out_path, stdout) = plaintext_target(ctx, &f, streams)?;
    let shares_in = share_paths(&f)?;
    if let Some(op) = &out_path {
        let mut inputs: Vec<&Path> = vec![&in_path];
        inputs.extend(shares_in.iter().map(PathBuf::as_path));
        fsio::check_output("--out", op, f.has("--overwrite"), &inputs)?;
    }
    ctx.open_log(opener, f.has("--no-log"))?;
    if paper.is_none() {
        ctx.say_warn("warning: the shares were checked against this file only");
        ctx.emit(Class::WarnMore, "    Compare the fingerprint with your paper (add --expect-fp).");
    }
    let (mut input, h) = open_sealed(&in_path, stdout.is_some())?;
    ctx.step(ui::STEP_RECOVER_1);
    let shares = read_shares(&f)?;
    ctx.xs = shares.iter().map(|s| s.x).collect();
    let kek = combine::recover(&h, &shares, paper.as_ref()).map_err(combine_fail)?;
    ctx.keyset_id = Some(h.keyset_id);
    let anchor = if paper.is_some() { ", and it matches your paper" } else { ". Compare it with your paper" };
    ctx.line(Class::Key, &[Part::text("fingerprint "), Part::hex(&h.fp), Part::text(&format!(" rebuilt from the shares{anchor}"))]);
    let dek = seal::unwrap_dek(&derive_seed(&kek, &h.keyset_id), &h).map_err(seal_fail)?;
    drop(kek);
    ctx.step(ui::STEP_RECOVER_2);
    deliver(ctx, &dek, &h, &mut input, out_path, stdout, f.has("--overwrite"), ("recovered", ". This does not prove who sealed it, because anyone with the keyset can seal a file"))
}

/// The line printed before any word is asked for or shown.
const NOT_A_WALLET: &str = "These words are not a cryptocurrency wallet seed. Never type them into a wallet, a website or an app, only into Dracoda.";

/// The longest line type-share reads.
const TYPE_LINE: usize = 1024;

/// sheet: the paper sheet for share x, public part only. Takes only --keyset and --x, never a share; the 27 boxes stay
/// empty for the hand-written words.
fn cmd_sheet(ctx: &mut Ctx, args: &[String], opener: LogOpener) -> Result<(), Fail> {
    ctx.event = "sheet";
    let f = parse_flags(args, &["--keyset", "--x"], &[], &["--no-log"])?;
    let ks_path = f.path("--keyset")?;
    let x = small("--x", f.req("--x")?)?;
    ctx.open_log(opener, f.has("--no-log"))?;
    let ks = read_keyset(&ks_path)?;
    ctx.note_keyset(&ks);
    ctx.policy_warn(&ks);
    if x > ks.n {
        return Err(Fail::refused(format!("--x: this keyset has shares 1 to {}", ks.n)));
    }
    ctx.xs = vec![x];
    for l in paper_sheet(&ks, x).lines() {
        ctx.say(l);
    }
    Ok(())
}

/// The text of the paper sheet: ASCII only (labels are printable ASCII by the keyset rules).
fn paper_sheet(ks: &Keyset, x: u8) -> String {
    let label = &ks.labels[usize::from(x) - 1];
    let prev = ks.prev.map_or_else(|| "none".to_string(), |p| hex(&p));
    let fp = hex(&ks.fp);
    let fp_groups: Vec<&str> = (0..8).map(|i| &fp[4 * i..4 * i + 4]).collect();
    let mut pol = String::new();
    let mut pol_lines = String::new();
    for (name, value) in &ks.policy {
        pol_lines.push_str(&format!(" {name}={value}"));
        pol += &format!(" --policy {name}={value}");
    }
    let mut s = String::new();
    s.push_str(&format!("DRACODA SHARE {x} of {} - NOT A WALLET SEED\n", ks.n));
    s.push_str(&format!("{NOT_A_WALLET}\n\n"));
    s.push_str(&format!("Label:        {}\n", if label.is_empty() { "-" } else { label }));
    s.push_str(&format!("Keyset id:    {}\n", hex(&ks.keyset_id)));
    s.push_str(&format!("Fingerprint:  {}\n", fp_groups.join(" ")));
    s.push_str("Write the fingerprint and k by hand too:\n");
    s.push_str("              ____ ____ ____ ____ ____ ____ ____ ____    k = ____\n");
    s.push_str(&format!("Any k = {} of n = {} shares rebuild the key; fewer reveal nothing about it.\n", ks.k, ks.n));
    s.push_str(&format!("Epoch {}, prev {prev}, kem {}, policy{}\n\n", ks.epoch, ks.kem.name(), if pol_lines.is_empty() { " none" } else { &pol_lines }));
    s.push_str("Share words (from the BIP-39 English list), written by hand in 3 groups of 9; the 9th word of each group is\nits check word:\n");
    for g in 0..3 {
        s.push_str(&format!("Group {}\n", g + 1));
        for row in 0..3 {
            let cells: Vec<String> = (0..3).map(|c| format!("{:>2} [________________]", 9 * g + 3 * row + c + 1)).collect();
            s.push_str(&format!("  {}\n", cells.join("  ")));
        }
    }
    s.push('\n');
    s.push_str(&format!("Typing it back: dracoda type-share --keyset <keyset> --x {x} --out <new share file>\n"));
    s.push_str(&format!("  without the keyset: --sealed <a sealed file> --k {} instead of --keyset\n", ks.k));
    s.push_str(&format!(
        "Lost keyset: dracoda rebuild-keyset --k {} --n {} --epoch {} --prev {prev} --kem {}{pol} --expect-fp <fingerprint> --share <file> ... --keyset <new path>\n\n",
        ks.k, ks.n, ks.epoch, ks.kem.name()
    ));
    s.push_str("Sealed files (rotate finish prints each file's SHA-256):\n");
    for _ in 0..3 {
        s.push_str("  file ______________________  sha256 ________________________________________________________________\n");
    }
    s.push_str("Recovery page sha256 (reserved): ________________________________________________________________\n");
    s
}

/// How one typed line ended.
#[derive(Debug, PartialEq, Eq)]
enum LineEnd {
    /// A line feed.
    Newline,
    /// The end of input right after some bytes (Ctrl-D after the last word without Enter): the caller stops here,
    /// because at a terminal the end of input does not stick and another read would wait.
    Eof,
    /// The end of input with nothing read.
    Empty,
}

/// One line of typed input, byte by byte from `r` (no read-ahead and no library buffer), into `line`, which the
/// caller wipes. A line over TYPE_LINE bytes is refused.
fn read_typed_line<R: Read>(r: &mut R, line: &mut Zeroizing<Vec<u8>>) -> Result<LineEnd, Fail> {
    let mut b = Zeroizing::new([0u8; 1]);
    loop {
        match r.read(&mut b[..]) {
            Ok(0) => return Ok(if line.is_empty() { LineEnd::Empty } else { LineEnd::Eof }),
            Ok(_) if b[0] == b'\n' => return Ok(LineEnd::Newline),
            Ok(_) if line.len() == TYPE_LINE => return Err(Fail::refused("a line of input is longer than 1 KiB. Nothing was written")),
            Ok(_) => line.push(b[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Fail::io(format!("reading standard input failed: {e}. Nothing was written"))),
        }
    }
}

/// Read the typed words into `tokens` until the end of input. After each group of 9 it says whether that group's
/// check word matches; the words themselves are shown only with --show-words, written to this session's own
/// terminal (`show_to`) from a wiped buffer, never through the library's buffered standard output. A refusal here
/// (exit 2) leaves the rest of the input unread: the caller drains it.
fn read_words<R: Read>(ctx: &mut Ctx<'_>, stdin: &mut R, keyset_id: &[u8; 16], show_to: Option<&fs::File>, tokens: &mut Vec<Zeroizing<String>>) -> Result<(), Fail> {
    let mut line = Zeroizing::new(Vec::with_capacity(TYPE_LINE));
    loop {
        zeroize::Zeroize::zeroize(&mut *line);
        let end = read_typed_line(stdin, &mut line)?;
        if end == LineEnd::Empty {
            return Ok(());
        }
        for t in line.split(u8::is_ascii_whitespace).filter(|t| !t.is_empty()) {
            if tokens.len() == words::WORDS {
                return Err(Fail::refused("more than 27 words, but a share has 27"));
            }
            tokens.push(Zeroizing::new(std::str::from_utf8(t).ok().filter(|s| s.is_ascii()).unwrap_or("").to_string()));
            if tokens.len() % 9 == 0 {
                let g = tokens.len() / 9;
                let refs: Vec<&str> = tokens.iter().map(|t| t.as_str()).collect();
                let matched = words::group_matches(keyset_id, &refs, g as u8).map_err(|e| Fail::refused(e.to_string()))?;
                if let Some(to) = show_to {
                    let mut line = Zeroizing::new(String::with_capacity(SCREEN_CAP));
                    line.push_str(&format!("group {g}:"));
                    for t in &refs[refs.len() - 9..] {
                        line.push(' ');
                        line.push_str(words::canonical(t).unwrap_or("?"));
                    }
                    line.push_str(" (compare with the paper)\n");
                    let _ = ctx.out.flush();
                    stdio::to_terminal(to, line.as_bytes())?;
                }
                if matched {
                    ctx.say(&format!("group {g}: check word matches"));
                } else {
                    ctx.say_warn(&format!("group {g}: check word does not match (a word in this group, or word 1, is wrong)"));
                }
            }
        }
        if end == LineEnd::Eof {
            return Ok(());
        }
    }
}

/// After a refusal or a read failure mid-entry: read and discard the rest of the input to its end. false when a
/// read failed before the end (what is left may reach the shell).
fn drain(mut r: &fs::File) -> bool {
    let mut b = Zeroizing::new([0u8; 256]);
    loop {
        match r.read(&mut b[..]) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return false,
        }
    }
}

/// type-share: the message when the words fail all three group checks. Without a typed x that matched, word 1 (which holds
/// x, and x enters every check) is named first; with one, word 1 is known to be right.
fn other_paper(keyset_id: &[u8; 16], epoch: Option<u32>, typed_x_matched: bool) -> String {
    let whose = match epoch {
        Some(e) => format!("keyset {} epoch {e}", hex(keyset_id)),
        None => format!("keyset {}", hex(keyset_id)),
    };
    if typed_x_matched {
        format!("these words are not for {whose}. This is another paper, or a word is wrong in every group. Nothing was written")
    } else {
        format!("these words are not for {whose}. Word 1 is wrong (it holds x, which every check covers), this is another paper, or a word is wrong in every group. Nothing was written")
    }
}

/// type-share: a paper share typed back into a share file. The words come only from standard input, never argv or the
/// environment; keyset_id, fp and k come from --keyset, --sealed (with --k from the paper) or another share file
/// of the same keyset, never typed. Errors name the group and the place, never a word.
fn cmd_type_share(ctx: &mut Ctx, args: &[String], opener: LogOpener, streams: &Streams) -> Result<(), Fail> {
    ctx.event = "type-share";
    let f = parse_flags(args, &["--keyset", "--sealed", "--other-share", "--k", "--x", "--out"], &[], &["--overwrite", "--no-log", "--show-words"]).map_err(|e| {
        if e.msg.starts_with("unexpected argument") {
            Fail::refused("type-share takes the words only from standard input. The extra argument is not shown, but words typed on the command line may now be in your shell history")
        } else {
            e
        }
    })?;
    let show_to = if f.has("--show-words") { Some(streams.stdout_for_words()?) } else { None };
    let given: Vec<&str> = ["--keyset", "--sealed", "--other-share"].into_iter().filter(|s| f.one(s).is_some()).collect();
    let [source] = given[..] else {
        return Err(Fail::refused("give exactly one of --keyset PATH, --sealed FILE or --other-share FILE (the keyset id and fingerprint are never typed in)"));
    };
    let src = f.path(source)?;
    let out_path = f.path("--out")?;
    let typed_x = f.one("--x").map(|v| small("--x", v)).transpose()?;
    let typed_k = f.one("--k").map(|v| small("--k", v)).transpose()?;
    if typed_k == Some(1) {
        return Err(Fail::refused("--k: a number from 2 to 255"));
    }
    let stdin = streams.stdin_for_words()?;
    fsio::check_output("--out", &out_path, f.has("--overwrite"), &[&src])?;
    if let (Some(sid), Ok(m)) = (streams.stdin.id, fs::metadata(&out_path)) {
        if (m.dev(), m.ino()) == sid {
            return Err(Fail::refused("--out: standard input is the same file as --out"));
        }
    }
    ctx.open_log(opener, f.has("--no-log"))?;
    let (keyset_id, fp, k, epoch, ks) = match source {
        "--keyset" => {
            let ks = read_keyset(&src)?;
            ctx.note_keyset(&ks);
            ctx.policy_warn(&ks);
            (ks.keyset_id, ks.fp, ks.k, Some(ks.epoch), Some(ks))
        }
        "--sealed" => {
            let (mut fh, _) = fsio::open_input("--sealed", &src)?;
            let mut hb = vec![0u8; HEADER_LEN];
            let n = read_up_to(&mut fh, &mut hb)?;
            let h = seal::parse_header(&hb[..n]).map_err(seal_fail)?;
            let k = typed_k.ok_or_else(|| Fail::refused("--sealed needs --k K from the paper, because a sealed file does not hold k"))?;
            ctx.keyset_id = Some(h.keyset_id);
            (h.keyset_id, h.fp, k, Some(h.epoch), None)
        }
        _ => {
            let b = fsio::read_capped("--other-share", &src, share::MAX_FILE as u64)?;
            let s = share::parse_file(&b).map_err(|e| Fail::refused(format!("--other-share {}: {e}", src.display())))?;
            ctx.keyset_id = Some(s.keyset_id);
            (s.keyset_id, s.fp, s.k, None, None)
        }
    };
    if typed_k.is_some_and(|t| t != k) {
        return Err(Fail::refused(format!("--k differs from the k of {source} ({k}). Check the paper")));
    }
    ctx.say(NOT_A_WALLET);
    ctx.say(&format!("Type the 27 words from the share paper for keyset {}, group by group. Spaces or line breaks between the words are fine, and the first 4 letters of a word are enough.", hex(&keyset_id)));
    ctx.say("The words show on the screen as you type, so make sure nobody else can see your screen.");
    ctx.say("Type the words now and press Ctrl-D after the 27th word:");
    if streams.stdin.kind == stdio::StreamKind::File {
        ctx.err_line(Class::Note, "dracoda: note: standard input is a file, so its words stay on the disk. Deleting the file does not wipe them");
    }
    let mut tokens: Vec<Zeroizing<String>> = Vec::with_capacity(words::WORDS);
    let mut reader: &fs::File = stdin;
    if let Err(fail) = read_words(ctx, &mut reader, &keyset_id, show_to, &mut tokens) {
        if fail.code == 2 || streams.stdin.terminal {
            ctx.err_line(Class::Refused(fail.code), &format!("dracoda: {}. Nothing will be written. Press Ctrl-D to end the input", fail.msg));
            if !drain(stdin) {
                ctx.err_line(Class::Warn, "dracoda: warning: the rest of the input could not be read. Words you type after this may reach the shell");
            }
        }
        if fail.code != 2 {
            return Err(fail);
        }
        return Err(Fail::refused("type-share stopped. Nothing was written"));
    }
    if tokens.len() < words::WORDS {
        return Err(Fail::refused(format!("the input ended after {} of 27 words. Nothing was written", tokens.len())));
    }
    let refs: Vec<&str> = tokens.iter().map(|t| t.as_str()).collect();
    let (x, data) = match words::decode(&keyset_id, &refs, typed_x) {
        Ok(v) => v,
        Err(words::WordsError::Check(gs)) if gs.len() == 3 => return Err(Fail::refused(other_paper(&keyset_id, epoch, typed_x.is_some()))),
        Err(e) => return Err(Fail::refused(format!("{e}. Nothing was written"))),
    };
    drop(refs);
    drop(tokens);
    ctx.xs = vec![x];
    match &ks {
        Some(ks) => {
            if x > ks.n {
                return Err(combine_fail(CombineError::ShareX(x)));
            }
            if !ct_eq(&keyset::commit(&ks.keyset_id, x, &data), &ks.commits[usize::from(x) - 1]) {
                return Err(Fail::auth(format!("share x={x} does not match its commitment in the keyset, so a word is wrong (each group's check word lets about 1 slip in 2,048 through). Nothing was written")));
            }
            ctx.say(&format!("share x={x} matches its commitment in the keyset"));
        }
        None => {
            ctx.say_note("note: without the keyset, the commitment cannot be checked. A slip that passes a group's check");
            ctx.say("    (about 1 in 2,048) only shows up when the share is used.");
        }
    }
    let sl = ShareLine { keyset_id, fp, k, x, data };
    let mut text = Zeroizing::new(String::with_capacity(share::MAX_FILE));
    text.push_str("# Dracoda share (dracoda1), typed from paper with type-share.\n");
    text.push_str("# plain share; delete after use; removal is not erasure\n");
    text.push_str(&share::format(&sl));
    text.push('\n');
    write_out(&out_path, text.as_bytes(), f.has("--overwrite"))?;
    ctx.say(&format!("share x={x} written to {}. It is a plain share, so delete it after use (deleting does not wipe it from the disk)", out_path.display()));
    ctx.note_mode(&out_path);
    Ok(())
}

/// The room every buffer that holds words is given up front: more than one screen of 9 words needs, so
/// the buffer never moves and leaves no unwiped copy.
const SCREEN_CAP: usize = 1024;

/// After each group and at the end: screen, then scrollback, then the cursor home. The order matters: some
/// terminals push the screen into the scrollback on ESC[2J (probed on Windows Terminal with WSL).
const CLEAR: &[u8] = b"\x1b[2J\x1b[3J\x1b[H";
/// Into and out of the terminal's alternate screen, which keeps the words out of the main scrollback.
const ALT_ON: &[u8] = b"\x1b[?1049h\x1b[H";
const ALT_OFF: &[u8] = b"\x1b[?1049l";

/// The last line of a run that showed all 27 words. The terminal is asked, never claimed, to have cleared.
const SHOW_END: &str = "All 27 words shown. The terminal was asked to clear the screen and scrollback: scroll up to check that no word is left; close this window when you are done.\n";








/// The words' screen: the alternate screen while it is open. Dropped while open (an error, the end of input
/// or a panic), it asks the terminal to clear and leaves the alternate screen; Drop never panics.
struct WordScreen<'a> {
    out: &'a fs::File,
    open: bool,
}

impl<'a> WordScreen<'a> {
    fn enter(out: &'a fs::File) -> Result<WordScreen<'a>, Fail> {
        stdio::to_terminal(out, ALT_ON)?;
        Ok(WordScreen { out, open: true })
    }

    /// The normal end: clear, then leave the alternate screen. The guard stays armed until both writes worked, so
    /// a failed write here is tried once more by Drop.
    fn close(&mut self) -> Result<(), Fail> {




        stdio::to_terminal(self.out, CLEAR)?;
        stdio::to_terminal(self.out, ALT_OFF)?;
        self.open = false;
        Ok(())
    }
}

impl Drop for WordScreen<'_> {
    fn drop(&mut self) {
        if self.open {
            self.open = false;
            let mut o = self.out;
            let _ = o.write_all(CLEAR);
            let _ = o.write_all(ALT_OFF);
        }
    }
}

/// How a typed answer ended.
enum Typed {
    Line,
    End,
}

/// One answer from the terminal, byte by byte (no read-ahead, no library buffer), into `line`. A line feed or a
/// carriage return ends it; Ctrl-D as a byte (0x04, a terminal left in raw mode) or the end of input is End. A line
/// over 1 KiB is refused.
fn read_answer(mut r: &fs::File, line: &mut Zeroizing<Vec<u8>>) -> Result<Typed, Fail> {
    let mut b = [0u8; 1];
    loop {
        match r.read(&mut b) {
            Ok(0) => return Ok(Typed::End),
            Ok(_) if b[0] == 0x04 => return Ok(Typed::End),
            Ok(_) if b[0] == b'\n' || b[0] == b'\r' => return Ok(Typed::Line),
            Ok(_) if line.len() == TYPE_LINE => return Err(Fail::refused("a typed line is longer than 1 KiB; show-words stopped; the terminal was asked to clear the screen and scrollback: scroll up to check, then close this window")),
            Ok(_) => line.push(b[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(Fail::io(format!("reading the terminal failed: {e}; the terminal was asked to clear the screen and scrollback: scroll up to check, then close this window"))),
        }
    }
}

/// The refusal when the input ends before the last group is confirmed (exit 2).
fn show_stopped(g: u8) -> Fail {
    let when = if g == 0 { "before any word was shown".to_string() } else { format!("before group {g} was confirmed") };
    Fail::refused(format!("show-words stopped {when}; the terminal was asked to clear the screen and scrollback: scroll up to check that no word is left, then close this window"))
}

/// The intro screen: public part only, no word.
fn show_intro(ks: &Keyset, x: u8, paper_checked: bool) -> String {
    let label = &ks.labels[usize::from(x) - 1];
    let anchor = if paper_checked { "it matches --expect-fp" } else { "compare it with your sheet" };
    let mut t = String::new();
    t.push_str(&format!("DRACODA SHARE {x} of {} - NOT A WALLET SEED\n", ks.n));
    t.push_str(&format!("{NOT_A_WALLET}\n\n"));
    t.push_str(&format!("Keyset id:    {}\n", hex(&ks.keyset_id)));
    t.push_str(&format!("Fingerprint:  {} ({anchor})\n", grouped(&ks.fp)));
    t.push_str(&format!("k = {}, n = {}, share x = {x}, label: {}\n\n", ks.k, ks.n, if label.is_empty() { "-".into() } else { terminal_safe(label) }));
    t.push_str("Run dracoda sheet first, then write each word by hand into its numbered box.\n");
    t.push_str("Do not select, copy or photograph the words.\n");
    t.push_str("If this is a remote session or a terminal that records itself, press Ctrl-D now.\n");
    t.push_str("Ctrl-D stops and asks the terminal to clear; Ctrl-C, Ctrl-Z, Ctrl-\\ or a kill stop at once and leave the words on the screen: then close this window.\n\n");
    t.push_str("Press Enter to show group 1 (Ctrl-D stops).\n");
    t
}

/// The screen of group g (1..3) in the sheet's box order, in a buffer sized up front and wiped on drop. Box 9g is
/// the group's check word. No format! on a word.
fn group_screen(idx: &[u16], g: u8, x: u8, n: u8) -> Result<Zeroizing<String>, Fail> {
    let mut t = Zeroizing::new(String::with_capacity(SCREEN_CAP));
    let first = 9 * usize::from(g - 1);
    t.push_str(&format!("DRACODA SHARE {x} of {n} - NOT A WALLET SEED\nGroup {g} of 3: boxes {} to {}; box {} is the group's check word\n\n", first + 1, first + 9, first + 9));
    for row in 0..3 {
        t.push(' ');
        for c in 0..3 {
            let i = first + 3 * row + c;
            let w = idx.get(i).map(|&v| words::word(v)).unwrap_or("");
            if w.is_empty() {
                return Err(Fail::io("internal check failed (a word index is out of range); no further word was shown"));
            }
            t.push_str(&format!(" {:>2} ", i + 1));
            t.push_str(w);
            for _ in w.len()..10 {
                t.push(' ');
            }
        }
        t.push('\n');
    }
    t.push('\n');
    Ok(t)
}

/// show-words: a share's 27 words, shown on this session's own terminal one group at a time, for copying onto the paper.
/// The terminal rule is checked before any file is read or the log is opened; the share must pass verify-share's
/// checks and the word encoder its own check before any word is shown. Every word goes through the dup'd stdout
/// handle from a wiped buffer; nothing of a word reaches standard error, the log or a message.
fn cmd_show_words(ctx: &mut Ctx, args: &[String], opener: LogOpener, streams: &Streams) -> Result<(), Fail> {
    ctx.event = "show-words";
    let f = parse_flags(args, &["--keyset", "--share", "--expect-fp"], &[], &["--no-log"]).map_err(|e| {
        if e.msg.starts_with("unexpected argument") {
            Fail::refused("show-words takes no extra argument (the one given is not shown)")
        } else {
            e
        }
    })?;
    let (tin, tout) = streams.terminal_for_words()?;
    let ks_path = f.path("--keyset")?;
    let sh_path = f.path("--share")?;
    ctx.open_log(opener, f.has("--no-log"))?;
    let ks = read_keyset(&ks_path)?;
    ctx.note_keyset(&ks);
    refuse_unknown_policy(&ks, "the keyset")?;
    expect_fp(&ks, &f)?;
    let s = read_share(&sh_path)?;
    share_vs_keyset(&ks, &s)?;
    let x = s.x;
    ctx.xs = vec![x];
    let check = words::self_check();


    check.map_err(|why| Fail::io(format!("internal check failed ({why}); no word was shown")))?;
    let idx = words::encode(&ks.keyset_id, x, &s.data).map_err(|e| Fail::refused(e.to_string()))?;
    drop(s);
    let intro = show_intro(&ks, x, f.one("--expect-fp").is_some());
    let mut screen = WordScreen::enter(tout)?;
    show_words_screen(&mut screen, tin, tout, &intro, &idx, x, ks.n).map_err(|e| {
        if e.code == 3 && !e.msg.contains("close this window") {
            Fail::io(format!("{}; the clear may not have reached the terminal: scroll up to check, then close this window", e.msg))
        } else {
            e
        }
    })
}

/// The words' screen of show-words after it was entered: the intro, the three groups with their prompts, the end.
fn show_words_screen(screen: &mut WordScreen<'_>, tin: &fs::File, tout: &fs::File, intro: &str, idx: &[u16], x: u8, n: u8) -> Result<(), Fail> {
    stdio::to_terminal(tout, intro.as_bytes())?;
    let mut line = Zeroizing::new(Vec::with_capacity(TYPE_LINE));
    if let Typed::End = read_answer(tin, &mut line)? {
        return Err(show_stopped(0));
    }
    for g in 1..=3u8 {
        stdio::to_terminal(tout, CLEAR)?;
        let text = group_screen(idx, g, x, n)?;
        stdio::to_terminal(tout, text.as_bytes())?;
        drop(text);






        loop {
            zeroize::Zeroize::zeroize(&mut *line);
            stdio::to_terminal(tout, format!("Type {g} and press Enter when group {g} is copied (Ctrl-D stops): ").as_bytes())?;
            match read_answer(tin, &mut line)? {
                Typed::End => return Err(show_stopped(g)),
                Typed::Line if line.trim_ascii() == [b'0' + g] => break,
                Typed::Line => stdio::to_terminal(tout, format!("That was not {g}. ").as_bytes())?,
            }
        }
    }
    screen.close()?;
    stdio::to_terminal(tout, SHOW_END.as_bytes())?;
    Ok(())
}

fn cmd_rebuild(ctx: &mut Ctx, args: &[String], opener: LogOpener) -> Result<(), Fail> {
    ctx.event = "rebuild-keyset";
    let f = parse_flags(args, &["--k", "--n", "--epoch", "--prev", "--kem", "--expect-fp", "--check-sealed", "--keyset"], &["--share", "--policy"], &["--overwrite", "--no-log"])?;
    let k = small("--k", f.req("--k")?)?;
    let n = small("--n", f.req("--n")?)?;
    let epoch = decimal(f.req("--epoch")?, 10, u64::from(keyset::MAX_EPOCH)).ok_or_else(|| Fail::refused("--epoch: a number from 1 to 2147483647 without a leading zero"))? as u32;
    let prev = match f.req("--prev")? {
        "none" => None,
        p => Some(unhex::<16>(p).ok_or_else(|| Fail::refused("--prev: none, or 32 lowercase hex characters"))?),
    };
    let kem = match f.one("--kem") {
        None => Kem::XwingD11,
        Some(v) => Kem::from_name(v).ok_or_else(|| Fail::refused(format!("--kem: unknown KEM {v:?}; this version knows {}", Kem::ALL.map(Kem::name).join(", "))))?,
    };
    let policy = policy_args(&f)?;
    let want = fp_arg("--expect-fp", f.req("--expect-fp")?)?;
    let out_path = f.path("--keyset")?;
    let check = f.opt_path("--check-sealed")?;
    let shares_in = share_paths(&f)?;
    let mut inputs: Vec<&Path> = shares_in.iter().map(PathBuf::as_path).collect();
    if let Some(c) = &check {
        inputs.push(c);
    }
    fsio::check_output("--keyset", &out_path, f.has("--overwrite"), &inputs)?;
    let _folder_lock = if f.has("--overwrite") && fs::symlink_metadata(&out_path).is_ok() {
        Some(fsio::lock_keyset_folder(&out_path)?)
    } else {
        None
    };
    ctx.open_log(opener, f.has("--no-log"))?;
    let pre = match &check {
        Some(c) => {
            let h = sealed_header(c)?;
            if h.fp != want || h.epoch != epoch || h.kem != kem {
                return Err(Fail::refused(format!(
                    "the file's header does not match this keyset: --check-sealed {} was sealed for fingerprint {} epoch {} (kem id {}), but you typed fingerprint {} epoch {epoch} kem {}",
                    c.display(), hex(&h.fp), h.epoch, h.kem.id(), hex(&want), kem.name()
                )));
            }
            Some(h)
        }
        None => None,
    };
    let shares = read_shares(&f)?;
    ctx.xs = shares.iter().map(|s| s.x).collect();
    let (ks, kek) = combine::rebuild(k, n, epoch, prev, kem, &policy, &want, &shares).map_err(combine_fail)?;
    ctx.note_keyset(&ks);
    ctx.policy_warn(&ks);
    if let (Some(c), Some(h)) = (check, &pre) {
        check_sealed(h, &ks, &kek)?;
        ctx.line(Class::Fact, &[Part::path(&c), Part::text(" opens under the rebuilt key")]);
    }
    write_out(&out_path, ks.serialize().as_bytes(), f.has("--overwrite"))?;
    ctx.line(Class::Fact, &[Part::text("keyset rebuilt to "), Part::path(&out_path), Part::text(" (fingerprint "), Part::hex(&ks.fp), Part::text("). Its labels are empty")]);
    ctx.note_mode(&out_path);
    Ok(())
}

/// `--policy NAME=VALUE`, repeatable, into canonical order (sorted by name); a bad form or a repeated name is
/// refused.
fn policy_args(f: &Flags) -> Result<Vec<(String, String)>, Fail> {
    let mut p: Vec<(String, String)> = Vec::new();
    for a in f.many("--policy") {
        let (name, value) = a.split_once('=').ok_or_else(|| Fail::refused("--policy: NAME=VALUE"))?;
        if !keyset::policy_name_ok(name) || !keyset::policy_value_ok(value) {
            return Err(Fail::refused("--policy: NAME is [a-z][a-z0-9-]{0,31}, VALUE is [a-z0-9-]{1,32}"));
        }
        p.push((name.to_string(), value.to_string()));
    }
    p.sort();
    if !keyset::policy_ok(&p) {
        return Err(Fail::refused(format!("--policy: at most {} entries, each name once", keyset::MAX_POLICY)));
    }
    Ok(p)
}

fn cmd_rotate(ctx: &mut Ctx, args: &[String], input: &mut dyn BufRead, opener: LogOpener) -> Result<(), Fail> {
    match args.first().map(String::as_str) {
        Some("begin") => rotate_begin(ctx, &args[1..], input, opener),
        Some("finish") => rotate_finish(ctx, &args[1..], opener),
        _ => {
            ctx.event = "rotate";
            Err(Fail::refused("use dracoda rotate begin ... or dracoda rotate finish ... (see dracoda --help)"))
        }
    }
}

fn new_share_paths(f: &Flags, n: u8) -> Result<Vec<PathBuf>, Fail> {
    let mut paths: Vec<Option<PathBuf>> = vec![None; usize::from(n)];
    for s in f.many("--new-share") {
        let (x, p) = s.split_once('=').ok_or_else(|| Fail::refused("--new-share: x=PATH"))?;
        let x = small("--new-share", x)?;
        if x > n {
            return Err(Fail::refused(format!("--new-share: x={x} is above n={n}")));
        }
        if paths[usize::from(x) - 1].replace(fsio::path_arg("--new-share", p)?).is_some() {
            return Err(Fail::refused(format!("--new-share: x={x} given twice")));
        }
    }
    if let Some(i) = paths.iter().position(Option::is_none) {
        return Err(Fail::refused(format!("--new-share: x={} is missing (every x from 1 to n needs one)", i + 1)));
    }
    Ok(paths.into_iter().map(|p| p.expect("checked")).collect())
}

fn rotate_begin(ctx: &mut Ctx, args: &[String], input: &mut dyn BufRead, opener: LogOpener) -> Result<(), Fail> {
    ctx.event = "rotate-begin";
    let f = parse_flags(args, &["--keyset", "--expect-fp", "--k", "--n"], &["--share", "--new-share", "--label"], &["--no-log"])?;
    let path = f.path("--keyset")?;
    let want = fp_arg("--expect-fp", f.req("--expect-fp")?)?;
    let _folder_lock = fsio::lock_keyset_folder(&path)?;
    let (old, old_bytes) = rotate::read_keyset_nolink("--keyset", &path)?;
    if want != old.fp {
        if rotate::previous_fp(&path, &old) == Some(want) {
            return Err(Fail::refused("--expect-fp is the previous keyset's fingerprint, so the swap already happened. Run dracoda rotate finish"));
        }
        return Err(combine_fail(CombineError::ExpectFp));
    }
    refuse_unknown_policy(&old, "--keyset")?;
    rotate::check_old_slot(&rotate::old_path(&path, old.epoch), &old_bytes)?;
    if old.epoch >= keyset::MAX_EPOCH {
        return Err(Fail::refused("the epoch is at its limit, so this keyset cannot be rotated again"));
    }
    let k = f.one("--k").map(|v| small("--k", v)).transpose()?.unwrap_or(old.k);
    let n = f.one("--n").map(|v| small("--n", v)).transpose()?.unwrap_or(old.n);
    if k < 2 || n < k {
        return Err(Fail::refused("--k and --n: 2 <= k <= n <= 255"));
    }
    let paths = new_share_paths(&f, n)?;
    let mut labels = vec![String::new(); usize::from(n)];
    for l in f.many("--label") {
        let (x, t) = l.split_once('=').ok_or_else(|| Fail::refused("--label: x=TEXT"))?;
        let x = small("--label", x)?;
        if x > n || !labels[usize::from(x) - 1].is_empty() || t.is_empty() || !keyset::label_ok(t) {
            return Err(Fail::refused(format!("--label x={x}: 1 to 64 printable ASCII characters, no space at either end, once per x")));
        }
        labels[usize::from(x) - 1] = t.to_string();
    }
    ctx.open_log(opener, f.has("--no-log"))?;
    ctx.note_keyset(&old);
    ctx.step(ui::STEP_BEGIN_1);
    let old_shares = read_shares(&f)?;
    let old_paths: Vec<PathBuf> = f.many("--share").iter().map(|p| fsio::path_arg("--share", p)).collect::<Result<_, _>>()?;
    combine::combine(&old, &old_shares, None).map_err(combine_fail)?;
    ctx.say_warn("warning: stop every program that seals files until rotate finish is done");
    if old.epoch >= 2 && fs::symlink_metadata(rotate::old_path(&path, old.epoch - 1)).is_ok() {
        ctx.say_warn("warning: files the last dracoda rotate finish did not move can no longer be moved after this begin");
        ctx.emit(Class::WarnMore, "    If any are left, end the input now (Ctrl-D) and run rotate finish first.");
    }
    if k < old.k {
        ctx.say_warn(&format!("the threshold drops from {} to {k}. Type yes and press Enter to go on", old.k));
        let mut ans = String::new();
        input.read_line(&mut ans).map_err(|e| Fail::io(format!("standard input: {e}")))?;
        if ans.trim_end_matches(['\r', '\n']) != "yes" {
            return Err(Fail::refused("the lower threshold was not confirmed, so no share or keyset was written"));
        }
    }
    confirm_k_equals_n(ctx, input, k, n)?;
    ctx.step(ui::STEP_BEGIN_2);
    let made = combine::make(k, n, labels, old.epoch + 1, Some(old.keyset_id)).map_err(combine_fail)?;
    ctx.card("new fingerprint ", &made.keyset.fp);
    let keyset_dir = fsio::file_id(&fsio::parent_dir(&path));
    let mut written = Vec::new();
    ctx.step(ui::STEP_BEGIN_3);
    if let Err(e) = write_shares(ctx, &made, &paths, keyset_dir, input, &mut written) {
        return Err(rollback(&written, e));
    }
    ctx.step(ui::STEP_BEGIN_4);
    if let Err(sf) = rotate::swap(&path, &old_bytes, old.epoch, made.keyset.serialize().as_bytes()) {
        if sf.renamed {
            ctx.note_keyset(&made.keyset);
            return Err(Fail { code: sf.fail.code, msg: format!("{}. The new keyset IS in place and the new shares are in use, so keep them and run dracoda rotate finish", sf.fail.msg) });
        }
        return Err(rollback(&written, sf.fail));
    }
    ctx.note_keyset(&made.keyset);
    ctx.xs = (1..=n).collect();
    let archived = rotate::old_path(&path, old.epoch);
    ctx.line(Class::Fact, &[Part::text("new keyset in place at "), Part::path(&path), Part::text(". The old one is archived at "), Part::path(&archived)]);
    ctx.note_mode(&path);
    ctx.say("the new shares and the new keyset are in use from now on: never delete them");
    ctx.summary(vec![
        ("keyset", vec![Part::path(&path), Part::text(" (new, epoch "), Part::count(u64::from(made.keyset.epoch)), Part::text(")")]),
        ("archived", vec![Part::path(&archived), Part::text(" (old, epoch "), Part::count(u64::from(old.epoch)), Part::text(")")]),
        ("threshold", vec![Part::text("any "), Part::count(u64::from(k)), Part::text(" of "), Part::count(u64::from(n)), Part::text(" new shares rebuild the key")]),
        ("new shares", vec![Part::text("all "), Part::count(u64::from(n)), Part::text(" written and read back (from the system's cache)")]),
        ("fingerprint", vec![Part::grouped(&made.keyset.fp), Part::text(" (new)")]),
    ]);
    ctx.lines(rotate_next(&path, &paths, &old_paths, &old.fp, &made.keyset.fp, k));
    Ok(())
}

/// After rotate begin (the same block as init's): drill with the first k new shares, update the
/// sealers, then rotate finish, with this run's paths and both fingerprints filled in.
fn rotate_next(keyset: &Path, new_shares: &[PathBuf], old_shares: &[PathBuf], old_fp: &[u8], new_fp: &[u8], k: u8) -> Vec<(Class, String)> {
    let first = &new_shares[..usize::from(k).min(new_shares.len())];
    let mut fell = false;
    let ks = paste(keyset, "KEYSET", &mut fell);
    let (old_fp, new_fp) = (hex(old_fp), hex(new_fp));
    let new_list: String = first.iter().map(|p| format!(" --share {}", paste(p, "SHARE", &mut fell))).collect();
    let fin_new: String = first.iter().map(|p| format!(" --new-share {}", paste(p, "SHARE", &mut fell))).collect();
    let fin_old: String = old_shares.iter().map(|p| format!(" --share {}", paste(p, "SHARE", &mut fell))).collect();
    let mut v = vec![
        (Class::Heading, "next steps:".to_string()),
        (Class::Fact, format!("  1. disconnect and reconnect each new share's medium, then check that {k} new shares rebuild the key:")),
        (Class::Key, format!("       dracoda drill --keyset {ks}{new_list} --expect-fp {new_fp}")),
        (Class::Fact, "  2. update every sealer's --expect-fp to the new fingerprint".to_string()),
        (Class::Fact, "  3. move your sealed files to the new key (one --rewrap FILE for each sealed file):".to_string()),
        (Class::Key, format!("       dracoda rotate finish --keyset {ks} --expect-fp {old_fp}{fin_old} --new-expect-fp {new_fp}{fin_new} --rewrap FILE")),
    ];
    if std::iter::once(keyset).chain(first.iter().map(PathBuf::as_path)).chain(old_shares.iter().map(PathBuf::as_path)).any(Path::is_relative) {
        v.push((Class::Note, format!("note: {FROM_HERE}")));
    }
    if fell {
        v.push((Class::Note, "note: KEYSET or SHARE stands for a path that is not safe to show here, so type it in yourself".to_string()));
    }
    v
}

fn rotate_finish(ctx: &mut Ctx, args: &[String], opener: LogOpener) -> Result<(), Fail> {
    ctx.event = "rotate-finish";
    let f = parse_flags(args, &["--keyset", "--expect-fp", "--new-expect-fp"], &["--share", "--new-share", "--rewrap"], &["--no-log"])?;
    let path = f.path("--keyset")?;
    let want_old = fp_arg("--expect-fp", f.req("--expect-fp")?)?;
    let want_new = fp_arg("--new-expect-fp", f.req("--new-expect-fp")?)?;
    let _folder_lock = fsio::lock_keyset_folder(&path)?;
    let pair = rotate::load_pair(&path)?;
    if want_old != pair.old.fp {
        return Err(Fail::refused("--expect-fp is not the archived old keyset's fingerprint"));
    }
    if want_new != pair.new.fp {
        return Err(Fail::refused("--new-expect-fp does not match the keyset at --keyset. It is the wrong keyset, or someone swapped it"));
    }
    refuse_unknown_policy(&pair.old, "the archived old keyset")?;
    refuse_unknown_policy(&pair.new, "--keyset")?;
    let list = f.many("--rewrap");
    if list.is_empty() {
        return Err(Fail::refused("--rewrap is required (the sealed files to move to the new key)"));
    }
    let mut files: Vec<PathBuf> = Vec::new();
    let mut ids = Vec::new();
    for r in list {
        let p = fsio::path_arg("--rewrap", r)?;
        let id = rotate::plain_file_id(&p)?;
        if ids.contains(&id) {
            return Err(Fail::refused(format!("--rewrap: {} is the same file as an earlier entry", p.display())));
        }
        ids.push(id);
        files.push(p);
    }
    ctx.open_log(opener, f.has("--no-log"))?;
    ctx.note_keyset(&pair.new);
    for p in &files {
        rotate::header_names_pair(p, &pair.old, &pair.new).map_err(|e| Fail { code: e.code, msg: format!("{}. Nothing was re-wrapped", e.msg) })?;
    }
    ctx.step(ui::STEP_FINISH_1);
    let old_shares = read_shares(&f)?;
    let new_paths = f.many("--new-share");
    if new_paths.is_empty() {
        return Err(Fail::refused("--new-share is required (k shares of the new keyset, read from their media)"));
    }
    let new_shares: Vec<ShareLine> = new_paths.iter().map(|p| read_share(&fsio::path_arg("--new-share", p)?)).collect::<Result<_, _>>()?;
    ctx.xs = new_shares.iter().map(|s| s.x).collect();
    let old_kek = combine::combine(&pair.old, &old_shares, None).map_err(combine_fail)?;
    let new_kek = combine::combine(&pair.new, &new_shares, None).map_err(combine_fail)?;
    ctx.line(Class::Fact, &[Part::text("old shares  "), Part::count(old_shares.len() as u64), Part::text(" rebuild the archived keyset, and its fingerprint matches --expect-fp")]);
    ctx.line(Class::Fact, &[Part::text("new shares  "), Part::count(new_shares.len() as u64), Part::text(" rebuild the keyset in place, and its fingerprint matches --new-expect-fp")]);
    let old_seed = derive_seed(&old_kek, &pair.old.keyset_id);
    let new_seed = derive_seed(&new_kek, &pair.new.keyset_id);
    drop((old_kek, new_kek));
    let keys = rotate::Keys { old: &pair.old, old_seed: &old_seed, new: &pair.new, new_seed: &new_seed };
    if let Err(e) = fsio::flush_dir(&fsio::parent_dir(&path)) {
        return Err(Fail::io(format!("{}. The keyset swap may not survive a power cut yet, so nothing was re-wrapped. Check the medium, then run dracoda rotate finish again", e.msg)));
    }
    for p in &files {
        ctx.note_stray(&fsio::parent_dir(p));
    }
    ctx.step(ui::STEP_FINISH_2);
    let (mut moved, mut already, mut late) = (0usize, 0usize, None);
    let mut written: Vec<&PathBuf> = Vec::new();
    let on = ctx.motion() && files.len() > 1;
    ctx.bar.start(&mut *ctx.err, on, ui::BAR_REWRAP, Some(files.len() as u64));
    for (i, p) in files.iter().enumerate() {
        if i > 0 {
            ctx.bar.count(&mut *ctx.err, i as u64);
        }
        match rotate::rewrap_file(p, &keys) {
            Ok(rotate::Done::Rewrapped) => {
                moved += 1;
                written.push(p);
            }
            Ok(rotate::Done::AlreadyNew) => already += 1,
            Ok(rotate::Done::RewrappedUnflushed(m)) => {
                moved += 1;
                written.push(p);
                late.get_or_insert(m);
            }
            Ok(rotate::Done::AlreadyNewUnflushed(m)) => {
                already += 1;
                late.get_or_insert(m);
            }
            Err(e) => {
                let left = files.len() - i;
                return Err(Fail { code: e.code, msg: format!("{}. So far: re-wrapped {moved}, already new {already}, not processed {left}. Fix the cause and run dracoda rotate finish again", e.msg) });
            }
        }
    }
    ctx.bar.finish_at(&mut *ctx.err, files.len() as u64);
    ctx.line(Class::Fact, &[Part::text("re-wrapped "), Part::count(moved as u64), Part::text(", already new "), Part::count(already as u64), Part::text(", not processed 0")]);
    for p in written {
        ctx.note_mode(p);
    }
    if let Some(m) = late {
        return Err(Fail::io(format!("{m}. Every file is new, but a folder flush failed, so the change may not survive a power cut yet. Check the medium (for example in the system log), then run dracoda rotate finish again. A later exit 0 means its own flushes worked")));
    }
    ctx.say("rotation finished. Every listed file now opens only with the new shares. Older copies and backups still open with the old shares and the archived keyset");
    Ok(())
}

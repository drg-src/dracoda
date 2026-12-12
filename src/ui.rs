//! The terminal look: presentation only. Every line the command layer prints leaves through `emit` (one writer).
//!
//! Plain mode writes exactly the plain text, one line and a line feed. Styled mode exists only when the stream is a
//! terminal AND TERM is set and not "dumb" AND NO_COLOR is unset or empty AND no `--no-color` was given (main
//! decides, per stream). It adds 16-colour SGR codes around whole lines and around the parts of a line (a path, a
//! value dracoda computed, a count), a constant chip in front of a warning or a refusal, and decoration lines made
//! only of constants (the mark, step headers, blank spacing lines, the standing-warning block and the result chip),
//! and one screen clear before the logo screens and the ceremonies (`clear_screen`).
//! Two invariants: (a) plain mode is byte for byte the plain text; (b) in styled mode the Text segments of each
//! line, joined in order, are the plain line, and Decoration holds only constants; a Decoration after the first
//! Text segment is an SGR code that draws nothing (no dim, blink, reverse or conceal). Non-constant text reaches a
//! line only as `Safe`, which only `Safe::new` builds, through `terminal_safe`; the computed tones (Value, Count)
//! only from bytes and numbers dracoda made (`Part::hex`, `Part::grouped`, `Part::count`).

use std::borrow::Cow;
use std::ffi::OsStr;
use std::io::Write;

/// One stream's look.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Theme {
    pub color: bool,
}

impl Theme {
    pub const PLAIN: Theme = Theme { color: false };

    /// Styled only on a terminal with TERM set and not "dumb", NO_COLOR unset or empty, and no --no-color. Every
    /// other input gives plain mode.
    pub fn decide(is_terminal: bool, no_color: Option<&OsStr>, term: Option<&OsStr>, no_color_flag: bool) -> Theme {
        let no_color_set = no_color.is_some_and(|v| !v.is_empty());
        let term_ok = term.is_some_and(|t| !t.is_empty() && t != "dumb");
        Theme { color: is_terminal && term_ok && !no_color_set && !no_color_flag }
    }
}

/// The looks of standard output and standard error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Themes {
    pub out: Theme,
    pub err: Theme,
}

impl Themes {
    pub const PLAIN: Themes = Themes { out: Theme::PLAIN, err: Theme::PLAIN };
}

/// What a line is; each call names it (never guessed from the text).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// An ordinary statement or a finished step: no colour.
    Fact,
    /// Something to copy by hand or compare (fingerprints, log head): bold, no colour.
    Key,
    /// A warning: yellow, with a WARN chip.
    Warn,
    /// The next line of a warning (its reason, below the headline): yellow, no chip.
    WarnMore,
    /// A note: no colour, with a NOTE chip.
    Note,
    /// A refusal or failure line (exit 2, 3 or 4): bold bright red, with a chip named by the exit code.
    Refused(u8),
    /// A heading (the version line, a usage heading): bold bright cyan.
    Heading,
    /// A line of the fingerprint card: bold, with the card's left edge as its chip.
    Card,
    /// A line of the credit (0 first, 1 middle, 2 last): grey, with a red rounded bracket as its chip.
    Credit(u8),
}

/// Text that went through `terminal_safe`: control characters and bidirectional marks written as `\u{..}`.
pub struct Safe(String);

impl Safe {
    pub fn new(s: &str) -> Safe {
        Safe(terminal_safe(s).into_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A character a terminal would act on rather than show: C0 and C1 controls, DEL, and the Unicode bidirectional
/// marks and overrides that make text display in another order. File names reach every message, and a name may
/// come from a medium someone else prepared.
fn acts_on_terminal(c: char) -> bool {
    c.is_control() || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The text with every such character written as `\u{..}`, so one message is one plain line.
pub fn terminal_safe(s: &str) -> Cow<'_, str> {
    if !s.chars().any(acts_on_terminal) {
        return Cow::Borrowed(s);
    }
    let mut o = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        if acts_on_terminal(c) {
            o.push_str(&format!("\\u{{{:x}}}", u32::from(c)));
        } else {
            o.push(c);
        }
    }
    Cow::Owned(o)
}

/// One piece of a rendered line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seg<'a> {
    Text(&'a str),
    Deco(&'static str),
}

const RESET: &str = "\x1b[0m";

/// The colour of one part of a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// The line's own colour.
    Plain,
    /// A file or folder path: bright blue (the link colour), so where outside text starts and ends shows.
    Path,
    /// A value dracoda computed (fingerprint, keyset id, log head): bold bright cyan, the one accent.
    Value,
    /// A number dracoda counted (share x of n, bytes, files): bold.
    Count,
}

/// The SGR code of a tone: constants, none of them dim (2), blink (5), reverse (7) or conceal (8).
fn tone_sgr(t: Tone) -> &'static str {
    match t {
        Tone::Plain => "",
        Tone::Path => "\x1b[94m",
        Tone::Value => "\x1b[1;96m",
        Tone::Count => "\x1b[1m",
    }
}

/// One part of a line. Value and Count are built only from bytes and numbers (computed by dracoda, or a fixed-size
/// id parsed from a file and shown as hex), never from a label, a file name or other text, so outside text can never
/// wear the "computed" colour.
pub struct Part(Tone, Safe);

impl Part {
    pub fn text(s: &str) -> Part {
        Part(Tone::Plain, Safe::new(s))
    }

    pub fn path(p: &std::path::Path) -> Part {
        Part(Tone::Path, Safe::new(&p.to_string_lossy()))
    }

    /// Lowercase hex of computed bytes.
    pub fn hex(b: &[u8]) -> Part {
        Part(Tone::Value, Safe::new(&crate::prim::hex(b)))
    }

    /// Lowercase hex of computed bytes in groups of four, for copying by hand.
    pub fn grouped(b: &[u8]) -> Part {
        let h = crate::prim::hex(b);
        let g: Vec<&str> = h.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or_default()).collect();
        Part(Tone::Value, Safe::new(&g.join(" ")))
    }

    pub fn count(n: u64) -> Part {
        Part(Tone::Count, Safe::new(&n.to_string()))
    }

    pub fn tone(&self) -> Tone {
        self.0
    }

    pub fn as_str(&self) -> &str {
        self.1.as_str()
    }
}

/// A blank spacing line between steps (styled mode only, through `deco`).
pub const SPACER: &str = "";

/// The indent of the lines under a share prompt: a Text segment in front of the chip.
pub const INDENT: &str = "  ";

fn style(class: Class) -> (&'static str, &'static str) {
    match class {
        Class::Fact => ("", ""),
        Class::Key => ("", "\x1b[1m"),
        Class::Warn => ("\x1b[30;43m WARN \x1b[0m ", "\x1b[33m"),
        Class::WarnMore => ("", "\x1b[33m"),
        Class::Note => ("\x1b[30;47m NOTE \x1b[0m ", ""),
        Class::Refused(2) => ("\x1b[1;97;41m REFUSED \x1b[0m ", "\x1b[1;91m"),
        Class::Refused(4) => ("\x1b[1;97;41m AUTHENTICATION FAILED \x1b[0m ", "\x1b[1;91m"),
        Class::Refused(_) => ("\x1b[1;97;41m FAILED \x1b[0m ", "\x1b[1;91m"),
        Class::Heading => ("", "\x1b[1;96m"),
        Class::Card => ("\x1b[96m│\x1b[0m ", "\x1b[1m"),
        Class::Credit(0) => ("\x1b[91m╭\x1b[0m ", "\x1b[90m"),
        Class::Credit(1) => ("\x1b[91m├\x1b[0m ", "\x1b[90m"),
        Class::Credit(_) => ("\x1b[91m╰\x1b[0m ", "\x1b[90m"),
    }
}

/// The segments of one line of parts, without its line feed: the lead (an indent, Text) before the chip, then the
/// line colour, each part (a tone part between its code and RESET plus the line colour again), and RESET.
fn segments_of<'a>(theme: Theme, class: Class, lead: &'static str, parts: &[(Tone, &'a str)]) -> Vec<Seg<'a>> {
    let mut v = Vec::with_capacity(4 + 3 * parts.len());
    if !lead.is_empty() {
        v.push(Seg::Text(lead));
    }
    if !theme.color {
        v.extend(parts.iter().filter(|(_, t)| !t.is_empty()).map(|(_, t)| Seg::Text(t)));
        if v.is_empty() {
            v.push(Seg::Text(""));
        }
        return v;
    }
    let (chip, colour) = style(class);
    if !chip.is_empty() {
        v.push(Seg::Deco(chip));
    }
    if !colour.is_empty() {
        v.push(Seg::Deco(colour));
    }
    let mut any = false;
    for &(tone, t) in parts {
        if t.is_empty() {
            continue;
        }
        any = true;
        let sgr = tone_sgr(tone);
        if sgr.is_empty() {
            v.push(Seg::Text(t));
            continue;
        }
        v.push(Seg::Deco(sgr));
        v.push(Seg::Text(t));
        v.push(Seg::Deco(RESET));
        if !colour.is_empty() {
            v.push(Seg::Deco(colour));
        }
    }
    if !any && lead.is_empty() {
        v.push(Seg::Text(""));
    }
    if !colour.is_empty() {
        v.push(Seg::Deco(RESET));
    }
    v
}

/// The segments of one line, without its line feed.
pub fn segments(theme: Theme, class: Class, text: &Safe) -> Vec<Seg<'_>> {
    segments_of(theme, class, "", &[(Tone::Plain, text.as_str())])
}

fn join(segs: &[Seg]) -> String {
    let mut s = String::new();
    for seg in segs {
        s.push_str(match seg {
            Seg::Text(t) => t,
            Seg::Deco(d) => d,
        });
    }
    s.push('\n');
    s
}

/// One line as bytes: its segments and a line feed.
pub fn render(theme: Theme, class: Class, text: &Safe) -> String {
    join(&segments(theme, class, text))
}

/// One line of parts as bytes, with its lead (no lead, or INDENT).
pub fn render_parts(theme: Theme, class: Class, lead: &'static str, parts: &[Part]) -> String {
    let p: Vec<(Tone, &str)> = parts.iter().map(|x| (x.0, x.1.as_str())).collect();
    join(&segments_of(theme, class, lead, &p))
}







/// The one writer: one line through `w` in `theme`, written with one write_all. A write failure is ignored, as
/// every message write was before (the exit code says what happened).
pub fn emit(w: &mut dyn Write, theme: Theme, class: Class, text: &Safe) {





    let _ = w.write_all(render(theme, class, text).as_bytes());
}

/// The one writer for a line of parts (the command layer's lines): one write_all, as `emit`.
pub fn emit_parts(w: &mut dyn Write, theme: Theme, class: Class, lead: &'static str, parts: &[Part]) {








    let _ = w.write_all(render_parts(theme, class, lead, parts).as_bytes());
}

/// A line of a usage text that is a heading: the first line, and a group heading (no indent, ends with ':').
fn block_heading(i: usize, line: &str) -> bool {
    i == 0 || (!line.is_empty() && !line.starts_with(' ') && line.ends_with(':'))
}

/// Text written as it is, with no line feed added (the usage text, which ends with its own); plain in every theme
/// but for a heading colour on its first line and its group headings.
pub fn emit_block(w: &mut dyn Write, theme: Theme, text: &'static str) {


    if !theme.color {
        let _ = w.write_all(text.as_bytes());
        return;
    }
    let mut s = String::with_capacity(text.len() + 64);
    for (i, line) in text.split_inclusive('\n').enumerate() {
        let body = line.strip_suffix('\n').unwrap_or(line);
        if block_heading(i, body) {
            s.push_str("\x1b[1;96m");
            s.push_str(body);
            s.push_str(RESET);
            s.push_str(&line[body.len()..]);
        } else {
            s.push_str(line);
        }
    }
    let _ = w.write_all(s.as_bytes());
}

/// Decoration lines, only in styled mode: constants, each written as one line with its reset.
pub fn deco(w: &mut dyn Write, theme: Theme, lines: &[&'static str]) {
    if !theme.color {
        return;
    }
    let mut s = String::new();
    for l in lines {
        s.push_str(l);
        s.push_str(RESET);
        s.push('\n');
    }


    let _ = w.write_all(s.as_bytes());
}

/// The mark: before anything else on the bare run only, the start of dracoda (not on --version, init or any
/// step), terminal only; drawn line by line (`reveal`). Block letters with a rounded bevel: dark red face (31),
/// bright red bevel (91). Red stays in the mark and its rule; the tool's data accent stays cyan. The rule carries
/// only the tagline.
/// The tagline, on the rule; the first line of --help and of the plain guide is
/// "dracoda - " and the tagline.
pub const TAGLINE: &str = "post-quantum split-key encryption";

pub const MARK: &[&str] = &[
    "  \x1b[31m██████\x1b[91m╮  \x1b[31m██████\x1b[91m╮   \x1b[31m█████\x1b[91m╮   \x1b[31m██████\x1b[91m╮  \x1b[31m██████\x1b[91m╮  \x1b[31m██████\x1b[91m╮   \x1b[31m█████\x1b[91m╮",
    "  \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m╮ \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m╮ \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m╮ \x1b[31m██\x1b[91m╭────╯ \x1b[31m██\x1b[91m╭───\x1b[31m██\x1b[91m╮ \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m╮ \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m╮",
    "  \x1b[31m██\x1b[91m│  \x1b[31m██\x1b[91m│ \x1b[31m██████\x1b[91m╭╯ \x1b[31m███████\x1b[91m│ \x1b[31m██\x1b[91m│      \x1b[31m██\x1b[91m│   \x1b[31m██\x1b[91m│ \x1b[31m██\x1b[91m│  \x1b[31m██\x1b[91m│ \x1b[31m███████\x1b[91m│",
    "  \x1b[31m██\x1b[91m│  \x1b[31m██\x1b[91m│ \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m╮ \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m│ \x1b[31m██\x1b[91m│      \x1b[31m██\x1b[91m│   \x1b[31m██\x1b[91m│ \x1b[31m██\x1b[91m│  \x1b[31m██\x1b[91m│ \x1b[31m██\x1b[91m╭──\x1b[31m██\x1b[91m│",
    "  \x1b[31m██████\x1b[91m╭╯ \x1b[31m██\x1b[91m│  \x1b[31m██\x1b[91m│ \x1b[31m██\x1b[91m│  \x1b[31m██\x1b[91m│ ╰\x1b[31m██████\x1b[91m╮ ╰\x1b[31m██████\x1b[91m╭╯ \x1b[31m██████\x1b[91m╭╯ \x1b[31m██\x1b[91m│  \x1b[31m██\x1b[91m│",
    "  \x1b[91m╰─────╯  ╰─╯  ╰─╯ ╰─╯  ╰─╯  ╰─────╯  ╰─────╯  ╰─────╯  ╰─╯  ╰─╯",
    "\x1b[91m  ─────────────────────────────\x1b[1;91m post-quantum split-key encryption",
];

/// The credit, with rounded corners: the holder as in LICENSE-MIT, the website
/// and the contact address, each labelled. `--version` prints these lines on every stream (Class::Credit); the bare
/// run draws CREDIT, the same lines styled, as the last block of the logo screen (terminal only, like the mark).
pub const CREDIT_TEXT: [&str; 3] = ["© 2026 drg-src", "Website  https://drg-src.dev", "Contact  contact@drg-src.dev"];
pub const CREDIT: &[&str] = &[
    "\x1b[91m╭\x1b[0m \x1b[90m© 2026 drg-src",
    "\x1b[91m├\x1b[0m \x1b[90mWebsite  https://drg-src.dev",
    "\x1b[91m╰\x1b[0m \x1b[90mContact  contact@drg-src.dev",
];

/// The frame of the fingerprint card: a thin cyan rule above and below; each line
/// inside starts with the Card chip.
pub const CARD_TOP: &str = "\x1b[96m╭──────────────────────────────────────────────────────────";
pub const CARD_BOTTOM: &str = "\x1b[96m╰──────────────────────────────────────────────────────────";

/// The step headers: constant text, a thin cyan rule with the step in bold, one width (pure navigation: one
/// accent, thin edges).
pub const STEP_INIT_1: &str = "\x1b[96m── \x1b[1;96mStep 1 of 3\x1b[0m  \x1b[1;97mmake the key and check that its shares rebuild it\x1b[0m \x1b[96m──────────";
pub const STEP_INIT_2: &str = "\x1b[96m── \x1b[1;96mStep 2 of 3\x1b[0m  \x1b[1;97mwrite the shares, one medium at a time\x1b[0m \x1b[96m─────────────────────";
pub const STEP_INIT_3: &str = "\x1b[96m── \x1b[1;96mStep 3 of 3\x1b[0m  \x1b[1;97mwrite the keyset\x1b[0m \x1b[96m───────────────────────────────────────────";
pub const STEP_BEGIN_1: &str = "\x1b[96m── \x1b[1;96mStep 1 of 4\x1b[0m  \x1b[1;97mcheck the old shares\x1b[0m \x1b[96m───────────────────────────────────────";
pub const STEP_BEGIN_2: &str = "\x1b[96m── \x1b[1;96mStep 2 of 4\x1b[0m  \x1b[1;97mmake the new key and check that its shares rebuild it\x1b[0m \x1b[96m──────";
pub const STEP_BEGIN_3: &str = "\x1b[96m── \x1b[1;96mStep 3 of 4\x1b[0m  \x1b[1;97mwrite the new shares, one medium at a time\x1b[0m \x1b[96m─────────────────";
pub const STEP_BEGIN_4: &str = "\x1b[96m── \x1b[1;96mStep 4 of 4\x1b[0m  \x1b[1;97mput the new keyset in place\x1b[0m \x1b[96m────────────────────────────────";
pub const STEP_FINISH_1: &str = "\x1b[96m── \x1b[1;96mStep 1 of 2\x1b[0m  \x1b[1;97mcheck the old and the new shares\x1b[0m \x1b[96m───────────────────────────";
pub const STEP_FINISH_2: &str = "\x1b[96m── \x1b[1;96mStep 2 of 2\x1b[0m  \x1b[1;97mre-wrap the listed files\x1b[0m \x1b[96m───────────────────────────────────";
pub const STEP_RECOVER_1: &str = "\x1b[96m── \x1b[1;96mStep 1 of 2\x1b[0m  \x1b[1;97mrebuild the key from the shares\x1b[0m \x1b[96m────────────────────────────";
pub const STEP_RECOVER_2: &str = "\x1b[96m── \x1b[1;96mStep 2 of 2\x1b[0m  \x1b[1;97mopen the file (each chunk's tag checked)\x1b[0m \x1b[96m───────────────────";

/// Every step header.
pub const STEPS: &[&str] = &[STEP_INIT_1, STEP_INIT_2, STEP_INIT_3, STEP_BEGIN_1, STEP_BEGIN_2, STEP_BEGIN_3, STEP_BEGIN_4, STEP_FINISH_1, STEP_FINISH_2, STEP_RECOVER_1, STEP_RECOVER_2];

/// A step header: one boxed line (a coloured background), constant text.
pub fn step(w: &mut dyn Write, theme: Theme, header: &'static str) {
    deco(w, theme, &[header]);
}

/// The bar labels, one constant per phase: each says what the measured work is.
pub const BAR_SEAL: &str = "sealing (64 KiB chunks, each with its own tag)";
pub const BAR_CHECK: &str = "checking the sealed copy opens (from the system's cache)";
pub const BAR_OPEN: &str = "opening (each chunk's tag checked)";
pub const BAR_REWRAP: &str = "re-wrapping the listed files (each copy checked)";

/// A byte bar redraws when another BAR_STEP bytes are done (deterministic, no clock); from 1 MiB on, so a file of
/// a few MiB shows it.
pub const BAR_STEP: u64 = 1 << 20;
const BAR_WIDTH: usize = 20;
/// Erase the current line: the only escapes besides SGR.
const CLEAR_LINE: &str = "\r\x1b[2K";
/// A bar line starts with this colour, so a test can tell it from text.
const BAR_COLOUR: &str = "\x1b[96m";

/// Progress on standard error, drawn only from the loop that does the work, only in styled mode. Append-only: the
/// label is one line printed once; only the bar line under it is redrawn (CR and ESC[2K, no cursor-up), and it is
/// cleared before any other line is written. Never 100%: the line is cleared and the command's own result line
/// says what happened.
pub struct Bar {
    on: bool,
    visible: bool,
    label: &'static str,
    label_shown: bool,
    total: Option<u64>,
    done: u64,
    next: u64,
}

impl Bar {
    pub const fn off() -> Bar {
        Bar { on: false, visible: false, label: "", label_shown: false, total: None, done: 0, next: BAR_STEP }
    }

    /// A new phase: `on` only for a styled standard error; `total` only when the size is known (a regular file).
    pub fn start(&mut self, w: &mut dyn Write, on: bool, label: &'static str, total: Option<u64>) {
        self.clear(w);
        *self = Bar { on, label, total, ..Bar::off() };
    }

    /// `n` more bytes done: redraw when another BAR_STEP is complete.
    pub fn advance(&mut self, w: &mut dyn Write, n: u64) {
        self.done = self.done.saturating_add(n);
        if self.on && self.done >= self.next {
            self.next = (self.done / BAR_STEP + 1).saturating_mul(BAR_STEP);
            self.draw(w);
        }
    }

    /// A count of whole items done (rotate finish's files): redraw at each.
    pub fn count(&mut self, w: &mut dyn Write, done: u64) {
        self.done = done;
        if self.on {
            self.draw(w);
        }
    }

    /// The bar text, at most 40 columns, ASCII, no file name.
    pub fn text(&self) -> String {
        match self.total {
            Some(t) if self.label == BAR_REWRAP => {
                let filled = if t == 0 { 0 } else { (self.done.min(t) as u128 * BAR_WIDTH as u128 / t as u128) as usize };
                format!("[{}{}] {} of {t}", "#".repeat(filled), "-".repeat(BAR_WIDTH - filled), self.done.min(t))
            }
            Some(t) => {
                let pct = if t == 0 { 99 } else { (self.done as u128 * 100 / t as u128).min(99) as usize };
                let filled = pct * BAR_WIDTH / 100;
                format!("[{}{}] {pct:>2}%", "#".repeat(filled), "-".repeat(BAR_WIDTH - filled))
            }
            None => format!("[ {} MiB done ]", self.done >> 20),
        }
    }

    fn draw(&mut self, w: &mut dyn Write) {
        let mut s = String::with_capacity(160);
        if !self.label_shown {
            s.push_str(CLEAR_LINE);
            s.push_str(self.label);
            s.push('\n');
            self.label_shown = true;
        }
        s.push_str(CLEAR_LINE);
        s.push_str(BAR_COLOUR);
        s.push_str(&self.text());
        s.push_str(RESET);
        self.visible = true;
        let _ = w.write_all(s.as_bytes());
    }

    /// The end of a phase that finished: a drawn bar stays as one finished line with what was done (the size, or
    /// the file count); a bar never drawn (under BAR_STEP of work, or plain mode) writes nothing. Only after the
    /// phase's work returned: a failing phase clears its bar instead (`clear`). A phase that finished keeps its line,
    /// even when a later step of the same command then refuses (seal's read-back, open's final rename).
    pub fn finish(&mut self, w: &mut dyn Write) {
        if !self.visible {
            return;
        }
        self.visible = false;
        let full = "#".repeat(BAR_WIDTH);
        let text = match self.total {
            Some(t) if self.label == BAR_REWRAP => format!("[{full}] {} of {t}", self.done.min(t)),
            Some(_) => format!("[{full}] {}", size(self.done)),
            None => format!("[ {} ]", size(self.done)),
        };
        let _ = w.write_all(format!("{CLEAR_LINE}{BAR_COLOUR}{text}{RESET}\n").as_bytes());
    }

    /// `finish` for a count: the last item returned, so the finished line says all of them.
    pub fn finish_at(&mut self, w: &mut dyn Write, done: u64) {
        self.done = done;
        self.finish(w);
    }

    /// Erase a visible bar line (before any other write, at the end of a phase, on unwind).
    pub fn clear(&mut self, w: &mut dyn Write) {
        if self.visible {
            self.visible = false;
            let _ = w.write_all(CLEAR_LINE.as_bytes());
        }
    }
}

/// A byte count for a finished bar: whole MiB from 1 MiB on (bars draw only from there), else KiB.
fn size(n: u64) -> String {
    if n >= 1 << 20 { format!("{} MiB", n >> 20) } else { format!("{} KiB", n >> 10) }
}

/// The time between two lines of the mark's reveal (terminal only): 7 lines, about 0.8 s.
pub const REVEAL_MS: u64 = 115;

/// Cursor home, then erase the visible screen; the scrollback is never cleared (no ESC[3J). With the erase-line
/// of the bars these are the only escapes besides SGR.
pub const CLEAR_SCREEN: &str = "\x1b[H\x1b[2J";

/// A clean screen before the logo screen (the bare run) and the ceremonies (init, rotate begin), styled mode only,
/// flushed at once; a pipe, a file or --no-color gets nothing.
pub fn clear_screen(w: &mut dyn Write, theme: Theme) {
    if !theme.color {
        return;
    }
    let _ = w.write_all(CLEAR_SCREEN.as_bytes());
    let _ = w.flush();
}

/// The mark drawn line by line: each line a decoration line, flushed,
/// then a pause of REVEAL_MS; styled mode only, so a pipe, a file or --no-color gets nothing and no delay. The
/// tests pause 0 ms.
pub fn reveal(w: &mut dyn Write, theme: Theme, lines: &[&'static str]) {
    if !theme.color {
        return;
    }
    for l in lines {
        deco(w, theme, &[l]);
        let _ = w.flush();
        #[cfg(not(test))]
        std::thread::sleep(std::time::Duration::from_millis(REVEAL_MS));
    }
}

/// A reader that tells the bar how many bytes passed (the crypto loops stay as they are).
pub struct CountingRead<'a, R: std::io::Read> {
    pub inner: R,
    pub bar: &'a mut Bar,
    pub w: &'a mut dyn Write,
}

impl<R: std::io::Read> std::io::Read for CountingRead<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.bar.advance(self.w, n as u64);
        Ok(n)
    }
}

/// A writer that tells the bar how many bytes were written (open: plaintext after each chunk's tag check).
pub struct CountingWrite<'a, W: Write> {
    pub inner: W,
    pub bar: &'a mut Bar,
    pub w: &'a mut dyn Write,
}

impl<W: Write> Write for CountingWrite<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bar.advance(self.w, n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// The result chip `finish` prints last, from the final exit code: DONE only for 0. Exit 2, 3 and 4 always follow
/// the refusal line, whose chip already names it, so their chip is the code alone.
pub fn result_chip(code: u8) -> &'static str {
    match code {
        0 => "\x1b[30;46m DONE \x1b[0m",
        5 => "\x1b[30;43m DONE, BUT NOT LOGGED (exit 5) \x1b[0m",
        6 => "\x1b[30;43m NOT TRUSTED: THIS BUILD FAILED ITS SELF-TEST (exit 6) \x1b[0m",
        2 => "\x1b[1;97;41m exit 2 \x1b[0m",
        4 => "\x1b[1;97;41m exit 4 \x1b[0m",
        3 => "\x1b[1;97;41m exit 3 \x1b[0m",
        _ => "\x1b[1;97;41m FAILED \x1b[0m",
    }
}

/// Exit 0 after a warning was printed: amber, so the last line never contradicts a warning above it.
/// Cyan DONE only for exit 0 with no warning.
pub const DONE_WARNED: &str = "\x1b[30;43m DONE, WITH WARNINGS ABOVE \x1b[0m";

/// The chip `finish` draws: by the final exit code, amber for exit 0 when the run printed a warning.
pub fn final_chip(code: u8, warned: bool) -> &'static str {
    if code == 0 && warned { DONE_WARNED } else { result_chip(code) }
}

/// The standing warnings, repeated as one block right above the result chip (constants only; the full lines with
/// their reasons were printed when they happened).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Standing {
    pub hardening: bool,
    pub memlock: bool,
    pub selftest: bool,
}

impl Standing {
    pub fn lines(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.hardening {
            v.push("\x1b[30;43m WARN \x1b[0m \x1b[33mstill true for this run: core dumps and same-user attach were not blocked");
        }
        if self.memlock {
            v.push("\x1b[30;43m WARN \x1b[0m \x1b[33mstill true for this run: memory is not locked, so key material could end up in swap");
        }
        if self.selftest {
            v.push("\x1b[30;43m WARN \x1b[0m \x1b[33mstill true for this run: this build failed its self-test, so check every result on another computer");
        }
        v
    }
}

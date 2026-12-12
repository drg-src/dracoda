//! The `dracoda` binary: the command line from `dracoda::cli`. A caught panic exits 3 after drops have run
//! (release profile panic = "unwind"); no other code leaves the 0/2/3/4/5/6 set,
//! except an abort when the memory lock is on and a run needs more memory than the lock limit (the way out
//! is `ulimit -S -l 0`, which leaves the lock off).
#![deny(unsafe_code)]

mod harden;

use dracoda::ui::{Class, Safe, Theme, Themes};
use std::io::IsTerminal;
use std::process::ExitCode;

fn main() -> ExitCode {
    let hardening = harden::process();
    let memlock = harden::lock_memory();
    let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    let no_color_flag = args.iter().any(|a| a == "--no-color");
    args.retain(|a| a != "--no-color");
    let no_color = std::env::var_os("NO_COLOR");
    let term = std::env::var_os("TERM");
    let streams = dracoda::stdio::Streams::real();
    let themes = Themes {
        out: Theme::decide(streams.stdout.terminal, no_color.as_deref(), term.as_deref(), no_color_flag),
        err: Theme::decide(std::io::stderr().is_terminal(), no_color.as_deref(), term.as_deref(), no_color_flag),
    };
    std::panic::set_hook(Box::new(|_| {}));
    let r = std::panic::catch_unwind(move || {
        let stdin = std::io::stdin();
        let mut input = stdin.lock();
        let mut out = std::io::stdout();
        let mut err = std::io::stderr();
        let code = dracoda::cli::run(args, &mut input, &mut out, &mut err, hardening, memlock, streams, themes);
        let _ = std::io::Write::flush(&mut out);
        code
    });
    match r {
        Ok(code) => ExitCode::from(code),
        Err(_) => {
            dracoda::ui::emit(&mut std::io::stderr(), themes.err, Class::Refused(3), &Safe::new("dracoda: internal error (exit 3)"));
            ExitCode::from(3)
        }
    }
}

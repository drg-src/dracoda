//! Process hardening, before any argument or input is read: no core dump and no same-user
//! attach, so a crash, an abort or a SIGQUIT at a prompt cannot write key material to disk. Both calls are always
//! attempted and each failure is named; main passes the result into the command layer, which refuses the write
//! side and warns on the read side. Then the memory lock: all memory, now and later, kept out of swap
//! when the lock limit leaves room; its result goes to the command layer on its own and only ever warns. The only
//! unsafe code of the project; the library crate keeps `forbid(unsafe_code)`.
#![allow(unsafe_code)]

/// Core file size limit 0 (soft and hard), then the process is marked not dumpable. Err names every call that
/// failed.
pub fn process() -> Result<(), String> {
    process_with(core_off, not_dumpable)
}

fn core_off() -> Result<(), String> {
    let limit = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    // SAFETY: setrlimit reads one rlimit through a pointer to a live stack value, only during the call.
    let r = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) };
    if r != 0 {
        return Err(format!("setrlimit RLIMIT_CORE: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

fn not_dumpable() -> Result<(), String> {
    // SAFETY: prctl PR_SET_DUMPABLE takes integer arguments only and reads or writes no memory of ours.
    let d = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong, 0 as libc::c_ulong) };
    if d != 0 {
        return Err(format!("prctl PR_SET_DUMPABLE: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Run both steps whatever the first one returns; join the failures.
fn process_with(core: impl FnOnce() -> Result<(), String>, dump: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
    let errors: Vec<String> = [core(), dump()].into_iter().filter_map(Result::err).collect();
    if errors.is_empty() { Ok(()) } else { Err(errors.join("; ")) }
}

/// Room the run needs beyond its size at the lock, besides two copies of the arguments and environment: twice the
/// largest growth measured (172 KiB, seal) rounded up.
const GROWTH_BYTES: u64 = 2 * 512 * 1024;
/// Room per argument: the command layer keeps state per argument (rotate finish: at most 0.29 KiB per `--rewrap`
/// file, two arguments each, measured on the process alone, glibc 1000 to 4000 files; musl 0.23 KiB);
/// 512 bytes is more than three times the worst.
const ARG_GROWTH: u64 = 512;
/// Copies of the argument bytes the run keeps besides the area itself: the command layer holds every argument as a
/// String, a cloned value and a PathBuf (cli.rs flag parsing and rotate finish), so the bytes count three times;
/// the environment area counts twice.
const ARG_COPIES: u64 = 3;
/// Memory that cannot be locked (the vvar and vdso pages; 32 KiB measured on glibc and musl), allowed in the
/// read-back.
const UNLOCKABLE_KIB: u64 = 64;

/// The memory lock: lock all memory, now and later (mlockall MCL_CURRENT | MCL_FUTURE), only when the soft lock limit covers
/// the size now plus the room the run needs; then read back that it holds. Err says why the lock is off; the
/// command layer warns and runs, whatever the side.
pub fn lock_memory() -> Result<(), String> {
    let stat = std::fs::read("/proc/self/stat").map_err(|e| format!("the size of the arguments could not be read ({e})"))?;
    let (arg_bytes, env_bytes) = area_sizes(&stat).ok_or("the size of the arguments could not be read")?;
    let cmdline = std::fs::read("/proc/self/cmdline").map_err(|e| format!("the number of arguments could not be read ({e})"))?;
    let args = arg_count(&cmdline).ok_or("the number of arguments could not be read")?;
    let text = |p: &str| std::fs::read(p).ok().map(|b| String::from_utf8_lossy(&b).into_owned());
    lock_with(text("/proc/self/limits"), text("/proc/self/status"), arg_bytes, env_bytes, args, lock_all, || text("/proc/self/status"))
}

/// The number of arguments: the NUL count of /proc/self/cmdline. Zero is impossible (argv[0] is always there), so a
/// zero count is treated as unreadable.
fn arg_count(cmdline: &[u8]) -> Option<u64> {
    let n = cmdline.iter().filter(|&&b| b == 0).count() as u64;
    (n > 0).then_some(n)
}

fn lock_all() -> Result<(), String> {
    // SAFETY: mlockall takes one integer argument and reads or writes no memory of ours.
    let r = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
    if r != 0 {
        return Err(format!("mlockall: {}", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// The soft "Max locked memory" of /proc/self/limits in bytes (`unlimited` is u64::MAX); None when the line is
/// missing or does not parse.
fn soft_lock_limit(limits: &str) -> Option<u64> {
    let rest = limits.lines().find_map(|l| l.strip_prefix("Max locked memory"))?;
    let cols: Vec<&str> = rest.split_whitespace().collect();
    if cols.len() != 3 || cols[2] != "bytes" {
        return None;
    }
    match cols[0] {
        "unlimited" => Some(u64::MAX),
        n => n.parse().ok(),
    }
}

/// The sizes of the argument and environment areas from /proc/self/stat: fields 48 to 51 (arg_start, arg_end,
/// env_start, env_end), counted after the closing parenthesis of the command name, which may hold spaces or bytes
/// that are not UTF-8. An argument area of 0 bytes is impossible (argv[0] is in it), so fields that read as zero (a
/// /proc that hides them) count as unreadable; the environment may be empty.
fn area_sizes(stat: &[u8]) -> Option<(u64, u64)> {
    let after = std::str::from_utf8(&stat[stat.iter().rposition(|&b| b == b')')? + 1..]).ok()?;
    let f: Vec<u64> = after.split_whitespace().skip(1).map(|x| x.parse().unwrap_or(0)).collect();
    let field = |n: usize| f.get(n - 4).copied();
    let args = field(49)?.checked_sub(field(48)?)?;
    let env = field(51)?.checked_sub(field(50)?)?;
    if args == 0 {
        return None;
    }
    Some((args, env))
}

/// One `Name:   N kB` value of /proc/self/status, in KiB.
fn status_kib(status: &str, name: &str) -> Option<u64> {
    let rest = status.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix(':'))?;
    let cols: Vec<&str> = rest.split_whitespace().collect();
    if cols.len() != 2 || cols[1] != "kB" {
        return None;
    }
    cols[0].parse().ok()
}

/// The check, the call and the read-back, with the readers and the call injected for tests.
fn lock_with(limits: Option<String>, status: Option<String>, arg_bytes: u64, env_bytes: u64, args: u64, lock: impl FnOnce() -> Result<(), String>, after: impl FnOnce() -> Option<String>) -> Result<(), String> {
    let soft = limits.as_deref().and_then(soft_lock_limit).ok_or("the lock limit could not be read")?;
    let size = status.as_deref().and_then(|s| status_kib(s, "VmSize")).ok_or("the memory size could not be read")?;
    let need = size.saturating_mul(1024).saturating_add(GROWTH_BYTES).saturating_add(arg_bytes.saturating_mul(ARG_COPIES)).saturating_add(env_bytes.saturating_mul(2)).saturating_add(args.saturating_mul(ARG_GROWTH));
    if soft < need {
        return Err(format!("limit {} KiB below the {} KiB this run needs (raise ulimit -l)", soft / 1024, need.div_ceil(1024)));
    }
    lock()?;
    let back = after().ok_or("locked, but the result could not be read back")?;
    let (now, held) = (status_kib(&back, "VmSize"), status_kib(&back, "VmLck"));
    match (now, held) {
        (Some(now), Some(held)) if held.saturating_add(UNLOCKABLE_KIB) >= now => Ok(()),
        (Some(now), Some(held)) => Err(format!("not confirmed: {held} of {now} KiB locked")),
        _ => Err("locked, but the result could not be read back".into()),
    }
}

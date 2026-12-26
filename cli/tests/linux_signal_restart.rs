//! A signal while the supervisor makes a file for the agent must not make it twice.
//!
//! The trust-handoff guard makes names for the agent (seccomp user notification).
//! Until 0.1.0-alpha.39 a signal with a handler that arrived during that wait
//! restarted the call in the kernel after the guard had already made the file, and
//! the second call failed: EEXIST on a new file, ENOENT on a rename. Go signals
//! its own threads all the time, and `go get` failed in CI ("file exists").
//! Measured on Linux 7.2 with a signal every 0.1 ms: 2288 of 11156 creations.
//!
//! The fix needs `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` (Linux 5.19).
#![cfg(target_os = "linux")]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

/// Every call names something new, so any failure is a call made twice.
const PY: &str = r#"
import os, signal, sys, time
seen = [0]
def on(*a): seen[0] += 1
signal.signal(signal.SIGALRM, on)
signal.siginterrupt(signal.SIGALRM, False)
signal.setitimer(signal.ITIMER_REAL, 0.0002, 0.0002)
bad, n, end = {}, 0, time.time() + 3
def call(what, f, *a):
    try: return f(*a)
    except OSError as e: bad[what, e.strerror] = bad.get((what, e.strerror), 0) + 1
while time.time() < end:
    p = "f%d" % n
    n += 1
    fd = call("open", os.open, p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    if fd is None: continue
    os.close(fd)
    call("mkdir", os.mkdir, p + "d")
    call("symlink", os.symlink, "x", p + "s")
    call("link", os.link, p, p + "l")
    call("rename", os.rename, p, p + "r")
signal.setitimer(signal.ITIMER_REAL, 0)
print("rounds", n, "signals", seen[0], "failed", bad)
sys.exit(1 if bad or not seen[0] else 0)
"#;

fn kernel() -> (u32, u32) {
    let r = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let mut n = r.split(|c: char| !c.is_ascii_digit()).map(|x| x.parse().unwrap_or(0));
    (n.next().unwrap_or(0), n.next().unwrap_or(0))
}

#[test]
fn a_signal_does_not_make_a_file_twice() {
    if kernel() < (5, 19) {
        eprintln!("skipped: the kernel has no WAIT_KILLABLE_RECV");
        return;
    }
    let root = std::env::temp_dir().join(format!("tartaros-signal-restart-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let out = Command::new(BIN)
        .args(["run", "--write", ".", "--timeout", "60", "--", "python3", "-c", PY])
        .current_dir(&root)
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&root);
    let said = String::from_utf8_lossy(&out.stdout);
    eprintln!("{said}");
    assert!(out.status.success(), "{said}{}", String::from_utf8_lossy(&out.stderr));
}

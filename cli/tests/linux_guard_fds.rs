//! The trust-handoff guard keeps descriptors for each process of the run (its
//! pidfd, memory, cwd and root). Until 0.1.0-alpha.38 it kept them for every
//! process it ever saw, up to 4096 entries, on the RLIMIT_NOFILE soft limit
//! tartaros inherited (1024 in a CI). A run of a few hundred short processes
//! that make names (a build, a `mkdir` per step) used it up, and from then on
//! every file the agent created was refused (`too many open files`,
//! `cannot create /dev/null: Permission denied`). Measured on Kali 2026-12-21,
//! alpha.37: with `ulimit -n 1024` the 254th process failed.
//!
//! Here: many short processes, each making a name, under a low soft limit (the
//! guard raises its own to the hard one) and under a low hard limit too (the
//! guard drops what it kept of exited processes and sizes its cache from the
//! limit).
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");
const PROCS: usize = 600;

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tartaros-guard-fds-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

/// `tartaros run --write root -- sh -c script`, launched after `limit` (a
/// `ulimit` argument list) in a shell.
fn run(root: &Path, limit: &str, script: &str) -> Output {
    Command::new("sh")
        .arg("-c")
        .arg(format!("ulimit {limit} || exit 99; exec \"$0\" run --write \"$1\" -- sh -c \"$2\""))
        .arg(BIN)
        .arg(root)
        .arg(script)
        .current_dir(root)
        .output()
        .unwrap()
}

/// The guard runs on this host: a nested handoff name is refused.
fn guarded(root: &Path) -> bool {
    !run(root, "-Sn 1024", "mkdir -p probe/.goose && echo x > probe/.goose/r").status.success()
}

/// One `mkdir` process per name, then one file written through the guard.
fn many_processes(root: &Path, limit: &str) {
    let script = format!(
        "i=0; while [ $i -lt {PROCS} ]; do mkdir d$i || {{ echo \"failed at $i\" >&2; exit 1; }}; i=$((i+1)); done; echo ok > done"
    );
    let out = run(root, limit, &script);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_ne!(out.status.code(), Some(99), "this host refused `ulimit {limit}`");
    assert!(out.status.success(), "ulimit {limit}: {stderr}");
    let made = (0..PROCS).filter(|i| root.join(format!("d{i}")).is_dir()).count();
    assert_eq!(made, PROCS, "ulimit {limit}: {stderr}");
    assert_eq!(std::fs::read_to_string(root.join("done")).unwrap(), "ok\n");
}

#[test]
fn many_short_processes_under_a_low_soft_limit() {
    let root = scratch("soft");
    if !guarded(&root) {
        eprintln!("skipped: no trust-handoff guard on this host");
        return;
    }
    // Only the soft limit is low: the guard raises its own to the hard one.
    many_processes(&root, "-Sn 256");
}

#[test]
fn many_short_processes_under_a_low_hard_limit() {
    let root = scratch("hard");
    if !guarded(&root) {
        eprintln!("skipped: no trust-handoff guard on this host");
        return;
    }
    // Nothing to raise: what is kept of exited processes has to go.
    many_processes(&root, "-n 256");
}

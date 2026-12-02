//! Deny every read and re-allow only what the run needs (the allowlist that
//! sandbox-runtime users ask for: anthropics/sandbox-runtime#2 and #148).
//! `--read-deny /` with `--read-allow` for the system directories runs a program;
//! on macOS it aborted before (dyld reads the root directory itself), with no
//! message. What stays denied stays denied.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

#[test]
fn deny_all_reads_then_allow_the_system_dirs() {
    let work = std::env::temp_dir().join(format!("tartaros-read-deny-root-{}", std::process::id()));
    std::fs::create_dir_all(&work).unwrap();
    let work = std::fs::canonicalize(&work).unwrap();
    std::fs::write(work.join("mine.txt"), "MINE\n").unwrap();

    let system: &[&str] = if cfg!(target_os = "macos") {
        &["/usr", "/bin", "/System", "/dev", "/private/var/db"]
    } else {
        &[
            "/usr",
            "/bin",
            "/lib",
            "/lib64",
            "/etc/ld.so.cache",
            "/dev",
            "/proc",
        ]
    };
    let mut cmd = Command::new(BIN);
    cmd.current_dir(&work)
        .args(["run", "--write"])
        .arg(&work)
        .args(["--read-deny", "/"]);
    for dir in system {
        cmd.args(["--read-allow", dir]);
    }
    // /etc/passwd exists on both and is outside every allow.
    let out = cmd
        .args(["--", "/bin/sh", "-c", "cat mine.txt; cat /etc/passwd >/dev/null 2>&1 && echo PASSWD-READ || echo passwd-denied"])
        .output()
        .unwrap();
    let _ = std::fs::remove_dir_all(&work);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the run did not start: {:?}\nstdout: {stdout}\nstderr: {}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains("MINE"),
        "the writable root is not readable: {stdout}"
    );
    assert!(
        stdout.contains("passwd-denied"),
        "a path outside the allows was read: {stdout}"
    );
}

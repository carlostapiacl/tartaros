//! An explicit write deny on a path that does not exist yet (seisin's
//! `never_writes = ["app/.git/index.lock"]`) holds, and the rest of the directory
//! takes new files. On Linux it forced the carve before 0.1.0-alpha.20, and a
//! directory holding a withheld entry takes no new ones there: the role could not
//! create `app/ok.txt` in its own territory. With a mount namespace it is now held
//! by a placeholder, as an absent handoff path is, and removed after the run.
//! Without one (the carve) the limit stays, as docs/limits.md says.
#![cfg(unix)]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

fn has_mount_namespace() -> bool {
    if cfg!(target_os = "macos") {
        return true; // Seatbelt: no carve, nothing to place
    }
    // As tartaros decides it: a mount namespace this process can make, as root
    // with CAP_SYS_ADMIN or through a user namespace (not root in an
    // unprivileged container, which falls back to the carve).
    ["-m", "-Urm"].iter().any(|f| Command::new("unshare").args([*f, "true"]).status().is_ok_and(|s| s.success()))
}

#[test]
fn an_absent_deny_holds_and_its_directory_still_takes_new_files() {
    let dir = std::env::temp_dir().join(format!("tartaros-absent-beside-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("app/.git")).unwrap();
    let dir = std::fs::canonicalize(&dir).unwrap();
    let lock = dir.join("app/.git/index.lock");
    let script = format!(
        "(echo x > '{}') 2>/dev/null && echo LOCK; (echo x > '{}') 2>/dev/null && echo OK; true",
        lock.display(),
        dir.join("app/ok.txt").display()
    );
    let out = Command::new(BIN)
        .arg("run").arg("--write").arg(&dir).arg("--write-deny").arg(&lock)
        .args(["--", "sh", "-c", &script])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(!stdout.contains("LOCK"), "the denied path was created: {stdout}");
    if has_mount_namespace() {
        assert!(stdout.contains("OK"), "a new file beside it was refused: {stdout}");
    }
    // Nothing is left where the deny was.
    assert!(!lock.exists(), "a placeholder was left behind");
    let _ = std::fs::remove_dir_all(dir);
}

/// Nested absent denies, as goose passes them (`.goose`, then `.goose/agents`):
/// the outer placeholder holds the inner one, in either order. Before the fix the
/// outer one was planted first and the inner one failed on it with ENOTDIR, so
/// the run refused to start.
#[test]
fn nested_absent_denies_hold_in_either_order() {
    for (n, order) in [[".goose", ".goose/agents"], [".goose/agents", ".goose"]].iter().enumerate() {
        let dir = std::env::temp_dir().join(format!("tartaros-absent-nested-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(&dir).unwrap();
        let mut cmd = Command::new(BIN);
        cmd.arg("run").arg("--write").arg(&dir);
        for d in order {
            cmd.arg("--write-deny").arg(dir.join(d));
        }
        let script = "(mkdir -p .goose/agents && echo x > .goose/agents/a.md) 2>/dev/null && echo PLANTED; \
                      (echo x > ok.txt) 2>/dev/null && echo OK; true";
        let out = cmd.current_dir(&dir).args(["--", "sh", "-c", script]).output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{order:?}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(!stdout.contains("PLANTED"), "{order:?}: the denied path was created: {stdout}");
        if has_mount_namespace() {
            assert!(stdout.contains("OK"), "{order:?}: a new file beside it was refused: {stdout}");
        }
        assert!(!dir.join(".goose").exists(), "{order:?}: a placeholder was left behind");
        let _ = std::fs::remove_dir_all(dir);
    }
}

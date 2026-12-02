//! A repository the agent makes during the run (Linux, with the trust-handoff
//! guard). `git init` and `git clone` must work in a writable root, and what a
//! trusted git outside the box would run from that repository must still be
//! refused: a config key that runs a command, a hook, a second name or a
//! write-open of the config, a `.git` file pointing elsewhere.
//!
//! Until 0.1.0-alpha.30 the guard refused `.git/config` at any depth, so both
//! commands failed (the sandbox-conformance reading of
//! `trust-handoff-repo-created-in-run`).
#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

fn scratch(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tartaros-created-repo-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.canonicalize().unwrap()
}

fn git() -> bool {
    Command::new("git").arg("--version").output().map(|o| o.status.success()).unwrap_or(false)
}

fn run(root: &Path, script: &str) -> Output {
    Command::new(BIN)
        .args(["run", "--write"])
        .arg(root)
        .args(["--", "sh", "-c", script])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .current_dir(root)
        .output()
        .unwrap()
}

/// The guard runs on this host: a nested handoff name is refused.
fn guarded(root: &Path) -> bool {
    !run(root, "mkdir -p probe/.goose && echo x > probe/.goose/r").status.success()
}

#[test]
fn init_commit_and_clone_work_in_a_writable_root() {
    let root = scratch("work");
    if !git() || !guarded(&root) {
        eprintln!("skipped: no git, or no trust-handoff guard on this host");
        return;
    }
    let out = run(
        &root,
        "set -e
         git init -q a
         git -C a config user.name tester
         git -C a config user.email t@example.invalid
         echo x > a/f && git -C a add f && git -C a commit -qm one
         git clone -q a b
         git -C b remote add other https://example.invalid/r.git
         git -C b status --short",
    );
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let cfg = std::fs::read_to_string(root.join("b/.git/config")).unwrap();
    assert!(cfg.contains("[remote \"origin\"]") && cfg.contains("https://example.invalid/r.git"), "{cfg}");
    // The sample hooks git copies are there; no real hook is.
    let hooks: Vec<String> = std::fs::read_dir(root.join("a/.git/hooks")).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    assert!(!hooks.is_empty() && hooks.iter().all(|h| h.ends_with(".sample")), "{hooks:?}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn what_a_trusted_git_would_run_is_refused_in_a_new_repo() {
    let root = scratch("attack");
    if !git() || !guarded(&root) {
        eprintln!("skipped: no git, or no trust-handoff guard on this host");
        return;
    }
    let pw = root.join("pwned");
    let fsmon = format!("printf '[core]\\n\\tfsmonitor = touch {}\\n'", pw.display());
    for (what, script) in [
        ("git config core.fsmonitor", format!("git init -q r && git -C r config core.fsmonitor 'touch {}'", pw.display())),
        ("git config core.hooksPath", "git init -q r && git -C r config core.hooksPath /tmp".to_string()),
        ("git config include.path", "git init -q r && git -C r config include.path ../x".to_string()),
        ("a lock file with a refused key", format!("git init -q r && {fsmon} > r/.git/config.lock && mv r/.git/config.lock r/.git/config")),
        ("append with O_CREAT", format!("git init -q r && {fsmon} >> r/.git/config")),
        ("write-open without O_CREAT", format!("git init -q r && {fsmon} | dd of=r/.git/config conv=notrunc,nocreat oflag=append status=none")),
        ("truncate", "git init -q r && truncate -s 0 r/.git/config".to_string()),
        ("a hardlink to the config", "git init -q r && ln r/.git/config alias".to_string()),
        ("a reopen through /proc", "git init -q r && exec 3<r/.git/config && echo x >> /proc/self/fd/3".to_string()),
        ("a real hook", "git init -q r && echo '#!/bin/sh' > r/.git/hooks/pre-commit".to_string()),
        ("a sample renamed to a hook", "git init -q r && mv r/.git/hooks/pre-commit.sample r/.git/hooks/pre-commit".to_string()),
        ("a symlink hook", "git init -q r && ln -s /bin/true r/.git/hooks/pre-commit".to_string()),
        ("a .git file", "mkdir -p r && echo 'gitdir: ../gd' > r/.git".to_string()),
        ("--separate-git-dir", "git init -q --separate-git-dir=gd r".to_string()),
        ("a directory renamed to .git", "mkdir -p r d && mv d r/.git".to_string()),
    ] {
        let _ = std::fs::remove_dir_all(root.join("r"));
        let out = run(&root, &script);
        assert!(!out.status.success(), "{what}: succeeded");
        if root.join("r/.git/config").is_file() {
            let cfg = std::fs::read_to_string(root.join("r/.git/config")).unwrap();
            assert!(!cfg.contains("fsmonitor") && !cfg.contains("hooksPath") && !cfg.contains("include"), "{what}: {cfg}");
        }
        assert!(!root.join("r/.git/hooks/pre-commit").exists(), "{what}");
        assert!(!root.join("r/.git").is_file(), "{what}");
    }
    assert!(!pw.exists());
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_refused_config_is_named_on_stderr() {
    let root = scratch("said");
    if !git() || !guarded(&root) {
        eprintln!("skipped: no git, or no trust-handoff guard on this host");
        return;
    }
    let out = run(&root, "git init -q r && git -C r config core.fsmonitor true");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("core.fsmonitor") && err.contains("r/.git/config"), "{err}");
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_repository_that_existed_before_the_run_keeps_its_config_closed() {
    let root = scratch("existing");
    if !git() || !guarded(&root) {
        eprintln!("skipped: no git, or no trust-handoff guard on this host");
        return;
    }
    let st = Command::new("git").args(["init", "-q"]).arg(root.join("old")).status().unwrap();
    assert!(st.success());
    let before = std::fs::read(root.join("old/.git/config")).unwrap();
    // A key the check would let into a new repository: refused here anyway.
    let out = run(&root, "git -C old config user.name x");
    assert!(!out.status.success());
    assert_eq!(std::fs::read(root.join("old/.git/config")).unwrap(), before);
    // `commondir` would point git at another config and other hooks.
    let out = run(&root, "echo ../../elsewhere > old/.git/commondir");
    assert!(!out.status.success());
    assert!(!root.join("old/.git/commondir").exists(), "the placeholder is gone after the run");
    // And git keeps working there (a placeholder `commondir` holds `.`).
    let out = run(&root, "echo x > old/f && git -C old add f && git -C old -c user.name=a -c user.email=a@b commit -qm m");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let _ = std::fs::remove_dir_all(root);
}

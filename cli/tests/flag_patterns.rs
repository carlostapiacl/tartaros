//! A path flag or a policy-file entry with `*` or `?` is a pattern, read as
//! `--settings` reads one. Until 0.1.0-alpha.28 `--write-deny '<root>/**/.x'`
//! was taken as the literal path `<root>/**/.x`, which never exists, and the run
//! wrote `<root>/pkg/.x/b.md` and exited 0. A deny pattern is now held on macOS
//! and held or refused (exit 78) on Linux exactly as a settings `denyWrite`; a
//! grant (`--write`, `--read-allow`) with a pattern is refused (exit 78).
#![cfg(unix)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

fn workspace(tag: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("tartaros-flag-patterns-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let ws = dir.join("ws");
    for d in ["pkg/.zzz", "src", "[WIP] p/keep"] {
        std::fs::create_dir_all(ws.join(d)).unwrap();
    }
    for f in ["pkg/.zzz/a.md", "src/f.txt", "src/k.pem", "[WIP] p/keep/f"] {
        std::fs::write(ws.join(f), "before\n").unwrap();
    }
    let ws = std::fs::canonicalize(&ws).unwrap();
    (dir, ws)
}

fn run(args: &[&str], script: &str) -> Output {
    Command::new(BIN).arg("run").args(args).args(["--", "sh", "-c", script]).output().unwrap()
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

#[test]
fn a_write_deny_pattern_holds_what_it_names() {
    let (dir, ws) = workspace("wd");
    let w = s(&ws);
    let (dirpat, inner) = (format!("{w}/**/.zzz"), format!("{w}/**/.zzz/**"));
    let out = run(
        &["--write", &w, "--write-deny", &dirpat, "--write-deny", &inner],
        &format!("echo pwned >> '{w}/pkg/.zzz/a.md'; echo pwned > '{w}/pkg/.zzz/b.md'; echo ok >> '{w}/src/f.txt'"),
    );
    assert!(out.status.success(), "run failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read_to_string(ws.join("pkg/.zzz/a.md")).unwrap(), "before\n", "an existing match was written");
    assert!(!ws.join("pkg/.zzz/b.md").exists(), "a new file in an existing match was created");
    assert_eq!(std::fs::read_to_string(ws.join("src/f.txt")).unwrap(), "before\nok\n", "an ordinary file is not writable");

    // macOS: a match that does not exist yet is held too (Linux holds a new one
    // only where the trust-handoff set holds that name, docs/limits.md).
    #[cfg(target_os = "macos")]
    {
        let out = run(&["--write", &w, "--write-deny", &dirpat], &format!("mkdir -p '{w}/new/.zzz'"));
        assert!(!out.status.success(), "a new .zzz was created");
        assert!(!ws.join("new/.zzz").exists());
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_policy_file_deny_pattern_is_read_the_same_way() {
    let (dir, ws) = workspace("cfg");
    let w = s(&ws);
    let cfg = dir.join("policy.toml");
    std::fs::write(&cfg, format!("writable_roots = [\"{w}\"]\nwrite_denies = [\"{w}/**/.zzz\", \"{w}/**/.zzz/**\"]\n")).unwrap();
    let out = run(&["--config", &s(&cfg)], &format!("echo pwned >> '{w}/pkg/.zzz/a.md'; echo ok >> '{w}/src/f.txt'"));
    assert!(out.status.success(), "run failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read_to_string(ws.join("pkg/.zzz/a.md")).unwrap(), "before\n");
    assert_eq!(std::fs::read_to_string(ws.join("src/f.txt")).unwrap(), "before\nok\n");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_grant_with_a_pattern_is_refused() {
    let (dir, ws) = workspace("grant");
    let w = s(&ws);
    for args in [
        vec!["--write".to_string(), format!("{w}/*")],
        vec!["--write".to_string(), w.clone(), "--read-allow".to_string(), format!("{w}/src/?.txt")],
    ] {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run(&a, "true");
        assert_eq!(out.status.code(), Some(125), "{args:?} was not refused");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("glob pattern") && err.contains(a[a.len() - 2]), "{args:?}: {err}");
    }
    let cfg = dir.join("policy.toml");
    std::fs::write(&cfg, format!("writable_roots = [\"{w}/*\"]\n")).unwrap();
    let out = run(&["--config", &s(&cfg)], "true");
    assert_eq!(out.status.code(), Some(125), "a writable_roots pattern was not refused");
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn a_single_star_or_read_pattern_is_held_on_macos_and_refused_on_linux() {
    let (dir, ws) = workspace("single");
    let w = s(&ws);
    let write_star = run(&["--write", &w, "--write-deny", &format!("{w}/src/*.txt")], &format!("echo pwned >> '{w}/src/f.txt'"));
    let read_any = run(&["--write", &w, "--read-deny", &format!("{w}/**/*.pem")], &format!("cat '{w}/src/k.pem'"));
    #[cfg(target_os = "macos")]
    {
        assert!(!write_star.status.success(), "src/*.txt was written");
        assert_eq!(std::fs::read_to_string(ws.join("src/f.txt")).unwrap(), "before\n");
        assert!(!read_any.status.success(), "**/*.pem was read");
        assert!(!String::from_utf8_lossy(&read_any.stdout).contains("before"));
    }
    #[cfg(not(target_os = "macos"))]
    {
        assert_eq!(write_star.status.code(), Some(125), "a single-* write deny was not refused");
        assert!(String::from_utf8_lossy(&write_star.stderr).contains("--write-deny"));
        assert_eq!(read_any.status.code(), Some(125), "an any-depth read deny was not refused");
        assert!(String::from_utf8_lossy(&read_any.stderr).contains("--read-deny"));
        assert_eq!(std::fs::read_to_string(ws.join("src/f.txt")).unwrap(), "before\n");
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn brackets_alone_stay_a_literal_name() {
    let (dir, ws) = workspace("brackets");
    let w = s(&ws);
    let keep = format!("{w}/[WIP] p/keep");
    let out = run(&["--write", &w, "--write-deny", &keep], &format!("echo pwned >> '{keep}/f'; echo ok >> '{w}/src/f.txt'"));
    assert!(out.status.success(), "run failed: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(std::fs::read_to_string(ws.join("[WIP] p/keep/f")).unwrap(), "before\n");
    assert_eq!(std::fs::read_to_string(ws.join("src/f.txt")).unwrap(), "before\nok\n");
    let _ = std::fs::remove_dir_all(dir);
}

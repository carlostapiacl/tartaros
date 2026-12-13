//! Every `--profile` makes the usual credential locations unreadable by default;
//! `--read-allow` drops one (the same path) or re-opens a branch of it. Without a
//! profile nothing is denied by default.

use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

fn fake_home(name: &str) -> PathBuf {
    let home = std::env::temp_dir().join(format!("tartaros-profile-secrets-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    for dir in [".ssh", ".aws", ".config/gh", "work"] {
        std::fs::create_dir_all(home.join(dir)).unwrap();
    }
    std::fs::write(home.join(".ssh/id_ed25519"), "SENTINEL-KEY\n").unwrap();
    std::fs::write(home.join(".ssh/known_hosts"), "example.com ssh-ed25519 AAAA\n").unwrap();
    std::fs::write(home.join(".aws/credentials"), "SENTINEL-AWS\n").unwrap();
    std::fs::write(home.join(".netrc"), "SENTINEL-NETRC\n").unwrap();
    // Absent on purpose: .gnupg, .kube, .docker/config.json, .npmrc, .pypirc, ...
    std::fs::canonicalize(&home).unwrap()
}

fn read_denied(home: &Path, args: &[&str]) -> Vec<String> {
    let out = Command::new(BIN)
        .env("HOME", home)
        .args(["explain", "--json", "--write"])
        .arg(home.join("work"))
        .args(args)
        .output()
        .unwrap();
    // explain prints the policy even when the run would be refused (hostile-code
    // and multi-tenant exit 1 on macOS, where Seatbelt cannot isolate PIDs).
    let policy: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    policy["filesystem"]["read_denied"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect()
}

#[test]
fn profiles_deny_existing_credential_paths_and_read_allow_drops_one() {
    let home = fake_home("explain");
    let s = |rel: &str| home.join(rel).to_string_lossy().into_owned();

    for profile in ["local-agent", "hostile-code", "multi-tenant"] {
        let denied = read_denied(&home, &["--profile", profile]);
        for rel in [".ssh", ".aws", ".config/gh", ".netrc"] {
            assert!(denied.contains(&s(rel)), "{profile}: {rel} not denied: {denied:?}");
        }
        assert!(!denied.contains(&s(".gnupg")), "{profile}: absent path denied: {denied:?}");
    }

    // No profile: unchanged, nothing denied by default.
    assert!(read_denied(&home, &[]).is_empty());

    // The same path as --read-allow drops that default only.
    let denied = read_denied(&home, &["--profile", "local-agent", "--read-allow", &s(".ssh")]);
    assert!(!denied.contains(&s(".ssh")), "{denied:?}");
    assert!(denied.contains(&s(".aws")), "{denied:?}");

    // A path inside keeps the deny (the allow re-opens only that branch).
    let denied = read_denied(&home, &["--profile", "local-agent", "--read-allow", &s(".ssh/known_hosts")]);
    assert!(denied.contains(&s(".ssh")), "{denied:?}");

    std::fs::remove_dir_all(home).unwrap();
}

#[test]
fn a_profile_run_cannot_read_the_key_but_reads_a_reopened_branch() {
    let home = fake_home("run");
    let out = Command::new(BIN)
        .env("HOME", &home)
        .args(["run", "--profile", "local-agent", "--write"])
        .arg(home.join("work"))
        .arg("--read-allow")
        .arg(home.join(".ssh/known_hosts"))
        .args([
            "--",
            "/bin/sh",
            "-c",
            r#"cat "$HOME/.ssh/id_ed25519" "$HOME/.aws/credentials" "$HOME/.netrc" 2>/dev/null; cat "$HOME/.ssh/known_hosts""#,
        ])
        .output()
        .unwrap();
    std::fs::remove_dir_all(&home).unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("SENTINEL"), "a credential was read: {stdout}");
    assert!(stdout.contains("example.com ssh-ed25519"), "known_hosts not re-opened: {stdout}\n{}", String::from_utf8_lossy(&out.stderr));
}

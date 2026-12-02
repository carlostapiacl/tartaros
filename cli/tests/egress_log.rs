//! `--egress-log FILE`: the egress broker's decisions as JSON lines, without the
//! effect collectors `--log` turns on. A launcher reads the refused hosts from
//! here (seisin turns them into walls) instead of parsing stderr.
#![cfg(unix)]

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

#[test]
fn a_refused_host_is_a_json_line_in_the_egress_log() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("skipped: no curl");
        return;
    }
    let dir = std::env::temp_dir().join(format!("tartaros-egress-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("egress.jsonl");
    let out = Command::new(BIN)
        .args(["run", "--write"])
        .arg(&dir)
        .args(["--allow-domain", "allowed.invalid", "--egress-log"])
        .arg(&log)
        .args(["--", "/bin/sh", "-c", "curl -s -o /dev/null --max-time 5 https://refused.invalid/; true"])
        .output()
        .expect("run tartaros");
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read_to_string(&log).unwrap_or_default();
    let refused: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .filter(|v: &serde_json::Value| v["outcome"] == "denied")
        .collect();
    assert!(
        refused.iter().any(|v| v["axis"] == "network" && v["target"].as_str().is_some_and(|t| t.starts_with("refused.invalid"))),
        "no refusal of refused.invalid in {text:?}"
    );
    let _ = std::fs::remove_dir_all(dir);
}

/// NET-01 under --strict: without root there is no scoped egress namespace, and the
/// loopback broker would leave a port grant reachable on any host. Strict refuses it.
#[cfg(target_os = "linux")]
#[test]
fn strict_refuses_the_loopback_broker_without_root() {
    if unsafe { libc_geteuid() } == 0 {
        eprintln!("skipped: root gets the scoped namespace");
        return;
    }
    let dir = std::env::temp_dir().join(format!("tartaros-net01-strict-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(BIN)
        .args(["run", "--strict", "--write"])
        .arg(&dir)
        .args(["--allow-domain", "allowed.invalid", "--", "/bin/sh", "-c", "touch ran"])
        .current_dir(&dir)
        .output()
        .expect("run tartaros");
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{err}");
    assert!(err.contains("NET-01"), "{err}");
    assert!(!dir.join("ran").exists(), "the command ran");
    let explain = Command::new(BIN)
        .args(["explain", "--strict", "--allow-domain", "allowed.invalid"])
        .output()
        .expect("run tartaros explain");
    assert!(String::from_utf8_lossy(&explain.stdout).contains("strict mode: run aborts"));
    let _ = std::fs::remove_dir_all(dir);
}

/// An srt settings file sets strict for its own mapping, but does not ask for it:
/// the loopback broker still runs, with the NET-01 warning (seisin runs this way).
#[cfg(target_os = "linux")]
#[test]
fn a_settings_file_alone_keeps_the_loopback_broker() {
    if unsafe { libc_geteuid() } == 0 {
        eprintln!("skipped: root gets the scoped namespace");
        return;
    }
    let dir = std::env::temp_dir().join(format!("tartaros-net01-settings-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let settings = dir.join("srt.json");
    std::fs::write(
        &settings,
        serde_json::json!({
            "network": {"allowedDomains": ["allowed.invalid"], "deniedDomains": []},
            "filesystem": {"denyRead": [], "allowWrite": [dir.to_str().unwrap()], "denyWrite": []}
        })
        .to_string(),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args(["run", "--settings"])
        .arg(&settings)
        .args(["--", "/bin/sh", "-c"])
        .arg(format!("touch {}/ran", dir.display()))
        .output()
        .expect("run tartaros");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert!(err.contains("NET-01"), "{err}");
    assert!(dir.join("ran").exists(), "the command did not run");
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(target_os = "linux")]
extern "C" {
    #[link_name = "geteuid"]
    fn libc_geteuid() -> u32;
}

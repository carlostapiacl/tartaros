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

/// Whether this host gives a run its own network namespace, as `explain` reports.
#[cfg(target_os = "linux")]
fn own_netns() -> bool {
    let out = Command::new(BIN)
        .args(["explain", "--allow-domain", "allowed.invalid"])
        .output()
        .expect("run tartaros explain");
    String::from_utf8_lossy(&out.stdout).contains("egress scope: the agent's own network namespace")
}

/// NET-01: where the host allows a network namespace (root, or user namespaces),
/// --allow-domain runs there under --strict, and the agent sees no interface but
/// loopback: no route to anything but the broker. Where it does not, strict
/// refuses the loopback broker, whose port grant reaches any host.
#[cfg(target_os = "linux")]
#[test]
fn strict_allow_domain_runs_in_its_own_network_namespace_or_refuses() {
    let dir = std::env::temp_dir().join(format!("tartaros-net01-strict-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(BIN)
        .args(["run", "--strict", "--write"])
        .arg(&dir)
        .args(["--allow-domain", "allowed.invalid", "--", "/bin/sh", "-c", "cat /proc/net/dev > ifaces; env > env"])
        .current_dir(&dir)
        .output()
        .expect("run tartaros");
    let err = String::from_utf8_lossy(&out.stderr);
    if own_netns() {
        assert!(out.status.success(), "{err}");
        assert!(err.contains("NET-01 closed"), "{err}");
        let ifaces = std::fs::read_to_string(dir.join("ifaces")).unwrap();
        let names: Vec<_> = ifaces.lines().skip(2).filter_map(|l| l.split(':').next()).map(str::trim).collect();
        assert_eq!(names, ["lo"], "{ifaces}");
        let env = std::fs::read_to_string(dir.join("env")).unwrap();
        assert!(env.lines().any(|l| l.starts_with("HTTPS_PROXY=http://127.0.0.1:")), "{env}");
    } else {
        assert_eq!(out.status.code(), Some(125), "{err}");
        assert!(err.contains("NET-01"), "{err}");
        assert!(!dir.join("ifaces").exists(), "the command ran");
        let explain = Command::new(BIN)
            .args(["explain", "--strict", "--allow-domain", "allowed.invalid"])
            .output()
            .expect("run tartaros explain");
        assert!(String::from_utf8_lossy(&explain.stdout).contains("strict mode: run aborts"));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The broker is reached through the listener the child bound in its own
/// namespace: a request to a refused host gets the broker's 403, not a timeout.
#[cfg(target_os = "linux")]
#[test]
fn the_bridged_broker_answers_inside_the_namespace() {
    if !own_netns() || Command::new("curl").arg("--version").output().is_err() {
        eprintln!("skipped: no network namespace here, or no curl");
        return;
    }
    let dir = std::env::temp_dir().join(format!("tartaros-net01-bridge-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(BIN)
        .args(["run", "--write"])
        .arg(&dir)
        .args(["--allow-domain", "allowed.invalid", "--", "/bin/sh", "-c"])
        .arg("curl -s -o /dev/null -w '%{http_connect}' --max-time 5 https://refused.invalid/ > code; true")
        .current_dir(&dir)
        .output()
        .expect("run tartaros");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{err}");
    assert_eq!(std::fs::read_to_string(dir.join("code")).unwrap().trim(), "403", "{err}");
    let _ = std::fs::remove_dir_all(dir);
}

/// An srt settings file sets strict for its own mapping, but does not ask for it:
/// where the host allows no network namespace, the loopback broker still runs,
/// with the NET-01 warning (seisin runs this way).
#[cfg(target_os = "linux")]
#[test]
fn a_settings_file_alone_keeps_the_loopback_broker() {
    if own_netns() || unsafe { libc_geteuid() } == 0 {
        eprintln!("skipped: this host gives the run its own network namespace");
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

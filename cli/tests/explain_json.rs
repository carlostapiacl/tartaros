//! `tartaros explain --json`: the same answer as the text, for a program. A
//! launcher reads the trust-handoff set and the egress allow-list from here
//! instead of parsing the text, and a value given with `--env KEY=VALUE` is
//! never in it (explain output lands in logs).

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

#[test]
fn explain_json_is_the_policy_as_data_with_no_env_values() {
    let dir = std::env::temp_dir().join(format!("tartaros-explain-json-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(BIN)
        .args(["explain", "--json", "--write"])
        .arg(&dir)
        .args(["--allow-domain", "example.com", "--env", "SECRETISH=hunter2-value", "--env", "KEEP"])
        .output()
        .expect("run tartaros");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("not JSON ({e}): {stdout}"));
    assert_eq!(v["network"]["allowed_domains"][0], "example.com");
    assert!(v["filesystem"]["writable_roots"][0].as_str().unwrap().contains("tartaros-explain-json"));
    let names: Vec<&str> = v["trust_handoff"]["names"].as_array().unwrap().iter().filter_map(|x| x.as_str()).collect();
    assert!(names.contains(&".claude/settings.json") && names.contains(&".mcp.json"), "{names:?}");
    assert_eq!(v["environment"]["passthrough"], serde_json::json!(["SECRETISH", "KEEP"]));
    assert!(!stdout.contains("hunter2-value"), "an --env value must never be printed: {stdout}");
    assert_eq!(v["tool"]["version"], env!("CARGO_PKG_VERSION"));
    let _ = std::fs::remove_dir_all(dir);
}

/// `handoffScratch` in a settings file — the path a launcher uses — reaches the
/// policy, says so in explain, and a run under it lets `git init` write its hooks
/// in the scratch root while the repo's own `.git/hooks` stays refused.
#[test]
#[cfg(target_os = "macos")]
fn a_settings_file_hands_a_scratch_root_through() {
    let base = std::env::temp_dir().join(format!("tartaros-scratch-settings-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let tmp = base.join("run/tmp");
    std::fs::create_dir_all(repo.join(".git/hooks")).unwrap();
    std::fs::create_dir_all(&tmp).unwrap();
    let settings = base.join("settings.json");
    std::fs::write(&settings, serde_json::json!({
        "filesystem": { "allowWrite": [repo, tmp], "handoffScratch": [tmp] },
        "network": { "allowedDomains": [] },
    }).to_string()).unwrap();
    let out = Command::new(BIN).args(["explain", "--json", "--settings"]).arg(&settings).output().unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    assert!(v["trust_handoff"]["scratch"][0].as_str().unwrap().ends_with("run/tmp"), "{v}");
    let script = format!("cd {} && /usr/bin/git init -q t 2>/dev/null && test -f t/.git/config", tmp.display());
    let run = |s: &str| Command::new(BIN).current_dir(&repo).args(["run", "--settings"]).arg(&settings)
        .args(["--", "/bin/sh", "-c", s]).output().unwrap();
    let ok = run(&script);
    assert!(ok.status.success(), "git init in the scratch root: {}", String::from_utf8_lossy(&ok.stderr));
    assert!(String::from_utf8_lossy(&ok.stderr).contains("--handoff-scratch"), "the opening is said at start");
    let no = run(&format!("echo x > {}", repo.join(".git/hooks/pre-commit").display()));
    assert!(!no.status.success());
    let _ = std::fs::remove_dir_all(base);
}

/// The trust-handoff guard is on unless the flag or the policy-file key turns it
/// off, and both say so the same way: `nested_checked` in `--json`, and on Linux
/// the text names the flag.
#[test]
fn allow_nested_handoff_turns_the_guard_off_by_flag_or_by_file() {
    let dir = std::env::temp_dir().join(format!("tartaros-nested-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg = dir.join("policy.toml");
    std::fs::write(&cfg, "protect_nested_handoff = false\n").unwrap();
    let json = |extra: &[&str]| -> serde_json::Value {
        let out = Command::new(BIN).args(["explain", "--json", "--write"]).arg(&dir).args(extra).output().unwrap();
        serde_json::from_slice(&out.stdout).unwrap()
    };
    assert_eq!(json(&[])["trust_handoff"]["nested_checked"], true);
    assert_eq!(json(&["--allow-nested-handoff"])["trust_handoff"]["nested_checked"], false);
    assert_eq!(json(&["--config", cfg.to_str().unwrap()])["trust_handoff"]["nested_checked"], false);
    if cfg!(target_os = "linux") {
        let out = Command::new(BIN).args(["explain", "--allow-nested-handoff", "--write"]).arg(&dir).output().unwrap();
        assert!(String::from_utf8_lossy(&out.stdout).contains("NOT CHECKED below the top level (--allow-nested-handoff)"));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// `confinement.readonly`: each write deny, as given, with whether this run holds
/// it and what holding it costs (goose#12805). A launcher matches its own paths
/// against `path`, so the path comes back exactly as passed. Where Linux has no
/// mount namespace the carve holds it, and the note names the writable root in
/// which nothing new can be created; with the bind mounts, or on macOS, there is
/// no cost to report.
#[test]
fn explain_json_reports_each_write_deny_as_held_with_its_cost() {
    let dir = std::env::temp_dir().join(format!("tartaros-readonly-held-{}", std::process::id()));
    let hooks = dir.join("hooks");
    std::fs::create_dir_all(&hooks).unwrap();
    let absent = dir.join("not-yet/deep");
    let out = Command::new(BIN)
        .args(["explain", "--json", "--write"])
        .arg(&dir)
        .arg("--write-deny")
        .arg(&hooks)
        .arg("--write-deny")
        .arg(&absent)
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stderr)));
    let c = &v["confinement"];
    eprintln!("{}", serde_json::to_string_pretty(c).unwrap());
    // linux-userns.yml says which strategy its host gets: the carve where user
    // namespaces are restricted, the bind mounts where they are open.
    let expect_cost = std::env::var("TARTAROS_EXPECT_CARVE").ok().map(|v| v == "true");
    let readonly = c["readonly"].as_array().unwrap_or_else(|| panic!("no readonly: {c}"));
    for want in [&hooks, &absent] {
        let entry = readonly.iter().find(|e| e["path"] == want.display().to_string()).unwrap_or_else(|| panic!("{} missing: {c}", want.display()));
        assert_eq!(entry["held"], c["active"], "{entry}");
        if let Some(cost) = expect_cost {
            assert_eq!(entry["note"].is_string(), cost, "TARTAROS_EXPECT_CARVE={cost}: {entry}");
        }
        match entry["note"].as_str() {
            None => assert!(entry["note"].is_null(), "{entry}"),
            Some(note) => {
                assert!(cfg!(target_os = "linux"), "only the Linux carve has a cost: {note}");
                assert!(note.starts_with("nothing new can be created in ") && note.contains("tartaros-readonly-held"), "{note}");
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

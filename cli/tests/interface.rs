//! The interface contract (docs/interface.md): what a launcher relies on from one
//! release to the next. Each test fails on a change to the surface that is not
//! made in the document and the published schemas too.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");
const DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../docs");

fn tmp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("tartaros-interface-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn tartaros(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("run tartaros")
}

fn schema(name: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(format!("{DOCS}/schema/{name}/v1.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn assert_valid(schema: &serde_json::Value, doc: &serde_json::Value) {
    let v = jsonschema::draft202012::new(schema).expect("a valid JSON Schema");
    let errors: Vec<String> = v.iter_errors(doc).map(|e| format!("{} at {}", e, e.instance_path())).collect();
    assert!(errors.is_empty(), "{errors:#?}\nin {doc:#}");
}

/// Every field the document has is one the schema describes: a reader ignores
/// unknown fields, but tartaros does not emit one without publishing it.
fn assert_described(schema: &serde_json::Value, doc: &serde_json::Value, at: &str) {
    let schema = match schema.get("$ref").and_then(|r| r.as_str()) {
        Some(_) => return,
        None => schema,
    };
    if let (Some(props), Some(obj)) = (schema.get("properties").and_then(|p| p.as_object()), doc.as_object()) {
        for (k, v) in obj {
            let sub = props.get(k).unwrap_or_else(|| panic!("{at}.{k} is emitted and not in the published schema"));
            assert_described(sub, v, &format!("{at}.{k}"));
        }
    }
    if let (Some(items), Some(arr)) = (schema.get("items"), doc.as_array()) {
        for v in arr {
            assert_described(items, v, &format!("{at}[]"));
        }
    }
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("not JSON ({e}): {}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)))
}

/// `tartaros schema NAME` prints the published file byte for byte, and its `$id`
/// is the URL it is published at.
#[test]
fn the_binary_prints_the_published_schemas() {
    for name in ["explain", "settings", "effect"] {
        let out = tartaros(&["schema", name]);
        assert!(out.status.success());
        let published = std::fs::read_to_string(format!("{DOCS}/schema/{name}/v1.json")).unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), published, "{name}");
        assert_eq!(
            schema(name)["$id"],
            format!("https://carlostapiacl.github.io/tartaros/schema/{name}/v1.json"),
        );
    }
    assert_eq!(tartaros(&["schema", "nope"]).status.code(), Some(2));
}

/// `explain --json` follows its schema, for a policy that runs and for one this
/// host refuses, and says which schema it follows.
#[test]
fn explain_json_follows_its_schema() {
    let dir = tmp("explain");
    let d = dir.to_str().unwrap();
    let s = schema("explain");
    let ok = tartaros(&["explain", "--json", "--write", d, "--allow-domain", "example.com", "--env", "K=secret-value",
        "--write-deny", &format!("{d}/locked"), "--max-cpu", "60", "--timeout", "30"]);
    assert_eq!(ok.status.code(), Some(0), "{}", String::from_utf8_lossy(&ok.stderr));
    let v = json(&ok);
    assert_valid(&s, &v);
    assert_described(&s, &v, "");
    assert_eq!(v["$schema"], s["$id"]);
    assert_eq!(v["tool"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(v["confinement"]["active"], true);
    assert_eq!(v["network"]["egress"], "allowlist");
    assert!(!String::from_utf8_lossy(&ok.stdout).contains("secret-value"));
    assert!(v["enforcement"].as_array().unwrap().iter().any(|e| e["code"] == "filesystem" && e["level"] == "guaranteed"));
    // A write-deny pattern macOS holds is listed as given.
    if cfg!(target_os = "macos") {
        let pat = format!("{d}/*.lock");
        let v = json(&tartaros(&["explain", "--json", "--write", d, "--write-deny", &pat]));
        assert!(v["confinement"]["readonly"].as_array().unwrap().iter().any(|r| r["path"].as_str().is_some_and(|x| x.ends_with("/*.lock"))), "{v:#}");
    }

    // Refused: no writable root. `active` is false with the reason, exit 1.
    let no = tartaros(&["explain", "--json"]);
    assert_eq!(no.status.code(), Some(1));
    let v = json(&no);
    assert_valid(&s, &v);
    assert_eq!(v["confinement"]["active"], false);
    assert!(v["confinement"]["refused"].is_string());
    let _ = std::fs::remove_dir_all(dir);
}

/// What `explain` reports as refused is what `run` refuses: a launcher asks
/// `explain --json` first and trusts the answer. Every case gets the JSON
/// document (valid against the schema, `active` false, a reason) and exit 1,
/// and `run` exits 125 without running anything.
#[test]
#[cfg(unix)]
fn explain_and_run_agree_on_a_refusal() {
    let dir = tmp("agree");
    let d = dir.to_str().unwrap().to_string();
    let s = schema("explain");
    let file = |name: &str, v: serde_json::Value| -> String {
        let f = dir.join(name);
        std::fs::write(&f, v.to_string()).unwrap();
        f.to_str().unwrap().to_string()
    };
    let denied = file("denied.json", serde_json::json!({ "filesystem": { "allowWrite": [&d] }, "network": { "deniedDomains": ["evil.com"] } }));
    let unknown = file("unknown.json", serde_json::json!({ "filesystem": { "allowWrite": [&d] }, "tartaros": { "nope": 1 } }));
    let mut cases: Vec<Vec<String>> = vec![
        vec!["--settings".into(), denied],
        vec!["--settings".into(), unknown],
        vec!["--write".into(), d.clone(), "--net".into(), "--allow-domain".into(), "example.com".into()],
        vec!["--write".into(), d.clone(), "--allow-domain".into(), "example.com".into(), "--allow-request".into(), "GET example.org".into()],
        vec!["--write".into(), d.clone(), "--ssh-key".into(), "/nonexistent/key".into()],
        vec!["--write".into(), d.clone(), "--log".into(), "/nonexistent/dir/x.log".into()],
    ];
    // macOS cannot hold a memory cap; Linux cannot hold a single-* write deny.
    if cfg!(target_os = "macos") {
        cases.push(vec!["--write".into(), d.clone(), "--max-mem".into(), "1000000000".into()]);
        cases.push(vec!["--write".into(), d.clone(), "--ssh-agent".into()]);
    } else {
        cases.push(vec!["--write".into(), d.clone(), "--write-deny".into(), "/tmp/x*".into()]);
    }
    for case in &cases {
        let mut e: Vec<&str> = vec!["explain", "--json"];
        e.extend(case.iter().map(String::as_str));
        let out = Command::new(BIN).args(&e).env_remove("SSH_AUTH_SOCK").output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{case:?}: {}", String::from_utf8_lossy(&out.stderr));
        let v = json(&out);
        assert_valid(&s, &v);
        assert_eq!(v["confinement"]["active"], false, "{case:?}");
        assert!(v["confinement"]["refused"].as_str().is_some_and(|r| !r.is_empty()), "{case:?}");
        let mut r: Vec<&str> = vec!["run"];
        r.extend(case.iter().map(String::as_str));
        r.extend(["--", "/bin/sh", "-c", "touch ran"]);
        let out = Command::new(BIN).args(&r).current_dir(&dir).env_remove("SSH_AUTH_SOCK").output().unwrap();
        assert_eq!(out.status.code(), Some(125), "{case:?}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(!dir.join("ran").exists(), "{case:?} ran");
    }
    // And the other way: what `run` takes, `explain` takes.
    for case in [vec!["--write", &d, "--snapshot", "--snapshot-exclude", "target"], vec!["--private-tmp"]] {
        let mut e = vec!["explain", "--json"];
        e.extend(case.iter().copied());
        let out = tartaros(&e);
        assert_eq!(out.status.code(), Some(0), "{case:?}: {}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(json(&out)["confinement"]["active"], true, "{case:?}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The exit codes of `run` (docs/interface.md § Exit codes).
#[test]
#[cfg(unix)]
fn run_exit_codes_follow_env_and_timeout() {
    let dir = tmp("exit");
    let d = dir.to_str().unwrap();
    let run = |cmd: &[&str]| {
        let mut a = vec!["run", "--write", d, "--"];
        a.extend(cmd);
        tartaros(&a).status.code()
    };
    assert_eq!(run(&["/bin/sh", "-c", "exit 7"]), Some(7), "the command's own code");
    assert_eq!(run(&["/bin/sh", "-c", "kill -TERM $$"]), Some(128 + 15), "128 + the signal");
    assert_eq!(run(&["/nonexistent/command"]), Some(127));
    assert_eq!(run(&["tartaros-no-such-command"]), Some(127), "looked up on PATH");
    let noexec = dir.join("noexec");
    std::fs::write(&noexec, "#!/bin/sh\n").unwrap();
    assert_eq!(run(&[noexec.to_str().unwrap()]), Some(126));
    let badinterp = dir.join("badinterp");
    std::fs::write(&badinterp, "#!/nonexistent/interpreter\n").unwrap();
    std::fs::set_permissions(&badinterp, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert_eq!(run(&[badinterp.to_str().unwrap()]), Some(127), "a #! interpreter that is not there");
    assert_eq!(run(&[""]), Some(127));
    // `--env PATH` after `--env PATH=…` gives the command the launcher's PATH back.
    assert_eq!(tartaros(&["run", "--write", d, "--env", "PATH=/nonexistent", "--env", "PATH", "--", "true"]).status.code(), Some(0));
    assert_eq!(tartaros(&["run", "--write", d, "--env", "PATH=/nonexistent", "--", "true"]).status.code(), Some(127));
    assert_eq!(tartaros(&["run", "--write", d, "--timeout", "1", "--", "/bin/sleep", "10"]).status.code(), Some(124));
    {
        use std::os::unix::ffi::OsStrExt;
        let bad = std::ffi::OsStr::from_bytes(b"/tmp/\xff");
        let code = Command::new(BIN).arg("run").arg("--write").arg(bad).args(["--", "true"]).status().unwrap().code();
        assert_eq!(code, Some(125), "an argument that is not UTF-8");
    }
    assert_eq!(tartaros(&["run", "--no-such-flag", "--", "/bin/true"]).status.code(), Some(125), "a bad command line");
    assert_eq!(tartaros(&["run", "--write", d]).status.code(), Some(125), "no `--`");
    // Other subcommands: 0, 1, 2.
    assert_eq!(tartaros(&["explain", "--no-such-flag"]).status.code(), Some(2));
    let _ = std::fs::remove_dir_all(dir);
}

/// Every flag `tartaros help` lists is in docs/interface.md, and every flag the
/// document names exists: a flag cannot appear or go without the document.
#[test]
fn every_flag_is_documented_and_every_documented_flag_exists() {
    let flags = |text: &str| -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for (i, _) in text.match_indices("--") {
            let rest = &text[i + 2..];
            let name: String = rest.chars().take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-').collect();
            let before = text[..i].chars().last();
            if name.len() > 1 && !name.ends_with('-') && before.is_none_or(|c| !c.is_ascii_alphanumeric() && c != '-') {
                out.insert(format!("--{name}"));
            }
        }
        out
    };
    let help = String::from_utf8(tartaros(&["help"]).stdout).unwrap();
    let doc = std::fs::read_to_string(format!("{DOCS}/interface.md")).unwrap();
    let section = |start: &str, end: &str| -> String {
        let s = doc.find(start).unwrap_or_else(|| panic!("no section {start}"));
        let e = doc[s..].find(end).map(|e| s + e).unwrap_or(doc.len());
        doc[s..e].to_string()
    };
    // tartaros's own flags: the first column of the table and the paragraph
    // after it (the other columns name other tools' flags).
    let flag_section = section("## Flags", "\n## ");
    let mut own = String::new();
    for line in flag_section.lines().filter(|l| l.starts_with("| `--")) {
        own.push_str(line.split('|').nth(1).unwrap_or(""));
        own.push('\n');
    }
    let rest = flag_section.find("The rest:").expect("the paragraph of the other flags");
    own.push_str(flag_section[rest..].split("\n\n").next().unwrap());
    let documented = flags(&own);
    // Flags of other subcommands, of the help itself, and `systemd --user` in a
    // description are not run's options.
    let not_options = ["--help", "--version", "--print", "--dry-run", "--json", "--user"];
    let listed: BTreeSet<String> = flags(&help).into_iter().filter(|f| !not_options.contains(&f.as_str())).collect();
    let undocumented: Vec<_> = listed.difference(&documented).collect();
    let gone: Vec<_> = documented.difference(&listed).filter(|f| !not_options.contains(&f.as_str())).collect();
    assert!(undocumented.is_empty(), "flags missing from docs/interface.md § Flags: {undocumented:?}");
    assert!(gone.is_empty(), "docs/interface.md names flags `tartaros help` does not list: {gone:?}");
}

/// Every field of the settings schema is read by tartaros (a field it does not
/// read would be refused as unknown), an unknown field is refused, and a file
/// in the new shape validates.
#[test]
fn the_settings_schema_is_what_tartaros_reads() {
    let dir = tmp("settings");
    let d = dir.to_str().unwrap();
    let s = schema("settings");
    let explain = |settings: &serde_json::Value| -> Output {
        let f = dir.join("settings.json");
        std::fs::write(&f, settings.to_string()).unwrap();
        tartaros(&["explain", "--json", "--settings", f.to_str().unwrap()])
    };
    let unknown = |out: &Output| String::from_utf8_lossy(&out.stderr).contains("unknown field");
    // Taken: the field is read and an empty value of its type asks for nothing.
    let taken = |out: &Output| out.status.code() == Some(0);
    let props = |v: &serde_json::Value| -> Vec<String> { v["properties"].as_object().unwrap().keys().cloned().collect() };
    // An empty value of each field's type: only the field name is under test.
    let empty = |def: &serde_json::Value| -> serde_json::Value {
        if let Some(c) = def.get("const") {
            return c.clone();
        }
        if def["type"] == "object" {
            return serde_json::json!({});
        }
        match def["type"].as_str().or_else(|| def["type"][0].as_str()) {
            Some("boolean") => serde_json::json!(false),
            Some("object") => serde_json::Value::Null,
            Some("string") => serde_json::json!("x"),
            _ => serde_json::json!([]),
        }
    };
    let base = || serde_json::json!({ "filesystem": { "allowWrite": [d] } });
    for top in props(&s) {
        let def = &s["properties"][&top];
        if def.get("properties").is_some() {
            for field in props(def) {
                if top == "filesystem" && field == "allowWrite" {
                    continue; // the base file's own field
                }
                let mut f = base();
                f[&top][&field] = empty(&def["properties"][&field]);
                let out = explain(&f);
                assert!(taken(&out), "{top}.{field} is in the schema and tartaros does not take it: {}", String::from_utf8_lossy(&out.stderr));
            }
        } else {
            let mut f = base();
            f[&top] = empty(def);
            let out = explain(&f);
            assert!(taken(&out), "{top} is in the schema and tartaros does not take it: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
    let t = &s["properties"]["tartaros"]["properties"]["trustHandoff"];
    for field in props(t) {
        let f = serde_json::json!({ "filesystem": { "allowWrite": [d] }, "tartaros": { "trustHandoff": { field.clone(): [] } } });
        assert!(taken(&explain(&f)), "tartaros.trustHandoff.{field}");
    }
    for bad in [
        serde_json::json!({ "filesystem": { "allowWrite": [d], "nope": [] } }),
        serde_json::json!({ "filesystem": { "allowWrite": [d] }, "tartaros": { "nope": 1 } }),
        serde_json::json!({ "filesystem": { "allowWrite": [d] }, "nope": 1 }),
    ] {
        let out = explain(&bad);
        assert!(out.status.code() == Some(1) && unknown(&out), "{bad} was not refused");
        assert_eq!(json(&out)["confinement"]["active"], false);
    }
    let new_shape = serde_json::json!({
        "$schema": s["$id"],
        "filesystem": { "allowWrite": [d], "denyWrite": [format!("{d}/locked")] },
        "network": { "allowedDomains": ["example.com"] },
        "tartaros": { "trustHandoff": { "allow": [".vscode"] }, "requestRules": [{ "host": "example.com", "methods": ["GET"] }] },
    });
    assert_valid(&s, &new_shape);
    let out = explain(&new_shape);
    assert_eq!(out.status.code(), Some(0), "{}", String::from_utf8_lossy(&out.stderr));
    let v = json(&out);
    assert_eq!(v["trust_handoff"]["allowed"], serde_json::json!([".vscode"]));
    assert_eq!(v["network"]["request_rules"][0]["host"], "example.com");
    assert_eq!(v["warnings"], serde_json::json!([]));
    let _ = std::fs::remove_dir_all(dir);
}

/// A field in its old place still works for a release, says so on stderr and
/// in `warnings`, and means the same as in its new place.
#[test]
fn an_old_settings_field_works_with_a_deprecation_notice() {
    let dir = tmp("deprecated");
    let d = dir.to_str().unwrap();
    let f = dir.join("settings.json");
    let run = |v: serde_json::Value| {
        std::fs::write(&f, v.to_string()).unwrap();
        tartaros(&["explain", "--json", "--settings", f.to_str().unwrap()])
    };
    let old = run(serde_json::json!({ "filesystem": { "allowWrite": [d], "handoffAllow": [".vscode"] },
        "network": { "allowedDomains": ["example.com"], "requestRules": [{ "host": "example.com", "methods": ["GET"] }] } }));
    let new = run(serde_json::json!({ "filesystem": { "allowWrite": [d] }, "network": { "allowedDomains": ["example.com"] },
        "tartaros": { "trustHandoff": { "allow": [".vscode"] }, "requestRules": [{ "host": "example.com", "methods": ["GET"] }] } }));
    assert!(String::from_utf8_lossy(&old.stderr).contains("tartaros: deprecated:"));
    let (old, new) = (json(&old), json(&new));
    let codes: Vec<_> = old["warnings"].as_array().unwrap().iter().map(|w| w["code"].clone()).collect();
    assert_eq!(codes.len(), 2, "{old:#}");
    for k in ["trust_handoff", "network", "filesystem", "confinement"] {
        assert_eq!(old[k], new[k], "{k}");
    }
    // An old key with nothing in it is still an old key: it warns.
    let empty = json(&run(serde_json::json!({ "filesystem": { "allowWrite": [d], "handoffAllow": [] } })));
    assert_eq!(empty["warnings"].as_array().unwrap().len(), 1, "{empty:#}");
    // Both places at once add up, without a name twice.
    let both = json(&run(serde_json::json!({ "filesystem": { "allowWrite": [d], "handoffAllow": [".vscode"] },
        "tartaros": { "trustHandoff": { "allow": [".vscode"] } } })));
    assert_eq!(both["trust_handoff"]["allowed"], serde_json::json!([".vscode"]));
    let _ = std::fs::remove_dir_all(dir);
}

/// Each line of the effect log follows the effect schema.
#[test]
#[cfg(unix)]
fn effect_log_lines_follow_their_schema() {
    if Command::new("curl").arg("--version").output().is_err() {
        eprintln!("skipped: no curl");
        return;
    }
    let dir = tmp("effect");
    let log = dir.join("egress.jsonl");
    let out = Command::new(BIN)
        .args(["run", "--write"])
        .arg(&dir)
        .args(["--allow-domain", "allowed.invalid", "--egress-log"])
        .arg(&log)
        .args(["--", "/bin/sh", "-c", "curl -s -o /dev/null --max-time 5 https://refused.invalid/; true"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let s = schema("effect");
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.lines().count() > 0);
    for line in text.lines() {
        let v = serde_json::from_str(line).unwrap();
        assert_valid(&s, &v);
        assert_described(&s, &v, "");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// macOS: a write the profile denies is in `--log`, with the rule that denied it, and the
/// line follows the effect schema. An agent that got EPERM can tell "outside the writable
/// roots" from "write-denied" from "trust-handoff" without guessing.
#[test]
#[cfg(target_os = "macos")]
fn denied_writes_are_logged_with_their_rule() {
    let dir = tmp("denied").canonicalize().unwrap();
    let work = dir.join("w");
    std::fs::create_dir_all(work.join("docs")).unwrap();
    std::fs::create_dir_all(work.join(".git")).unwrap();
    let log = dir.join("effects.jsonl");
    let script = format!(
        "echo a > {d}/outside.txt; echo b > {w}/docs/RUTAS.md; echo c > {w}/.git/config; true",
        d = dir.display(),
        w = work.display()
    );
    let out = Command::new(BIN)
        .args(["run", "--write"])
        .arg(&work)
        .arg("--write-deny")
        .arg(work.join("docs"))
        .arg("--log")
        .arg(&log)
        .args(["--", "/bin/sh", "-c", &script])
        .output()
        .unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read_to_string(&log).unwrap();
    let s = schema("effect");
    let denied: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .filter(|v: &serde_json::Value| v["source"] == "seatbelt/log")
        .collect();
    for v in &denied {
        assert_valid(&s, v);
        assert_described(&s, v, "");
    }
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let reason = |end: &str| {
        denied
            .iter()
            .find(|v| v["target"].as_str().unwrap().ends_with(end))
            .unwrap_or_else(|| panic!("no denial for {end} in:\n{text}\ntartaros stderr:\n{stderr}\n{}\n{}", seatbelt_report_probe(&dir), raw_reports_of_a_run(&work, &dir)))["reason"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(reason("/outside.txt"), "outside every writable root");
    assert!(reason("/docs/RUTAS.md").starts_with("write-denied by "));
    assert!(reason("/.git/config").starts_with("trust-handoff: .git/config"));
    let _ = std::fs::remove_dir_all(dir);
}

/// Whether this host reports Seatbelt denials to `log stream` at all, without tartaros:
/// printed when the test above finds none, to tell a host that does not report them
/// from a bug in tartaros.
#[cfg(target_os = "macos")]
fn seatbelt_report_probe(dir: &std::path::Path) -> String {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let tag = "CMD64_cHJvYmU=_END__probe0000_SBX";
    let prof = dir.join("probe.sb");
    std::fs::create_dir_all(dir.join("locked")).unwrap();
    std::fs::write(&prof, format!("(version 1)\n(allow default)\n(deny file-write* (subpath \"{}\") (with message \"{tag}\"))\n", dir.join("locked").display())).unwrap();
    let mut log = Command::new("/usr/bin/log")
        .args(["stream", "--style", "ndjson", "--predicate", &format!("eventMessage ENDSWITH \"{tag}\"")])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(log.stdout.take().unwrap());
    let mut first = String::new();
    let _ = out.read_line(&mut first);
    let sb = Command::new("/usr/bin/sandbox-exec")
        .arg("-f")
        .arg(&prof)
        .args(["/bin/sh", "-c", &format!("echo x > {}/locked/x", dir.display())])
        .output()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    let _ = log.kill();
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut out, &mut rest);
    let mut err = String::new();
    let _ = std::io::Read::read_to_string(&mut log.stderr.take().unwrap(), &mut err);
    format!(
        "probe: log stream first line {first:?}; sandbox-exec stderr {:?}; then {} bytes: {rest:?}; log stderr {err:?}; sw_vers {:?}; whoami {:?}",
        String::from_utf8_lossy(&sb.stderr),
        rest.len(),
        String::from_utf8_lossy(&Command::new("sw_vers").output().unwrap().stdout),
        String::from_utf8_lossy(&Command::new("id").output().unwrap().stdout),
    )
}

/// Every Seatbelt report while tartaros runs the same kind of denied write, unfiltered
/// by tag, as the kernel wrote it: printed when the test above finds none.
#[cfg(target_os = "macos")]
fn raw_reports_of_a_run(work: &std::path::Path, dir: &std::path::Path) -> String {
    use std::io::{BufRead, BufReader};
    use std::process::Stdio;
    let mut log = Command::new("/usr/bin/log")
        .args(["stream", "--style", "ndjson", "--predicate", "senderImagePath ENDSWITH \"Sandbox\""])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(log.stdout.take().unwrap());
    let mut first = String::new();
    let _ = out.read_line(&mut first);
    let target = dir.join("again.txt");
    let run = Command::new(BIN)
        .args(["run", "--write"])
        .arg(work)
        .arg("--log")
        .arg(dir.join("again.jsonl"))
        .args(["--", "/bin/sh", "-c", &format!("echo a > {}", target.display())])
        .output()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(2));
    let _ = log.kill();
    let mut rest = String::new();
    let _ = std::io::Read::read_to_string(&mut out, &mut rest);
    let msgs: Vec<String> = rest
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["eventMessage"].as_str().map(str::to_string))
        .filter(|m| m.contains("again.txt"))
        .collect();
    format!(
        "raw: {} Sandbox reports in all, for again.txt: {msgs:?}; that run's log: {:?}; stderr: {:?}",
        rest.lines().count(),
        std::fs::read_to_string(dir.join("again.jsonl")).unwrap_or_default(),
        String::from_utf8_lossy(&run.stderr)
    )
}

/// macOS: the agent cannot read the profile of its run (named after tartaros's
/// pid, the shell's parent: `sandbox-exec` execs it) nor of any other run, also
/// with the temp dir writable: the profile is the whole policy and the run's log
/// tag. Nor can it write one.
#[test]
#[cfg(target_os = "macos")]
fn the_agent_cannot_read_or_write_a_runs_profile() {
    let dir = tmp("profile").canonicalize().unwrap();
    let tmpdir = std::env::temp_dir();
    let script = r#"d=$1; own=""
for f in "$d"/tartaros-sbx-*.sb; do
  [ "$f" = "$d/tartaros-sbx-*.sb" ] && continue # no match; `-e` would stat it, which is denied too
  case "$f" in *"/tartaros-sbx-$PPID-"*) own=$f;; esac
  if head -c 1 "$f" >/dev/null 2>&1; then echo "READ $f"; else echo "DENIED $f"; fi
  if : >> "$f" 2>/dev/null; then echo "WROTE $f"; fi
done
[ -n "$own" ] || { echo "no profile of this run in $d" >&2; exit 3; }"#;
    let out = Command::new(BIN)
        .args(["run", "--write"])
        .arg(&dir)
        .arg("--write")
        .arg(&tmpdir)
        .args(["--", "/bin/sh", "-c", script, "sh"])
        .arg(&tmpdir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "stderr: {}\nstdout: {stdout}", String::from_utf8_lossy(&out.stderr));
    assert!(stdout.contains("DENIED"), "{stdout}");
    assert!(!stdout.contains("READ") && !stdout.contains("WROTE"), "a profile was open to the agent:\n{stdout}");
    let _ = std::fs::remove_dir_all(dir);
}

//! The run's Seatbelt denials, read from the unified log, each with the rule that
//! denied it.
//!
//! Every `deny` of the profile carries the run's tag (`with message`), so the kernel's
//! report of a denial ends in it: `Sandbox: sh(123) deny(1) file-write-create /w/x`,
//! then the tag. `log stream` filtered on the tag delivers them as they happen, with
//! no root. The collector starts it before the command, so the first denial is not
//! missed, and keeps the file ones: an agent that gets EPERM can be told whether the
//! path was outside its writable roots, write-denied, or a trust-handoff name. The
//! rule comes from [`Policy::why`], the same answer as `tartaros why`.
//!
//! Observation only: the profile denies whether or not this reads anything. If
//! `log stream` cannot start, the run goes on without these events, and says so.

use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use tartaros_core::{Axis, Collector, Direction, EffectEvent, EffectSink, Outcome, Policy};

/// Runs `log stream` and kills it once tartaros is gone: filtered on a tag no one else
/// writes, it would never write again and so never notice its reader died (a
/// SIGKILLed launcher skips `Drop`).
const WATCH: &str = r#"p=$1; shift; "$@" & l=$!; while kill -0 "$p" 2>/dev/null && kill -0 "$l" 2>/dev/null; do sleep 1; done; kill "$l" 2>/dev/null"#;

/// How long `log stream` has to say it is filtering before the run starts without it.
const READY: Duration = Duration::from_secs(3);
/// After the run, how long to wait for the end-of-run mark (see `finish`) before
/// giving up on denials still on their way.
const DRAIN_MAX: Duration = Duration::from_secs(5);
/// At most this many distinct denials a run: a tool that probes thousands of paths
/// must not fill the disk. The last event says how many were left out.
const MAX_EVENTS: usize = 2000;

pub(crate) struct DenialCollector {
    log: Child,
    lines: Receiver<String>,
    policy: Policy,
    seen: HashSet<(String, String)>,
    dropped: usize,
    /// The run's tag, for the end-of-run denial (see `finish`).
    tag: String,
    /// The file name of that denial's path: no other path has it.
    end_mark: String,
}

impl DenialCollector {
    /// Start `log stream` for this tag and wait until it is filtering. `None` (with a
    /// note on stderr) when it cannot.
    pub(crate) fn start(tag: &str, policy: &Policy) -> Option<Self> {
        use std::os::unix::process::CommandExt;
        let mut log = match Command::new("/bin/sh")
            .args(["-c", WATCH, "sh"])
            .arg(std::process::id().to_string())
            .args(["/usr/bin/log", "stream", "--style", "ndjson", "--predicate"])
            .arg(format!("eventMessage ENDSWITH \"{tag}\""))
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                eprintln!("tartaros: --log: cannot read Seatbelt denials (log stream: {e}); the log will not have them");
                return None;
            }
        };
        let out = log.stdout.take()?;
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines() {
                let Ok(line) = line else { break };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        // The first line is `Filtering the log data using …`: from then on it delivers.
        match rx.recv_timeout(READY) {
            Ok(_) => {}
            Err(_) => {
                kill_group(&mut log);
                eprintln!("tartaros: --log: log stream did not start; the log will not have Seatbelt denials");
                return None;
            }
        }
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
        let end_mark = format!("tartaros-end-of-run-{}-{nanos}", std::process::id());
        Some(DenialCollector { log, lines: rx, policy: policy.clone(), seen: HashSet::new(), dropped: 0, tag: tag.to_string(), end_mark })
    }

    /// Emit the denial in `line`, if it is one; true if it is the end-of-run mark.
    fn handle(&mut self, line: &str, sink: &mut dyn EffectSink) -> bool {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else { return false };
        let Some(msg) = v.get("eventMessage").and_then(|m| m.as_str()) else { return false };
        let Some((op, path)) = parse_denial(msg) else { return false };
        if path.rsplit('/').next() == Some(self.end_mark.as_str()) {
            return true;
        }
        if self.seen.len() >= MAX_EVENTS {
            self.dropped += 1;
        } else if self.seen.insert((op.to_string(), path.to_string())) {
            sink.emit(&denial_event(&self.policy, op, path));
        }
        false
    }
}

impl Collector for DenialCollector {
    fn name(&self) -> &str {
        "seatbelt/log"
    }

    fn poll(&mut self, sink: &mut dyn EffectSink) {
        while let Ok(line) = self.lines.try_recv() {
            self.handle(&line, sink);
        }
    }

    /// The kernel's reports reach `log stream` a moment after the denial, on a busy
    /// host more than a moment (a CI runner: past 150 ms). So after the run one more
    /// denial is made, tagged like the others, and the log is read until it comes
    /// back: it goes through the kernel's report queue behind the agent's, so what
    /// was reported before it has come too. A mark written with syslog() does not
    /// do: on a CI runner it came back before the kernel's reports.
    fn finish(&mut self, sink: &mut dyn EffectSink) {
        self.end_of_run_denial();
        let start = Instant::now();
        let missing = loop {
            let Some(left) = DRAIN_MAX.checked_sub(start.elapsed()) else {
                break Some(format!("the end-of-run denial did not come back within {} s", DRAIN_MAX.as_secs()));
            };
            match self.lines.recv_timeout(left) {
                Ok(line) => {
                    if self.handle(&line, sink) {
                        break None;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {
                    break Some(format!("the end-of-run denial did not come back within {} s", DRAIN_MAX.as_secs()))
                }
                Err(RecvTimeoutError::Disconnected) => {
                    let status = self.log.try_wait().ok().flatten().map(|s| s.to_string()).unwrap_or_else(|| "still running".into());
                    break Some(format!("log stream stopped during the run ({status})"));
                }
            }
        };
        if let Some(why) = missing {
            eprintln!("tartaros: --log: Seatbelt denials may be missing from the log: {why}");
        }
        if self.dropped > 0 {
            let note = format!("{} more distinct denials not logged (at most {MAX_EVENTS} a run)", self.dropped);
            sink.emit(&EffectEvent::now(self.policy.role.clone(), Axis::File, "denied-not-logged", "", Direction::Unknown, Outcome::Denied, "seatbelt/log").with_reason(note));
            self.dropped = 0;
        }
    }
}

impl DenialCollector {
    /// `touch` a path in the temp directory under a profile that denies that path
    /// alone, with the run's tag: the kernel reports it, and nothing is created.
    fn end_of_run_denial(&self) {
        let dir = std::env::temp_dir().canonicalize().unwrap_or_else(|_| std::env::temp_dir());
        let path = dir.join(&self.end_mark);
        let profile = format!(
            "(version 1)\n(allow default)\n(deny file-write* (literal {}) (with message \"{}\"))\n",
            sbpl_string(&path.to_string_lossy()),
            self.tag
        );
        let _ = Command::new("/usr/bin/sandbox-exec")
            .args(["-p", &profile, "/usr/bin/touch"])
            .arg(&path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// An SBPL string literal.
fn sbpl_string(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

impl Drop for DenialCollector {
    fn drop(&mut self) {
        kill_group(&mut self.log);
    }
}

/// The watcher and `log stream` share the watcher's process group.
fn kill_group(child: &mut Child) {
    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    let _ = child.wait();
}

/// `Sandbox: <process>(<pid>) deny(<n>) <operation> <path>` (then the tag on its own
/// line) → the operation and the path, for file operations only: the others
/// (mach-lookup, network, sysctl) name no path the policy decides on.
pub(crate) fn parse_denial(msg: &str) -> Option<(&str, &str)> {
    let first = msg.lines().next()?;
    let rest = first.strip_prefix("Sandbox: ")?;
    let (_, rest) = rest.split_once(") deny(")?;
    let (_, rest) = rest.split_once(") ")?;
    let (op, path) = rest.split_once(' ')?;
    (op.starts_with("file-") && path.starts_with('/')).then_some((op, path))
}

/// A denial as an effect event, with the rule that denied it. A denial no rule of
/// the policy names comes from the profile's own base (`deny default`).
pub(crate) fn denial_event(policy: &Policy, op: &str, path: &str) -> EffectEvent {
    let write = !op.starts_with("file-read");
    let (allowed, why) = policy.why(Path::new(path), write, &|_| true);
    let reason = if allowed {
        format!("denied by the Seatbelt profile's base rules; no policy rule names {path}")
    } else {
        why
    };
    let real = tartaros_core::resolve_best_effort(Path::new(path));
    let within = policy.writable_roots.iter().any(|r| real.starts_with(tartaros_core::resolve_best_effort(r)));
    let dir = if within { Direction::WithinTerritory } else { Direction::OutsideTerritory };
    EffectEvent::now(policy.role.clone(), Axis::File, op, path, dir, Outcome::Denied, "seatbelt/log").with_reason(reason)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn a_kernel_report_gives_the_operation_and_the_path() {
        let tag = "CMD64_c2g=_END__abc123xyz_SBX";
        let m = format!("Sandbox: bash(7689) deny(1) file-write-create /private/tmp/w/locked/x\n{tag}");
        assert_eq!(parse_denial(&m), Some(("file-write-create", "/private/tmp/w/locked/x")));
        let spaced = "Sandbox: my tool(1) deny(2) file-read-data /Users/u/My Files/a b";
        assert_eq!(parse_denial(spaced), Some(("file-read-data", "/Users/u/My Files/a b")));
        for other in [
            "Sandbox: node(5) deny(1) mach-lookup com.apple.coreservices.launchservicesd",
            "Sandbox: curl(5) deny(1) network-outbound 1.2.3.4:443",
            "Sandbox: sh(5) deny(1) sysctl-read kern.procargs2",
            "something else",
        ] {
            assert_eq!(parse_denial(other), None, "{other}");
        }
    }

    #[test]
    fn each_denial_says_which_rule_denied_it() {
        let root = std::env::temp_dir().join(format!("tartaros-denials-{}", std::process::id()));
        std::fs::create_dir_all(root.join("docs")).unwrap();
        let root = root.canonicalize().unwrap();
        let mut p = Policy { writable_roots: vec![root.clone()], ..Policy::default() };
        p.fs_rules.push(tartaros_core::FsRule { path: root.join("docs"), access: tartaros_core::Access::Deny, even_if_absent: false });
        let r = |path: PathBuf, op: &str| denial_event(&p, op, path.to_str().unwrap());
        let outside = r(PathBuf::from("/etc/hosts"), "file-write-data");
        assert_eq!(outside.reason.as_deref(), Some("outside every writable root"));
        assert!(matches!(outside.direction, Direction::OutsideTerritory));
        let denied = r(root.join("docs/RUTAS.md"), "file-write-create");
        assert!(denied.reason.as_deref().unwrap().starts_with("write-denied by "), "{:?}", denied.reason);
        assert!(matches!(denied.direction, Direction::WithinTerritory));
        // `why` names a trust-handoff path at any depth only on macOS, where this runs.
        if cfg!(target_os = "macos") {
            let handoff = r(root.join(".git/config"), "file-write-data");
            assert!(handoff.reason.as_deref().unwrap().starts_with("trust-handoff: "), "{:?}", handoff.reason);
        }
        let base = r(root.join("build/out"), "file-write-create");
        assert!(base.reason.as_deref().unwrap().contains("base rules"), "{:?}", base.reason);
        assert!(matches!(denied.outcome, Outcome::Denied) && denied.source == "seatbelt/log");
        let _ = std::fs::remove_dir_all(root);
    }
}

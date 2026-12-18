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

/// How long `log stream` has to deliver the start-of-run denial before the run starts
/// without it.
const READY: Duration = Duration::from_secs(5);
/// How often a new start-of-run denial goes while waiting for one to come back.
const RESEND: Duration = Duration::from_millis(250);
/// After the run, how long to wait for the end-of-run mark (see `finish`) before
/// giving up on denials still on their way.
const DRAIN_MAX: Duration = Duration::from_secs(5);
/// At most this many distinct denials a run: a tool that probes thousands of paths
/// must not fill the disk. The last event says how many were left out.
const MAX_EVENTS: usize = 2000;
/// Distinct denials remembered, to count the ones past `MAX_EVENTS` once each; past
/// this many every report counts, so the count says "at least".
const MAX_SEEN: usize = 100_000;

pub(crate) struct DenialCollector {
    log: Child,
    lines: Receiver<String>,
    policy: Policy,
    seen: HashSet<(String, String)>,
    dropped: usize,
    /// The start-of-run denials (see `start`): one sent before the first came back
    /// may still arrive during the run, and is not the agent's.
    start_marks: Vec<String>,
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
            // Only the kernel's reports: should the agent learn the tag (the profile
            // file that holds it is denied to it), it can write a line that ends in
            // it, but not as pid 0.
            .arg(format!("processID == 0 AND eventMessage ENDSWITH \"{tag}\""))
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
        // `log stream` prints `Filtering the log data using …` before it is subscribed:
        // on a CI runner the denials of the first second after it were never
        // delivered. So a denial of our own, tagged like the agent's, has to come
        // back before the command starts.
        // One emitted before the subscription is live is lost for good, so a fresh
        // one goes every 250 ms until one comes back.
        let mut marks: Vec<String> = Vec::new();
        let started = Instant::now();
        let ready = 'wait: loop {
            if started.elapsed() >= READY {
                break false;
            }
            let mark = mark_name("start");
            mark_denial(tag, &mark);
            marks.push(mark);
            let sent = Instant::now();
            while sent.elapsed() < RESEND {
                match rx.recv_timeout(RESEND.saturating_sub(sent.elapsed())) {
                    Ok(line) => {
                        if mark_in(&line).is_some_and(|m| marks.contains(&m)) {
                            break 'wait true;
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => break,
                    Err(RecvTimeoutError::Disconnected) => break 'wait false,
                }
            }
        };
        if !ready {
            kill_group(&mut log);
            eprintln!("tartaros: --log: log stream did not deliver within {} s; the log will not have Seatbelt denials", READY.as_secs());
            return None;
        }
        Some(DenialCollector {
            log,
            lines: rx,
            policy: policy.clone(),
            seen: HashSet::new(),
            dropped: 0,
            start_marks: marks,
            tag: tag.to_string(),
            end_mark: mark_name("end"),
        })
    }

    /// Emit the denial in `line`, if it is one; true if it is the end-of-run mark.
    fn handle(&mut self, line: &str, sink: &mut dyn EffectSink) -> bool {
        let Some((op, path)) = kernel_denial(line) else { return false };
        let name = path.rsplit('/').next().unwrap_or_default();
        if name == self.end_mark {
            return true;
        }
        if self.start_marks.iter().any(|m| m == name) {
            return false;
        }
        if self.seen.len() < MAX_SEEN && !self.seen.insert((op.clone(), path.clone())) {
            return false;
        }
        if self.seen.len() > MAX_EVENTS {
            self.dropped += 1;
            return false;
        }
        sink.emit(&denial_event(&self.policy, &op, &path));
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
        mark_denial(&self.tag, &self.end_mark);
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
            let at_least = if self.seen.len() >= MAX_SEEN { "at least " } else { "" };
            let note = format!("{at_least}{} more distinct denials not logged (at most {MAX_EVENTS} a run)", self.dropped);
            sink.emit(&EffectEvent::now(self.policy.role.clone(), Axis::File, "denied-not-logged", "", Direction::Unknown, Outcome::Denied, "seatbelt/log").with_reason(note));
            self.dropped = 0;
        }
    }
}

/// A file name no other path has: `tartaros-<what>-of-run-<pid>-<ns>`.
fn mark_name(what: &str) -> String {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    format!("tartaros-{what}-of-run-{}-{nanos}", std::process::id())
}

/// `touch` a path named `name` in the temp directory under a profile that denies that
/// path alone, with the run's tag: the kernel reports it, through the same queue as
/// the agent's denials, and nothing is created.
fn mark_denial(tag: &str, name: &str) {
    let dir = std::env::temp_dir().canonicalize().unwrap_or_else(|_| std::env::temp_dir());
    let path = dir.join(name);
    let profile = format!(
        "(version 1)\n(allow default)\n(deny file-write* (literal {}) (with message \"{tag}\"))\n",
        sbpl_string(&path.to_string_lossy())
    );
    let _ = Command::new("/usr/bin/sandbox-exec")
        .args(["-p", &profile, "/usr/bin/touch"])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// The file name of the denied path in a `log stream` line, if the line is a denial.
fn mark_in(line: &str) -> Option<String> {
    let (_, path) = kernel_denial(line)?;
    path.rsplit('/').next().map(str::to_string)
}

/// The operation and path of a `log stream` line that is the kernel's report of a
/// file denial. Lines from any other process are dropped here too, not only by the
/// predicate.
fn kernel_denial(line: &str) -> Option<(String, String)> {
    let v: serde_json::Value = serde_json::from_str(line).ok()?;
    if v.get("processID")?.as_u64()? != 0 {
        return None;
    }
    let (op, path) = parse_denial(v.get("eventMessage")?.as_str()?)?;
    Some((op.to_string(), path.to_string()))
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
    // On macOS a `**` pattern is a glob deny (a regex), never an any-depth walk, so
    // `why` reads no tree here.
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

    /// A collector fed lines by hand: its `log` is a process that has already ended.
    fn by_hand(policy: Policy, start_marks: &[&str]) -> DenialCollector {
        let (_tx, rx) = channel();
        DenialCollector {
            log: Command::new("/usr/bin/true").spawn().unwrap(),
            lines: rx,
            policy,
            seen: HashSet::new(),
            dropped: 0,
            start_marks: start_marks.iter().map(|m| m.to_string()).collect(),
            tag: "T".into(),
            end_mark: "tartaros-end-of-run-1-2".into(),
        }
    }

    fn line(pid: u32, path: &str) -> String {
        serde_json::json!({ "processID": pid, "eventMessage": format!("Sandbox: sh(9) deny(1) file-write-create {path}\nT") }).to_string()
    }

    #[derive(Default)]
    struct Got(Vec<EffectEvent>);
    impl EffectSink for Got {
        fn emit(&mut self, e: &EffectEvent) {
            self.0.push(e.clone());
        }
    }

    #[test]
    fn only_the_kernel_reports_count_and_the_marks_are_not_the_agents() {
        let mut c = by_hand(Policy::default(), &["tartaros-start-of-run-1-1"]);
        let mut got = Got::default();
        // A line the agent wrote with the tag, from its own pid: not a denial.
        assert!(!c.handle(&line(4321, "/etc/forged"), &mut got));
        // A start mark that arrives during the run: not the agent's.
        assert!(!c.handle(&line(0, "/tmp/tartaros-start-of-run-1-1"), &mut got));
        assert!(!c.handle(&line(0, "/etc/real"), &mut got));
        // The end mark ends the drain, and is not an event either.
        assert!(c.handle(&line(0, "/tmp/tartaros-end-of-run-1-2"), &mut got));
        let targets: Vec<&str> = got.0.iter().map(|e| e.target.as_str()).collect();
        assert_eq!(targets, ["/etc/real"]);
    }

    #[test]
    fn past_the_cap_only_new_paths_are_counted() {
        let mut c = by_hand(Policy::default(), &[]);
        let mut got = Got::default();
        for i in 0..MAX_EVENTS {
            c.handle(&line(0, &format!("/x/{i}")), &mut got);
        }
        c.handle(&line(0, "/x/0"), &mut got); // seen before the cap: not dropped
        c.handle(&line(0, "/x/new"), &mut got);
        c.handle(&line(0, "/x/new"), &mut got); // the same one again
        assert_eq!((got.0.len(), c.dropped), (MAX_EVENTS, 1));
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

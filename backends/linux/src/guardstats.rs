//! What the trust-handoff guard (handoffguard.rs) did in a run, for whoever
//! asks: how many calls it served, how long each took on the guard thread
//! (p50, p99, the longest), how many it refused, and how many processes it
//! kept at most. It only counts: nothing here is read by a decision.
//!
//! `TARTAROS_GUARD_STATS` in tartaros's own environment turns the report on:
//! `1` (or `stderr`) prints one line on stderr when the run ends; an absolute
//! path appends one JSON object to that file. The agent never sees the
//! variable (the backend scrubs the agent's environment) and cannot change it.
//!
//! The time is the guard's own, from reading the notification to answering
//! it: reading the path, resolving the parent, the check, the call made on the
//! agent's behalf. The two wake-ups a call costs the agent (there and back)
//! are the kernel's and are not in it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::Duration;

/// Exact below 16 ns, then 8 buckets per power of two (within 12.5 %).
const EXACT: usize = 16;
const BUCKETS: usize = EXACT + (64 - 4) * 8;

/// How a served call ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Outcome {
    /// Made, or answered with the result of the call made for the agent.
    Done,
    /// Refused with EACCES or EPERM: a handoff name, a guard that could not
    /// restrict itself, or Landlock on the guard thread.
    Denied,
    /// Any other error (ENOENT, EEXIST, a vanished caller…), the agent's own.
    Failed,
    /// Refused for want of descriptors (ENFILE): tartaros's, not a policy.
    OutOfFds,
}

impl Outcome {
    pub(crate) fn of_errno(e: i32) -> Outcome {
        match e {
            0 => Outcome::Done,
            libc::EACCES | libc::EPERM => Outcome::Denied,
            libc::EMFILE | libc::ENFILE => Outcome::OutOfFds,
            _ => Outcome::Failed,
        }
    }
}

#[derive(Clone)]
pub(crate) struct Snapshot {
    pub calls: u64,
    pub denied: u64,
    pub failed: u64,
    pub out_of_fds: u64,
    /// `umask`, `chdir`, `fchdir`, `execve`: seen and let go on.
    pub observed: u64,
    /// Metadata calls passed on to the unrestricted thread (metanotify.rs).
    pub metadata: u64,
    pub total: Duration,
    pub max: Duration,
    hist: Vec<u64>,
    pub procs_kept_max: usize,
    pub nofile: u64,
    /// The guard thread ended (every process of the run gone) before the
    /// report was read.
    pub finished: bool,
}

impl Snapshot {
    /// The time below which `q` (0..=1) of the served calls took, as the
    /// upper end of its bucket, never above the longest.
    pub(crate) fn quantile(&self, q: f64) -> Duration {
        let served: u64 = self.hist.iter().sum();
        if served == 0 {
            return Duration::ZERO;
        }
        let rank = ((q * served as f64).ceil() as u64).clamp(1, served);
        let mut seen = 0;
        for (i, n) in self.hist.iter().enumerate() {
            seen += n;
            if seen >= rank {
                return Duration::from_nanos(upper(i)).min(self.max);
            }
        }
        self.max
    }
}

pub(crate) struct Stats {
    inner: Mutex<Snapshot>,
    finished: AtomicBool,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            inner: Mutex::new(Snapshot {
                calls: 0,
                denied: 0,
                failed: 0,
                out_of_fds: 0,
                observed: 0,
                metadata: 0,
                total: Duration::ZERO,
                max: Duration::ZERO,
                hist: vec![0; BUCKETS],
                procs_kept_max: 0,
                nofile: 0,
                finished: false,
            }),
            finished: AtomicBool::new(false),
        }
    }
}

fn bucket(ns: u64) -> usize {
    if ns < EXACT as u64 {
        return ns as usize;
    }
    let msb = 63 - ns.leading_zeros() as usize; // >= 4
    let sub = ((ns >> (msb - 3)) & 7) as usize;
    EXACT + (msb - 4) * 8 + sub
}

fn upper(i: usize) -> u64 {
    if i < EXACT {
        return i as u64;
    }
    let msb = (i - EXACT) / 8 + 4;
    let sub = ((i - EXACT) % 8) as u64;
    let step = 1u64 << (msb - 3);
    ((8 + sub) << (msb - 3)).saturating_add(step - 1)
}

impl Stats {
    fn with(&self, f: impl FnOnce(&mut Snapshot)) {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut s);
    }

    /// A served call: how long it took the guard, and how it ended.
    pub(crate) fn served(&self, took: Duration, outcome: Outcome) {
        self.with(|s| {
            s.calls += 1;
            s.total += took;
            s.max = s.max.max(took);
            s.hist[bucket(took.as_nanos().min(u64::MAX as u128) as u64)] += 1;
            s.count(outcome);
        });
    }

    /// How a call served on a thread of its own (a FIFO open, which waits for
    /// its other end) ended. It was counted as a call, with the time it took
    /// to hand over, by `served`.
    pub(crate) fn ended(&self, outcome: Outcome) {
        self.with(|s| s.count(outcome));
    }

    pub(crate) fn observed(&self) {
        self.with(|s| s.observed += 1);
    }

    pub(crate) fn metadata(&self) {
        self.with(|s| s.metadata += 1);
    }

    pub(crate) fn kept(&self, procs: usize) {
        self.with(|s| s.procs_kept_max = s.procs_kept_max.max(procs));
    }

    pub(crate) fn nofile(&self, n: u64) {
        self.with(|s| s.nofile = n);
    }

    pub(crate) fn finish(&self) {
        self.finished.store(true, Ordering::Release);
    }

    /// What was counted, after waiting up to `wait` for the guard thread to
    /// end (it ends when the last process of the run is gone).
    pub(crate) fn snapshot(&self, wait: Duration) -> Snapshot {
        let until = std::time::Instant::now() + wait;
        while !self.finished.load(Ordering::Acquire) && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner()).clone();
        s.finished = self.finished.load(Ordering::Acquire);
        s
    }
}

impl Snapshot {
    fn count(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Done => {}
            Outcome::Denied => self.denied += 1,
            Outcome::Failed => self.failed += 1,
            Outcome::OutOfFds => self.out_of_fds += 1,
        }
    }
}

/// Where the report goes (`TARTAROS_GUARD_STATS`), read from tartaros's own
/// environment. None when it is unset, empty or `0`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Sink {
    Stderr,
    File(std::path::PathBuf),
}

pub(crate) fn sink_from(value: Option<&str>) -> Option<Sink> {
    match value.map(str::trim) {
        None | Some("") | Some("0") => None,
        Some(p) if p.starts_with('/') => Some(Sink::File(p.into())),
        Some(_) => Some(Sink::Stderr),
    }
}

pub(crate) fn sink() -> Option<Sink> {
    sink_from(std::env::var("TARTAROS_GUARD_STATS").ok().as_deref())
}

fn us(d: Duration) -> f64 {
    (d.as_nanos() as f64 / 100.0).round() / 10.0
}

fn human(d: Duration) -> String {
    let u = us(d);
    if u >= 1000.0 { format!("{:.1} ms", u / 1000.0) } else { format!("{u} µs") }
}

/// The stderr line.
pub(crate) fn line(s: Option<&Snapshot>) -> String {
    let Some(s) = s else {
        return "tartaros: guard stats: the trust-handoff guard was not on in this run".into();
    };
    let mean = if s.calls == 0 { Duration::ZERO } else { s.total / s.calls as u32 };
    format!(
        "tartaros: guard stats: {} calls served in {:.3} s on the guard thread (p50 {}, p99 {}, max {}, mean {}); {} denied, {} failed, {} out of descriptors; {} observed, {} metadata; up to {} processes kept (RLIMIT_NOFILE {}){}",
        s.calls,
        s.total.as_secs_f64(),
        human(s.quantile(0.5)),
        human(s.quantile(0.99)),
        human(s.max),
        human(mean),
        s.denied,
        s.failed,
        s.out_of_fds,
        s.observed,
        s.metadata,
        s.procs_kept_max,
        s.nofile,
        if s.finished { "" } else { "; the guard was still serving when this was read" }
    )
}

/// The JSON object (one line).
pub(crate) fn json(s: Option<&Snapshot>) -> String {
    let Some(s) = s else {
        return r#"{"v":1,"guard":false}"#.into();
    };
    format!(
        r#"{{"v":1,"guard":true,"calls":{},"denied":{},"failed":{},"out_of_fds":{},"observed":{},"metadata":{},"total_s":{:.6},"p50_us":{},"p99_us":{},"max_us":{},"procs_kept_max":{},"nofile":{},"finished":{}}}"#,
        s.calls,
        s.denied,
        s.failed,
        s.out_of_fds,
        s.observed,
        s.metadata,
        s.total.as_secs_f64(),
        us(s.quantile(0.5)),
        us(s.quantile(0.99)),
        us(s.max),
        s.procs_kept_max,
        s.nofile,
        s.finished
    )
}

/// Give the report where `sink` says. A file that cannot be written is said
/// on stderr; the run's exit code is not touched.
pub(crate) fn report(sink: &Sink, s: Option<&Snapshot>) {
    match sink {
        Sink::Stderr => eprintln!("{}", line(s)),
        Sink::File(p) => {
            use std::io::Write;
            let r = std::fs::OpenOptions::new().create(true).append(true).open(p).and_then(|mut f| writeln!(f, "{}", json(s)));
            if let Err(e) = r {
                eprintln!("tartaros: guard stats: cannot write {}: {e}", p.display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_hold_their_values() {
        for ns in [0u64, 1, 15, 16, 17, 100, 999, 1_000, 95_000, 1_000_000, 123_456_789, u64::MAX / 2] {
            let i = bucket(ns);
            assert!(i < BUCKETS);
            assert!(upper(i) >= ns, "{ns} in bucket {i} up to {}", upper(i));
            assert!(ns >= EXACT as u64 || upper(i) == ns);
            // Within 12.5 %.
            assert!((upper(i) - ns) as f64 <= ns as f64 / 8.0 + 1.0, "{ns}: {}", upper(i));
        }
    }

    #[test]
    fn quantiles_and_counts() {
        let st = Stats::default();
        for i in 1..=100u64 {
            st.served(Duration::from_micros(i), Outcome::Done);
        }
        st.served(Duration::from_millis(5), Outcome::Denied);
        st.served(Duration::from_micros(3), Outcome::Failed);
        st.observed();
        st.kept(7);
        st.kept(3);
        st.finish();
        let s = st.snapshot(Duration::ZERO);
        assert_eq!((s.calls, s.denied, s.failed, s.observed, s.procs_kept_max), (102, 1, 1, 1, 7));
        let p50 = s.quantile(0.5).as_micros();
        assert!((48..=57).contains(&p50), "p50 {p50}");
        let p99 = s.quantile(0.99).as_micros();
        assert!((99..=113).contains(&p99), "p99 {p99}");
        assert_eq!(s.max, Duration::from_millis(5));
        assert_eq!(s.quantile(1.0), s.max);
        assert!(s.finished);
        let j = json(Some(&s));
        assert!(j.starts_with(r#"{"v":1,"guard":true,"calls":102,"denied":1,"failed":1,"#), "{j}");
        assert!(line(Some(&s)).contains("102 calls served"));
    }

    #[test]
    fn the_variable_says_where() {
        assert_eq!(sink_from(None), None);
        assert_eq!(sink_from(Some("")), None);
        assert_eq!(sink_from(Some("0")), None);
        assert_eq!(sink_from(Some("1")), Some(Sink::Stderr));
        assert_eq!(sink_from(Some("stderr")), Some(Sink::Stderr));
        assert_eq!(sink_from(Some("/tmp/x.jsonl")), Some(Sink::File("/tmp/x.jsonl".into())));
    }
}

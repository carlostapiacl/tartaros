//! The backend interface: what a backend runs a policy with, and what it returns.

use crate::Policy;

/// Outcome of running a command under a backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunOutcome {
    /// Process exit code, or 128 + signal when killed by a signal.
    pub exit_code: i32,
}

/// An OS-specific enforcement engine.
pub trait Backend {
    fn name(&self) -> &str;

    /// Reject a policy this backend cannot faithfully enforce, rather than
    /// running under-confined.
    fn validate(&self, policy: &Policy) -> Result<(), PolicyError>;

    /// Run `command` confined by `policy`.
    fn run(&self, policy: &Policy, command: &[String]) -> Result<RunOutcome, RunError>;
}

#[derive(Debug, Clone)]
pub struct PolicyError {
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct RunError {
    pub reason: String,
}

/// One thing a run enforces on this host, as `explain` reports it before the
/// run. `code` and `level` are the contract a program reads (`explain --json`
/// `enforcement[]`, docs/interface.md); `message` says how, for a person, and may
/// change between releases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enforcement {
    /// A stable dotted name, such as `filesystem` or `limits.memory`.
    pub code: &'static str,
    pub level: Level,
    pub message: String,
}

/// How strongly an [`Enforcement`] holds on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// The kernel holds it; the command cannot undo it.
    Guaranteed,
    /// Holds against an unprivileged command, not against every bypass (said in the message).
    BestEffort,
    /// Part of it holds (the message says which part).
    Partial,
    /// Not in effect on this run.
    Off,
    /// This host cannot provide it, and `run` refuses a policy that needs it.
    Unavailable,
    /// The policy asks for it and this backend or host refuses it: nothing runs.
    Refused,
    /// A fact about the run, not a protection (a port's reach, for example).
    Info,
}

impl Level {
    pub fn as_str(&self) -> &'static str {
        match self {
            Level::Guaranteed => "guaranteed",
            Level::BestEffort => "best-effort",
            Level::Partial => "partial",
            Level::Off => "off",
            Level::Unavailable => "unavailable",
            Level::Refused => "refused",
            Level::Info => "info",
        }
    }
}

impl Enforcement {
    pub fn new(code: &'static str, level: Level, message: impl Into<String>) -> Self {
        Enforcement { code, level, message: message.into() }
    }
}

impl std::fmt::Display for Enforcement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

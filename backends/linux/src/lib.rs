//! Linux backend — Landlock.
//!
//! Landlock cannot express "allow X but deny X/y", so nono refuses such a
//! policy. TartarOS restructures instead: [`Policy::linux_write_allowlist`] carves
//! the deny out of the allow (grant safe subtrees, exclude the protected
//! branch). This backend turns that allow-list into a Landlock ruleset:
//!   - read + execute everywhere (so ordinary tools run);
//!   - write only under the carved allow-list.
//! A protected path (e.g. a nested `.git/hooks`) has no write-granting rule on
//! it or any ancestor, so writes to it are denied — and because an on-path
//! ancestor like `work/a` is never write-granted, renaming it to relocate the
//! protected path is denied too. That closes the ancestor-rename bypass on
//! Linux the same way the carve does.
//!
//! Enforcement is Linux-only. On other targets this compiles as a fail-closed
//! stub so the workspace still builds during development.

use tartaros_core::{
    Enforcement,
    Backend, Collector, EffectSink, Policy, PolicyError, RunError, RunOutcome,
};
#[cfg(target_os = "linux")]
use std::path::PathBuf;

// Per-mechanism modules (linux-only), kept apart so each can be read and tested
// on its own. The seccomp filters live here; cgroup/namespace/landlock helpers
// remain inline in this file for now.
#[cfg(target_os = "linux")]
mod seccomp;
#[cfg(target_os = "linux")]
mod metanotify;
#[cfg(target_os = "linux")]
mod handoffguard;
#[cfg(target_os = "linux")]
mod guardstats;
#[cfg(target_os = "linux")]
mod namespace;
#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(target_os = "linux")]
mod landlock_probe;
#[cfg(target_os = "linux")]
pub use landlock_probe::{landlock_abi, landlock_fs_supported, landlock_net_supported};

pub struct LandlockBackend;

const LISTEN_ANY_REFUSED: &str = "--listen any needs the run's own empty network namespace, so the only \
    address it can listen on is its own loopback: no --net, --port, --allow-domain or egress namespace, and \
    root or user namespaces (`tartaros setup apparmor` on Ubuntu 23.10+). Grant the ports with --listen N instead.";

/// Whether `--listen any` would get a private, empty network namespace on this
/// host: the same conditions as the default network namespace (no network grant
/// at all), or `--isolate-network`.
fn listen_any_private(policy: &Policy) -> bool {
    let no_grant = !matches!(policy.network, Some(tartaros_core::Network::Allowed))
        && policy.local_ports.is_empty()
        && policy.allow_domains.is_empty()
        && policy.egress_netns.is_none();
    #[cfg(target_os = "linux")]
    let ns = namespace::mount_ns_capable();
    #[cfg(not(target_os = "linux"))]
    let ns = false;
    no_grant && (policy.isolate_network || ns)
}

impl Backend for LandlockBackend {
    fn name(&self) -> &str {
        "linux-landlock"
    }

    fn validate(&self, policy: &Policy) -> Result<(), PolicyError> {
        if policy.writable_roots.is_empty() {
            return Err(PolicyError { reason: "no writable roots".into() });
        }
        if policy.listen_any && !listen_any_private(policy) {
            return Err(PolicyError { reason: LISTEN_ANY_REFUSED.into() });
        }
        // AF_UNIX cannot be filtered by path on the seccomp backend (it is
        // all-or-nothing). Honouring an allow-one-socket request by ignoring it
        // would silently widen the sandbox, so refuse — the caller uses
        // --deny-unix for all-or-nothing, or runs on macOS for per-path allow.
        if !policy.allow_unix_socket_paths.is_empty() {
            return Err(PolicyError {
                reason: "allow_unix_socket_paths is unsupported on Linux: the seccomp backend \
                         filters AF_UNIX all-or-nothing, not per path. Use deny_unix_sockets for \
                         all-or-nothing, or the macOS (Seatbelt) backend for per-path allow."
                    .into(),
            });
        }
        if !policy.glob_denies.is_empty() {
            return Err(PolicyError {
                reason: "glob_denies is unsupported on Linux: Landlock matches by inode and \
                         cannot enforce a single-* path glob. Use concrete paths, or run the \
                         macOS (Seatbelt) backend, which compiles these to anchored regexes."
                    .into(),
            });
        }
        if !policy.allow_mach_lookup.is_empty() || !policy.allow_mach_register.is_empty() {
            return Err(PolicyError {
                reason: "allow_mach_lookup/allow_mach_register are macOS-only: Mach is a Darwin \
                         IPC primitive with no Linux equivalent. Headless browsers that need Mach \
                         rendezvous run under the macOS (Seatbelt) backend."
                    .into(),
            });
        }
        if policy.browser {
            return Err(PolicyError {
                reason: "--browser (the headless-browser Seatbelt grants: POSIX shm/sem, IOKit \
                         user clients, kern.proc.pid/tcsm sysctls) is a macOS concept with no \
                         Linux equivalent. Run browser roles under the macOS (Seatbelt) backend."
                    .into(),
            });
        }
        policy.check_symlinked_roots().map_err(|reason| PolicyError { reason })?;
        policy.check_handoff_exempt().map_err(|reason| PolicyError { reason })?;
        // TartarOS can always express the rest of the policy by restructuring
        // (the carve, built when the run is planned).
        Ok(())
    }

    fn run(&self, policy: &Policy, command: &[String]) -> Result<RunOutcome, RunError> {
        self.validate(policy).map_err(|e| RunError { reason: e.reason })?;
        if command.is_empty() {
            return Err(RunError { reason: "empty command".into() });
        }
        run_impl(policy, command)
    }
}

impl LandlockBackend {
    /// Spawn the confined command without waiting, so collectors can observe its
    /// process tree by pid while it runs. Linux only.
    #[cfg(target_os = "linux")]
    pub fn spawn(
        &self,
        policy: &Policy,
        command: &[String],
    ) -> Result<std::process::Child, RunError> {
        self.validate(policy).map_err(|e| RunError { reason: e.reason })?;
        if command.is_empty() {
            return Err(RunError { reason: "empty command".into() });
        }
        let (child, placeholders) = spawn_confined(policy, command, None)?;
        // The caller owns the child, so nothing here knows when the run ends: the
        // absent-handoff placeholders stay (empty, read-only). Removing them now
        // would detach the read-only binds the agent relies on.
        std::mem::forget(placeholders);
        Ok(child)
    }

    #[cfg(not(target_os = "linux"))]
    pub fn spawn(
        &self,
        _policy: &Policy,
        _command: &[String],
    ) -> Result<std::process::Child, RunError> {
        Err(RunError { reason: "spawn is Linux-only".into() })
    }

    /// Run confined AND observe it with collectors, under the SAME supervisor as
    /// [`Backend::run`] (timeout, resource limits, process-group reaping). Enabling
    /// observation never changes the enforcement guarantees (external review P0).
    #[cfg(target_os = "linux")]
    pub fn run_observed<F>(
        &self,
        policy: &Policy,
        command: &[String],
        sink: &mut dyn EffectSink,
        make_collectors: F,
    ) -> Result<RunOutcome, RunError>
    where
        F: FnOnce(u32) -> Vec<Box<dyn Collector>>,
    {
        self.validate(policy).map_err(|e| RunError { reason: e.reason })?;
        if command.is_empty() {
            return Err(RunError { reason: "empty command".into() });
        }
        let cg = match cgroup::create_cgroup(policy) {
            Ok(c) => c,
            // Strict + a cgroup present but a requested cap could not be installed
            // (partial delegation): abort with the precise cause (ADV-04).
            Err(reason) => return Err(RunError { reason: format!("strict mode: {reason}; refusing to run") }),
        };
        if policy.strict && cg.is_none() && (policy.max_processes.is_some() || policy.max_memory_bytes.is_some()) {
            return Err(RunError { reason: "strict mode: requested resource caps cannot be guaranteed on this host (no usable cgroup v2); refusing to run".into() });
        }
        let procs = cg.as_ref().map(|c| c.procs_path());
        // If confined_command or spawn fails here, `cg` drops and tears down the
        // cgroup — no explicit cleanup, no leak on the error paths.
        let (child, launched) = spawn_confined(policy, command, procs)?;
        let mut cols = make_collectors(child.id());
        let code = supervise(child, policy.timeout, cg.as_ref().map(|c| c.dir()), &mut cols, sink);
        report_guard_stats(&launched);
        drop(launched);
        Ok(RunOutcome { exit_code: code }) // cg drops here -> cgroup torn down
    }

    #[cfg(not(target_os = "linux"))]
    pub fn run_observed<F>(
        &self,
        _policy: &Policy,
        _command: &[String],
        _sink: &mut dyn EffectSink,
        _make_collectors: F,
    ) -> Result<RunOutcome, RunError>
    where
        F: FnOnce(u32) -> Vec<Box<dyn Collector>>,
    {
        Err(RunError { reason: "run_observed is Linux-only".into() })
    }
}

#[cfg(not(target_os = "linux"))]
fn run_impl(_policy: &Policy, _command: &[String]) -> Result<RunOutcome, RunError> {
    Err(RunError { reason: "linux-landlock enforcement is only available on Linux".into() })
}

#[cfg(target_os = "linux")]
fn run_impl(policy: &Policy, command: &[String]) -> Result<RunOutcome, RunError> {
    use tartaros_core::VecSink;
    let cg = match cgroup::create_cgroup(policy) {
        Ok(c) => c,
        Err(reason) => return Err(RunError { reason: format!("strict mode: {reason}; refusing to run") }),
    };
    if policy.strict && cg.is_none() && (policy.max_processes.is_some() || policy.max_memory_bytes.is_some()) {
        return Err(RunError { reason: "strict mode: requested resource caps cannot be guaranteed on this host (no usable cgroup v2); refusing to run".into() });
    }
    let procs = cg.as_ref().map(|c| c.procs_path());
    // `cg` drops on every exit path (incl. the `?` below) -> cgroup torn down.
    let (child, launched) = spawn_confined(policy, command, procs)?;
    let code = supervise(child, policy.timeout, cg.as_ref().map(|c| c.dir()), &mut [], &mut VecSink::default());
    report_guard_stats(&launched);
    drop(launched); // the run is over: remove the absent-handoff placeholders
    Ok(RunOutcome { exit_code: code })
}

/// The pauses before each new plan when a protected path vanished between the
/// plan and its mount (`namespace::MOUNT_TARGET_VANISHED`): one attempt more than
/// pauses. Growing, because what removes it is usually a whole tree going
/// (`rm -rf` of another run's repo), and each plan made while it goes picks a
/// file it has not reached yet: three plans back to back fell inside one removal
/// in a parallel seisin suite. Half a second in all, at most.
#[cfg(target_os = "linux")]
const VANISHED_PAUSES_MS: [u64; 3] = [20, 100, 400];

// What a test does between a plan and its spawn: removes a protected path, as
// another run sharing the scratch root would.
#[cfg(all(target_os = "linux", test))]
thread_local! {
    static BETWEEN_PLAN_AND_SPAWN: std::cell::RefCell<Option<Box<dyn FnMut(usize)>>> =
        std::cell::RefCell::new(None);
    static BEFORE_HANDOFF_PLACEHOLDER: std::cell::RefCell<Option<Box<dyn FnMut(&std::path::Path)>>> =
        std::cell::RefCell::new(None);
}

/// Plan the run and spawn it. A mount target gone by the time the child mounts it
/// fails that attempt when a new plan would protect it better (namespace::
/// vanished): a protected path a placeholder would hold, a hidden directory that
/// is a socket now. The run is then planned again from the tree as it is: the
/// path is held with a placeholder, the socket covered. Runs that share a
/// scratch root remove each other's repos while one is being set up; this is
/// that race, measured in parallel seisin suites. A failed attempt's
/// placeholders are removed with it.
#[cfg(target_os = "linux")]
fn spawn_confined(
    policy: &Policy,
    command: &[String],
    cgroup_procs: Option<String>,
) -> Result<(std::process::Child, Launched), RunError> {
    let mut attempt = 1;
    let mut warned = false;
    loop {
        let planned = match confined_command(policy, command, cgroup_procs.clone()) {
            Err(e) if e.reason.starts_with(PLAN_VANISHED) => Err(e.reason[PLAN_VANISHED.len()..].to_string()),
            other => Ok(other?),
        };
        let Planned { mut cmd, placeholders, mount_targets, new_entries, guard_stats } = match planned {
            Ok(p) => p,
            Err(reason) => {
                let Some(pause) = VANISHED_PAUSES_MS.get(attempt - 1) else {
                    return Err(RunError { reason: format!("{reason} ({attempt} attempts)") });
                };
                std::thread::sleep(std::time::Duration::from_millis(*pause));
                attempt += 1;
                continue;
            }
        };
        #[cfg(test)]
        BETWEEN_PLAN_AND_SPAWN.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f(attempt)
            }
        });
        // Said once, before the command, from the carve the run gets.
        if let Some(w) = new_entries.filter(|_| !warned) {
            eprintln!("{w}");
            warned = true;
        }
        match spawn_forwarding(&mut cmd) {
            Ok(child) => return Ok((child, Launched { _placeholders: placeholders, guard_stats })),
            Err(e) if e.raw_os_error() == Some(namespace::MOUNT_TARGET_VANISHED) => {
                // Looked at before the placeholders go, which are bind targets too.
                let gone = mount_targets.iter().find(|p| std::fs::symlink_metadata(p).is_err()).cloned();
                drop(placeholders);
                let Some(pause) = VANISHED_PAUSES_MS.get(attempt - 1) else {
                    let what = gone.map_or_else(|| "a protected path".to_string(), |p| p.display().to_string());
                    return Err(RunError {
                        reason: format!(
                            "spawn: {what} kept vanishing while the run was set up ({attempt} attempts); \
                             refusing to run without it"
                        ),
                    });
                };
                std::thread::sleep(std::time::Duration::from_millis(*pause));
                attempt += 1;
            }
            Err(e) => return Err(RunError { reason: format!("spawn: {e}") }),
        }
    }
}

/// Build a `Command` that applies the Landlock ruleset in the child just before
/// exec. Shared by `run` (waits) and `spawn` (observed).
#[cfg(target_os = "linux")]
/// The EXISTING trust-handoff + explicit-write-deny paths we would protect with
/// read-only bind mounts, or empty when the bind-mount strategy is unavailable
/// (no mount privilege) or unneeded (nothing to protect). Non-empty means the
/// workspace is granted wholesale and these are bound read-only (option B:
/// existing paths only — the working tree is never materialized/touched).
#[cfg(target_os = "linux")]
fn robind_targets(policy: &Policy, handoff: &[tartaros_core::FsRule]) -> Option<BindPlan> {
    // Need a mount namespace: real root has it; otherwise a user namespace can
    // grant it (unless the host blocks unprivileged userns, e.g. AppArmor). The
    // probe forks, so only call it when there is actually something to protect.
    let mut paths: Vec<PathBuf> = Vec::new();
    for r in handoff {
        paths.push(r.path.clone());
    }
    for r in policy.fs_rules.iter().filter(|r| r.access == tartaros_core::Access::Deny) {
        paths.push(r.path.clone());
    }
    let mut paths: Vec<PathBuf> = paths.iter().map(|p| tartaros_core::resolve_best_effort(p)).collect();
    paths.sort();
    paths.dedup();
    paths.retain(|p| p.exists());
    // An explicit deny on a path that does not exist yet can't be bound
    // read-only (there is nothing to bind) and the whole-root grant would let it
    // be created. With a mount namespace it is held by a placeholder at its first
    // missing component (create_placeholders), as an absent handoff path is; where
    // one cannot be planted (under /dev, through a symlink, in a directory this
    // process cannot write) the policy uses the carve, which withholds the nearest
    // existing ancestor instead. Only one inside a writable root (or /dev) needs
    // either: no write grant reaches one outside them.
    let absent = absent_write_denies_in_roots(policy);
    if !absent_denies_placeable(&absent, policy) {
        return None;
    }
    // Same for a handoff name that is a symlink resolving nowhere: only the carve,
    // which withholds the link's parent, keeps the link from being replaced.
    if !Policy::unresolvable_links_in(handoff).is_empty() {
        return None;
    }
    // Nothing to protect, or no way to create a mount namespace on this host: fall
    // back to the Landlock carve (the probe forks, so gate it on paths first).
    if (paths.is_empty() && absent.is_empty()) || !namespace::mount_ns_capable() {
        return None;
    }
    Some(BindPlan { existing: paths, absent })
}

/// The bind-mount strategy for one run: the protected paths that exist, bound
/// read-only, and the explicit denies that do not, each held by a placeholder.
#[cfg(target_os = "linux")]
struct BindPlan {
    existing: Vec<PathBuf>,
    absent: Vec<PathBuf>,
}

/// The explicit write denies that do not exist yet and that a write grant would
/// reach: inside a writable root, or /dev (granted to every run). Compared on
/// the resolved paths, so a deny spelt through a symlink into a root counts.
/// Whether every absent explicit write deny can get a placeholder: inside a
/// writable root (not only /dev, which is granted but never planted in), its
/// first missing component in an existing directory, no symlink on the way.
#[cfg(target_os = "linux")]
fn absent_denies_placeable(absent: &[PathBuf], policy: &Policy) -> bool {
    let roots: Vec<PathBuf> = policy.writable_roots.iter().map(|r| tartaros_core::resolve_best_effort(r)).collect();
    absent.iter().all(|d| {
        let p = first_missing(d);
        p.parent().is_some_and(|d| d.is_dir() && roots.iter().any(|r| d.starts_with(r)) && writable_dir(d)) && !has_symlink_component(&p)
    })
}

/// The first component of `d` that does not exist (itself, if its parent does).
#[cfg(target_os = "linux")]
fn first_missing(d: &std::path::Path) -> PathBuf {
    let mut p = d.to_path_buf();
    while let Some(parent) = p.parent() {
        if std::fs::symlink_metadata(parent).is_ok() {
            break;
        }
        p = parent.to_path_buf();
    }
    p
}

/// Whether this process may create an entry in `d`: a placeholder that cannot be
/// made there leaves the deny unheld, so such a policy keeps the carve.
#[cfg(target_os = "linux")]
fn writable_dir(d: &std::path::Path) -> bool {
    cstring(d).is_some_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
}

#[cfg(target_os = "linux")]
fn absent_write_denies_in_roots(policy: &Policy) -> Vec<PathBuf> {
    let granted: Vec<PathBuf> = policy
        .writable_roots
        .iter()
        .map(|r| tartaros_core::resolve_best_effort(r))
        .chain(std::iter::once(PathBuf::from("/dev")))
        .collect();
    policy
        .absent_write_denies()
        .into_iter()
        .filter(|d| granted.iter().any(|r| d.starts_with(r)))
        .collect()
}

/// A writable root in which the run cannot create new entries, and why.
#[cfg(target_os = "linux")]
pub struct RootWithoutNewEntries {
    pub root: PathBuf,
    /// The denies below it that the carve withholds it for.
    pub denies: Vec<PathBuf>,
    /// Why the bind-mount strategy, which would lift it, is not used.
    pub because: String,
}

/// The writable roots this policy, on this host, leaves without the right to
/// create new entries directly in them: the carve grants a root's existing
/// children but never the root itself when a deny lies below it. Empty under
/// the bind-mount strategy. Read off the same carve the run uses, so it says
/// exactly what the run will do.
#[cfg(target_os = "linux")]
pub fn roots_without_new_entries(policy: &Policy) -> Vec<RootWithoutNewEntries> {
    new_entry_limits(policy).0
}

/// The `.git` directories, directly in a writable root, in which the run cannot
/// create new entries: under the carve, `.git` is withheld because its hooks and
/// config are denied, so git cannot write `index.lock` and every `git add` or
/// `git commit` fails. Empty under the bind-mount strategy.
#[cfg(target_os = "linux")]
pub fn git_dirs_without_new_entries(policy: &Policy) -> Vec<PathBuf> {
    new_entry_limits(policy).1
}

/// [`roots_without_new_entries`] and [`git_dirs_without_new_entries`] at once,
/// from one walk of the tree and one carve.
#[cfg(target_os = "linux")]
pub fn new_entry_limits(policy: &Policy) -> (Vec<RootWithoutNewEntries>, Vec<PathBuf>) {
    let handoff = policy.trust_handoff_rules();
    if robind_targets(policy, &handoff).is_some() {
        return (Vec::new(), Vec::new());
    }
    let grants = policy.linux_write_allowlist_from(&handoff, &on_readonly_mount);
    new_entry_limits_from(policy, &handoff, &grants)
}

/// [`new_entry_limits`] of a carve already built (`grants`, from `handoff`):
/// what a run says it will refuse, read off the grants it gives.
#[cfg(target_os = "linux")]
fn new_entry_limits_from(policy: &Policy, handoff: &[tartaros_core::FsRule], grants: &[PathBuf]) -> (Vec<RootWithoutNewEntries>, Vec<PathBuf>) {
    use tartaros_core::resolve_best_effort;
    let because = carve_because(policy);
    let denied: Vec<PathBuf> = policy
        .fs_rules
        .iter()
        .filter(|r| r.access == tartaros_core::Access::Deny)
        .map(|r| resolve_best_effort(&r.path))
        .chain(handoff.iter().map(|r| resolve_best_effort(&r.path)).filter(|p| p.exists()))
        .filter(|p| !on_readonly_mount(p))
        .collect();
    let mut roots = Vec::new();
    for root in &policy.writable_roots {
        let r = resolve_best_effort(root);
        if !r.is_dir() || grants.contains(&r) {
            continue;
        }
        let mut denies: Vec<PathBuf> = denied.iter().filter(|d| d.starts_with(&r) && **d != r).cloned().collect();
        if denies.is_empty() {
            // The root itself is denied (or lies inside a deny): nothing in it is
            // writable, which is not this limit.
            continue;
        }
        denies.sort();
        denies.dedup();
        roots.push(RootWithoutNewEntries { root: root.clone(), denies, because: because.clone() });
    }
    let gits = if policy.trust_handoff_on() {
        policy
            .writable_roots
            .iter()
            .map(|r| resolve_best_effort(r).join(".git"))
            .filter(|g| g.is_dir() && !grants.iter().any(|w| w == g))
            .collect()
    } else {
        Vec::new()
    };
    (roots, gits)
}

/// The warning `run` gives before the command, from [`new_entry_limits`]: say
/// where the carve will refuse new entries before the first EACCES does,
/// directly in a writable root with a deny below it, and in a repository's
/// `.git` (its hooks and config are denied), which makes `git add` and `git
/// commit` fail on `.git/index.lock`. Measured 2026-11-27 on Ubuntu 24.04
/// without root: `explain` said it and `run` did not. None when nothing is
/// refused.
#[cfg(target_os = "linux")]
fn new_entry_warning(policy: &Policy, roots: &[RootWithoutNewEntries], gits: &[PathBuf]) -> Option<String> {
    if roots.is_empty() && gits.is_empty() {
        return None;
    }
    let mut what: Vec<String> = roots.iter().map(|w| w.root.display().to_string()).collect();
    what.extend(gits.iter().map(|g| format!("{} (git add/commit will fail)", g.display())));
    let because = roots.first().map(|w| w.because.clone()).unwrap_or_else(|| carve_because(policy));
    Some(format!(
        "tartaros: warning: new files cannot be created directly in {}; existing files and subdirectories \
         are writable. Why: {}",
        what.join(", "),
        if because.ends_with('.') { because.clone() } else { format!("{because}.") }
    ))
}

/// What holding one write deny costs this run, for a launcher that reports it
/// (`explain --json`, `confinement.readonly[].note`; goose#12805). Under the
/// carve, the directories between the writable root and the deny are granted
/// entry by entry, so nothing new can be created in them: that is the cost.
/// None under the bind mounts, or when the deny lies outside every writable
/// root (nothing around it was writable).
#[cfg(target_os = "linux")]
pub fn write_deny_cost(policy: &Policy, path: &std::path::Path) -> Option<String> {
    use tartaros_core::resolve_best_effort;
    let handoff = policy.trust_handoff_rules();
    if robind_targets(policy, &handoff).is_some() {
        return None;
    }
    let real = resolve_best_effort(path);
    let roots: Vec<PathBuf> = policy.writable_roots.iter().map(|r| resolve_best_effort(r)).collect();
    let root = roots.iter().filter(|r| real.starts_with(r) && real != **r).max_by_key(|r| r.as_os_str().len())?;
    let grants = policy.linux_write_allowlist_from(&handoff, &on_readonly_mount);
    let mut withheld: Vec<PathBuf> = real
        .ancestors()
        .skip(1)
        .take_while(|a| a.starts_with(root))
        .filter(|a| a.is_dir() && !grants.iter().any(|g| a.starts_with(g)))
        .map(|a| a.to_path_buf())
        .collect();
    if withheld.is_empty() {
        return None;
    }
    withheld.reverse();
    let because = if namespace::mount_ns_capable() {
        carve_because(policy)
    } else {
        "this host gives no mount namespace for a read-only bind".into()
    };
    let dirs = withheld.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(", ");
    Some(format!("nothing new can be created in {dirs} ({because}); existing entries there stay writable"))
}

/// Why the run uses the carve instead of the bind mounts (for a warning).
#[cfg(target_os = "linux")]
pub fn carve_reason(policy: &Policy) -> String {
    carve_because(policy)
}

/// Why the run uses the carve instead of the bind mounts.
#[cfg(target_os = "linux")]
fn carve_because(policy: &Policy) -> String {
    let absent_inside = absent_write_denies_in_roots(policy);
    if !namespace::mount_ns_capable() {
        format!("no mount namespace on this host: {}", namespace::userns_blocker_hint())
    } else if !absent_inside.is_empty() && !absent_denies_placeable(&absent_inside, policy) {
        format!(
            "a write deny inside a writable root does not exist yet ({}), and no placeholder can be put there to bind",
            absent_inside[0].display()
        )
    } else {
        "a trust-handoff link there resolves nowhere, and a read-only bind mount needs something to bind".into()
    }
}

/// Does this run hold an absent trust-handoff path (`tartaros why`)? A repo's
/// missing `.git/hooks` or `.git/config` always (a placeholder, bound read-only
/// or carved); a top-level name with a mount namespace, or with `--materialize`.
/// A new name in a nested directory is not held (docs/limits.md).
#[cfg(target_os = "linux")]
pub fn absent_handoff_held(policy: &Policy, p: &std::path::Path) -> bool {
    use tartaros_core::resolve_best_effort;
    let in_git_dir = p.parent().is_some_and(|g| g.file_name().is_some_and(|n| n == ".git") && g.is_dir());
    if in_git_dir && matches!(p.file_name().and_then(|n| n.to_str()), Some("hooks" | "config")) {
        return true;
    }
    let roots: Vec<PathBuf> = policy.writable_roots.iter().map(|r| resolve_best_effort(r)).collect();
    let mut first = p.to_path_buf();
    while let Some(parent) = first.parent() {
        if std::fs::symlink_metadata(parent).is_ok() {
            break;
        }
        first = parent.to_path_buf();
    }
    let at_top = first.parent().is_some_and(|d| roots.iter().any(|r| d == r.as_path()));
    if namespace::mount_ns_capable() {
        return at_top || p.components().any(|c| c.as_os_str() == ".git");
    }
    policy.materialize_absent_handoff && policy.handoff_placeholders().iter().any(|h| resolve_best_effort(h) == p)
}

/// Does the trust-handoff guard refuse making `path` (`tartaros why`)? A
/// handoff name at any depth under a writable root, present or not, when the
/// guard is on for this run.
#[cfg(target_os = "linux")]
pub fn handoff_guard_denies(policy: &Policy, path: &std::path::Path) -> Option<String> {
    use std::os::unix::ffi::OsStrExt;
    if !handoff_guard_on(policy) {
        return None;
    }
    let real = tartaros_core::resolve_best_effort(path);
    let m = tartaros_core::HandoffMatcher::new(policy);
    let bytes = real.as_os_str().as_bytes();
    if real.file_name().is_some_and(|n| n == ".git") && m.guards(bytes) {
        return Some(format!("trust-handoff: {} may be made only as a directory (a .git file would point git elsewhere)", real.display()));
    }
    m.protected(bytes).then(|| {
        let note = if real.ends_with(".git/config") {
            "; in a repository made during the run, git's own write of it is let in when its keys pass the check"
        } else if real.parent().is_some_and(|p| p.ends_with(".git/hooks")) {
            "; in a repository made during the run, *.sample files are let in"
        } else {
            ""
        };
        format!("trust-handoff: {} is a handoff name, refused at any depth by the guard{note}", real.display())
    })
}

/// A write the policy allows that this run's carve still denies, and why: the
/// carve grants a withheld directory's existing children only, so a new entry
/// in it is denied (`tartaros why` asks this after `Policy::why`). None when the
/// run uses the bind mounts or the carve grants the path.
#[cfg(target_os = "linux")]
pub fn carve_denies_write(policy: &Policy, path: &std::path::Path) -> Option<String> {
    use tartaros_core::resolve_best_effort;
    let handoff = policy.trust_handoff_rules();
    if robind_targets(policy, &handoff).is_some() {
        return None;
    }
    let real = resolve_best_effort(path);
    let grants = policy.linux_write_allowlist_from(&handoff, &on_readonly_mount);
    if grants.iter().any(|g| real.starts_with(g)) {
        return None;
    }
    let held = real.ancestors().skip(1).find(|a| a.exists()).unwrap_or(&real).to_path_buf();
    Some(format!(
        "Linux: nothing new can be created in {}, because {}; its existing entries stay writable",
        held.display(),
        carve_because(policy)
    ))
}

/// Is `p` an existing path on a read-only mount? Such a path cannot be written,
/// unlinked or renamed whatever Landlock allows (a read-only bind of an outer
/// sandbox, say), so the write carve need not withhold its parent.
#[cfg(target_os = "linux")]
fn on_readonly_mount(p: &std::path::Path) -> bool {
    let Some(c) = cstring(p) else { return false };
    let mut sv: libc::statvfs = unsafe { std::mem::zeroed() };
    unsafe { libc::statvfs(c.as_ptr(), &mut sv) == 0 && sv.f_flag & libc::ST_RDONLY != 0 }
}

#[cfg(target_os = "linux")]
fn cstring(p: &std::path::Path) -> Option<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(p.as_os_str().as_bytes()).ok()
}

/// The empty files this run put at absent handoff paths. Dropping it removes
/// each one that is still an empty regular file, so the workspace is left as it
/// was found. A run that is killed outright leaves them behind, empty and
/// read-only (sandbox-runtime leaves its /dev/null mount points the same way).
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct Placeholders(Vec<PathBuf>);

#[cfg(target_os = "linux")]
impl Placeholders {
    fn paths(&self) -> impl Iterator<Item = &PathBuf> {
        self.0.iter()
    }
}

#[cfg(target_os = "linux")]
impl Drop for Placeholders {
    fn drop(&mut self) {
        for p in &self.0 {
            // A `.git/commondir` placeholder holds `.` (see create_placeholders).
            let untouched = |m: std::fs::Metadata| m.is_file() && (m.len() == 0 || (m.len() == 1 && p.file_name().is_some_and(|n| n == "commondir") && std::fs::read(p).is_ok_and(|b| b == b".")));
            if std::fs::symlink_metadata(p).map(untouched).unwrap_or(false) {
                let _ = std::fs::remove_file(p);
            } else if std::fs::symlink_metadata(p).map(|m| m.is_dir()).unwrap_or(false) {
                let _ = std::fs::remove_dir(p); // only if still empty
            }
        }
    }
}

/// Marks a plan that failed because a path it was holding vanished meanwhile
/// (its directory gone, or a file now), so `spawn_confined` plans again rather
/// than fail the run: the race of `namespace::MOUNT_TARGET_VANISHED`, met one
/// step earlier, while a placeholder is put in place. Never shown: the reason
/// is stripped of it before it leaves `spawn_confined`.
#[cfg(target_os = "linux")]
const PLAN_VANISHED: &str = "\u{0}vanished\u{0}";

/// Why a placeholder could not be made; marked `PLAN_VANISHED` when its
/// directory went away meanwhile.
#[cfg(target_os = "linux")]
fn placeholder_failed(what: &str, p: &std::path::Path, e: &std::io::Error, unheld: &str) -> String {
    let reason = format!("{what} {}: {e}; refusing to run with it {unheld}", p.display());
    match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory => format!("{PLAN_VANISHED}{reason}"),
        _ => reason,
    }
}

/// Whether a protected path that exists now would be held by a placeholder if it
/// were gone, as `create_placeholders` and `absent_write_denies_in_roots` decide:
/// an explicit write deny inside a writable root, or a handoff path inside one at
/// its top level or in a repository's git internals. Anything else, absent, is
/// what any absent nested handoff path is. True when unsure.
#[cfg(target_os = "linux")]
fn held_if_absent(policy: &Policy, p: &std::path::Path) -> bool {
    use tartaros_core::resolve_best_effort;
    let roots: Vec<PathBuf> = policy.writable_roots.iter().map(|r| resolve_best_effort(r)).collect();
    if !roots.iter().any(|r| p.starts_with(r)) {
        return false;
    }
    let explicit = policy
        .fs_rules
        .iter()
        .filter(|r| r.access == tartaros_core::Access::Deny)
        .any(|r| resolve_best_effort(&r.path) == p);
    let at_top = p.parent().is_some_and(|d| roots.iter().any(|r| d == r.as_path()));
    explicit || at_top || p.components().any(|c| c.as_os_str() == ".git")
}

/// Without a mount namespace the carve protects only what exists (Landlock
/// matches inodes), so a repository whose `.git` has no `hooks` directory, or no
/// `config`, would let the agent create one: a checkout made by go-git or
/// libgit2, or `git init --template=`, has none. Before the carve is built, put
/// them there: an empty `hooks` directory (git's own layout), an empty
/// read-only `config` and `config.worktree`, and in a linked worktree's gitdir
/// an empty read-only `config.worktree` and `commondir`. The carve then denies them like any existing handoff
/// path, and they are removed when the run ends if still empty. Measured before
/// this: `mkdir .git/hooks && echo x > .git/hooks/h` succeeded, `--materialize`
/// included. Never through a symlinked component; fails closed.
#[cfg(target_os = "linux")]
fn create_git_placeholders(policy: &Policy, handoff: &[tartaros_core::FsRule]) -> Result<Placeholders, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let roots: Vec<PathBuf> = policy.writable_roots.iter().map(|r| tartaros_core::resolve_best_effort(r)).collect();
    let mut made = Placeholders::default();
    for rule in handoff {
        let p = tartaros_core::resolve_best_effort(&rule.path);
        let Some(dir) = p.parent() else { continue };
        // In `.git` itself, or in a linked worktree's `.git/worktrees/<name>/`.
        let in_worktree = dir.parent().is_some_and(|w| w.file_name().is_some_and(|n| n == "worktrees") && w.parent().is_some_and(|g| g.file_name().is_some_and(|n| n == ".git")));
        if !(dir.file_name().is_some_and(|n| n == ".git") || in_worktree) || !dir.is_dir() || std::fs::symlink_metadata(&p).is_ok() {
            continue;
        }
        if !roots.iter().any(|r| p.starts_with(r)) || has_symlink_component(&p) {
            continue;
        }
        let file = || std::fs::OpenOptions::new().write(true).create_new(true).mode(0o444).open(&p).map(|_| ());
        // Empty and read-only: git reads an empty `config` or `config.worktree` as
        // no settings, and a real linked worktree always has its `commondir`, so
        // one put there stands in for a gitdir that was already incomplete.
        let made_it = match (p.file_name().and_then(|n| n.to_str()), in_worktree) {
            (Some("hooks"), false) => std::fs::create_dir(&p),
            (Some("config" | "config.worktree"), false) => file(),
            (Some("config.worktree" | "commondir"), true) => file(),
            _ => continue,
        };
        match made_it {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(placeholder_failed("git placeholder", &p, &e, "unprotected")),
        }
        if p.is_file() {
            let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444));
        }
        made.0.push(p);
    }
    Ok(made)
}

/// Create the placeholder for every absent trust-handoff path under a writable
/// root: an empty 0444 file at its first missing component. Never through a
/// symlinked component (it could point anywhere), created O_EXCL. Fails closed.
#[cfg(target_os = "linux")]
fn create_placeholders(policy: &Policy, handoff: &[tartaros_core::FsRule], absent_denies: &[PathBuf]) -> Result<(Placeholders, Vec<PathBuf>), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let roots: Vec<PathBuf> = policy.writable_roots.iter().map(|r| tartaros_core::resolve_best_effort(r)).collect();
    let mut firsts: Vec<PathBuf> = Vec::new();
    for rule in handoff {
        let mut p = rule.path.clone();
        if std::fs::symlink_metadata(&p).is_ok() {
            continue;
        }
        let in_git = p.components().any(|c| c.as_os_str() == ".git");
        while let Some(parent) = p.parent() {
            if std::fs::symlink_metadata(parent).is_ok() {
                break;
            }
            p = parent.to_path_buf();
        }
        // Only at a root's top level (`.mcp.json`, `.claude` for
        // `.claude/settings.json`) and in a repository's git internals: the rules
        // also name every absent handoff file in every nested directory (macOS
        // denies those by pattern), and a placeholder in each would litter the
        // whole tree.
        let at_top = p.parent().map(|d| roots.iter().any(|r| d == r.as_path())).unwrap_or(false);
        if !at_top && !in_git {
            continue;
        }
        let parent_is_dir = p.parent().map(|d| d.is_dir()).unwrap_or(false);
        let in_root = p.parent().map(|d| roots.iter().any(|r| d.starts_with(r))).unwrap_or(false);
        if parent_is_dir && in_root && !has_symlink_component(&p) {
            firsts.push(p);
        }
    }
    firsts.sort();
    firsts.dedup();
    let mut made = Placeholders::default();
    // An explicit write deny that did not exist when the strategy was chosen
    // (robind_targets, which checked each can be planted): held the same way, at
    // its first missing component. One that appeared since is bound as it is;
    // one that cannot be planted now fails the run rather than go unheld.
    let mut appeared = Vec::new();
    for d in absent_denies {
        if std::fs::symlink_metadata(d).is_ok() {
            appeared.push(d.clone());
            continue;
        }
        // Below a placeholder this loop already planted (`.goose` before
        // `.goose/agents`): that read-only file already holds it, since nothing
        // can be created under a file, and planting again would fail on it.
        if made.0.iter().any(|m| d.starts_with(m)) {
            continue;
        }
        let p = first_missing(d);
        match std::fs::OpenOptions::new().write(true).create_new(true).mode(0o444).open(&p) {
            Ok(_) => {
                let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o444));
                made.0.push(p);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => appeared.push(p),
            Err(e) => return Err(placeholder_failed("placeholder for the deny", d, &e, "unheld")),
        }
    }
    for p in firsts {
        #[cfg(test)]
        BEFORE_HANDOFF_PLACEHOLDER.with(|h| {
            if let Some(f) = h.borrow_mut().as_mut() {
                f(&p)
            }
        });
        // In the working tree an empty directory, which git does not see: an
        // empty file there showed in the agent's `git status` and went into its
        // `git add . && git commit` (18 of them in a plain repo). It holds the
        // name the same way: no file can be created where a directory is, and
        // it is bound read-only. In a repository's git internals, where git reads
        // what it finds and never lists it, an empty file as before.
        let in_git = p.components().any(|c| c.as_os_str() == ".git");
        // Except `.git/commondir`: git refuses to run on an empty one ("failed
        // to read"), and one that holds `.` names the gitdir itself, which is
        // what git uses when there is none.
        let commondir = p.file_name().is_some_and(|n| n == "commondir") && p.parent().and_then(|d| d.file_name()).is_some_and(|n| n == ".git");
        let created = if in_git {
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o444).open(&p).and_then(|mut f| {
                use std::io::Write;
                if commondir { f.write_all(b".") } else { Ok(()) }
            })
        } else {
            std::fs::create_dir(&p)
        };
        match created {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            // A directory we cannot write to is one the agent cannot create in
            // either (same user, and Landlock grants no more than the mode).
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
            Err(e) => return Err(placeholder_failed("handoff placeholder", &p, &e, "unprotected")),
        }
        // 0555 for a directory: walking the tree (`find`, `rg`) may enter it.
        let _ = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(if in_git { 0o444 } else { 0o555 }));
        made.0.push(p);
    }
    Ok((made, appeared))
}

/// Mount-level hardening for a run with its own mount namespace, built in the
/// parent (the child must not allocate): `pins` are bound onto themselves
/// read-write, `seal` remounted read-only, `hide` covered with an empty tmpfs,
/// `hide_files` covered with /dev/null.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct MountPlan {
    pins: Vec<std::ffi::CString>,
    seal: Vec<std::ffi::CString>,
    hide: Vec<std::ffi::CString>,
    hide_files: Vec<std::ffi::CString>,
}

#[cfg(target_os = "linux")]
fn mount_plan(policy: &Policy, binds: &[PathBuf]) -> MountPlan {
    use tartaros_core::resolve_best_effort;
    let roots: Vec<PathBuf> = policy
        .writable_roots
        .iter()
        .map(|r| resolve_best_effort(r))
        .filter(|r| r.exists())
        .collect();
    let under = |p: &std::path::Path, set: &[PathBuf]| set.iter().any(|r| p.starts_with(r));
    // Pins: the roots and /dev (kept writable), then every dot-directory between
    // a root and a protected path (`.git` for `.git/config`), outermost first. A
    // root inside a protected path is not pinned: the read-only bind over that
    // path must cover it (`--write-deny work/proj` with a root `work/proj/out`).
    let mut pins: Vec<PathBuf> = roots.iter().filter(|r| !under(r, binds)).cloned().collect();
    pins.push(PathBuf::from("/dev"));
    let mut holders: Vec<PathBuf> = Vec::new();
    for b in binds {
        let Some(root) = roots.iter().filter(|r| b.starts_with(r)).max_by_key(|r| r.components().count()) else {
            continue;
        };
        let mut a = b.parent();
        while let Some(d) = a {
            if d == root.as_path() || !d.starts_with(root) {
                break;
            }
            if d.file_name().map(|n| n.to_string_lossy().starts_with('.')).unwrap_or(false) && d.is_dir() {
                holders.push(d.to_path_buf());
            }
            a = d.parent();
        }
    }
    // An explicit deny inside a root (`--write-deny`, `--read-deny`) pins every
    // directory between the root and it, whatever its name: `mv dir aside &&
    // mkdir dir` would otherwise put a fresh, writable (or readable) path where
    // the deny was.
    let explicit = policy
        .fs_rules
        .iter()
        .filter(|r| r.access == tartaros_core::Access::Deny)
        .map(|r| resolve_best_effort(&r.path))
        .chain(policy.read_denies.iter().map(|d| resolve_best_effort(d)));
    for d in explicit {
        let Some(root) = roots.iter().filter(|r| d.starts_with(r)).max_by_key(|r| r.components().count()) else {
            continue;
        };
        let mut a = d.parent();
        while let Some(dir) = a {
            if dir == root.as_path() || !dir.starts_with(root) {
                break;
            }
            if dir.is_dir() {
                holders.push(dir.to_path_buf());
            }
            a = dir.parent();
        }
    }
    holders.sort_by_key(|h| h.components().count());
    holders.dedup();
    pins.extend(holders);
    // Seal: every mount point outside the roots, /dev, /proc and /sys.
    let keep: Vec<PathBuf> = ["/dev", "/proc", "/sys"].iter().map(PathBuf::from).chain(roots.iter().cloned()).collect();
    let mut seal: Vec<PathBuf> = mount_points().into_iter().filter(|m| !under(m, &keep)).collect();
    seal.sort();
    seal.dedup();
    // Hide: read-denied directories that hold no root and no read-allow, inside a
    // root or not. A deny inside the workspace was left to Landlock, which keeps
    // its files unreadable but, once the read carve is on (a read-allow inside a
    // read-deny, as seisin's `isolate` makes), lets it be listed: the right to
    // read a directory comes down from the root above it. Measured: another role
    // listed `vault/` (`secret.md`) and could not read it. A read-only mode-000
    // tmpfs over it shows nothing and takes nothing, and a mount point cannot be
    // renamed away.
    // Only a read-allow that exists keeps a directory from being hidden whole: one
    // that does not would leave the listing open for nothing in it.
    let allows: Vec<PathBuf> = policy.read_allows.iter().map(|a| resolve_best_effort(a)).filter(|a| a.exists()).collect();
    let mut hide: Vec<PathBuf> = policy
        .read_denies
        .iter()
        .map(|d| resolve_best_effort(d))
        .filter(|d| d.is_dir() && d.parent().is_some())
        .filter(|d| !roots.iter().chain(allows.iter()).any(|r| r.starts_with(d)))
        .collect();
    // A read-denied directory that does hold a root or a read-allow (a deny on
    // `/` with the system dirs and the workspace allowed back, the granted
    // model) cannot be covered whole. Landlock keeps what is in it unreadable, but
    // it does not mediate connect(): a unix socket there would stay reachable. So
    // every entry in it that is neither kept nor on the way to a kept path is
    // covered instead, one level at a time.
    let kept: Vec<PathBuf> = roots
        .iter()
        .cloned()
        .chain(allows.iter().filter(|a| a.exists()).cloned())
        .chain(["/dev", "/proc", "/sys"].iter().map(PathBuf::from))
        .collect();
    let mut hide_files: Vec<PathBuf> = Vec::new();
    let holding: Vec<PathBuf> = policy
        .read_denies
        .iter()
        .map(|d| resolve_best_effort(d))
        .filter(|d| d.is_dir() && !under(d, &roots))
        .filter(|d| kept.iter().any(|k| k.starts_with(d)))
        .collect();
    for d in holding {
        hide_beside(&d, &kept, &mut hide, &mut hide_files);
    }
    // A read deny that is itself a unix socket or a fifo (one that replaced a
    // denied directory, say): Landlock does not mediate connect() or a fifo's
    // peer, so it is covered like a socket in a denied directory.
    hide_files.extend(policy.read_denies.iter().map(|d| resolve_best_effort(d)).filter(|d| {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_socket() || m.file_type().is_fifo())
    }));
    hide.sort();
    hide.dedup();
    hide_files.sort();
    hide_files.dedup();
    let cs = |v: Vec<PathBuf>| v.iter().filter_map(|p| cstring(p)).collect();
    MountPlan { pins: cs(pins), seal: cs(seal), hide: cs(hide), hide_files: cs(hide_files) }
}

/// An `O_PATH` descriptor for a Landlock rule. Not `landlock::PathFd`: it opens
/// through `std::fs::OpenOptions`, and Rust's std on musl drops `O_PATH` from
/// `custom_flags`, so the open became a plain read open, which blocks forever
/// on a FIFO (a stray `/tmp/*-pipe` under a carved read deny hung every run)
/// and fails with EACCES where O_PATH would not.
#[cfg(target_os = "linux")]
fn path_fd(path: &std::path::Path) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) })
}

/// The entries of `dir` to cover so that only `kept` paths, and the directories on
/// the way to them, stay reachable: directories go to `dirs`, any other entry
/// (a socket, a fifo, a file) to `files`. Symlinks are left alone: what they lead
/// to is covered, or kept, by its own path. A directory that cannot be listed
/// is left as it is (Landlock still keeps its files unreadable).
#[cfg(target_os = "linux")]
fn hide_beside(dir: &std::path::Path, kept: &[PathBuf], dirs: &mut Vec<PathBuf>, files: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if meta.file_type().is_symlink() || kept.iter().any(|k| path.starts_with(k)) {
            continue;
        }
        if kept.iter().any(|k| k.starts_with(&path)) {
            if meta.is_dir() {
                hide_beside(&path, kept, dirs, files);
            }
            continue;
        }
        if meta.is_dir() {
            dirs.push(path);
        } else {
            files.push(path);
        }
    }
}

/// The mount points of this process's mount namespace (field 5 of
/// /proc/self/mountinfo, with its octal escapes undone).
#[cfg(target_os = "linux")]
fn mount_points() -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let text = std::fs::read("/proc/self/mountinfo").unwrap_or_default();
    let mut out = Vec::new();
    for line in text.split(|b| *b == b'\n') {
        let Some(field) = line.split(|b| *b == b' ').nth(4) else { continue };
        let mut bytes = Vec::with_capacity(field.len());
        let mut i = 0;
        while i < field.len() {
            if field[i] == b'\\' && i + 3 < field.len() && field[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
                bytes.push((field[i + 1] - b'0') * 64 + (field[i + 2] - b'0') * 8 + (field[i + 3] - b'0'));
                i += 4;
            } else {
                bytes.push(field[i]);
                i += 1;
            }
        }
        out.push(PathBuf::from(std::ffi::OsString::from_vec(bytes)));
    }
    out
}

/// Does every run on this host get a private PID namespace (and the rest of the
/// mount-level hardening) by default? True wherever a mount namespace can be
/// created: root with CAP_SYS_ADMIN, or a host that allows unprivileged user
/// namespaces.
#[cfg(target_os = "linux")]
pub fn namespaces_by_default() -> bool {
    namespace::mount_ns_capable()
}

/// Can a run here get its own network namespace (root, or through a user
/// namespace)? The CLI asks before choosing the NET-01 egress bridge
/// ([`tartaros_core::Policy::egress_bridge`]).
#[cfg(target_os = "linux")]
pub fn private_netns_available() -> bool {
    namespace::netns_capable()
}

/// Would this policy be enforced with the read-only bind-mount strategy (whole
/// workspace writable + handoff bound read-only), rather than the write carve?
/// Used by the CLI to decide whether to warn about the carve's create-at-root
/// limitation.
#[cfg(target_os = "linux")]
pub fn uses_bind_mounts(policy: &Policy) -> bool {
    robind_targets(policy, &policy.trust_handoff_rules()).is_some()
}

#[cfg(target_os = "linux")]
fn confined_command(
    policy: &Policy,
    command: &[String],
    cgroup_procs: Option<String>,
) -> Result<Planned, RunError> {
    use landlock::{
        ABI, Access, AccessFs, AccessNet, CompatLevel, Compatible, NetPort, PathBeneath,
        Ruleset, RulesetAttr, RulesetCreatedAttr,
    };
    use tartaros_core::Network;
    use std::os::unix::process::CommandExt;
    use std::process::Command;

    let err = |m: String| RunError { reason: m };

    // NET-01 without root: the egress bridge needs the agent in its own network
    // namespace (only loopback), exactly as --isolate-net builds it; the broker
    // listener the child hands back is its one way out.
    let bridged_policy;
    let policy = if policy.egress_bridge.is_some() && !policy.isolate_network {
        bridged_policy = Policy { isolate_network: true, ..policy.clone() };
        &bridged_policy
    } else {
        policy
    };
    let egress_bridge = policy.egress_bridge.clone();

    // Can this run have its own mount namespace? Root with CAP_SYS_ADMIN can;
    // otherwise only if the host allows an unprivileged user namespace (probed).
    let ns_capable = namespace::mount_ns_capable();
    // --isolate-proc: with namespaces available, give the agent a private PID
    // namespace and a fresh /proc instead of the Landlock read-deny on /proc. The
    // deny also hid the agent's OWN /proc/self (status, maps), breaking ordinary
    // tools; the namespace hides every host process (the supervisor included)
    // while /proc/self keeps working. Without namespaces the deny stays: it still
    // protects, it is just blunter.
    //
    // With namespaces available every run gets that PID namespace, as bubblewrap
    // gives sandbox-runtime and Codex: the agent cannot signal or trace a host
    // process (it cannot name one), and when the supervisor goes away the whole
    // namespace goes with it, background children included. A run with no
    // network grant at all (no --net, port, domain or egress namespace) also gets
    // an empty network namespace: abstract unix sockets live per network
    // namespace, and Landlock on this kernel generation does not scope them.
    let default_netns = ns_capable
        && !matches!(policy.network, Some(Network::Allowed))
        && policy.local_ports.is_empty()
        && policy.allow_domains.is_empty()
        && policy.egress_netns.is_none();
    let nsdefault_policy;
    let policy = if ns_capable {
        nsdefault_policy = Policy {
            isolate_pids: true,
            isolate_process_info: false,
            isolate_network: policy.isolate_network || default_netns,
            ..policy.clone()
        };
        &nsdefault_policy
    } else {
        policy
    };

    // Fail closed with an actionable diagnostic. --isolate-pids / --isolate-net
    // need a private PID/mount/net namespace, which a non-root user can only create
    // inside a user namespace. If the host forbids unprivileged user namespaces
    // (hardened Ubuntu/Debian/Arch, or a container without CAP_SYS_ADMIN) we REFUSE
    // rather than run without the isolation the caller asked for — never a silent
    // downgrade. Root with CAP_SYS_ADMIN never hits this. (The bind-mount strategy degrades to the
    // Landlock carve in the same case, by design — option B — so it is not refused.)
    if (policy.isolate_pids || policy.isolate_network)
        && !namespace::privileged()
        && !namespace::mount_ns_capable()
    {
        return Err(err(format!(
            "refusing to run: --isolate-{} needs a private namespace, but {}",
            if policy.isolate_pids { "pids" } else { "net" },
            namespace::userns_blocker_hint()
        )));
    }

    // P1-2 mitigation (opt-in), hardened per review P1-A: materialize absent
    // trust-handoff placeholders so Landlock (inode-based) can carve them. This
    // FAILS CLOSED (never runs with partial protection), refuses to act through a
    // symlinked ancestor (anti-TOCTOU), creates with O_EXCL, and verifies.
    // With a mount namespace the temporary placeholders below cover the same
    // paths and leave nothing behind, so the permanent files are not made.
    if policy.materialize_absent_handoff && !ns_capable {
        use std::os::unix::fs::PermissionsExt;
        for p in policy.handoff_placeholders() {
            if has_symlink_component(&p) {
                return Err(err(format!(
                    "materialize: refusing to act through a symlinked path: {}",
                    p.display()
                )));
            }
            let parent = p
                .parent()
                .ok_or_else(|| err(format!("materialize: no parent for {}", p.display())))?;
            std::fs::create_dir_all(parent)
                .map_err(|e| err(format!("materialize mkdir {}: {e}", parent.display())))?;

            let is_dir = p.file_name().map(|n| n == "workflows").unwrap_or(false);
            if is_dir {
                std::fs::create_dir_all(&p)
                    .map_err(|e| err(format!("materialize mkdir {}: {e}", p.display())))?;
            } else {
                // O_CREAT|O_EXCL: no clobber, no check-then-write race.
                match std::fs::OpenOptions::new().write(true).create_new(true).open(&p) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(err(format!("materialize create {}: {e}", p.display()))),
                }
            }
            let mut perm = std::fs::symlink_metadata(&p)
                .map_err(|e| err(format!("materialize stat {}: {e}", p.display())))?
                .permissions();
            perm.set_mode(0o444);
            std::fs::set_permissions(&p, perm)
                .map_err(|e| err(format!("materialize chmod {}: {e}", p.display())))?;
            // verify
            if !p.exists() {
                return Err(err(format!("materialize: {} missing after create", p.display())));
            }
        }
    }

    // Request up to ABI v5 (TCP port rules arrived in v4, kernel 6.7); BestEffort
    // degrades on older kernels. A run that asks for network confinement on a
    // kernel without Landlock network rules is refused below
    // (`landlock_net_supported`), not run with the network open.
    let abi = ABI::V5;
    let read_only = AccessFs::from_read(abi);
    let all = AccessFs::from_all(abi);
    // Write rules must NOT grant read: Landlock unions rule permissions, so a
    // write grant that included read would re-open a read-denied secret located
    // inside a writable root (external review P0). Read is governed solely by the
    // read carve; writes grant write rights only.
    // Also never grant device-node creation: with MakeBlock/MakeChar on a writable
    // /dev a root agent could `mknod` a block device and read the raw disk,
    // bypassing the path-based secret protection entirely (adversarial review #3).
    // Agents never need to create device nodes; mknod is also denied via seccomp.
    let write_only = all & !read_only & !AccessFs::MakeBlock & !AccessFs::MakeChar;

    // Restrict the network unless the policy explicitly opened it.
    let restrict_net = !matches!(policy.network, Some(Network::Allowed));

    // FAIL CLOSED (external review P0-2): never run under-confined. If the kernel
    // lacks a capability the policy requires, abort instead of silently degrading.
    if !landlock_probe::landlock_fs_supported() {
        return Err(err(
            "Landlock filesystem confinement unavailable (needs Linux >= 5.13); refusing to run unconfined".into(),
        ));
    }
    if restrict_net && !landlock_probe::landlock_net_supported() {
        return Err(err(
            "network confinement requested but Landlock network rules unavailable (needs Linux >= 6.7); refusing to run with unrestricted network".into(),
        ));
    }

    let mut builder = Ruleset::default()
        .set_compatibility(CompatLevel::BestEffort)
        .handle_access(all)
        .map_err(|e| err(format!("handle_access fs: {e}")))?;
    // `--listen any` runs in its own empty network namespace (validated above):
    // TCP there reaches only the run's own loopback, so Landlock does not filter
    // ports; seccomp still closes UDP, raw and the other families.
    if policy.listen_any && !listen_any_private(policy) {
        return Err(err(LISTEN_ANY_REFUSED.into()));
    }
    if restrict_net && !policy.listen_any {
        builder = builder
            .handle_access(AccessNet::ConnectTcp | AccessNet::BindTcp)
            .map_err(|e| err(format!("handle_access net: {e}")))?;
    }
    let mut ruleset = builder.create().map_err(|e| err(format!("create ruleset: {e}")))?;

    // Read + execute everywhere EXCEPT the secret dirs (carved out of /), so the
    // command and its libraries load but it cannot read `~/.ssh` etc.
    for p in policy.linux_read_allowlist() {
        let fd = match path_fd(&p) {
            Ok(fd) => fd,
            Err(_) => continue,
        };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, read_only))
            .map_err(|e| err(format!("add read rule {}: {e}", p.display())))?;
    }

    // The nearest existing ancestor of a read deny that does not exist yet is
    // withheld by the read carve; it may still be listed (ls ~ keeps working),
    // and so may what appears in it later, but no file in it can be read.
    for p in policy.absent_read_deny_holders() {
        let Ok(fd) = path_fd(&p) else { continue };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, AccessFs::ReadDir))
            .map_err(|e| err(format!("add list rule {}: {e}", p.display())))?;
    }

    // Trust-handoff enforcement strategy. Landlock cannot allow "write X but deny
    // X/y", so the carve grants each safe subtree and NEVER the parent of a deny —
    // which blocks creating NEW entries directly at a repo root (a deny lives below
    // in .git/hooks). When we can create a mount namespace (CAP_SYS_ADMIN, i.e.
    // running as root / in a container), we instead grant the WHOLE workspace
    // writable and protect each EXISTING handoff path with a read-only bind mount
    // at the VFS layer — the bubblewrap/sandbox-runtime approach — so new files at
    // the root work while the handoff stays unwritable. Mounts live only in the
    // agent's private mount namespace and leave no trace in the real tree (option
    // B: existing paths only; absent ones are not materialized). Without the
    // privilege we fall back to the carve (same guarantees as before).
    // An explicit deny that does not exist yet (`never_writes` on a lock file) is
    // held by a placeholder under the bind mounts. Before, it forced the carve,
    // whose directory holding a withheld entry takes no new ones: a role with
    // `never_writes = ["app/.git/index.lock"]` could not create `app/ok.txt` in
    // its own territory. One list, decided once: a deny that appears between the
    // decision and the placeholder is bound as it then is (create_placeholders).
    // The trust-handoff rules, walked once for this plan: the strategy, the git
    // placeholders, the carve and the absent-path placeholders all read them. A
    // new plan (a protected path vanished) walks the tree again, as it is then.
    let mut handoff = policy.trust_handoff_rules();
    let bind_plan = robind_targets(policy, &handoff);
    let use_bind_mounts = bind_plan.is_some();
    let (robind_paths, absent_denies) = match bind_plan {
        Some(BindPlan { existing, absent }) => (existing, absent),
        None => (Vec::new(), Vec::new()),
    };

    // The carve needs the git internals to exist to deny them (see
    // create_git_placeholders); made before the carve reads the tree.
    let mut git_placeholders = if use_bind_mounts || ns_capable { Placeholders::default() } else { create_git_placeholders(policy, &handoff).map_err(err)? };
    // Write grant: whole roots when bind mounts protect the handoff; else the carve.
    // When git placeholders were made, the carve reads the tree as it is after
    // them, walked again: one can make a link resolve that was dangling. When
    // none was, nothing of this run changed the tree since the plan's walk a
    // moment ago, and the carve reads that walk: one walk per run, not two or
    // three (the start-up warning is read off this carve too, below). Never
    // kept from one run to the next: each run walks the tree as it is then, so
    // a repository or a handoff file made just before it is seen.
    if !git_placeholders.0.is_empty() {
        handoff = policy.trust_handoff_rules();
    }
    let write_grants: Vec<PathBuf> = if use_bind_mounts {
        policy.writable_roots.clone()
    } else {
        policy.linux_write_allowlist_from(&handoff, &on_readonly_mount)
    };
    // Where this carve refuses new entries, for the warning `run` gives before
    // the command (`spawn_confined` says it once).
    let new_entries = if use_bind_mounts {
        None
    } else {
        let (roots, gits) = new_entry_limits_from(policy, &handoff, &write_grants);
        new_entry_warning(policy, &roots, &gits)
    };
    // Absent handoff paths: with a mount namespace, an empty read-only file is
    // put at the first missing component of each (`.git/hooks`, `.mcp.json`,
    // `.claude` for `.claude/settings.json`) and bound read-only, so the agent can
    // neither create the path nor a symlink in its place. sandbox-runtime does the
    // same with /dev/null. The files are removed when the run ends. Created after
    // the carve above, which must not see them as existing denies.
    let (placeholders, appeared) = if ns_capable { create_placeholders(policy, &handoff, &absent_denies).map_err(err)? } else { (Placeholders::default(), Vec::new()) };
    // A deny that appeared meanwhile is bound as it is.
    let robind_paths: Vec<PathBuf> = robind_paths.into_iter().chain(appeared).collect();
    let plan = if ns_capable {
        let binds: Vec<PathBuf> = robind_paths.iter().chain(placeholders.paths()).cloned().collect();
        mount_plan(policy, &binds)
    } else {
        MountPlan::default()
    };
    for p in &write_grants {
        let fd = match path_fd(p) {
            Ok(fd) => fd,
            Err(_) => continue, // a path that vanished between carve and open: skip
        };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, write_only))
            .map_err(|e| err(format!("add write rule {}: {e}", p.display())))?;
    }

    // Writable /dev (the directory, so Landlock covers its hierarchy) — tools
    // need /dev/null, /dev/tty, etc. Not secrets, and a non-root process can't
    // harm raw devices. Mirrors the macOS backend's /dev allow. A rule on a
    // special file (e.g. /dev/stdout, a symlinked pipe) fails, so we grant the
    // directory, not each node.
    let dev_fd = path_fd(std::path::Path::new("/dev")).map_err(|e| err(format!("open /dev: {e}")))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(dev_fd, write_only))
        .map_err(|e| err(format!("add /dev rule: {e}")))?;

    // Network: TCP connect on the granted ports (`local_ports`), and bind as
    // well on the listen ports (`listen_ports`, opt-in). Landlock net is
    // port-based (not host-based): a granted port is reachable on any host, so
    // loopback-vs-external is left to the proxy layer. A port grant never lets
    // the agent listen. With no granted ports and restriction on, all TCP
    // connect/bind is denied.
    if restrict_net && !policy.listen_any {
        for port in policy.local_ports.iter().chain(&policy.listen_ports) {
            ruleset = ruleset
                .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                .map_err(|e| err(format!("add connect port {port}: {e}")))?;
        }
        for port in &policy.listen_ports {
            ruleset = ruleset
                .add_rule(NetPort::new(*port, AccessNet::BindTcp))
                .map_err(|e| err(format!("add bind port {port}: {e}")))?;
        }
    }

    // Apply in the child, just before exec, so only the sandboxed process is
    // restricted. The ruleset fd was built here in the parent.
    let mut created = Some(ruleset);
    // A second descriptor on the same ruleset, so the child can add the fresh
    // /proc once the PID namespace has mounted it.
    let fresh_proc_rule: Option<std::os::fd::OwnedFd> = if policy.fresh_proc_readable() {
        created.as_ref().and_then(|r| r.try_clone().ok()).and_then(Option::<std::os::fd::OwnedFd>::from)
    } else {
        None
    };
    let read_access = read_only.bits();
    let max_memory = policy.max_memory_bytes;
    let max_processes = policy.max_processes;
    let max_cpu = policy.max_cpu_secs;
    let deny_unix = policy.deny_unix_sockets;
    let harden_syscalls = policy.harden_syscalls;
    let isolate_pids = policy.isolate_pids;
    let isolate_network = policy.isolate_network;
    // A private /dev/shm whenever this run can have its own mount namespace: the
    // host-shared POSIX shm dir is otherwise a cross-process channel out of the
    // box (and a place to leave files behind). On a host that forbids namespaces
    // the dir stays shared — the same as before, reported by `explain`.
    let private_shm = ns_capable;
    // A writable root inside /dev/shm would end up under that private tmpfs: the
    // command still reaches the host directory through its working directory, but
    // the read-only binds of its protected paths (`.git/hooks`) are hidden with it.
    // Refuse rather than run with the trust-handoff set unprotected.
    if private_shm {
        let shm = tartaros_core::resolve_best_effort(std::path::Path::new("/dev/shm"));
        if let Some(root) = policy.writable_roots.iter().map(|r| tartaros_core::resolve_best_effort(r)).find(|r| r.starts_with(&shm)) {
            return Err(err(format!(
                "--write {}: inside /dev/shm, which this run replaces with a private tmpfs; use a directory outside it",
                root.display()
            )));
        }
    }
    // Compile the seccomp BPF programs HERE in the parent (allocation is fine),
    // not in pre_exec — building a BPF program after fork could deadlock a child of
    // a multithreaded parent (broker/collector threads) on the malloc lock (review
    // #7). The child only applies them (prctl + apply_filter, no allocation).
    let no_net_grant = restrict_net
        && policy.local_ports.is_empty()
        && policy.allow_domains.is_empty()
        && policy.egress_netns.is_none();
    // Without a mount namespace nothing outside the roots is read-only, and
    // Landlock does not mediate chmod/chown/utimes/xattrs: the supervisor does
    // (metanotify.rs), against the same write grants Landlock gets.
    // The trust-handoff guard (handoffguard.rs): every name the agent makes
    // under a writable root is checked against the handoff patterns, which
    // Landlock cannot express for a name that did not exist at launch. Its
    // executors carry a descriptor on this run's ruleset.
    if policy.trust_handoff_on() && policy.protect_nested_handoff && !policy.writable_roots.is_empty() {
        if let Some(why) = handoffguard::host_blocker() {
            eprintln!("tartaros: trust-handoff names made below the top level of a root are not checked in this run: {why}");
        }
    }
    let guard_stats = std::sync::Arc::new(guardstats::Stats::default());
    let guard = if handoff_guard_on(policy) {
        let ruleset = created
            .as_ref()
            .and_then(|r| r.try_clone().ok())
            .and_then(Option::<std::os::fd::OwnedFd>::from)
            .ok_or_else(|| err("handoff guard: cannot share the Landlock ruleset".into()))?;
        Some(handoffguard::Setup { matcher: tartaros_core::HandoffMatcher::new(policy), ruleset, stats: guard_stats.clone() })
    } else {
        None
    };
    let guarded = guard.is_some();
    let guard_stats = guarded.then_some(guard_stats);
    let meta = if ns_capable && !guarded {
        None
    } else {
        let ch = metanotify::channel().map_err(|e| err(format!("metadata notifier: {e}")))?;
        metanotify::serve(ch.parent, write_grants.iter().map(|g| tartaros_core::resolve_best_effort(g)).collect(), guard);
        Some((metanotify::compile(!ns_capable, guarded), ch.child))
    };
    let seccomp_progs = seccomp::compile_all(deny_unix, harden_syscalls, restrict_net, no_net_grant, meta.is_some())
        .map_err(|e| err(format!("seccomp compile: {e}")))?;
    // Read-only bind-mount targets (built here in the parent; the pre_exec closure
    // must not allocate/stat). Empty unless we chose the bind-mount strategy.
    // With each, whether it is planned again if gone at mount time (namespace::
    // vanished): this run's placeholders always, a protected path when a new plan
    // would hold it with one.
    let (robind_cstrings, robind_replan): (Vec<std::ffi::CString>, Vec<bool>) = robind_paths
        .iter()
        .map(|p| (p, held_if_absent(policy, p)))
        .chain(placeholders.paths().map(|p| (p, true)))
        .filter_map(|(p, replan)| cstring(p).map(|c| (c, replan)))
        .unzip();
    // Every mount target, for the parent to name one that vanished (spawn_confined).
    let mount_targets: Vec<PathBuf> = {
        use std::os::unix::ffi::OsStrExt;
        robind_cstrings
            .iter()
            .chain(&plan.pins)
            .chain(&plan.hide)
            .chain(&plan.hide_files)
            .map(|c| PathBuf::from(std::ffi::OsStr::from_bytes(c.as_bytes())))
            .collect()
    };
    // The carve's git placeholders are denied by Landlock, never bound: they go
    // back with the others only to be removed when the run ends.
    let mut placeholders = placeholders;
    placeholders.0.append(&mut git_placeholders.0);
    let MountPlan { pins, seal, hide, hide_files } = plan;
    let mount_ns = ns_capable || isolate_pids || isolate_network;
    // The working directory, entered again once the mounts are in place: the
    // inherited cwd still points into the mount that was there before, which the
    // pins cover and the seal makes read-only, so every relative write failed with
    // EROFS (`echo x > a/f` from the root itself; absolute paths, and a `cd` back
    // in, worked). Built here; the pre_exec closure must not allocate.
    let cwd_c: Option<std::ffi::CString> = std::env::current_dir().ok().and_then(|p| cstring(&p));
    // Pre-build (in the parent) everything pre_exec would otherwise allocate after
    // the fork (review #7): the cgroup.procs path as a CString, and the user-ns
    // uid/gid maps (euid/egid are preserved across fork).
    let cgroup_procs_c: Option<std::ffi::CString> =
        cgroup_procs.as_ref().and_then(|p| std::ffi::CString::new(p.as_str()).ok());
    // NET-01: path to the prepared egress network namespace the child must join
    // (set by the CLI when it built the scoped netns). Pre-built here so pre_exec
    // only does open/setns/close — no allocation after the fork.
    let egress_netns_c: Option<std::ffi::CString> = policy
        .egress_netns
        .as_ref()
        .and_then(|n| std::ffi::CString::new(format!("/var/run/netns/{n}")).ok());
    let (userns_uid_map, userns_gid_map) = namespace::uid_gid_maps();
    // Read in the parent (it parses /proc): the child only branches on it.
    let privileged = namespace::privileged();
    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    // Scrub the inherited environment to the policy's allowlist (F-13): a secret in
    // the launcher's env (AWS_*, *_TOKEN) is inherited at exec and is NOT governed
    // by Landlock/seccomp, so by default we hand the child only the safe allowlist.
    if let Some(env) = policy.child_env() {
        cmd.env_clear();
        cmd.envs(env);
    }
    let launcher = tartaros_core::tty::launcher_group();
    unsafe {
        cmd.pre_exec(move || {
            // Own process group so the supervisor can signal the whole tree.
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // ...and the terminal's foreground job, so a TUI is not stopped by
            // SIGTTOU/SIGTTIN and gets SIGWINCH.
            tartaros_core::tty::take_in_child(launcher);
            // Join the cgroup BEFORE any PID-namespace unshare: inside a new PID
            // namespace getpid() returns the namespaced pid (1), which is not what
            // cgroup.procs expects. Joining here (host pid) and letting the agent
            // inherit membership keeps the cgroup caps and cgroup.kill teardown
            // working across the namespace boundary.
            if let Some(cpath) = &cgroup_procs_c {
                let mut buf = [0u8; 16];
                let pid = namespace::fmt_pid(&mut buf, libc::getpid());
                let fd = libc::open(cpath.as_ptr(), libc::O_WRONLY);
                if fd >= 0 {
                    let _ = libc::write(fd, pid.as_ptr() as *const _, pid.len());
                    libc::close(fd);
                }
            }
            // NET-01: join the prepared egress network namespace (scoped veth to the
            // broker, no default route). Must happen while still root in the host
            // user namespace (joining a netns needs CAP_SYS_ADMIN in its owning
            // userns) — so BEFORE any enter_user_namespace below. Fails closed.
            if let Some(nspath) = &egress_netns_c {
                let fd = libc::open(nspath.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                if fd < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::setns(fd, libc::CLONE_NEWNET) != 0 {
                    let e = std::io::Error::last_os_error();
                    libc::close(fd);
                    return Err(e);
                }
                libc::close(fd);
            }
            // Private namespaces and bind mounts (all opt-in) need CAP_SYS_ADMIN.
            // A non-root user gains it by entering a USER namespace first — the
            // bubblewrap approach — which then lets the PID/mount/net unshares and
            // the bind-mount remounts all succeed unprivileged wherever the host
            // permits it. We enter it ONCE here so --isolate-pids and the bind
            // mounts share the same userns (entering it twice would nest and break
            // the uid maps). Real root with CAP_SYS_ADMIN skips it; root without it (a
            // container's default set) goes through it like any other user. The
            // parent refused up front if isolation was requested on a host that
            // forbids the userns, so reaching here means these steps will work.
            // Must precede the Landlock lockdown (mounting /proc, loopback, and the
            // binds need CAP_SYS_ADMIN and an unrestricted mount tree). Fails closed.
            let need_userns = !privileged
                && (isolate_pids || isolate_network || !robind_cstrings.is_empty() || private_shm);
            if need_userns {
                namespace::enter_user_namespace(&userns_uid_map, &userns_gid_map)?;
            }
            if isolate_pids || isolate_network {
                namespace::enter_namespaces(isolate_pids, isolate_network, &seccomp_progs)?;
            }
            // NET-01 bridge: bind the broker's port on this namespace's loopback and
            // hand the listener to the supervisor. Before the lockdown and seccomp
            // (it needs a unix socket). Fails closed.
            if let Some(b) = &egress_bridge {
                namespace::hand_off_listeners(b.fd, b.port, &b.relay_ports)?;
            }
            // Everything below mounts, so it needs a mount namespace of our own:
            // isolate_pids already made one; otherwise (including --isolate-net
            // alone, which unshares only the network) make it here, so nothing can
            // land on the host's tree. We hold CAP_SYS_ADMIN now, as root or via
            // the user namespace above.
            if mount_ns && !isolate_pids {
                namespace::enter_private_mount_ns()?;
            }
            // Pins first, while every mount still has its own flags: the writable
            // roots and /dev keep write access through the seal below, and the
            // directories that hold a protected path become mount points that
            // cannot be renamed away. Fails closed.
            namespace::pin_mounts(&pins)?;
            // Read-only bind mounts for the trust-handoff set (so the workspace can
            // be granted writable without the handoff being writable), and for the
            // placeholders of the absent handoff paths. Fails closed — a mount
            // error aborts before the workspace is ever exposed writable.
            if !robind_cstrings.is_empty() {
                namespace::setup_ro_binds(&robind_cstrings, &robind_replan, false)?;
            }
            // Hide the read-denied directories (unix sockets there stop resolving).
            namespace::hide_dirs(&hide)?;
            namespace::hide_files(&hide_files)?;
            // Everything that is not a writable root or /dev goes read-only, so
            // chmod/utimes/xattrs outside the roots fail too.
            namespace::seal_readonly(&seal);
            // Isolate /dev/shm from the host: a fresh private tmpfs so the shared
            // POSIX shm dir is not a side channel.
            if mount_ns {
                namespace::mount_private_shm()?;
                // Into the working directory again, through the new mounts. A cwd
                // the run cannot reach (hidden, gone) keeps the old one, as before.
                if let Some(c) = &cwd_c {
                    libc::chdir(c.as_ptr());
                }
            }
            // Kill-switch (supervisor loss): die if our parent dies, even on a
            // SIGKILL of the supervisor that never runs destroy_cgroup.
            //   - In a PID namespace this is a COMPLETE tree-kill: the agent's
            //     parent is the namespace's PID 1 init, whose parent is the shim
            //     (each carries the same request one level up), so the chain
            //     supervisor→shim→init→agent collapses and the whole namespace —
            //     every descendant — is torn down. Nothing outlives the box.
            //   - Without it, PR_SET_PDEATHSIG reaps only THIS (direct child)
            //     process; a grandchild the agent forked can be reparented to init
            //     and survive. The full guarantee needs the PID namespace (which
            //     the hostile-code / multi-tenant profiles enable by default).
            if isolate_pids {
                namespace::set_pdeathsig_kill_under_init();
            } else {
                namespace::set_pdeathsig_kill();
            }
            // Resource limits (P1-B) before dropping into the sandbox.
            set_rlimit(libc::RLIMIT_AS as libc::c_int, max_memory)?;
            set_rlimit(libc::RLIMIT_NPROC as libc::c_int, max_processes)?;
            set_rlimit(libc::RLIMIT_CPU as libc::c_int, max_cpu)?;
            // Bound open file descriptors: the inherited soft limit (often 1024) is
            // raisable by the agent up to the hard limit (often ~1M), which would
            // let it exhaust kernel fd-table memory. Cap the HARD limit so it can't
            // be raised past a generous ceiling (65536 >> any real toolchain needs),
            // keeping the soft limit usable. async-signal-safe (getrlimit/setrlimit).
            {
                const MAX_NOFILE: libc::rlim_t = 65536;
                let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
                if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
                    let hard = rl.rlim_max.min(MAX_NOFILE);
                    let soft = rl.rlim_cur.min(hard);
                    let newrl = libc::rlimit { rlim_cur: soft, rlim_max: hard };
                    let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &newrl);
                }
            }
            // Apply the seccomp filters compiled in the parent (AF_UNIX deny, the
            // syscall-hardening set, the UDP/ICMP/raw egress close, and io_uring) —
            // pre_exec only applies, never compiles (no allocation after fork,
            // review #7). The filters stack; all were selected by compile_all.
            seccomp::apply_all(&seccomp_progs)?;
            if let Some((filter, sock)) = &meta {
                metanotify::install_in_child(filter, std::os::fd::AsRawFd::as_raw_fd(sock))?;
            }
            // Drop all capabilities when running as real root (review #3), after the
            // privileged setup (cgroup join, namespaces, bind mounts) has run and
            // before the agent execs. A uid-0 agent otherwise keeps CAP_SYS_MODULE,
            // CAP_SYS_RAWIO, CAP_SYS_PTRACE, etc. No-op for a non-root euid.
            namespace::drop_all_capabilities()?;
            if let Some(fd) = &fresh_proc_rule {
                namespace::grant_fresh_proc(std::os::fd::AsRawFd::as_raw_fd(fd), read_access);
            }
            // Landlock.
            created
                .take()
                .expect("restrict_self called once")
                .restrict_self()
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            // Close inherited non-stdio fds just before exec (defense-in-depth):
            // an fd opened by the parent bypasses path-based confinement because
            // the open already happened. Done last so the ruleset fd was still live.
            namespace::cloexec_inherited_fds();
            Ok(())
        });
    }
    Ok(Planned { cmd, placeholders, mount_targets, new_entries, guard_stats })
}

/// A planned run: its command, what it put in the tree, and what it says.
#[cfg(target_os = "linux")]
struct Planned {
    cmd: std::process::Command,
    placeholders: Placeholders,
    /// What the child mounts over, to tell which vanished (spawn_confined).
    mount_targets: Vec<PathBuf>,
    /// The warning about where the carve refuses new entries.
    new_entries: Option<String>,
    /// The guard's counters, when the guard is on.
    guard_stats: Option<std::sync::Arc<guardstats::Stats>>,
}

/// A spawned run: what it put in the tree (removed when this drops) and the
/// guard's counters.
#[cfg(target_os = "linux")]
pub(crate) struct Launched {
    _placeholders: Placeholders,
    guard_stats: Option<std::sync::Arc<guardstats::Stats>>,
}

/// After a run, the guard's report when `TARTAROS_GUARD_STATS` asks for one.
/// Waits up to 200 ms for the guard to serve the run's last calls.
#[cfg(target_os = "linux")]
fn report_guard_stats(launched: &Launched) {
    let Some(sink) = guardstats::sink() else { return };
    let snap = launched.guard_stats.as_ref().map(|s| s.snapshot(std::time::Duration::from_millis(200)));
    guardstats::report(&sink, snap.as_ref());
}

/// Whether this run gets the trust-handoff guard: the handoff set applies,
/// the policy asks for it (`protect_nested_handoff`), there is a writable root,
/// and the kernel has `SECCOMP_IOCTL_NOTIF_ADDFD`.
#[cfg(target_os = "linux")]
fn handoff_guard_on(policy: &Policy) -> bool {
    policy.trust_handoff_on()
        && policy.protect_nested_handoff
        && !policy.writable_roots.is_empty()
        && handoffguard::supported()
}

/// Apply one `setrlimit` (cur=max=limit) when a limit is set. Returns an io error
/// so a failure aborts the launch (fail closed).
#[cfg(target_os = "linux")]
// `resource` is a plain c_int so the call sites are portable: glibc types
// RLIMIT_* as `__rlimit_resource_t` (absent on musl), musl as c_int. We cast to
// whatever `setrlimit` expects with `as _`.
fn set_rlimit(resource: libc::c_int, limit: Option<u64>) -> std::io::Result<()> {
    if let Some(v) = limit {
        let rl = libc::rlimit { rlim_cur: v as libc::rlim_t, rlim_max: v as libc::rlim_t };
        if unsafe { libc::setrlimit(resource as _, &rl) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}


#[cfg(target_os = "linux")]
/// Spawn with the launcher counting the signals it passes on (core::signals),
/// installed before the child exists so none is missed or kills the launcher.
fn spawn_forwarding(cmd: &mut std::process::Command) -> std::io::Result<std::process::Child> {
    tartaros_core::signals::install();
    cmd.spawn().inspect_err(|_| tartaros_core::signals::restore())
}

/// `supervise_run`, then the default signal dispositions back (core::signals).
#[cfg(target_os = "linux")]
fn supervise(
    child: std::process::Child,
    timeout: Option<std::time::Duration>,
    cgroup_dir: Option<&str>,
    collectors: &mut [Box<dyn Collector>],
    sink: &mut dyn EffectSink,
) -> i32 {
    let group = child.id() as libc::pid_t;
    let code = supervise_run(child, timeout, cgroup_dir, collectors, sink);
    tartaros_core::tty::give_back(group);
    tartaros_core::signals::restore();
    code
}

/// Supervise a confined child (P1-B): enforce the wall-clock timeout, then reap
/// the whole process group so no descendant is left behind.
#[cfg(target_os = "linux")]
fn supervise_run(
    mut child: std::process::Child,
    timeout: Option<std::time::Duration>,
    cgroup_dir: Option<&str>,
    collectors: &mut [Box<dyn Collector>],
    sink: &mut dyn EffectSink,
) -> i32 {
    use std::time::{Duration, Instant};
    let pid = child.id() as i32;
    let start = Instant::now();
    let kill_group = |sig: i32| unsafe { libc::kill(-pid, sig); };
    // Kill the whole run. When a cgroup exists, `cgroup.kill` SIGKILLs every
    // member atomically regardless of process group or PID namespace — essential
    // when --isolate-pids makes the agent PID 1 of its namespace, which is immune
    // to signals (even from an ancestor) that `kill(-pgid)` relies on. The
    // process-group kill stays as a fallback for the no-cgroup path.
    let kill_all = |sig: i32| {
        if let Some(d) = cgroup_dir {
            if sig == libc::SIGKILL {
                let _ = std::fs::write(format!("{d}/cgroup.kill"), "1");
            }
        }
        kill_group(sig);
    };
    // Adaptive poll: short commands (the common agent case) finish in ~1ms, so
    // start tight and back off to 50ms for long runs — this removes a fixed ~50ms
    // per-launch latency without busy-spinning a long process (or over-polling
    // the collectors). Correctness (timeout, teardown) is independent of cadence.
    let mut poll_ms = 1u64;
    loop {
        // Poll collectors in the same loop (no-op when there are none), so
        // observation never alters the supervision/timeout behaviour.
        for c in collectors.iter_mut() {
            c.poll(sink);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                for c in collectors.iter_mut() {
                    c.poll(sink);
                }
                kill_all(libc::SIGKILL);
                return exit_code_of(status);
            }
            Ok(None) => {
                tartaros_core::tty::follow_stop(pid);
                for sig in tartaros_core::signals::take() {
                    kill_group(sig);
                }
                if let Some(t) = timeout {
                    if start.elapsed() >= t {
                        kill_all(libc::SIGTERM);
                        std::thread::sleep(Duration::from_millis(500));
                        kill_all(libc::SIGKILL);
                        let _ = child.wait();
                        kill_all(libc::SIGKILL);
                        return 124; // timed out
                    }
                }
                std::thread::sleep(Duration::from_millis(poll_ms));
                poll_ms = (poll_ms * 2).min(50);
            }
            Err(_) => return -1,
        }
    }
}

#[cfg(target_os = "linux")]
fn exit_code_of(status: std::process::ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt;
    if let Some(code) = status.code() {
        code
    } else if let Some(sig) = status.signal() {
        128 + sig
    } else {
        -1
    }
}

/// True if any EXISTING component along `p` is a symlink (P1-A: never
/// materialize through a symlinked ancestor — avoids escaping the workspace or a
/// TOCTOU swap).
#[cfg(target_os = "linux")]
fn has_symlink_component(p: &std::path::Path) -> bool {
    let mut cur = std::path::PathBuf::new();
    for comp in p.components() {
        cur.push(comp);
        if let Ok(m) = std::fs::symlink_metadata(&cur) {
            if m.file_type().is_symlink() {
                return true;
            }
        }
    }
    false
}

/// Does THIS host block `run` for this policy? Returns the reason `run` would
/// refuse (fail-closed), or None if it would proceed. `explain` calls this and
/// exits non-zero wherever `run` would refuse, so an external audit
/// never shows a green ✓ on a host that cannot actually enforce the policy.
#[cfg(target_os = "linux")]
pub fn host_blocks_run(policy: &Policy) -> Option<String> {
    use tartaros_core::Network;
    if !landlock_probe::landlock_fs_supported() {
        return Some("Landlock filesystem confinement unavailable (needs Linux >= 5.13); run refuses to run unconfined".into());
    }
    let restrict_net = !matches!(policy.network, Some(Network::Allowed));
    if restrict_net && !landlock_probe::landlock_net_supported() {
        return Some("network confinement requested but Landlock network rules unavailable (needs Linux >= 6.7); run refuses".into());
    }
    if (policy.isolate_pids || policy.isolate_network)
        && !namespace::privileged()
        && !namespace::mount_ns_capable()
    {
        let which = if policy.isolate_pids { "pids" } else { "net" };
        return Some(format!(
            "--isolate-{which} needs a private namespace, but {}",
            namespace::userns_blocker_hint()
        ));
    }
    if policy.strict
        && !cgroup::cgroup_usable()
        && (policy.max_processes.is_some() || policy.max_memory_bytes.is_some())
    {
        return Some("strict mode: requested resource caps cannot be guaranteed on this host (no usable cgroup v2); run refuses".into());
    }
    None
}

/// Resolve what this policy will ACTUALLY enforce on THIS host, so a user can
/// verify guarantees before running instead of relying on stderr warnings
/// (adversarial-audit: queryable `AppliedPolicy`). Each entry has a stable
/// `code`, a `level` and a message saying how.
#[cfg(target_os = "linux")]
pub fn enforcement_report(policy: &Policy) -> Vec<Enforcement> {
    use tartaros_core::Level::*;
    use tartaros_core::Network;
    fn e(code: &'static str, level: tartaros_core::Level, m: impl Into<String>) -> Enforcement {
        Enforcement::new(code, level, m)
    }
    let mut out = Vec::new();
    out.push(if landlock_probe::landlock_fs_supported() {
        e("filesystem", Guaranteed, "filesystem / trust-handoff: GUARANTEED (Landlock)")
    } else {
        e("filesystem", Unavailable, "filesystem / trust-handoff: UNAVAILABLE (needs Linux >= 5.13) — run aborts")
    });
    let net_denied = matches!(policy.network, Some(Network::Denied));
    if net_denied || !policy.local_ports.is_empty() || !policy.listen_ports.is_empty() {
        out.push(if landlock_probe::landlock_net_supported() {
            e("network.tcp", Guaranteed, "network (TCP, per-port): GUARANTEED (Landlock ABI v4+)")
        } else {
            e("network.tcp", Unavailable, "network (TCP): UNAVAILABLE (needs Linux >= 6.7) — run aborts when denial is required")
        });
    }
    if policy.isolate_network {
        out.push(e("network.namespace", Guaranteed, "network (all protocols off): GUARANTEED via network namespace if CAP_SYS_ADMIN — run aborts otherwise"));
    }
    let cg = cgroup::cgroup_usable();
    if policy.max_processes.is_some() {
        out.push(if cg {
            e("limits.processes", Guaranteed, "process cap (--max-procs): GUARANTEED (cgroup pids.max, root-proof)")
        } else {
            e("limits.processes", BestEffort, "process cap (--max-procs): BEST-EFFORT (RLIMIT_NPROC — bypassable by root; no usable cgroup here)")
        });
    }
    if policy.max_memory_bytes.is_some() {
        out.push(if cg {
            e("limits.memory", Guaranteed, "memory cap (--max-mem): GUARANTEED (RLIMIT_AS + cgroup memory.max)")
        } else {
            e("limits.memory", Partial, "memory cap (--max-mem): PARTIAL (RLIMIT_AS address-space cap only; cgroup memory.max unavailable here)")
        });
    }
    if policy.max_cpu_secs.is_some() {
        out.push(e("limits.cpu", Guaranteed, "cpu cap (--max-cpu): GUARANTEED (RLIMIT_CPU, no capability bypass)"));
    }
    let ns_capable = namespace::mount_ns_capable();
    if ns_capable {
        out.push(e("isolation.pids", Guaranteed, "pid isolation: ON by default (private PID namespace + fresh /proc: host processes cannot be seen or signalled; the whole tree dies with the run)"));
    } else if policy.isolate_pids {
        out.push(e("isolation.pids", Guaranteed, "pid isolation (--isolate-pids): GUARANTEED via namespaces if CAP_SYS_ADMIN — run aborts otherwise"));
    } else {
        out.push(e("isolation.pids", Off, "pid isolation: OFF (this host forbids namespaces; host processes are visible and a background child can outlive the run)"));
    }
    if policy.isolate_process_info && !ns_capable {
        out.push(e("isolation.process-info", Guaranteed, "process info (--isolate-proc): GUARANTEED (Landlock read-deny on /proc; also hides the agent's own /proc/self — no namespaces on this host)"));
    }
    let no_net_grant = !matches!(policy.network, Some(Network::Allowed))
        && policy.local_ports.is_empty()
        && policy.allow_domains.is_empty()
        && policy.egress_netns.is_none();
    if ns_capable && no_net_grant && !policy.isolate_network {
        out.push(e("network.namespace", Guaranteed, "network namespace: ON by default (no network grant: no egress on any protocol, abstract unix sockets of the host unreachable)"));
    }
    if policy.listen_any {
        out.push(if listen_any_private(policy) {
            e("network.listen", Info, "listen: any TCP port, reachable only from inside the run (its own empty network namespace)")
        } else {
            e("network.listen", Refused, format!("listen any: REFUSED on this host. {LISTEN_ANY_REFUSED}"))
        });
    }
    if !policy.listen_ports.is_empty() {
        let private = (ns_capable && no_net_grant) || policy.isolate_network;
        out.push(e("network.listen", Info, format!(
            "listen ports {:?}: {}",
            policy.listen_ports,
            if private {
                "reachable only from inside the run (its own network namespace)"
            } else {
                "reachable from the host, and from the LAN when bound to 0.0.0.0 (Landlock scopes the port, not the address)"
            }
        )));
    }
    out.push(if ns_capable {
        e("filesystem.outside-roots", Guaranteed, "outside the writable roots: READ-ONLY mounts (chmod, utimes, xattrs refused too); absent handoff paths blocked by read-only placeholders; read-denied dirs hidden")
    } else {
        e("filesystem.outside-roots", Partial, "outside the writable roots: Landlock only (chmod, utimes and xattrs are not mediated; absent top-level handoff paths can be created unless the guard below is on — no namespaces on this host)")
    });
    out.push(if handoff_guard_on(policy) {
        e("trust-handoff.created", Guaranteed, "trust-handoff names made during the run: CHECKED at any depth (seccomp-notify guard; the macOS patterns)")
    } else if policy.trust_handoff_on() && !policy.writable_roots.is_empty() && !policy.protect_nested_handoff {
        e("trust-handoff.created", Off, "trust-handoff names made during the run: NOT CHECKED below the top level (--allow-nested-handoff)")
    } else if policy.trust_handoff_on() && !policy.writable_roots.is_empty() {
        e("trust-handoff.created", Off, format!(
            "trust-handoff names made during the run: NOT CHECKED below the top level ({})",
            handoffguard::host_blocker().unwrap_or("the guard is unavailable")
        ))
    } else {
        e("trust-handoff.created", Off, "trust-handoff names made during the run: not checked")
    });
    out.push(if ns_capable {
        e("isolation.dev-shm", Guaranteed, "/dev/shm: PRIVATE (fresh tmpfs in the run's mount namespace)")
    } else {
        e("isolation.dev-shm", Off, "/dev/shm: SHARED with the host (this host forbids the mount namespace a private one needs)")
    });
    if policy.harden_syscalls {
        out.push(e("syscalls.strict", Guaranteed, "seccomp hardening (--seccomp-strict): GUARANTEED (fails closed)"));
    }
    if policy.deny_unix_sockets {
        out.push(e("network.unix-deny", Guaranteed, "AF_UNIX deny (--deny-unix): GUARANTEED (seccomp, fails closed)"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tartaros_core::Policy;
    use std::path::PathBuf;

    #[test]
    fn validate_accepts_deny_inside_allow() {
        // The exact shape nono refuses on Linux.
        let policy = Policy {
            writable_roots: vec![PathBuf::from("/work")],
            ..Default::default()
        };
        assert!(LandlockBackend.validate(&policy).is_ok());
    }

    #[cfg(target_os = "linux")]
    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tartaros-rootent-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        tartaros_core::resolve_best_effort(&d)
    }

    #[cfg(target_os = "linux")]
    fn write_deny(p: PathBuf) -> tartaros_core::FsRule {
        tartaros_core::FsRule { path: p, access: tartaros_core::Access::Deny, even_if_absent: true }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn only_an_absent_deny_a_write_grant_reaches_keeps_the_bind_mounts_off() {
        let root = scratch("absent");
        let outside = scratch("absent-outside");
        let link = scratch("absent-link").join("into-root");
        let _ = std::os::unix::fs::symlink(&root, &link);
        let policy = Policy {
            writable_roots: vec![root.clone()],
            fs_rules: vec![
                write_deny(root.join("not-yet/x")),
                write_deny(outside.join("not-yet/x")),
                write_deny(link.join("via-link")),
                write_deny(PathBuf::from("/dev/tartaros-not-yet")),
            ],
            ..Default::default()
        };
        let got = absent_write_denies_in_roots(&policy);
        assert!(got.contains(&root.join("not-yet/x")), "{got:?}");
        assert!(got.contains(&root.join("via-link")), "a deny spelt through a link into the root: {got:?}");
        assert!(got.contains(&PathBuf::from("/dev/tartaros-not-yet")), "{got:?}");
        assert!(!got.iter().any(|p| p.starts_with(&outside)), "no grant reaches it: {got:?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_absent_deny_inside_a_root_is_said_exactly_when_the_carve_is_used() {
        // With a mount namespace it is held by a placeholder and the root keeps
        // its new entries (0.1.0-alpha.21); without one the carve withholds the
        // root for it, and the warning says so.
        let root = scratch("said-absent");
        let policy = Policy {
            writable_roots: vec![root.clone()],
            fs_rules: vec![write_deny(root.join("not-yet"))],
            ..Default::default()
        };
        let got = roots_without_new_entries(&policy);
        if namespace::mount_ns_capable() {
            assert!(uses_bind_mounts(&policy));
            assert!(got.is_empty(), "{:?}", got.iter().map(|g| &g.root).collect::<Vec<_>>());
        } else {
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].root, root);
            assert_eq!(got[0].denies, vec![root.join("not-yet")]);
        }
        assert!(!policy.linux_write_allowlist_except(&on_readonly_mount).contains(&root));
    }

    /// Wait for a child of `spawn_confined` and put the signal handlers its spawn
    /// installed back, as `supervise` does after a run.
    #[cfg(target_os = "linux")]
    fn reap(child: &mut std::process::Child) -> std::process::ExitStatus {
        let status = child.wait().unwrap();
        tartaros_core::signals::restore();
        status
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_read_denied_dir_removed_before_its_hide_is_skipped() {
        // A new plan would not hide what is not there: no second plan, which
        // parallel runs hiding each other's temp directories would never get past.
        let root = scratch("vanish-hide");
        let home = scratch("vanish-hide-home");
        let vault = home.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        let policy = Policy { writable_roots: vec![root.clone()], read_denies: vec![vault.clone()], ..Default::default() };
        if !namespace::mount_ns_capable() {
            eprintln!("skipped: no mount namespace on this host");
            return;
        }
        let attempts = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = attempts.clone();
        let gone = vault.clone();
        let (mut child, _placeholders) = with_between_plan_and_spawn(
            move |attempt| {
                seen.set(attempt);
                if attempt == 1 {
                    std::fs::remove_dir(&gone).unwrap();
                }
            },
            || spawn_confined(&policy, &["/bin/true".to_string()], None).expect("planned again and spawned"),
        );
        assert!(reap(&mut child).success());
        assert_eq!(attempts.get(), 1, "a vanished hide takes no new plan");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_nested_handoff_file_removed_before_its_bind_is_skipped() {
        // Absent, `a/.claude/settings.json` gets no placeholder (docs/limits.md),
        // so a new plan would leave it as skipping does: one plan, not four.
        let root = scratch("vanish-nested");
        let settings = root.join("a").join(".claude").join("settings.json");
        std::fs::create_dir_all(settings.parent().unwrap()).unwrap();
        std::fs::write(&settings, "{}").unwrap();
        let policy = Policy { writable_roots: vec![root.clone()], ..Default::default() };
        if !uses_bind_mounts(&policy) {
            eprintln!("skipped: no mount namespace on this host");
            return;
        }
        assert!(!held_if_absent(&policy, &tartaros_core::resolve_best_effort(&settings)));
        let attempts = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = attempts.clone();
        let gone = settings.clone();
        let (mut child, _placeholders) = with_between_plan_and_spawn(
            move |attempt| {
                seen.set(attempt);
                if attempt == 1 {
                    std::fs::remove_file(&gone).unwrap();
                }
            },
            || spawn_confined(&policy, &["/bin/true".to_string()], None).expect("spawned"),
        );
        assert!(reap(&mut child).success());
        assert_eq!(attempts.get(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn what_a_new_plan_would_hold_is_what_create_placeholders_holds() {
        let root = scratch("held");
        let r = tartaros_core::resolve_best_effort(&root);
        let policy = Policy {
            writable_roots: vec![root.clone()],
            fs_rules: vec![write_deny(root.join("deep").join("secret"))],
            ..Default::default()
        };
        assert!(held_if_absent(&policy, &r.join(".mcp.json")), "top level of a root");
        assert!(held_if_absent(&policy, &r.join("x").join(".git").join("config")), "git internals");
        assert!(held_if_absent(&policy, &r.join("deep").join("secret")), "an explicit deny");
        assert!(!held_if_absent(&policy, &r.join("x").join(".claude").join("settings.json")), "nested");
        assert!(!held_if_absent(&policy, std::path::Path::new("/elsewhere/.mcp.json")), "outside the roots");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_socket_that_replaced_a_read_denied_dir_is_covered() {
        // Its tmpfs fails with ENOTDIR: skipping that left the socket reachable.
        let root = scratch("socket-hide");
        let home = scratch("socket-hide-home");
        let vault = home.join("vault");
        std::fs::create_dir_all(&vault).unwrap();
        let policy = Policy { writable_roots: vec![root.clone()], read_denies: vec![vault.clone()], ..Default::default() };
        if !namespace::mount_ns_capable() {
            eprintln!("skipped: no mount namespace on this host");
            return;
        }
        let swapped = vault.clone();
        let listener = std::rc::Rc::new(std::cell::RefCell::new(None));
        let keep = listener.clone();
        let cmd = vec!["/bin/sh".to_string(), "-c".to_string(), format!("test -S '{}'", vault.display())];
        let (mut child, _placeholders) = with_between_plan_and_spawn(
            move |attempt| {
                if attempt == 1 {
                    std::fs::remove_dir(&swapped).unwrap();
                    *keep.borrow_mut() = Some(std::os::unix::net::UnixListener::bind(&swapped).unwrap());
                }
            },
            || spawn_confined(&policy, &cmd, None).expect("planned again and spawned"),
        );
        assert!(!reap(&mut child).success(), "the socket is still a socket inside the run");
        drop(listener);
    }

    #[cfg(target_os = "linux")]
    fn with_between_plan_and_spawn<T>(f: impl FnMut(usize) + 'static, body: impl FnOnce() -> T) -> T {
        BETWEEN_PLAN_AND_SPAWN.with(|h| *h.borrow_mut() = Some(Box::new(f)));
        let out = body();
        BETWEEN_PLAN_AND_SPAWN.with(|h| *h.borrow_mut() = None);
        out
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_protected_file_removed_between_plan_and_mount_is_planned_again_not_skipped() {
        // Skipping its bind would let the agent create it under the whole-root
        // grant; the second plan sees it absent and holds it with a placeholder.
        let root = scratch("vanish-once");
        let deny = root.join("hook.sh");
        std::fs::write(&deny, "original").unwrap();
        let policy = Policy {
            writable_roots: vec![root.clone()],
            fs_rules: vec![write_deny(deny.clone())],
            ..Default::default()
        };
        if !uses_bind_mounts(&policy) {
            eprintln!("skipped: no mount namespace on this host");
            return;
        }
        let attempts = std::rc::Rc::new(std::cell::Cell::new(0));
        let seen = attempts.clone();
        let gone = deny.clone();
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("echo planted > '{}'; echo ok > '{}'", deny.display(), root.join("new").display()),
        ];
        let (mut child, placeholders) = with_between_plan_and_spawn(
            move |attempt| {
                seen.set(attempt);
                if attempt == 1 {
                    std::fs::remove_file(&gone).unwrap();
                }
            },
            || spawn_confined(&policy, &cmd, None).expect("planned again and spawned"),
        );
        reap(&mut child);
        assert_eq!(attempts.get(), 2, "one more plan, not more");
        assert_ne!(std::fs::read_to_string(&deny).unwrap_or_default(), "planted\n", "the agent recreated the protected file");
        assert_eq!(std::fs::read_to_string(root.join("new")).unwrap(), "ok\n", "the root still takes new entries");
        drop(placeholders);
        assert!(!deny.exists(), "the placeholder goes with the run");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_repo_removed_while_its_placeholder_is_made_is_planned_again() {
        // Another run's repo in the shared scratch root goes while this run puts
        // a placeholder in its `.git`: the next plan finds nothing left to hold.
        let root = scratch("vanish-placeholder");
        let git = root.join("other").join(".git");
        std::fs::create_dir_all(&git).unwrap();
        let policy = Policy { writable_roots: vec![root.clone()], ..Default::default() };
        if !namespace::mount_ns_capable() {
            eprintln!("skipped: no mount namespace on this host");
            return;
        }
        let removed = std::rc::Rc::new(std::cell::Cell::new(false));
        let done = removed.clone();
        let other = root.join("other");
        BEFORE_HANDOFF_PLACEHOLDER.with(|h| {
            *h.borrow_mut() = Some(Box::new(move |p: &std::path::Path| {
                if !done.get() && p.starts_with(&other) {
                    std::fs::remove_dir_all(&other).unwrap();
                    done.set(true);
                }
            }))
        });
        let got = spawn_confined(&policy, &["/bin/true".to_string()], None);
        BEFORE_HANDOFF_PLACEHOLDER.with(|h| *h.borrow_mut() = None);
        assert!(removed.get(), "the hook ran: a placeholder was being made in the repo");
        let (mut child, _placeholders) = got.expect("planned again and spawned");
        assert!(reap(&mut child).success());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_placeholder_whose_directory_went_is_marked_for_a_new_plan() {
        let p = std::path::Path::new("/x/.git/config");
        let gone = std::io::Error::from(std::io::ErrorKind::NotFound);
        let denied = std::io::Error::from(std::io::ErrorKind::InvalidInput);
        assert!(placeholder_failed("git placeholder", p, &gone, "unprotected").starts_with(PLAN_VANISHED));
        assert!(!placeholder_failed("git placeholder", p, &denied, "unprotected").starts_with(PLAN_VANISHED));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_protected_file_that_keeps_vanishing_fails_the_run_closed() {
        let root = scratch("vanish-always");
        let deny = root.join("hook.sh");
        std::fs::write(&deny, "original").unwrap();
        let policy = Policy {
            writable_roots: vec![root.clone()],
            fs_rules: vec![write_deny(deny.clone())],
            ..Default::default()
        };
        if !uses_bind_mounts(&policy) {
            eprintln!("skipped: no mount namespace on this host");
            return;
        }
        let gone = deny.clone();
        let cmd = vec!["/bin/true".to_string()];
        let got = with_between_plan_and_spawn(
            move |_| {
                let _ = std::fs::remove_file(&gone);
            },
            || spawn_confined(&policy, &cmd, None),
        );
        let reason = match got {
            Ok(_) => panic!("ran without its protected file"),
            Err(e) => e.reason,
        };
        assert!(reason.contains("kept vanishing") && reason.contains("4 attempts"), "{reason}");
        assert!(reason.contains(&deny.display().to_string()), "names the path: {reason}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_existing_deny_is_said_exactly_when_the_carve_is_used() {
        let root = scratch("said-existing");
        std::fs::create_dir_all(root.join("claude")).unwrap();
        let policy = Policy {
            writable_roots: vec![root.clone()],
            fs_rules: vec![write_deny(root.join("claude"))],
            ..Default::default()
        };
        let got = roots_without_new_entries(&policy);
        if uses_bind_mounts(&policy) {
            assert!(got.is_empty(), "the bind mounts let the root take new entries");
        } else {
            assert_eq!(got.len(), 1);
            assert_eq!(got[0].denies, vec![root.join("claude")]);
            assert!(got[0].because.starts_with("no mount namespace"), "{}", got[0].because);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_absent_deny_outside_the_roots_does_not_change_the_strategy() {
        let root = scratch("strategy");
        std::fs::create_dir_all(root.join("claude")).unwrap();
        let alone = Policy {
            writable_roots: vec![root.clone()],
            fs_rules: vec![write_deny(root.join("claude"))],
            ..Default::default()
        };
        let mut with_outside = alone.clone();
        with_outside.fs_rules.push(write_deny(scratch("strategy-outside").join("not-yet/x")));
        assert_eq!(uses_bind_mounts(&alone), uses_bind_mounts(&with_outside));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_root_with_nothing_denied_below_is_not_said() {
        let root = scratch("clean");
        let policy = Policy { writable_roots: vec![root], ..Default::default() };
        assert!(roots_without_new_entries(&policy).is_empty());
    }

    /// A repository with its hooks and config (and, when `whole`, the
    /// `config.worktree` git seldom writes), so without a mount namespace no
    /// git placeholder is made in it.
    #[cfg(target_os = "linux")]
    fn repo_in(dir: &std::path::Path, whole: bool) {
        std::fs::create_dir_all(dir.join(".git/hooks")).unwrap();
        std::fs::write(dir.join(".git/config"), "[core]\n").unwrap();
        std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        if whole {
            std::fs::write(dir.join(".git/config.worktree"), "").unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    fn run_sh(policy: &Policy, script: &str) -> i32 {
        use tartaros_core::Backend;
        let cmd: Vec<String> = ["/bin/sh", "-c", script].iter().map(|s| s.to_string()).collect();
        LandlockBackend.run(policy, &cmd).expect("ran").exit_code
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_run_walks_the_tree_once() {
        // Before alpha.39 a run walked it twice (the start-up warning, then the
        // plan) or three times (the carve read it again). Once with the bind
        // mounts; once with the carve, here forced by a dangling handoff link
        // (a bind needs something to bind), when no git placeholder is made.
        // Without a mount namespace a repository with no `config.worktree`
        // (most) gets one, and the carve walks again after it: two walks there.
        let ns = namespace::mount_ns_capable();
        for (carve, whole) in [(false, true), (true, true), (false, false)] {
            let root = scratch(&format!("one-walk-{carve}-{whole}"));
            repo_in(&root, whole);
            repo_in(&root.join("sub"), whole);
            std::fs::write(root.join("sub/.mcp.json"), "{}").unwrap();
            if carve {
                let _ = std::os::unix::fs::symlink(root.join("nowhere"), root.join(".claude"));
            }
            let policy = Policy { writable_roots: vec![root.clone()], ..Default::default() };
            assert_eq!(uses_bind_mounts(&policy), !carve && ns);
            let before = tartaros_core::handoff_walks_on_this_thread();
            assert_eq!(run_sh(&policy, "true"), 0);
            let walks = tartaros_core::handoff_walks_on_this_thread() - before;
            let placeholders = !ns && !whole;
            assert_eq!(walks, if placeholders { 2 } else { 1 }, "carve: {carve}, mount namespace: {ns}, config.worktree: {whole}");
            // The placeholders are gone after the run.
            assert!(!root.join(".git/config.worktree").exists() || whole);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_repo_and_a_handoff_file_made_just_before_a_run_are_held() {
        // Nothing of one run's walk is kept for the next: a repository and a
        // handoff file made between two runs in the same process are held by
        // the second. The guard is off (library default), so what holds them
        // is the walk alone. Without a mount namespace the carve takes new
        // entries in neither the root nor `deep` (a deny lies below each), so
        // the write that must succeed goes into `ok`, made before the run.
        let root = scratch("between-runs");
        let policy = Policy { writable_roots: vec![root.clone()], ..Default::default() };
        assert!(!policy.protect_nested_handoff);
        let cd = format!("cd {} || exit 9; ", root.display());
        assert_eq!(run_sh(&policy, &format!("{cd}echo a > first")), 0);
        let sub = root.join("sub");
        repo_in(&sub, false);
        std::fs::remove_dir(sub.join(".git/hooks")).unwrap();
        std::fs::create_dir_all(root.join("ok")).unwrap();
        std::fs::write(sub.join(".mcp.json"), "orig").unwrap();
        std::fs::create_dir_all(root.join("deep/er")).unwrap();
        std::fs::write(root.join("deep/er/.envrc"), "orig").unwrap();
        let code = run_sh(
            &policy,
            &format!("{cd}cd sub; echo x >> .mcp.json; echo x >> .git/config; mkdir -p .git/hooks; echo x > .git/hooks/pre-commit; \
             echo x >> ../deep/er/.envrc; echo b > ../ok/second"),
        );
        assert_eq!(code, 0, "the last write is allowed");
        assert_eq!(std::fs::read_to_string(root.join("ok/second")).unwrap(), "b\n");
        assert_eq!(std::fs::read_to_string(sub.join(".mcp.json")).unwrap(), "orig");
        assert_eq!(std::fs::read_to_string(sub.join(".git/config")).unwrap(), "[core]\n");
        assert_eq!(std::fs::read_to_string(root.join("deep/er/.envrc")).unwrap(), "orig");
        assert!(!sub.join(".git/hooks/pre-commit").exists(), "a hook planted in a repository made before the run");
    }
}

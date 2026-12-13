//! What `run` checks before it starts anything, in one place, so `explain`
//! answers "would `run` refuse?" with the same checks (docs/interface.md:
//! `confinement.active` is false when `run` would refuse the policy on this
//! host). What only shows once the run starts (a snapshot over its size limit,
//! a port that cannot be bound, a key `ssh-add` rejects) is not here: `run` can
//! still exit 125 for it.

use crate::log::LogSpec;
use std::path::Path;
use tartaros_core::{Network, Policy};

/// The first reason `run` would refuse this policy on this host, or `None`.
/// Reads only: starts nothing, creates nothing.
pub(crate) fn refusal(p: &Policy, logs: &[&LogSpec], snapshot: bool) -> Option<String> {
    // In the order `run` meets them: its own checks first, the backend's
    // validation last (it runs where the backend starts the command).
    crate::ssh::preflight(p).map(|r| format!("SSH: {r}"))
        .or_else(|| egress(p))
        .or_else(|| logs.iter().find_map(|l| log_path(&l.path)))
        .or_else(|| if snapshot { snapshot_store(p) } else { None })
        .or_else(|| exposed(p))
        .or_else(|| backend(p))
}

/// The backend's own validation and what this host lacks.
fn backend(p: &Policy) -> Option<String> {
    // `--private-tmp` adds its directory as a writable root when the run starts.
    let with_tmp;
    let p = if p.private_tmp {
        let mut q = p.clone();
        q.writable_roots.push(std::env::temp_dir());
        with_tmp = q;
        &with_tmp
    } else {
        p
    };
    #[cfg(target_os = "linux")]
    {
        use tartaros_core::Backend;
        tartaros_linux::LandlockBackend.validate(p).err().map(|e| e.reason).or_else(|| tartaros_linux::host_blocks_run(p))
    }
    #[cfg(target_os = "macos")]
    {
        use tartaros_core::Backend;
        tartaros_macos::SeatbeltBackend.validate(p).err().map(|e| e.reason).or_else(|| tartaros_macos::host_blocks_run(p))
    }
    #[cfg(target_os = "windows")]
    {
        use tartaros_core::Backend;
        tartaros_windows::WindowsBackend.validate(p).err().map(|e| e.reason)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = p;
        Some("unsupported OS".into())
    }
}

/// The egress broker's refusals that depend only on the policy and the host.
fn egress(p: &Policy) -> Option<String> {
    if p.allow_domains.is_empty() {
        return crate::policy_file::checked_request_rules(p).err();
    }
    if p.network == Some(Network::Allowed) {
        return Some("--allow-domain scopes egress; it contradicts --net (allow all). Pick one.".into());
    }
    if p.isolate_network {
        return Some("--allow-domain runs the broker and bridges it into the agent's network namespace; it contradicts --isolate-net (no egress at all). Drop one.".into());
    }
    if let Err(e) = crate::policy_file::checked_request_rules(p) {
        return Some(e);
    }
    if let Some(m) = crate::policy_file::MASKED.get() {
        for (name, _) in &m.creds {
            if crate::secrets::secret_var(name).is_none() {
                return Some(format!("--settings: masked credential {name} is not set in the launcher's environment"));
            }
        }
    }
    #[cfg(target_os = "linux")]
    if crate::brokers::egress_strict() && !tartaros_linux::private_netns_available() && !crate::egress_ns::available() {
        return Some("strict mode: --allow-domain needs the agent in its own network namespace, which this host does not allow (no root with CAP_SYS_ADMIN, and no user namespaces)".into());
    }
    None
}

/// A log file `run` could not open: its directory does not exist.
fn log_path(path: &str) -> Option<String> {
    let parent = Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    (!parent.is_dir()).then(|| format!("cannot open log {path}: {} is not a directory", parent.display()))
}

/// The snapshot store inside a writable root, where the agent could alter it.
fn snapshot_store(p: &Policy) -> Option<String> {
    use tartaros_core::resolve_best_effort;
    let store = resolve_best_effort(&crate::snapshot::store());
    p.writable_roots.iter().map(|r| resolve_best_effort(r)).find(|r| store.starts_with(r)).map(|r| {
        format!(
            "the snapshot store {} lies inside the writable root {}: the agent could alter it. Set TARTAROS_STATE_DIR elsewhere",
            store.display(),
            r.display()
        )
    })
}

fn exposed(p: &Policy) -> Option<String> {
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    {
        crate::secrets::exposed_secrets(p)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = p;
        None
    }
}

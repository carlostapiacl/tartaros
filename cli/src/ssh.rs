//! SSH policy and the lifetime of per-run OpenSSH resources.

use crate::egress::{authority, permissions};
use tartaros_core::Policy;

pub(crate) fn refusal(p: &Policy) -> Option<&'static str> {
    if p.ssh_agent && !p.ssh_keys.is_empty() {
        return Some("choose either --ssh-key or --ssh-agent");
    }
    if p.ssh_agent || !p.ssh_keys.is_empty() {
        // Linux: Landlock cannot scope a unix socket by path, so the agent socket is
        // reachable only with AF_UNIX opened as a whole. That stays the operator's
        // explicit choice (--allow-unix, which warns about host daemon sockets).
        if cfg!(target_os = "linux") && p.deny_unix_sockets {
            return Some("on Linux the SSH agent socket needs AF_UNIX, which Landlock cannot scope by path; add --allow-unix to open it for this run (it also makes host daemon sockets reachable)");
        }
        if !cfg!(unix) {
            return Some("this backend cannot allow an SSH agent socket");
        }
        if cfg!(target_os = "macos") && p.network == Some(tartaros_core::Network::Allowed) {
            return Some("SSH agent access requires path-scoped sockets; omit --net");
        }
    }
    if !cfg!(unix)
        && permissions(&p.allow_domains).any(|(_, port)| port == 22)
        && !ssh_command_override(p)
    {
        return Some("automatic SSH configuration is unavailable on this backend; supply --env GIT_SSH_COMMAND explicitly");
    }
    None
}

fn ssh_command_override(p: &Policy) -> bool {
    p.env_passthrough
        .iter()
        .any(|entry| entry.split('=').next() == Some("GIT_SSH_COMMAND"))
}

/// What `setup` would refuse, checked without starting anything: the policy
/// ([`refusal`]), the launcher's agent socket for `--ssh-agent`, and each
/// `--ssh-key` readable. For `explain` (preflight); `setup` still has the last word.
pub(crate) fn preflight(p: &Policy) -> Option<String> {
    if let Some(reason) = refusal(p) {
        return Some(reason.to_string());
    }
    #[cfg(unix)]
    if p.ssh_agent {
        use std::os::unix::fs::FileTypeExt;
        let Some(path) = std::env::var_os("SSH_AUTH_SOCK").filter(|v| !v.is_empty()) else {
            return Some("--ssh-agent requires SSH_AUTH_SOCK in the launcher's environment".into());
        };
        match std::fs::metadata(&path) {
            Ok(m) if m.file_type().is_socket() => {}
            Ok(_) => return Some("SSH_AUTH_SOCK does not point to a Unix socket".into()),
            Err(e) => return Some(format!("SSH_AUTH_SOCK: {e}")),
        }
    }
    for key in &p.ssh_keys {
        if let Err(e) = std::fs::File::open(key) {
            return Some(format!("SSH key {}: {e}", key.display()));
        }
    }
    None
}

#[cfg(not(unix))]
pub(crate) fn setup(p: &mut Policy) -> Result<(), String> {
    refusal(p).map_or(Ok(()), |reason| Err(reason.into()))
}

#[cfg(unix)]
pub(crate) use unix::{guard_main, setup};

#[cfg(unix)]
mod unix {
    use super::*;
    use std::fs::{self, File, OpenOptions};
    use std::io::{self, BufRead, BufReader, Write};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::time::{Duration, Instant};
    use tartaros_core::{Access, FsRule};

    pub(crate) fn setup(p: &mut Policy) -> Result<Option<Guard>, String> {
        if let Some(reason) = refusal(p) {
            return Err(reason.into());
        }
        let destinations: Vec<_> = permissions(&p.allow_domains)
            .filter(|(_, port)| *port == 22)
            .map(|(host, port)| authority(&host, port))
            .collect();
        let automatic = !destinations.is_empty() && !ssh_command_override(p);
        let dedicated = !p.ssh_keys.is_empty();
        let guard = (automatic || dedicated)
            .then(|| Guard::start(dedicated))
            .transpose()?;

        let socket = if p.ssh_agent {
            let path = std::env::var_os("SSH_AUTH_SOCK")
                .filter(|value| !value.is_empty())
                .ok_or("--ssh-agent requires SSH_AUTH_SOCK in the launcher's environment")?;
            let path = fs::canonicalize(&path).map_err(|e| format!("SSH_AUTH_SOCK: {e}"))?;
            if !fs::metadata(&path)
                .map_err(|e| format!("SSH_AUTH_SOCK: {e}"))?
                .file_type()
                .is_socket()
            {
                return Err("SSH_AUTH_SOCK does not point to a Unix socket".into());
            }
            eprintln!(
                "tartaros: warning: --ssh-agent makes all keys in the user's SSH agent usable"
            );
            Some(path)
        } else if let Some(guard) = guard.as_ref().filter(|_| dedicated) {
            let socket = guard.dir.join("agent.sock");
            load_keys(p, &socket)?;
            Some(socket)
        } else {
            None
        };

        if let Some(guard) = &guard {
            p.fs_rules.push(FsRule {
                path: guard.dir.clone(),
                access: Access::Deny,
                even_if_absent: false,
            });
        }
        if let Some(socket) = &socket {
            // macOS scopes AF_UNIX by path; on Linux the operator already opened it
            // whole with --allow-unix (refusal() checks), and per-path rules are refused.
            if cfg!(target_os = "macos") {
                p.allow_unix_socket_paths.push(socket.clone());
            }
            p.env_set
                .push(("SSH_AUTH_SOCK".into(), utf8(socket)?.into()));
            p.env_set.push(("SSH_AGENT_PID".into(), String::new()));
        } else if automatic {
            p.env_set.push(("SSH_AUTH_SOCK".into(), String::new()));
            p.env_set.push(("SSH_AGENT_PID".into(), String::new()));
        }
        if automatic {
            let guard = guard.as_ref().expect("automatic SSH has a resource guard");
            let known_hosts = guard.dir.join("known_hosts");
            copy_known_hosts(p.ssh_known_hosts.as_deref(), &known_hosts)?;
            p.read_allows.push(known_hosts.clone());
            let exe = std::env::current_exe()
                .map_err(|e| format!("cannot locate tartaros binary: {e}"))?;
            // OpenSSH expands percent escapes before invoking the shell.
            let proxy = format!(
                "{} proxy-connect '%h' '%p'",
                shell_quote(&utf8(&exe)?.replace('%', "%%"))
            );
            let identity_agent = if socket.is_some() {
                "SSH_AUTH_SOCK"
            } else {
                "none"
            };
            let command = format!(
                "ssh -F /dev/null -o IdentityFile=none -o IdentityAgent={identity_agent} \
                 -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o GlobalKnownHostsFile=/dev/null \
                 -o {} -o {}",
                shell_quote(&format!("UserKnownHostsFile={}", utf8(&known_hosts)?)),
                shell_quote(&format!("ProxyCommand={proxy}")),
            );
            p.env_set.push(("GIT_SSH_COMMAND".into(), command));
            eprintln!(
                "tartaros: ssh to {} through the egress broker (strict host key checking)",
                destinations.join(", ")
            );
        }
        Ok(guard)
    }

    fn utf8(path: &Path) -> Result<&str, String> {
        path.to_str()
            .ok_or_else(|| format!("SSH path is not UTF-8: {}", path.display()))
    }

    fn shell_quote(value: &str) -> String {
        format!("'{}'", value.replace('\'', "'\"'\"'"))
    }

    fn copy_known_hosts(source: Option<&Path>, copy: &Path) -> Result<(), String> {
        let default =
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".ssh/known_hosts"));
        let source_path = source.or(default.as_deref());
        let mut file =
            File::create_new(copy).map_err(|e| format!("create known_hosts copy: {e}"))?;
        if let Some(path) = source_path {
            match File::open(path) {
                Ok(mut input) => {
                    io::copy(&mut input, &mut file)
                        .map_err(|e| format!("copy {}: {e}", path.display()))?;
                }
                Err(e) if source.is_none() && e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("read {}: {e}", path.display())),
            }
        }
        file.set_permissions(fs::Permissions::from_mode(0o400))
            .map_err(|e| format!("protect known_hosts copy: {e}"))
    }

    fn load_keys(p: &mut Policy, socket: &Path) -> Result<(), String> {
        let has_tty = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok();
        for path in &p.ssh_keys {
            let key =
                fs::canonicalize(path).map_err(|e| format!("SSH key {}: {e}", path.display()))?;
            let metadata =
                fs::metadata(&key).map_err(|e| format!("SSH key {}: {e}", key.display()))?;
            if !metadata.is_file() || metadata.nlink() != 1 {
                return Err(format!(
                    "SSH key {} must be a regular file with one link",
                    key.display()
                ));
            }
            let status = Command::new("/usr/bin/ssh-add")
                .env_clear()
                .env("SSH_AUTH_SOCK", socket)
                .env("SSH_ASKPASS_REQUIRE", "never")
                .arg(&key)
                .stdin(if has_tty {
                    Stdio::inherit()
                } else {
                    Stdio::null()
                })
                .status()
                .map_err(|e| format!("start ssh-add: {e}"))?;
            if !status.success() {
                let tty = if has_tty {
                    ""
                } else {
                    "; encrypted keys require a controlling TTY for the passphrase"
                };
                return Err(format!(
                    "ssh-add failed for {} ({status}){tty}",
                    key.display()
                ));
            }
            p.read_denies.push(key);
        }
        Ok(())
    }

    pub(crate) struct Guard {
        child: Child,
        lifetime: Option<ChildStdin>,
        dir: PathBuf,
    }

    impl Guard {
        fn start(dedicated: bool) -> Result<Self, String> {
            let exe = std::env::current_exe()
                .map_err(|e| format!("cannot locate tartaros binary: {e}"))?;
            let mut child = Command::new(exe)
                .args([
                    "internal-ssh-guard",
                    if dedicated { "agent" } else { "files" },
                ])
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .process_group(0)
                .spawn()
                .map_err(|e| format!("start SSH resource guard: {e}"))?;
            let mut dir = String::new();
            let ready = BufReader::new(child.stdout.take().expect("piped guard stdout"))
                .read_line(&mut dir);
            let lifetime = child.stdin.take();
            let guard = Self {
                child,
                lifetime,
                dir: PathBuf::from(dir.trim_end_matches('\n')),
            };
            if ready.map_err(|e| format!("read SSH resource guard: {e}"))? == 0 {
                return Err("SSH resource guard failed to initialize".into());
            }
            Ok(guard)
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            drop(self.lifetime.take());
            let _ = self.child.wait();
        }
    }

    pub(crate) fn guard_main(args: &[String]) {
        let dedicated = match args {
            [mode] if mode == "agent" => true,
            [mode] if mode == "files" => false,
            _ => std::process::exit(2),
        };
        if let Err(e) = guard_resources(dedicated) {
            eprintln!("tartaros: SSH resource guard: {e}");
            std::process::exit(1);
        }
    }

    fn guard_resources(dedicated: bool) -> io::Result<()> {
        let dir = crate::create_private_tmp()?;
        let mut agent = None;
        let result = (|| {
            if dedicated {
                let socket = dir.join("agent.sock");
                // Disable all provider libraries for callers of the exposed socket.
                agent = Some(
                    Command::new("/usr/bin/ssh-agent")
                        .args(["-D", "-P", "", "-a"])
                        .arg(&socket)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .spawn()?,
                );
                let child = agent.as_mut().expect("spawned SSH agent");
                let deadline = Instant::now() + Duration::from_secs(5);
                while UnixStream::connect(&socket).is_err() {
                    if child.try_wait()?.is_some() || Instant::now() >= deadline {
                        return Err(io::Error::other("ssh-agent did not create its socket"));
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            writeln!(io::stdout().lock(), "{}", dir.display())?;
            // Only the launcher has the write end. EOF also arrives if it is killed.
            io::copy(&mut io::stdin().lock(), &mut io::sink()).map(|_| ())
        })();
        if let Some(mut child) = agent {
            let _ = child.kill();
            let _ = child.wait();
        }
        let cleanup = fs::remove_dir_all(dir);
        result.and(cleanup)
    }
}

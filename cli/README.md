# tartaros CLI

Subcommands: `run` (confine a command), `explain` (print what a policy grants,
without running — for auditing a profile before deploying it), `why` (the rule
that decides one access), `snapshot` and `rollback` (undo a run), `setup apparmor` (Linux: let this binary make user namespaces on a host that restricts them; see the main README), `version`, `help`.

Run a command confined by a policy, on the OS backend (Landlock / Seatbelt).

```
tartaros run [options] -- <command> [args...]
```

**Filesystem**

| option | meaning |
|---|---|
| `--write DIR` | a writable root (repeatable; relative paths resolve against the cwd) |
| `--write-deny DIR` | deny writes to this path inside a writable root (deny-inside-allow; repeatable). A value with `*` or `?` is a pattern, read as a settings file's `denyWrite` (below) |
| `--read-deny DIR` | deny reads of this path (secrets; repeatable). A value with `*` or `?` is a pattern, read as `denyRead` |
| `--read-allow DIR` | re-allow reads of a branch inside a read-deny (deepest rule wins; repeatable). `--read-deny /` with `--read-allow` for the system directories makes an allowlist: the run reads only those and its writable roots |

A deny pattern means the same thing in a flag, a TOML policy (`write_denies`,
`read_denies`) and a settings file: `<root>/**/.x` names the entry `.x` at any
depth and `<root>/**/.x/**` what is inside it, so pass both to hold a directory
and its contents. macOS holds exactly what the pattern names, present or not.
Linux holds an any-depth write pattern on every match that exists when the run
starts (a new one where the trust-handoff set holds that name) and refuses, exit
125, a single-`*` pattern, an any-depth read pattern and one with no base, as
`--settings` does. A grant (`--write`, `--read-allow`, `writable_roots`,
`read_allows`) takes only a concrete path: one with `*` or `?` is refused (exit
125). Brackets alone stay a literal name (`[WIP] project`). Until 0.1.0-alpha.28 a
flag or TOML value was always taken as a literal path, so a pattern there
protected nothing.
| `--materialize` | pre-create absent top-level trust-handoff placeholders so the Linux carve protects them |
| `--private-tmp` | a run-private, writable `TMPDIR` (macOS and Linux; `/tmp` itself stays read-only). On macOS AF_UNIX is also scoped to it, so a headless browser's control socket lands there and not in the shared temp, and `MAC_CHROMIUM_TMPDIR` points there too (Chromium reads it instead of `TMPDIR`); on Linux AF_UNIX stays all-or-nothing (`--allow-unix`) |

**Network**

| option | meaning |
|---|---|
| `--port N` | allow loopback TCP to this port (repeatable) |
| `--allow-domain HOST[:PORT]` | allow a host and port through the egress broker, with SSRF checks. Default port 443. Repeatable. A leading dot includes subdomains; `*.example.com` matches only subdomains, as in sandbox-runtime. |
| `--ssh-key PATH` | Load a key into a run-private agent. Repeatable. Encrypted keys require a TTY. On Linux, also needs `--allow-unix`. |
| `--ssh-agent` | Forward the launcher agent socket and make all of its keys usable. On Linux, also needs `--allow-unix`. |
| `--ssh-known-hosts FILE` | Copy this file for strict host verification. Defaults to `~/.ssh/known_hosts`. |
| `--net` | allow all network (default: deny — and seccomp also denies UDP/ICMP/raw, not just TCP) |
| `--isolate-net` | empty network namespace (loopback only); belt-and-suspenders over the seccomp egress close |
| `--deny-unix` | deny AF_UNIX sockets (seccomp) — blocks reaching a host daemon socket (docker.sock, D-Bus) |

**Process / kernel hardening**

| option | meaning |
|---|---|
| `--isolate-pids` | private PID + mount namespace (root or an unprivileged user namespace) |
| `--seccomp-strict` | deny dangerous syscalls (module load, kexec, ptrace, bpf, mount, mknod, …) |
| `--isolate-proc` | exclude /proc from reads |
| `--profile NAME` | `local-agent` \| `hostile-code` \| `multi-tenant` — a named tier applied before flags; every tier also denies reading the usual credential locations (`~/.ssh`, `~/.aws`, `~/.config/gh`…), re-opened with `--read-allow` |

**Resources & lifecycle**

| option | meaning |
|---|---|
| `--timeout SECS` | kill the process group after SECS (exit 124) |
| `--max-mem BYTES` | memory cap — cgroup `memory.max` + `RLIMIT_AS` on Linux; falls back to `RLIMIT_AS` (address space) with a warning if no cgroup. **macOS: refused** (Darwin does not enforce `RLIMIT_AS`) — use Linux |
| `--max-procs N` | process cap — cgroup `pids.max` on Linux (**root-proof**); falls back to `RLIMIT_NPROC` (best-effort, root-bypassable) with a warning if no cgroup. **macOS caveat:** `RLIMIT_NPROC` is **per-user**, counting all your processes — a value below the machine's current process count makes the agent fail to `fork` ("Resource temporarily unavailable"); set it high or use Linux |
| `--max-cpu SECS` | CPU-time limit (`RLIMIT_CPU`) |
| `--strict` | guaranteed-or-abort: refuse to run if a requested cap can't be installed as a hard guarantee |

**Browsers (macOS)**

| option | meaning |
|---|---|
| `--browser` | minimal extra Seatbelt grants for headless Chromium/Chrome (POSIX shm/sem, IOKit, `kern.proc.pid.`); Linux refuses it |

**Git over SSH**

A port 22 grant sets `GIT_SSH_COMMAND` for Git unless the launcher passes it
with `--env`. The command uses `tartaros proxy-connect HOST PORT`, which reads
`HTTPS_PROXY` or `https_proxy` and relays the SSH stream through CONNECT.
SSH uses strict host key checking against a read-only copy. The copy is empty
if the default known-hosts file is absent. The generated command uses no
identities unless the launcher opts in to an agent. The selected key files
are denied to the sandbox, and the dedicated agent ends with the run.

**Policy sources & logging**

| option | meaning |
|---|---|
| `--role NAME` | label for effect-log attribution |
| `--config FILE` | load a TOML policy file (flags override it); `~` expands to $HOME |
| `--settings FILE` | map a sandbox-runtime `settings.json` onto the policy, applying every field it can enforce and **refusing** (exit 2) anything it cannot |
| `--log FILE` | write the effect log (JSON Lines) of the run (both OS) |

Example — run an agent over a repo, deny its SSH keys, log what it attempts:

```
tartaros run --role dev --write ./repo --read-deny ~/.ssh \
  --port 8001 --timeout 600 --log effects.jsonl -- claude -p "fix the build"
```

## Policy file (one policy → both OS)

Declare a role once and apply it on macOS and Linux:

```toml
role = "dev"
profile = "local-agent"                 # optional named tier, applied before the rest
writable_roots = ["./repo"]
write_denies = ["./repo/dist"]          # deny-inside-allow
read_denies = ["~/.ssh", "~/.aws"]
read_allows = ["./repo/runs/mine"]      # re-allow a branch inside a read-deny
local_ports = [8001, 8081]
net = false                             # default-deny egress (all protocols)
allow_domains = ["github.com:22", "example.com"]
# ssh_keys = ["~/.ssh/deploy_key"]        # On Linux, also deny_unix_sockets = false. Use ssh_agent = true to forward an existing agent instead.
# ssh_known_hosts = "~/.ssh/known_hosts"
deny_unix_sockets = false
isolate_pids = false
isolate_network = false
materialize_absent_handoff = true
timeout_secs = 600
```

```
tartaros run --config role-dev.toml -- claude -p "fix the build"
```

See [`examples/role-dev.toml`](examples/role-dev.toml). A sandbox-runtime
`settings.json` can instead be mapped with `--settings` (apply-fully-or-refuse); its
`network.allowMachRegister` / `allowMachLookup` fields are macOS-only (Linux refuses
them). `--config` flags are overridden by equivalent command-line flags.

The exit code is the command's (128+signal on signal death, 124 on timeout).
`--log` records every boundary-crossing attempt first-hand, as JSON Lines any tool can read.

## explain — audit a policy

```
tartaros explain --config role-dev.toml
```

Prints the role, network/ports, writable roots, read-denied secrets, the
trust-handoff protected set expanded to any depth, and the generated Seatbelt
profile (macOS) or Landlock allow-lists (Linux). "Política verificable": a
security team reviews exactly what a profile grants before it ships.

## why — which rule decides an access

```
tartaros why write .git/hooks/pre-commit --config role-dev.toml
```

Prints `allowed` or `denied` and the rule: the writable root, the write deny,
the trust-handoff name and the root it is protected under, or the read deny or
read allow that wins. Exit 0 allowed, 1 denied. On Linux it reads the same
carve the run installs, so a new entry in a withheld directory says why.

## snapshot and rollback — undo a run

```
tartaros run --snapshot --snapshot-exclude node_modules --write . -- agent …
tartaros snapshot diff ID     # added, changed, removed since
tartaros rollback ID          # put the roots back (--dry-run lists the plan)
```

`--snapshot` records every directory, file and symlink under the writable roots
before the run; contents are stored once by sha256 in
`$TARTAROS_STATE_DIR/snapshots` (default `~/.local/state/tartaros`), which must
lie outside the roots and is read-denied for the run. A run whose roots exceed
`--snapshot-max-bytes` (2 GiB) is refused. Rollback snapshots the current state
first, so it can be undone, and never writes through a symlink the agent left.
Read-denied paths and excluded names are neither snapshotted nor touched.

## Observed audit vs guaranteed enforcement

Enforcement (confinement, resource limits, timeout) is **guaranteed** and identical
whether `--log` is on or off — both paths use the same supervisor.

The effect log is **observed** by sampling (`/proc` on Linux, `lsof`/`ps` on macOS):
a very short-lived connection or file read may end between samples and not appear.
It is first-hand and trustworthy, but it is not a complete kernel-event trace — for
that, point a kernel-event collector (eBPF/ES) at the process and feed its output to
the same effect-log format. The sandbox's *guarantees* never depend on the log.

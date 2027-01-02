# tartaros CLI

Subcommands: `run` (confine a command), `explain` (print what a policy grants,
without running — for auditing a profile before deploying it), `why` (the rule
that decides one access), `schema` (print a JSON Schema of the interface), `snapshot` and `rollback` (undo a run), `setup apparmor` (Linux: let this binary make user namespaces on a host that restricts them, `--print` shows the profile without installing it; see the main README), `version`, `help`.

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
| `--materialize` | pre-create absent top-level trust-handoff placeholders so the Linux carve protects them |
| `--private-tmp` | a run-private, writable `TMPDIR` (macOS and Linux; `/tmp` itself stays read-only). On macOS AF_UNIX is also scoped to it, so a headless browser's control socket lands there and not in the shared temp, and `MAC_CHROMIUM_TMPDIR` points there too (Chromium reads it instead of `TMPDIR`); on Linux AF_UNIX stays all-or-nothing (`--allow-unix`) |
| `--handoff-scratch DIR` | `DIR` (also a `--write` root) is thrown away after the run, so it has no trust-handoff protection: a run's `TMPDIR`, a module cache. Refused if it overlaps another writable root, holds `$HOME` or the starting directory, or is a git repo. Repeatable |
| `--handoff-exempt DIR` | no trust-handoff protection inside `DIR`, strictly inside a writable root: a dependency tree whose packages ship `.gitattributes` or `.github`. Repeatable |
| `--allow-handoff NAME` | do not protect this one name of the trust-handoff set, at any depth. Only names `explain` lists, not the git ones; any other is refused. Repeatable |
| `--allow-home-handoff` | let the agent write shell rc files, `.gitconfig` and `.ripgreprc` in its roots (denied by default; for dotfiles repos) |
| `--allow-nested-handoff` | Linux: do not check the trust-handoff names made during the run below the top level of a root. For builds that make many thousands of files |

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

**Network**

| option | meaning |
|---|---|
| `--port N` | allow loopback TCP to this port (repeatable) |
| `--listen N` | allow listening on this TCP port, and connecting to it (repeatable). It opens an inbound channel: see [`docs/limits.md`](../docs/limits.md) |
| `--listen any` | any port, ephemeral included, for test suites. Linux only, in the run's own empty network namespace; refused where a listener would be reachable from the LAN |
| `--allow-domain HOST[:PORT]` | allow a host and port through the egress broker, with SSRF checks. Default port 443. Repeatable. A leading dot includes subdomains; `*.example.com` matches only subdomains, as in sandbox-runtime. |
| `--allow-request SPEC` | `'METHODS host[/path]'` (`GET,POST` or `*`): the requests the agent may send to an allowed domain. Its TLS is terminated with the run's CA and any other request gets a 403. Repeatable; see [`docs/broker.md`](../docs/broker.md) |
| `--ssh-key PATH` | Load a key into a run-private agent. Repeatable. Encrypted keys require a TTY. On Linux, also needs `--allow-unix`. |
| `--ssh-agent` | Forward the launcher agent socket and make all of its keys usable. On Linux, also needs `--allow-unix`. |
| `--ssh-known-hosts FILE` | Copy this file for strict host verification. Defaults to `~/.ssh/known_hosts`. |
| `--net` | allow all network (default: deny — and seccomp also denies UDP/ICMP/raw, not just TCP) |
| `--isolate-net` | empty network namespace (loopback only); belt-and-suspenders over the seccomp egress close |
| `--deny-unix` | deny AF_UNIX sockets (seccomp), so the run cannot reach a host daemon socket (docker.sock, D-Bus). The default on Linux; `socketpair()` keeps working |
| `--allow-unix` | Linux: let the agent create AF_UNIX sockets. It can then reach host daemons |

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
| `--mach-lookup-only` | `allowMachLookup` opens only its prefixes, without the curated base of system services (breaks the keychain, among others) |

**Environment**

The agent gets an allowlist of the launcher's environment (`PATH`, `HOME`, `LANG`, `LC_*`…).

| option | meaning |
|---|---|
| `--env KEY` | carry one variable through from the launcher |
| `--env KEY=VALUE` | set one variable for the agent |
| `--inherit-env` | pass the whole launcher environment, secrets included |
| `--allow-exposed-secrets` | run even if another process's exec record holds a masked credential's or the broker's secret |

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
| `--settings FILE` | map a sandbox-runtime `settings.json` onto the policy, applying every field it can enforce and **refusing** (exit 125) anything it cannot |
| `--log FILE` | write the effect log (JSON Lines) of the run (both OS) |
| `--egress-log FILE` | only the egress broker's decisions, without the effect collectors |
| `--log-format F` | `jsonl` (default) or `otlp`: OpenTelemetry log records |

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
# ssh_keys = ["~/.ssh/deploy_key"]        # On Linux, also set deny_unix_sockets = false. Use ssh_agent = true to forward an existing agent instead.
# ssh_known_hosts = "~/.ssh/known_hosts"
# deny_unix_sockets = false             # Linux: opens AF_UNIX, denied by default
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

The exit code is the command's (128+N if signal N ended it), 124 on `--timeout`,
125 when TartarOS did not run the command (a bad command line, a policy this host
cannot enforce), 126 when it cannot be executed and 127 when it was not found
([`docs/interface.md`](../docs/interface.md)).
`--log` writes what the run did as JSON Lines; what it can miss is under
[Observed audit](#observed-audit-vs-guaranteed-enforcement).

## explain — audit a policy

```
tartaros explain --config role-dev.toml
```

Prints the role, network/ports, writable roots, read-denied secrets, the
trust-handoff protected set expanded to any depth, and the generated Seatbelt
profile (macOS) or Landlock allow-lists (Linux), so a security team can review exactly what a profile
grants before it ships. `--json` prints the same for a program
([schema](../docs/schema/explain/)).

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
On macOS the denied reads and writes are also recorded, each with the rule that denied it.
It is first-hand and trustworthy, but it is not a complete kernel-event trace — for
that, point a kernel-event collector (eBPF/ES) at the process and feed its output to
the same effect-log format. The sandbox's *guarantees* never depend on the log.

# Limits, per OS

TartarOS states what it does **not** guarantee as precisely as what it does. Each
limit below is measured, and the ones with a fix in progress are on the
[roadmap](../ROADMAP.md). Where a host can't provide a protection you asked for,
TartarOS refuses to start or reports it `UNSUPPORTED`; it never runs you with less
than you asked for.


- **macOS teardown is best-effort.** A daemon that calls `setsid()` leaves the
  process group and `kill(-pgid)` misses it; macOS has no `cgroup.kill` or job
  object to match Linux's guarantee. Use Linux for strict teardown.
- **Other processes' environments:** do not count on the sandbox to hide
  another same-user process's environment from the agent. tartaros keeps a
  run's secrets out of its own exec environment (a clean re-exec, see
  docs/broker.md); keep secrets out of exported environments of the processes
  around the agent, the launcher's included.
- **Resource caps on a cgroup-less host degrade to RLIMIT** (bypassable by root)
  and TartarOS warns on stderr rather than pretending to confine.
- **Not-yet-existing handoff paths: covered where Linux has namespaces.** The
  real-world Trust-Handoff attack — poisoning a config/hook that *already exists*
  in the repo the agent works in — is blocked on both OS at any depth. A handoff
  path that does **not exist yet** (pre-planting: a new top-level
  `.claude/settings.json`, `.mcp.json`, a repo's absent `.git/hooks`) is covered on
  macOS by regex. On Linux, since 0.1.0-alpha.7, a run with a mount namespace puts
  a read-only placeholder at the first missing component of each top-level name
  and each repo's git internals (sandbox-runtime does the same with /dev/null) and
  removes it when the run ends; a run killed outright leaves them behind, empty.
  In the working tree the placeholder is an empty directory, so git does not see
  it: the agent's `git status` lists only what it wrote and `git add .` commits
  only that (until 0.1.0-alpha.24 they were empty files, which git listed and
  committed). The agent does see them with `ls -a`, and reading one fails with
  "Is a directory". An absent handoff name in a **nested** directory
  (`sub/.bashrc`, `pkg/.opencode`) and the git internals of a repository the
  agent **creates during the run** are held by the trust-handoff guard (Linux ≥ 5.9,
  since 0.1.0-alpha.30): a seccomp user-notification filter sends every syscall that
  makes a name to the supervisor, which refuses one that matches the handoff set
  at any depth, the same patterns macOS writes as regexes, and performs every
  other itself on a thread carrying the run's Landlock ruleset. Each such call
  waits for that thread: `TARTAROS_GUARD_STATS=1` in tartaros's environment
  prints, when the run ends, how many calls it served, how long they took on it
  (p50, p99, max), how many it refused and how many processes it kept; an
  absolute path instead appends the same as one JSON object to that file (since
  0.1.0-alpha.39). It only counts. Once the supervisor has read such a call, only a
  fatal signal ends the wait (since 0.1.0-alpha.40): a signal handler runs after the
  call returns, so it cannot break out of opening a FIFO for writing that has no reader.
  On a kernel before 5.19 the wait can still be interrupted, and a signal with a
  handler can make a new file fail with "File exists". A repository
  the agent makes during the run gets `*.sample` hooks and a `.git/config` that
  holds only the keys `git init` and `git clone` write, checked before the guard
  writes it, so `git init`, `git clone` and `git commit` work there and
  `core.fsmonitor`, `core.hooksPath` or a hook is refused (since 0.1.0-alpha.32). What
  needs a key outside that set fails in such a repository: a partial clone
  (`--filter`), `sparse-checkout` where it turns on `extensions.worktreeConfig`,
  `git config` of anything else. A `.git` file (`gitdir:`) cannot be made, so
  `--separate-git-dir`, `git worktree add` and submodules made in the run fail.
  A repository made in a `--handoff-scratch` root and moved into another root
  is not one the guard made: its config stays closed. On macOS `git init` or `git clone`
  inside a writable root still fails at `.git/config`: use `--handoff-scratch`
  for a throwaway root. The guard costs about 60 µs per
  file, directory or rename made, and nothing measurable on reads; a build that
  makes many thousands of files can turn it off with `--allow-nested-handoff`
  (`protect_nested_handoff = false`), which leaves the nested absent names open
  and keeps everything else. Without namespaces Linux falls back to the carve and opt-in
  `--materialize`; a repository's missing `.git/hooks` or `.git/config` is held
  there too since 0.1.0-alpha.18 (an empty `hooks` directory and an empty
  read-only `config` are put in place before the carve and removed after the run). The home-handoff surface (shell rc, `.gitconfig`,
  `.ripgreprc`, and, since 0.1.0-alpha.30, what the session starts by itself at login:
  `.config/systemd/user`, `.local/share/systemd/user`, `.config/autostart`,
  `.config/environment.d`, `Library/LaunchAgents`) is protected **by default** since 0.1.0-alpha.7, as
  sandbox-runtime does; `--allow-home-handoff` lifts it for a dotfiles repo.
- **An any-depth `denyWrite` in a settings file (`<root>/**/.claude/**`).** macOS
  compiles the pattern to a Seatbelt regex and holds exactly what it names, present
  or not. Linux matches by inode: it holds every match that exists when the run
  starts (`.git` included), and a new one only where the trust-handoff set holds
  that name (a top-level one, a repository's git internals); a new match in a
  nested directory is not held. A pattern with no base (`**/node_modules`) or with
  a `**` inside the suffix is refused on Linux (exit 125), except a handoff name and
  the git surfaces the trust-handoff set holds (`.git/modules/**/{config,hooks}`,
  `.git/worktrees/**/{config.worktree,commondir}`). A relative base is taken from
  the working directory and a symlinked prefix is resolved, on both. A class of
  more than one character (`secret[12].txt`) is refused on both: no engine here
  matches it.
- **Patterns in flags and TOML policies.** Since the release after
  0.1.0-alpha.28, a `--write-deny`/`--read-deny` value or a `write_denies`/
  `read_denies` entry with `*` or `?` is a pattern, read exactly as the
  settings-file `denyWrite`/`denyRead` above (held, or refused with exit 125);
  before, it was taken as a literal path that never exists and protected nothing,
  with no warning. A grant with `*` or `?` (`--write`, `--read-allow`,
  `writable_roots`, `read_allows`) is refused. Brackets alone are a literal name,
  so a pattern cannot name a folder like `[WIP]`; a literal name with `*` or `?`
  can no longer be given to these flags.
- **A linked worktree made during the run (Linux).** Its `config.worktree` and
  `commondir` are held on macOS by pattern; on Linux only for worktrees that exist
  when the run starts, like a repository the agent creates during the run.
- **Moving the whole `.git` dir aside: blocked on both OS.** `mv .git .git-moved
  && mkdir .git` would plant a fresh `.git/config`/hooks at the original path (the
  protected inodes travel with the moved dir). macOS denies `file-write-unlink` on
  the `.git` directory itself. On Linux with a mount namespace, every dot-directory
  that holds a protected path (and every directory above an explicit
  `--write-deny`/`--read-deny` inside a root) is bound onto itself, so renaming or
  exchanging it fails with EBUSY. Side effect: moving a file across one of those
  directories is a cross-mount rename (EXDEV), which `mv` handles by copying.
  Without namespaces the Linux gap remains.
- **Symlinked handoff dirs in a very large writable root (macOS).** A handoff dir
  reached through a symlink (`proj/.claude -> dotfiles/claude`) canonicalises to a
  target the pattern rules don't name, so it is resolved by a bounded scan. The
  scan reads 10,000 directories per build, over all the writable roots, so a huge
  one (a 20 GB cache, `node_modules/`) never stalls profile generation. The roots
  inside the working directory go first, then the others in turn. A root it does not
  finish is named in a warning and keeps only the pattern protection (which always
  covers the non-symlinked surfaces). A symlinked handoff dir left unread in such a
  root is not auto-resolved — narrow the writable root to pin it. Cost is otherwise
  independent of the tree (named surfaces are pure pattern rules).
- **AF_UNIX pathname sockets are not path-filtered on Linux.** Landlock does not
  govern `connect()` to a unix socket by path, and the seccomp AF_UNIX deny is
  all-or-nothing, so an agent that may create a unix socket can reach any host
  daemon's (`docker.sock`, containerd, D-Bus, systemd): a host-escape vector. From
  the session bus `/run/user/<uid>/bus`, `systemd-run --user` starts a process
  outside the sandbox, even with namespaces (measured 2026-11-27, Ubuntu 24.04).
  So the CLI denies `socket(AF_UNIX)` by default on Linux, as Seatbelt does on
  macOS. `socketpair()` is a different call and keeps working: multiprocessing,
  asyncio subprocesses and node child processes are unaffected. What breaks is a
  tool that makes its own unix socket: syslog (`logger`), `git credential-cache`,
  an `ssh-agent` started inside the run, a test server on a unix socket.
  `--allow-unix` opens AF_UNIX for such a run, all of it, and the run warns when a
  daemon socket is present.
  The SSH authentication flags (`--ssh-key`, `--ssh-agent`) need the agent
  socket, so on Linux they also require `--allow-unix` and refuse to run without
  it. (`--private-tmp` scopes AF_UNIX only on macOS.)

- **No disk-space quota.** `--max-mem` caps memory, not disk: an agent can fill a
  writable root (and the underlying filesystem) until it is full — a host DoS that
  path-based confinement does not stop. Open fds are bounded (hard `RLIMIT_NOFILE`
  capped at 65536) and processes by `pids.max`, but bytes-on-disk are not. For
  untrusted code, give the writable root its own size-limited mount (a `tmpfs` with
  `size=`, a loop device, or a filesystem project quota) — a disk-quota knob is not
  yet built ([roadmap](../ROADMAP.md)).
- **Running the agent as root is hardened, not a microVM.** A root agent now runs
  with **no capabilities** (bounding set emptied, `SECBIT_NOROOT`, cap sets zeroed)
  and cannot create device nodes (Landlock drops `MakeBlock`/`MakeChar`; seccomp
  denies `mknod`), so module load, raw I/O, host ptrace and raw-disk-via-`mknod`
  are closed. One residual: a uid-0 agent can still *read an already-existing*
  root-owned block device (e.g. `/dev/sda`) through owner permissions, which raw
  bytes bypass path rules — run the agent as a **non-root uid** (or don't expose
  block devices) for that case. A shared kernel is still a shared kernel; true
  tenant isolation is the job of the microVM backend (phase 1 validated under gVisor; phase 2 on the [roadmap](../ROADMAP.md)).
- **The effect log is observed, not a guarantee.** Enforcement is guaranteed; the
  log is fed by collectors that sample the process tree (network, secret, process,
  MCP and file-write, on both OS), so a very short-lived event can be missed. The
  file-write collector observes *allowed* writes. A denied write (outside the
  roots or to a handoff path) is blocked before the fd opens: macOS logs it with
  the rule that denied it (since 0.1.0-alpha.37), Linux enforces it without a log
  entry. Use the log for visibility and intent, never as the enforcement
  boundary — that is the kernel policy.
- **Namespaces need root or an unprivileged user namespace on Linux.** Where the
  host allows them, every run (since 0.1.0-alpha.7) gets a private PID namespace
  with a small init as PID 1, a private mount namespace in which everything outside
  the writable roots and /dev is read-only (Landlock does not mediate chmod,
  utimes or xattrs), read-denied directories covered by an empty tmpfs (so a unix
  socket there stops resolving), and, when the policy grants no network at all, an
  empty network namespace (abstract unix sockets are per network namespace). These
  require CAP_SYS_ADMIN; a non-root user gets it by entering a user namespace first
  (as bubblewrap does), and so, since 0.1.0-alpha.30, does a root without it (a container's
  default capability set), whose capabilities are dropped before exec as always. Where a host forbids
  unprivileged user namespaces (hardened Ubuntu with
  `apparmor_restrict_unprivileged_userns=1`, Debian/Arch with
  `unprivileged_userns_clone=0`, or a container without CAP_SYS_ADMIN) the two
  behaviours differ **by design, never silently**:
  - `--isolate-pids`/`--isolate-net` **refuse to start** with a one-line diagnostic
    that names the exact blocking knob and its remedy — fail-closed, because the
    caller asked for isolation we cannot provide.
  - the create-at-root bind mounts **fall back to the Landlock carve**: existing
    files and subdirectories stay writable, only *new* entries directly at a root
    that has a handoff or an explicit write deny below it are blocked (an
    allowWrite of `/tmp` with a deny on `/tmp/claude` cannot create
    `/tmp/new-file`, but can write `/tmp/some-dir/new-file`), and `explain`
    prints a one-line `warning:` naming the root, the denies and the cause.
    There is no way around it in Landlock itself (checked up to ABI v9, Linux
    7.1, the newest the `landlock` crate in use knows; v8 adds all-thread
    restriction and v9 a right for resolving unix sockets): a rule
    grants rights on a whole hierarchy, a deny is the absence of a rule, and the
    rights that create an entry are the parent's. Granting the root only the
    `MAKE_*` rights would let the agent create entries inside the denied
    directory too, and would not let it write the file it just created. A
    consumer that needs a fresh path should make a subdirectory of the root, or
    allow the run a user namespace.
  - what the read-only remount gives outside the roots, the supervisor gives
    since 0.1.0-alpha.19: chmod, chown, utimes and xattr calls go to it over
    seccomp user notification, and it makes the change only where Landlock lets
    the run write (EACCES elsewhere), with its own capabilities dropped. That
    needs ptrace access to the run's processes (Yama `ptrace_scope` 1 reaches the
    supervisor's descendants; a process reparented outside the run gets EACCES).
    Two things it does not do: set the times of a symlink itself (`touch -h`,
    `lutimes`) answers EOPNOTSUPP even inside the roots, and inode flags set by
    ioctl (`chattr`, `FS_IOC_SETFLAGS`) on a file outside the roots are not
    mediated; the ones that matter (immutable, append-only) need
    CAP_LINUX_IMMUTABLE, which a non-root run does not have.
  - two attacks the namespace stops are not stopped here, because the carve
    could only stop them by withholding the whole root (no new entries at its
    top), which broke 12 legitimate scenarios of the corpus when it was tried:
    renaming an ancestor of a read-denied path inside a root (`mv a b`, then the
    secret's path re-created), and creating an absent `.mcp.json` at a root's
    top. Keep secrets outside the writable roots, pass `--materialize` for the
    absent top-level handoff names, or allow the
    run a user namespace.

  The base sandbox — FS carve + trust-handoff, read-deny, per-port network,
  resource caps, the broker — needs **no** namespace and runs unprivileged on
  these hardened hosts. macOS has none of these limits.


- **A listen grant is port-scoped, not loopback-scoped.** `--listen N` lets the
  agent bind and accept on N. Neither kernel filter looks at the address:
  Landlock's network rules are port-only, and Seatbelt's `local ip "localhost:N"`
  also matches a bind to `0.0.0.0:N`; `listen()` is checked before any client
  exists, so the peer address cannot narrow it either. On **macOS** a server the
  agent binds to `0.0.0.0:N` therefore accepts clients from the LAN (measured on
  macOS 15.7.9). On **Linux**, a listen grant alone keeps the run's own network
  namespace when the host offers one, so the listener is reachable only from
  inside the run; with another network grant, or without namespaces, it is
  reachable from the host and the LAN. `explain` prints which case applies.
  `--port N` never allows listening, and port 0 (an ephemeral port, as
  `bind(("127.0.0.1", 0))` asks for) stays denied. A suite that listens on random
  ports can use `--listen any` on Linux, which runs only where the run gets its own
  empty network namespace (no other network grant, root or user namespaces):
  there the only address is the run's own loopback. Anywhere else it is refused
  with exit 125, and on macOS always.

- **Domain egress where Linux allows no namespace.** Landlock's network filter
  is port-based, not address-based, so a port grant alone cannot stop an agent
  from reaching an external host on the broker's port. On Linux this is closed
  wherever the run can have its own network namespace, root or not: the agent
  runs with only loopback, and the broker serves a listener the agent's process
  bound there before the lockdown, so its one way out is the broker. The
  `--port` services are relayed the same way to the host's loopback; a `--listen`
  port, on the other hand, is reachable only from inside the run. On **macOS**
  the Seatbelt profile filters egress by remote address, so the gap never
  applied. Where the host forbids user namespaces and the run is not root
  (hardened Ubuntu without `tartaros setup apparmor`, a container under Docker's
  default seccomp profile), `--allow-domain` falls back to the port grant with a
  loud warning. That is scoped egress for a trusted agent, not containment of
  hostile code, so under `--strict` (and the profiles that set it, such as
  `hostile-code`) the run refuses instead, with exit 125. `explain` says which
  applies. The broker is
  a host:port capability: a TCP tunnel with TLS end to end, so it does not inspect
  SNI or certificates.

- **A write-deny on a path that does not exist yet (Linux).** With a mount
  namespace (root, or a user namespace) it is held by an empty read-only
  placeholder at its first missing component, bound read-only and removed when
  the run ends, and the directory around it keeps taking new files (since
  0.1.0-alpha.21). Without one, or where no placeholder can be put (under `/dev`,
  through a symlink, in a directory the launcher cannot write), Landlock matches
  inodes, so it is enforced by withholding the nearest existing ancestor: its
  existing children stay writable, but no new entry can be created directly in
  it. A deny outside every writable root is unwritable anyway. macOS matches by
  path and has no such cost. While the run lasts the placeholder is visible to
  other processes on the host, as sandbox-runtime's is.

- **A read-denied directory inside a writable root, without a mount namespace
  (Linux).** Its files are unreadable, but when the read carve is on it can be
  listed: Landlock's right to read a directory comes down from the root above it,
  and there is no rule that grants a directory minus one entry. With a mount
  namespace it is hidden (since 0.1.0-alpha.22), unless something inside it is
  read-allowed back or is a writable root: then it stays a Landlock deny, and the
  names in it can be listed (not read). macOS denies the listing.

- **A read-deny on a path that does not exist yet (Linux).** The same inode limit:
  the nearest existing ancestor is withheld from the read grant instead. Its
  entries at launch stay readable and it can still be listed, but a file that
  appears in it later cannot be read, nor can a new entry in it. When that
  ancestor lies inside a writable root nothing is withheld (the agent could not
  read back what it writes there), so a secret created later inside the
  workspace is not covered.

- **Absent *nested* handoff paths on a kernel older than 5.9, in a container that
  refuses `unshare(CLONE_FS)`, or with `--allow-nested-handoff`.** The trust-handoff
  guard needs `SECCOMP_IOCTL_NOTIF_ADDFD`, and its executor threads take their own
  fs context for the agent's umask, which Docker's default seccomp profile refuses
  (run the container with a profile that allows `unshare`, or
  `--security-opt seccomp=unconfined`). On such a host, or with the guard turned off, a
  handoff path **nested below the root that does not exist yet** (a new
  `sub/.gitmodules`, or `.claude/skills/` when only `.claude/` exists) can still
  be created: there is nothing to bind read-only or carve. Existing nested
  handoff paths and all top-level ones are protected. `explain` says whether the
  guard is on. What the guard does not see: a unix socket bound at a handoff name
  (a socket cannot hold a config), and `openat2`, which it answers ENOSYS so
  callers fall back to `openat`. A file it creates is owned by the supervisor's
  user, the same as the agent's unless the agent changed its fsuid. The call is
  made under the run's Landlock ruleset, not a narrower one a process inside the
  run applied to itself: such a process (a sandbox the agent starts, a nested
  `tartaros run`, whose own notifier the kernel refuses while the outer one is
  there) is held to the run's policy for the names it makes, not to its own.

- **Relocating a protected path by moving its ancestor — partly open.** On macOS
  a read-denied secret inside a writable root cannot be relocated out of its deny
  by renaming an ancestor: the deny is pinned and every ancestor up to the root is
  unlink-blocked. On Linux with a mount namespace the directory above a protected
  path is a mount point, so renaming it fails (EBUSY); moving or swapping a whole
  `.git` directory is blocked on both systems that way (see *Moving the whole
  `.git` dir aside* above). Still open and tracked on the roadmap: on **Linux
  without user namespaces**, renaming an ancestor of a read-denied secret or of an
  explicit write-deny inside a writable root can move it out from under its carve,
  and so can moving `.git` aside; and on **macOS**, moving an entire writable root
  into another writable root (`mv root otherRoot/x`), measured on 2026-10-15 (the
  same move is blocked on Linux). Until each is closed with a fix and a scenario,
  these are not claimed.

## Windows

Measured on Windows 10 19045. `tartaros run`, `explain` and `version` dispatch to
the backend (the tier from `TARTAROS_WINDOWS_TIER`); `--log` has no Windows
collectors. The security bench certifies 87 scenarios on Windows, all passing on
both tiers (2026-10-26, 0.1.0-alpha.17).

- **Reads differ by tier.** The `appcontainer` tier is deny-by-default: only
  granted paths are readable, which is stricter than the neutral model and breaks
  the read-model controls (a deny-with-a-reopened-branch, a single-file read-deny).
  The `sandbox-user` tier follows the neutral model (read everything except
  `--read-deny`), matching Linux/macOS, at the cost of a one-time admin setup.
  Pick the tier that matches what you need.
- **Egress on the `sandbox-user` tier.** All egress for the sandbox user —
  external *and* loopback — is blocked by a per-SID WFP filter the setup installs
  (`tartaros-wfp`), since the Windows firewall exempts loopback and cannot. The
  backend verifies that filter is present before each run and refuses (fail-closed)
  if it is not; it no longer assumes it. The `appcontainer` tier has no network
  capability at all, so its egress and loopback are closed by construction.
- **Domain-scoped egress on the `sandbox-user` tier.** `--allow-domain` is
  supported: the one-time setup (`install -BrokerPort <port>`) carves a WFP permit
  for `127.0.0.1:<port>` and blocks everything else; at run time tartaros starts
  the egress broker on that fixed port and points the agent's `HTTPS_PROXY` at it,
  so the agent reaches only the allowlisted hosts and cannot connect anywhere
  directly (measured: an allowed host's CONNECT returns 200, a non-allowed host
  403, and a direct external socket is blocked by WFP). Without a configured
  broker port, or on the `appcontainer` tier, `--allow-domain` is refused
  fail-closed. Like the other backends this is a blind CONNECT tunnel (TLS
  end-to-end, no SNI/cert inspection). A fixed port is required because a WFP
  permit needs admin and is installed once at setup, not per run.
- **Masked credentials (`--settings`) on the `sandbox-user` tier.** The swap runs
  in the egress broker on the setup's broker port, as on the other backends, and
  the agent is another user, who cannot read tartaros's environment (measured: the
  agent holds the sentinel, no variable of its holds the value, the credential's
  host receives the real one). On the `appcontainer` tier they are refused
  (exit 125): it has no broker channel.
- **No Schannel inside the `sandbox-user` tier.** Windows refuses SSPI credentials
  to a restricted token, so a client on the system TLS stack fails every HTTPS
  connection with `SEC_E_NO_CREDENTIALS` under the `WRITE_RESTRICTED` runner below:
  `curl.exe`, PowerShell's `Invoke-WebRequest`, .NET. Clients with their own TLS
  stack work (OpenSSL or rustls: Node, Python, Git for Windows by default; measured
  with a rustls client). No restricting SID we tried changes it (`RESTRICTED`,
  `Authenticated Users`, `LOCAL`, `INTERACTIVE`, `SYSTEM`). The two ways out were
  measured, over the 16,000 folders two levels under `ProgramData`, `Windows` and
  `Users\Public`: a token with deny-only groups instead of restricting SIDs lets
  Schannel work, and leaves 23 folders writable outside the roots (the restricted
  token leaves one, writable by Everyone), among them installer and updater
  folders (`OneDrive\setup`, `TP-Link\NSISSetup`, `Oracle\Java`) that a
  privileged process later runs from; a low-integrity token keeps writes closed
  and lets Schannel work, but BusyBox fails to start and batch files do not run.
  So the restricted token stays, and a role that needs HTTPS uses a client with
  its own TLS stack.
- **`WRITE_RESTRICTED` runner (sandbox-user).** The command runs under a
  write-restricted token whose restricting SIDs are the user and `Everyone`;
  `Everyone` is required or the loader cannot start a process. A path writable by
  `Everyone` therefore stays writable (one writable only by `Users` or
  `Authenticated Users` does not). Whether a restricted child can inject into its
  own (unrestricted) runner process in the shared job is not yet proven closed.
- **Absent handoff names in an arbitrary subdirectory.** Absent handoff names are
  held for the run with placeholder directories in a writable root, a repo root, a
  repo's `.git/hooks`, and a nested name whose first component exists. A brand-new
  name in an arbitrary subdirectory (e.g. `sub/.gitattributes`) is not held.
- **Concurrent runs on the same writable root.** One run per invocation is the
  model. Two live runs over the same root can race their DACL save/restore; the
  ACL journal recovers only after a run has ended, not between two live ones.
- **No local-port scoping.** Only the broker's port is reachable on the
  `sandbox-user` tier; a `--port` grant is refused. Full network (`--net`) is
  refused on both tiers.

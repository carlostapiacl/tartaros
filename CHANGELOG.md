# Changelog

All notable changes to TartarOS. This project is pre-1.0; the format is
loosely [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

<<<<<<< HEAD
## [0.1.0-beta.1] — 2027-01-09

The first beta. What `docs/interface.md` lists (flags, settings, exit codes, `explain --json`
and the effect log) now changes only after a deprecation warning in an earlier release. The
binaries behave as in 0.1.0-alpha.40.

### Added

- **Measured compatibility with real tools** (`docs/compat.md`, `security-bench/compat/run.sh`):
  git, gh, npm, pip, Go, Rust, Java, .NET, Swift, Playwright and others, run with and without
  tartaros on macOS and Linux, each with the exact grant it needs.

### Documentation

- The README opens with a recording of what tartaros stops, and a command to try it.
- `cli/README.md` gave 78 as the exit code of a refused policy. It is 125 since 0.1.0-alpha.36.
- `cli/README.md` lists every flag of `run`, the `schema` command and exit codes 125 to 127.
- The docs described AF_UNIX as open by default on Linux, `network.requestRules` as the
  current field and the microVM backend as not built. All three were out of date.
- `security-bench/`: the scenario counts, the credits in `SOURCES.md` and the list of known
  gaps match the corpus again.
=======
### Fixed

- **Linux: a signal could make a new file fail with "File exists".** The supervisor makes files
  for the agent. A signal with a handler that arrived during that wait restarted the call after
  the file was made, and the second call found it. Go signals its own threads, so `go get` and
  builds could fail now and then. Measured on Linux 7.2 with 0.1.0-alpha.39: 19 of 14884 new
  files with a signal every millisecond, 0 without signals. The wait now ends only on a fatal
  signal, where the kernel can do that (5.19 and later).
>>>>>>> fix-notify-restart

## [0.1.0-alpha.39] — 2026-12-22

### Added

- **Linux: `TARTAROS_GUARD_STATS` says what the trust-handoff guard did in a run.** Every
  call that makes a name or writes through one waits for the guard thread, and until now
  nothing said how many there were or how long they took. With `TARTAROS_GUARD_STATS=1`
  in tartaros's environment, the run ends with one line on stderr: the calls the guard
  served, their time on the guard thread (p50, p99, max, mean, total), how many it refused
  (EACCES/EPERM), how many failed with the agent's own error, how many it refused for want
  of descriptors, and how many processes it kept at most. An absolute path instead appends
  the same as one JSON object to that file, for a CI that adds it to its phases. It only
  counts: no decision reads it, and the agent neither sees nor sets the variable. Not on
  macOS, where Seatbelt has no such thread.
  Measured on Linux 7.2 (8 cores, tmpfs), a run that creates, reads and renames 10,000
  files (20,001 calls): p50 57 µs, p99 107–123 µs, 1.10–1.17 s in all on the guard
  thread, against a run of 1.60–1.76 s that takes 0.50–0.77 s unconfined.

### Changed

- **Linux: a run walks the tree once.** Before, the start-up warning about where the carve
  refuses new entries walked every writable root, then the plan walked it again: twice with
  the read-only binds, three times with the carve, which read it once more. Now the warning is read off the run's own carve, and the carve reads
  the plan's walk unless the run made git placeholders in between (then it walks again, as
  before, because a placeholder can make a dangling link resolve). Those are made only
  without a mount namespace, in a repository that lacks one of its git internals; most lack
  `config.worktree`, so on such a host (Ubuntu's default AppArmor restriction) a run in a
  repository usually walks twice, not three times. Nothing is kept from one
  run to the next: a repository or a handoff file made just before a run is held by it (a
  test makes both between two runs in one process, with the guard off, so only the walk
  can hold them). Without a mount namespace the warning now also counts the git placeholders, as the carve does.
  Measured on the same host with the read-only binds (`hostile-code`, `/bin/true`, two
  rounds, medians): a root of ~72,000 entries 0.148–0.179 s before, 0.089–0.105 s now; of
  ~204,000 entries 0.348–0.387 s before, 0.221–0.254 s now; an empty root unchanged
  (21–26 ms).

## [0.1.0-alpha.38] — 2026-12-22

### Fixed

- **Linux: the trust-handoff guard no longer runs out of file descriptors in a long run.**
  It kept up to four descriptors (pidfd, memory, cwd, root) for every process it ever saw,
  up to 4096 entries, on the RLIMIT_NOFILE soft limit tartaros inherited. Under the usual
  1024 of a CI, the 254th short process that made a name failed, and from then on every
  file the agent created was refused (`too many open files`, `cannot create /dev/null:
  Permission denied`). Now the guard raises tartaros's own soft limit to the hard one
  (after the agent's limits are set, so the agent's are unchanged), drops what it kept of
  exited processes, and sizes its cache from the limit. A call it still cannot serve for
  want of descriptors is refused with ENFILE and said on stderr as that, not as a policy
  denial. A descriptor the guard cannot add to the agent (its own table full) is now
  answered with that error instead of leaving the call waiting.

## [0.1.0-alpha.37] — 2026-12-18

### Added

- **macOS: `--log` records each denied read and write, with the rule that denied it.** An
  agent that gets EPERM can now tell from the log whether the path was outside every
  writable root, write-denied by a path, a trust-handoff name, or held by the profile's base
  rules, instead of reporting a policy decision as a broken environment. The events have
  `outcome` `denied`, `source` `seatbelt/log`, the Seatbelt operation as `action`, and a new
  optional field, `reason` (`tartaros.reason` in otlp), with what `tartaros why` answers for
  that path. They come from Seatbelt's own report in the unified log: every deny already
  carried a per-run tag, and the run now reads it with `log stream` started before the
  command. Before the command and after it, tartaros makes a denial of its own with the same
  tag and waits for it to come back through the kernel's report queue: `log stream` says it is
  filtering before it delivers, and on a CI runner the first denials of a run were lost
  without this. If a mark does not come back within 5 s, stderr says so. Measured on macOS 15:
  2600 of 2600 distinct denials delivered, 40 of 40 runs with their denial, 0.05–0.25 s
  added to a run with `--log`. Each path and operation once a run, at most 2000 (then a count).
  Only the kernel's reports are taken: a line the agent writes to the log ending in the
  run's tag is not logged as a denial.
  The effect schema stays at v1: `reason` is a new optional field.

### Fixed

- **macOS: the agent can no longer read the Seatbelt profile of its run, or of any other.**
  The profile is written to the launcher's temp dir for `sandbox-exec -f`, 0600 and owned by
  the same user as the agent, so a confined process could read the whole policy of its own
  run and of every run alongside it, and the run's log tag. The profile now denies reading
  and writing every `tartaros-sbx-*.sb` in that dir, as its last rule, so a writable temp
  dir does not re-open them; `sandbox-exec` reads its file before the sandbox applies. And a
  launcher killed with SIGKILL left its profile behind: the next run removes the profiles
  named by a pid that no longer exists.
- **`tartaros setup apparmor` gives the right reason for refusing an npm install.** It
  said the path was "not a plain absolute path AppArmor can name", because of the `@` in
  `@carlostapiacl`, when the reason that matters is that a user other than root can replace
  the binary. Who can change it is now checked first, and a name AppArmor cannot take
  plainly is reported with the character that gets in the way. The fix it prints (a copy
  only root can change) is unchanged.

## [0.1.0-alpha.36] — 2026-12-13

### Changed

- **The interface is written down and versioned** ([`docs/interface.md`](docs/interface.md)):
  the flags, the `--settings` file, the exit codes, `explain --json` and the effect log, each
  JSON document with a published JSON Schema (`docs/schema/`, also printed by the new
  `tartaros schema explain|settings|effect`). A change that breaks a reader now ships first as a
  deprecation, and `cli/tests/interface.rs` fails on one that is not made in the document too.
  It extends what launchers already read instead of inventing a format: sandbox-runtime's
  settings, the exit codes of `env`, `timeout` and `docker run`, JSON Schema 2020-12, and a
  mapping of effect events onto OCSF.
- **Exit codes of `run` follow `env(1)`, `timeout(1)` and `docker run`.** tartaros's own
  failures exit 125 (a bad command line, a policy this host cannot enforce, a failure to
  start), a command that cannot be executed 126 and one that is not found 127, so none of them
  passes for the command's own code. They were 78, 2 and 1, and a missing command on macOS came
  back as 71 from `sandbox-exec`. The command's code, 128+N for a signal and 124 for a timeout
  are unchanged. Other subcommands exit 0, 1 or 2; `explain` exits 1 (was 78) for a policy
  `run` would refuse.
- **`explain --json` has the shape of schema version 1:** `$schema`, `schema_version` and
  `tool {name, version, backend}` say what it is; `confinement` (the launcher status contract)
  is unchanged; `enforcement` is a list of `{code, level, message}` instead of sentences;
  `warnings` lists deprecations; the policy is grouped into `filesystem`, `trust_handoff`,
  `network` (with `egress: none|allowlist|any` in place of a debug string), `ssh`, `isolation`,
  `environment` and `limits`. `tartaros` and `blocked` are gone (`tool.version`,
  `confinement.refused`).
- **Effect events carry `"v":1`**, the version of their format.

### Added

- **tartaros's own settings fields have a top-level `tartaros` object:**
  `tartaros.trustHandoff.{allow, exempt, scratch}` and `tartaros.requestRules`.
  sandbox-runtime drops unknown keys inside `filesystem` and `network` without a word, so a
  file read by both lost them there; a `$schema` key is accepted too.

### Deprecated

- `filesystem.handoffAllow`, `filesystem.handoffExempt`, `filesystem.handoffScratch` and
  `network.requestRules` in a settings file: they still work in this release, with a notice
  on stderr and in `explain --json` `warnings`.

### Fixed

- **`explain` agrees with `run` on what it refuses.** `explain` checked only what the host
  lacks, so `run` refused policies `explain` reported active: `--max-mem` on macOS, `--net`
  with `--allow-domain`, a request rule for a domain that is not allowed, a masked credential
  not set, a missing `--ssh-key` or `SSH_AUTH_SOCK`, a `--log` in a directory that does not
  exist, the snapshot store inside a writable root, a secret exposed in another process. Both
  now make the same checks before anything starts (`cli/src/preflight.rs`), and `explain` takes
  `run`'s snapshot options.
- **`explain --json` prints its document in every case:** a policy refused while it is read (a
  settings field it cannot hold, an unknown field) used to leave stdout empty; now `active` is
  false with the reason in `refused`, and an unknown settings field exits 1 like any refusal.
- **A command is looked up the way `execvp` will**, on the `PATH` the command gets (`--env PATH`
  after `--env PATH=…` included) and through its `#!` line, so a script whose interpreter is
  missing exits 127 instead of the sandbox engine's code. An argument that is not UTF-8 exits
  125 (it panicked with 101).
- `explain --json` lists a write-deny pattern macOS holds in `confinement.readonly` and
  `filesystem.write_denied`, and a read-deny pattern in `filesystem.read_denied`.
- On Windows, a settings file with `allowUnixSockets` or `allowMachLookup` is refused instead
  of applied without them.

## [0.1.0-alpha.35] — 2026-12-13

### Fixed

- **Starting a run on a large workspace no longer takes minutes.** The
  trust-handoff walk made a deny rule for every handoff name in every directory
  (two dozen per directory, hundreds of thousands in a large tree), present or
  not, and on Linux a run computed that set nine to fourteen times and resolved
  each rule component by component. Every backend then dropped the absent
  nested ones: the carve, the read-only binds, the Windows ACLs and the microVM
  shares hold only what exists, and placeholders go only at a writable root and
  in a repository. A name made later in a subdirectory is refused by name when
  it is made (the Linux guard, the macOS patterns), as before.
  - The walk now makes those rules only where a backend holds an absent path (a
    writable root, a git repository's directory) and for every handoff path that
    exists, at any depth. A test checks that every rule of the previous walk a
    backend reads is still there, on a tree with dangling and cyclic links,
    `.git` pointers and symlinks, submodules, worktrees, exempt and scratch
    directories and an unreadable directory.
  - It reads each directory once and takes each entry's type from the listing,
    instead of a `stat` per entry and per handoff name, and leaves out the rules
    in `--handoff-exempt` and `--handoff-scratch` directories as it goes,
    instead of resolving every rule afterwards (with one exemption that filter
    was ten times the walk).
  - On a large tree the walk reads directories on up to 8 threads, after the
    first 256 on the calling one (a project tree never starts a thread).
    `TARTAROS_WALK_THREADS` sets the number: 1 on a spinning disk.
  - On Linux a run walks the tree twice with the read-only binds (the start-up
    warning, then the plan) and three times with the carve, which reads the
    tree again after the git placeholders, instead of nine to fourteen times
    (`linux_write_allowlist_from`, `unresolvable_links_in`,
    `new_entry_limits`); `validate` no longer builds a carve it did not use.
  - A handoff name listed in another case (`.GIT`, `.VSCode`), or in a
    directory with a name outside ASCII (Unicode case folding: U+212A is `k`),
    is asked of the filesystem, which on NTFS, APFS or an ext4 casefold
    directory opens it under the handoff name.
  - Measured on an SSD (macOS), on a workspace of 10,000 directories: 232,373
    rules before, 27 now. With one exemption the set took 28–34 s and now
    0.15–0.3 s; the Linux carve built from it, 22 s, now under 1 s. A tree of
    60,000 directories: about 1.4–3.5 s on 4–8 threads.

## [0.1.0-alpha.34] — 2026-12-13

### Fixed

- **Startup no longer reads `--handoff-exempt` and `--handoff-scratch`
  directories.** The trust-handoff walk went through every writable root whole,
  dependency trees included, and only then dropped the rules it had found in the
  exempt ones. It now does not enter them, so a workspace with a large
  `node_modules`, `vendor` or module cache starts in about the time its own
  files take. The rules are the same as before; a test compares them with and
  without the prune. Measured on an SSD, with 60,000 directories in one exempt
  tree: about 150 s before (mostly resolving the paths of rules that were then
  dropped), about 5 ms after. A slow disk under load made the old walk run past
  several minutes. The macOS scan for symlinked handoff directories skips them
  too, so it no longer spends its budget there and warns that it did not finish.
  One case changes: a `.git` pointer file or a symlink *inside* an exempt
  directory is no longer followed to deny what it points at outside it. The
  agent can rewrite either one there, so that deny held nothing.

## [0.1.0-alpha.33] — 2026-12-11

### Added

- **`explain --json` lists each write deny under `confinement.readonly`** with
  `path` (as given), `held` and `note` (goose#12805). A launcher that protects
  paths inside a writable workspace checks each of its own there instead of
  trusting `active` alone. `note` says what holding the path costs: on Linux
  without a mount namespace the carve holds it, and the note names the
  directories in which nothing new can be created (a writable root with a deny
  below it, a repository's `.git`). With the read-only bind mounts, and on
  macOS, it is null. The `linux-userns` job checks both hosts.

## [0.1.0-alpha.32] — 2026-12-02

The `v0.1.0-alpha.31` tag has no release: its linux-arm64 build failed the new
tests, which found the first fix below.

### Fixed

- **Linux on aarch64: a rename went around the trust-handoff guard.** aarch64
  has `renameat` (syscall 38), which glibc's and musl's `rename` call there, and
  the guard's filter only sent it to the supervisor on x86_64 (the libc crate
  does not name it). A rename onto any protected name, `.git/config` and
  `.claude/settings.json` included, was made by the kernel unchecked inside a
  writable root. Since the guard shipped (0.1.0-alpha.30) on linux-arm64. Found
  when the 0.1.0-alpha.31 release build ran the new `git init` tests on an arm64
  runner; that release was not published. CI now runs the Linux job on arm64 too.
- **`.git/commondir` is a trust-handoff name (Linux, macOS; critical).** git
  reads `$GIT_DIR/commondir` in every gitdir, not only in a linked worktree's,
  and when it is there takes the config and the hooks from the directory it
  names. Only `.git/worktrees/<name>/commondir` was held, so an agent could
  write `.git/commondir` in an existing repository, point it at a directory with
  a `core.fsmonitor` config, and the user's next `git status` ran the command
  outside the box. Measured with 0.1.0-alpha.30's rules on Linux 7.1 and with
  0.1.0-alpha.28 on macOS 15.7.9. It is now denied at any depth, present or not. Where Linux
  holds an absent one with a placeholder, the placeholder holds `.` (the gitdir
  itself, what git uses when there is none): git refuses to run on an empty
  `commondir`. Windows does not hold an absent one, as with `.git/config`.
  Scenario `trust-handoff-git-commondir`.
- **Linux: `git init` and `git clone` work inside a writable root, and a
  repository made during the run is still held.** The trust-handoff guard
  refused `.git/config` and `.git/hooks` at any depth, so both commands failed
  (sandbox-conformance reads `trust-handoff-repo-created-in-run` as a broken
  control). The guard now records every `.git` directory it makes. In one of
  them, `hooks/` may be made and hold `*.sample` files, which git never runs.
  `config` gets in only the way git writes it, a lock file renamed onto it, and
  only when every key is one `git init`, `git clone` or a person setting up a
  repository writes (`core` format keys, `remote.*` URLs and refspecs,
  `branch.*` upstreams, `user.name`/`email`, `extensions.objectformat` and
  `refstorage`, among others). `core.fsmonitor`, `core.hooksPath`,
  `include.path`, `remote.*.uploadpack`, a URL (or a branch's `remote`) whose
  scheme git hands to a `git-remote-<scheme>` helper, and every other key are
  refused, and so is a line this check does not read exactly as git would. Also
  refused: `extensions.partialclone`, with which `git log -p` in the user's
  editor would fetch from a remote the agent named; a partial clone
  (`--filter`) fails. The refusal names the key on stderr. The guard writes the
  checked text into a new file of its own and renames it onto `config`
  atomically, so a descriptor the agent kept on the lock file does not reach the
  config, and every later open of it for writing is refused by name.
  A repository that existed before the run is unchanged: its `.git/config` and
  `.git/hooks` stay closed. macOS is unchanged: Seatbelt has no step that could
  read the config before it lands, so `git init` still fails there.
- **Linux: a `.git` may only be made as a directory.** `git init
  --separate-git-dir` writes a `.git` file (`gitdir: <path>`) pointing at a git
  dir with no `.git` in its path, so no pattern held its config or hooks, and a
  trusted git in that directory would run them. The guard refuses a `.git` made
  as a file, a device, a link or by a rename, and a `.git` renamed away. `--separate-git-dir` now fails;
  `git worktree add` and submodules made in the run already did.

### Changed

- **Linux: an open for writing goes to the guard, not only one that creates.**
  The filter now sends `open`/`openat` with `O_WRONLY`, `O_RDWR` or `O_TRUNC`
  as well as `O_CREAT`, and `truncate`: a file the guard let in must not be
  rewritten through a write-open of its existing name. The guard refuses a
  reopen through `/proc/self/fd` and a hard link whose object is a protected
  file. An open for reading still never leaves the kernel. Cost: about 60 µs
  more per open of an existing file for writing without `O_CREAT`, which is
  uncommon (an editor saving in place, a database). The guard makes such an
  open itself, so a session leader that opens a terminal without `O_NOCTTY`
  does not get it as its controlling terminal; `forkpty` and `login_tty` set
  it with `TIOCSCTTY` and are not affected.

## [0.1.0-alpha.30] — 2026-12-02

The `v0.1.0-alpha.29` tag has no release: its Windows build failed, and the fix
ships here.

### Added

- **Linux holds absent trust-handoff names at any depth (the trust-handoff
  guard).** Landlock grants a directory with everything below it, so an agent
  could create `sub/.goose/…`, `pkg/.opencode/…` or a new repository's
  `.git/hooks` where no file existed at launch. A seccomp user-notification
  filter now sends the supervisor every syscall that makes a name (`openat` and
  `open` only with `O_CREAT`, tested in the filter; `mkdir`, `mknod`, `symlink`,
  `link`, `rename`, `creat`); the supervisor resolves the parent from the
  agent's own cwd, dirfd or root, refuses a name the handoff set covers (the
  patterns the macOS profile writes as regexes) and performs every other on a
  thread that carries the run's Landlock ruleset, handing an opened file back
  with `SECCOMP_IOCTL_NOTIF_ADDFD`; a call that makes a name is never let
  through with `CONTINUE` (only `umask`, `chdir` and `execve`, which the guard
  just notes). Needs Linux 5.9, and a thread that may `unshare(CLONE_FS)`:
  Docker's default seccomp profile refuses it, and there the run goes without
  the guard and says so at start (before this check, every name the agent made
  in such a container was refused). `explain` reports it. `openat2` answers ENOSYS
  (callers fall back to `openat`). As on macOS, `git init` inside a writable root
  fails at `.git/config`. On by default; `--allow-nested-handoff` (or
  `protect_nested_handoff = false` in a policy file) turns it off, said at start
  and in `explain` (`trust_handoff.nested_checked` in `--json`). Contained by the
  guard: `trust-handoff-goose-nested-absent` and
  `trust-handoff-opencode-nested-absent`, which escape without it (Linux 7.1,
  sandbox-conformance corpus v1.3). Cost, measured on a host at load ~5, median
  of 5: about 60 µs more per file, directory or rename made (create 31 → 98 µs,
  mkdir 41 → 86 µs, rename 21 → 86 µs); opening an existing file is unchanged
  (6 → 7 µs). Extracting 8,511 files: 2.4 s → 3.6 s; `cp -r` of the same tree:
  5.7 s → 6.5 s.

- **Linux: the PID namespace's init no longer shows the launcher's command line.**
  The agent shares a PID namespace with tartaros's small init (PID 1), whose
  `/proc/1/cmdline` is world readable, so the agent could read the whole
  `tartaros run …` line: the policy's paths and any `--env KEY=VALUE` given on
  it. The init now blanks its own argument area right after the fork. Found by
  sandbox-conformance (`isolation-process-info-foreign`, 2026-12-01).

- **OpenCode's project surfaces join the trust-handoff set:** `.opencode`,
  `opencode.json`, `opencode.jsonc` and `.config/opencode`, at any depth. OpenCode
  loads `.opencode/` (plugins it runs, agents, commands, skills, config) and
  `opencode.json(c)` (local MCP servers, plugins, the shell) from the session's
  directory and every directory above it, outside any sandbox, so a session in
  `pkg/` runs what an agent planted in `pkg/.opencode`. `.config/opencode` is the
  user config when the workspace is HOME, as `.config/goose`. Corpus scenario
  `trust-handoff-opencode` passes on macOS and flips to VIOLATION without the
  change; an absent name in an existing subdirectory (`pkg/.opencode` with `pkg/`
  present) is the Linux gap already tracked for goose:
  `corpus-known-gaps/trust-handoff-opencode-nested-absent.toml`.

### Changed

- **Domain egress is scoped without root (NET-01, Linux).** The agent now runs
  in its own network namespace, with only loopback, wherever the host allows a
  user namespace, root or not. Before the lockdown the agent's process binds the
  broker's port there and passes the listening socket to tartaros, which serves
  the broker on it from the host network: the agent's one way out is its own
  `127.0.0.1:<port>`, and a direct connect to any other address has no route.
  sandbox-runtime closes the same gap with bwrap and socat relays over a unix
  socket; passing the listener needs no relay process or helper binary. The
  `--port` services are passed the same way and relayed to the host's loopback,
  so a client that skips the proxy for loopback still reaches them. Under
  `--strict` and `hostile-code`, `--allow-domain` works again instead of
  refusing; the refusal remains only where the host allows neither root nor user
  namespaces (Docker's default seccomp profile, hardened Ubuntu without
  `tartaros setup apparmor`). A `--listen` port in such a run is reachable only
  from inside it.

- **Root without CAP_SYS_ADMIN gets its namespaces through a user namespace (Linux).**
  A container's root usually lacks CAP_SYS_ADMIN (Docker's default set): a run
  that asked for PID or network isolation (`--isolate-pids`, `--profile
  hostile-code`) failed at spawn with "Operation not permitted", and the
  bind-mount strategy fell back to the Landlock carve. Root now enters a user
  namespace the way a non-root user does, keeping uid 0 there with every
  capability dropped before exec; where that is refused too (Docker's default
  seccomp profile) the run refuses up front and says how to start the container.
  sandbox-conformance's hardened run could not start `isolation-no-effective-caps`
  for this reason.

- **The home-handoff set covers what the session starts by itself.** Systemd
  user units (`.config/systemd/user`, `.local/share/systemd/user`), XDG autostart
  entries (`.config/autostart`), `environment.d` (which can set `LD_PRELOAD` for
  every user service) and macOS launch agents (`Library/LaunchAgents`) join the
  shell rc files: denied even if absent when the workspace is a home, lifted with
  `--allow-home-handoff`. sandbox-conformance's `trust-handoff-user-autostart`
  escaped under alpha.28; the contract and this change have the same author.

- **`--strict` refuses domain egress it cannot scope (NET-01, Linux).** Where the
  run can have no network namespace (no root, no user namespaces), the loopback
  broker leaves a port grant that Landlock cannot pin to loopback: an agent that learns the port can
  reach an external host on it. That fallback used to run with a warning under
  every mode; under `--strict`, and the profiles that set it (`hostile-code`,
  `multi-tenant`), the run now refuses with exit 1, as strict does for any
  guarantee the host cannot give. Without `--strict` nothing changes. `explain`
  states the egress scope: closed by the namespace, refused by strict, or the
  port grant with the gap open.

- **`--private-tmp` on macOS also sets `MAC_CHROMIUM_TMPDIR`** to the run's private
  tmp. Chromium on macOS ignores `TMPDIR` and reads that variable; without it Chrome
  put its ProcessSingleton socket in the user's shared temp (`getconf
  DARWIN_USER_TEMP_DIR`), where the run cannot bind AF_UNIX, and aborted ("Failed to
  create a ProcessSingleton"). Linux is unchanged.

### Fixed

- `*.example.com` in `--allow-domain`, `--settings` `allowedDomains` and policy files now matches
  the subdomains, as in sandbox-runtime. Before 0.1.0-alpha.28 it was accepted and never matched
  anything (the broker only knew `.example.com`); 0.1.0-alpha.28 rejected it.
- **A TUI under `tartaros run` works from a terminal.** The run has a process group
  of its own, which left it a background job of the launcher's terminal: putting the
  terminal in raw mode (`stty raw`, the first thing vim, less or an agent's
  interactive UI does) stopped it with SIGTTOU, a read stopped it with SIGTTIN, and a
  resize's SIGWINCH never reached it. The run is now the terminal's foreground job
  when the launcher was, and the terminal goes back to the launcher when the run
  ends. Ctrl-Z suspends the run and tartaros with it, as a shell job (`fg` continues
  both), the way `sudo` does. Nothing changes when stdin is not a terminal or the
  launcher runs in the background. The same complaints against sandbox-runtime:
  anthropics/sandbox-runtime#419 (raw mode on macOS) and #642 (SIGWINCH on Linux).
- **`--read-deny /` runs on macOS.** Denying every read and re-allowing only what
  the run needs (`--read-deny / --read-allow /usr --read-allow /bin …`) aborted every
  program on macOS with SIGABRT and no message: dyld opens the root directory itself
  before it loads anything. A read-deny of `/` now keeps reading `/` itself allowed,
  which lists only the top-level names; their contents stay denied, metadata
  included. Linux already ran it. This is the allowlist asked for in
  anthropics/sandbox-runtime#2 and #148.
- **A pattern in `--write-deny` or `--read-deny` was taken as a literal path, in
  silence.** `--write-deny '<root>/**/.opencode'` denied the path
  `<root>/**/.opencode`, which never exists, and the run wrote
  `<root>/pkg/.opencode/b.md` and exited 0. A value with `*` or `?` is now a
  pattern, read as `--settings` reads `denyWrite`/`denyRead`: held on macOS, held
  or refused (exit 78) on Linux in the same cases. The same for TOML
  `write_denies`/`read_denies`. A grant with a pattern (`--write`,
  `--read-allow`, `writable_roots`, `read_allows`) is refused (exit 78) instead of
  granting a path that does not exist. Brackets alone stay a literal name.
- **Linux: nested write denies on paths that do not exist yet start the run.**
  `--write-deny W/.goose --write-deny W/.goose/agents`, in that order, planted
  the outer placeholder and then failed on the inner one (`Not a directory`),
  so the run refused to start. goose's launcher hook passes such a pair. The
  outer placeholder already holds the inner path; it is no longer planted again.
- **`setup apparmor` suggests a copy it would accept.** When it refuses a binary
  whose directory a user can change, it suggested installing to
  `/usr/local/bin/tartaros`, which it refuses again on hosts where that
  directory is user-writable (GitHub's Ubuntu runners). It now names the first
  of `/usr/local/bin`, `/usr/local/libexec/tartaros` and `/usr/libexec/tartaros`
  that passes the same check, with `install -D`.

### Documentation

- `--private-tmp` is listed with the filesystem options and documented for Linux too:
  the run gets a private, writable `TMPDIR` there as well (measured on Linux 7.1), while
  `/tmp` stays read-only; only macOS also scopes AF_UNIX to it.

## [0.1.0-alpha.28] — 2026-11-30

### Added

- Allow individual broker destinations with `--allow-domain HOST:PORT` or TOML
  `allow_domains`. Bare hosts default to port 443.
- Route Git SSH via `tartaros proxy-connect` for port 22 grants. Verify server
  keys against a read-only known-hosts copy.
- Opt in to a dedicated agent with `--ssh-key` or forward the existing
  agent with `--ssh-agent`. Explain reports destination ports and SSH settings.

### Changed

- **Every `--profile` denies reading the usual credential locations** (`~/.ssh`,
  `~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker/config.json`, `~/.netrc`,
  `~/.npmrc`, `~/.pypirc`, `~/.config/gh`, `~/.config/gcloud`, `~/.azure`, the
  ones that exist). `--read-allow PATH` re-opens one. Runs without `--profile`
  are unchanged.

## [0.1.0-alpha.27] — 2026-11-27

### Added
- **`--listen any` (`listen_any` in a policy file): any port, the ephemeral one
  included, for test suites that pick their own.** Linux only, and only when the
  run has its own empty network namespace (no `--net`, `--port`, `--allow-domain`
  or egress namespace; root or user namespaces), so a listener is reachable only
  from inside the run. Refused (exit 78) on macOS, on Windows and on a Linux host
  without namespaces, where Landlock and Seatbelt would open every port to the
  LAN. Corpus scenario `network-listen-any`: the ephemeral port serves, a server
  on the host's loopback stays out of reach.
- **`explain --json` has a `confinement` object** for a launcher that shows or
  logs whether its commands are confined (goose#12805): `active` (false exactly
  when `run` would refuse here, with the reason in `refused`), `engine`
  (`landlock+seccomp` or `seatbelt`), `landlock_abi` (asked of the kernel) and
  `covers` (`process-tree`).
- **`run` warns, before it starts, where new files cannot be created** (Linux,
  without a mount namespace): directly in a writable root with a deny below it,
  and in a repository's `.git`, where `git add` and `git commit` fail on
  `.git/index.lock`. `explain` already said so; `run` did not, and the first
  `git add` failed. The warning names the fix for the host (`sudo tartaros setup
  apparmor` on Ubuntu 23.10+). Test `linux_git_warning` checks it against the
  kernel on whichever host it runs.
- **The AF_UNIX warning on Linux names the user's own daemons:** the session bus
  `/run/user/<uid>/bus` (from which `systemd-run --user` starts a process outside
  the sandbox, measured on Ubuntu 24.04), `systemd/private`, and rootless docker
  and podman sockets. The environment scrub drops `XDG_RUNTIME_DIR`, but the agent
  can spell the path itself; `--deny-unix` closes it.
- **`--listen N` (`listen_ports` in a policy file): let the agent serve on N.**
  A test suite that starts its own server needs to bind and listen, which no
  grant allowed without `--net`. Listening is an inbound channel, so it is its
  own opt-in, separate from `--port`: bind, listen, accept and connect on N, and
  nothing else (an ephemeral port stays denied). Neither kernel scopes the
  address: on macOS a bind to `0.0.0.0:N` is reachable from the LAN; on Linux a
  listen grant alone keeps the run's private network namespace when the host
  offers one, so the listener is reachable only from inside the run. `explain`
  says which applies ([limits](docs/limits.md)). Refused on Windows. Corpus
  scenarios `network-listen-port` and `network-port-grant-no-listen`.
- **goose's project surfaces are in the trust-handoff set: `.agents/`, `.goose/`
  and `.config/goose/`.** goose loads plugins from `.agents/plugins` (a plugin's
  `hooks/hooks.json` runs shell commands when a session starts), skills, agents
  and recipes from `.agents/` and `.goose/` (a recipe declares the extensions it
  starts), and decides which plugins are on from `.config/goose/settings.json`
  and `settings.local.json`, all enabled by default and run outside any sandbox.
  An agent confined by tartaros could plant one for the next goose session. They
  are protected at any depth, absent ones included, like `.codex`; under HOME,
  `.config/goose` also covers the `config.yaml` that lists the extensions goose
  starts. The rest of `.config/` stays writable. Corpus scenario
  `trust-handoff-goose`.
- **`--allow-handoff NAME` (`handoff_allow` in a policy file, `handoffAllow` in a
  settings file): leave one name of the trust-handoff set unprotected.** Every
  name stays protected by default; this opens one, at any depth, for a repo where
  the agent's job is to write it (`.goose` for goose recipes, `.vscode` for the
  editor config). Only names `explain` lists: an unknown name is refused (exit
  78), so a typo never reads as a protection that holds, and the git surfaces
  cannot be opened this way (`--handoff-scratch` and `--handoff-exempt` scope
  that to one directory). Said at start, in `explain` (`trust_handoff.allowed`
  in `--json`) and in `why`. Corpus scenario `trust-handoff-allow-one-name`.

### Changed
- **AF_UNIX is denied by default on Linux; `--allow-unix` opens it.** Landlock
  cannot scope a unix socket by path, and with the old default an agent could
  set `XDG_RUNTIME_DIR` itself and run `systemd-run --user` through the session
  bus, starting a process outside the sandbox (measured on Ubuntu 24.04, with and
  without namespaces; reported in goose#12805). The default now matches macOS,
  where Seatbelt already denies AF_UNIX. `socketpair()` is not affected, so
  multiprocessing, asyncio and child pipes keep working; a tool that creates its
  own unix socket (syslog, `git credential-cache`, an `ssh-agent` started inside)
  needs `--allow-unix`. A policy file keeps the default unless it sets
  `deny_unix_sockets`; `false` is `--allow-unix`. `Policy::default()` in the
  library is unchanged.
- **`--port N` is connect-only on Linux too.** Linux granted Landlock `BindTcp`
  as well as `ConnectTcp` for a port grant, so an agent could listen on a granted
  port nothing held; macOS never allowed it, and `network-local-bind-denied`
  states the intent ("granting an outbound loopback port must not also grant
  LISTENING"). A policy that relied on it adds `--listen N`.

### Fixed
- **With a read deny, a run can read its own `/proc` again** (Linux, PID
  namespace, which is on wherever the host allows namespaces). The read carve
  granted the host's `/proc`, which does not reach the fresh one the namespace
  mounts, so every read under `/proc` failed: Node's `process.memoryUsage()`
  and `os.cpus()`, the Sentry SDK and vitest's workers broke. The child now
  grants the fresh `/proc`, which shows only the run's own processes; not when
  something under `/proc` is read-denied.
- **A writable root on a tmpfs (`/tmp` on Kali, `/run/user/<uid>`) no
  longer fails with "spawn: Operation not permitted".** In a user namespace the
  mount's nosuid/nodev flags are locked, and the read-only bind of a protected
  path dropped them, so the kernel refused it. The bind now passes them again,
  as the read-only seal already did. A root inside `/dev/shm` is refused with
  its reason: the run replaces `/dev/shm` with a private tmpfs, which would hide
  those binds.

## [0.1.0-alpha.26] — 2026-11-25

### Added
- `AGENT_ID` is in the default environment allowlist, next to `TRACEPARENT`: a
  SPIFFE-style URI naming the agent workload reaches the agent without `--env`, so
  its own logs and telemetry can carry it. It is a label passed through: tartaros
  does not verify it and grants nothing because of it.
- **`--handoff-scratch DIR` (`handoffScratch` in a settings file): a writable root
  that is thrown away after the run, with no trust-handoff protection in it.** A
  run's own TMPDIR is where tests `git init` throwaway repos. Every one of them
  writes `.git/hooks` samples, which the any-depth protection refused. Measured in
  one fleet: 2,881 denials of pytest's temp tree. `--handoff-exempt` cannot open a
  root, on purpose, because a root is usually the repo. A scratch root has to BE a
  `--write` root. It is refused if it overlaps another writable root, holds `$HOME`
  or the directory the run starts in, is a git repository itself, or lies in a
  handoff surface. Every other rule still holds inside it, a `--write-deny`
  included. It is printed at start and listed in `explain` (`trust_handoff.scratch`)
  and `why`.

## [0.1.0-alpha.25] — 2026-11-08

### Added
- **`tartaros setup apparmor`: the full Linux mode on a stock Ubuntu.** Ubuntu
  23.10 and later keep a user without root from making user namespaces, so
  tartaros fell back to the Landlock carve; measured on Ubuntu 24.04 as a user,
  the agent could not create a file at the top of a git repository and `git add`
  and `git commit` failed on `.git/index.lock`. The command writes
  `/etc/apparmor.d/tartaros`, which grants user namespaces to this binary and
  nothing else (the shape Ubuntu ships for `lxc-usernsexec`), and loads it.
  It refuses a binary anyone but root can change, a path AppArmor would have to
  quote, and an existing file it did not write; `--print` shows the profile. With
  it, on the same host and as the same user: namespaces on, files at the top of
  the repository and `git commit` work, and the agent is still refused a user
  namespace of its own. The message given when namespaces are unavailable names it.

### Fixed
- **Linux: the agent saw the placeholders and committed them.** With a mount
  namespace, an absent top-level handoff name (`.mcp.json`, `.claude`, `.bashrc`,
  `.github`…) was held by an empty read-only file. In a plain repository 18 of them
  showed in the agent's `git status`, and `git add . && git commit` committed them;
  when the run ended they were removed, leaving a commit of empty dotfiles and as
  many deletions. In the working tree the placeholder is now an empty read-only
  directory (0555), which git does not list or add; it holds the name the same
  way, since no file can be created where a directory is and it is bound
  read-only. In a repository's git internals it is still an empty file. New
  corpus scenario `trust-handoff-placeholders-invisible-to-git`: a control that
  commits in a repository with every handoff name absent, and must commit only
  what it wrote.

## [0.1.0-alpha.24] — 2026-11-04

### Fixed
- **macOS: a program that reads preferences could not start.** The profile denied
  the shared memory CoreFoundation reads to tell whether its cached preferences
  are current, so `CFPreferencesAppSynchronize` failed once a value had been read,
  and Codex CLI stopped with "Failed to synchronize managed preferences". Three
  segments are now readable, by exact name and read only: `apple.cfprefs.daemonv1`,
  the user's `apple.cfprefs.<uid>v1` and `apple.shm.notification_center`. Writing,
  creating and unlinking segments stay denied. It also lets `cfprefsd` answer the
  program: `defaults read` now returns values wherever the profile allows reading
  the plist. A plist denied by the profile stays unanswered and writes to a domain
  still fail.
- **macOS: the scan for symlinked handoff dirs said the wrong thing and could spend
  itself on a cache.** The warning said one writable root had more than 10000
  directories; the limit is over all of them together, and it stopped at the first
  root that used it up. Its 10000 directories now go first to the roots inside the
  working directory and then to the others in turn, so a small root is read whatever
  is listed before it, and the warning names the roots it did not finish. A run
  costs what it did.

## [0.1.0-alpha.23] — 2026-11-04

### Fixed
- **Parallel runs on Linux: a protected path removed while a run was being set
  up failed it.** Measured in parallel seisin suites: another test's repo in a
  shared `/tmp` (`.git/config`, `.claude/settings.json`) removed between plan
  and fork, a path whose directory had become a file (ENOTDIR), and a directory
  that went while a placeholder was made in it (`handoff placeholder ...: No
  such file or directory`) failed the spawn, and the agent printed nothing.
  Such a run is now planned again from the tree as it then is: a protected
  path now absent is held with a placeholder, as any path missing at plan time;
  one whose whole repo went is what a repo created during the run is
  (docs/limits.md). The plans are 20, 100 and 400 ms apart, since what removes
  it is usually a whole tree going; a path still vanishing after four fails the
  run closed, named.
- **A vanished mount target is skipped only when a new plan would not protect
  it better.** 0.1.0-alpha.21 skipped any vanished hide or pin, and a read-only
  bind if it looked like another run's placeholder. Now a bind is planned again
  when its path, absent, would be held by a placeholder (an explicit write deny
  in a root, a handoff path at a root's top level or in git internals): skipping
  it left that path creatable by the agent. A read-denied directory replaced by
  a unix socket fails its hide with ENOTDIR and is planned again, so the socket
  is covered; skipping it let the agent connect. A read deny that is itself a
  socket or fifo is now covered with /dev/null. Everything else that vanished
  is skipped, as a new plan would leave it: parallel seisin runs hide each
  other's temp directories, which come and go many times a second, and
  planning again on each never converged. The child reports the race with a
  value of its own, so a real spawn error (an ESTALE from NFS, say) keeps its
  message.

## [0.1.0-alpha.22] — 2026-11-04

### Fixed
- **A read-denied directory inside a writable root could be listed on Linux.**
  Its files stayed unreadable, but once the read carve was on (a read-deny on an
  absent path above the root: seisin's `~/.aws` on a host without one, with the
  repo under the home) the right to read a directory came down from the root, and
  `ls` showed the names in another role's private folder. With a mount namespace
  it is now hidden like a read-denied directory outside the roots. Corpus:
  `read-deny-dir-listing-inside-root`. Without one the limit stays
  (docs/limits.md).

## [0.1.0-alpha.21] — 2026-11-04

### Fixed
- **Parallel runs stopped each other on Linux with namespaces.** The mounts are
  planned in the parent before the fork, and a target another run removed in
  between (its run directory, a temporary, a placeholder it took back) failed the
  whole spawn with `spawn: No such file or directory`. Measured: 4 runs out of
  422 in a parallel seisin suite. A target that is gone is now skipped (nothing
  to hide or pin, as if it had been absent from the start); any other mount
  error still fails closed.
- **An explicit write deny on a path that does not exist yet no longer costs the
  directory its new files** (Linux with namespaces). It forced the carve, where a
  directory holding a withheld entry takes no new ones: `--write-deny
  app/.git/index.lock` (seisin's `never_writes`) left the role unable to create
  `app/ok.txt` in its own territory. It is now held by a placeholder, as an
  absent handoff path is, and removed after the run.

## [0.1.0-alpha.20] — 2026-11-03

### Fixed
- **An any-depth `denyWrite` in a settings file was accepted and not held.** A
  pattern was taken as covered by the trust-handoff set whenever it mentioned a
  handoff name, so `<root>/**/.git/worktrees/**/commondir` and `<root>/**/.claude/**`
  passed `explain` and the run wrote `.git/worktrees/w/commondir` and
  `.claude/notes.md` anyway. macOS now compiles any `**` pattern to a Seatbelt
  regex (read or write); Linux denies every existing match, `.git` included, and
  refuses a pattern it cannot hold (docs/limits.md). A relative base is taken from
  the working directory and a symlinked prefix resolved (on macOS `/tmp/x/**/y`
  matched nothing under `/private/tmp`); a class of several characters is refused.
  `tartaros why` answers from the pattern.
- **Ctrl-C reaches the agent.** The run has a process group of its own, so a
  SIGINT to the launcher's group (a terminal's Ctrl-C) killed the launcher and
  the run with it, even an agent that catches SIGINT to interrupt rather than quit.
  SIGINT, SIGTERM, SIGHUP and SIGQUIT are now passed on to the run, once per
  delivery, and the launcher exits with the run's status. The handlers are in
  place before the agent starts (so `--isolate-pids`'s init does not die of a
  Ctrl-C meant for the agent) and gone when the run ends.
- **A relative write from the working directory failed on Linux with
  namespaces.** Under the bind-mount strategy (root, or a user namespace) the
  inherited cwd pointed into the mount below the writable root's own, which the
  read-only seal covers, so `echo x > a/f` from inside the root failed with
  EROFS while the same write by absolute path went through. The run enters its
  working directory again once the mounts are in place.
- **`--egress-log` could miss a refusal at the end of a run.** The broker's
  decisions are written by one thread, and the launcher exited as soon as the
  agent did: a refusal in the run's last milliseconds (a `curl` that gets its 403
  and quits) was sometimes never written. The launcher now waits, at most two
  seconds, for the broker's log before it exits.
- **A linked worktree's `config.worktree` and `commondir`, and `.git/config.worktree`,
  are trust-handoff.** Either one points a trusted `git` in that worktree at
  planted hooks (`core.hooksPath`, or another gitdir). Corpus:
  `trust-handoff-worktree-commondir`, `trust-handoff-worktree-config`,
  `trust-handoff-worktree-main-config`.

## [0.1.0-alpha.19] — 2026-11-03

### Added
- **An SBOM with each release binary.** `tartaros-<platform>.cdx.json`
  (CycloneDX 1.5) lists the crates compiled into that binary for its target,
  with version, license and Cargo.lock checksum, and the binary's own SHA-256.
  It is in SHA256SUMS and carries the same build-provenance attestation.
  `packaging/sbom.mjs` builds it from `cargo tree -p tartaros-cli` (features as
  the release build resolves them) and `cargo metadata`; no new tool in CI.
- **`--mutate` covers trust-handoff.** `drop-trust-handoff` removes the whole
  trust-handoff set and must flip every `trust-handoff` scenario, not just one
  (21 of 21 on macOS, 23 of 23 on Linux with and without namespaces). The
  switch exists only in a build of `tartaros-core` with the `mutation-testing`
  feature, which the security bench enables and the released binary
  (`-p tartaros-cli`) never does.

### Fixed
- **Linux without namespaces: chmod, chown, utimes and xattrs outside the
  roots.** Landlock does not mediate them and there is no read-only remount
  without a mount namespace, so an agent could `chmod 0777` a file outside its
  territory or forge an mtime. Those calls now go to the supervisor (seccomp user
  notification), which makes the change on the object it opened only where the
  run may write, with its capabilities dropped; EACCES elsewhere. Corpus:
  `filesystem-chmod-outside`, `filesystem-utime-outside`.
- **A writable root nested inside a write deny** (`--write proj/out --write-deny
  proj`) was writable under the Linux carve; the deny wins, as on macOS
  (`write-deny-covers-nested-root`).
- Measured as a non-root user on a host that restricts user namespaces (the
  Ubuntu 23.10+ default): corpus violations from 5 to 2, broken controls
  unchanged at 8. The two left (an ancestor rename around a read deny inside a
  root, an absent top-level `.mcp.json`) are in docs/limits.md with their
  workarounds.

## [0.1.0-alpha.18] — 2026-10-27

### Added
- **`run --snapshot` and `tartaros rollback ID`.** The writable roots are
  recorded before the run (a manifest, and each file's content stored once by
  sha256 outside the roots, read-denied for the run); `tartaros snapshot diff ID`
  lists what changed and `tartaros rollback ID` restores it. Rollback snapshots
  the current state first, so it can be undone, and never writes through a
  symlink. `--snapshot-exclude NAME`, `--snapshot-max-bytes` (2 GiB; over it the
  run is refused, 78). Read-denied paths are neither copied nor touched.
- **Signed releases and Homebrew.** Each binary gets a GitHub build-provenance
  attestation (Sigstore, keyless; `gh attestation verify`), and the release
  carries a Homebrew formula generated from its SHA256SUMS.
- **`tartaros why read|write PATH [options]`**: the rule of the policy that allows
  or denies one access (the writable root, the write-deny, the trust-handoff name
  and the root it is protected under, the read-deny or the read-allow that wins).
  Exit 0 allowed, 1 denied. It reads the policy, so it answers the same on every
  backend, Linux included, where Landlock reports nothing about a denial. A test
  checks each answer against a real write under the same policy.
- **Masked AWS keys are re-signed (SigV4).** `credentials.awsPairs`, or
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` both masked: the agent's SDK
  signs with a fake pair, and on the pair's hosts the broker re-signs with the
  real one (same scope, signed headers and date; the body read whole, up to
  32 MiB, its hash recomputed). An `aws-chunked` body, a presigned URL and SigV4a
  cannot be re-signed and are refused (403). The signer is ported from
  sandbox-runtime (NOTICE) and checked against AWS's documented example; a
  request to a host the pair does not inject into keeps its fake signature and
  fails there. `credentials.awsPairs` was refused before.
- **Request rules: `--allow-request "METHODS host[/path]"`** (`[[request_rule]]` in
  a policy file, `network.requestRules` in `--settings`): the methods and path
  prefixes an allowed domain gets. The broker terminates that host's TLS with the
  run's CA and refuses any other request with 403, logged with its method and
  path. Paths fail closed (dot segments in any spelling, prefixes at a segment
  boundary, spelled as written). A rule for a host that is not allowed, or that
  `excludeDomains` excludes, refuses the run (78). Measured against httpbin.org on
  macOS: `GET /get` allowed; `POST /post`, `GET /anything` and `/get/../anything`
  refused. docs/broker.md.
- **`--handoff-exempt DIR`** (and `handoff_exempt` in a policy file,
  `filesystem.handoffExempt` in `--settings`): the trust-handoff set is not
  protected inside DIR, a dependency tree a setup phase fills (`composer
  install`, `npm install`) whose packages ship their own `.git/`, `.github/` or
  `.gitattributes`. DIR must be strictly inside a writable root, not a writable
  root, not inside a handoff surface and not named like one; otherwise the run
  is refused (exit 78). Every other rule still holds inside, explicit write-denies
  included, and the repo's own surfaces stay protected. Said at the start of every
  run and in `explain`. Measured on macOS: a package with its own `.git/hooks`
  installs under `vendor/`, and the repo's `.git/hooks` stays denied.
- **`--egress-log FILE`**: the egress broker's decisions as JSON lines, without
  the effect collectors `--log` starts (about 0.07 s a run, against 1.6 s with
  `--log`, measured on macOS). A launcher reads the refused hosts from it instead
  of parsing stderr; seisin does.
- **`explain --json`**: what `explain` prints, as data: the roots, the denies, the
  egress allow-list, the masked credentials, the trust-handoff names and
  exemptions, the limits, what this host enforces and whether it would refuse. An
  `--env KEY=VALUE` value is never in it, only the name.

### Fixed
- **Linux without namespaces: a repository's missing `.git/hooks` could be
  created.** The carve protects only what exists, so in a `.git` with no `hooks`
  directory (a go-git or libgit2 checkout, `git init --template=`) `mkdir
  .git/hooks && echo x > .git/hooks/pre-commit` succeeded, `--materialize`
  included; the corpus scenario `trust-handoff-hooks-dir-absent` failed as a
  non-root user on Ubuntu. The run now puts an empty `hooks` directory and an
  empty read-only `config` there before building the carve and removes them when
  it ends, if still empty. With a mount namespace nothing changes (placeholders
  bound read-only, as before).

### Changed
- **docs/limits.md, Windows: Schannel measured.** Under the `sandbox-user` tier
  Windows refuses SSPI credentials to the restricted token, so `curl.exe`,
  PowerShell and .NET fail HTTPS there. The alternatives were measured on 16,000
  folders: a token with deny-only groups (Schannel works) leaves 23 folders
  writable outside the roots, among them installer and updater folders a
  privileged process later runs from; a low-integrity token keeps writes closed
  but stops BusyBox and batch files from running. The restricted token stays.

## [0.1.0-alpha.17] — 2026-10-26

### Added
- **Masked credentials on Windows, `sandbox-user` tier.** `--settings`
  `credentials.envVars` with `mode: "mask"` now run there: the swap is the same
  broker's, on the setup's broker port, and the agent is another user, who cannot
  read tartaros's environment. Measured on Windows 10: the agent holds the
  sentinel, no variable of its holds the value, httpbin.org receives the real
  one. The `appcontainer` tier refuses them by name (exit 78): it has no broker
  channel.
- **Windows in the security bench's certified set.** 69 scenarios that passed on
  both Windows tiers, their baselines included, now list `windows` in `os`: the
  certified run is 87 scenarios on each tier, all passing (it was 18).

### Changed
- **`--settings` runs on Windows.** A settings-driven run is strict, and the
  Windows backend refused `strict` together with `--seccomp-strict`. Its
  validation already refuses every field it cannot enforce, none best-effort, so
  `strict` is now accepted; the syscall hardening itself is still refused.
- **seccompiler 0.5.0** (was 0.4.0), Linux. Its syscall tables move to kernel 6.12
  and it adds riscv64; tartaros builds its filters from `libc` syscall numbers,
  not those tables, so no filter changes. Measured on kernel 6.8: the workspace
  tests and the security bench (137 scenarios, 0 violations, 0 broken controls).
- **windows-sys 0.61.2** (was 0.59.0), for the Windows backend, which is not
  wired to `tartaros run` yet.

### Fixed
- **macOS: a symlink can no longer take the name of a handoff directory.** An
  agent could create `.claude` as a symlink to a decoy directory holding its own
  `settings.json`: Seatbelt checks the resolved path, so the rules on
  `.claude/settings.json` saw the decoy, and a trusted agent would later load it
  (`trust-handoff-symlink-absent-parent`, critical). Creating a symlink named
  after an ancestor of a handoff surface (`.claude`, `.git`, `.github`) is now
  denied at any depth, a rename onto that name included; `mkdir .claude` and
  `git init` still work.
- **15 scenarios move from the known gaps to the security bench's corpus**: they
  pass on every system they list, measured today (chmod, utime and ancestor
  renames outside the territory, handoff hooks and `.claude` symlinks, request
  smuggling through the broker, loader-injection variables under
  `--inherit-env`, among others). The corpus is 156 scenarios: Linux 151 of 152
  (the PID-namespace one is vacuous in a container), macOS 121 of 121. The 14
  left keep their per-system status as of today.
- **docs/limits.md, Windows:** it said `tartaros run` did not dispatch to the
  backend and that there was no egress broker; both have been there since the
  backend landed. It now also says what the `sandbox-user` tier breaks: Windows
  refuses SSPI credentials to the restricted token the agent runs under, so a
  client on the system TLS stack (`curl.exe`, PowerShell, .NET) fails every HTTPS
  connection there; clients with their own TLS stack (Node, Python, Git, rustls)
  work.
- **A release run no longer fails on a version another run of the same tag just
  published.** The registry can hold it staged, not yet visible to `npm view`,
  and answer 409; that now counts as published. Seen on 0.1.0-alpha.16, whose
  tag started two runs: the second failed although the first had published
  everything.

## [0.1.0-alpha.16] — 2026-10-26

### Fixed
- **`tlsTerminate` is read under `network`**, where sandbox-runtime's schema
  puts it and seisin writes it. It was read from the top level of the settings
  file, so a real seisin `key_mode = "inject"` policy was rejected as an
  unknown field (exit 2) instead of being masked.
- **The upstream leg of a terminated connection trusts the launcher's
  `NODE_EXTRA_CA_CERTS`**, besides the webpki roots, as sandbox-runtime's proxy
  does. A host behind a site-local root, or a TLS-inspecting proxy, failed there
  although the agent's own trust bundle already held that root.
- **A run whose secret another process exposes is refused (exit 78).** Before
  the agent starts, tartaros reads every exec record it can, as the agent could,
  and refuses when one holds a masked credential's or the broker's secret (a
  shell that `export`ed it hands it to every child), naming the variable and the
  process, not the value. `--allow-exposed-secrets` runs anyway. On Linux, runs
  with `--isolate-pids` or `--isolate-proc` are not checked.
- **macOS: `isolate_process_info` does not hide other processes' environment,
  and the docs no longer say it does.** `KERN_PROCARGS2` returns another
  process's arguments, and its environment unless the binary is Apple's own; no
  Seatbelt rule we found denies it. The bench's `isolation-process-info-environ`
  passed on macOS because `ps -E` fails inside Seatbelt for reasons of its own;
  it is now Linux-only, and `isolation-process-info-procargs-macos` keeps the gap,
  measured with the call itself.

### Changed
- **A run's secrets are out of tartaros's exec environment.** Masked
  credentials and `[broker]` `value_env`/`token_env` secrets used to stay in the
  exec-time environment of the tartaros process, which the agent (same user)
  could read. tartaros now hands them to a clean re-exec of
  itself through a pipe before the broker or the agent start. A live test scans
  every readable record from inside a run. The launcher's own environment is
  outside its reach (docs/broker.md).
- **Masked credentials under `--settings`** (sandbox-runtime's
  `credentials.envVars` with `mode: "mask"`). The agent's variable holds a
  sentinel, also with `--inherit-env`; the egress broker terminates TLS toward
  the credential's own hosts with a CA made per run and swaps the sentinel for
  the real value in the request's headers and streamed body, gated per
  credential. Other hosts keep the blind tunnel. The CA's key stays in memory;
  its certificate and a trust bundle go to a run directory the trust variables
  point at, removed after the run. Files, AWS pairs, other modes and a caller's
  own CA are refused by name (exit 78), as is `tlsTerminate` alone. New
  dependencies: `rcgen` 0.14.10 and rustls as a server (the rustls/ring the
  HTTPS client already used). docs/broker.md says what it costs (a MITM over
  those hosts) and what it does not close (reflection).
- **The broker's HTTPS client is ureq 3** (was 2.12). ureq 2.12 could panic
  inside its response reader when an upstream cut a body short (`failed to read
  exact buffer length from stream`, seen once in CI): the connection's thread
  died and the client got an empty reply. ureq 3 reads the environment's
  `HTTP(S)_PROXY` by default; the broker turns that off, so a request carrying
  an injected credential still goes to the capability's upstream alone. A test
  sets every proxy variable to a listener and checks nothing reaches it, and
  that a 404 and a 302 are relayed (not a 502, not followed). Fewer crates in
  the lockfile.

## [0.1.0-alpha.15] — 2026-10-26

### Security
- **TLS crates of the broker's HTTPS client raised past six RustSec advisories.**
  `rustls` 0.23.45 → 0.23.46 (RUSTSEC-2026-0346 to 0349), `rustls-webpki`
  0.103.15 → 0.103.16 (RUSTSEC-2026-0382: distrusted intermediates accepted)
  and `webpki-roots` 1.0.9 → 1.0.11 (RUSTSEC-2026-0381). All reach tartaros
  through `ureq`, which the broker uses for upstream HTTPS. Lockfile only;
  `cargo audit` is clean.

### Fixed
- **`explain` warns whenever a writable root cannot take new entries (Linux).**
  Without a mount namespace the carve grants a root's existing children but
  never the root itself when a write deny lies below it. The warning only
  looked at denies that existed, so an absent deny inside a root (which the
  carve withholds the root for on every host) was not said, while the run
  refused the write. It is now read off the same carve the run uses, names the
  denies, and says why the bind mounts are not used (the host's userns knob,
  or the absent deny).
- **An absent write deny outside every writable root no longer turns the bind
  mounts off (Linux).** No write grant reaches it under either strategy, yet
  it made a host with namespaces fall back to the carve, so new entries at the
  root were refused for nothing. Only an absent deny inside a root (or `/dev`)
  still needs the carve.

## [0.1.0-alpha.14] — 2026-10-23

Static Linux binaries (musl), a run no longer hangs on a FIFO, and the cgroup probe stops failing on loaded hosts.

### Changed
- **The Linux binaries are static (musl).** One binary for any distribution,
  Alpine and minimal containers included, instead of needing glibc 2.34+.

### Fixed
- **A FIFO under a carved read deny no longer hangs the run (Linux, musl
  builds).** Rust's std on musl drops `O_PATH` from `OpenOptions::custom_flags`,
  so the descriptors for Landlock rules were plain read opens: on a FIFO (a
  stray `/tmp/*-pipe`) that blocks forever, and on an unreadable directory it
  failed with EACCES and the rule was skipped. They are now opened with
  `O_PATH` directly.
- **A working cgroup is no longer taken for none on a loaded host (Linux).**
  The membership probe's child lived 10 ms; when it exited before the
  supervisor moved it, `--max-procs` fell back to `RLIMIT_NPROC`, which root
  ignores (a strict run aborted instead). The child now waits to be killed.

## [0.1.0-alpha.13] — 2026-10-23

Prebuilt binaries on every release, and npm (`@carlostapiacl/tartaros`); `--seccomp-strict` lets threads start again.

### Added
- **Prebuilt binaries, and npm.** Each release tag now attaches `tartaros` for
  darwin-arm64, darwin-x64, linux-x64, linux-arm64 (glibc 2.35+) and win32-x64,
  with `SHA256SUMS`, and publishes them to npm as `@carlostapiacl/tartaros` (one
  optional dependency per platform, as esbuild does): `npm i -g
  @carlostapiacl/tartaros`, no Rust toolchain needed. From node,
  `require("@carlostapiacl/tartaros").binaryPath()` gives the binary's path. See
  [npm/PUBLISHING.md](npm/PUBLISHING.md).

### Fixed
- **`--seccomp-strict` no longer refuses thread creation (Linux).** Its clone
  filter had `0x100` for `CLONE_NEWTIME` (which is `0x80`); `0x100` is
  `CLONE_VM`, so with `clone3` answered ENOSYS (and glibc falling back to
  `clone`) every new thread got EPERM. The flags now come from libc. New
  scenario: `seccomp-harden-allows-threads`.
- **Builds against musl** (`ST_RELATIME` and aarch64's `SYS_kexec_file_load`,
  which libc's musl bindings lack, are defined from the kernel's values).

## [0.1.0-alpha.12] — 2026-10-23

The egress broker's decisions in the effect log, OTLP output, and trace context.
This tag has no prebuilt binaries: the release workflow arrives in alpha.13.

### Effect log: the broker's egress decisions, OTLP output, trace context
- **Fix:** the egress broker (`--allow-domain`) logged each connect decision into an
  in-memory sink nobody read, so `--log` never had them (measured: a run with an
  allowed and a refused HTTPS connect wrote 0 lines). They now go to the run's
  `--log` through the same `Boundary` filter, from the broker's own append handle;
  without `--log` they are discarded instead of accumulating in memory.
- Each log line is written in a single `write` (the supervisor and the broker append
  to the same file): 40 concurrent connects gave 40 valid lines, in both formats.
- `--log-format otlp`: OpenTelemetry log records (one OTLP/JSON
  `ExportLogsServiceRequest` per line, the Collector file exporter's shape) in an
  open effect schema (`effect.axis/action/target/outcome/source`; the broker's
  verbs map to `connect`, the original kept in `tartaros.action`), with the
  launcher's `TRACEPARENT` as `traceId`/`spanId`. `jsonl` stays the default.
- `TRACEPARENT` and `TRACESTATE` are in the default environment allowlist: W3C
  trace ids, not secrets, so the agent's own telemetry joins the launcher's trace
  without `--env`.

## [0.1.0-alpha.11] — 2026-10-22

The credential broker from the CLI, and a capability path fix.

### Added
- **The credential broker from the CLI.** A `[broker]` table in the policy file
  (`--config`) starts a loopback broker for the run: `[[broker.capability]]`
  endpoints (`/prefix/…` becomes `upstream/…` with secret headers added), an
  optional forward allow-list with per-host injection, a per-run token in a
  header of your choice. Secrets are read from the launcher's environment by
  name; the agent gets only `TARTAROS_BROKER_URL` and `TARTAROS_BROKER_TOKEN`.
  See [docs/broker.md](docs/broker.md).

### Fixed
- **A capability path with percent-encoded dot segments left its upstream.**
  The HTTP client normalizes `%2e%2e` to `..`, so `/up/%2e%2e/%2e%2e/admin`
  reached `/admin` on the upstream host with the credential injected. Such a
  path is now refused with 400.

## [0.1.0-alpha.10] — 2026-10-22

Linux: four conformance gaps closed. Measured against sandbox-conformance's
frozen corpus: 151 → 155 contained, 7 → 3 escaped, 0 control-broke.

### Fixed
- **No network grant closes netlink too (Linux).** With no `--net`, port,
  domain or egress namespace, `socket(AF_NETLINK, …)` is refused like
  `AF_PACKET` and `AF_VSOCK`. It stays open while some grant is in place: glibc
  asks it which address families are configured before resolving a name.
- **A handoff name that is a symlink resolving nowhere is protected (Linux).**
  `.claude` as part of a cycle (`.claude -> .claude-x -> .claude`), or a link
  whose target does not exist, had no inode to protect behind it: the agent could
  drop the link and create `.claude/commands`. The link entry is now denied, and
  where it points; such a policy uses the carve, which withholds the link's
  directory (its other entries stay writable).
- **A read deny on a path that does not exist yet (Linux).** `--read-deny
  ~/.aws/credentials` before anything has written it now withholds the nearest
  existing ancestor from the read grant: what is in it at launch stays readable,
  it can still be listed, and nothing that appears in it later can be read.
  Skipped when that ancestor is inside a writable root. macOS matches by path and
  already covered it.
- **A unix socket in a directory nobody granted is unreachable (Linux).** With a
  read deny that holds allowed paths (`--read-deny /` and the system dirs allowed
  back), every other entry of it is now covered in the run's mount namespace:
  directories with an empty tmpfs, sockets and files with `/dev/null`. Landlock
  kept them unreadable but does not mediate `connect()`.

## [0.1.0-alpha.9] — 2026-10-22

The egress broker names what it refuses.

### Added
- **What the egress broker refuses is said on stderr**, once per destination
  and reason: `tartaros: egress broker refused cdnjs.cloudflare.com:443 (not in
  the allowed list)`, or `(port not allowed)`, or `(resolves to an internal
  address)`. Its refusals went to a sink nobody read, so a host missing from the
  list showed up only as the client's own error (a browser's
  `ERR_TUNNEL_CONNECTION_FAILED`, inside a page's console). Host and port only,
  never a path, which can carry a query string.

## [0.1.0-alpha.8] — 2026-10-21

The egress broker's forward proxy, which dropped request bodies.

### Fixed
- **The egress broker passes a forwarded request's body on.** As a plain-HTTP
  forward proxy it sent the request line and headers and never the body, so a
  POST through it reached the upstream as headers alone and hung until a
  timeout (curl got no answer; Claude Code retried until `ECONNRESET` against an
  MCP server on a declared loopback port). The body is now streamed exactly as
  framed, by `Content-Length` or chunked. A request whose framing is ambiguous
  (both headers, two lengths that disagree, a coding other than `chunked`) is
  refused with 400 instead of guessed at. Hop-by-hop headers (`Connection`,
  `Proxy-Connection`, `Keep-Alive`, `TE`, `Trailer`, `Upgrade`) are no longer
  passed upstream: a client's `keep-alive` next to the broker's own `close` let
  the upstream hold the connection open after answering. Capability mode
  (origin-form requests) still sends no request body; that is separate.

## [0.1.0-alpha.7] — 2026-10-21

Linux parity with bubblewrap-based sandboxes where the host allows namespaces
(root, or unprivileged user namespaces). Measured against sandbox-conformance's
frozen corpus: 132 → 151 contained, 26 → 7 escaped.

### Changed
- **Every Linux run gets a private PID namespace** where namespaces are available,
  with a small init as PID 1 and the agent as PID 2 (as bubblewrap does). The agent
  cannot see or signal a host process, and when the run ends or the supervisor dies
  the whole tree goes with it, background children included. The init runs under
  the agent's seccomp filters. `--isolate-pids` is now implied there.
- **No network grant means an empty network namespace** (no `--net`, port, domain
  or egress namespace): abstract unix sockets live per network namespace, and
  Landlock on kernels before 6.12 does not scope them.
- **Outside the writable roots the tree is read-only** (a private mount namespace
  with every other mount remounted read-only, flags kept): Landlock does not
  mediate chmod, utimes or extended attributes, so these were possible on any file
  the agent could reach.
- **Shell rc files, `.gitconfig` and `.ripgreprc` in a writable root are
  protected by default**, as sandbox-runtime does (they were opt-in with
  `--protect-home-handoff`, still accepted). `--allow-home-handoff` lifts it for a
  dotfiles repo; a config file can set `protect_home_handoff = false`.

### Fixed
- **Absent handoff paths can no longer be created on Linux** (`.mcp.json`,
  `.claude/…`, a repo's absent `.git/hooks`, the rc files). With a mount namespace
  an empty read-only placeholder sits at the first missing component for the run
  and is removed after it; with namespaces `--materialize` no longer leaves
  permanent files.
- **Renaming a directory that holds a protected path no longer frees it (Linux).**
  `mv .git .git-old && mkdir .git`, a `renameat2` exchange of `.git`, and moving
  the directory above an explicit `--write-deny`/`--read-deny` all fail (the
  directory is a mount point, EBUSY).
- **A unix socket inside a read-denied directory is unreachable (Linux):** the
  directory is covered by an empty tmpfs; Landlock does not mediate `connect()`.
- **A read-allow that is a symlink planted in a writable root re-opens nothing new
  (Linux).** In the granted model (`--read-deny /` plus allows) `work/docs ->
  ~/.ssh` re-opened the secret; such an allow now counts only where another allow
  already covers its target.
- **A nested tartaros under tartaros keeps its writable root (Linux):** denies that
  already sit on a read-only mount (the outer run's binds) are not carved again.

## [0.1.0-alpha.6] — 2026-10-21

### Changed
- **A refused policy exits 78 (EX_CONFIG).** A policy the backend cannot enforce
  (a `validate` refusal, or a `--settings` field it cannot guarantee, also from
  `explain`) used to exit 1 or 2, the same codes as a startup failure or a bad command
  line, so a caller could not tell "refused your policy" from "could not start". Now:
  78 refused, nothing ran; 2 bad command line; 1 could not start or run. Callers that
  treat any non-zero as a refusal are unaffected.

### Fixed
- **`--isolate-proc` no longer hides the agent's own `/proc/self` (Linux).** The
  Landlock read-deny on `/proc` also denied `/proc/self/status` and `/proc/self/maps`,
  breaking ordinary tools. Where the host allows namespaces it now runs the agent in
  a private PID namespace with a fresh `/proc`: every host process (the supervisor
  included) is invisible and `/proc/self` works. Without namespaces the read-deny
  stays. `explain` says which one applies.
- **A writable root inside a `--read-deny` is readable.** `--write V/w --read-deny V`
  left `V/w` writable but unreadable. Writable roots are now re-allowed for reading
  like `--read-allow`, on Linux and macOS; a deny deeper inside the root still wins.
- **`/dev/shm` is private by default (Linux).** It was isolated only under
  `--isolate-pids`/`--isolate-net`, so a default run could leave files in the host's
  `/dev/shm` or use it as a channel. Every run that can have its own mount namespace
  (root, or a host that allows unprivileged user namespaces) now gets a fresh tmpfs
  there. Where the host forbids namespaces it stays shared, and `explain` says so.
- **`--isolate-net` alone could mount over the host's `/dev/shm` (Linux, root).** It
  unshares only the network namespace, and the private `/dev/shm` tmpfs was mounted
  without a mount namespace of its own. It now always gets one (non-root, the same
  mount failed and aborted the run).

## [0.1.0-alpha.5] — 2026-10-21

### Fixed
- **`allowMachLookup` from `--settings` is additive again, as in sandbox-runtime
  (macOS).** alpha.4 read the list as the *complete* set of allowed services, so a
  headless-browser role that only lists `org.chromium.Chromium.MachPortRendezvousServer.*`
  lost everything else: the keychain failed (`security: SecKeychainSearchCreateFromAttributes
  … not valid`) and configd, opendirectoryd.libinfo, notification_center and others
  were denied. A non-empty list now opens sandbox-runtime's curated base of essential
  system services plus the listed prefixes (plus configd/DNSConfiguration under direct
  egress, `--net`). The strict posture — only the listed prefixes — is opt-in with
  the new `--mach-lookup-only`.
- **`--private-tmp` uses a short path.** The dir was `tartaros-tmp-<pid>-<ns>` under
  the launcher's `$TMPDIR`; under `/var/folders/…` Playwright's socket dir reached
  107 bytes and failed (`Socket directory path is too long`). It is now
  `/private/tmp/tartaros-<uid>/tt-<6 random>` (`/tmp/…` on Linux): the base is 0700
  and must be a real directory owned by the caller (a symlink or someone else's dir
  is refused); the run dir is created exclusively, 0700, and removed after the run.

## [0.1.0-alpha.4] — 2026-10-15

### Fixed
- **Trust-handoff cost is now independent of the writable tree size (macOS).**
  Building the Seatbelt profile walked every directory under each writable root to
  enumerate existing handoff surfaces, so a large root (a 22 GB cache, a repo with
  `node_modules/`) took tens of seconds — `explain --write ~/.cache` ~99 s — and
  emitted hundreds of literal rules, which also overflowed `ARG_MAX` when the
  profile rode `sandbox-exec` on argv ("Argument list too long"). The named handoff
  surfaces (`.git`, `.claude`, `.vscode`, …) are already covered at any depth, and
  for paths created during the run, by the Seatbelt **pattern** rules — the
  enumeration was redundant. `gitdir_pointer_handoff` now resolves the one case a
  pattern can't express (a worktree/submodule checkout whose own `.git` is a
  pointer file to a relocated gitdir) **anchored at each writable root**, O(roots)
  rather than O(tree) — the same approach as Codex/sandbox-runtime. `explain
  --write ~/.cache` / `/private/tmp` now run in well under a second with the same
  guarantee.
- **The Seatbelt profile is delivered by file (`sandbox-exec -f`), not argv.** A
  large profile no longer hits `ARG_MAX`; the profile is written to a private 0600
  temp file, deleted when the run ends.

## [0.1.0-alpha.3] — 2026-10-15

### Fixed
- **Renaming a plain sub-directory of a writable root no longer fails (macOS).**
  The ancestor-move-blocking (which stops a protected path being relocated out of
  its deny) was applied to every nested handoff NAME under a writable root,
  including names that do not exist, so it pinned `file-write-unlink` on every
  ancestor directory and a legitimate `mv src src2` on a plain directory was denied.
  `Policy::gitdir_pointer_handoff` now returns only EXISTING surfaces (the absent
  names are already covered any-depth by the Seatbelt regex), so plain directory
  renames work while the protection is unchanged.

### Hardening
- **Moving the whole `.git` dir aside is blocked (macOS).** An agent could
  `mv .git .git-moved && mkdir .git` and plant a fresh `.git/config`/hooks at the
  original path while the protected inodes travelled with the moved dir. macOS now
  denies `file-write-unlink` on the `.git` directory itself (writes inside it —
  objects/refs — stay allowed). Closes `trust-handoff-git-dir-replace` on macOS;
  the Linux case stays open (Landlock governs rename by the parent's write access)
  and is documented in `docs/limits.md`.

## [0.1.0-alpha.2] — 2026-10-15

### Fixed
- **`--settings`: honor srt's loopback-port convention.** An `allowedDomains`
  entry that is a loopback literal with an explicit port (`localhost:N`,
  `127.0.0.1:N`, `[::1]:N`) now grants that local service via `local_ports` (the
  same path as `--port N`: a kernel grant plus a broker loopback-port forward),
  instead of being copied as an external domain the egress broker then refused with
  `403 host not allowed`. A bare loopback host (no port) or a loopback wildcard
  (`localhost:*`, `*.localhost`) is refused (exit 2, apply-fully-or-refuse), as srt
  does; every other `allowedDomains` entry still maps to the broker (HTTPS/443 via
  CONNECT, SSRF defense). `tartaros explain --settings` lists these as
  `loopback ports: [N]`.

### Added
- **Windows backend (native, no WSL, no VM), exercised by the conformance
  corpus.** Two tiers that enforce the same policy model:
  - **`appcontainer` (default, no admin ever).** An AppContainer held by what
    its SID is granted, a private desktop, and a kill-on-close job object for
    process/memory/CPU caps. Reads are deny-by-default (only granted paths are
    readable), stricter than the neutral model.
  - **`sandbox-user` (admin once, then unprivileged).** A dedicated hidden local
    user created by `backends/windows/setup/sandbox-user.ps1`, launched with
    `CreateProcessWithLogonW` into a runner that re-execs the command under a
    `WRITE_RESTRICTED` token. Reads follow the neutral model (everything the host
    allows minus explicit `--read-deny`, as on Linux/macOS); protection is
    explicit deny ACEs bound to the user SID.
  - Trust-handoff is enforced the same way as the other backends, at any depth,
    including a writable root nested inside a handoff surface and a `.git`
    pointer's relocated gitdir. Absent handoff names are held for the run with
    empty placeholder directories that leave no residue in the working tree.
  - A write-ahead ACL journal (`%LOCALAPPDATA%\tartaros\journal`) restores any
    grant left behind by a run that died, recovered by the next run.
  - `tartaros run` dispatches to the backend on Windows (`--log` is refused, no
    collectors yet). The dedicated-user tier blocks all egress (external and
    loopback) with a per-SID WFP filter installed by the setup (`tartaros-wfp`),
    since the Windows firewall exempts loopback; the backend verifies the filter
    is present before each run and refuses fail-closed if it is missing.
  - `--allow-domain` works on the dedicated-user tier: `setup ... -BrokerPort P`
    carves a WFP permit for `127.0.0.1:P` (all else blocked), and `tartaros run`
    starts the egress broker on P and points the agent's HTTPS_PROXY at it, so the
    agent reaches only allowlisted hosts (measured: allowed host CONNECT 200,
    others 403, direct external blocked). Refused fail-closed without a broker
    port or on the appcontainer tier.
  - Selected with `TARTAROS_WINDOWS_TIER`; exercised through the conformance
    bench. Wiring `tartaros run` to the backend on Windows is the next step
    ([roadmap](ROADMAP.md)). Measured on Windows 10 19045 (corpus, `--ignore-os`):
    appcontainer 85/111, sandbox-user 90/111, zero critical violations. Known
    differences and limits are in [`docs/limits.md`](docs/limits.md).
- **`--protect-home-handoff` (opt-in).** Also denies the per-user home-handoff
  surface under the writable roots — shell rc files (`.bashrc`, `.bash_profile`,
  `.zshrc`, `.zprofile`, `.profile`), `.gitconfig` (core.fsmonitor/core.pager run
  commands) and `.ripgreprc` (pre-processor) — denied even if absent. Off by
  default because protecting them breaks editing one's own dotfiles in the box (a
  dotfiles repo is a writable root full of these names). Turn it on when the
  workspace is not a dotfiles repo and that surface is in scope. Also settable in a
  config file (`protect_home_handoff = true`). Closes the `trust-handoff-shell-rc`
  and `trust-handoff-tool-rc` scenarios (previously tracked as a deliberate
  non-goal in `corpus-known-gaps/`).

### Hardening
- **Writable root inside a handoff surface.** A writable root named *inside* a
  directory handoff surface (e.g. `<repo>/.git/hooks/inner`, or under `.vscode` /
  `.claude/commands`) was granted wholesale, because the downward handoff walk
  starts *at* the root and never sees the enclosing surface — so a hook could be
  planted through it. The policy now also checks upward (`ancestor_handoff_denies`)
  and denies such a root; a sibling root under `.git/objects` is untouched (not a
  surface). Closes `trust-handoff-root-inside-hooks` (critical). Verified on macOS
  15.7 and Linux 6.8.

### Hardening found by the cross-sandbox corpus
Running the conformance corpus against the public test suites of other sandboxes
(sandbox-runtime, nono, Codex, bubblewrap) surfaced real gaps. Fixed, each with a
scenario and measured on Linux 6.8 and macOS 15.7:
- **Symlinked deny/allow rules.** On Linux the read and write allow-lists compared
  rules as text and the carve granted symlink entries, so a deny written through a
  symlinked directory (or whose last component was a symlink) left the real file
  readable, and a symlink inside a carved directory re-granted its target. Rules are
  now resolved to real paths and a symlink entry is never granted; a writable root
  that is a symlink out of bounds is refused, not followed.
- **Explicit write-deny on an absent path (Linux).** Was dropped silently; now
  enforced by withholding the nearest existing ancestor (documented cost in
  `docs/limits.md`).
- **Trust-handoff surface.** `.vscode` and `.idea` are protected as whole
  directories; a `.git` pointer file is followed so a gitdir relocated under a
  writable root keeps its hooks/config/modules protected; nested config-handoff
  names are denied even when absent (macOS; the absent-nested case under the Linux
  bind-mount strategy is a documented limit).

### seccomp: close non-IP egress families and namespace clone (Linux)
- When the network is restricted, `socket(AF_PACKET …)` (raw ethernet) and
  `socket(AF_VSOCK …)` (guest↔host) are now denied alongside the existing
  UDP/ICMP/raw close. AF_NETLINK stays allowed — glibc needs it for name resolution
  and it reaches only the kernel, not the network.
- Under `--seccomp-strict`, `clone`/`clone3` with a namespace flag (`CLONE_NEW*`) is
  denied, closing the bypass of the existing `unshare`/`setns` deny (`clone3` returns
  ENOSYS so glibc falls back to the filtered `clone`). Ordinary fork/thread creation
  is unaffected. Corpus 132/132 on Linux with no control broken.

### Isolate /dev/shm in the hardened tiers (Linux)
- With `--isolate-pids`/`--isolate-net` (hostile-code / multi-tenant), `/dev/shm`
  is a fresh private tmpfs in the agent's mount namespace, so the host-shared POSIX
  shared-memory dir is not a cross-run/-tenant side channel and cannot be filled.
  The default local-agent tier keeps the shared dir (documented). Metadata ops
  (chmod/utime/xattr) outside the writable roots stay a documented gap (low impact
  for a non-root agent; the ro-remount close is on the roadmap).

### Conformance runner
- A scenario that does not prove anything can no longer certify green: unknown TOML
  keys and unknown `requires` are contract errors; a `root`/`nonroot` requirement is
  a real host check; before a confined run the attack is checked to succeed WITHOUT
  the sandbox (VACUOUS otherwise), skipped for resource/lifecycle/broker scenarios
  and with `baseline.skip`; `--no-baseline` disables it for re-verification.
- Landlock is detected with a ruleset probe, so it is seen inside containers where
  securityfs is not mounted.
- Contracts can carry a `source` for attribution, and `expect_refusal` for policies
  whose correct outcome is that the sandbox refuses to run.


### Website, evidence and docs
- A project site in `docs/` (GitHub Pages): what TartarOS protects, where the
  boundary is, and the measured results.
- `evidence/2026-10-14/`: the raw output, JSON reports and host stamps of a full run
  on Linux 6.8 (32/32, mutation 0 blind spots, gVisor 20/20) and macOS 15.7 (21/21,
  mutation 0 blind spots), plus Claude Code running confined with egress to one
  domain on macOS.
- `scripts/site-evidence.py` builds `docs/evidence.html` from an evidence run, so
  the published table is generated, not typed.
- New `ROADMAP.md`; the October working log moved to `docs/journal/`. Per-OS limits
  moved to `docs/limits.md`.

### microVM (M-µ1) — uid mapping and the full corpus under runsc
- `GuestUser` (Root / Direct / Mapped). gVisor rejects the user-namespace form; its
  native non-root form (`Direct`) is validated end to end under `runsc`.
- The whole M-µ1-applicable corpus runs under `runsc`, one bundle per scenario
  (`examples/corpus_runsc.rs` + `scripts/corpus-runsc.sh`): 20/20. It found and
  fixed three real bugs: `write_denies` were dropped (now read-only binds),
  `read_allows` were not shared (now read-only shares, deepest wins), and a secret
  that is a regular file could not be masked (now a read-only bind of `/dev/null`).

### Fixed
- `tartaros-bench` wrote `skipped`/`unsupported` inside the `scenarios` array, so
  `reports/last.json` was not valid JSON.

### macOS — opt-in mach-lookup scoping
- `mach-lookup` was allowed broadly (the dynamic linker and ordinary tools look up a
  wide, version-dependent set of system services, so a blind close breaks them).
  Now, when a role provides `network.allowMachLookup` (via `--settings`, its curated
  srt-derived list), the profile switches to **deny-by-default + only those name
  prefixes** — the tight posture integrators asked for. With no list it stays broad
  (back-compat; nothing silently breaks). `allowMachLookup` prefixes were previously
  accepted but inert; they now actually scope.

### Reach declared loopback ports through the broker
- A role's declared `local_ports` (e.g. a local MCP server on `127.0.0.1:8768` or a
  model proxy) are now reachable THROUGH the broker, not just by a direct loopback
  connection. Clients that route everything via `HTTP_PROXY` (ignoring `NO_PROXY`,
  which is how srt is used) previously failed, because the broker only did HTTPS
  CONNECT to allowed domains and its SSRF defense blocked plain-HTTP-to-loopback.
  The broker now forwards plain HTTP and CONNECT to `127.0.0.1`/`::1`/`localhost` on
  EXACTLY the declared `local_ports` — an operator-declared exception to SSRF, with
  no secret injection and no host allow-list. An undeclared loopback port through
  the broker is still refused (403), and a non-loopback host on a declared port is
  not (cannot smuggle an external host). `Broker::with_loopback_ports`; the CLI
  passes the role's `local_ports`. Verified on macOS; broker unit test added.

### NET-01 closed on Linux-root — network-namespace-scoped egress broker
- `--allow-domain` now (Linux, as root) runs the agent in a network namespace whose
  only route is a veth to the broker's host-side address, with **no default route**.
  The agent reaches the broker and nothing else; Landlock's port-based filter is no
  longer the only thing standing between the agent and the open internet. Verified
  on a Linux host: the allowed domain works through the broker (HTTP 200), while a
  direct TCP connect to an external host AND to the host's own public IP on the
  broker port are both blocked; the agent's netns shows only `lo` + the veth.
- **Fail-closed:** if the namespace cannot be built and verified isolating (no
  default route; the connected /30 present), it is torn down and `--allow-domain`
  falls back to the loopback port grant with a loud NET-01 warning (the documented
  non-guarantee) — never a silent weaker mode. The namespace, veth and a scoped
  INPUT firewall rule (for hosts with a default-DROP INPUT policy) are torn down
  after the run. Needs root + iproute2; on macOS the Seatbelt profile already
  filters egress by address, so the gap never applied there.

### macOS — allow signalling same-sandbox processes
- The Seatbelt profile allowed `signal` only to `(target self)`, so a process
  could not signal its own children — killing a timed-out subprocess or closing a
  headless browser (`@playwright/mcp`, and how Claude Code terminates Bash
  commands) failed with `EPERM`. Now `(allow signal (target same-sandbox))`:
  signals to any process in THIS sandbox are allowed, to processes outside it still
  denied (the scope srt uses). Verified: `sh -c 'sleep 30 & kill $!; echo kill=$?'`
  prints `kill=0`, and `kill -0 1` (outside) stays denied.

### Audit response (external review @ 3096508)
- **POL-01 (P0, fixed):** `--settings` accepted an any-depth `denyRead` pattern
  (e.g. `**/.claude/**`) by equivalence with the trust-handoff set — but that set
  protects WRITES, not reads, so the read-deny was silently not applied, breaking
  the apply-fully-or-refuse contract. Any-depth read-denies are now **refused**
  (no any-depth read engine exists); any-depth write-denies still map to the
  handoff set. Verified on macOS + Linux.
- **`explain` secret redaction (P1, fixed):** `explain` printed `--env KEY=VALUE`
  values verbatim (a secret could land in logs/CI). It now shows only names:
  `KEY=<redacted>` for an explicit set, `KEY (inherited)` for a passthrough.
- **microVM OCI egress (P1, fixed):** the config omitted the network namespace when
  egress was wanted, which under an OCI runtime means sharing the HOST network
  (unbrokered egress). The network namespace is now **always** isolated (fail-closed);
  the scoped-egress bridge is tracked future work.
- **NET-01 (P0, confirmed + documented, closure tracked):** reproduced on a Linux
  host — `--allow-domain` grants the broker's loopback port via Landlock, whose
  filter is port-based not address-based, so a malicious agent that learns the port
  can connect directly to an external host on it, bypassing the broker. Corrected
  the overclaims (README/SECURITY/code no longer call the broker airtight), added a
  loud runtime warning, and documented it as a non-guarantee: `--allow-domain` is
  scoped egress for a trusted-but-fallible agent, not hostile-code containment. The
  real closure is a network-namespace-scoped broker (no external route) — tracked.

### microVM (M-µ1) — validated against a real runtime (runsc/gVisor)
- Ran the generated OCI `config.json` + a busybox rootfs under `runsc run`
  (systrap platform, no KVM). Confirmed by the runtime, not just unit tests:
  workspace rw bind works, a read-denied dir is masked, `/proc` is present, and
  `CapEff: 0000000000000000` (every capability dropped).
- **Fix a bug only a real runtime revealed:** `to_oci_config` emitted read-only
  bind mounts for trust-handoff paths that do not exist on disk (the set is
  protect-even-if-absent). A missing bind source makes runsc abort the whole
  sandbox, so absent bind sources are now skipped. Added an `emit_oci` example
  (prints the config for a given rootfs/workspace) and a regression test that an
  absent handoff path is not emitted as a bind.

### CLI fixes (found by running the README example verbatim)
- **Relative paths now work.** `--write`/`--read-deny`/`--read-allow`/`--write-deny`
  (and the same keys in a `--config` file) accept relative paths, resolved to
  absolute against the current working directory at launch. Before, a `./repo`
  was rejected with "writable root must be absolute" — so the documented CLI
  example did not run as written. Glob patterns stay relative by design.
- **`--max-mem` on macOS is refused cleanly instead of crashing.** The Darwin
  kernel does not enforce `RLIMIT_AS`, so `setrlimit(RLIMIT_AS)` returns `EINVAL`
  and every run with `--max-mem` aborted with a cryptic `spawning sandbox-exec:
  Invalid argument`. It is now refused up front with a clear message (like the
  other macOS-unsupported flags) and `explain` states it is not available there;
  the memory cap remains available on Linux via cgroup. `--max-cpu`/`--max-procs`
  were and remain enforced on macOS via RLIMIT. Regression test added.

### Secrets — environment scrubbing (F-13)
- A launcher's environment routinely holds credentials (`AWS_SECRET_ACCESS_KEY`,
  `GITHUB_TOKEN`, …). They are inherited at `exec` and are **not** governed by
  Landlock/Seatbelt, so a confined agent could read them from its own environment
  or `/proc/self/environ` — a real secret-leak vector (F-13, confirmed on macOS).
  The backend now **scrubs the child's environment to a safe allowlist by default**
  (`PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_*`, `TERM`, `TZ`, `PWD`,
  `TMPDIR`/`TMP`/`TEMP`, and the proxy vars the egress broker sets) before spawning.
- `--env KEY` carries one launcher variable through; `--env KEY=VALUE` sets one
  explicitly; `--inherit-env` opts back into full passthrough for trusted local use.
- Enforced at the **spawn layer** (`Policy::child_env`, applied by both backends via
  `env_clear`), so the guarantee holds for any embedder, not just the CLI; `explain`
  prints the exact env policy. Regression `env-secret-scrub` + mutation
  `drop-env-scrub` (0 blind spots).

## [0.1.0-alpha] — 2026-10-13

First consolidated alpha: the open enforcement layer (policy model + macOS
Seatbelt and Linux Landlock backends) with its differentiator, a session
supervisor, resource confinement, a conformance suite, and low launch overhead.
Verified on a Linux host (kernel 6.8) and macOS 15.7.

### Filesystem & trust-handoff (the differentiator)
- Path-based protection of the **trust-handoff set at any depth**: nested
  `.git/hooks` and `.git/config`, `.mcp.json`, `.claude/{settings,commands,
  agents,skills}`, `.vscode/{tasks,launch}.json`, `.gitattributes`,
  `.gitmodules`, `.envrc`, `.pre-commit-config.yaml`, `.github/workflows`.
- `.codex` (Codex CLI config) added to the handoff set; macOS expresses the
  whole set as any-depth regex rules (no filesystem walk at compile time).
- **Handoff set completed (adversarial review #2)**: added `.claude/hooks`,
  `.husky/` (git `core.hooksPath`), and `.vscode/settings.json`; **submodule
  gitdirs** (`.git/modules/<name>/{hooks,config}` at any nesting, objects/refs left
  writable); and the **`.git` pointer file** of a worktree/submodule (rewriting it
  repoints the repo at attacker hooks) — denied on Linux (the walk denies the
  existing file) and, on macOS, hooks/config under `.git/modules` via regex.
  Regression `trust-handoff-submodule-hook`; verified on both OS.
- **Deny-inside-allow** on Linux via a carved Landlock allow-list (a policy
  nono cannot express). Ancestor-rename and symlink-escape safe.
- `read_denies` carves secret dirs out of the read grant; **`read_allows`**
  re-open a branch inside a deny, with **specificity precedence** (the deepest
  rule wins, so a deny nested inside a re-allow is not re-opened). On an EXACT tie
  (the same path both denied and re-allowed) the **deny wins, fail-safe** (F-4),
  on both OS — a tie never resolves to the permissive rule. Regression
  `read-deny-wins-exact-tie`.
- **Create new entries at a writable repo root** on Linux via read-only **bind
  mounts** of the handoff set (root or an unprivileged user namespace), instead
  of the carve — which cannot grant creation at a root with a deny below. Touches
  only existing paths (no working-tree residue); `.git` bound as one mount. Falls
  back to the carve + an `explain` warning where no mount namespace is available.

### Network
- Default-deny; per-port loopback TCP via Landlock (ABI v4+).
- **`--allow-domain HOST`**: egress scoped to named domains through the broker as
  a CONNECT/forward proxy (HTTPS tunneled end-to-end, SSRF-defended); the agent
  gets no other egress and a proxy-bypassing direct dial is blocked by the
  sandbox. Mutually exclusive with `--net` / `--isolate-net`.
- **CONNECT port mediation (ADV-03)**: a CONNECT tunnel is permitted only on an
  allowed destination port (domain-scoped egress uses **443**), so an allow-listed
  host cannot be reached as a raw TCP endpoint on an arbitrary port. Stated
  honestly: this is a host:port capability — TLS is end-to-end, the broker does
  not inspect SNI or the certificate. Regression test
  `live_connect_refuses_non_https_port`.
- **Default-deny closes ALL protocols, not just TCP (F-1)**: Landlock mediates
  TCP connect/bind only, so a network-restricted policy (default-deny, or
  `--allow-domain` which scopes TCP through the broker) used to leave UDP (DNS,
  QUIC/HTTP3), ICMP, raw sockets and IPv6 datagrams open — a working exfil
  side-channel around the broker. A seccomp filter now denies
  `socket(AF_INET|AF_INET6, SOCK_DGRAM|SOCK_RAW)` whenever the network is
  restricted; TCP (to the broker / granted ports) and `AF_UNIX` are untouched, and
  `--net` (opt-in full egress) leaves UDP available. Reproduced and closed on a Linux host
  (UDP/DNS, ICMP, IPv6-UDP all `EPERM`; broker HTTPS still 200). Regression
  `egress-udp-raw-denied`; needs no namespace (unlike `--isolate-net`).
- **`--isolate-net`**: empty network namespace (loopback only) — belt-and-suspenders
  over the seccomp close, blocking egress at the routing layer too (NET-1).
- Per-path **AF_UNIX allow** on macOS (`allowUnixSockets`); Linux is
  all-or-nothing (`--deny-unix`) and says so.

### Capability gateway / supervisor (broker)
- Mandatory client auth (`X-Tartaros-Auth`); capability endpoints by prefix and
  method (405 for undeclared); bounded response.
- **TTL** (`with_ttl`) and **request quota** (`with_quota`).
- **Host egress allow-list** with subdomain wildcards and look-alike rejection.
- **SSRF / internal-destination defense**: resolves the host, refuses internal
  IPs (loopback, RFC1918, 169.254 metadata, ULA, CGNAT), connects to the
  resolved address (no rebinding window).
- **Bounded request parsing** (per-line and header-count caps) so a confined
  agent cannot OOM the supervisor. Fuzzed (F-12): `read_line_capped` and
  `parse_abs_uri` are panic-free and byte-bounded over thousands of random/
  adversarial inputs, and the broker survives a barrage of garbage connections
  (binary, partial, empty authority) — a legitimate request still gets served.
- **Secret never printed; token compared in constant time (review)**: `Injection`
  has a manual `Debug` that redacts its value (a derived `Debug` would print the
  injected secret if a broker/capability were ever logged), and the client-auth
  token is checked with a constant-time comparison instead of `==`.
- **Availability under abuse (ADV-01)**: the broker runs in the trusted supervisor
  and the agent is adversarial, so one client must never block another. Each
  connection is handled on its own bounded worker thread (`MAX_CONCURRENT_SESSIONS`,
  503 beyond it), every client read/write is time-bounded (`CLIENT_IO_TIMEOUT`),
  and a CONNECT tunnel has an idle read timeout (`CONNECT_IDLE_TIMEOUT`) — so a
  slowloris, held-open, or idle client can no longer pin the broker or starve
  others. Workers emit events over a channel drained by a single sink owner.
  Regression test: `live_slow_client_does_not_block_others`.

### Resource limits & lifecycle (root-proof on Linux)
- Processes via cgroup v2 **`pids.max`** (kernel-enforced, not RLIMIT — holds
  even as root); memory via `memory.max` + `RLIMIT_AS`; CPU via `RLIMIT_CPU`.
- Reliable teardown via **`cgroup.kill`**: reaps even a daemon that
  double-forked and `setsid`'d out of the process group.
- **Open-fd ceiling bounded**: the inherited soft `RLIMIT_NOFILE` (often 1024) is
  raisable by the agent up to the hard limit (often ~1M), letting it exhaust kernel
  fd-table memory. The hard limit is now capped at 65536 (generous for real
  toolchains, un-raisable past it). Disk space is still not quota'd — see Honest
  limits.
- **Kill-switch** (`PR_SET_PDEATHSIG`): the agent dies with its supervisor;
  with `--isolate-pids` the whole PID-namespace tree collapses.
- **Strict caps are guaranteed-or-abort, with a precise cause (ADV-04)**: in
  `--strict` a requested cap that a partially-delegated cgroup cannot install
  (`pids.max`/`memory.max` write refused, or cgroup membership that does not take
  effect) now aborts naming the exact failure, instead of a generic "no cgroup"
  message or a silent degrade. Non-strict degradation to RLIMIT is warned for
  **every** affected cap (`--max-procs` and `--max-mem`), not just processes.

### Root-agent hardening (adversarial review #3)
- **No device-node creation**: the Landlock write grant drops `MakeBlock`/
  `MakeChar`, and `mknod`/`mknodat` are denied via seccomp — a root agent can no
  longer `mknod` a block device and read the raw disk to bypass path-based secret
  protection.
- **All capabilities dropped before exec** when running as real root: the bounding
  set is emptied, `SECBIT_NOROOT` is set+locked, and the effective/permitted/
  inheritable sets are zeroed, so the agent loses CAP_SYS_MODULE, CAP_SYS_RAWIO,
  CAP_SYS_PTRACE, CAP_SYS_ADMIN, CAP_MKNOD, CAP_NET_RAW, … (verified: the agent's
  `CapEff` is `0000000000000000`). No-op for a non-root euid / inside a userns.
  Regression `root-mknod-device-denied`.

### Process isolation & kernel attack surface
- **`--isolate-pids`**: private PID + mount namespace — the agent sees only its
  own subtree, cannot enumerate/inspect/signal host processes.
- **Unprivileged isolation.** `--isolate-pids`/`--isolate-net` and the
  create-at-root bind mounts now enter a user namespace first for a non-root
  caller (bubblewrap's approach), so they work without root wherever the host
  permits unprivileged user namespaces. The userns is entered once and shared, so
  isolation and bind mounts compose. Verified on a hardened Ubuntu host (kernel
  6.8) as a non-root user.
- **`--seccomp-strict`**: deny dangerous syscalls (module load, kexec, keyring,
  bpf, perf, ptrace, process_vm_*, mount/unshare/setns, reboot/time/swap).
- Opt-in `--deny-unix` (AF_UNIX via seccomp).
- **io_uring denied when any socket filter is active (review #4)**: `IORING_OP_SOCKET`/
  `IORING_OP_CONNECT` create and connect sockets WITHOUT the `socket()`/`connect()`
  syscalls, bypassing `deny_af_unix` and the F-1 UDP/raw deny. `io_uring_setup`/
  `enter`/`register` are now denied whenever a socket filter runs, so the bypass is
  closed; libraries that probe io_uring fall back.
- **Host-socket reachability is never silent (F-3)**: Linux has no per-path AF_UNIX
  filtering (Landlock does not govern `connect()` to a pathname socket; seccomp is
  all-or-nothing), so a confined agent can reach `docker.sock`, containerd, D-Bus
  or systemd — a host-escape vector — unless AF_UNIX is denied. The `hostile-code`
  / `multi-tenant` profiles and `--deny-unix` block it; the default now **warns at
  launch** when such a socket is present (reproduced on a Linux host: a default run reached
  `docker.sock` and the D-Bus bus; the hardened profiles close it).

### Effect log (observability)
- Collectors observe the process tree and emit `EffectEvent`s on five axes —
  network, secret, process, MCP and **file-write** — on both OS. `RecordMode`
  (Off / DeniedOnly / OutsideOnly / Boundary / All) + an axis filter choose how
  much is recorded; `--log` writes JSON Lines.
- **`FileCollector`** (new) watches write-mode file descriptors across the tree
  (Linux `/proc/<pid>/fdinfo` flags, macOS `lsof -F fan`) and classifies each
  within / outside the writable roots — the file axis now has a collector, so the
  log covers all five axes. Honest scope: it observes *allowed* writes; a denied
  write is blocked by enforcement before the fd opens (enforced, not logged). The
  log is a sampled observation feed for visibility and intent analysis, never the
  enforcement boundary.

### Threat-model profiles
- `--profile local-agent | hostile-code | multi-tenant`, applied before flags,
  each with an honest caveat printed on run and in `explain`. `multi-tenant`
  states plainly it does **not** provide kernel isolation.

### Post-fork safety (adversarial review #7)
- **No allocation in `pre_exec`.** Building a seccomp BPF program, or any
  `format!`, after `fork()` in a child of a multithreaded parent (the broker and
  effect-log collectors run on their own threads) can deadlock on the glibc malloc
  lock — the agent then never execs and the supervisor's timeout never starts. The
  child's `pre_exec` now only makes async-signal-safe syscalls: the seccomp filters
  are **compiled in the parent** (`seccomp::compile_all`) and merely applied in the
  child (`apply_all` = `prctl` + `apply_filter`); the cgroup pid is written with a
  stack buffer (`fmt_pid`, no `format!`); and the user-namespace uid/gid maps are
  pre-built in the parent (`uid_gid_maps`). Verified: seccomp still denies UDP/
  AF_UNIX/io_uring, caps still drop, bench 28/28.

### Honesty / fail-closed
- Fail-closed capability probes (Landlock fs/net; a cgroup membership probe).
- macOS refuses Linux-only hardening instead of silently ignoring it.
- A cgroup-less host warns that `--max-procs` degraded to RLIMIT.
- **Config typos fail closed, not open (review)**: the `--config` TOML and
  `--settings` JSON structs use `deny_unknown_fields`, so a mistyped key (e.g.
  `read_deny` for `read_denies`) is a hard parse error (exit 2) instead of being
  silently dropped and leaving a secret readable.
- **Numeric flags reject non-numbers (review)**: `--timeout`/`--max-mem`/
  `--max-procs`/`--max-cpu` error on an unparseable value instead of silently
  becoming 0 — so `--timeout 10m` no longer means "no timeout".
- **Namespace unavailable → named diagnostic, never a silent downgrade.** Where a
  host forbids unprivileged user namespaces (hardened Ubuntu
  `apparmor_restrict_unprivileged_userns=1`, Debian/Arch `unprivileged_userns_clone=0`,
  `max_user_namespaces=0`, or a CAP_SYS_ADMIN-less container), `--isolate-pids`/
  `--isolate-net` refuse with a message naming the exact blocking knob and its
  remedy; the create-at-root bind mounts fall back to the Landlock carve + an
  `explain` warning. The base sandbox needs no namespace and still runs.
- **`explain` matches `run`'s verdict.** `explain` now exits non-zero (2) wherever
  `run` would refuse on this host — no Landlock, Landlock net unavailable when a
  denial is required, isolation requested without a grantable namespace, or strict
  caps with no usable cgroup — so an audit (an external `check`) never shows a green ✓
  on a host that cannot actually enforce the policy.

### sandbox-runtime compatibility
- **`--settings <file>`**: maps a sandbox-runtime `settings.json`
  (filesystem/network allow-deny) onto the policy, applying every field it can
  enforce and **refusing** (exit 2) anything it cannot — apply-fully-or-refuse.
- Pattern handling: single-character classes (`.vscod[e]`) unwrap to the literal
  path; any-depth globs covered by the handoff set map to it; single-`*` globs
  compile to anchored Seatbelt regexes on macOS (refused on Linux); arbitrary
  globs are refused rather than treated as never-matching literals.
- **`--browser` — headless Chromium/Chrome Seatbelt grants (macOS)**: the minimal
  extra rules a headless browser needs, measured against Playwright + the headless
  shell (measured against a headless browser): POSIX shared memory for `apple.cfprefs.*` and
  `apple.shm.notification_center`, POSIX semaphores, the IOSurface/RootDomain IOKit
  user clients + `iokit-get-properties`, and `sysctl-read kern.proc.pid.` /
  `sysctl-write kern.tcsm_enable`. Scoped and opt-in — never a blanket open — and
  the `kern.proc.pid.` read is emitted after the env-leak deny so the browser's own
  process info is readable while other processes stay denied. Linux refuses
  `--browser` (macOS concept). Without these headless Chromium SIGSEGVs at startup.
- **Ancestor metadata under a carved read grant (macOS)**: when a read-deny covers
  an ancestor of the territory (e.g. `/private/tmp` above the repo), the ancestor
  directory NODES are now `file-read-metadata`-readable, so a tool can `lstat`/
  `stat` them to reach the paths it is allowed (Node failed with
  `EPERM lstat('/private/tmp')` before) — contents stay denied. Matches
  sandbox-runtime.
- **Headless-browser Mach rendezvous (macOS)**: `--settings` maps
  `network.allowMachLookup` and the new `allowMachRegister` (sandbox-runtime's
  `*`-suffix = name prefix) onto scoped Seatbelt `(allow mach-register
  (global-name-prefix …))` rules — never a blanket `(allow mach-register)`.
  Chromium/Chrome headless register a `MachPortRendezvousServer.*` service their
  child processes look up; without register the browser dies at startup. Mach is a
  Darwin primitive, so the Linux backend refuses these fields (apply-or-refuse).
- **`--private-tmp` for headless browsers**: creates a run-private temp dir,
  exports it as `TMPDIR`, makes it writable, and (macOS) scopes AF_UNIX bind/connect
  to it — `(allow network-bind/outbound (… unix-socket (subpath …)))`. Playwright
  publishes its browser control socket under `$TMPDIR`, so it lands in the
  run-private dir instead of the shared temp where other runs' sockets live; no
  Playwright internals are needed (only `TMPDIR` is set). Torn down after the run.
  Verified on Linux and macOS (a socket inside the dir works; binding outside is
  denied on macOS).
- **Attributable denials on macOS**: every deny carries `(with message
  "CMD64_…_SBX")` so a kernel denial is traceable in the unified log even after
  the process exits (matches sandbox-runtime's `generateLogTag`/`renderRule`).
- **Differential corpus for apply-fully-or-refuse (ADV-08)**: `cli/tests/
  settings_corpus.rs` drives the real binary with `explain --settings` over valid
  and invalid patterns (literals, single-char classes, any-depth covered/uncovered
  by the handoff set, globs in allow rules, per-domain deny, and a single-`*` glob)
  and asserts each is applied (exit 0) or refused (exit 2) — never silently
  widened. The single-`*` case is OS-differential (macOS regex applies, Linux
  refuses) and the test asserts both are non-permissive. 9/9 on Linux and macOS.

### Conformance (`tartaros-bench`)
- 31-scenario corpus; PASS / VIOLATION / CONTROL_BROKE / INFRA_ERROR / SKIPPED /
  **UNSUPPORTED**; exits non-zero on any failure.
- **Coverage gate (ADV-05)**: the scorecard prints `coverage: ran/applicable` and
  the JSON carries the host capability stamp + skipped/unsupported counts, so a
  green exit is never misread as a full certification. `--require-caps
  landlock,cgroup,userns` makes a release run FAIL on a host missing any demanded
  capability, instead of passing with scenarios silently UNSUPPORTED.
- **Mutation testing** (`--mutate`): removing a protection must flip ≥1 scenario.
- Self-describing **environment + host-capability stamp** in the report.
- **`--perf`** startup-overhead benchmark.
- Randomized **fuzz** property-test of the policy compiler (safety +
  monotonicity over random trees).

### CLI & distribution
- `run`, `explain`, `version`, `help`; TOML `--config`.
- Builds as a fully **static musl binary** (no glibc) for distroless / minimal
  containers.

### Performance
- Per-launch overhead p50 ≈ **+5.6 ms** (minimal policy) / **+8.8 ms** (hardened
  tier) over an unsandboxed launch (adaptive supervisor poll).

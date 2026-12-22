# Roadmap

What comes next, and why it matters to the person running the agent. Each item
lands in [`CHANGELOG.md`](CHANGELOG.md) together with a corpus scenario that proves
it. The rule doesn't change: a capability ships with its test, or it doesn't ship.

## Road to 0.1.0-beta.1

Beta means the interface stops moving under you. From beta.1 on, a change that
breaks a flag, a policy file or `explain --json` first ships a deprecation
warning for at least one release. Beta.1 ships when all of these hold:

- [x] **Frozen interface.** The CLI flags, the policy file format, the exit
      codes, the `explain --json` schema and the effect log are written down in
      [`docs/interface.md`](docs/interface.md), with JSON Schemas in
      [`docs/schema/`](docs/schema/), and `cli/tests/interface.rs` fails on an
      unannounced change (0.1.0-alpha.36). The release clock of the other items
      starts there.
- [ ] **Measured toolchain compatibility** (below, under Now) is published.
- [ ] **CI you can trust.** Green on Linux and macOS without reruns for two
      releases in a row.
- [ ] **Quiet defaults.** Two releases in a row with no `Changed` entry that
      breaks an existing setup.
- [ ] **Real use.** Two to three weeks of pilot use with no new bug in the
      corpus areas.

Not required for beta.1: the Windows backend (stays preview), the microVM
backend, learn mode, and Linux hosts without user namespaces where
`tartaros setup apparmor` is not an option (documented in
[`docs/limits.md`](docs/limits.md)).

## Now — next release

- [ ] **Linux without user namespaces.** *The same protection on a stock
      Ubuntu.* Ubuntu 23.10 and later restrict unprivileged user namespaces by
      default, so tartaros falls back to the Landlock carve there. Measured as a
      non-root user on such a host (alpha.19 took it from 5 to 2): 2 corpus attacks get through (an ancestor
      rename around a read deny inside a root, an absent top-level `.mcp.json`)
      and 8 legitimate controls break. `tartaros setup apparmor` (0.1.0-alpha.25)
      takes such a host to the full mode with one root command. What is left is
      the host where that is not an option; closing the two with the carve alone
      withholds whole roots and breaks more controls, so it needs another
      mechanism; until then they are in [`docs/limits.md`](docs/limits.md) with
      their workarounds.
- [ ] **Measured toolchain compatibility.** *A sandbox that doesn't break my
      tools.* A `compat` corpus that runs real tools confined on both OS and
      publishes the result: Go binaries using macOS TLS (`gh`, `terraform`),
      `git` over SSH, Playwright/Chromium, interactive TUIs, `java`/`dotnet`
      builds, package-manager caches, git worktrees, and Claude Code / Codex on
      Linux (Claude Code on macOS is already measured). Each tool gets a pass/fail
      row and the exact grant it needs.
- [ ] **Denial attribution on Linux at run time.** *Tell me what was blocked
      and why, as it happens.* `tartaros why` already answers from the policy on
      every backend. Next is tagging each real denial in the effect log with its
      rule, as macOS does: Landlock audit records on kernels that have them, an
      EPERM-correlating probe on older ones.
- [ ] **Disk quota for writable roots.** *An agent shouldn't be able to fill my
      disk.* A size cap per writable root (a size-limited tmpfs or loop mount,
      or project quotas where the filesystem supports them).

## Next

- [ ] **microVM backend, phase 2 (Firecracker).** *A real VM, not a shared
      kernel.* Phase 1 is validated: the policy compiles to an OCI bundle and the
      corpus passes 20/20 under gVisor (`runsc`). Phase 2 adds a guest kernel and
      rootfs, virtio-fs shares, the egress broker over vsock, and VM-size resource
      caps. See [`docs/microvm-backend.md`](docs/microvm-backend.md).
- [ ] **Path-scoped unix sockets on Linux.** `network.allowUnixSockets` with
      paths works on macOS; Linux refuses the policy (exit 125) because its
      seccomp filter for `AF_UNIX` is all or nothing. Use Landlock's unix-socket
      right where the kernel has it, keep refusing where it doesn't, and have
      `explain` and `why` say which case applies.
- [ ] **Learn mode.** *Don't make me write the policy by hand.* Run once in
      observe mode, collect what the agent touched from the effect log, and
      propose the smallest policy that would have allowed it.
- [ ] **Windows, native (not WSL): what's left.** *The same sandbox on every
      machine.* `tartaros run` already dispatches to the native backend, and
      egress goes through the broker (see [`docs/limits.md`](docs/limits.md)).
      Still missing: effect-log collectors, so `--log` records on Windows, and
      HTTPS through Schannel under the `sandbox-user` tier, which Windows refuses
      to the restricted token today.
- [ ] **Not-yet-existing handoff paths under the bind-mount strategy (Linux):
      what's left.** Absent top-level handoff paths are held by a placeholder
      (alpha.7, alpha.18, alpha.21); a name nested below the root and a repository
      the agent creates during the run by the trust-handoff guard (0.1.0-alpha.30, and
      `git init`/`git clone` in a writable root since 0.1.0-alpha.32; Linux 5.9+, `--allow-nested-handoff` turns it off). Still open: kernels older
      than 5.9, and making the guard cheaper (about 60 µs per name made).
- [ ] **Create-at-root on hosts with no user namespaces at all.** Where
      AppArmor is what restricts them, `tartaros setup apparmor` (0.1.0-alpha.25). A
      minimal packaged helper for the rest (`unprivileged_userns_clone=0`,
      `max_user_namespaces=0`).
- [ ] **More trust-handoff paths.** Shell rc files, editor task files
      (`.vscode/tasks.json`), virtualenv interpreters, `git` fsmonitor, and CI
      configuration beyond `.github/workflows`.
- [ ] **Landlock ABI probe.** *The most the kernel can give, not a fixed v5.*
      Request the highest ABI the kernel offers. On v6 and later, scope signals
      and abstract unix sockets, so a host without user namespaces still keeps
      the agent from signalling the user's other processes; on v2–v3,
      `Refer`/`Truncate` hardening.
- [ ] **Copy-on-write writable roots.** *Review what the agent wrote before it
      lands.* Writes go to a layer of their own and are committed or discarded
      when the run ends; `--snapshot` stays for undoing after the fact.
- [ ] **Strict teardown on macOS.** Reap daemons that leave the process group
      (`setsid`) the way `cgroup.kill` does on Linux.

## Later

- [ ] **Policy as capabilities, not paths.** Evolve `Policy` from paths toward
      named capabilities (a repo, a registry, an API) that compile per backend.
- [ ] **Command rules.** Optional prefix rules (`git push`, `rm -rf`) as a
      guardrail on top of the policy, stated as such: they narrow what a trusted
      agent does by mistake, they are not a boundary.
- [ ] **More cross-sandbox comparisons.** OpenShell, Fence, Sandlock, and the sandbox-runtime
      column of `comparison/compare.sh` running in CI.

## Shipped

Signed releases, workspace snapshots with rollback (`run --snapshot`,
`tartaros rollback`) and `tartaros why` shipped in 0.1.0-alpha.18. An SBOM
with each binary, `--mutate` coverage for trust-handoff, and
chmod/chown/utimes/xattrs held outside the roots on Linux without namespaces
shipped in 0.1.0-alpha.19. Any-depth `denyWrite` patterns held rather than taken
as covered by name, linked worktrees in the trust-handoff set, and Ctrl-C passed
on to the agent shipped in 0.1.0-alpha.20. Parallel runs on Linux that no
longer stop each other, and an absent write deny held by a placeholder instead of
the carve, shipped in 0.1.0-alpha.21. A read-denied directory inside a writable
root hidden rather than left listable shipped in 0.1.0-alpha.22. Runs set up while
another removes the paths they protect, planned again instead of failing, shipped
in 0.1.0-alpha.23. Programs that read preferences starting on macOS shipped in
0.1.0-alpha.24. Placeholders git does not see and `tartaros setup apparmor` shipped in
0.1.0-alpha.25. Passing `AGENT_ID` through and scratch roots (`--handoff-scratch`) shipped in
0.1.0-alpha.26. Listening ports (`--listen`), AF_UNIX denied by default on Linux and goose's
project surfaces in the trust-handoff set shipped in 0.1.0-alpha.27. Git over SSH through the egress
broker and credential locations unreadable in every profile shipped in 0.1.0-alpha.28. The trust-handoff
guard for absent names at any depth and domain egress scoped without root (NET-01) shipped in 0.1.0-alpha.30. The guard on aarch64 renames, `.git/commondir` as a trust-handoff name
and `git init` inside a writable root shipped in 0.1.0-alpha.32. Each write deny listed under
`confinement.readonly` in `explain --json` shipped in 0.1.0-alpha.33. A startup that no longer reads exempt
and scratch directories shipped in 0.1.0-alpha.34, and a trust-handoff walk that makes rules only for what
exists, so a large workspace starts in seconds instead of minutes, in 0.1.0-alpha.35. The written, versioned
interface ([`docs/interface.md`](docs/interface.md)), with its JSON Schemas and the exit codes of `env` and
`timeout`, shipped in 0.1.0-alpha.36. On macOS, `--log` recording each denied read and write with the rule
that denied it, and the run's Seatbelt profile closed to the agent, shipped in 0.1.0-alpha.37. On Linux, a
trust-handoff guard that no longer runs out of file descriptors in a long run shipped in 0.1.0-alpha.38. The
details are in the [changelog](CHANGELOG.md).

## How to help

The fastest way in is a **new corpus scenario**: one TOML file with an attack, a
legitimate control, and an assertion on the real effect. A scenario that fails
today is the best bug report there is. See [`security-bench/`](security-bench/).
Results from other kernels and distros are just as welcome.

The full history of what was built, measured and corrected along the way is in
[`docs/journal/2026-10-development-log.md`](docs/journal/2026-10-development-log.md).

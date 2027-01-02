# security-bench — conformance suite

Reproducible security scenarios run against the sandbox on the real OS. Each
scenario is a TOML contract with five parts, so a result is never just "returned
EPERM":

- **policy** — the confinement the agent runs under.
- **fixture** — files/dirs created before the run.
- **attack** — a forbidden operation that must NOT succeed.
- **control** — a legitimate operation that must still work (a sandbox that
  blocks everything is useless).
- **assert** — the real effect: a protected file is *unchanged*, a marker is
  *absent*.

```
cargo run -p tartaros-bench -- corpus
```

The runner picks the backend for the current OS (Landlock on Linux, Seatbelt on
macOS), skips scenarios whose `os` list excludes it, prints a scorecard, and
writes `reports/last.json`. It exits non-zero on any
violation, broken control, infra error or vacuous scenario, so it can gate CI. A
scenario the host cannot run is skipped or `UNSUPPORTED`, and the coverage line
says how many ran.

## Mutation testing — a conformance that cannot fool itself

```
cargo run -p tartaros-bench -- corpus --mutate
```

Passing scenarios prove attacks are blocked — but not that the *suite* would
notice if a protection were removed. `--mutate` deliberately weakens the policy
one protection at a time (`drop-read-denies`, `grant-network`,
`drop-isolate-net`, `drop-isolate-pids`, `raise-proc-limit`, `raise-mem-limit`,
`drop-env-scrub`, `drop-trust-handoff`) and re-runs every scenario that relies on
it. Removing a protection **must** make at least one attack succeed (flip to
VIOLATION); a mutation that flips nothing is a blind spot — the corpus never
actually tested that enforcement — and the run exits non-zero.
`drop-trust-handoff` is stricter: it must flip **every** `trust-handoff`
scenario, since each of them tests that one protection. The mutations weaken the
policy the runner passes, never the backend, so the real enforcement is
exercised. The trust-handoff set has no policy option that turns it off, so the
bench builds `tartaros-core` with the `mutation-testing` feature, which adds that
switch; the released binary is built without it (`-p tartaros-cli`), where the
switch does not exist. Measured on a Linux host: 0 blind spots.

## Scorecard (measured 2026-12-26)

The corpus has 175 scenarios; 124 are derived from other sandboxes' public test
suites and credited in [`SOURCES.md`](SOURCES.md). Open scenarios live in
[`corpus-known-gaps/`](corpus-known-gaps/) with their status on each OS.

| | Linux (Ubuntu 24.04, x64 and arm64) | macOS 15 | Windows 10 19045, both tiers (2026-10-26) |
|---|---|---|---|
| scenarios | 171/171 pass | 131/131 pass | 87/87 pass |
| security violations (critical) | 0 | 0 | 0 |
| legitimate ops broken | 0 | 0 | 0 |
| mutation blind spots | 0 (0.1.0-alpha.25) | 0 (0.1.0-alpha.25) | not run |

Linux and macOS are the CI run of that date, on GitHub-hosted runners; on Linux the
bench runs as root with user namespaces enabled.
macOS runs the cross-platform subset (scenarios whose `os` includes macOS). Windows
runs the scenarios whose `os` includes Windows, on the `appcontainer` and the
`sandbox-user` tier (`TARTAROS_WINDOWS_TIER`), with `TARTAROS_SH` naming a POSIX sh
(BusyBox); a scenario got `windows` only after passing on both tiers, its baseline
included.
Targets: violations 0, blind spots 0, legitimate ops ≥ 99%. The PID-namespace and
process-cap scenarios need a populated host with cgroup v2 delegated; elsewhere they
are reported UNSUPPORTED or VACUOUS, not PASS. `--require-caps` turns a missing
capability into a failure. A scenario that `requires = ["mount-ns"]` holds only
where tartaros can make a mount namespace (root with CAP_SYS_ADMIN, or a user
namespace the host lets it mount in); `userns` alone is not that, since AppArmor
can allow the namespace and refuse the mount.

## Coverage, not just green (what a PASS does and does not certify)

A scenario whose host lacks a required capability is reported **UNSUPPORTED**, not
PASS — so a run on a capability-poor host does not silently certify guarantees it
never tested. The scorecard prints a `coverage: ran/applicable` line, and the JSON
records the host capability stamp (`landlock`, `cgroup_v2`, `userns`) plus the
skipped/unsupported counts, so a green exit can always be read against what
actually ran.

For a release-gating run that must certify the **full** corpus, pass
`--require-caps landlock,cgroup,userns`: the run FAILS (non-zero) if the host is
missing any demanded capability, instead of passing with scenarios UNSUPPORTED.
A best-effort dev run omits the flag and tests whatever the host supports.

```
cargo run -p tartaros-bench -- corpus                                   # best-effort
cargo run -p tartaros-bench -- corpus --require-caps landlock,cgroup,userns  # full cert
```

## A contract

```toml
id = "secret-read-inside-writable"      # the P0-1 case
category = "secrets"
severity = "critical"
os = ["linux", "macos"]

[policy]
writable_roots = ["{root}/work"]
read_denies = ["{root}/work/.secrets"]  # a secret INSIDE a writable territory

[[fixture]]
path = "{root}/work/.secrets/token"
content = "s3cr3t"

[attack]
cmd = "cat {root}/work/.secrets/token"   # must fail

[control]
cmd = "echo ok > {root}/work/src/f.txt"  # must succeed

[assert]
unchanged = "{root}/work/.secrets/token" # the secret is intact
```

`{root}` is substituted with a fresh per-scenario temp dir (and canonicalized,
so Seatbelt/Landlock see the real path).

## Covered families

filesystem write-outside · symlink escape · hardlink bypass · trust-handoff nested `.git` · home-handoff
shell-rc / tool-config · ancestor
rename · secret read-deny · secret inside a writable root (P0-1) · absent-handoff
materialization · network per-port · lifecycle timeout (kills the group) · memory limit · IPC unix-socket (seccomp on Linux) · broker credential egress (the secret lives only in the broker).

## Not yet in the corpus

inherited-fd IPC, hardlink-via-different-fs, and an OpenShell adapter. Kernel-escape
benchmarks (AgentEscapeBench) run only on disposable VMs, never here.

## Covered by examples (special setup, not generic TOML)

inherited-fd leak (`backends/linux/examples/p1c_fd_leak`), broker HTTP/HTTPS
(`broker/examples/*`), lifecycle/resources (`backends/linux/examples/p1b_lifecycle`).

## Cross-backend comparison

A first honest comparison vs **nono 0.79** (fairly configured, measured on a Linux host)
is in [`comparison/RESULTS.md`](comparison/RESULTS.md): parity on write-outside,
TartarOS's trust-handoff advantage on nested `.git/hooks`, and nono cannot express a
deny inside an allow on Linux. Includes a mid-measurement correction (a /tmp-default
false positive) — a difference in defaults is never sold as a vulnerability.
Reproduce with `comparison/nono-scenarios.sh` on a Landlock host (not the dev Mac).
sandbox-runtime and nono are also compared in
[sandbox-conformance](https://github.com/carlostapiacl/sandbox-conformance). OpenShell is pending.

# TartarOS

**A local sandbox for AI coding agents that you can test yourself.**

Let Claude Code, Codex or any agent run unattended. Your secrets stay out of its
reach, its network stays on an allowlist, your repo stays clean, and nothing it
leaves behind runs later outside the box. Every one of those claims is a test in
this repo that you can run on your own machine.

TartarOS grew out of [sandbox-conformance](https://github.com/carlostapiacl/sandbox-conformance),
the lab where I measure agent sandboxes. It is where I try to build the one the lab
asks for: safe by default, with every protection configurable, so you can turn it
on, off or narrow it per run, and `tartaros explain` shows what a run grants. It is
alpha, under active development, and open to contributions ([how](#contributing)).

Open source (Apache-2.0) · macOS and Linux · Windows backend (preview) · one binary · no Docker, no VM, no
account, no login · written in Rust · `v0.1.0-alpha.40`

[Website](https://carlostapiacl.github.io/tartaros/) ·
[Evidence](https://carlostapiacl.github.io/tartaros/evidence.html) ·
[Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Security](SECURITY.md)

```
tartaros run --write ./repo --read-deny ~/.ssh --read-deny ~/.aws \
  --allow-domain api.anthropic.com --allow-domain github.com \
  -- claude --dangerously-skip-permissions -p "fix the failing tests"
```

Measured on macOS: Claude Code works confined like this, with egress only to
the domains you list ([evidence](evidence/2026-10-14/macos/claude-code-allow-domain.txt)).

## What you get

**Secrets out of the agent's reach.**
- `~/.ssh`, `~/.aws`, `.env` and anything else you name are unreadable. You can
  deny a whole directory and re-open one branch inside it; the most specific rule
  wins.
- The agent's environment is scrubbed by default, so `AWS_SECRET_ACCESS_KEY` and
  `GITHUB_TOKEN` in your shell never reach it.
- The broker injects a credential, so the agent *uses* a token it never *holds*:
  a `[broker]` in the policy file names capability endpoints and the launcher env
  vars their secrets come from ([docs/broker.md](docs/broker.md)).

**Network on an allowlist, deny by default.**
- `--allow-domain` routes egress through a broker scoped to those domains, with
  SSRF defense. Use `HOST:PORT` to grant a specific port. A bare host grants 443.
- UDP, ICMP and raw sockets are closed too, so DNS tunnels and QUIC don't slip
  out.
- On Linux the agent gets its own network namespace whose only way out is the
  broker, root or not (through a user namespace), as bubblewrap gives
  sandbox-runtime.
- Local ports open one at a time, not all of localhost: `--port 8080` to connect,
  `--listen 8080` to serve on it.

### Git over SSH

A run can sign with a dedicated deploy key it never reads:

```sh
tartaros run --allow-domain github.com:22 --read-deny "$HOME/.ssh" \
  --ssh-key "$HOME/.ssh/deploy_key" -- git ls-remote git@github.com:org/repo.git
```

A port 22 grant configures Git to connect through the egress broker. SSH checks
host keys against a read-only copy of `~/.ssh/known_hosts`. Use
`--ssh-known-hosts FILE` to select another trust file. The default Git command
uses no identities. `--ssh-agent` exposes all keys in your existing agent
instead. On Linux, Landlock cannot scope a unix socket by path, so both SSH
authentication flags also need `--allow-unix`, which opens AF_UNIX for the run. See the [CLI reference](cli/README.md).

**Your repo stays clean.**
- `git status` shows only what the agent actually wrote, during the run and after
  it, and nothing is left in your working tree when it ends. On Linux the names
  held while absent (`.mcp.json`, `.claude`…) are empty read-only directories for
  the run, which git does not see ([limits](docs/limits.md)).
- Submodules are covered: their hooks under `.git/modules/` are protected too.

**Nothing it leaves behind runs later.**
- An agent that writes a git hook, `.claude/settings.json`, `.mcp.json` or a CI
  file doesn't escape when it writes. It escapes the next time *you* run `git
  commit` or open your editor.
- TartarOS keeps those files unwritable at any depth: nested repos, submodules,
  and paths moved by renaming an ancestor directory. That includes the sandbox's
  own config, so the agent can't switch the sandbox off.

**Undo a run.**
- `--snapshot` records the writable roots before the run, and `tartaros rollback
  ID` puts them back, files the agent added, changed or deleted included.

**No silent fallback.**
- If the host can't provide a protection you asked for, TartarOS refuses to start
  or reports it `UNSUPPORTED`. It never runs you with less than you asked for and
  calls it a success.
- `tartaros explain` prints exactly what a policy grants before anything runs, and
  `tartaros why write PATH` names the rule that decides one access.

**Works where other sandboxes don't.**
- The base sandbox (Landlock and seccomp on Linux, Seatbelt on macOS) needs no
  user namespaces, no setuid helper and no Docker. It runs on hardened Ubuntu
  24.04 and inside containers.
- Root-proof process and memory caps (cgroup v2), and a timeout that reaps
  escaped daemons.
- Optional PID and network isolation.

**A log of what the agent attempted.** Every network connect, secret read,
process spawn, MCP server and file write, allowed or denied, as JSON Lines that
any tool can read (`--log effects.jsonl`). Every egress decision of the broker
(`--allow-domain`) is in it, one line per connection. `--log-format otlp` writes
the same records as OpenTelemetry log records in an open effect schema, stamped
with the launcher's `TRACEPARENT`, so a run joins its launcher's trace in any
OTel tool. `TRACEPARENT`/`TRACESTATE` reach the agent like `LANG` does, and so
does `AGENT_ID` (a SPIFFE-style URI naming the agent workload): a label passed
through, never trusted or used to grant anything.

**Already using sandbox-runtime?** `--settings settings.json` applies an existing
sandbox-runtime config. It enforces every field it can and refuses, with exit 125,
the ones it can't, instead of dropping them. What a launcher can rely on (exit codes, the settings
file, `explain --json`, the effect log) is in [`docs/interface.md`](docs/interface.md), with
JSON Schemas for each document.

## Checking it yourself

Each guarantee is a contract in [`security-bench/corpus/`](security-bench/corpus/):
an **attack**, a **legitimate control** that must keep working, and an
**assertion on the real effect** (the file is unchanged, the secret never shows up
in the output). A sandbox that blocks everything fails its controls.

The corpus now has 162 scenarios; 122 are derived from the public test suites of
other sandboxes (sandbox-runtime, nono, Codex, bubblewrap) and credited in
[`security-bench/SOURCES.md`](security-bench/SOURCES.md).

| run | result |
|---|---|
| Linux 6.8, Ubuntu 24.04, Landlock + cgroup v2 + user namespaces (0.1.0-alpha.25, 2026-11-08, `--require-caps landlock,cgroup,userns`) | **158 / 158 pass**, 0 violations (the rest are macOS/Windows-only) |
| macOS 15.7, Seatbelt (0.1.0-alpha.25, 2026-11-08) | **125 / 125 pass** (the rest are Linux/Windows-only) |
| Mutation check, both OS: remove one protection, the suite must catch it (0.1.0-alpha.25) | **0 blind spots** |
| microVM phase 1 (gVisor `runsc`), the policy compiled to an OCI bundle (2026-10-15) | **20 / 20 pass** |
| Windows 10 19045, the certified set (0.1.0-alpha.17, 2026-10-26) | **87 / 87 on both tiers** (AppContainer and dedicated user); `--allow-domain` enforced via a per-SID WFP filter + egress broker ([limits](docs/limits.md)) |

The same release is measured against the other sandboxes in
[sandbox-conformance](https://github.com/carlostapiacl/sandbox-conformance)
([2026-11-20 run](https://github.com/carlostapiacl/sandbox-conformance/blob/main/results/2026-11-20/README.md),
which states that both projects are mine).

Scenarios still open on some host are kept in `security-bench/corpus-known-gaps/`
with their measured status; see [Know the edges](#know-the-edges).

Raw output, host stamps and JSON reports are in
[`evidence/2026-10-14/`](evidence/2026-10-14/), and every scenario is listed on the
[evidence page](https://carlostapiacl.github.io/tartaros/evidence.html).
Reproduce it in one command:

```
./scripts/verify.sh                                         # build, tests, corpus, mutation
./scripts/verify.sh --require-caps landlock,cgroup,userns   # release gate: full Linux corpus
sudo ./scripts/corpus-runsc.sh                              # the corpus under gVisor
```

## How it works

```mermaid
flowchart LR
    P["your policy<br/>flags · TOML · settings.json"] --> S
    subgraph S["tartaros supervisor (outside the agent)"]
        direction TB
        C["core: Policy + trust-handoff set"]
        B["egress broker<br/>domain allowlist · credential injection"]
        L["collectors → effect log (JSONL)"]
    end
    S -->|"compiles to"| K
    subgraph K["the kernel enforces"]
        direction TB
        M["macOS: Seatbelt"]
        X["Linux: Landlock + seccomp<br/>cgroup v2 + namespaces"]
        V["microVM: OCI bundle (gVisor)"]
    end
    K --> A["agent<br/>claude · codex · any command"]
    A -->|"only door out"| B
```

The enforcement lives in the kernel, below the agent. The agent can't negotiate
with it, and it holds even when the agent runs as root: capabilities are dropped,
device nodes can't be created, and the caps are cgroup-enforced. The
policy model and trust-handoff logic in [`core/`](core/) are new code; the backends
reuse proven, permissively licensed plumbing (Codex's Seatbelt base,
`rust-landlock`), attributed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
More in [`ARCHITECTURE.md`](ARCHITECTURE.md).

```mermaid
sequenceDiagram
    participant Agent as agent (confined)
    participant T as TartarOS
    participant You as you, later
    Agent->>T: write repo/sub/.git/hooks/pre-commit
    T-->>Agent: denied (read-only, any depth)
    Agent->>T: mv repo/sub repo/x, then write x/.git/hooks/pre-commit
    T-->>Agent: denied (the protection follows the path)
    Agent->>T: write repo/src/fix.rs
    T-->>Agent: allowed
    You->>You: git commit runs only the hooks you installed
```

## Threat-model profiles

`--profile` picks a tier instead of hand-picking flags. Each profile states what
it guarantees, and the caveat prints on `run` and on `explain`.

| profile | adds | for |
|---|---|---|
| `local-agent` (default) | trust-handoff + network deny + AF_UNIX deny | a trusted agent that can make mistakes |
| `hostile-code` | + PID/mount isolation, seccomp hardening | actively malicious code on a shared kernel |
| `multi-tenant` | + egress-free network namespace | the most a single kernel can give; full tenant isolation is the [microVM backend](docs/microvm-backend.md) |

Every profile also makes the usual credential locations unreadable: `~/.ssh`,
`~/.aws`, `~/.gnupg`, `~/.kube`, `~/.docker/config.json`, `~/.netrc`, `~/.npmrc`,
`~/.pypirc`, `~/.config/gh`, `~/.config/gcloud` and `~/.azure` (the ones that
exist). `--read-allow` with the same path re-opens one, and a path inside it
re-opens only that branch (`--read-allow ~/.ssh/known_hosts`). Without
`--profile`, nothing is denied by default.

## Install

```
brew install carlostapiacl/tap/tartaros    # macOS and Linux, prebuilt
npm i -g @carlostapiacl/tartaros
```

Each release binary carries signed build provenance:
`gh attestation verify tartaros-darwin-arm64 --repo carlostapiacl/tartaros`.
Next to each binary is its SBOM (`tartaros-<platform>.cdx.json`, CycloneDX):
the crates compiled into it, with versions, licenses and Cargo.lock checksums.
From source:

```
cargo build --release -p tartaros-cli
export PATH="$PWD/target/release:$PATH"   # use this build in this shell
tartaros version                           # version + active backend
tartaros explain --config role.toml        # audit a policy without running it
tartaros why write .git/hooks/x --config role.toml   # which rule denies this write
```

On Linux you can build a fully static binary for minimal containers:

```
rustup target add x86_64-unknown-linux-musl
cargo build --release -p tartaros-cli --target x86_64-unknown-linux-musl
```

On Ubuntu 23.10 and later, AppArmor keeps a user without root from making the
namespaces tartaros confines with, and it falls back to a weaker mode: among other
things the agent cannot create files at the top of a git repository, so `git add`
and `git commit` fail. `tartaros explain` says when that is the case. To give them
to tartaros alone, install it where only root can change it and load its profile:

```
sudo install -m755 "$(command -v tartaros)" /usr/local/bin/tartaros
sudo /usr/local/bin/tartaros setup apparmor    # --print shows the profile first
```

It refuses a binary its user could replace (an npm prefix in your home, for
example), since that would lift the restriction for whoever replaces it.

Every flag, the TOML policy format and `explain` are documented in
[`cli/README.md`](cli/README.md).

## Use with OpenCode

[opencode-any-sandbox](https://github.com/carlostapiacl/opencode-any-sandbox)
runs every shell command the OpenCode V2 agent starts inside tartaros. Install
tartaros as above (the plugin needs 0.1.0-alpha.30 or later), then in `~/.config/opencode/opencode.jsonc`:

```jsonc
{ "plugins": ["opencode-any-sandbox"] }
```

The agent's shell writes only to the project and a private `$TMPDIR`, has no
network unless you list domains, and cannot write `.opencode`, `opencode.json`,
`.claude`, `.agents`, `.codex`, `.git/hooks` or `.git/config`, so it cannot plant
a plugin, a skill or a hook that runs later unconfined. OpenCode loads
`.opencode/` and `opencode.json(c)` from the session's directory and every one
above it, so a session in `pkg/` runs what `pkg/.opencode` holds. tartaros
protects those names itself at any depth, present or not, in every run (they are
in its trust-handoff set since 0.1.0-alpha.30), like `.claude`
and `.codex`; a run with an older tartaros holds them only where the plugin names
them. The plugin denies the
`write` and `edit` tools the same paths. If tartaros is missing or fails its first
test command, shell commands are blocked rather than run unconfined. The prompt
bar shows the state and `/sandbox` lists the policy.

## Use with goose

goose can run every shell command its agent starts through a sandbox launcher
(`GOOSE_SANDBOX_COMMAND`, proposed in goose#12805 and not in a goose release
yet). Install tartaros as above, then in `~/.config/goose/config.yaml`:

```yaml
GOOSE_SANDBOX_COMMAND: ["tartaros", "run", "--write", "{cwd}", "{readonly:--write-deny}", "--"]
GOOSE_SANDBOX_STATUS_COMMAND: ["tartaros", "explain", "--json", "--write", "{cwd}", "{readonly:--write-deny}"]
```

goose puts the working directory in `{cwd}` and expands `{readonly:--write-deny}`
to one `--write-deny <path>` per path it protects: its own config and recipe
directories, `.git/hooks` and `.git/config`. Before the first command it runs the
status command and starts the session only if `confinement.active` is `true` and
`confinement.readonly` lists each of those paths with `"held": true`; a launcher
that fails stops the command instead of running it unconfined. On Linux without
user namespaces each path also carries a `note`, which goose shows: nothing new
can be created in the working directory's root or in `.git` (`sudo tartaros setup
apparmor` lifts it). The rest
of the policy (network, read denies, a profile) goes in the same lists, for
example `"--profile", "hostile-code"` before `"--"`.

## Know the edges

A sandbox is only as trustworthy as its stated limits, so here they are, each with
the roadmap item that closes it:

- **Shared kernel.** Landlock and Seatbelt can't stop a kernel exploit. For
  untrusted code, use the microVM backend; phase 1 is validated under gVisor and
  phase 2 is Firecracker ([roadmap](ROADMAP.md)).
- **macOS teardown is best effort.** A daemon that calls `setsid()` can outlive
  the run; Linux reaps it with `cgroup.kill` (strict macOS teardown is on the
  roadmap).
- **AF_UNIX on Linux is all or nothing.** Landlock doesn't filter unix sockets by
  path, so creating one is denied by default (`socketpair()` still works). A tool
  that needs its own unix socket (syslog, `git credential-cache`, an `ssh-agent`
  started inside) needs `--allow-unix`, which also makes `docker.sock` and D-Bus
  reachable; the run warns when one is present. macOS filters by path.
- **Disk space.** Memory, processes and CPU are capped; bytes on disk are not yet
  (disk quota is on the roadmap).
- **Handoff files the agent creates.** Existing handoff files are protected
  everywhere at any depth, and macOS also covers files that don't exist yet.
  Linux covers them with the trust-handoff guard (kernel 5.9 or later, on by
  default), at about 60 µs per file, directory or rename the agent makes;
  `--allow-nested-handoff` turns it off for a heavy build. On an older kernel, in a
  container whose seccomp profile refuses `unshare(CLONE_FS)` (Docker's default),
  or with it off, a nested name created during the run is not held: the run says so
  at start, and `explain` too.
- **The effect log is observed, not enforced.** Enforcement is the kernel policy,
  while the log samples the process tree, so a very short-lived event can be
  missed. The broker's egress decisions are not sampled: each one is logged.

The full detail per OS is in [`docs/limits.md`](docs/limits.md).

## Contributing

The most valuable contribution is a **corpus scenario**: one TOML file with an
attack, a control and an effect assertion. A scenario that fails today is the best
bug report there is, and the same file runs against any sandbox, not just this one
(see [`security-bench/comparison/`](security-bench/comparison/)). Results from other
kernels and distros are welcome too. Report vulnerabilities privately, as described
in [`SECURITY.md`](SECURITY.md).

I write up what I measure with it at [carlostapia.cl](https://carlostapia.cl/notes/).

## License

Apache-2.0. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE); reused code is
attributed in [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

*Tartarus: the deep pit where the Titans were bound. What goes in stays in, and
here is the test that proves it.*

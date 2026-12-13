# The tartaros interface

What a launcher, a script or a person can rely on from one release to the next. Everything here is
the contract; anything not listed (the text of `explain`, the wording of a message, the TOML policy
file) may change in any release.

The contract extends formats that already exist instead of inventing new ones: the policy file is
[sandbox-runtime](https://github.com/anthropic-experimental/sandbox-runtime)'s `settings.json`,
the exit codes are those of `env(1)`, `timeout(1)` and `docker run`, the reports are JSON Schema
2020-12 documents, and the effect log is JSON Lines or OpenTelemetry log records. What no existing
format covers (the trust-handoff set, per-request HTTP rules) lives under a name of its own.

## Versions and deprecation

- Each JSON document names its schema: `explain --json` carries `$schema` and `schema_version`, an
  effect event carries `v`. The schemas are published at
  `https://carlostapiacl.github.io/tartaros/schema/<name>/v<major>.json` and printed by
  `tartaros schema explain|settings|effect`.
- A minor version only adds fields. A reader ignores a field it does not know; `null` means unknown
  or not applicable, never "no".
- A change that breaks a reader (a flag, a settings field, a JSON field or an exit code removed,
  renamed or given a new meaning) first ships for at least one release as a deprecation: the old
  form keeps working, a `tartaros: deprecated:` line goes to stderr and the same notice is listed in
  `explain --json` `warnings`. Then it takes a new major schema version and a CHANGELOG entry under
  `Changed`.
- `tests/interface.rs` fails on any change to the surface below that is not made here too.

## Exit codes

`tartaros run` exits with:

| Code | Meaning |
|---|---|
| the command's | the command ran and exited with it |
| 128 + N | signal N ended the command |
| 124 | `--timeout` ran out and the run was killed |
| 125 | tartaros did not run the command: a bad command line, a policy this host cannot enforce, or a failure to start. The reason is on stderr; before a run, `explain --json` gives it in `confinement.refused` |
| 126 | the command was found and cannot be executed |
| 127 | the command was not found (looked up on the `PATH` the command gets) |

These are the codes of `env(1)`, `timeout(1)`, `chroot(1)` and `docker run`, so a launcher that
already handles them needs nothing new. 126 and 127 are decided before the run starts; a binary
the policy itself forbids reading fails inside the sandbox instead.

Every other subcommand exits 0, 1 (the answer is no, as `explain` for a policy `run` would refuse
or `why` for a denied access, or it failed) or 2 (bad command line).

Before 0.1.0-alpha.36 tartaros used 78 (policy refused), 2 and 1 for its own failures under `run`.

## The policy file: `--settings`

A sandbox-runtime settings file, read strictly: every field is enforced on this host, or the run is
refused (125) and `explain` says why. An unknown field is refused too, never dropped. Schema:
[`schema/settings/v1.json`](schema/settings/v1.json).

| Field | Meaning |
|---|---|
| `filesystem.allowWrite` | writable roots (concrete paths) |
| `filesystem.denyWrite` | paths or patterns never writable |
| `filesystem.allowRead` | paths re-allowed inside a read deny |
| `filesystem.denyRead` | paths never readable |
| `network.allowedDomains` | egress allowlist through the egress broker; `*.example.com` for subdomains, `localhost:N` for a loopback port |
| `network.deniedDomains` | refused unless empty (tartaros denies by default) |
| `network.allowUnixSockets`, `allowLocalBinding` | as in sandbox-runtime |
| `network.allowMachLookup`, `allowMachRegister` | macOS, as in sandbox-runtime |
| `network.tlsTerminate`, `credentials` | sandbox-runtime's masked credentials ([broker.md](broker.md)) |
| `tartaros.trustHandoff.allow` | trust-handoff names not protected in this run (`--allow-handoff`) |
| `tartaros.trustHandoff.exempt` | directories without trust-handoff protection (`--handoff-exempt`) |
| `tartaros.trustHandoff.scratch` | writable roots thrown away after the run (`--handoff-scratch`) |
| `tartaros.requestRules` | `[{host, methods, paths}]`: the HTTP requests allowed to a domain (`--allow-request`) |
| `$schema` | the schema URL, for an editor; not read |

tartaros's own fields are in one top-level `tartaros` object. sandbox-runtime ignores keys it does
not know inside `filesystem` and `network`, so a file read by both would lose them there without a
word; a reader that does not know `tartaros` skips one object, and a key sandbox-runtime adds later
cannot collide with ours. The places these fields had before 0.1.0-alpha.36
(`filesystem.handoffAllow`, `handoffExempt`, `handoffScratch` and `network.requestRules`) still work
in this release, with a deprecation notice.

The TOML file of `--config` is not part of the contract yet.

## Flags

`tartaros run` and `explain` take the same options. Names, and the same idea in the formats people
already know:

| tartaros | sandbox-runtime settings | Deno / Node | systemd |
|---|---|---|---|
| `--write DIR` | `filesystem.allowWrite` | `--allow-write` | `ReadWritePaths=` |
| `--read-deny PATH` | `filesystem.denyRead` | `--deny-read` | `InaccessiblePaths=` |
| `--read-allow PATH` | `filesystem.allowRead` | `--allow-read` | |
| `--write-deny PATH` | `filesystem.denyWrite` | `--deny-write` | `ReadOnlyPaths=` |
| `--allow-domain HOST[:PORT]` | `network.allowedDomains` | `--allow-net=host:port` | |
| `--port N` | `allowedDomains: ["localhost:N"]` | `--allow-net=localhost:N` | |
| `--listen N` / `--listen any` | `network.allowLocalBinding` (every port) | | `SocketBindAllow=tcp:N` |
| `--net` | | `--allow-net` | |
| `--allow-request SPEC` | | | |
| `--allow-unix` / `--deny-unix` | `network.allowUnixSockets` | | `RestrictAddressFamilies=~AF_UNIX` |
| `--isolate-net` | | | `PrivateNetwork=yes` |
| `--isolate-pids` | | | `PrivatePIDs=yes` |
| `--isolate-proc` | | | `ProtectProc=invisible` |
| `--seccomp-strict` | | | `SystemCallFilter=` |
| `--private-tmp` | | | `PrivateTmp=yes` |
| `--env KEY` | | `--allow-env=KEY` | `PassEnvironment=` |
| `--env KEY=VALUE` | | | `Environment=` |
| `--timeout SECS` | | | `RuntimeMaxSec=` |
| `--max-mem BYTES` | | | `MemoryMax=` |
| `--max-procs N` | | | `TasksMax=` |
| `--max-cpu SECS` | | | `LimitCPU=` |
| `--allow-handoff NAME` | `tartaros.trustHandoff.allow` | | |
| `--handoff-exempt DIR` | `tartaros.trustHandoff.exempt` | | |
| `--handoff-scratch DIR` | `tartaros.trustHandoff.scratch` | | |

The rest: `--settings FILE`, `--config FILE`, `--profile NAME`, `--role NAME`, `--strict`,
`--materialize`, `--allow-home-handoff`, `--allow-nested-handoff`, `--browser`,
`--mach-lookup-only`, `--ssh-key PATH`, `--ssh-agent`, `--ssh-known-hosts FILE`, `--inherit-env`,
`--allow-exposed-secrets`, `--snapshot`, `--snapshot-exclude NAME`, `--snapshot-max-bytes B`,
`--log FILE`, `--egress-log FILE`, `--log-format jsonl|otlp`. What each does: `tartaros help`.

## Before a run: `explain --json`

The answer to "would `run` confine this command here, and how?", with the same options as `run`
and without starting anything. Schema: [`schema/explain/v1.json`](schema/explain/v1.json).

- `confinement`: the launcher status contract of
  [goose#12805](https://github.com/block/goose/issues/12805). `active` is false exactly when `run`
  would exit 125, with the reason in `refused`; `engine` names the mechanism; `covers` is
  `process-tree` (the command and every process it starts); `readonly` lists each write deny with
  whether it is `held` and what holding it costs (`note`).
- `enforcement`: what holds on this host, one entry per protection: `code` (a stable dotted name
  such as `filesystem`, `network.tcp`, `limits.memory`, `trust-handoff.created`) and `level`
  (`guaranteed`, `best-effort`, `partial`, `off`, `unavailable`, `refused`, `info`), modeled on
  `systemd-analyze security --json`. `message` is for people and may change.
- `warnings`: the deprecations of this invocation.
- `filesystem`, `trust_handoff`, `network` (`egress` is `none`, `allowlist` or `any`), `ssh`,
  `isolation`, `environment` (variable names only, never a value), `limits`: the policy as data.

Exit 0 when `run` would run the command, 1 when it would refuse it.

## The effect log

`--log FILE` and `--egress-log FILE` write one event per line. With `--log-format jsonl` (default)
each line is a JSON object, schema [`schema/effect/v1.json`](schema/effect/v1.json):

```json
{"v":1,"ts":1760000000000,"role":"dev","axis":"network","action":"connect",
 "target":"8.8.8.8:53","direction":"outside","outcome":"denied","source":"net/proc"}
```

With `--log-format otlp` each line is an OpenTelemetry `ExportLogsServiceRequest` (the Collector
file exporter's shape) whose log record carries the same fields as `effect.*` attributes, stamped
with the launcher's `TRACEPARENT`. Axes, collectors and record modes: [CATALOG.md](../CATALOG.md).

For a SIEM, an event maps onto [OCSF](https://schema.ocsf.io/) as:

| tartaros | OCSF |
|---|---|
| `axis: file`, `secret` | File System Activity (class 1001) |
| `axis: network` | Network Activity (class 4001) |
| `axis: process` | Process Activity (class 1007) |
| `outcome: denied` | `action_id` 2 (Denied), `disposition_id` 2 (Blocked) |
| `outcome: allowed` | `action_id` 1 (Allowed) |
| `ts` | `time` |
| `target` | `file.path`, or `dst_endpoint` for network |

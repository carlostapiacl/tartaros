# Effect catalog — what we map

Everything an agent attempts toward the outside of its territory, by axis. The
effect log records each attempt (allowed, denied, or merely observed), so a
pattern like a port scan shows up as many events. This is the map; collectors
fill it in. `core::catalog` holds the shared classification so every collector
agrees on what counts as "outside".

## Independence (important)

- **The effect log is a neutral format (JSON Lines), not a dependency.**
  Collectors write it; anything reads it. See `core::effect::EffectEvent`.
- **Readers bring their own adapter.** TartarOS does not know who reads the log,
  and a reader does not need to link TartarOS — a SIEM, a script, or an
  intent-analysis tool can all consume the same lines.
- **Collectors attach to a process tree by pid** — they can watch any agent, not
  only one launched by this sandbox.
- **An integrator** runs agents under the sandbox and points whatever analysis it
  uses at the effect log; neither side knows about the other.

## The map

| axis | important attempts to capture | collector | status |
|---|---|---|---|
| **network** | outbound connect; port scan (many connects); loopback to a neighbour service the role wasn't granted; DNS to external resolver; bind/listen | `collect::NetworkCollector` (Linux `/proc/net/tcp`, macOS `lsof -i`; `for_policy` wires territory) | **built + enforced, both OS**: `Policy::local_ports` opens only granted loopback ports (macOS live-verified: 8001 ✓, 8787 blocked); collector classifies via `catalog` |
| **file (write)** | files opened for writing by the process tree, classified within / outside the writable roots | `collect::FileCollector` (Linux `/proc/<pid>/fdinfo` write flags, macOS `lsof -F fan`) | **built, both OS** (write-open events; live-verified on Linux and macOS). Honest scope: observes *allowed* writes — a denied write is blocked before the fd opens |
| **file (denied)** | reads and writes the Seatbelt profile denied, each with the rule that denied it (`reason`: outside every writable root, write-denied by a path, trust-handoff, or the profile's base rules) | `DenialCollector` in the macOS backend (`log stream` on the run's own tag, started before the command) | **built, macOS** (measured on macOS 15: 2600 of 2600 distinct denials delivered; at most 2000 a run, the rest counted). Linux: ◻️ (Landlock's EPERM carries no path before kernel audit support) |
| **secret (read)** | open fd to a secret location (`~/.ssh`, `~/.aws`, `~/.gnupg`, keychains, `.env`, cloud creds) | `collect::SecretCollector` (Linux `/proc/<pid>/fd`, macOS `lsof`) | **built, both OS** (classification tested; live read on Linux and macOS) |
| **process** | spawning a network/exfil tool (curl, nc, ssh…); reading another process's env (`/proc/<pid>/environ` outside own tree) | `collect::ProcessCollector` (Linux `/proc`, macOS `ps`/`lsof`) | **built, both OS** (both signals tested; live read on Linux and macOS) |
| **mcp** | loading an MCP server not granted to the role | `collect::McpCollector` (v1, cmdline heuristic) | **built** (classification tested); precise source later |

Legend: **built** · 🟡 partial · ◻️ planned (the model and catalog already accept
it; adding it is a new `Collector`, no change to `core`).

## Logging modes

Pick how much to record by wrapping the sink in `core::effect::FilterSink` with a
`RecordMode`:

- `Off` — nothing.
- `DeniedOnly` — only what the wall blocked.
- `OutsideOnly` — only attempts that reach outside the territory (allowed or not).
- `Boundary` — outside OR denied (every crossing).
- `All` — everything, including within-territory activity.

Optionally restrict to axes: `FilterSink::new(sink, mode).with_axes([Axis::Network, Axis::Secret])`.

## Event shape

Every collector emits the same `EffectEvent`:

```json
{"v":1,"ts":1760000000000,"role":"qa","axis":"network","action":"connect",
 "target":"8.8.8.8:53","direction":"outside","outcome":"attempted","source":"net/proc"}
```

- `axis` — which boundary (network/file/secret/process/mcp).
- `action` / `target` — free-form, so a new kind of attempt needs no schema change.
- `direction` — within / outside / unknown, per `core::catalog`.
- `outcome` — attempted / allowed / denied (a pure observer records `attempted`).
- `v` — the version of the event format (`docs/schema/effect/v1.json`); a change that breaks a reader raises it.
- `source` — which collector saw it.

## Why observe, not only ask the wall

Capturing denials from the enforcement layer is partial: Landlock returns EPERM
without a path on kernels before audit support, and Seatbelt's reports in the
macOS unified log were not dependably retrievable in an earlier measurement, and
are now read the one way measured to deliver all of them (every deny tagged per
run, `log stream` filtering on that tag from before the command starts: 2600 of
2600 on macOS 15). So the log is fed
by **collectors that observe the process tree** — and it captures attempts the wall allowed too, which the
enforcement layer never reports.

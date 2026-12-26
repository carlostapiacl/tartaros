# Compatibility with real tools

Each tool runs a real task twice, without tartaros and with it: a build, a test run, an
install, a clone, a page load. It passes if the task that works unconfined also works
confined. Measured on 2026-12-26 on GitHub-hosted runners, with the enforcement code of
0.1.0-alpha.39 ([run](https://github.com/carlostapiacl/tartaros/actions/runs/51895983073)).

| tool | macOS 15 (arm64) | Ubuntu 24.04 (x64) | Ubuntu 24.04, no user namespaces | grant, besides `--write .` |
|---|---|---|---|---|
| cargo | pass | pass | pass | `--private-tmp` |
| cmake | pass | pass | pass | `--private-tmp` |
| curl | pass | pass | pass | `--allow-domain example.com` |
| dotnet | pass | pass | pass | `--private-tmp --allow-domain api.nuget.org` |
| gh | pass | pass | pass | `--allow-domain api.github.com` |
| git | pass | pass | **fails** | none |
| git over HTTPS | pass | pass | pass | `--allow-domain github.com` |
| git worktree | pass | pass | **fails** | `--write MAIN_REPO` |
| go | pass | pass | pass | `--private-tmp` |
| go modules | pass | pass | pass | `--private-tmp --write MODCACHE --handoff-scratch MODCACHE --allow-domain proxy.golang.org --allow-domain sum.golang.org` |
| java | pass | pass | pass | `--private-tmp --env JAVA_HOME` |
| node | pass | pass | pass | none |
| npm | pass | pass | pass | `--private-tmp --allow-domain registry.npmjs.org` |
| pip | pass | pass | pass | `--private-tmp --allow-domain pypi.org --allow-domain files.pythonhosted.org` |
| Playwright (Chromium) | pass | pass | pass | macOS: `--private-tmp --browser --settings chromium.json`; Linux: `--private-tmp --allow-unix` |
| python | pass | pass | pass | none |
| swift | pass | pass | pass | `--private-tmp` |
| tmux | pass | pass | **fails** | `--private-tmp`; Linux also `--allow-unix` |
| vim | pass | pass | pass | none |

Terraform is in the script and was not installed on the runners.

## Where it fails

**Ubuntu without user namespaces.** 23.10 and later restrict them by default. There tartaros
cannot create files directly in the root of a repo, so `git add` and `git commit` fail, in a
worktree too. It says so when the run starts. `sudo tartaros setup apparmor` enables the full
mode ([limits](limits.md)). The tmux server also exits there; the cause is not known yet.

## Notes on the grants

- `--allow-unix` lets the run reach host daemons such as Docker. Use it only for the tools
  that need it.
- `chromium.json` allows the names Chromium registers with macOS (`allowMachLookup` and
  `allowMachRegister` for `org.chromium.Chromium.*`). The script writes one.
- `--handoff-scratch` is refused for a directory under the system temp dir when
  `--private-tmp` is on. Put the module cache elsewhere.

## Run it

```
security-bench/compat/run.sh            # every installed tool
security-bench/compat/run.sh git npm    # only these
```

It prints the same table for your machine. `TARTAROS=path` picks the binary.

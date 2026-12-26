# The credential broker

The agent uses a credential without holding it. A `[broker]` table in the policy
file (`tartaros run --config policy.toml -- …`) starts a broker on loopback for
the run. The agent asks the broker; the broker makes the real request with the
secret added. The secret is read from the launcher's environment, so it is never
on a command line, in the policy file, in the agent's environment or in the log.

```toml
writable_roots = ["~/work/repo"]

[broker]
port = 18080                 # loopback port; unset = any free port
token_env = "BROKER_TOKEN"   # unset = a random per-run token
auth_header = "X-Tartaros-Auth"

# The agent asks for http://127.0.0.1:18080/gh/repos/o/r and the broker requests
# https://api.github.com/repos/o/r with the Authorization header added.
[[broker.capability]]
prefix = "/gh"
upstream = "https://api.github.com"
methods = ["GET"]            # default: GET only; anything else gets 405
[[broker.capability.inject]]
header = "Authorization"
value_env = "GH_AUTH"        # e.g. GH_AUTH="Bearer ghp_…" in the launcher's env
```

What the agent gets:

- `TARTAROS_BROKER_URL` (`http://127.0.0.1:<port>`) and `TARTAROS_BROKER_TOKEN` in
  its environment. The port is granted to it.
- Every request must carry the token in the auth header, or it gets 403. The token
  is removed before anything goes upstream.

What the broker guarantees:

- **The secret stays in the broker.** The agent's own copy of an injected header
  is not sent; the broker's value is. Upstream redirects are not followed, so a 3xx
  cannot carry the secret elsewhere.
- **A capability stays inside its upstream.** A path that leaves the prefix, or holds
  a `..` or `.` segment in any spelling (`%2e%2e`, `..%2f`), is refused with 400.
- **Only the declared methods.** Anything else is 405, unknown methods included.
- **Nothing else goes out through it.** Without `allowed_hosts` the broker forwards
  nothing: no plain-HTTP proxying, no CONNECT. With `allowed_hosts` (a leading `.`
  matches subdomains) it also forwards to those hosts, refuses lookalikes, and
  refuses an allowed name that resolves to an internal address unless
  `allow_internal = true`. `[[broker.inject]]` (`host`, `header`, `value_env`) adds
  a header to plain-HTTP requests forwarded to that host.
- A secret named by `value_env` or `token_env` that is not set refuses the run
  (exit 125).

Limits:

- `--inherit-env` passes the launcher's whole environment to the agent, the
  secrets included. Don't combine the two.
- Capability endpoints do not pass a request body upstream yet; they suit GET-style
  APIs.
- HTTPS through `allowed_hosts` is a blind CONNECT tunnel: TLS is end to end, so no
  header can be added to it. Use a capability for an HTTPS API.
- Masked credentials (below) cover environment variables, AWS pairs included
  (re-signed); not credential files.

## Masked credentials (`--settings`)

sandbox-runtime's masked credentials, for a tool that should keep calling the real
URL with its usual variable (`gh`, `curl` with `$GH_TOKEN`) without the agent ever
holding the value. seisin's `key_mode = "inject"` writes them.

```json
{
  "network": {
    "allowedDomains": ["api.github.com"],
    "tlsTerminate": { "excludeDomains": [] }
  },
  "credentials": {
    "envVars": [{ "name": "GH_TOKEN", "mode": "mask", "injectHosts": ["api.github.com"] }]
  }
}
```

- **The value** is read from the launcher's environment by name, at `run` (unset:
  exit 125). The agent's `GH_TOKEN` is a sentinel, `fake_value_<uuid4>` padded to the
  real value's length, **even with `--inherit-env`**: the sentinel is set after
  everything else the environment passes. The map lives in the broker's memory only.
- **The swap** happens only on egress to the credential's own `injectHosts`: there
  the broker terminates TLS, with a leaf for that host signed by a CA made for this
  run, and replaces the sentinel in the request's headers and in its body, streamed
  (a sentinel split across writes is still found). One credential's sentinel sent to
  another credential's host, or to any other host, travels as the useless fake.
  When the swap cannot change the body's length, `Content-Length` is kept; otherwise
  the body goes upstream chunked.
- **Upstream** is real TLS verified against the webpki roots and the roots in the
  launcher's `NODE_EXTRA_CA_CERTS` (as sandbox-runtime's proxy trusts them), with no proxy from the
  environment and no redirects followed; the response comes back untouched. One
  request per terminated connection (`Connection: close`); clients reconnect.
- **Checks on the terminated side**, as sandbox-runtime makes them: the TLS server
  name, the `Host` header (one at most) and an absolute request-target must all name
  the CONNECT target, or 421. The head is capped like the plain proxy's (line length,
  header count). `Expect: 100-continue` is answered by the broker.
- **What the agent trusts:** the run's CA certificate and a bundle of it plus the
  system's roots (and the launcher's `NODE_EXTRA_CA_CERTS`, and
  `tlsTerminate.extraCaCertPaths`) are written to a short run directory, readable by
  the agent and removed when the run ends; `NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`,
  `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO` and the rest of
  sandbox-runtime's list point at the bundle. The CA's private key never leaves memory.
- **Every other host** keeps the blind CONNECT tunnel. `tlsTerminate.excludeDomains`
  is never terminated, masked or not.

What it costs and what it does not do:

- **It is a MITM** over the credential's hosts, by design: the broker sees that
  traffic in the clear. A tool that pins certificates, or ignores the trust
  variables, fails there instead of sending anything.
- **Reflection is not closed:** a host that stores what the agent sends (an issue, a
  gist) and returns it later hands the real value back. Use a least-scope token.
- **Missed swaps fail closed:** a sentinel inside a compressed or encoded body reaches
  the upstream as the fake, and authentication fails; the real value is never sent
  where it was not declared. A sentinel in the URL (a query string) is not swapped.
- **AWS keys are re-signed.** A masked AWS pair (`credentials.awsPairs`, or
  `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` both masked) gives the agent a
  fake key id and secret, so the SigV4 signature its SDK computes is over the fake
  secret. On the pair's hosts the broker re-signs the request with the real pair:
  same scope, signed headers and `x-amz-date`, over the request as it goes up (the
  body read whole, up to 32 MiB, its hash recomputed). What carries a signature
  the broker cannot reproduce is refused (403): an `aws-chunked` streaming body, a
  presigned URL and SigV4a. A session token is masked like any variable. Ported
  from sandbox-runtime's signer and checked against AWS's documented example.
- **Refused by name (exit 125):** `credentials.files`, a mode
  other than `mask`, a credential with no `injectHosts` or one `allowedDomains` does
  not cover, `tlsTerminate` without credentials, and a CA of the caller's
  (`tlsTerminate.caCertPath`).
- See *Secrets and exec environments* below for what the launcher must not do.

## Host and port grants

`--allow-domain HOST[:PORT]` and TOML `allow_domains` entries scope the egress
broker to destination pairs. A bare host grants port 443. `.example.com:22`
covers that domain and its subdomains on port 22. Internal IP checks apply on
every port. Local service grants from `--port` retain their loopback exception.

For SSH, `tartaros proxy-connect HOST PORT` reads the run's HTTP proxy URL from
`HTTPS_PROXY` or `https_proxy` and sends CONNECT. Git uses this command
automatically when port 22 is granted, unless the launcher supplies
`--env GIT_SSH_COMMAND`. Hosts subject to TLS termination still require TLS
on their CONNECT tunnels.

## Request rules (`--allow-request`)

An allowed domain is HTTPS to all of it: with `--allow-domain api.github.com` and a
token, an agent can push to any repository the token reaches. A request rule
narrows a domain to the methods and paths a role needs:

```sh
tartaros run --allow-domain api.github.com \
  --allow-request "GET api.github.com" \
  --allow-request "POST,PATCH api.github.com/repos/acme/" -- …
```

In a policy file, `[[request_rule]]` with `host`, `methods` and `paths`; in
`--settings`, `tartaros.requestRules: [{ "host", "methods", "paths" }]` (tartaros's
own field: sandbox-runtime filters requests with a callback, not a setting).

- **A host with rules is terminated** with the run's CA, as a masked credential's
  host is, and the agent trusts that CA through the same variables. Hosts without
  rules keep the blind tunnel.
- **Every request must match a rule**: its method among the rule's (none listed:
  any) and its path under one of the rule's prefixes (none listed: any). Anything
  else gets 403 before it leaves, and the refusal is logged with the method and
  path (`--log`, `--egress-log`, stderr).
- **The path fails closed:** a `.` or `..` segment in any spelling is refused, a
  prefix matches at a segment boundary (`/repos/acme` is not `/repos/acme-evil`),
  and a path spelled differently from the prefix (another case, percent-encoded
  letters) does not match. The query is not part of the path.
- **Refused before the run (exit 125):** a rule for a host that is not an allowed
  domain, one that `tlsTerminate.excludeDomains` excludes (its requests could not
  be read), and a rule written wrong (a lower-case method, a prefix with `..`).
- It is a MITM over those hosts, with the costs said above for masked credentials:
  a client that pins certificates fails there.

## Secrets and exec environments

A process's exec-time environment can stay readable, for the process's whole
life, by other processes of the same user, and the agent is such a process:

- **Linux:** `/proc/<pid>/environ` and `cmdline`, unless the run hides them
  (`--isolate-pids`, `--isolate-proc`).
- **macOS:** `sysctl({CTL_KERN, KERN_PROCARGS2, pid})` returns another process's
  arguments, and its environment unless the binary is Apple's own (`/bin/zsh`,
  `/bin/sh` are hidden; `node`, Homebrew's tools and anything you built are not,
  hardened runtime or not). No Seatbelt rule we found denies it (measured on
  macOS 15: `sysctl-read`, with or without a name filter, and `process-info*`),
  so `isolate_process_info` cannot close it there, and no Seatbelt-based sandbox
  does. The security bench keeps it as a known gap
  (`isolation-process-info-procargs-macos`).

Do not count on the sandbox to hide another process's environment from it.

So when a run will read secrets from its environment (masked credentials, a
`[broker]`'s `value_env` and `token_env`), tartaros first re-execs itself: it reads
them, writes them to a pipe, and `execve`s its own binary (same pid) with an
environment without them; the new image reads them into memory and closes the pipe.
This happens before the broker starts or the agent exists, so no tartaros process
the agent can read holds them in its exec record. Measured with a probe inside the
run that reads every record it can: no tartaros process holds the value, and the
probe does not inherit the pipe's fd (`cli/tests/secrets_not_in_exec_env.rs`).

What tartaros cannot clean is **the other processes**: the launcher, or anything
started from a shell that exported the secret (`export GH_TOKEN=…` hands it to
every child: an editor, a `node` server, another agent), keeps it in its own exec
record. So after the re-exec and before the agent exists, tartaros reads every
record it can, as the agent could, and **refuses the run (exit 125)** when one holds
a run's secret, naming the variable and the process, never the value. On Linux a run
that hides other processes (`--isolate-pids`, `--isolate-proc`) is not checked; values
shorter than 8 bytes are not looked for. `--allow-exposed-secrets` runs anyway. The
check sees the processes alive at launch, not ones started during the run.

Give tartaros the value only in its own environment, from something that does not
itself hold it in its exec record: seisin resolves the value through a provider and
hands it to tartaros's environment only; from a shell, `GH_TOKEN="$(…)" tartaros run …`
scopes it to tartaros, while `export` does not.

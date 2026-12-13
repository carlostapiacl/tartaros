//! The run's brokers: the egress broker behind `--allow-domain`, the credential
//! broker of a policy file's `[broker]` table, and the masked credentials they serve.

use crate::policy_file::BROKER;
use crate::EgressGuard;
#[cfg(target_os = "linux")]
use crate::egress_ns;
use crate::log::LogSpec;
use crate::policy_file::MASKED;
use crate::policy_file::MASK_DIR;
use crate::policy_file::MaskSpec;
use tartaros_core::Network;
use tartaros_core::Policy;
use crate::policy_file::REQUEST_RULES;
use crate::log::Tee;
use crate::create_private_tmp;
use crate::policy_file::expand;
use crate::policy_file::request_rules;
use crate::secrets::secret_var;

/// How the broker treats HTTPS, for its start-up line.
fn tunnel_note(masked: bool) -> &'static str {
    if masked {
        "TCP tunnel, no TLS inspection, except TLS terminated toward the hosts of masked credentials and request rules"
    } else {
        "TCP tunnel, no TLS inspection"
    }
}

/// `--settings` masked credentials at `run`: read each real value from this
/// process's environment (where the caller put it), mint its sentinel, make the
/// run's CA and write its trust bundle, and set what the agent sees — each
/// variable holding its sentinel and the trust-store variables pointing at the
/// bundle — in `env_set`, which wins over `--inherit-env`. The real values stay
/// in the broker's memory.
type MaskedSetup = (
    std::sync::Arc<tartaros_broker::mask::Masks>,
    std::sync::Arc<tartaros_broker::mitm::MitmCa>,
    Vec<String>,
);
fn setup_masked_credentials(p: &mut Policy) -> Option<MaskedSetup> {
    use std::sync::Arc;
    // Request rules need the run's CA too, with or without a masked credential.
    let ruled = !REQUEST_RULES.lock().unwrap().is_empty();
    let spec = match MASKED.get() {
        Some(s) => s.clone(),
        None if ruled => MaskSpec::default(),
        None => return None,
    };
    let mut creds = Vec::new();
    for (name, hosts) in &spec.creds {
        let Some(real) = secret_var(name) else {
            eprintln!("tartaros: --settings: masked credential {name} is not set in the launcher's environment; refusing to run.");
            crate::exit_refused();
        };
        creds.push(tartaros_broker::mask::MaskedCredential::new(name.clone(), real, hosts.clone()).unwrap_or_else(|e| {
            eprintln!("tartaros: masked credential {name}: {e}");
            crate::exit_refused();
        }));
    }
    let masks = tartaros_broker::mask::Masks::new(creds).with_aws_pairs(spec.aws.clone()).unwrap_or_else(|e| {
        eprintln!("tartaros: masked credentials: {e}");
        crate::exit_refused();
    });
    let ca = tartaros_broker::mitm::MitmCa::new().unwrap_or_else(|e| {
        eprintln!("tartaros: masked credentials: {e}");
        crate::exit_refused();
    });
    let dir = create_private_tmp().unwrap_or_else(|e| {
        eprintln!("tartaros: masked credentials: cannot create the CA directory: {e}");
        crate::exit_refused();
    });
    let bundle = ca.write_trust_files(&dir).unwrap_or_else(|e| {
        eprintln!("tartaros: masked credentials: cannot write the trust bundle: {e}");
        crate::exit_refused();
    });
    if !spec.extra_ca.is_empty() {
        let mut text = std::fs::read_to_string(&bundle).unwrap_or_default();
        for x in &spec.extra_ca {
            match std::fs::read_to_string(expand(x)) {
                Ok(pem) => {
                    text.push_str(pem.trim_end());
                    text.push('\n');
                }
                Err(e) => eprintln!("tartaros: tlsTerminate.extraCaCertPaths: skipping {x}: {e}"),
            }
        }
        let _ = std::fs::write(&bundle, text);
    }
    let _ = MASK_DIR.set(dir.clone());
    p.read_allows.push(dir);
    p.env_set.extend(masks.sentinel_env());
    let bundle = bundle.display().to_string();
    for v in tartaros_broker::mitm::CA_TRUST_VARS {
        p.env_set.push((v.to_string(), bundle.clone()));
    }
    let names: Vec<String> = spec.creds.iter().map(|(n, h)| format!("{n} → {}", h.join(", "))).collect();
    if !names.is_empty() {
        eprintln!(
            "tartaros: masked credentials: {} (the agent holds sentinels; TLS to those hosts is terminated by the broker with this run's CA)",
            names.join("; ")
        );
    }
    Some((Arc::new(masks), Arc::new(ca), spec.exclude.clone()))
}
/// If the policy names allowed egress domains, start the capability broker on
/// host side as a CONNECT/forward proxy scoped to those hosts (with SSRF defense)
/// and point the agent's HTTP(S)_PROXY at it. NET-01: a Landlock port grant alone
/// cannot stop the agent reaching an external host on the broker's port, so on
/// Linux the agent runs in its own network namespace with only loopback (through a
/// user namespace when not root) and the broker serves the listener the child
/// bound there — the broker is the one door out at the network layer. Where the
/// host allows no namespace at all, root still gets the veth namespace; macOS
/// filters egress by address (no gap). The last fallback is the bare port grant
/// with a loud NET-01 warning, refused under --strict.
pub(crate) fn start_egress_broker(p: &mut Policy, log: Option<&LogSpec>) -> EgressGuard {
    if p.allow_domains.is_empty() {
        return Default::default();
    }
    // `--net` opens all egress, which would make the domain scope meaningless.
    if p.network == Some(Network::Allowed) {
        eprintln!("tartaros: --allow-domain scopes egress; it contradicts --net (allow all). Pick one.");
        crate::exit_usage();
    }
    if p.isolate_network {
        eprintln!("tartaros: --allow-domain runs the broker and bridges it into the agent's network namespace; it contradicts --isolate-net (no egress at all). Drop one.");
        crate::exit_usage();
    }
    let permissions: Vec<_> = crate::egress::permissions(&p.allow_domains).collect();
    let hosts: Vec<_> = permissions.iter().map(|(host, port)| crate::egress::authority(host, *port)).collect();
    // The broker's decisions go to the run's --log (its own append handle, the same
    // filter as the supervisor's), or nowhere: before, they went to an in-memory sink
    // nobody read, so a run's egress decisions were lost.
    let open_sink = {
        let log = log.cloned();
        move || -> Box<dyn tartaros_core::EffectSink> {
            match log.as_ref().map(|l| (l, l.open())) {
                Some((_, Ok(s))) => Box::new(tartaros_core::FilterSink::new(s, tartaros_core::RecordMode::Boundary)),
                Some((l, Err(e))) => {
                    eprintln!("tartaros: cannot open log {} for the egress broker: {e}", l.path);
                    Box::new(tartaros_core::DiscardSink)
                }
                None => Box::new(tartaros_core::DiscardSink),
            }
        }
    };
    // The role's declared loopback ports (--port): the agent may reach these local
    // services (MCP core, model proxy) THROUGH the broker too, for clients that
    // route everything via HTTP_PROXY. Captured before the broker's own port is
    // appended to local_ports below, so the broker never forwards to itself.
    let loopback_ports = p.local_ports.clone();
    let rules = request_rules(p);
    let masked = setup_masked_credentials(p);
    if let Some(r) = &rules {
        eprintln!(
            "tartaros: request rules for {}: TLS to those hosts is terminated with this run's CA, and a request no rule allows is refused (403)",
            r.hosts().join(", ")
        );
    }
    let make_broker = || {
        let b = tartaros_broker::Broker::new(p.role.clone(), vec![])
            .insecure_no_auth() // the sandbox boundary is the auth; no secret to send
            .with_egress_permissions(permissions.clone())
            .with_allow_internal(false) // SSRF / rebinding defense stays on
            .with_loopback_ports(loopback_ports.clone()); // declared local_ports (N1)
        let b = match &masked {
            None => b,
            Some((masks, ca, exclude)) => b.with_masks(masks.clone(), ca.clone(), exclude.clone()).unwrap_or_else(|e| {
                eprintln!("tartaros: masked credentials: cannot set up the upstream TLS: {e}");
                crate::exit_refused();
            }),
        };
        match (&rules, &masked) {
            (Some(r), Some((_, ca, _))) => b.with_request_rules(r.clone(), ca.clone()).unwrap_or_else(|e| {
                eprintln!("tartaros: request rules: cannot set up the upstream TLS: {e}");
                crate::exit_refused();
            }),
            _ => b,
        }
    };
    // `exempt_loopback`: whether to put loopback in NO_PROXY so the agent connects
    // to a declared local_port DIRECTLY. True in the loopback-broker posture (macOS,
    // non-root Linux): the broker and the local services share the agent's loopback,
    // so a direct connection is correct. FALSE in the NET-01 netns posture: there the
    // agent's loopback is its OWN (empty) netns loopback, NOT the host's where the
    // local services live — so loopback must route THROUGH the broker, which forwards
    // to the host loopback. Either way declared local_ports stay reachable.
    let set_proxy = |p: &mut Policy, ip: &str, port: u16, exempt_loopback: bool| {
        let proxy = format!("http://{ip}:{port}");
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            p.env_set.push((k.to_string(), proxy.clone()));
        }
        let no_proxy = if exempt_loopback { "127.0.0.1,localhost,::1" } else { "" };
        for k in ["NO_PROXY", "no_proxy"] {
            p.env_set.push((k.to_string(), no_proxy.to_string()));
        }
    };

    // NET-01 closure (Linux, any user): the agent gets its own network namespace
    // with only loopback (a user namespace makes it without root), and the child
    // hands the listening socket it bound there to this process, where the broker
    // serves it from the host network. The agent's one way out is its own
    // 127.0.0.1:<port>; nothing else has a route. sandbox-runtime closes the same
    // gap with bwrap --unshare-net and socat relays over a unix socket; here the
    // listener itself crosses, so no relay process or helper binary is needed.
    #[cfg(target_os = "linux")]
    if loopback_ports.len() > tartaros_core::EgressBridge::MAX_RELAYS {
        eprintln!(
            "tartaros: warning: more than {} --port services; the agent cannot get its own network namespace",
            tartaros_core::EgressBridge::MAX_RELAYS
        );
    } else if tartaros_linux::private_netns_available() {
        match bridge_channel() {
            Ok((ours, theirs)) => {
                let broker = make_broker();
                let port = (BRIDGE_PORT..)
                    .find(|q| !p.listen_ports.contains(q) && !loopback_ports.contains(q))
                    .unwrap_or(BRIDGE_PORT);
                let relays = loopback_ports.clone();
                std::thread::spawn(move || match receive_listeners(ours, relays.len() + 1) {
                    Ok(mut listeners) => {
                        // The declared local services: each listener in the agent's
                        // namespace leads to the same port on the host's loopback.
                        for (listener, port) in listeners.split_off(1).into_iter().zip(relays) {
                            std::thread::spawn(move || relay_to_host_loopback(listener, port));
                        }
                        let mut sink = Tee(tartaros_broker::RefusalReport::stderr(), open_sink());
                        let _ = broker.serve(listeners.remove(0), &mut sink);
                    }
                    // The child refuses to run without handing them over (fail
                    // closed), so this is only reached when the launch failed.
                    Err(_) => {}
                });
                p.egress_bridge = Some(tartaros_core::EgressBridge { fd: theirs, port, relay_ports: loopback_ports.clone() });
                p.local_ports.push(port);
                // Loopback stays out of the proxy, as with the loopback broker: the
                // declared ports are relayed, and nothing else listens there.
                set_proxy(p, "127.0.0.1", port, true);
                if !p.listen_ports.is_empty() {
                    eprintln!("tartaros: note: --listen ports are on the agent's own loopback; with --allow-domain they are reachable only from inside the run");
                }
                eprintln!(
                    "tartaros: egress broker on the agent's own 127.0.0.1:{port} — allowed: {} ({}; NET-01 closed: the agent's network namespace has no route except to the broker)",
                    hosts.join(", "),
                    tunnel_note(masked.is_some())
                );
                return Default::default();
            }
            Err(e) => eprintln!("tartaros: warning: cannot open the egress bridge channel ({e})"),
        }
    }

    // NET-01 closure, older path (Linux, root with iproute2), now reached only when
    // the namespace probe above fails: run the agent in a network namespace whose only
    // route is a veth to the broker's host IP — no default route — so it reaches the
    // broker and nothing else. Fail-closed: if the namespace cannot be built AND
    // verified isolating, tear down and fall back to the loopback broker with the
    // documented NET-01 warning (a known, honest non-guarantee), never a silent
    // weaker mode.
    #[cfg(target_os = "linux")]
    if !p.isolate_network && egress_ns::available() {
        let broker = make_broker();
        let hosts_for_log = hosts.clone();
        let open_ns_sink = open_sink.clone();
        let bind_on = move |ip: &str| -> std::io::Result<u16> {
            let (listener, port) = broker.bind_addr(ip, 0)?;
            std::thread::spawn(move || {
                let mut sink = Tee(tartaros_broker::RefusalReport::stderr(), open_ns_sink());
                let _ = broker.serve(listener, &mut sink);
            });
            let _ = &hosts_for_log;
            Ok(port)
        };
        match egress_ns::setup(bind_on) {
            Ok((ns, port)) => {
                p.local_ports.push(port); // reach the broker inside the netns
                p.egress_netns = Some(ns.name.clone());
                set_proxy(p, &ns.host_ip, port, false); // netns: loopback via broker
                eprintln!(
                    "tartaros: egress broker on {}:{port} in a scoped network namespace — allowed: {} (NET-01 closed: the agent has no route except to the broker)",
                    ns.host_ip,
                    hosts.join(", ")
                );
                return Some(ns);
            }
            Err(reason) => {
                if egress_strict() {
                    eprintln!("tartaros: strict mode: could not build the scoped egress namespace ({reason}); {NET01_STRICT}");
                    crate::exit_refused();
                }
                eprintln!("tartaros: warning: could not build the scoped egress namespace ({reason}); falling back to the loopback broker. {}", NET01_FALLBACK);
            }
        }
    }

    // Windows: the agent runs as a separate user whose egress is blocked by a
    // per-SID WFP filter that permits exactly ONE loopback port (installed with
    // admin at setup). The broker must bind that fixed port, not a random one; a
    // run-time process cannot add a WFP permit (no admin). The port is not added
    // to local_ports — the WFP permit, not a port grant, is what lets the agent
    // reach it. Fail closed if the setup did not configure a broker channel.
    #[cfg(target_os = "windows")]
    {
        let Some(port) = tartaros_windows::configured_broker_port() else {
            eprintln!("tartaros: --allow-domain needs a broker channel; run setup/sandbox-user.ps1 install -BrokerPort <port> once (elevated).");
            crate::exit_usage();
        };
        let broker = make_broker();
        let listener = broker.bind_addr("127.0.0.1", port).map(|(l, _)| l).unwrap_or_else(|e| {
            eprintln!("tartaros: cannot start egress broker on 127.0.0.1:{port}: {e}");
            crate::exit_refused();
        });
        set_proxy(p, "127.0.0.1", port, false); // route everything (incl. loopback) via the broker
        eprintln!("tartaros: egress broker on 127.0.0.1:{port} — allowed: {} ({})", hosts.join(", "), tunnel_note(masked.is_some()));
        std::thread::spawn(move || {
            let mut sink = Tee(tartaros_broker::RefusalReport::stderr(), open_sink());
            let _ = broker.serve(listener, &mut sink);
        });
        return Default::default();
    }

    // Fallback (macOS, or a Linux host with neither root nor user namespaces): loopback broker.
    #[cfg(not(target_os = "windows"))]
    {
    // Under --strict (and the profiles that set it) a guarantee the host cannot give
    // aborts the run: on Linux the loopback broker leaves the NET-01 gap open.
    #[cfg(target_os = "linux")]
    if egress_strict() {
        eprintln!("tartaros: strict mode: --allow-domain needs the agent in its own network namespace, which this host does not allow (no root with CAP_SYS_ADMIN, and no user namespaces); {NET01_STRICT}");
        crate::exit_refused();
    }
    let broker = make_broker();
    let (listener, port) = broker.bind(0).unwrap_or_else(|e| {
        eprintln!("tartaros: cannot start egress broker: {e}");
        crate::exit_refused();
    });
    p.local_ports.push(port);
    set_proxy(p, "127.0.0.1", port, true); // loopback broker: direct loopback ok
    eprintln!("tartaros: egress broker on 127.0.0.1:{port} — allowed: {} ({})", hosts.join(", "), tunnel_note(masked.is_some()));
    #[cfg(target_os = "linux")]
    eprintln!("tartaros: warning: {NET01_FALLBACK}");
    std::thread::spawn(move || {
        let mut sink = Tee(tartaros_broker::RefusalReport::stderr(), open_sink());
        let _ = broker.serve(listener, &mut sink);
    });
    Default::default()
    }
}

/// Start the policy file's `[broker]`, if any, on loopback, and give the agent
/// its address and token (TARTAROS_BROKER_URL, TARTAROS_BROKER_TOKEN). A secret
/// named by `value_env` that is not set aborts the run: a capability that would
/// inject an empty credential is a misconfiguration, not a degraded mode.
pub(crate) fn start_credential_broker(p: &mut Policy) {
    let Some(cfg) = BROKER.get().cloned() else { return };
    let env = |name: &str, what: &str| -> String {
        secret_var(name).unwrap_or_else(|| {
            eprintln!("tartaros: [broker] {what} names ${name}, which is not set in the launcher's environment");
            crate::exit_refused();
        })
    };
    let token = match &cfg.token_env {
        Some(name) => env(name, "token_env"),
        None => random_token().unwrap_or_else(|e| {
            eprintln!("tartaros: [broker] cannot make a random token ({e}); set token_env");
            crate::exit_refused();
        }),
    };
    let mut caps = Vec::new();
    for c in &cfg.capability {
        if !c.prefix.starts_with('/') || c.prefix.len() < 2 || c.prefix.ends_with('/') {
            eprintln!("tartaros: [broker] capability prefix {:?} must look like /name", c.prefix);
            crate::exit_usage();
        }
        let methods = if c.methods.is_empty() { vec!["GET".into()] } else { c.methods.iter().map(|m| m.to_uppercase()).collect() };
        let injections = c
            .inject
            .iter()
            .map(|i| tartaros_broker::Injection { host: None, header: i.header.clone(), value: env(&i.value_env, "inject.value_env") })
            .collect();
        caps.push(tartaros_broker::Capability { prefix: c.prefix.clone(), upstream_base: c.upstream.clone(), methods, injections });
    }
    let host_injections = cfg
        .inject
        .iter()
        .map(|i| tartaros_broker::Injection { host: Some(i.host.clone()), header: i.header.clone(), value: env(&i.value_env, "inject.value_env") })
        .collect();
    let mut broker = tartaros_broker::Broker::new(p.role.clone(), host_injections)
        .with_auth(token.clone())
        .with_capabilities(caps)
        .with_allowed_hosts(cfg.allowed_hosts.clone())
        .with_allow_internal(cfg.allow_internal);
    if let Some(h) = &cfg.auth_header {
        broker = broker.with_auth_header(h.clone());
    }
    if cfg.allowed_hosts.is_empty() {
        broker = broker.without_forwarding();
    }
    let (listener, port) = broker.bind(cfg.port).unwrap_or_else(|e| {
        eprintln!("tartaros: cannot start the credential broker on 127.0.0.1:{}: {e}", cfg.port);
        crate::exit_refused();
    });
    if !p.local_ports.contains(&port) {
        p.local_ports.push(port);
    }
    p.env_passthrough.push(format!("TARTAROS_BROKER_URL=http://127.0.0.1:{port}"));
    p.env_passthrough.push(format!("TARTAROS_BROKER_TOKEN={token}"));
    eprintln!(
        "tartaros: credential broker on 127.0.0.1:{port} — {} capabilit{}{}",
        cfg.capability.len(),
        if cfg.capability.len() == 1 { "y" } else { "ies" },
        if cfg.allowed_hosts.is_empty() { String::new() } else { format!(", forwards to {}", cfg.allowed_hosts.join(", ")) }
    );
    std::thread::spawn(move || {
        let mut sink = tartaros_broker::RefusalReport::stderr();
        let _ = broker.serve(listener, &mut sink);
    });
}

/// 32 hex characters from the OS's random source.
fn random_token() -> std::io::Result<String> {
    #[cfg(unix)]
    {
        use std::io::Read;
        let mut b = [0u8; 16];
        std::fs::File::open("/dev/urandom")?.read_exact(&mut b)?;
        Ok(b.iter().map(|x| format!("{x:02x}")).collect())
    }
    #[cfg(not(unix))]
    Err(std::io::Error::new(std::io::ErrorKind::Unsupported, "no /dev/urandom here"))
}

/// Strict was asked for (`--strict`, a strict profile or a config file's `strict`),
/// not only set by `--settings`: then domain egress the host cannot scope refuses.
pub(crate) static EGRESS_STRICT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The port the agent's broker listens on inside its own network namespace. Any
/// port is free there; a `--listen` port it would clash with moves it up.
#[cfg(target_os = "linux")]
const BRIDGE_PORT: u16 = 3128;

/// A unix socketpair for the bridge: (supervisor's end, child's end). Both
/// close-on-exec, so neither reaches the agent or any other program run here.
#[cfg(target_os = "linux")]
fn bridge_channel() -> std::io::Result<(i32, i32)> {
    let mut fds = [-1; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((fds[0], fds[1]))
}

/// Wait for the child's listening sockets (one SCM_RIGHTS message, `want` of
/// them: the broker's first, then the relayed local services) on `chan`.
#[cfg(target_os = "linux")]
fn receive_listeners(chan: i32, want: usize) -> std::io::Result<Vec<std::net::TcpListener>> {
    use std::os::fd::FromRawFd;
    let mut byte = [0u8; 1];
    let mut iov = libc::iovec { iov_base: byte.as_mut_ptr() as *mut libc::c_void, iov_len: 1 };
    let mut space = [0u64; 32]; // aligned room for one cmsghdr + MAX_RELAYS + 1 ints
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = space.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = std::mem::size_of_val(&space) as _;
    let n = loop {
        let n = unsafe { libc::recvmsg(chan, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n >= 0 || std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break n;
        }
    };
    unsafe { libc::close(chan) };
    if n <= 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "no listener from the child"));
    }
    unsafe {
        let h = libc::CMSG_FIRSTHDR(&msg);
        if h.is_null() || (*h).cmsg_level != libc::SOL_SOCKET || (*h).cmsg_type != libc::SCM_RIGHTS {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "no descriptor in the message"));
        }
        let data = libc::CMSG_DATA(h) as *const libc::c_int;
        let count = ((*h).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / std::mem::size_of::<libc::c_int>();
        let listeners: Vec<_> = (0..count)
            .map(|k| std::net::TcpListener::from_raw_fd(std::ptr::read_unaligned(data.add(k))))
            .collect();
        if listeners.len() != want {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "wrong number of listeners"));
        }
        Ok(listeners)
    }
}

/// Serve one declared local service: every connection the agent makes to its
/// own `127.0.0.1:port` is joined to the host's `127.0.0.1:port`.
#[cfg(target_os = "linux")]
fn relay_to_host_loopback(listener: std::net::TcpListener, port: u16) {
    for conn in listener.incoming() {
        let Ok(inside) = conn else { continue };
        std::thread::spawn(move || {
            let Ok(outside) = std::net::TcpStream::connect(("127.0.0.1", port)) else { return };
            let (Ok(mut in_r), Ok(mut out_w)) = (inside.try_clone(), outside.try_clone()) else { return };
            let up = std::thread::spawn(move || {
                let _ = std::io::copy(&mut in_r, &mut out_w);
                let _ = out_w.shutdown(std::net::Shutdown::Write);
            });
            let (mut out_r, mut in_w) = (outside, inside);
            let _ = std::io::copy(&mut out_r, &mut in_w);
            let _ = in_w.shutdown(std::net::Shutdown::Write);
            let _ = up.join();
        });
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn egress_strict() -> bool {
    EGRESS_STRICT.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(target_os = "linux")]
const NET01_STRICT: &str = "without it egress scoping would rely on a port grant that Landlock cannot pin to loopback (NET-01), so the run refuses. Allow user namespaces (`tartaros setup apparmor` on Ubuntu 23.10+; in a container, a seccomp profile that permits them) or run as root, or drop --strict to accept the loopback broker with that gap.";
#[cfg(target_os = "linux")]
const NET01_FALLBACK: &str = "egress scoping now relies on a port grant that Landlock cannot pin to loopback (NET-01) — a malicious agent that learns the port could reach an external host on it, bypassing the broker. Safe for a trusted-but-fallible agent; for hostile code allow user namespaces (or run as root) so the agent gets its own network namespace.";

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

#[test]
fn explain_ssh_and_destination_ports() {
    let args = [
        "--allow-domain",
        "github.com:22",
        "--allow-domain",
        "example.com",
        "--allow-domain",
        "[2001:db8::1]:2222",
        "--ssh-key",
        "deploy-key",
        "--ssh-known-hosts",
        "trusted-hosts",
    ];
    let output = Command::new(BIN)
        .args(["explain", "--json"])
        .args(args)
        .output()
        .unwrap();
    let policy: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        policy["network"]["permissions"],
        serde_json::json!([
            { "host": "github.com", "port": 22 },
            { "host": "example.com", "port": 443 },
            { "host": "2001:db8::1", "port": 2222 },
        ])
    );
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        policy["ssh"],
        serde_json::json!({
            "agent": false, "keys": [cwd.join("deploy-key")], "known_hosts": cwd.join("trusted-hosts"),
        })
    );
    let text = Command::new(BIN)
        .arg("explain")
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8(text.stdout).unwrap();
    assert!(text.contains("github.com:22, example.com:443, [2001:db8::1]:2222"));
    assert!(text.contains(&format!("ssh-key: {}", cwd.join("deploy-key").display())));
    assert!(text.contains("ssh-agent forwarding: disabled"));

    let forwarded = Command::new(BIN)
        .args(["explain", "--json", "--ssh-agent"])
        .output()
        .unwrap();
    let policy: serde_json::Value = serde_json::from_slice(&forwarded.stdout).unwrap();
    assert_eq!(policy["ssh"]["agent"], true);
    #[cfg(target_os = "linux")]
    {
        assert_eq!(forwarded.status.code(), Some(1));
        assert!(policy["confinement"]["refused"]
            .as_str()
            .unwrap()
            .contains("--allow-unix"));
    }
}

#[test]
fn rejects_invalid_destination_ports() {
    for entry in [
        "github.com:",
        "github.com:0",
        "github.com:65536",
        "github.com:+22",
        "github.com:*",
        "github.com:22-24",
        "[::1]:bad",
    ] {
        let result = Command::new(BIN)
            .args(["explain", "--allow-domain", entry])
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(2), "{entry}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("expected HOST[:PORT]"),
            "{entry}"
        );
    }
}

#[test]
fn toml_ssh_policy() {
    let dir = scratch("policy");
    let path = dir.join("policy.toml");
    std::fs::write(
        &path,
        r#"
allow_domains = [".github.com:22", "example.com"]
ssh_keys = ["deploy-key"]
ssh_known_hosts = "trusted-hosts"
"#,
    )
    .unwrap();
    let output = Command::new(BIN)
        .args(["explain", "--json", "--config"])
        .arg(&path)
        .output()
        .unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    let policy: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        policy["network"]["permissions"][0],
        serde_json::json!({ "host": ".github.com", "port": 22 })
    );
    assert_eq!(policy["network"]["permissions"][1]["port"], 443);
    let cwd = std::env::current_dir().unwrap();
    assert_eq!(
        policy["ssh"]["keys"][0],
        serde_json::json!(cwd.join("deploy-key"))
    );
    assert_eq!(
        policy["ssh"]["known_hosts"],
        serde_json::json!(cwd.join("trusted-hosts"))
    );
}

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("tartaros-ssh-{name}-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    dir
}

#[test]
fn proxy_connect_echoes_bytes_and_reports_broker_refusal() {
    let upstream = TcpListener::bind("127.0.0.1:0").unwrap();
    let upstream_port = upstream.local_addr().unwrap().port();
    let payload = b"ssh payload\0\xff";
    let echo = std::thread::spawn(move || {
        let (mut stream, _) = upstream.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        // Bytes can already be buffered behind the CONNECT response.
        stream.write_all(b"\0banner").unwrap();
        let mut received = Vec::new();
        stream.read_to_end(&mut received).unwrap();
        assert_eq!(received, payload);
        stream.write_all(&received).unwrap();
    });

    let broker = tartaros_broker::Broker::new("proxy-test", vec![])
        .insecure_no_auth()
        .with_allow_internal(true)
        .with_egress_permissions(vec![("127.0.0.1".into(), upstream_port)]);
    let (listener, port) = broker.bind(0).unwrap();
    std::thread::spawn(move || {
        let _ = broker.serve(listener, &mut tartaros_core::DiscardSink);
    });
    let command = |target_port: u16| {
        let mut command = Command::new(BIN);
        command
            .args(["proxy-connect", "127.0.0.1", &target_port.to_string()])
            .env_remove("HTTPS_PROXY")
            .env("https_proxy", format!("http://127.0.0.1:{port}"));
        command
    };
    let mut child = command(upstream_port)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut banner = [0u8; 7];
    child
        .stdout
        .as_mut()
        .unwrap()
        .read_exact(&mut banner)
        .unwrap();
    assert_eq!(&banner, b"\0banner");
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, payload);
    echo.join().unwrap();

    let denied_port = if upstream_port == 22 { 2222 } else { 22 };
    let denied = command(denied_port).output().unwrap();
    assert!(!denied.status.success());
    assert!(denied.stdout.is_empty());
    let error = String::from_utf8_lossy(&denied.stderr);
    assert!(
        error.contains("403 Forbidden") && error.contains("port not allowed"),
        "{error}"
    );
}

#[test]
fn proxy_connect_requires_proxy_environment() {
    let output = Command::new(BIN)
        .args(["proxy-connect", "github.com", "22"])
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("set HTTPS_PROXY or https_proxy"));
}

#[test]
#[cfg(unix)]
fn dedicated_ssh_key_is_usable_and_removed() {
    let dir = scratch("agent");
    let ssh = dir.join(".ssh");
    std::fs::create_dir(&ssh).unwrap();
    let key = ssh.join("id_ed25519");
    assert!(Command::new("/usr/bin/ssh-keygen")
        .args([
            "-q",
            "-t",
            "ed25519",
            "-N",
            "",
            "-C",
            "tartaros-ssh-test",
            "-f"
        ])
        .arg(&key)
        .status()
        .unwrap()
        .success());

    let mut child = Command::new(BIN)
        .args(["run", "--write"])
        .arg(&dir)
        .arg("--read-deny")
        .arg(&ssh)
        .arg("--ssh-key")
        .arg(&key)
        // Linux: Landlock cannot scope the agent socket by path; the operator opens AF_UNIX.
        .args(if cfg!(target_os = "linux") { &["--allow-unix"][..] } else { &[][..] })
        .args([
            "--",
            "/bin/sh",
            "-ec",
            r#"
test -S "$SSH_AUTH_SOCK"
test -z "${SSH_AGENT_PID:-}"
/usr/bin/ssh-add -l
if /bin/cat "$1" >/dev/null 2>&1; then exit 91; fi
printf '%s\n' "$SSH_AUTH_SOCK"
read -r done
"#,
            "check-ssh",
        ])
        .arg(&key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    use std::io::{BufRead, BufReader};
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut identity = String::new();
    let mut socket = String::new();
    stdout.read_line(&mut identity).unwrap();
    stdout.read_line(&mut socket).unwrap();

    let socket = std::path::Path::new(socket.trim_end());
    let agent_pid = ssh_agent_pid(socket);
    let _ = child.stdin.take().unwrap().write_all(b"done\n");
    let result = child.wait_with_output().unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(identity.contains("tartaros-ssh-test"), "{identity}");
    let agent_pid = agent_pid.unwrap();
    assert!(
        !socket.parent().unwrap().exists(),
        "run's SSH directory survived: {socket:?}"
    );
    assert_eq!(
        unsafe { libc::kill(agent_pid, 0) },
        -1,
        "ssh-agent survived the run"
    );
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
}

#[test]
#[cfg(target_os = "linux")]
fn linux_ssh_key_without_allow_unix_is_refused() {
    let dir = scratch("refuse");
    let key = dir.join("id_ed25519");
    std::fs::write(&key, "not read").unwrap();
    let out = Command::new(BIN)
        .args(["run", "--write"])
        .arg(&dir)
        .arg("--ssh-key")
        .arg(&key)
        .args(["--", "/bin/true"])
        .output()
        .unwrap();
    std::fs::remove_dir_all(dir).unwrap();
    assert!(!out.status.success());
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("--allow-unix"), "{err}");
}

#[cfg(target_os = "linux")]
fn ssh_agent_pid(path: &std::path::Path) -> std::io::Result<libc::pid_t> {
    use std::os::fd::AsRawFd;
    let socket = std::os::unix::net::UnixStream::connect(path)?;
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if result == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(cred.pid)
    }
}

#[cfg(target_os = "macos")]
fn ssh_agent_pid(path: &std::path::Path) -> std::io::Result<libc::pid_t> {
    use std::os::fd::AsRawFd;
    let socket = std::os::unix::net::UnixStream::connect(path)?;
    let mut pid: libc::pid_t = 0;
    let mut size = std::mem::size_of_val(&pid) as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut size,
        )
    };
    if result == -1 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(pid)
    }
}

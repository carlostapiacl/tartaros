//! OpenSSH ProxyCommand for the run's HTTP CONNECT broker.

use crate::egress::{authority, parse_port, valid_host};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::time::Duration;

pub(crate) fn run(args: &[String]) -> Result<(), String> {
    let [host, port] = args else {
        return Err("usage: tartaros proxy-connect HOST PORT".into());
    };
    let port = parse_port(port).ok_or("PORT must be from 1 to 65535")?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if !valid_host(host) {
        return Err("invalid target host".into());
    }
    let target = authority(host, port);
    let proxy = ["HTTPS_PROXY", "https_proxy"]
        .iter()
        .find_map(|name| std::env::var(name).ok().filter(|value| !value.is_empty()))
        .ok_or("set HTTPS_PROXY or https_proxy to the run's HTTP egress broker")?;
    let endpoint = proxy
        .strip_prefix("http://")
        .and_then(|s| {
            let s = s.strip_suffix('/').unwrap_or(s);
            let (host, port) = s.rsplit_once(':')?;
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host);
            Some(authority(host, parse_port(port)?)).filter(|_| valid_host(host))
        })
        .ok_or("HTTPS_PROXY must be an http://HOST:PORT broker URL")?;
    tunnel(&endpoint, &target)
}

fn tunnel(endpoint: &str, target: &str) -> Result<(), String> {
    let mut socket = TcpStream::connect(endpoint)
        .map_err(|e| format!("cannot connect to broker at {endpoint}: {e}"))?;
    let timeout = Some(Duration::from_secs(30));
    socket.set_read_timeout(timeout).map_err(io_error)?;
    socket.set_write_timeout(timeout).map_err(io_error)?;
    write!(
        socket,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .map_err(io_error)?;

    let mut response = BufReader::new(socket);
    read_response(&mut response, target)?;

    response
        .get_ref()
        .set_read_timeout(None)
        .map_err(io_error)?;
    response
        .get_ref()
        .set_write_timeout(None)
        .map_err(io_error)?;
    let mut sender = response.get_ref().try_clone().map_err(io_error)?;
    // stdin can stay open after the remote closes. The command exits when stdout
    // reaches EOF, and process exit also closes the stdin relay.
    std::thread::spawn(move || {
        let result = io::copy(&mut io::stdin().lock(), &mut sender);
        let _ = sender.shutdown(Shutdown::Write);
        if let Err(e) = result {
            eprintln!("tartaros: proxy-connect: {}", io_error(e));
        }
    });
    let mut stdout = io::stdout().lock();
    let mut buffer = [0; 8192];
    loop {
        let count = response.read(&mut buffer).map_err(io_error)?;
        if count == 0 {
            return Ok(());
        }
        stdout.write_all(&buffer[..count]).map_err(io_error)?;
        // The server may be waiting for a reply to a binary packet.
        stdout.flush().map_err(io_error)?;
    }
}

fn read_response(response: &mut impl BufRead, target: &str) -> Result<(), String> {
    let mut header = String::new();
    {
        let mut limited = (&mut *response).take(16 * 1024);
        loop {
            let mut line = String::new();
            limited.read_line(&mut line).map_err(io_error)?;
            if line == "\r\n" {
                break;
            }
            if !line.ends_with("\r\n") {
                return Err("broker returned incomplete or oversized CONNECT headers".into());
            }
            header.push_str(&line);
        }
    }
    let status = header
        .lines()
        .next()
        .ok_or("broker returned no CONNECT status")?;
    let mut words = status.split_whitespace();
    let protocol = words.next().unwrap_or_default();
    let code = words.next().unwrap_or_default();
    if !matches!(protocol, "HTTP/1.0" | "HTTP/1.1") {
        return Err("invalid HTTP CONNECT response from broker".into());
    }
    if code != "200" {
        // The broker closes refusal responses and sends a short text reason.
        let mut reason = Vec::new();
        let _ = (&mut *response).take(1024).read_to_end(&mut reason);
        let reason = String::from_utf8_lossy(&reason);
        return Err(format!(
            "broker refused {target} ({}) {}",
            status.trim_end(),
            reason.trim()
        ));
    }

    Ok(())
}

fn io_error(e: io::Error) -> String {
    format!("CONNECT I/O: {e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_response_without_discarding_buffered_payload() {
        let mut input =
            BufReader::new(b"HTTP/1.1 200 Connection Established\r\n\r\n\x00\xff".as_slice());
        read_response(&mut input, "github.com:22").unwrap();
        let mut payload = Vec::new();
        input.read_to_end(&mut payload).unwrap();
        assert_eq!(payload, [0, 255]);
    }

    #[test]
    fn reports_broker_status_and_reason() {
        let mut input =
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 16\r\n\r\nport not allowed".as_slice();
        let error = read_response(&mut input, "example.com:22").unwrap_err();
        assert_eq!(
            error,
            "broker refused example.com:22 (HTTP/1.1 403 Forbidden) port not allowed"
        );
    }
}

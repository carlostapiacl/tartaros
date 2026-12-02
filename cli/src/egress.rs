//! CLI and TOML spelling for broker destinations.

use std::net::Ipv6Addr;

pub(crate) fn parse_port(port: &str) -> Option<u16> {
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok().filter(|p| *p != 0)
}

pub(crate) fn valid_host(host: &str) -> bool {
    // `*.example.com`: subdomains only, as sandbox-runtime spells it (DNS names only).
    if let Some(base) = host.strip_prefix("*.") {
        return base.parse::<Ipv6Addr>().is_err() && dns_name(base);
    }
    host.parse::<Ipv6Addr>().is_ok() || dns_name(host)
}

fn dns_name(host: &str) -> bool {
    !host.trim_matches('.').is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

pub(crate) fn parse_destination(entry: &str) -> Result<(String, u16), String> {
    let invalid = || {
        format!("invalid egress destination {entry:?}; expected HOST[:PORT] with a port from 1 to 65535")
    };
    let (host, port) = if let Some(bracketed) = entry.strip_prefix('[') {
        let (host, tail) = bracketed.split_once(']').ok_or_else(invalid)?;
        host.parse::<Ipv6Addr>().map_err(|_| invalid())?;
        let port = if tail.is_empty() {
            443
        } else {
            tail.strip_prefix(':')
                .and_then(parse_port)
                .ok_or_else(invalid)?
        };
        (host, port)
    } else if entry.parse::<Ipv6Addr>().is_ok() {
        (entry, 443)
    } else if let Some((host, port)) = entry.split_once(':') {
        (host, parse_port(port).ok_or_else(invalid)?)
    } else {
        (entry, 443)
    };
    if !valid_host(host) {
        return Err(invalid());
    }
    Ok((host.to_string(), port))
}

pub(crate) fn authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

pub(crate) fn permissions(entries: &[String]) -> impl Iterator<Item = (String, u16)> + '_ {
    entries
        .iter()
        .map(|entry| parse_destination(entry).expect("validated egress destination"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_destinations() {
        assert_eq!(
            parse_destination("*.github.com").unwrap(),
            ("*.github.com".into(), 443)
        );
        assert_eq!(
            parse_destination("*.github.com:22").unwrap(),
            ("*.github.com".into(), 22)
        );
        for bad in [
            "*",
            "*.",
            "*.*.github.com",
            "**.github.com",
            "*github.com",
            "*.::1",
            "a.*.com",
        ] {
            assert!(parse_destination(bad).is_err(), "{bad} should be invalid");
        }
    }
}

//! Address-resolution helpers for the daemon's transports.
//!
//! [`resolve`] accepts `host:port` (with an IPv6 zone naming its
//! interface), [`transport_ip`] the same spellings for a bare address,
//! and [`bind_tcp_reuse`] binds a `SO_REUSEADDR`/`SO_REUSEPORT` TCP
//! listener for the BGP and LDP listeners.

use core::str::FromStr;
use std::net::ToSocketAddrs;

use lr_core::addr::IpAddr;

/// Convert an `lr_core` address into its `std::net` counterpart
/// (for sockets and transport modules).
pub(crate) fn to_std_ip(ip: IpAddr) -> std::net::IpAddr {
    match ip {
        IpAddr::V4(o) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(o)),
        IpAddr::V6(o) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(o)),
    }
}

/// Bind a TCP listener with `SO_REUSEADDR` set (socket2, pre-bind).
///
/// Daemons restart frequently (test suites, SIGHUP-driven
/// supervisors, crash loops) and rebind the same port while the old
/// daemon's connections linger in TIME_WAIT. Linux tolerates that
/// only with the flag set; macOS rejects the rebind outright without
/// it ("Address already in use", os error 48). The Babel and LDP
/// sockets already set the flag for exactly this reason - the BGP
/// and BMP TCP listeners get the same treatment.
pub(crate) fn bind_tcp_reuse(addr: std::net::SocketAddr) -> std::io::Result<std::net::TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    sock.bind(&addr.into())?;
    sock.listen(128)?;
    Ok(sock.into())
}

pub(crate) fn resolve(addr: &str) -> Option<std::net::SocketAddr> {
    // `to_socket_addrs` accepts both `host:port` and `[v6]:port`,
    // including a *numeric* scope id (`[fe80::1%3]:179`). Try the
    // verbatim form first; a *named* zone (`[fe80::1%eth0]:179`,
    // `fe80::1%eth0`) needs the scope resolved by hand below.
    if let Ok(mut it) = addr.to_socket_addrs() {
        if let Some(a) = it.next() {
            return Some(a);
        }
    }
    if let Some(a) = resolve_scoped_ipv6(addr) {
        return Some(a);
    }
    if !addr.starts_with('[') && addr.contains("::") {
        let bracketed = format!("[{}]", addr);
        if let Some(port) = bracketed.rfind(']') {
            let host = &bracketed[1..port];
            // Default to BGP port 179 when no port was specified.
            let port_str = if bracketed[port..].starts_with("]:") {
                &bracketed[port + 2..]
            } else {
                "179"
            };
            if let Ok(port) = port_str.parse::<u16>() {
                use std::net::Ipv6Addr;
                if let Ok(v6) = host.parse::<Ipv6Addr>() {
                    return Some(std::net::SocketAddr::new(v6.into(), port));
                }
            }
        }
    }
    None
}

/// Parse an IPv6 literal that carries a `%zone` suffix - the spelling
/// the standard library's resolvers reject (`Ipv6Addr::from_str`
/// refuses any zone, and `to_socket_addrs` only understands a numeric
/// one). The zone becomes the socket's scope id (RFC 4007 section 2):
/// a numeric zone is the interface index itself, an interface name
/// resolves through `if_nametoindex`. Accepted shapes: `[v6%zone]:port`,
/// `[v6%zone]`, and a bare `v6%zone` - the port defaults to 179 like
/// the bracketless fallback above. Returns `None` for every input
/// without a zone (the caller's other paths handle those) and for a
/// zone that names no interface.
fn resolve_scoped_ipv6(addr: &str) -> Option<std::net::SocketAddr> {
    use std::net::{Ipv6Addr, SocketAddrV6};
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let tail = &rest[close + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().ok()?
        } else if tail.is_empty() {
            179
        } else {
            return None;
        };
        (host, port)
    } else {
        // A bare IPv6 literal cannot carry an unambiguous `:port`
        // suffix (every hextet separator is a colon); the whole
        // string is the address, the port is the BGP default.
        (addr, 179)
    };
    let (ip_part, zone) = host.split_once('%')?;
    let ip: Ipv6Addr = ip_part.parse().ok()?;
    // A numeric zone is the scope id itself (the `ipv6_scopeid_pton`
    // spelling); anything else is an interface name.
    let scope = match zone.parse::<u32>() {
        Ok(id) => id,
        Err(_) => lr_osroute::ospf_transport::ipv6_ifindex_of(zone)?,
    };
    Some(std::net::SocketAddr::V6(SocketAddrV6::new(
        ip, port, 0, scope,
    )))
}

/// Extract the IP component of a `host:port` or `[v6]:port` string.
/// Returns `None` when the address cannot be parsed - the caller treats
/// this as "no derivable local address" and falls back to other sources.
///
/// A bare IPv6 literal must be parsed whole *before* the `host:port`
/// split: every hextet separator is a colon, so splitting on the last
/// one would leave `fe80:` for `fe80::1` and silently return `None`.
/// That made a peer with `address = "fe80::1"` invisible to
/// [`match_inbound_peer`]. An optional `%zone` suffix is stripped
/// because `IpAddr` has no scope-id field: the kernel reports the zone
/// in the `SocketAddrV6` scope id on `accept()`, not in the address.
pub(crate) fn transport_ip(addr: &str) -> Option<IpAddr> {
    // Bracketed IPv6 form: `[v6]:port`, `[v6]`, optionally `%zone`.
    if addr.starts_with('[') {
        let end = addr.find(']')?;
        return parse_ip_literal(&addr[1..end]);
    }
    // A bare literal (IPv4, or IPv6 with an optional `%zone`) has no
    // port. This must come before the `host:port` split because an
    // IPv6 literal's last colon belongs to the address.
    if let Some(ip) = parse_ip_literal(addr) {
        return Some(ip);
    }
    // Plain `host:port` - last colon separates port (IPv4 or hostname).
    if let Some((host, _port)) = addr.rsplit_once(':') {
        return parse_ip_literal(host);
    }
    None
}

/// Parse an IP literal, ignoring an optional `%zone` suffix. The
/// result is canonical: an IPv4-mapped IPv6 spelling yields the plain
/// IPv4 address, so every configured address this helper feeds into
/// comparisons is one spelling per address.
fn parse_ip_literal(s: &str) -> Option<IpAddr> {
    let host = s.split_once('%').map_or(s, |(host, _zone)| host);
    IpAddr::from_str(host).ok().map(|ip| ip.canonical())
}

/// Convert a `std::net` address into its `lr_core` counterpart
/// (for sockets and transport modules).
pub(crate) fn lr_ip(addr: std::net::IpAddr) -> lr_core::addr::IpAddr {
    match addr {
        std::net::IpAddr::V4(v4) => lr_core::addr::IpAddr::V4(v4.octets()),
        std::net::IpAddr::V6(v6) => lr_core::addr::IpAddr::V6(v6.octets()),
    }
    .canonical()
}

#[cfg(test)]
mod resolve_tests {
    use super::*;

    /// The `%zone` suffix - an interface name - resolves to the
    /// interface's scope id in every spelling the connector accepts.
    /// The expected scope comes from the same `if_nametoindex` helper
    /// the daemon's transport layer uses, so the test pins the wiring
    /// (zone spelling -> scope id), not the platform's index numbers.
    #[test]
    fn interface_name_zone_resolves_to_the_scope_id() {
        let Some(entry) = lr_osroute::ospf_transport::list_interfaces()
            .ok()
            .and_then(|ifs| ifs.into_iter().next())
        else {
            // No enumerable interface (an exotic sandbox): the
            // unknown-zone test below still covers the None path.
            return;
        };
        let Some(scope) = lr_osroute::ospf_transport::ipv6_ifindex_of(&entry.name) else {
            return;
        };

        let bracketed =
            resolve(&format!("[fe80::1%{}]:179", entry.name)).expect("bracketed zone resolves");
        match bracketed {
            std::net::SocketAddr::V6(v6) => {
                assert_eq!(v6.scope_id(), scope);
                assert_eq!(v6.port(), 179);
            }
            other => panic!("expected a V6 socket address, got {other:?}"),
        }

        let bare = resolve(&format!("fe80::1%{}", entry.name)).expect("bare zone resolves");
        match bare {
            std::net::SocketAddr::V6(v6) => {
                assert_eq!(v6.scope_id(), scope);
                assert_eq!(v6.port(), 179, "the bare form defaults to the BGP port");
            }
            other => panic!("expected a V6 socket address, got {other:?}"),
        }
    }

    /// A zone that names no interface cannot be scoped; the resolver
    /// reports the failure instead of guessing scope 0.
    #[test]
    fn unknown_zone_name_fails_to_resolve() {
        assert!(resolve("[fe80::1%lr-no-such-interface]:179").is_none());
        assert!(resolve("fe80::1%lr-no-such-interface").is_none());
    }

    /// A numeric zone keeps its `to_socket_addrs` meaning: the number
    /// is the scope id itself.
    #[test]
    fn numeric_zone_still_resolves() {
        let a = resolve("[fe80::1%3]:179").expect("numeric zone resolves");
        match a {
            std::net::SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 3),
            other => panic!("expected a V6 socket address, got {other:?}"),
        }
    }
}

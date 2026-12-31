use super::*;

#[test]
fn md5_config_validation() {
    assert!(matches!(
        TcpAuth::md5("".as_bytes().to_vec()),
        Err(TcpAuthError::EmptyKey)
    ));
    let long = vec![b'k'; MAX_KEY_LEN + 1];
    assert!(matches!(
        TcpAuth::md5(long),
        Err(TcpAuthError::KeyTooLong(n)) if n == MAX_KEY_LEN + 1
    ));
    let ok = TcpAuth::md5(b"secret".as_slice()).unwrap();
    assert_eq!(
        ok,
        TcpAuth::Md5 {
            key: b"secret".to_vec()
        }
    );
    assert!(!ok.is_none());
}

#[test]
fn ao_config_validation() {
    assert!(matches!(
        TcpAuth::tcp_ao(vec![], TcpAoAlgorithm::HmacSha1, 0),
        Err(TcpAuthError::NoAoKeys)
    ));
    assert!(matches!(
        TcpAoKey::symmetric(1, ""),
        Err(TcpAuthError::EmptyKey)
    ));
    // MAC length over digest size rejected.
    assert!(matches!(
        TcpAuth::tcp_ao(
            vec![TcpAoKey::symmetric(1, "k").unwrap()],
            TcpAoAlgorithm::HmacSha1,
            21
        ),
        Err(TcpAuthError::BadMacLen {
            requested: 21,
            max: 20
        })
    ));
    // mac_len 0 -> algorithm default.
    let auth = TcpAuth::tcp_ao(
        vec![TcpAoKey::symmetric(1, "k").unwrap()],
        TcpAoAlgorithm::HmacSha1,
        0,
    )
    .unwrap();
    assert!(matches!(
        &auth,
        TcpAuth::Ao {
            mac_len: 12,
            ao_required: true,
            ..
        }
    ));
}

#[test]
fn algorithm_names() {
    assert_eq!(TcpAoAlgorithm::HmacSha1.kernel_name(), "hmac(sha1)");
    assert_eq!(TcpAoAlgorithm::CmacAes128.kernel_name(), "cmac(aes)");
    assert_eq!(
        TcpAoAlgorithm::parse("HMAC-SHA1"),
        Some(TcpAoAlgorithm::HmacSha1)
    );
    assert_eq!(
        TcpAoAlgorithm::parse("cmac(aes)"),
        Some(TcpAoAlgorithm::CmacAes128)
    );
    assert_eq!(TcpAoAlgorithm::parse("nope"), None);
}

#[test]
fn describe_never_leaks_key_material() {
    let md5 = TcpAuth::md5("topsecret").unwrap();
    assert_eq!(md5.describe(), "md5 (9-byte key)");
    assert!(!md5.describe().contains("topsecret"));

    let ao = TcpAuth::tcp_ao(
        vec![TcpAoKey::symmetric(7, "topsecret").unwrap()],
        TcpAoAlgorithm::HmacSha1,
        0,
    )
    .unwrap();
    assert_eq!(ao.describe(), "tcp-ao hmac(sha1) (1 key(s), maclen 12)");
    assert!(!ao.describe().contains("topsecret"));
}

#[test]
fn error_display() {
    let e = TcpAuthError::Os {
        context: "setsockopt(TCP_AO_ADD_KEY)",
        errno: ENOPROTOOPT,
    };
    assert!(e.is_kernel_unsupported());
    // The OS detail text is platform-specific (the Linux strerror
    // differs from the Win32 message table), so only the context
    // prefix and the raw-code suffix are pinned everywhere; the
    // exact strerror text is stable on Linux alone.
    let msg = e.to_string();
    assert!(msg.starts_with("setsockopt(TCP_AO_ADD_KEY): "));
    assert!(msg.contains(&format!("(os error {ENOPROTOOPT})")));
    #[cfg(target_os = "linux")]
    assert!(msg.contains("Protocol not available"));
    assert!(!TcpAuthError::ConnectTimeout.is_kernel_unsupported());
}

/// The partial-TCP-AO-backport error (`TCP_AO_ADD_KEY` works,
/// `TCP_AO_INFO` returns EINVAL) classifies as kernel-unsupported so
/// the live handshake tests skip gracefully on such kernels, while
/// the daemon's arm path fails closed with it - the listener never
/// silently runs without `ao_required`.
#[test]
fn ao_required_unavailable_is_kernel_unsupported() {
    let e = TcpAuthError::AoRequiredUnavailable { errno: 22 };
    assert!(e.is_kernel_unsupported());
    let msg = e.to_string();
    assert!(msg.contains("ao_required"));
    assert!(msg.contains("tcp_ao_without_ao_required"));
    // A plain EINVAL from another socket call stays a generic OS
    // error - only the ao_required path gets the dedicated variant.
    let os = TcpAuthError::Os {
        context: "setsockopt(TCP_AO_ADD_KEY)",
        errno: 22,
    };
    assert!(!os.is_kernel_unsupported());
}

/// The explicit opt-out constructor clears the flag after running the
/// same key/mac validation as `tcp_ao`.
#[test]
fn tcp_ao_without_ao_required_clears_the_flag() {
    let auth = TcpAuth::tcp_ao_without_ao_required(
        vec![TcpAoKey::symmetric(1, b"ao-secret".as_slice()).unwrap()],
        TcpAoAlgorithm::HmacSha1,
        0,
    )
    .unwrap();
    match auth {
        TcpAuth::Ao { ao_required, .. } => assert!(!ao_required),
        _ => panic!("expected TcpAuth::Ao"),
    }
    // Validation still applies.
    assert_eq!(
        TcpAuth::tcp_ao_without_ao_required(Vec::new(), TcpAoAlgorithm::HmacSha1, 0).unwrap_err(),
        TcpAuthError::NoAoKeys
    );
}

// -- Linux wire-structure layout pins: see `imp::layout_tests`. --------

// -- Live loopback handshakes (graceful skip on kernels lacking the
//    needed options) ----------------------------------------------------

#[cfg(target_os = "linux")]
mod live {
    use super::super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::time::Duration;

    fn skip(e: &TcpAuthError) -> bool {
        e.is_kernel_unsupported()
    }

    #[test]
    fn md5_loopback_authenticated_handshake() {
        let auth = TcpAuth::md5(b"interop-secret".as_slice()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Err(e) = arm_listener(&listener, &auth) {
            if skip(&e) {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener: {e}");
        }
        let addr = listener.local_addr().unwrap();
        let mut client = match connect_auth(addr, &auth, Duration::from_secs(5), None, None) {
            Ok(s) => s,
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            Err(e) => panic!("connect_auth: {e}"),
        };
        let (mut server, _) = listener.accept().expect("authenticated accept");
        client.write_all(b"ping").unwrap();
        server.write_all(b"pong").unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
    }

    #[test]
    fn md5_loopback_wrong_key_rejected() {
        let server_auth = TcpAuth::md5(b"alpha").unwrap();
        let client_auth = TcpAuth::md5(b"beta").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Err(e) = arm_listener(&listener, &server_auth) {
            if skip(&e) {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener: {e}");
        }
        let addr = listener.local_addr().unwrap();
        // The listener drops SYNs signed with the wrong key: connect
        // must fail (timeout or reset), never succeed.
        let r = connect_auth(addr, &client_auth, Duration::from_secs(1), None, None);
        match r {
            Ok(_) => panic!("connection with wrong MD5 key was accepted"),
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
            }
            Err(_) => {} // rejected as required
        }
        listener.set_nonblocking(true).unwrap();
        assert!(
            listener.accept().is_err(),
            "listener accepted an unauthenticated/wrongly-keyed connection"
        );
    }

    #[test]
    fn tcp_ao_loopback_authenticated_handshake() {
        let auth = TcpAuth::tcp_ao(
            vec![TcpAoKey::symmetric(1, b"ao-secret".as_slice()).unwrap()],
            TcpAoAlgorithm::HmacSha1,
            0,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Err(e) = arm_listener(&listener, &auth) {
            if skip(&e) {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener: {e}");
        }
        let addr = listener.local_addr().unwrap();
        let mut client = match connect_auth(addr, &auth, Duration::from_secs(5), None, None) {
            Ok(s) => s,
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            Err(e) => panic!("connect_auth: {e}"),
        };
        let (mut server, _) = listener.accept().expect("authenticated accept");
        client.write_all(b"ping").unwrap();
        server.write_all(b"pong").unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");
        client.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"pong");
    }

    #[test]
    fn tcp_ao_loopback_wrong_key_rejected() {
        let server_auth = TcpAuth::tcp_ao(
            vec![TcpAoKey::symmetric(1, b"alpha").unwrap()],
            TcpAoAlgorithm::HmacSha1,
            0,
        )
        .unwrap();
        // Same KeyID, different key bytes: the MAC check must fail.
        let client_auth = TcpAuth::tcp_ao(
            vec![TcpAoKey::symmetric(1, b"beta").unwrap()],
            TcpAoAlgorithm::HmacSha1,
            0,
        )
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Err(e) = arm_listener(&listener, &server_auth) {
            if skip(&e) {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener: {e}");
        }
        let addr = listener.local_addr().unwrap();
        let r = connect_auth(addr, &client_auth, Duration::from_secs(1), None, None);
        match r {
            Ok(_) => panic!("connection with wrong TCP-AO key was accepted"),
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
            }
            Err(_) => {} // rejected as required
        }
        listener.set_nonblocking(true).unwrap();
        assert!(
            listener.accept().is_err(),
            "listener accepted a connection failing TCP-AO verification"
        );
    }

    #[test]
    fn connect_auth_none_is_plain_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut s = connect_auth(addr, &TcpAuth::None, Duration::from_secs(5), None, None).unwrap();
        let (_c, _) = listener.accept().unwrap();
        s.write_all(b"x").unwrap();
    }

    /// RFC 5082 section 3.1 + section 2: with auth + GTSM combined, the `gtsm`
    /// parameter arms the fd *before* `connect(2)` so the SYN itself
    /// carries TTL 255, and installs the receive-side min-TTL filter
    /// on the same socket. The listener's min-TTL filter (255,
    /// single-hop) accepts that SYN and discards a kernel-default one
    /// (TTL 64) - the pre-fix `set_ttl`-after-connect behaviour left
    /// the session permanently unable to establish against a min-TTL
    /// peer. The loopback link does not decrement the TTL, so the
    /// armed value is exactly what the filter sees.
    #[test]
    fn md5_gtsm_loopback_syn_carries_the_armed_ttl() {
        use crate::gtsm::{arm_listener_gtsm, Gtsm};
        let auth = TcpAuth::md5(b"interop-secret".as_slice()).unwrap();
        let gtsm = Gtsm::single_hop();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Err(e) = arm_listener(&listener, &auth) {
            if skip(&e) {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener: {e}");
        }
        if let Err(e) = arm_listener_gtsm(&listener, &gtsm) {
            if e.is_kernel_unsupported() {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener_gtsm: {e}");
        }
        let addr = listener.local_addr().unwrap();

        // Armed TTL: the SYN passes the min-TTL filter and the MAC.
        let client = match connect_auth(addr, &auth, Duration::from_secs(5), None, Some(&gtsm)) {
            Ok(s) => s,
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            Err(e) => panic!("connect_auth with the armed TTL: {e}"),
        };
        assert_eq!(
            client.ttl().unwrap_or(0),
            u32::from(gtsm.outbound_ttl),
            "the established stream keeps the armed TTL"
        );
        let (_server, _peer) = listener
            .accept()
            .expect("min-TTL listener accepts the armed SYN");
        drop(client);

        // Without the TTL parameter the SYN departs at the kernel
        // default (64) and the min-TTL listener discards it: connect
        // times out. This is the RFC 5082 receive side doing its job -
        // the caller must ask for the TTL to interoperate with it.
        listener.set_nonblocking(true).unwrap();
        match connect_auth(addr, &auth, Duration::from_secs(1), None, None) {
            Ok(_) => panic!("kernel-default TTL SYN passed a min-TTL 255 filter"),
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
            }
            Err(_) => {} // discarded as required
        }
    }

    /// Source binding + MD5: the SYN must carry both the configured
    /// source IP (so the peer's `neighbor <ip>` match and the kernel's
    /// per-peer key selection both find it) and the MAC. The accepted
    /// socket's peer address must match the bound source, proving the
    /// bind happened before connect.
    #[test]
    fn md5_loopback_source_bound_handshake() {
        // 127.0.0.9 is a valid loopback alias on Linux; binding to it
        // sources the SYN from 127.0.0.9 instead of the kernel's
        // default 127.0.0.1. On macOS/other platforms where 127.0.0.9
        // is not configured on lo0, the bind returns EADDRNOTAVAIL
        // and the test skips - the daemon's `connect_secure` retries
        // without the bind in that case, but this test pins the
        // bind-actually-happened contract.
        let local = std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 9)),
            0,
        );
        let auth = TcpAuth::md5(b"interop-secret".as_slice()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        if let Err(e) = arm_listener(&listener, &auth) {
            if skip(&e) {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener: {e}");
        }
        let addr = listener.local_addr().unwrap();
        let mut client = match connect_auth(addr, &auth, Duration::from_secs(5), Some(local), None)
        {
            Ok(s) => s,
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            Err(e) if e.is_addr_not_available() => {
                eprintln!("skipped (loopback alias 127.0.0.9 not assigned): {e}");
                return;
            }
            Err(e) => panic!("connect_auth with bind: {e}"),
        };
        let (_server, peer) = listener.accept().expect("authenticated accept");
        // The accepted socket's peer address carries the bound source
        // IP (127.0.0.9), proving the bind happened before connect.
        assert_eq!(
            peer.ip(),
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 9)),
            "accepted connection sourced from the bound local address"
        );
        client.write_all(b"ping").unwrap();
    }

    /// A dual-stack listener - an AF_INET6 socket with `IPV6_V6ONLY`
    /// off - takes IPv4 connections on the v4-mapped path, and the
    /// kernel matches MD5 keys by the *connection's* family: the
    /// `::/0` wildcard alone never matches an IPv4 SYN (the handshake
    /// times out; the SYN's hash counts as unexpected), and an
    /// `AF_INET` sockaddr key is refused outright on an `AF_INET6`
    /// socket. `arm_listener` installs the `::ffff:0.0.0.0` wildcard
    /// alongside, which the kernel stores as the IPv4 wildcard. The
    /// v4-mapped handshake must therefore authenticate like the
    /// native one, and a keyless IPv4 SYN must still be refused.
    #[test]
    fn md5_dual_stack_listener_authenticates_the_v4_mapped_path() {
        let auth = TcpAuth::md5(b"dual-stack-secret".as_slice()).unwrap();
        // A plain std bind to `[::]` is dual-stack wherever the
        // kernel's `net.ipv6.bindv6only` is 0 (the universal default).
        // Probe it: a v6-only kernel config skips the test rather
        // than asserting a property the platform cannot express.
        let listener = match TcpListener::bind("[::]:0") {
            Ok(l) => l,
            Err(_) => {
                eprintln!("skipped (kernel): no IPv6 support");
                return;
            }
        };
        let port = listener.local_addr().unwrap().port();
        let probe = std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, port));
        match std::net::TcpStream::connect_timeout(&probe, Duration::from_secs(2)) {
            Ok(_) => {}
            Err(_) => {
                eprintln!("skipped (kernel): the v6 listener refuses v4-mapped connections");
                return;
            }
        }
        if let Err(e) = arm_listener(&listener, &auth) {
            if skip(&e) {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            panic!("arm_listener (dual-stack): {e}");
        }
        let v4 = probe;
        // Drain the probe connection: it sits in the accept queue
        // ahead of the authenticated handshake below.
        drop(listener.accept().expect("the probe connection is queued"));

        // The v4-mapped handshake authenticates and exchanges bytes.
        let mut client = match connect_auth(v4, &auth, Duration::from_secs(5), None, None) {
            Ok(s) => s,
            Err(e) if skip(&e) => {
                eprintln!("skipped (kernel): {e}");
                return;
            }
            Err(e) => panic!("v4-mapped connect_auth: {e}"),
        };
        let (mut server, _) = listener.accept().expect("authenticated v4-mapped accept");
        client.write_all(b"ping").unwrap();
        server.write_all(b"pong").unwrap();
        let mut buf = [0u8; 4];
        server.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"ping");

        // A keyless IPv4 SYN is dropped: the wildcard key is in force
        // for the v4-mapped path too, not just the native one.
        if std::net::TcpStream::connect_timeout(&v4, Duration::from_secs(2)).is_ok() {
            panic!("keyless v4-mapped connection was accepted");
        }
    }
}

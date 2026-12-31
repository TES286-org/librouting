//! TCP session authentication for routing protocols - RFC 2385 (TCP MD5)
//! and RFC 5925 (TCP Authentication Option).
//!
//! BGP sessions ride directly on TCP, so per-packet authentication is a
//! *transport* concern, not a protocol one: the kernel signs and verifies
//! every segment (including SYN) and the library only has to install the
//! right keys on the right sockets. That is why this module lives in the
//! system-integration crate instead of `lr-bgp` - the protocol engine stays
//! OS-independent and simply never sees unauthenticated traffic.
//!
//! ## Model
//!
//! - [`TcpAuth::Md5`] - a single shared secret (RFC 2385). The kernel MACs
//!   every segment with HMAC-MD5 over the pseudo-header. Universally
//!   supported by BIRD, FRR and every Linux since 2.6.20 (wildcard listener
//!   keys need `TCP_MD5SIG_EXT`, i.e. kernel >= 4.14).
//! - [`TcpAuth::Ao`] - a set of Master Key Tuples (RFC 5925 section 3.1):
//!   SendID, RecvID, key bytes, MAC algorithm and MAC length. The kernel
//!   performs traffic-key derivation (RFC 5926 KDFs), SNE maintenance and RNext
//!   key negotiation. Requires Linux >= 6.7 (`CONFIG_TCP_AO`).
//!
//! ## Sockets and roles
//!
//! - **Listener** ([`arm_listener`]): keys are installed with a wildcard
//!   peer address (`prefix = 0`), so every inbound connection must
//!   authenticate. A dual-stack listener (an AF_INET6 socket with
//!   `IPV6_V6ONLY` off) receives one wildcard key *per family*: the
//!   kernel matches MD5/AO keys by the connection's family, so a
//!   v6-only wildcard would silently refuse every IPv4 peer. The
//!   kernel copies the key set onto accepted sockets.
//! - **Connector** ([`connect_auth`]): the socket is created by hand so the
//!   keys can be installed *before* `connect(2)` - the SYN itself carries
//!   the MAC. A non-blocking connect plus `poll(2)` preserves the
//!   connect-with-timeout behaviour embedders expect. When the caller
//!   supplies a `local` address, the socket is `bind(2)`-ed to it
//!   between key installation and `connect(2)` so the SYN also carries
//!   the configured source IP - the same combined posture BIRD/FRR
//!   offer via `local <ip>` + `password`/`ttl security`. The optional
//!   `gtsm` argument arms the fd's TTL *before* `connect(2)` (RFC 5082
//!   section 3.1 GTSM) so the SYN itself carries the TTL a min-TTL peer
//!   demands - a post-connect `set_ttl` would leave the handshake
//!   segments at the kernel default - and installs the receive-side
//!   min-TTL filter on the same fd (RFC 5082 section 2 filters both
//!   directions of the session), the filter FRR's
//!   `bgp_set_socket_ttl` arms on its connect sockets.
//!
//! ## Platform support
//!
//! | Platform | MD5 | TCP-AO |
//! |----------|-----|--------|
//! | Linux    | yes | yes (>= 6.7) |
//! | BSD/macOS/Windows | no ([`TcpAuthError::Unsupported`]) |
//!
//! The BSDs do ship a `TCP_MD5SIG` option, but with a struct layout that
//! differs from Linux (and no TCP-AO), so this crate implements neither
//! there. Embedders on those
//! systems implement their own socket arming and keep using [`TcpAuth`]
//! as the configuration model.
//!
//! ## Example
//!
//! ```no_run
//! use std::net::TcpListener;
//! use lr_osroute::tcp_auth::{TcpAuth, arm_listener, connect_auth};
//! use std::time::Duration;
//!
//! let auth = TcpAuth::md5("shared-secret").unwrap();
//! let listener = TcpListener::bind("127.0.0.1:1179").unwrap();
//! arm_listener(&listener, &auth).unwrap();
//! let stream = connect_auth("127.0.0.1:1179".parse().unwrap(), &auth,
//!                          Duration::from_secs(5), None, None).unwrap();
//! # let _ = stream;
//! ```

use std::fmt;

/// Maximum key length accepted by both `TCP_MD5SIG` and `TCP_AO_ADD_KEY`.
pub const MAX_KEY_LEN: usize = 80;

// ---------------------------------------------------------------------------
// Configuration model (platform-independent)
// ---------------------------------------------------------------------------

/// MAC algorithm for a TCP-AO Master Key Tuple (RFC 5925 section 2 / RFC 5926).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TcpAoAlgorithm {
    /// HMAC-SHA1-96 - the mandatory-to-implement algorithm (default).
    #[default]
    HmacSha1,
    /// AES-128-CMAC - the second standard algorithm.
    CmacAes128,
}

impl TcpAoAlgorithm {
    /// Kernel crypto-API name for `struct tcp_ao_add.alg_name`.
    pub fn kernel_name(self) -> &'static str {
        match self {
            TcpAoAlgorithm::HmacSha1 => "hmac(sha1)",
            TcpAoAlgorithm::CmacAes128 => "cmac(aes)",
        }
    }

    /// Maximum MAC length (digest size) the algorithm can produce.
    pub fn digest_size(self) -> u8 {
        match self {
            TcpAoAlgorithm::HmacSha1 => 20,
            TcpAoAlgorithm::CmacAes128 => 16,
        }
    }

    /// Default MAC length (RFC 5925 section 5.1 truncated MAC conventions).
    pub fn default_mac_len(self) -> u8 {
        12
    }

    /// Parses a user-facing algorithm name (daemon CLI / config).
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "hmac-sha1" | "hmac(sha1)" | "hmac_sha1" => Some(TcpAoAlgorithm::HmacSha1),
            "cmac-aes" | "cmac(aes)" | "aes-128-cmac" | "cmac_aes" => {
                Some(TcpAoAlgorithm::CmacAes128)
            }
            _ => None,
        }
    }
}

/// One TCP-AO Master Key Tuple (RFC 5925 section 3.1) reduced to the fields the
/// kernel socket API consumes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoKey {
    /// KeyID placed in the TCP-AO option of outgoing segments (`sndid`).
    pub send_id: u8,
    /// KeyID that must appear in the peer's segments to select this MKT
    /// (`rcvid`).
    pub recv_id: u8,
    /// Raw key bytes (1..=[`MAX_KEY_LEN`]).
    pub key: Vec<u8>,
}

impl TcpAoKey {
    /// Creates a symmetric MKT (`send_id == recv_id`, the common case).
    pub fn symmetric(id: u8, key: impl Into<Vec<u8>>) -> Result<Self, TcpAuthError> {
        Self::new(id, id, key)
    }

    /// Creates an MKT with distinct send/receive KeyIDs.
    pub fn new(send_id: u8, recv_id: u8, key: impl Into<Vec<u8>>) -> Result<Self, TcpAuthError> {
        let key = key.into();
        if key.is_empty() {
            return Err(TcpAuthError::EmptyKey);
        }
        if key.len() > MAX_KEY_LEN {
            return Err(TcpAuthError::KeyTooLong(key.len()));
        }
        Ok(Self {
            send_id,
            recv_id,
            key,
        })
    }
}

/// Transport authentication configuration for one BGP session.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum TcpAuth {
    /// No authentication (plain TCP).
    #[default]
    None,
    /// RFC 2385 TCP MD5 with one shared secret.
    Md5 { key: Vec<u8> },
    /// RFC 5925 TCP-AO with a set of Master Key Tuples.
    Ao {
        /// Master Key Tuples; the first entry is the Current/RNext key.
        keys: Vec<TcpAoKey>,
        algorithm: TcpAoAlgorithm,
        /// MAC length in bytes; RFC 5925 truncated MAC (0 = algorithm
        /// default, 12 for hmac(sha1)).
        mac_len: u8,
        /// Reject inbound connections that carry no TCP-AO option
        /// (`TCP_AO_INFO.ao_required`).
        ao_required: bool,
    },
}

impl TcpAuth {
    /// RFC 2385 configuration with one shared secret.
    pub fn md5(key: impl Into<Vec<u8>>) -> Result<Self, TcpAuthError> {
        let key = key.into();
        if key.is_empty() {
            return Err(TcpAuthError::EmptyKey);
        }
        if key.len() > MAX_KEY_LEN {
            return Err(TcpAuthError::KeyTooLong(key.len()));
        }
        Ok(TcpAuth::Md5 { key })
    }

    /// RFC 5925 configuration. `mac_len == 0` selects the algorithm
    /// default. The first key becomes Current/RNext on the socket.
    pub fn tcp_ao(
        keys: Vec<TcpAoKey>,
        algorithm: TcpAoAlgorithm,
        mac_len: u8,
    ) -> Result<Self, TcpAuthError> {
        if keys.is_empty() {
            return Err(TcpAuthError::NoAoKeys);
        }
        let mac_len = if mac_len == 0 {
            algorithm.default_mac_len()
        } else {
            if mac_len > algorithm.digest_size() {
                return Err(TcpAuthError::BadMacLen {
                    requested: mac_len,
                    max: algorithm.digest_size(),
                });
            }
            mac_len
        };
        Ok(TcpAuth::Ao {
            keys,
            algorithm,
            mac_len,
            ao_required: true,
        })
    }

    /// RFC 5925 configuration with the `ao_required` listener hardening
    /// explicitly disabled: the keys still authenticate the handshake
    /// (`TCP_AO_ADD_KEY`), but the listener does not reject inbound
    /// connections that carry no TCP-AO option. This is the explicit
    /// opt-out for kernels whose `TCP_AO_INFO` rejects the flag
    /// ([`TcpAuthError::AoRequiredUnavailable`]) - arming an
    /// `ao_required` listener there fails closed by design, so an
    /// operator who genuinely accepts the weaker posture says so here.
    pub fn tcp_ao_without_ao_required(
        keys: Vec<TcpAoKey>,
        algorithm: TcpAoAlgorithm,
        mac_len: u8,
    ) -> Result<Self, TcpAuthError> {
        let mut auth = Self::tcp_ao(keys, algorithm, mac_len)?;
        if let TcpAuth::Ao { ao_required, .. } = &mut auth {
            *ao_required = false;
        }
        Ok(auth)
    }

    /// True when no authentication is configured.
    pub fn is_none(&self) -> bool {
        matches!(self, TcpAuth::None)
    }

    /// One-line description for logs and banners. Never contains key
    /// material - only lengths and identifiers.
    pub fn describe(&self) -> String {
        match self {
            TcpAuth::None => "none".to_string(),
            TcpAuth::Md5 { key } => format!("md5 ({}-byte key)", key.len()),
            TcpAuth::Ao {
                keys,
                algorithm,
                mac_len,
                ..
            } => format!(
                "tcp-ao {} ({} key(s), maclen {})",
                algorithm.kernel_name(),
                keys.len(),
                mac_len
            ),
        }
    }
}

/// Errors from configuring or applying TCP authentication.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TcpAuthError {
    /// Key material is empty.
    EmptyKey,
    /// Key material exceeds [`MAX_KEY_LEN`] bytes.
    KeyTooLong(usize),
    /// TCP-AO configured without any Master Key Tuple.
    NoAoKeys,
    /// Requested MAC length exceeds the algorithm digest size.
    BadMacLen { requested: u8, max: u8 },
    /// The platform has no TCP auth socket-option support.
    Unsupported(&'static str),
    /// The connect did not complete within the timeout.
    ConnectTimeout,
    /// A socket operation failed; `errno` is the OS error code.
    Os { context: &'static str, errno: i32 },
    /// The kernel accepted the AO keys but rejected the per-socket
    /// `TCP_AO_INFO` `ao_required` hardening (EINVAL) - observed on
    /// kernels with a partial TCP-AO backport, where
    /// `setsockopt(TCP_AO_ADD_KEY)` succeeds but `TCP_AO_INFO` fails.
    /// Surfaced instead of silently dropping the flag: an
    /// `ao_required` listener that accepts unauthenticated inbound
    /// connections is exactly what the configuration promised to
    /// prevent (RFC 5925 section 7.1). Callers that accept the weaker
    /// posture may re-arm explicitly with
    /// [`TcpAuth::tcp_ao_without_ao_required`].
    AoRequiredUnavailable { errno: i32 },
}

impl TcpAuthError {
    /// True when the running kernel lacks the requested socket option -
    /// e.g. TCP-AO on kernels older than Linux 6.7 (`ENOPROTOOPT`), or
    /// a partial TCP-AO backport whose `TCP_AO_INFO` rejects the
    /// `ao_required` flag (EINVAL while `TCP_AO_ADD_KEY` works).
    /// Callers may degrade gracefully (skip) instead of failing hard.
    pub fn is_kernel_unsupported(&self) -> bool {
        match self {
            TcpAuthError::Os { errno, .. } => *errno == ENOPROTOOPT,
            TcpAuthError::AoRequiredUnavailable { .. } => true,
            _ => false,
        }
    }

    /// True when the failure is `bind(2)` rejecting the requested local
    /// address - typically `EADDRNOTAVAIL` because the address is not
    /// assigned to any interface (the lab-config `192.0.2.x` case). The
    /// daemon's connector uses this to fall back to the kernel-chosen
    /// source address, mirroring [`crate::tcp_bind::connect_bound`]'s
    /// `AddrNotAvailable` arm. Only the Linux value is produced by this
    /// module; the non-Linux stubs return [`TcpAuthError::Unsupported`].
    pub fn is_addr_not_available(&self) -> bool {
        matches!(self, TcpAuthError::Os { context, errno } if *context == "bind" && *errno == EADDRNOTAVAIL)
    }
}

impl fmt::Display for TcpAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TcpAuthError::EmptyKey => write!(f, "authentication key is empty"),
            TcpAuthError::KeyTooLong(n) => {
                write!(f, "authentication key is {n} bytes (max {MAX_KEY_LEN})")
            }
            TcpAuthError::NoAoKeys => write!(f, "tcp-ao needs at least one key"),
            TcpAuthError::BadMacLen { requested, max } => {
                write!(f, "mac length {requested} exceeds digest size {max}")
            }
            TcpAuthError::Unsupported(why) => write!(f, "unsupported on this platform: {why}"),
            TcpAuthError::ConnectTimeout => write!(f, "connect timed out"),
            TcpAuthError::Os { context, errno } => {
                let e = std::io::Error::from_raw_os_error(*errno);
                write!(f, "{context}: {e}")
            }
            TcpAuthError::AoRequiredUnavailable { errno } => {
                let e = std::io::Error::from_raw_os_error(*errno);
                write!(
                    f,
                    "setsockopt(TCP_AO_INFO, ao_required) failed: {e} - \
                     the kernel cannot enforce authenticated-only inbound \
                     connections (re-arm with tcp_ao_without_ao_required \
                     to accept the weaker posture explicitly)"
                )
            }
        }
    }
}

impl std::error::Error for TcpAuthError {}

/// `ENOPROTOOPT` - the errno a kernel returns for an unknown socket
/// option: Linux 92, macOS and the BSDs 42, Windows `WSAENOPROTOOPT`
/// 10042. Only the Linux value can be produced by this module's own
/// calls (the non-Linux stubs return [`TcpAuthError::Unsupported`]);
/// the per-platform values keep the comparison honest everywhere.
#[cfg(target_os = "linux")]
const ENOPROTOOPT: i32 = 92;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
const ENOPROTOOPT: i32 = 42;
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd"
)))]
const ENOPROTOOPT: i32 = 10042;

/// `EADDRNOTAVAIL` - the errno `bind(2)` returns when the requested
/// local address is not assigned to any interface. Only the Linux
/// value is produced by this module's own `bind(2)` call (the non-Linux
/// stubs return [`TcpAuthError::Unsupported`]); the per-platform
/// values keep `is_addr_not_available()` honest everywhere.
#[cfg(target_os = "linux")]
const EADDRNOTAVAIL: i32 = 99;
#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "netbsd"))]
const EADDRNOTAVAIL: i32 = 49;
#[cfg(target_os = "windows")]
const EADDRNOTAVAIL: i32 = 10049; // WSAEADDRNOTAVAIL
#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "windows"
)))]
const EADDRNOTAVAIL: i32 = -1; // unknown platform - sentinel

// ---------------------------------------------------------------------------
// Public API - Linux implementation
// ---------------------------------------------------------------------------

#[cfg(all(feature = "std", target_os = "linux"))]
#[allow(clashing_extern_declarations)]
mod imp {
    use super::{TcpAoAlgorithm, TcpAuth, TcpAuthError, MAX_KEY_LEN};
    use crate::gtsm::{Gtsm, GtsmError};
    use std::mem::{size_of, zeroed};
    use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::time::{Duration, Instant};

    // Socket-option constants (uapi/linux/tcp.h, asm-generic/socket.h).
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;
    const SOL_SOCKET: i32 = 1;
    const SO_ERROR: i32 = 4;
    const SOL_TCP: i32 = 6; // IPPROTO_TCP
    const SOL_IP: i32 = 0;
    const IP_TTL: i32 = 2;
    const SOL_IPV6: i32 = 41;
    const IPV6_UNICAST_HOPS: i32 = 16;
    const IPV6_V6ONLY: i32 = 26;
    const TCP_MD5SIG: i32 = 14;
    const TCP_MD5SIG_EXT: i32 = 32;
    const TCP_MD5SIG_FLAG_PREFIX: u8 = 0x1;
    const TCP_AO_ADD_KEY: i32 = 38;
    const TCP_AO_INFO: i32 = 40;

    // Socket / fcntl / poll constants.
    const SOCK_STREAM: i32 = 1;
    const SOCK_NONBLOCK: i32 = 0o4000;
    const O_NONBLOCK: i32 = 0o4000;
    const F_GETFL: i32 = 3;
    const F_SETFL: i32 = 4;
    const POLL_OUT: i16 = 0x4;
    const POLL_ERR: i16 = 0x8;
    const POLL_HUP: i16 = 0x10;
    const EINPROGRESS: i32 = 115;
    const EINTR: i32 = 4;
    const EADDRNOTAVAIL: i32 = 99;
    const EINVAL: i32 = 22;

    /// `struct sockaddr_storage` (128 bytes).
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockaddrStorage {
        ss_family: u16,
        __pad: [u8; 126],
    }

    /// `struct tcp_md5sig` - uapi/linux/tcp.h.
    #[repr(C)]
    struct TcpMd5sig {
        tcpm_addr: SockaddrStorage,  // address associated with the key
        tcpm_flags: u8,              // extension flags
        tcpm_prefixlen: u8,          // address prefix
        tcpm_keylen: u16,            // key length
        tcpm_ifindex: i32,           // device index for scope
        tcpm_key: [u8; MAX_KEY_LEN], // key (binary)
    }

    /// `struct tcp_ao_add` - setsockopt(TCP_AO_ADD_KEY).
    ///
    /// The `set_current`/`set_rnext` bitfield occupies a `u32` with
    /// `set_current` at bit 0 and `set_rnext` at bit 1; this manual layout
    /// matches the GCC ABI on the little-endian targets librouting ships
    /// for (x86_64, aarch64, riscv64).
    ///
    /// On big-endian targets (s390x) GCC allocates C bitfields from
    /// the MSB, so `set_current` is at bit 31 and `set_rnext` at bit
    /// 30. The [`ao_bit`] helper picks the correct bit position
    /// based on `cfg!(target_endian)`.
    #[repr(C, align(8))]
    struct TcpAoAdd {
        addr: SockaddrStorage, // peer's address for the key
        alg_name: [u8; 64],    // crypto hash algorithm to use
        ifindex: i32,          // L3 dev index for VRF
        flags: u32,            // bit0 set_current, bit1 set_rnext
        reserved2: u16,        // must be 0
        prefix: u8,            // peer's address prefix
        sndid: u8,             // SendID for outgoing segments
        rcvid: u8,             // RecvID to match for incoming segments
        maclen: u8,            // length of authentication code (hash)
        keyflags: u8,          // TCP_AO_KEYF_*
        keylen: u8,            // length of ::key
        key: [u8; MAX_KEY_LEN],
    }

    /// `struct tcp_ao_info_opt` - setsockopt(TCP_AO_INFO).
    ///
    /// Bitfield in `flags`: bit0 set_current, bit1 set_rnext, bit2
    /// ao_required, bit3 set_counters, bit4 accept_icmps. On
    /// little-endian these are LSB-first; on big-endian (s390x) GCC
    /// allocates from the MSB, so set_current is at bit 31, etc.
    /// The [`ao_bit`] helper computes the correct position.
    #[repr(C, align(8))]
    struct TcpAoInfoOpt {
        flags: u32,
        reserved2: u16,
        current_key: u8,
        rnext: u8,
        pkt_good: u64,
        pkt_bad: u64,
        pkt_key_not_found: u64,
        pkt_ao_required: u64,
        pkt_dropped_icmp: u64,
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    extern "C" {
        fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
        fn getsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *mut core::ffi::c_void,
            optlen: *mut u32,
        ) -> i32;
        // `bind` is also declared in `linux.rs`, `tcp_bind.rs` and
        // `seg6_route.rs` with the same `*const c_void` second arg
        // (the C signature is `const struct sockaddr *`, opaque to
        // Rust). Keeping the same shape keeps the linker honest; the
        // `#[allow(clashing_extern_declarations)]` above suppresses
        // the rustc lint for the redeclaration.
        fn bind(fd: i32, addr: *const core::ffi::c_void, addrlen: u32) -> i32;
        fn connect(fd: i32, addr: *const SockaddrStorage, addrlen: u32) -> i32;
        // `poll` is also declared in `linux.rs`; `nfds_t` is
        // `unsigned long` (pointer-sized), so the parameter is
        // `usize` there and here - the shapes must agree, the crate
        // links one C symbol.
        fn poll(fds: *mut PollFd, nfds: usize, timeout_ms: i32) -> i32;
        fn fcntl(fd: i32, cmd: i32, ...) -> i32;
        fn close(fd: i32) -> i32;
    }

    fn errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// Compute the bit mask for a C bitfield member at `index` within a
    /// `u32` storage unit, matching the kernel's GCC ABI on every
    /// target.
    ///
    /// GCC allocates C bitfields from the LSB on little-endian targets
    /// (x86_64, aarch64, RISC-V) and from the MSB on big-endian targets
    /// (s390x). The kernel's `struct tcp_ao_add` and
    /// `struct tcp_ao_info_opt` both use `__u32 name :1` bitfields, so
    /// the first member (index 0) is at bit 0 on little-endian and bit
    /// 31 on big-endian. Without this helper, TCP-AO key installation
    /// (`set_current`/`set_rnext` flags) and `ao_required` would set
    /// the wrong bits on s390x - the kernel sees `set_current = 0`
    /// and returns `EINVAL` for the connector-side `TCP_AO_ADD_KEY`
    /// because neither Current nor RNext is actually set.
    fn ao_bit(index: u32) -> u32 {
        if cfg!(target_endian = "big") {
            1u32 << (31 - index)
        } else {
            1u32 << index
        }
    }

    fn os_error(context: &'static str) -> TcpAuthError {
        TcpAuthError::Os {
            context,
            errno: errno(),
        }
    }

    /// Encodes an IP address (and optional port) as the
    /// `sockaddr_storage` payload of a key structure. Port is zeroed:
    /// both `TCP_MD5SIG` and `TCP_AO_ADD_KEY` match on address only.
    fn key_addr(ip: IpAddr) -> SockaddrStorage {
        let mut s: SockaddrStorage = unsafe { zeroed() };
        match ip {
            IpAddr::V4(v4) => {
                s.ss_family = AF_INET;
                s.__pad[2..6].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                s.ss_family = AF_INET6;
                s.__pad[6..22].copy_from_slice(&v6.octets());
            }
        }
        s
    }

    /// Wildcard address in the family of a listener (for arming keys that
    /// authenticate *any* inbound peer).
    fn any_addr(family: u16) -> SockaddrStorage {
        let mut s: SockaddrStorage = unsafe { zeroed() };
        s.ss_family = family;
        s
    }

    /// `::ffff:0.0.0.0` in an `AF_INET6` sockaddr: the v4 wildcard in
    /// the representation `tcp_v6_parse_md5_keys` accepts - the kernel
    /// stores it as an `AF_INET` key covering every IPv4 peer of a
    /// dual-stack listener (an `AF_INET` sockaddr on an `AF_INET6`
    /// socket returns `EINVAL`, and the v6 `::/0` key never matches a
    /// v4-mapped connection because MD5 lookups run in the
    /// connection's family).
    fn v4_mapped_any_addr() -> SockaddrStorage {
        let mut s: SockaddrStorage = unsafe { zeroed() };
        s.ss_family = AF_INET6;
        // sockaddr_in6 layout inside __pad: port 0..2, flowinfo 2..6,
        // address 6..22 - `sock_addr` documents the offsets. The
        // v4-mapped form is 80 zero bits, 16 one bits, then the 32-bit
        // address: within sin6_addr that is bytes 10..12 = 0xff
        // (__pad 16..18); the trailing v4 part stays zero for the
        // wildcard.
        s.__pad[16..18].fill(0xff);
        s
    }

    /// Full sockaddr (with port) for connect(2). Field offsets inside
    /// `__pad` (which starts at absolute offset 2):
    /// `sockaddr_in`  - port `0..2`, address `2..6`.
    /// `sockaddr_in6` - port `0..2`, flowinfo `2..6`, address `6..22`,
    /// scope-id `22..26` (host byte order - `sin6_scope_id` is a
    /// `__u32`, NOT `__be32`; only `sin6_port` and `sin6_flowinfo`'s
    /// flow label bits are wire-order).
    fn sock_addr(addr: SocketAddr) -> (SockaddrStorage, u32) {
        let mut s: SockaddrStorage = unsafe { zeroed() };
        let port = addr.port().to_be_bytes();
        match addr {
            SocketAddr::V4(v4) => {
                s.ss_family = AF_INET;
                s.__pad[0..2].copy_from_slice(&port);
                s.__pad[2..6].copy_from_slice(&v4.ip().octets());
                (s, 16)
            }
            SocketAddr::V6(v6) => {
                s.ss_family = AF_INET6;
                s.__pad[0..2].copy_from_slice(&port);
                // __pad[2..6] is sin6_flowinfo, left zeroed.
                s.__pad[6..22].copy_from_slice(&v6.ip().octets());
                s.__pad[22..26].copy_from_slice(&v6.scope_id().to_ne_bytes());
                (s, 28)
            }
        }
    }

    /// Like [`sock_addr`] but with the port forced to 0 (ephemeral) -
    /// the shape `bind(2)` wants for the local side of an outbound
    /// connection (the kernel picks an unused port from the ephemeral
    /// range). The caller's `local.port()` is meaningful only for
    /// `connect(2)`'s remote side; for `bind(2)` it would request a
    /// specific port, which is wrong for a client socket.
    fn bind_addr(addr: SocketAddr) -> (SockaddrStorage, u32) {
        let mut s: SockaddrStorage = unsafe { zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                s.ss_family = AF_INET;
                // port stays zeroed - kernel picks the ephemeral port.
                s.__pad[2..6].copy_from_slice(&v4.ip().octets());
                (s, 16)
            }
            SocketAddr::V6(v6) => {
                s.ss_family = AF_INET6;
                // __pad[0..2] is sin6_port, left zeroed.
                // __pad[2..6] is sin6_flowinfo, left zeroed.
                s.__pad[6..22].copy_from_slice(&v6.ip().octets());
                s.__pad[22..26].copy_from_slice(&v6.scope_id().to_ne_bytes());
                (s, 28)
            }
        }
    }

    // -- key installation ---------------------------------------------------

    /// Installs an RFC 2385 key for a specific peer address (exact match).
    fn add_md5_key(fd: i32, peer: IpAddr, key: &[u8]) -> Result<(), TcpAuthError> {
        let mut md5: TcpMd5sig = unsafe { zeroed() };
        md5.tcpm_addr = key_addr(peer);
        md5.tcpm_keylen = key.len() as u16;
        md5.tcpm_key[..key.len()].copy_from_slice(key);
        // SAFETY: `md5` is a valid, fully-initialized repr(C) struct and
        // `setsockopt` only reads `size_of::<TcpMd5sig>()` bytes from it.
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_TCP,
                TCP_MD5SIG,
                (&raw const md5) as *const core::ffi::c_void,
                size_of::<TcpMd5sig>() as u32,
            )
        };
        if rc < 0 {
            return Err(os_error("setsockopt(TCP_MD5SIG)"));
        }
        Ok(())
    }

    /// Installs an RFC 2385 wildcard key (prefix 0 - any peer). Requires
    /// `TCP_MD5SIG_EXT` (kernel >= 4.14).
    fn add_md5_wildcard_key(
        fd: i32,
        addr: SockaddrStorage,
        key: &[u8],
    ) -> Result<(), TcpAuthError> {
        let mut md5: TcpMd5sig = unsafe { zeroed() };
        md5.tcpm_addr = addr;
        md5.tcpm_flags = TCP_MD5SIG_FLAG_PREFIX;
        md5.tcpm_prefixlen = 0;
        md5.tcpm_keylen = key.len() as u16;
        md5.tcpm_key[..key.len()].copy_from_slice(key);
        // SAFETY: as above.
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_TCP,
                TCP_MD5SIG_EXT,
                (&raw const md5) as *const core::ffi::c_void,
                size_of::<TcpMd5sig>() as u32,
            )
        };
        if rc < 0 {
            return Err(os_error("setsockopt(TCP_MD5SIG_EXT)"));
        }
        Ok(())
    }

    /// Parameters of one TCP-AO Master Key Tuple installation. `prefix == 0`
    /// with a wildcard address installs a listener key; a full prefix
    /// installs an exact peer key for connectors.
    struct AoKeyInstall<'a> {
        addr: SockaddrStorage,
        prefix: u8,
        send_id: u8,
        recv_id: u8,
        mac_len: u8,
        algorithm: TcpAoAlgorithm,
        key: &'a [u8],
        set_current: bool,
        set_rnext: bool,
    }

    /// Adds one TCP-AO Master Key Tuple to the socket.
    fn add_ao_key(fd: i32, p: AoKeyInstall<'_>) -> Result<(), TcpAuthError> {
        let mut ao: TcpAoAdd = unsafe { zeroed() };
        ao.addr = p.addr;
        let name = p.algorithm.kernel_name();
        ao.alg_name[..name.len()].copy_from_slice(name.as_bytes());
        ao.prefix = p.prefix;
        ao.sndid = p.send_id;
        ao.rcvid = p.recv_id;
        ao.maclen = p.mac_len;
        ao.keylen = p.key.len() as u8;
        ao.key[..p.key.len()].copy_from_slice(p.key);
        ao.flags =
            (if p.set_current { ao_bit(0) } else { 0 }) | (if p.set_rnext { ao_bit(1) } else { 0 });
        // SAFETY: `ao` is a valid, fully-initialized repr(C) struct.
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_TCP,
                TCP_AO_ADD_KEY,
                (&raw const ao) as *const core::ffi::c_void,
                size_of::<TcpAoAdd>() as u32,
            )
        };
        if rc < 0 {
            return Err(os_error("setsockopt(TCP_AO_ADD_KEY)"));
        }
        Ok(())
    }

    /// Sets per-socket TCP-AO options; used for `ao_required` on listeners.
    fn set_ao_required(fd: i32) -> Result<(), TcpAuthError> {
        let mut info: TcpAoInfoOpt = unsafe { zeroed() };
        info.flags = ao_bit(2); // ao_required
                                // SAFETY: `info` is a valid, fully-initialized repr(C) struct.
        let rc = unsafe {
            setsockopt(
                fd,
                SOL_TCP,
                TCP_AO_INFO,
                (&raw const info) as *const core::ffi::c_void,
                size_of::<TcpAoInfoOpt>() as u32,
            )
        };
        if rc < 0 {
            return Err(os_error("setsockopt(TCP_AO_INFO)"));
        }
        Ok(())
    }

    /// Applies authentication keys to a socket that will *connect* to
    /// `peer`. Must run before connect(2) so the SYN carries the MAC.
    fn arm_outgoing(fd: i32, peer: IpAddr, auth: &TcpAuth) -> Result<(), TcpAuthError> {
        match auth {
            TcpAuth::None => Ok(()),
            TcpAuth::Md5 { key } => add_md5_key(fd, peer, key),
            TcpAuth::Ao {
                keys,
                algorithm,
                mac_len,
                ..
            } => {
                let prefix = if peer.is_ipv4() { 32 } else { 128 };
                for (i, mkt) in keys.iter().enumerate() {
                    // First key becomes Current/RNext: the kernel signs the
                    // SYN with it and requests it from the peer.
                    add_ao_key(
                        fd,
                        AoKeyInstall {
                            addr: key_addr(peer),
                            prefix,
                            send_id: mkt.send_id,
                            recv_id: mkt.recv_id,
                            mac_len: *mac_len,
                            algorithm: *algorithm,
                            key: &mkt.key,
                            set_current: i == 0,
                            set_rnext: i == 0,
                        },
                    )?;
                }
                Ok(())
            }
        }
    }

    // -- public entry points ------------------------------------------------

    pub fn arm_listener_impl(listener: &TcpListener, auth: &TcpAuth) -> Result<(), TcpAuthError> {
        let fd = listener.as_raw_fd();
        match auth {
            TcpAuth::None => Ok(()),
            TcpAuth::Md5 { key } => {
                add_md5_wildcard_key(fd, any_addr(listener_family(listener)), key)?;
                if listener_is_dual_stack(listener) {
                    // The v4-mapped wildcard above; see
                    // `v4_mapped_any_addr`.
                    add_md5_wildcard_key(fd, v4_mapped_any_addr(), key)?;
                }
                Ok(())
            }
            TcpAuth::Ao {
                keys,
                algorithm,
                mac_len,
                ao_required,
            } => {
                // One wildcard set in the socket's own family. The
                // kernel has no v4-mapped spelling for a prefix-0 AO
                // MKT (`tcp_ao_verify_ipv6` rejects both the
                // `AF_INET` sockaddr and the `::ffff:0.0.0.0`
                // prefix-0 form), so a dual-stack listener cannot
                // authenticate its v4-mapped peers under AO at all -
                // `ao_required` below rejects them outright (fail
                // closed). AO deployments bind per-family listeners
                // (the BGP daemon's shape); MD5 covers the
                // dual-stack listener case above.
                let family = listener_family(listener);
                for mkt in keys {
                    add_ao_key(
                        fd,
                        AoKeyInstall {
                            addr: any_addr(family),
                            // prefix 0: authenticate any inbound peer.
                            prefix: 0,
                            send_id: mkt.send_id,
                            recv_id: mkt.recv_id,
                            mac_len: *mac_len,
                            algorithm: *algorithm,
                            key: &mkt.key,
                            set_current: false,
                            set_rnext: false,
                        },
                    )?;
                }
                if *ao_required {
                    // `TCP_AO_INFO`'s `ao_required` flag is the only
                    // switch that rejects unauthenticated inbound
                    // connections (RFC 5925 section 7.1). Some kernels with a
                    // partial TCP-AO backport accept `TCP_AO_ADD_KEY`
                    // (the keys were installed above) but return EINVAL
                    // for `TCP_AO_INFO` - observed on the s390x
                    // self-hosted CI runner. Degrading silently would
                    // run the listener fail-open: an operator who
                    // configured TCP-AO would get a listener that
                    // completes unauthenticated connections, the exact
                    // opposite of the configured intent. The error is
                    // surfaced instead; a caller that accepts the
                    // weaker posture re-arms explicitly with
                    // [`TcpAuth::tcp_ao_without_ao_required`], and
                    // `is_kernel_unsupported` classifies the error so
                    // tests on partial-support kernels skip gracefully.
                    if let Err(e) = set_ao_required(fd) {
                        match e {
                            TcpAuthError::Os { errno, .. } if errno == EINVAL => {
                                return Err(TcpAuthError::AoRequiredUnavailable { errno });
                            }
                            other => return Err(other),
                        }
                    }
                }
                Ok(())
            }
        }
    }

    /// Address family of a bound listener (used for wildcard key arming).
    fn listener_family(listener: &TcpListener) -> u16 {
        match listener.local_addr() {
            Ok(SocketAddr::V4(_)) => AF_INET,
            _ => AF_INET6,
        }
    }

    /// Whether the listener takes IPv4 connections on the v4-mapped
    /// path - an AF_INET6 socket with `IPV6_V6ONLY` off. The kernel
    /// looks MD5 and AO keys up by the *connection's* family, so a
    /// v6-only wildcard never matches an IPv4 SYN; the MD5 arm adds
    /// the v4-mapped wildcard for this case.
    fn listener_is_dual_stack(listener: &TcpListener) -> bool {
        listener_family(listener) == AF_INET6 && !is_v6only(listener.as_raw_fd())
    }

    /// Whether the AF_INET6 socket refuses v4-mapped connections
    /// (`IPV6_V6ONLY`). A read failure counts as v6-only: arming one
    /// family is the safe half of the ambiguity (the historical
    /// behaviour), and the listener will simply not accept the
    /// family whose key is missing.
    fn is_v6only(fd: i32) -> bool {
        let mut v: i32 = 1;
        // SAFETY: `getsockopt` writes a plain `i32` into `v` when it
        // succeeds; the return value decides whether `v` is read.
        let rc = unsafe {
            getsockopt(
                fd,
                SOL_IPV6,
                IPV6_V6ONLY,
                (&raw mut v) as *mut core::ffi::c_void,
                &mut (size_of::<i32>() as u32),
            )
        };
        rc != 0 || v != 0
    }

    /// A GtsmError surfaced through the TCP-auth connect path: the
    /// classification predicates (`is_kernel_unsupported`,
    /// `is_addr_not_available`) are preserved so the daemon's
    /// connector treats a GTSM arming failure exactly like an auth
    /// arming failure.
    fn gtsm_error(e: GtsmError) -> TcpAuthError {
        match e {
            GtsmError::Unsupported(msg) => TcpAuthError::Unsupported(msg),
            GtsmError::Os { context, errno } => TcpAuthError::Os { context, errno },
            GtsmError::ConnectTimeout => TcpAuthError::ConnectTimeout,
        }
    }

    pub fn connect_auth_impl(
        addr: SocketAddr,
        auth: &TcpAuth,
        timeout: Duration,
        local: Option<SocketAddr>,
        gtsm: Option<&Gtsm>,
    ) -> Result<TcpStream, TcpAuthError> {
        if auth.is_none() {
            // Without a kernel key to install the SYN does not need a
            // raw socket. A GTSM-enabled session still needs both TTL
            // arming directions, so it goes through `gtsm::connect`
            // (which owns the raw connect dance for the no-auth
            // case); a no-auth-no-GTSM caller that wants a source
            // address gets one through `tcp_bind::connect_bound`.
            if let Some(g) = gtsm.filter(|g| !g.is_disabled()) {
                return crate::gtsm::connect_gtsm(addr, g, timeout, local).map_err(gtsm_error);
            }
            if let Some(local) = local {
                return crate::tcp_bind::connect_bound(local, addr, timeout).map_err(|e| {
                    // The daemon's connector inspects `is_addr_not_available()`
                    // for the lab-config fallback; preserve the errno so
                    // the predicate fires on a bind failure.
                    let errno = e.raw_os_error().unwrap_or(0);
                    let context: &'static str = if errno == EADDRNOTAVAIL {
                        "bind"
                    } else {
                        "connect"
                    };
                    TcpAuthError::Os { context, errno }
                });
            }
            return TcpStream::connect_timeout(&addr, timeout).map_err(|e| TcpAuthError::Os {
                context: "connect",
                errno: e.raw_os_error().unwrap_or(0),
            });
        }
        // SAFETY: raw socket helpers below check every return value; the fd
        // is closed on every error path and handed to TcpStream (which then
        // owns it) on success.
        unsafe {
            let ty = SOCK_STREAM | SOCK_NONBLOCK;
            let fd = socket(family_of(&addr) as i32, ty, 0);
            if fd < 0 {
                return Err(os_error("socket"));
            }
            // Keys first: the SYN must already carry the MAC.
            if let Err(e) = arm_outgoing(fd, addr.ip(), auth) {
                close(fd);
                return Err(e);
            }
            // RFC 5082 section 3.1 GTSM outbound TTL and section 2 receive-side
            // filter: arm the fd before `connect(2)` so the *SYN
            // itself* carries the TTL a single-hop min-TTL peer
            // demands - a `set_ttl` on the established stream would
            // leave the handshake segments at the kernel default and
            // the peer would discard the SYN, so the session could
            // never establish - and so every inbound segment of the
            // actively initiated session passes the min-TTL
            // threshold, the same filter a listener would apply (a
            // GTSM peer's SYN-ACK carries TTL 255 and passes; a
            // non-GTSM peer's kernel-default one does not, and the
            // session fails closed instead of coming up
            // unprotected).
            if let Some(g) = gtsm.filter(|g| !g.is_disabled()) {
                let ttl = g.outbound_ttl;
                let (level, opt) = match family_of(&addr) {
                    AF_INET => (SOL_IP, IP_TTL),
                    AF_INET6 => (SOL_IPV6, IPV6_UNICAST_HOPS),
                    _ => {
                        close(fd);
                        return Err(TcpAuthError::Os {
                            context: "setsockopt(IP_TTL)",
                            errno: EINVAL,
                        });
                    }
                };
                let v = ttl as i32;
                let rc = setsockopt(
                    fd,
                    level,
                    opt,
                    (&raw const v) as *const core::ffi::c_void,
                    size_of::<i32>() as u32,
                );
                if rc < 0 {
                    let e = os_error("setsockopt(IP_TTL/IPV6_UNICAST_HOPS)");
                    close(fd);
                    return Err(e);
                }
                // The receive-side half of the same GTSM posture, on
                // this module's raw fd (RFC 5082 section 2 - see
                // `gtsm::arm_fd`). ENOPROTOOPT classifies as
                // `Unsupported`, so a kernel without IP_MINTTL fails
                // closed here instead of opening an unfiltered session.
                if let Err(e) = crate::gtsm::arm_min_ttl(fd, family_of(&addr), g) {
                    close(fd);
                    return Err(gtsm_error(e));
                }
            }
            // Optional source bind: a configured `local_address` makes
            // the SYN carry the operator's chosen source IP, which a
            // peer matching inbound by source (`neighbor <ip>`) and
            // the kernel's per-peer TCP-MD5/AO key selection both
            // depend on. The bind happens *after* key installation so
            // the key set is in place even if the SYN departs with a
            // source address the kernel would have picked itself. The
            // address family must agree; the daemon's connector
            // catches a mismatch upstream and falls back to a plain
            // connect when the local address is not assigned to any
            // interface (the lab-config `192.0.2.x` case).
            if let Some(local) = local {
                if local.is_ipv4() != addr.is_ipv4() {
                    close(fd);
                    return Err(TcpAuthError::Os {
                        context: "bind",
                        errno: EINVAL,
                    });
                }
                let (local_sa, local_len) = bind_addr(local);
                let rc = bind(
                    fd,
                    (&local_sa as *const _) as *const core::ffi::c_void,
                    local_len,
                );
                if rc < 0 {
                    let e = os_error("bind");
                    close(fd);
                    return Err(e);
                }
            }
            let (sa, len) = sock_addr(addr);
            let rc = connect(fd, &sa, len);
            if rc < 0 && errno() != EINPROGRESS {
                let e = os_error("connect");
                close(fd);
                return Err(e);
            }
            if !wait_writable(fd, timeout) {
                close(fd);
                return Err(TcpAuthError::ConnectTimeout);
            }
            let mut so_err: i32 = 0;
            let mut so_len = size_of::<i32>() as u32;
            let rc = getsockopt(
                fd,
                SOL_SOCKET,
                SO_ERROR,
                (&raw mut so_err) as *mut core::ffi::c_void,
                &mut so_len,
            );
            if rc < 0 {
                let e = os_error("getsockopt(SO_ERROR)");
                close(fd);
                return Err(e);
            }
            if so_err != 0 {
                let e = TcpAuthError::Os {
                    context: "connect",
                    errno: so_err,
                };
                close(fd);
                return Err(e);
            }
            // Back to blocking mode for the TcpStream consumer.
            let flags = fcntl(fd, F_GETFL);
            if flags >= 0 {
                fcntl(fd, F_SETFL, flags & !O_NONBLOCK);
            }
            Ok(TcpStream::from_raw_fd(fd))
        }
    }

    /// Polls until the socket is writable (connected) or the timeout hits.
    fn wait_writable(fd: i32, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let mut pfd = PollFd {
                fd,
                events: POLL_OUT,
                revents: 0,
            };
            let remaining = deadline - now;
            let ms = remaining.as_millis().min(i32::MAX as u128) as i32;
            // SAFETY: `pfd` is a valid single-element pollfd array.
            let rc = unsafe { poll(&mut pfd, 1, ms.max(0)) };
            if rc < 0 {
                // EINTR -> retry, anything else -> give up.
                if errno() == EINTR {
                    continue;
                }
                return false;
            }
            if pfd.revents & (POLL_ERR | POLL_HUP) != 0 {
                // Connect failed; the caller reads SO_ERROR for details.
                return true;
            }
            if pfd.revents & POLL_OUT != 0 {
                return true;
            }
        }
    }

    fn family_of(addr: &SocketAddr) -> u16 {
        match addr {
            SocketAddr::V4(_) => AF_INET,
            SocketAddr::V6(_) => AF_INET6,
        }
    }

    /// Layout pins against the C uapi structs. If any of these fail, the
    /// hand-rolled repr(C) definitions have drifted from the kernel ABI.
    #[cfg(test)]
    mod layout_tests {
        use super::*;
        use std::mem::{offset_of, size_of};

        #[test]
        fn invalid_fd_read_failure_counts_as_v6only() {
            // `getsockopt` fails on a bad fd; the ambiguity resolves
            // to the v6-only half so the arm keeps the historical
            // single-family wildcard instead of pairing an IPv4 key
            // onto a socket that may refuse v4-mapped connections.
            assert!(is_v6only(-1));
        }

        #[test]
        fn sock_addr_writes_scope_id_in_host_byte_order() {
            // `sin6_scope_id` is a plain `__u32` in the kernel uapi -
            // host byte order, unlike `sin6_port` (`__be16`). The
            // sockaddr builder previously wrote it big-endian, so on
            // every little-endian target a link-local peer with scope
            // id 42 armed its key against scope 0x2A000000
            // (704643072) - a scope that does not exist, so
            // TCP-MD5/AO key matching silently failed for link-local
            // peers.
            use std::net::{Ipv6Addr, SocketAddrV6};
            let sa = SocketAddrV6::new(Ipv6Addr::LOCALHOST, 179, 0, 42);
            let (storage, len) = sock_addr(std::net::SocketAddr::V6(sa));
            assert_eq!(len, 28, "sockaddr_in6 length");
            // scope id sits at __pad[22..26] (absolute 24..28).
            assert_eq!(
                u32::from_ne_bytes([
                    storage.__pad[22],
                    storage.__pad[23],
                    storage.__pad[24],
                    storage.__pad[25],
                ]),
                42,
                "scope id reads back as 42 in native byte order"
            );
        }

        #[test]
        fn struct_sizes_match_uapi() {
            // struct tcp_md5sig: 128 + 1 + 1 + 2 + 4 + 80 = 216
            assert_eq!(size_of::<TcpMd5sig>(), 216);
            // struct tcp_ao_add: 128 + 64 + 4 + 4 + 2 + 6 + 80 = 288 (align 8)
            assert_eq!(size_of::<TcpAoAdd>(), 288);
            // struct tcp_ao_info_opt: 4 + 2 + 2 + 5*8 = 48 (align 8)
            assert_eq!(size_of::<TcpAoInfoOpt>(), 48);
            // sockaddr_storage is 128 bytes.
            assert_eq!(size_of::<SockaddrStorage>(), 128);
        }

        #[test]
        fn struct_offsets_match_uapi() {
            assert_eq!(offset_of!(TcpMd5sig, tcpm_flags), 128);
            assert_eq!(offset_of!(TcpMd5sig, tcpm_prefixlen), 129);
            assert_eq!(offset_of!(TcpMd5sig, tcpm_keylen), 130);
            assert_eq!(offset_of!(TcpMd5sig, tcpm_ifindex), 132);
            assert_eq!(offset_of!(TcpMd5sig, tcpm_key), 136);

            assert_eq!(offset_of!(TcpAoAdd, alg_name), 128);
            assert_eq!(offset_of!(TcpAoAdd, ifindex), 192);
            assert_eq!(offset_of!(TcpAoAdd, flags), 196);
            assert_eq!(offset_of!(TcpAoAdd, reserved2), 200);
            assert_eq!(offset_of!(TcpAoAdd, prefix), 202);
            assert_eq!(offset_of!(TcpAoAdd, sndid), 203);
            assert_eq!(offset_of!(TcpAoAdd, rcvid), 204);
            assert_eq!(offset_of!(TcpAoAdd, maclen), 205);
            assert_eq!(offset_of!(TcpAoAdd, keyflags), 206);
            assert_eq!(offset_of!(TcpAoAdd, keylen), 207);
            assert_eq!(offset_of!(TcpAoAdd, key), 208);

            assert_eq!(offset_of!(TcpAoInfoOpt, reserved2), 4);
            assert_eq!(offset_of!(TcpAoInfoOpt, current_key), 6);
            assert_eq!(offset_of!(TcpAoInfoOpt, rnext), 7);
            assert_eq!(offset_of!(TcpAoInfoOpt, pkt_good), 8);
            assert_eq!(offset_of!(TcpAoInfoOpt, pkt_dropped_icmp), 40);
        }

        /// `ao_bit` must return the correct bit position for C
        /// bitfield members on both little-endian and big-endian
        /// targets. On little-endian (x86_64, aarch64, RISC-V) GCC
        /// allocates from the LSB: member 0 -> bit 0, member 1 -> bit 1.
        /// On big-endian (s390x) GCC allocates from the MSB: member 0
        /// -> bit 31, member 1 -> bit 30. The kernel's
        /// `struct tcp_ao_add` uses `__u32 set_current :1, set_rnext
        /// :1, reserved :30` - without this helper, TCP-AO key
        /// installation sets the wrong bits on s390x and the kernel
        /// returns EINVAL.
        #[test]
        fn ao_bit_matches_endianness() {
            if cfg!(target_endian = "big") {
                assert_eq!(ao_bit(0), 1 << 31, "big-endian: member 0 at MSB");
                assert_eq!(ao_bit(1), 1 << 30, "big-endian: member 1 at bit 30");
                assert_eq!(ao_bit(2), 1 << 29, "big-endian: member 2 at bit 29");
            } else {
                assert_eq!(ao_bit(0), 1 << 0, "little-endian: member 0 at LSB");
                assert_eq!(ao_bit(1), 1 << 1, "little-endian: member 1 at bit 1");
                assert_eq!(ao_bit(2), 1 << 2, "little-endian: member 2 at bit 2");
            }
        }
    }
}

#[cfg(all(feature = "std", target_os = "linux"))]
pub use imp::{arm_listener_impl as arm_listener, connect_auth_impl as connect_auth};

// ---------------------------------------------------------------------------
// Public API - platforms without kernel support
// ---------------------------------------------------------------------------

#[cfg(all(feature = "std", not(target_os = "linux"),))]
mod stub {
    use super::{TcpAuth, TcpAuthError};
    use crate::gtsm::Gtsm;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;

    pub fn arm_listener_impl(_listener: &TcpListener, auth: &TcpAuth) -> Result<(), TcpAuthError> {
        match auth {
            TcpAuth::None => Ok(()),
            _ => Err(TcpAuthError::Unsupported(
                "TCP MD5 / TCP-AO socket options exist only on Linux in librouting",
            )),
        }
    }

    pub fn connect_auth_impl(
        addr: SocketAddr,
        auth: &TcpAuth,
        timeout: Duration,
        local: Option<SocketAddr>,
        gtsm: Option<&Gtsm>,
    ) -> Result<TcpStream, TcpAuthError> {
        match auth {
            TcpAuth::None => {
                // Even on platforms without kernel TCP-MD5/AO support,
                // a caller that wants a source-bound no-auth connection
                // gets one - `tcp_bind::connect_bound` works on every
                // platform the crate compiles for. The bind error
                // surfaces as `Os { context: "bind", errno }` so the
                // daemon's `is_addr_not_available()` fallback fires. A
                // GTSM-enabled session goes through `gtsm::connect`,
                // which applies the platform's arming (and fails closed
                // where the min-TTL filter cannot be set).
                if let Some(g) = gtsm.filter(|g| !g.is_disabled()) {
                    return crate::gtsm::connect_gtsm(addr, g, timeout, local).map_err(
                        |e| match e {
                            crate::gtsm::GtsmError::Unsupported(msg) => {
                                TcpAuthError::Unsupported(msg)
                            }
                            crate::gtsm::GtsmError::Os { context, errno } => {
                                TcpAuthError::Os { context, errno }
                            }
                            crate::gtsm::GtsmError::ConnectTimeout => TcpAuthError::ConnectTimeout,
                        },
                    );
                }
                let stream = if let Some(local) = local {
                    crate::tcp_bind::connect_bound(local, addr, timeout).map_err(|e| {
                        let errno = e.raw_os_error().unwrap_or(0);
                        let context: &'static str = if errno == super::EADDRNOTAVAIL {
                            "bind"
                        } else {
                            "connect"
                        };
                        TcpAuthError::Os { context, errno }
                    })?
                } else {
                    TcpStream::connect_timeout(&addr, timeout).map_err(|e| TcpAuthError::Os {
                        context: "connect",
                        errno: e.raw_os_error().unwrap_or(0),
                    })?
                };
                Ok(stream)
            }
            _ => Err(TcpAuthError::Unsupported(
                "TCP MD5 / TCP-AO socket options exist only on Linux in librouting",
            )),
        }
    }
}

#[cfg(all(feature = "std", not(target_os = "linux")))]
pub use stub::{arm_listener_impl as arm_listener, connect_auth_impl as connect_auth};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "tcp_auth_tests.rs"]
mod tests;

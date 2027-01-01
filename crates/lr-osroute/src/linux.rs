//! Linux `rtnetlink` route table reference implementation.
//!
//! rtnetlink (RFC 3549 section 2, the Linux AF_NETLINK family) is the primary
//! mechanism for reading and modifying the kernel routing table from
//! userspace. It exposes a UDP-like socket (`AF_NETLINK`, `NETLINK_ROUTE`)
//! through which the kernel sends and receives the following message types:
//!
//! - `RTM_NEWROUTE` - add a route.
//! - `RTM_DELROUTE` - delete a route.
//! - `RTM_GETROUTE` - list routes.
//!
//! Each message has a fixed header (`struct rtmsg`, 12 bytes) followed by a
//! set of RTA attributes (TLV-style: `rta_type:2`, `rta_len:2`,
//! `rta_data:N`). The TLV format mirrors BGP's path-attribute encoding
//! almost exactly.
//!
//! ## Wire layout for `struct rtmsg` (Linux `uapi/linux/rtnetlink.h`)
//!
//! ```text
//! struct rtmsg {
//!     unsigned char rtm_family;    // AF_INET / AF_INET6
//!     unsigned char rtm_dst_len;   // prefix length
//!     unsigned char rtm_src_len;    // 0
//!     unsigned char rtm_tos;       // 0
//!     unsigned char rtm_table;     // RT_TABLE_MAIN (254)
//!     unsigned char rtm_protocol;  // RTPROT_*
//!     unsigned char rtm_scope;     // RT_SCOPE_UNIVERSE
//!     unsigned char rtm_type;      // RTN_UNICAST
//!     unsigned rtm_flags;          // 0
//! };
//! ```
//!
//! ## Implementation notes
//!
//! We use **syscalls directly** via `libc::socket(AF_NETLINK, SOCK_RAW,
//! NETLINK_ROUTE)` to avoid pulling in heavy dependencies like `nix` or
//! `netlink-sys`. The actual send/recv loop is platform-specific; this is a
//! *reference* implementation and not a production-grade rtnetlink library.

use crate::{KernelRoute, OsRouteError, OsRouteTable, ResolvedNexthop};
use lr_core::addr::{IpAddr, Prefix};
use lr_core::rib::Protocol;

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicU32, Ordering};

// Netlink message types (Linux `uapi/linux/netlink.h`).
const NLMSG_NOOP: u16 = 0x1;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;

// rtnetlink message types (`uapi/linux/rtnetlink.h`).
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;

// Route attribute types.
const RTA_DST: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
/// Preferred source address of the route - the BIRD `krt_prefsrc`
/// attribute (`ip krt_prefsrc` in BIRD's `protocol kernel`). Used by
/// the kernel's source-address selection for outgoing packets on the
/// route; it has to be one of the router's own addresses.
const RTA_PREFSRC: u16 = 7;
/// Gateway whose address family differs from the route's `rtm_family`.
/// Payload is `struct rtvia` (`uapi/linux/rtnetlink.h`): a 2-byte
/// host-order family followed by the raw address. The IPv4 FIB accepts
/// an IPv6 next hop only in this attribute (`ip route add PREFIX via
/// inet6 GW ...`, the RFC 5549 shape); a 16-byte `RTA_GATEWAY` on an
/// IPv4 route is read as a 4-byte IPv4 gateway and fails with
/// `ENETUNREACH` when those four bytes are not a reachable IPv4 host.
const RTA_VIA: u16 = 18;

// Route types (RTN_* in `uapi/linux/rtnetlink.h`).
const RTN_UNICAST: u8 = 1;
/// RTN_UNSPEC (0) - the wildcard route type. On RTM_DELROUTE the
/// kernel's IPv4 fib matcher treats it as "any type": a delete that
/// names a specific type (unicast) never matches an RTN_BLACKHOLE
/// row and fails with ESRCH, so the blackhole survives the daemon's
/// teardown/reload. iproute2's plain `ip route del PREFIX` relies on
/// exactly this wildcard.
const RTN_UNSPEC: u8 = 0;
/// "Drop" route - packets matching the destination are silently discarded. Used
/// for the `next_hop = blackhole` static-route form (RFC 4271 section 9.1.2
/// "Unreachable" BGP routes commonly map to this in the kernel FIB).
const RTN_BLACKHOLE: u8 = 6;

// Route scopes (RT_SCOPE_*).
const RT_SCOPE_UNIVERSE: u8 = 0;
/// Scope `nowhere` (255) - the kernel's `lo` table convention for
/// blackhole / reject routes when no output interface is given.
const RT_SCOPE_NOWHERE: u8 = 255;

// Route protocol origins (RTPROT_*).
#[allow(dead_code)]
const RTPROT_UNSPEC: u8 = 0;
#[allow(dead_code)]
const RTPROT_REDIRECT: u8 = 1;
const RTPROT_KERNEL: u8 = 2;
#[allow(dead_code)]
const RTPROT_BOOT: u8 = 3;
const RTPROT_STATIC: u8 = 4;
// RTPROT_BGP is 186 in uapi/linux/rtnetlink.h (14 is RTPROT_XORP). FRR
// also uses 186, so routes installed here display as "bgp" in `ip route`.
const RTPROT_BGP: u8 = 186;
// uapi/linux/rtnetlink.h: 10 is RTPROT_MRT, 188 is RTPROT_OSPF (in the
// uapi headers since 4.20; FRR also installs with 188), 42 is
// RTPROT_BABEL (babeld - in the kernel headers since 4.12).
const RTPROT_OSPF: u8 = 188;
const RTPROT_BABEL: u8 = 42;

/// Map the library's route origin to the kernel `RTPROT_*` tag - what
/// `ip route show` (and `lr routes list`) print as the route origin.
/// Tagging every install RTPROT_BGP made babel-learned routes and static
/// blackholes all show up as `proto bgp` in the operator's FIB.
fn rtprot(protocol: lr_core::rib::Protocol) -> u8 {
    match protocol {
        lr_core::rib::Protocol::Bgp => RTPROT_BGP,
        lr_core::rib::Protocol::Ospfv2 | lr_core::rib::Protocol::Ospfv3 => RTPROT_OSPF,
        lr_core::rib::Protocol::Babel => RTPROT_BABEL,
        lr_core::rib::Protocol::Static | lr_core::rib::Protocol::Connected => RTPROT_STATIC,
        lr_core::rib::Protocol::Other(_) => RTPROT_STATIC,
    }
}

// Address families.
const AF_UNSPEC: u8 = 0;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

// Netlink flags.
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_DUMP: u16 = 0x300;

const NETLINK_ROUTE: i32 = 0;
const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;

// poll(2) constants.
const POLLIN: i16 = 0x1;
const EINTR: i32 = 4;
// recv(2) flags for sizing a datagram before consuming it.
const MSG_PEEK: i32 = 2;
const MSG_TRUNC: i32 = 0x20;
/// The floor size of the netlink read buffer. Kernel rtnetlink
/// replies that fit here (ACKs, single-route replies) are read in one
/// pass; dump chunks that exceed it re-size through
/// [`recv_datagram`].
const RECV_FLOOR: usize = 8192;
/// The largest netlink datagram [`recv_datagram`] will size a buffer
/// for. Kernel dump chunks sit far below this bound; a datagram that
/// claims more is a protocol error, not an allocation request.
const RECV_CEILING: usize = 1 << 20;
/// Dump-read timeout: a real kernel always terminates a dump with
/// NLMSG_DONE, so any wait longer than this means the reply was lost.
const DUMP_TIMEOUT_MS: i32 = 2000;

/// rtnetlink-backed implementation of [`OsRouteTable`].
pub struct RtNetlink {
    fd: RawFd,
    seq: AtomicU32,
    pid: u32,
}

impl RtNetlink {
    /// Open a `NETLINK_ROUTE` socket. Returns an error if the host doesn't
    /// support AF_NETLINK or the process lacks permission.
    pub fn connect() -> Result<Self, OsRouteError> {
        // SAFETY: `socket(2)` is a well-known syscall; the returned fd is
        // checked for negativity (which would indicate an error). The
        // `socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE)` triple is the
        // canonical way to open a rtnetlink socket.
        let fd = unsafe { libc_socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(OsRouteError(format!(
                "socket(AF_NETLINK): {}",
                std::io::Error::last_os_error()
            )));
        }
        // Bind to an arbitrary local address; kernel will assign a unique pid.
        let addr = libc_sockaddr_nl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let rc = unsafe {
            libc_bind(
                fd,
                (&raw const addr) as *const core::ffi::c_void,
                core::mem::size_of::<libc_sockaddr_nl>() as u32,
            )
        };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc_close(fd) };
            return Err(OsRouteError(format!("bind(AF_NETLINK): {}", e)));
        }
        // Query the kernel-assigned pid (which is the local "address" on
        // the netlink socket). We use it for our outbound messages.
        let mut local = libc_sockaddr_nl {
            nl_family: 0,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let mut len = core::mem::size_of::<libc_sockaddr_nl>() as u32;
        let rc =
            unsafe { libc_getsockname(fd, (&raw mut local) as *mut core::ffi::c_void, &mut len) };
        if rc < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc_close(fd) };
            return Err(OsRouteError(format!("getsockname: {}", e)));
        }
        Ok(Self {
            fd,
            seq: AtomicU32::new(1),
            pid: local.nl_pid,
        })
    }

    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::SeqCst)
    }

    /// Send a raw netlink message to the kernel.
    fn sendmsg(&self, buf: &[u8]) -> Result<(), OsRouteError> {
        let dest = libc_sockaddr_nl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0, // kernel
            nl_groups: 0,
        };
        let iov = libc_iovec {
            iov_base: buf.as_ptr() as *mut core::ffi::c_void,
            iov_len: buf.len(),
        };
        let msg = libc_msghdr {
            msg_name: (&raw const dest) as *const core::ffi::c_void as *mut core::ffi::c_void,
            msg_namelen: core::mem::size_of::<libc_sockaddr_nl>() as u32,
            msg_iov: (&raw const iov) as *const core::ffi::c_void as *mut core::ffi::c_void,
            msg_iovlen: 1,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        let sent = unsafe { libc_sendmsg(self.fd, &msg, 0) };
        if sent < 0 {
            return Err(OsRouteError(format!(
                "sendmsg: {}",
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    }

    /// Send a raw netlink message and read a single response datagram.
    /// Suited to ACK-style requests (add/delete), where the kernel answers
    /// with exactly one `NLMSG_ERROR` message.
    ///
    /// Only the datagram whose first message carries the request's
    /// `nlmsg_seq` and this socket's port ID is returned: the kernel
    /// echoes both on every reply (it fills `nlmsg_pid` with the
    /// requester's port ID and `nlmsg_seq` with the request's), the
    /// same correlation iproute2 and libnl apply. A datagram from any
    /// other source - a local process that discovered the port ID
    /// through `/proc/net/netlink` or netlink_diag and unicast a
    /// forged ACK or dump entry - is skipped, up to
    /// [`CORRELATION_SKIP_LIMIT`] of them, and the failure is a typed
    /// error rather than a silently accepted forgery.
    fn sendmsg_and_recv(&self, buf: &[u8]) -> Result<Vec<u8>, OsRouteError> {
        let seq = request_seq(buf).ok_or_else(|| {
            OsRouteError("rtnetlink: request shorter than an nlmsghdr".to_string())
        })?;
        self.sendmsg(buf)?;
        // Read response. Allocate a generous buffer. Every read waits
        // for readability first under [`ACK_TIMEOUT_MS`] - a kernel
        // that lost the request (or never had a reply to send) fails
        // with a typed error instead of parking the calling thread on
        // a blocking `recv`, the bound OS-INTEGRATION.md guideline 5
        // asks for and the dump path already keeps.
        let mut skipped = 0usize;
        loop {
            match poll_readable(self.fd, ACK_TIMEOUT_MS) {
                Readable::Yes => {}
                Readable::Timeout => {
                    return Err(OsRouteError(format!(
                        "rtnetlink: no reply within {} ms of the request",
                        ACK_TIMEOUT_MS
                    )));
                }
                Readable::Failed(e) => {
                    return Err(OsRouteError(format!("poll: {e}")));
                }
            }
            let out = unsafe { recv_datagram(self.fd) }.map_err(OsRouteError)?;
            if reply_is_correlated(&out, self.pid, seq) {
                return Ok(out);
            }
            skipped += 1;
            if skipped >= CORRELATION_SKIP_LIMIT {
                return Err(OsRouteError(
                    "rtnetlink: no reply carried the request's sequence \
                     number and port ID"
                        .to_string(),
                ));
            }
        }
    }

    /// Send a raw netlink message and read the *full* multi-datagram
    /// response, looping until `NLMSG_DONE` arrives (or a timeout expires)
    /// and accumulating the datagrams into one buffer. A kernel dump is
    /// delivered as several datagrams; reading only the first truncates the
    /// FIB for any table larger than one datagram (~8 KB).
    fn sendmsg_and_recv_dump(&self, buf: &[u8]) -> Result<Vec<u8>, OsRouteError> {
        let seq = request_seq(buf).ok_or_else(|| {
            OsRouteError("rtnetlink: request shorter than an nlmsghdr".to_string())
        })?;
        self.sendmsg(buf)?;
        let mut out = Vec::with_capacity(8192);
        // Datagrams that fail the seq/pid correlation are dropped, not
        // accumulated - a forged NLMSG_DONE or RTM_NEWROUTE entry must
        // not terminate or poison the dump. A source that keeps
        // sending them (or a kernel that never finishes the dump)
        // exhausts the budget and the dump fails loudly instead of
        // returning a silently truncated table.
        let mut skipped = 0usize;
        loop {
            // Poll first so a kernel that never sends NLMSG_DONE (or a
            // wedged peer) cannot hang the caller indefinitely.
            let mut pfd = libc_pollfd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `pfd` is a valid single-element pollfd array.
            let rc = unsafe { libc_poll(&mut pfd, 1, DUMP_TIMEOUT_MS) };
            if rc < 0 {
                let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if errno == EINTR {
                    continue;
                }
                return Err(OsRouteError(format!(
                    "poll: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if rc == 0 {
                return Err(OsRouteError(
                    "rtnetlink dump timed out waiting for NLMSG_DONE".to_string(),
                ));
            }
            let chunk = unsafe { recv_datagram(self.fd) }.map_err(OsRouteError)?;
            if chunk.is_empty() {
                // Netlink has no EOF semantics; a zero-length datagram is
                // malformed - bail rather than spin.
                return Err(OsRouteError(
                    "recv: zero-length netlink datagram".to_string(),
                ));
            }
            if !reply_is_correlated(&chunk, self.pid, seq) {
                skipped += 1;
                if skipped >= CORRELATION_SKIP_LIMIT {
                    return Err(OsRouteError(
                        "rtnetlink dump: repeated datagrams carried \
                         neither the request's sequence number nor this \
                         socket's port ID"
                            .to_string(),
                    ));
                }
                continue;
            }
            out.extend_from_slice(&chunk);
            if dump_contains_done(&out) {
                return Ok(out);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn build_request(
        &self,
        msg_type: u16,
        flags: u16,
        rtm_family: u8,
        rtm_dst_len: u8,
        rtm_protocol: u8,
        rtm_type: u8,
        rtm_scope: u8,
        attributes: &[u8],
    ) -> Vec<u8> {
        let total_len = 16 + 12 + attributes.len();
        let aligned = (total_len + 3) & !3;
        let mut buf = vec![0u8; aligned];
        // nlmsghdr (16 bytes):
        //   nlmsg_len: u32 (total message length, including header)
        //   nlmsg_type: u16
        //   nlmsg_flags: u16
        //   nlmsg_seq: u32
        //   nlmsg_pid: u32
        buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[6..8].copy_from_slice(&flags.to_ne_bytes());
        let seq = self.next_seq();
        buf[8..12].copy_from_slice(&seq.to_ne_bytes());
        buf[12..16].copy_from_slice(&self.pid.to_ne_bytes());
        // rtmsg (12 bytes):
        //   rtm_family: u8
        //   rtm_dst_len: u8
        //   rtm_src_len: u8
        //   rtm_tos: u8
        //   rtm_table: u8
        //   rtm_protocol: u8
        //   rtm_scope: u8
        //   rtm_type: u8
        //   rtm_flags: u32
        buf[16] = rtm_family;
        buf[17] = rtm_dst_len;
        buf[18] = 0; // rtm_src_len
        buf[19] = 0; // rtm_tos
        buf[20] = 254; // RT_TABLE_MAIN
        buf[21] = rtm_protocol;
        buf[22] = rtm_scope;
        buf[23] = rtm_type;
        buf[24..28].copy_from_slice(&0u32.to_ne_bytes()); // rtm_flags
                                                          // Attributes
        buf[28..28 + attributes.len()].copy_from_slice(attributes);
        buf
    }

    fn build_rta_attribute(rta_type: u16, data: &[u8]) -> Vec<u8> {
        // rta_len = sizeof(rta_attr_header) + data.len()
        let rta_len = (4 + data.len()) as u16;
        let aligned = (rta_len as usize + 3) & !3;
        let mut buf = vec![0u8; aligned];
        buf[0..2].copy_from_slice(&rta_len.to_ne_bytes());
        buf[2..4].copy_from_slice(&rta_type.to_ne_bytes());
        buf[4..4 + data.len()].copy_from_slice(data);
        buf
    }

    /// Build the gateway attribute for a route in `route_family`
    /// (`AF_INET` / `AF_INET6`) whose next hop is `next_hop`.
    ///
    /// Linux types `RTA_GATEWAY` by the route's `rtm_family`: the IPv4
    /// FIB reads it with `nla_get_in_addr()` (4 bytes), so a 16-byte
    /// IPv6 next hop placed there is interpreted as the first four
    /// bytes of the IPv6 address - ordinarily an unreachable IPv4
    /// address, and `RTM_NEWROUTE` fails with `ENETUNREACH`. A next hop
    /// in the other family travels as `RTA_VIA` (`struct rtvia`), which
    /// is exactly what iproute2 emits for `ip route add PREFIX via
    /// inet6 GW ...` and what the IPv4 FIB's `rtm_to_fib_config()`
    /// expects (Linux commit d1566268, "ipv4: Allow ipv6 gateway with
    /// ipv4 routes"). The same rule applies in the mirror direction: an
    /// IPv6 route with an IPv4 next hop carries `RTA_VIA` with
    /// `AF_INET`.
    fn build_gateway_attribute(route_family: u8, next_hop: IpAddr) -> Vec<u8> {
        let (next_hop_family, addr) = match next_hop {
            IpAddr::V4(b) => (AF_INET, b.to_vec()),
            IpAddr::V6(b) => (AF_INET6, b.to_vec()),
        };
        if next_hop_family == route_family {
            return Self::build_rta_attribute(RTA_GATEWAY, &addr);
        }
        // `struct rtvia`: 2-byte `sa_family_t` in host byte order, then
        // the raw address. `nla_put_via()` / `nla_get_via()` assign and
        // compare the family directly - no `ntohs()` on either side -
        // and iproute2 encodes it the same way.
        let mut via = Vec::with_capacity(2 + addr.len());
        via.extend_from_slice(&u16::from(next_hop_family).to_ne_bytes());
        via.extend_from_slice(&addr);
        Self::build_rta_attribute(RTA_VIA, &via)
    }

    /// The `RTA_*` attribute vector for an `RTM_NEWROUTE` install:
    /// `RTA_DST`, the gateway (`RTA_GATEWAY` for a same-family next hop,
    /// `RTA_VIA` for a cross-family one - see
    /// [`RtNetlink::build_gateway_attribute`]), `RTA_OIF` when
    /// `if_index` is nonzero (0 would be rejected with EINVAL; the
    /// kernel then resolves the gateway against the table), and
    /// `RTA_PREFSRC` when `prefsrc` is set.
    fn build_route_attributes(
        prefix: Prefix,
        next_hop: IpAddr,
        if_index: u32,
        prefsrc: Option<IpAddr>,
    ) -> Vec<u8> {
        let (family, addr) = match prefix.addr {
            IpAddr::V4(b) => (AF_INET, b.to_vec()),
            IpAddr::V6(b) => (AF_INET6, b.to_vec()),
        };
        let mut attrs = Vec::new();
        attrs.extend(Self::build_rta_attribute(RTA_DST, &addr));
        attrs.extend(Self::build_gateway_attribute(family, next_hop));
        // With no explicit output interface the kernel resolves the gateway
        // against the existing table (`ip route add ... via GW` semantics).
        if if_index != 0 {
            attrs.extend(Self::build_rta_attribute(RTA_OIF, &if_index.to_ne_bytes()));
        }
        if let Some(prefsrc) = prefsrc {
            let src = match prefsrc {
                IpAddr::V4(b) => b.to_vec(),
                IpAddr::V6(b) => b.to_vec(),
            };
            attrs.extend(Self::build_rta_attribute(RTA_PREFSRC, &src));
        }
        // Pad to 4-byte alignment
        while attrs.len() % 4 != 0 {
            attrs.push(0);
        }
        attrs
    }

    /// The `RTA_*` attribute vector for an `RTM_BLACKHOLE` install -
    /// `RTA_DST` plus `RTA_PREFSRC` when `prefsrc` is set. There is no
    /// gateway and no interface: RTN_BLACKHOLE carries neither, the
    /// kernel drops packets matching the destination at the input
    /// boundary.
    fn build_blackhole_attributes(prefix: Prefix, prefsrc: Option<IpAddr>) -> Vec<u8> {
        let (_, addr) = match prefix.addr {
            IpAddr::V4(b) => (AF_INET, b.to_vec()),
            IpAddr::V6(b) => (AF_INET6, b.to_vec()),
        };
        let mut attrs = Vec::new();
        attrs.extend(Self::build_rta_attribute(RTA_DST, &addr));
        if let Some(prefsrc) = prefsrc {
            let src = match prefsrc {
                IpAddr::V4(b) => b.to_vec(),
                IpAddr::V6(b) => b.to_vec(),
            };
            attrs.extend(Self::build_rta_attribute(RTA_PREFSRC, &src));
        }
        while attrs.len() % 4 != 0 {
            attrs.push(0);
        }
        attrs
    }
}

impl Drop for RtNetlink {
    fn drop(&mut self) {
        unsafe { libc_close(self.fd) };
    }
}

impl OsRouteTable for RtNetlink {
    type Error = OsRouteError;

    fn add_route(
        &mut self,
        prefix: Prefix,
        next_hop: IpAddr,
        if_index: u32,
    ) -> Result<(), Self::Error> {
        self.add_route_tagged(prefix, next_hop, if_index, lr_core::rib::Protocol::Bgp)
    }

    fn add_route_tagged(
        &mut self,
        prefix: Prefix,
        next_hop: IpAddr,
        if_index: u32,
        protocol: lr_core::rib::Protocol,
    ) -> Result<(), Self::Error> {
        self.add_route_tagged_prefsrc(prefix, next_hop, if_index, protocol, None)
    }

    fn add_route_tagged_prefsrc(
        &mut self,
        prefix: Prefix,
        next_hop: IpAddr,
        if_index: u32,
        protocol: lr_core::rib::Protocol,
        prefsrc: Option<IpAddr>,
    ) -> Result<(), Self::Error> {
        let family = match prefix.addr {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let attributes = RtNetlink::build_route_attributes(prefix, next_hop, if_index, prefsrc);
        let buf = self.build_request(
            RTM_NEWROUTE,
            // Create a missing route and atomically replace an existing
            // route for the same prefix. Without CREATE, a first install is
            // an update-only request and the kernel returns ENOENT.
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            family,
            prefix.prefix_len,
            rtprot(protocol),
            RTN_UNICAST,
            RT_SCOPE_UNIVERSE,
            &attributes,
        );
        let resp = self.sendmsg_and_recv(&buf)?;
        // For RTM_NEWROUTE with NLM_F_ACK, kernel sends NLMSG_ERROR with
        // error=0 on success.
        check_ack(&resp)
    }

    /// The `RTA_*` attribute vector for an `RTM_NEWROUTE` install is
    /// [`RtNetlink::build_route_attributes`] (see its docs).
    fn add_blackhole_route(&mut self, prefix: Prefix) -> Result<(), Self::Error> {
        self.add_blackhole_route_prefsrc(prefix, None)
    }

    fn add_blackhole_route_prefsrc(
        &mut self,
        prefix: Prefix,
        prefsrc: Option<IpAddr>,
    ) -> Result<(), Self::Error> {
        let family = match prefix.addr {
            IpAddr::V4(_) => AF_INET,
            IpAddr::V6(_) => AF_INET6,
        };
        let attrs = RtNetlink::build_blackhole_attributes(prefix, prefsrc);
        let buf = self.build_request(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            family,
            prefix.prefix_len,
            RTPROT_STATIC,
            RTN_BLACKHOLE,
            RT_SCOPE_UNIVERSE,
            &attrs,
        );
        let resp = self.sendmsg_and_recv(&buf)?;
        check_ack(&resp)
    }

    fn delete_route(&mut self, prefix: Prefix) -> Result<(), Self::Error> {
        let (family, addr) = match prefix.addr {
            IpAddr::V4(b) => (AF_INET, b.to_vec()),
            IpAddr::V6(b) => (AF_INET6, b.to_vec()),
        };
        let mut attrs = Vec::new();
        attrs.extend(Self::build_rta_attribute(RTA_DST, &addr));
        while attrs.len() % 4 != 0 {
            attrs.push(0);
        }
        // rtm_type MUST be the RTN_UNSPEC wildcard: the IPv4 fib
        // delete matcher compares the requested type against every
        // candidate row's type, and a delete naming RTN_UNICAST never
        // matches an installed RTN_BLACKHOLE (add_blackhole_route) -
        // the withdrawal is refused with ESRCH and the blackhole
        // stays in the kernel after the operator removed the static
        // route or shut the daemon down. IPv6's fib6 ignores the type
        // on delete, which is why only v4 exhibited it.
        let buf = self.build_request(
            RTM_DELROUTE,
            NLM_F_REQUEST | NLM_F_ACK,
            family,
            prefix.prefix_len,
            0,
            RTN_UNSPEC,
            RT_SCOPE_NOWHERE,
            &attrs,
        );
        let resp = self.sendmsg_and_recv(&buf)?;
        check_ack_idempotent_delete(&resp)
    }

    fn resolves_nexthops(&self) -> bool {
        true
    }

    /// Resolve one address through the kernel FIB (`ip route get`).
    /// Recursive protocol next hops (an iBGP next hop reachable only
    /// through an IGP route, or an IPv4 prefix over an IPv6 gateway)
    /// need the resolved underlay gateway and output interface before
    /// `RTM_NEWROUTE` can succeed - the kernel's add-time recursive
    /// lookup only covers a directly reachable gateway.
    fn resolve_nexthop(&mut self, addr: IpAddr) -> Result<Option<ResolvedNexthop>, Self::Error> {
        let (family, dst, dst_len) = match addr {
            IpAddr::V4(b) => (AF_INET, b.to_vec(), 32u8),
            IpAddr::V6(b) => (AF_INET6, b.to_vec(), 128u8),
        };
        let attributes = Self::build_rta_attribute(RTA_DST, &dst);
        let buf = self.build_request(
            RTM_GETROUTE,
            NLM_F_REQUEST,
            family,
            dst_len,
            0,
            0,
            0,
            &attributes,
        );
        let resp = self.sendmsg_and_recv(&buf)?;
        parse_getroute_response(&resp, addr)
    }

    fn list_routes(&mut self) -> Result<Vec<KernelRoute>, Self::Error> {
        let buf = self.build_request(
            RTM_GETROUTE,
            NLM_F_REQUEST | NLM_F_DUMP,
            AF_UNSPEC, // we want both v4 and v6
            0,
            0,
            RTN_UNICAST,
            RT_SCOPE_UNIVERSE,
            &[],
        );
        let resp = self.sendmsg_and_recv_dump(&buf)?;
        parse_dump_response(&resp)
    }
}

/// Upper bound on uncorrelated datagrams read while looking for a
/// reply: enough to ride out stray traffic on a busy socket, small
/// enough that a source flooding forgeries fails fast. Matches the
/// BSD backend's reply-skip budget.
pub(crate) const CORRELATION_SKIP_LIMIT: usize = 8;

/// Upper bound on one wait for a correlated reply on the ACK-style
/// paths (add/delete/MPLS/seg6/source probes) - the same budget the
/// dump path polls under. A kernel that has not answered by then has
/// lost the request (or never had a reply to send); the caller fails
/// with a typed error instead of blocking forever.
pub(crate) const ACK_TIMEOUT_MS: i32 = 2000;

/// Outcome of one bounded wait for readability on a netlink socket.
#[derive(Debug)]
pub(crate) enum Readable {
    /// A datagram is waiting; `recv` will not block.
    Yes,
    /// No datagram arrived within the budget.
    Timeout,
    /// `poll(2)` failed; the string is the formatted error.
    Failed(String),
}

/// Wait up to `timeout_ms` for a datagram on `fd`. Every blocking
/// read on the netlink paths runs under this bound
/// (OS-INTEGRATION.md guideline 5: "a blocking read needs a
/// timeout"), so an unanswering peer of the socket fails the caller
/// with a typed error rather than wedging its thread. `EINTR`
/// restarts the wait with the full budget.
pub(crate) fn poll_readable(fd: i32, timeout_ms: i32) -> Readable {
    loop {
        let mut pfd = libc_pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid single-element pollfd array.
        let rc = unsafe { libc_poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if errno == EINTR {
                continue;
            }
            return Readable::Failed(std::io::Error::last_os_error().to_string());
        }
        if rc == 0 {
            return Readable::Timeout;
        }
        return Readable::Yes;
    }
}

/// One `recv(2)` on `fd`, restarting on `EINTR`. The string error
/// formats the last OS error.
unsafe fn recv_retrying_eintr(
    fd: i32,
    buf: *mut core::ffi::c_void,
    len: usize,
    flags: i32,
) -> Result<usize, String> {
    loop {
        // SAFETY: `buf` points at `len` writable bytes owned by the
        // caller; `recv` writes at most `len`.
        let n = libc_recv(fd, buf, len, flags);
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(EINTR) {
            continue;
        }
        return Err(format!("recv: {err}"));
    }
}

/// Read one netlink datagram whole, into a buffer sized to the
/// datagram. `recv(2)` on a datagram socket discards whatever the
/// buffer cannot hold, so a dump chunk larger than the floor buffer
/// would arrive with its tail silently cut: the parser would then walk
/// into a partial `nlmsghdr` and either return a short table or wait
/// for a message tail that never comes. iproute2's `__rtnl_recv` and
/// libnl's `nl_recv` size the buffer the same way - `MSG_PEEK |
/// MSG_TRUNC` reports the datagram's real length without consuming it
/// (the read that follows then takes the whole datagram), and a length
/// beyond the [`RECV_CEILING`] cap is refused as a protocol error
/// rather than an allocation.
///
/// Every netlink receive in the crate reads through here - the
/// rtnetlink backend's ACK and dump paths in this file, and the
/// sibling sockets' one-shot replies (`source_check`, `seg6_route`,
/// `mpls_route`): a datagram longer than the floor truncates on every
/// one of them, whatever the socket.
pub(crate) unsafe fn recv_datagram(fd: i32) -> Result<Vec<u8>, String> {
    let mut buf = vec![0u8; RECV_FLOOR];
    loop {
        // SAFETY: `buf` holds `buf.len()` writable bytes; PEEK leaves
        // the datagram queued so the read below still sees it.
        let real = recv_retrying_eintr(
            fd,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            buf.len(),
            MSG_PEEK | MSG_TRUNC,
        )?;
        if real > buf.len() {
            if real > RECV_CEILING {
                return Err(format!(
                    "recv: netlink datagram of {real} bytes exceeds \
                     the {RECV_CEILING}-byte ceiling"
                ));
            }
            buf.resize(real, 0);
            continue;
        }
        // SAFETY: the datagram is still queued (the peek did not
        // consume it) and the buffer now covers its full length.
        // MSG_TRUNC on the consuming read reports a datagram that grew
        // between the two reads instead of silently cutting it.
        let taken = recv_retrying_eintr(
            fd,
            buf.as_mut_ptr() as *mut core::ffi::c_void,
            buf.len(),
            MSG_TRUNC,
        )?;
        if taken > buf.len() {
            return Err("recv: the netlink datagram outgrew the sized buffer".to_string());
        }
        buf.truncate(taken);
        return Ok(buf);
    }
}

/// The `nlmsg_seq` carried by a request buffer's `nlmsghdr`, or
/// `None` when the buffer is shorter than a header (a programming
/// error on the caller's side - every request is built by
/// `build_request`).
pub(crate) fn request_seq(buf: &[u8]) -> Option<u32> {
    if buf.len() < 16 {
        return None;
    }
    Some(u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]))
}

/// Whether the first message of `resp` is the kernel's reply to the
/// request that carried `seq` on the socket bound to `pid`: the header
/// must echo both. The kernel fills `nlmsg_pid` with the requester's
/// port ID and `nlmsg_seq` with the request's on every unicast reply
/// (`netlink_ack` and the dump path both derive them from the request
/// skb), which is exactly the pair iproute2's `__rtnl_recv` consumers
/// and libnl's `nl_recv` match before accepting a datagram. A
/// datagram from any other source - or one for a different, stale
/// request - fails this check and is dropped by the callers.
pub(crate) fn reply_is_correlated(resp: &[u8], pid: u32, seq: u32) -> bool {
    if resp.len() < 16 {
        return false;
    }
    let m_seq = u32::from_ne_bytes([resp[8], resp[9], resp[10], resp[11]]);
    let m_pid = u32::from_ne_bytes([resp[12], resp[13], resp[14], resp[15]]);
    m_seq == seq && m_pid == pid
}

/// True when `buf` contains a complete `NLMSG_DONE` message. Walks the
/// accumulated messages so a datagram that ends mid-message (its tail
/// arrives in the next recv) is not mistaken for the dump terminator.
fn dump_contains_done(buf: &[u8]) -> bool {
    let mut cursor = 0;
    while cursor + 16 <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[cursor],
            buf[cursor + 1],
            buf[cursor + 2],
            buf[cursor + 3],
        ]) as usize;
        if nlmsg_len < 16 || cursor + nlmsg_len > buf.len() {
            break; // incomplete message - wait for more data
        }
        let nlmsg_type = u16::from_ne_bytes([buf[cursor + 4], buf[cursor + 5]]);
        if nlmsg_type == NLMSG_DONE {
            return true;
        }
        cursor += nlmsg_len;
        // Align to 4 bytes.
        while cursor % 4 != 0 {
            cursor += 1;
        }
    }
    false
}

/// Parse a complete (NLMSG_DONE-terminated) rtnetlink dump into routes.
fn parse_dump_response(resp: &[u8]) -> Result<Vec<KernelRoute>, OsRouteError> {
    let mut out = Vec::new();
    let mut cursor = 0;
    while cursor + 16 <= resp.len() {
        let nlmsg_len = u32::from_ne_bytes([
            resp[cursor],
            resp[cursor + 1],
            resp[cursor + 2],
            resp[cursor + 3],
        ]) as usize;
        if nlmsg_len < 16 || cursor + nlmsg_len > resp.len() {
            break;
        }
        let nlmsg_type = u16::from_ne_bytes([resp[cursor + 4], resp[cursor + 5]]);
        match nlmsg_type {
            // Skip (the advance below still runs - a `continue` here would
            // spin forever on the same message).
            NLMSG_NOOP => {}
            NLMSG_ERROR => {
                // An error payload is nlmsgerr (16 bytes) + optional
                // original request; never read past a short message.
                if nlmsg_len < 20 {
                    return Err(OsRouteError(format!(
                        "rtnetlink: short error message (nlmsg_len={})",
                        nlmsg_len
                    )));
                }
                let err = i32::from_ne_bytes([
                    resp[cursor + 16],
                    resp[cursor + 17],
                    resp[cursor + 18],
                    resp[cursor + 19],
                ]);
                if err != 0 {
                    return Err(OsRouteError(format!("rtnetlink error: {}", err)));
                }
            }
            NLMSG_DONE => break,
            RTM_NEWROUTE => {
                if let Some(route) = parse_route_message(&resp[cursor..cursor + nlmsg_len]) {
                    out.push(route);
                }
            }
            _ => {}
        }
        cursor += nlmsg_len;
        // Align to 4 bytes.
        while cursor % 4 != 0 {
            cursor += 1;
        }
    }
    Ok(out)
}

/// Parse a single `RTM_GETROUTE` lookup reply (`ip route get <addr>`).
/// `queried` supplies the address family for decoding `RTA_GATEWAY`
/// (the kernel sizes that attribute by the lookup family). `RTA_VIA`
/// carries a cross-family gateway and its payload names its own
/// family. A negative `NLMSG_ERROR` (e.g. ENETUNREACH) means the
/// kernel has no route - reported as `Ok(None)` so the caller can
/// fall back to its pre-resolution behaviour.
fn parse_getroute_response(
    resp: &[u8],
    queried: IpAddr,
) -> Result<Option<ResolvedNexthop>, OsRouteError> {
    if resp.len() < 16 {
        return Err(OsRouteError(format!(
            "rtnetlink: short getroute reply (len={})",
            resp.len()
        )));
    }
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if nlmsg_type == NLMSG_ERROR {
        if resp.len() < 20 {
            return Err(OsRouteError(format!(
                "rtnetlink: short getroute error (len={})",
                resp.len()
            )));
        }
        // nlmsgerr.error is a negative errno; zero is a plain ACK.
        return Ok(None);
    }
    if nlmsg_type != RTM_NEWROUTE || resp.len() < 28 {
        return Ok(None);
    }
    let mut if_index = 0u32;
    let mut gateway = None;
    let mut cursor = 28;
    while cursor + 4 <= resp.len() {
        let rta_len = u16::from_ne_bytes([resp[cursor], resp[cursor + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([resp[cursor + 2], resp[cursor + 3]]);
        if rta_len < 4 || cursor + rta_len > resp.len() {
            break;
        }
        let data = &resp[cursor + 4..cursor + rta_len];
        match rta_type {
            RTA_OIF if data.len() >= 4 => {
                if_index = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
            }
            RTA_GATEWAY => match queried {
                IpAddr::V4(_) if data.len() >= 4 => {
                    gateway = Some(IpAddr::V4([data[0], data[1], data[2], data[3]]));
                }
                IpAddr::V6(_) if data.len() >= 16 => {
                    let mut bytes = [0u8; 16];
                    bytes.copy_from_slice(&data[..16]);
                    gateway = Some(IpAddr::V6(bytes));
                }
                _ => {}
            },
            RTA_VIA if data.len() >= 2 => {
                // `struct rtvia`: 2-byte host-order family + address.
                let family = u16::from_ne_bytes([data[0], data[1]]);
                let addr = &data[2..];
                match family {
                    f if f == u16::from(AF_INET) && addr.len() >= 4 => {
                        gateway = Some(IpAddr::V4([addr[0], addr[1], addr[2], addr[3]]));
                    }
                    f if f == u16::from(AF_INET6) && addr.len() >= 16 => {
                        let mut bytes = [0u8; 16];
                        bytes.copy_from_slice(&addr[..16]);
                        gateway = Some(IpAddr::V6(bytes));
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        cursor += (rta_len + 3) & !3;
    }
    if if_index == 0 {
        return Ok(None);
    }
    Ok(Some(ResolvedNexthop { if_index, gateway }))
}

fn check_ack(resp: &[u8]) -> Result<(), OsRouteError> {
    if resp.len() < 20 {
        return Err(OsRouteError(format!(
            "rtnetlink: short ack response (len={})",
            resp.len()
        )));
    }
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if nlmsg_type != NLMSG_ERROR {
        return Err(OsRouteError(format!(
            "rtnetlink: unexpected response type {}",
            nlmsg_type
        )));
    }
    let err = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
    if err != 0 {
        return Err(OsRouteError(format!("rtnetlink: error {}", err)));
    }
    Ok(())
}

/// [`check_ack`] for RTM_DELROUTE: ESRCH ("no such route") is success -
/// the delete is idempotent and the target's absence is the requested
/// end state. The kernel answers ESRCH both for a prefix never installed
/// and for one already withdrawn; without this mapping every redundant
/// withdrawal (a peer's retraction racing our own, a reload diffing an
/// empty static table) logs a spurious failure. The Windows backend -
/// which treats ERROR_NOT_FOUND as success for exactly this reason -
/// and this mapping keep the trait's contract platform-uniform.
fn check_ack_idempotent_delete(resp: &[u8]) -> Result<(), OsRouteError> {
    if resp.len() < 20 {
        return Err(OsRouteError(format!(
            "rtnetlink: short ack response (len={})",
            resp.len()
        )));
    }
    let nlmsg_type = u16::from_ne_bytes([resp[4], resp[5]]);
    if nlmsg_type != NLMSG_ERROR {
        return Err(OsRouteError(format!(
            "rtnetlink: unexpected response type {}",
            nlmsg_type
        )));
    }
    // Netlink NLMSG_ERROR carries a NEGATIVE errno (the kernel's
    // nlmsgerr.error is -ESRCH for "no such route").
    const ESRCH: i32 = -3;
    let err = i32::from_ne_bytes([resp[16], resp[17], resp[18], resp[19]]);
    if err != 0 && err != ESRCH {
        return Err(OsRouteError(format!("rtnetlink: error {}", err)));
    }
    Ok(())
}

fn parse_route_message(buf: &[u8]) -> Option<KernelRoute> {
    // buf layout: nlmsghdr(16) + rtmsg(12) + [rta_attrs...]
    if buf.len() < 28 {
        return None;
    }
    let rtm_family = buf[16];
    let rtm_dst_len = buf[17];
    // `Prefix::new_v4` / `new_v6` are const constructors that trust
    // the caller - the parser is the caller, and a route message a
    // buggy or forged netlink reply carries can declare any u8. The
    // kernel never emits a family's own address bits as a longer
    // prefix (fib_dump clamps), so anything past 32 / 128 is not a
    // prefix at all: drop the message instead of propagating the
    // bogus length into a Prefix (whose own `contains` / `network`
    // would then misbehave downstream).
    match rtm_family {
        f if f == AF_INET && rtm_dst_len > 32 => return None,
        f if f == AF_INET6 && rtm_dst_len > 128 => return None,
        _ => {}
    }
    let rtm_protocol = buf[21];
    // Walk the attributes.
    let mut prefix_addr: Option<Vec<u8>> = None;
    let mut gateway: Option<Vec<u8>> = None;
    let mut if_index: Option<u32> = None;
    let mut priority: u32 = 0;
    let mut cursor = 28;
    while cursor + 4 <= buf.len() {
        let rta_len = u16::from_ne_bytes([buf[cursor], buf[cursor + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([buf[cursor + 2], buf[cursor + 3]]);
        if rta_len < 4 || cursor + rta_len > buf.len() {
            break;
        }
        let data_len = rta_len - 4;
        let data = &buf[cursor + 4..cursor + 4 + data_len];
        match rta_type {
            RTA_DST => prefix_addr = Some(data.to_vec()),
            RTA_GATEWAY => gateway = Some(data.to_vec()),
            RTA_VIA if data.len() >= 2 => {
                // `struct rtvia`: 2-byte host-order family + address.
                // The kernel dumps an IPv4 route's IPv6 gateway here
                // (fib_nexthop_info()), never as RTA_GATEWAY, so a dump
                // without this arm loses the next hop of every RFC 5549
                // route.
                let family = u16::from_ne_bytes([data[0], data[1]]);
                let addr = &data[2..];
                let expected = match family {
                    f if f == u16::from(AF_INET) => 4,
                    f if f == u16::from(AF_INET6) => 16,
                    _ => 0,
                };
                if expected != 0 && addr.len() == expected {
                    gateway = Some(addr.to_vec());
                }
            }
            RTA_OIF => {
                if data.len() == 4 {
                    if_index = Some(u32::from_ne_bytes([data[0], data[1], data[2], data[3]]));
                }
            }
            RTA_PRIORITY if data.len() == 4 => {
                priority = u32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
            }
            _ => {}
        }
        // Advance (aligned to 4 bytes).
        cursor += (rta_len + 3) & !3;
    }
    let prefix = match (rtm_family, prefix_addr) {
        (AF_INET, Some(d)) if d.len() == 4 || d.is_empty() => {
            let mut b = [0u8; 4];
            if !d.is_empty() {
                b.copy_from_slice(&d[..4]);
            }
            Prefix::new_v4(b, rtm_dst_len)
        }
        (AF_INET6, Some(d)) if d.len() == 16 || d.is_empty() => {
            let mut b = [0u8; 16];
            if !d.is_empty() {
                b.copy_from_slice(&d[..16]);
            }
            Prefix::new_v6(b, rtm_dst_len)
        }
        // The kernel omits RTA_DST entirely when dst_len == 0 -
        // iproute2's `ip route` prints those as the default route and
        // never encodes the attribute (fib_dump skips zero-length
        // destinations). Treat the missing attribute with a zero
        // dst_len as the default route instead of dropping the
        // message, so a FIB mirror sees 0.0.0.0/0 and ::/0.
        (AF_INET, None) if rtm_dst_len == 0 => Prefix::new_v4([0, 0, 0, 0], 0),
        (AF_INET6, None) if rtm_dst_len == 0 => Prefix::new_v6([0; 16], 0),
        _ => return None,
    };
    let next_hop = gateway.and_then(|d| IpAddr::from_bytes(&d));
    let protocol = match rtm_protocol {
        RTPROT_KERNEL => Protocol::Connected,
        RTPROT_STATIC => Protocol::Static,
        RTPROT_BGP => Protocol::Bgp,
        // The kernel tag does not distinguish OSPFv2 from OSPFv3 - one
        // value, one OSPF admin distance - so both read back as the v2
        // variant, the same reduction FRR's zebra makes on a kernel dump.
        RTPROT_OSPF => Protocol::Ospfv2,
        RTPROT_BABEL => Protocol::Babel,
        _ => Protocol::Other(rtm_protocol as u16),
    };
    Some(KernelRoute {
        prefix,
        next_hop,
        if_index,
        metric: priority,
        protocol,
    })
}

// ===== FFI shims (avoid pulling in the `libc` crate) =====

#[repr(C)]
#[allow(non_camel_case_types)]
struct libc_sockaddr_nl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

#[repr(C)]
#[allow(non_camel_case_types)]
struct libc_iovec {
    iov_base: *mut core::ffi::c_void,
    iov_len: usize,
}

#[repr(C)]
#[allow(non_camel_case_types)]
struct libc_pollfd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[allow(non_camel_case_types)]
struct libc_msghdr {
    msg_name: *mut core::ffi::c_void,
    msg_namelen: u32,
    msg_iov: *mut core::ffi::c_void,
    msg_iovlen: usize,
    msg_control: *mut core::ffi::c_void,
    msg_controllen: usize,
    msg_flags: i32,
}

extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    // Test-only: the recv-datagram tests exercise the peek|trunc
    // sizing over an AF_UNIX SOCK_DGRAM socketpair instead of a
    // netlink socket.
    #[cfg(test)]
    fn socketpair(domain: i32, ty: i32, protocol: i32, fds: *mut i32) -> i32;
    fn bind(fd: i32, addr: *const core::ffi::c_void, len: u32) -> i32;
    fn getsockname(fd: i32, addr: *mut core::ffi::c_void, len: *mut u32) -> i32;
    fn sendmsg(fd: i32, msg: *const libc_msghdr, flags: i32) -> isize;
    fn recv(fd: i32, buf: *mut core::ffi::c_void, len: usize, flags: i32) -> isize;
    fn poll(fds: *mut libc_pollfd, nfds: usize, timeout_ms: i32) -> i32;
    fn close(fd: i32) -> i32;
}

unsafe fn libc_socket(d: i32, t: i32, p: i32) -> i32 {
    socket(d, t, p)
}
unsafe fn libc_bind(fd: i32, addr: *const core::ffi::c_void, len: u32) -> i32 {
    bind(fd, addr, len)
}
unsafe fn libc_getsockname(fd: i32, addr: *mut core::ffi::c_void, len: *mut u32) -> i32 {
    getsockname(fd, addr, len)
}
unsafe fn libc_sendmsg(fd: i32, msg: *const libc_msghdr, flags: i32) -> isize {
    sendmsg(fd, msg, flags)
}
unsafe fn libc_recv(fd: i32, buf: *mut core::ffi::c_void, len: usize, flags: i32) -> isize {
    recv(fd, buf, len, flags)
}
unsafe fn libc_poll(fds: *mut libc_pollfd, nfds: usize, timeout_ms: i32) -> i32 {
    poll(fds, nfds, timeout_ms)
}
unsafe fn libc_close(fd: i32) -> i32 {
    close(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Wrap `payload` in an nlmsghdr (flags/seq/pid zeroed).
    fn nlmsg(msg_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut buf = vec![0u8; 16 + payload.len()];
        let total = 16 + payload.len();
        buf[0..4].copy_from_slice(&(total as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
        buf[16..].copy_from_slice(payload);
        buf
    }

    /// A full RTM_NEWROUTE message: rtmsg + RTA_DST + RTA_GATEWAY.
    fn route_msg(protocol: u8) -> Vec<u8> {
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET; // rtm_family
        payload[1] = 24; // rtm_dst_len
        payload[5] = protocol;
        payload[7] = 1; // RTN_UNICAST
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(RTA_DST, &[192, 0, 2, 0]));
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(
            RTA_GATEWAY,
            &[198, 51, 100, 1],
        ));
        nlmsg(RTM_NEWROUTE, &payload)
    }

    #[test]
    fn attr_attribute_roundtrip_v4() {
        // Build an RTA_DST attribute for 10.0.0.0/8.
        let addr = [10u8, 0, 0, 0];
        let enc = RtNetlink::build_rta_attribute(RTA_DST, &addr);
        // rta_len = 4 + 4 = 8
        assert_eq!(u16::from_ne_bytes([enc[0], enc[1]]), 8);
        assert_eq!(u16::from_ne_bytes([enc[2], enc[3]]), RTA_DST);
        assert_eq!(&enc[4..8], &addr);
    }

    /// Same-family gateways stay in RTA_GATEWAY, sized by rtm_family.
    #[test]
    fn gateway_uses_rta_gateway_when_families_match() {
        let v4 = IpAddr::V4([192, 0, 2, 1]);
        let enc = RtNetlink::build_gateway_attribute(AF_INET, v4);
        assert_eq!(u16::from_ne_bytes([enc[0], enc[1]]), 8);
        assert_eq!(u16::from_ne_bytes([enc[2], enc[3]]), RTA_GATEWAY);
        assert_eq!(&enc[4..8], &[192, 0, 2, 1]);

        let v6 = IpAddr::V6([0xfd, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let enc = RtNetlink::build_gateway_attribute(AF_INET6, v6);
        assert_eq!(u16::from_ne_bytes([enc[0], enc[1]]), 20);
        assert_eq!(u16::from_ne_bytes([enc[2], enc[3]]), RTA_GATEWAY);
        assert_eq!(&enc[4..20], v6.octets());
    }

    /// RFC 5549 shape: an IPv4 destination with an IPv6 next hop must use
    /// `RTA_VIA` (`struct rtvia`). Encoding it as `RTA_GATEWAY` made the
    /// kernel read the first four bytes of the IPv6 address as an IPv4
    /// gateway and reject the install with ENETUNREACH.
    #[test]
    fn gateway_uses_rta_via_for_v4_route_over_v6_next_hop() {
        let nh = IpAddr::V6([0xfd, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let enc = RtNetlink::build_gateway_attribute(AF_INET, nh);
        // The rta_len field excludes the alignment padding after the
        // 18-byte rtvia payload: 4 + 2 + 16 = 22.
        assert_eq!(u16::from_ne_bytes([enc[0], enc[1]]), 22);
        assert_eq!(u16::from_ne_bytes([enc[2], enc[3]]), RTA_VIA);
        assert_eq!(&enc[4..6], &u16::from(AF_INET6).to_ne_bytes());
        assert_eq!(&enc[6..22], nh.octets());
    }

    /// The mirror direction: an IPv6 route with an IPv4 next hop also
    /// travels as `RTA_VIA`, with AF_INET in the rtvia header.
    #[test]
    fn gateway_uses_rta_via_for_v6_route_over_v4_next_hop() {
        let nh = IpAddr::V4([192, 0, 2, 1]);
        let enc = RtNetlink::build_gateway_attribute(AF_INET6, nh);
        assert_eq!(u16::from_ne_bytes([enc[0], enc[1]]), 10);
        assert_eq!(u16::from_ne_bytes([enc[2], enc[3]]), RTA_VIA);
        assert_eq!(&enc[4..6], &u16::from(AF_INET).to_ne_bytes());
        assert_eq!(&enc[6..10], nh.octets());
    }

    /// Walk the aligned `RTA_*` vector and return the payload of the
    /// attribute with type `want`, if present. `rta_len` covers the
    /// header and is not padded, so advance by the aligned length.
    fn attr_data(attrs: &[u8], want: u16) -> Option<Vec<u8>> {
        let mut off = 0;
        while off + 4 <= attrs.len() {
            let rta_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
            let rta_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]);
            if rta_len < 4 || off + rta_len > attrs.len() {
                return None;
            }
            if rta_type == want {
                return Some(attrs[off + 4..off + rta_len].to_vec());
            }
            off += (rta_len + 3) & !3;
        }
        None
    }

    /// `RTA_PREFSRC` is the BIRD `krt_prefsrc` attribute - the
    /// preferred source of the FIB row the install produces. The
    /// daemon selects the value family-matched to the row
    /// ([`KernelPrefsrc::for_prefix`] - daemon.rs); this pins the
    /// encoding.
    #[test]
    fn route_attributes_carry_prefsrc() {
        let prefix = Prefix::new_v4([198, 51, 100, 0], 24);
        let nh = IpAddr::V4([192, 0, 2, 1]);
        let prefsrc = IpAddr::V4([10, 0, 0, 1]);
        let attrs = RtNetlink::build_route_attributes(prefix, nh, 9, Some(prefsrc));
        assert_eq!(
            attr_data(&attrs, RTA_DST).as_deref(),
            Some(&[198, 51, 100, 0][..])
        );
        assert_eq!(
            attr_data(&attrs, RTA_GATEWAY).as_deref(),
            Some(&[192, 0, 2, 1][..])
        );
        assert_eq!(
            attr_data(&attrs, RTA_OIF).as_deref(),
            Some(&9u32.to_ne_bytes()[..])
        );
        assert_eq!(
            attr_data(&attrs, RTA_PREFSRC).as_deref(),
            Some(&[10, 0, 0, 1][..])
        );
        assert!(attr_data(&attrs, RTA_VIA).is_none());
    }

    /// With no preferred source the vector must carry no `RTA_PREFSRC`
    /// and no `RTA_OIF` when `if_index == 0` (the kernel's "resolve the
    /// gateway against the table" form - passing 0 explicitly is
    /// rejected with EINVAL).
    #[test]
    fn route_attributes_omit_prefsrc_and_oif_when_unset() {
        let prefix = Prefix::new_v4([198, 51, 100, 0], 24);
        let attrs = RtNetlink::build_route_attributes(prefix, IpAddr::V4([192, 0, 2, 1]), 0, None);
        assert!(attr_data(&attrs, RTA_PREFSRC).is_none());
        assert!(attr_data(&attrs, RTA_OIF).is_none());
    }

    /// RFC 5549 shape with a preferred source: the FIB row is v4 (the
    /// daemon stamps the v4 local address there), the gateway travels
    /// as `RTA_VIA`.
    #[test]
    fn route_attributes_v4_over_v6_prefsrc_is_v4() {
        let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
        let nh = IpAddr::V6([0xfd, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let prefsrc = IpAddr::V4([10, 0, 0, 2]);
        let attrs = RtNetlink::build_route_attributes(prefix, nh, 0, Some(prefsrc));
        assert!(attr_data(&attrs, RTA_VIA).is_some());
        assert_eq!(
            attr_data(&attrs, RTA_PREFSRC).as_deref(),
            Some(&[10, 0, 0, 2][..])
        );
    }

    /// Blackhole installs carry the preferred source too - BIRD sets
    /// `krt_prefsrc` on every FIB row it exports, and a static
    /// `route P reject;` becomes one.
    #[test]
    fn blackhole_attributes_carry_prefsrc() {
        let prefix = Prefix::new_v4([192, 0, 2, 0], 24);
        let attrs = RtNetlink::build_blackhole_attributes(prefix, Some(IpAddr::V4([10, 0, 0, 3])));
        assert_eq!(
            attr_data(&attrs, RTA_DST).as_deref(),
            Some(&[192, 0, 2, 0][..])
        );
        assert_eq!(
            attr_data(&attrs, RTA_PREFSRC).as_deref(),
            Some(&[10, 0, 0, 3][..])
        );
        // No gateway and no interface on a blackhole.
        assert!(attr_data(&attrs, RTA_GATEWAY).is_none());
        assert!(attr_data(&attrs, RTA_OIF).is_none());
    }

    /// A dump carries an IPv4 route's IPv6 gateway as `RTA_VIA`
    /// (`fib_nexthop_info()`), never as `RTA_GATEWAY`; the parser must
    /// surface it as the route's next hop.
    #[test]
    fn parse_dump_reads_rta_via_gateway() {
        let nh = IpAddr::V6([0xfd, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET;
        payload[1] = 24;
        payload[5] = RTPROT_BABEL;
        payload[7] = RTN_UNICAST;
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(RTA_DST, &[198, 51, 100, 0]));
        payload.extend_from_slice(&RtNetlink::build_gateway_attribute(AF_INET, nh));
        let mut buf = nlmsg(RTM_NEWROUTE, &payload);
        buf.extend_from_slice(&nlmsg(NLMSG_DONE, &[]));
        let routes = parse_dump_response(&buf).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].next_hop, Some(nh));
        // The tag round-trips as Babel now that the parse side maps it
        // (before, a babel-tagged row read back as `Other(42)` with
        // admin distance 200).
        assert_eq!(routes[0].protocol, Protocol::Babel);
    }

    /// `RTM_GETROUTE` for an IPv4 next hop behind an IPv6 underlay
    /// gateway returns `RTA_OIF` + `RTA_VIA` (AF_INET6). The mirror
    /// must hand the resolved v6 gateway and interface to the FIB
    /// install; without this a v4 route over an RFC 5549 next hop is
    /// rejected with EHOSTUNREACH.
    #[test]
    fn parse_getroute_reads_oif_and_via_gateway() {
        let gw = IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4]);
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET;
        payload[1] = 32;
        payload[7] = RTN_UNICAST;
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(
            RTA_OIF,
            &187u32.to_ne_bytes(),
        ));
        payload.extend_from_slice(&RtNetlink::build_gateway_attribute(AF_INET, gw));
        let resolved = parse_getroute_response(
            &nlmsg(RTM_NEWROUTE, &payload),
            IpAddr::V4([172, 23, 10, 97]),
        )
        .unwrap()
        .expect("lookup resolved");
        assert_eq!(resolved.if_index, 187);
        assert_eq!(resolved.gateway, Some(gw));
    }

    /// A directly connected destination has an `RTA_OIF` but no
    /// gateway; the caller keeps the original next hop as an on-link
    /// gateway on that interface.
    #[test]
    fn parse_getroute_direct_destination_has_no_gateway() {
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET6;
        payload[1] = 128;
        payload[7] = RTN_UNICAST;
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(
            RTA_OIF,
            &9u32.to_ne_bytes(),
        ));
        let resolved = parse_getroute_response(
            &nlmsg(RTM_NEWROUTE, &payload),
            IpAddr::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
        )
        .unwrap()
        .expect("lookup resolved");
        assert_eq!(resolved.if_index, 9);
        assert_eq!(resolved.gateway, None);
    }

    /// No route to the queried address arrives as a negative
    /// NLMSG_ERROR; the mirror falls back to its pre-resolution
    /// install path instead of failing the whole event.
    #[test]
    fn parse_getroute_no_route_is_none() {
        let resp = nlmsg(NLMSG_ERROR, &(-113i32).to_ne_bytes()); // EHOSTUNREACH
        assert_eq!(
            parse_getroute_response(&resp, IpAddr::V4([192, 0, 2, 1])).unwrap(),
            None
        );
    }

    #[test]
    fn connect_fails_gracefully_in_unpriv_container() {
        // In most CI containers, AF_NETLINK sockets are available, but in
        // some sandboxed environments they are not. Either way, we expect
        // `connect` to either succeed or return an `OsRouteError`.
        let result = RtNetlink::connect();
        match result {
            Ok(_) => { /* OK */ }
            Err(e) => {
                assert!(
                    e.0.contains("socket") || e.0.contains("bind") || e.0.contains("getsockname")
                );
            }
        }
    }

    /// RTPROT_BGP is 186 in uapi/linux/rtnetlink.h - 14 is RTPROT_XORP.
    #[test]
    fn rtprot_bgp_is_186() {
        assert_eq!(RTPROT_BGP, 186);
        assert_ne!(RTPROT_BGP, 14); // 14 = RTPROT_XORP
    }

    /// RTPROT_OSPF is 188 in uapi/linux/rtnetlink.h - 10 is RTPROT_MRT.
    /// The original constant used 10 from a misread header, so every
    /// OSPF install left the building tagged as Merit MRT and
    /// `ip route` printed `proto mrt` on the operator's FIB.
    #[test]
    fn rtprot_ospf_is_188_not_mrt_10() {
        assert_eq!(RTPROT_OSPF, 188);
        assert_ne!(RTPROT_OSPF, 10); // 10 = RTPROT_MRT
    }

    /// Every tag `rtprot()` emits must map back to a Protocol on the
    /// dump side, or an installed route read from the kernel loses
    /// its origin (and with it the documented admin-distance
    /// comparison).
    #[test]
    fn protocol_tags_round_trip_through_a_dump() {
        // (install-side Protocol, emitted tag, expected dump-side
        // Protocol). OSPFv2 and OSPFv3 share one kernel tag, so the
        // dump side cannot distinguish them - one tag, one OSPF
        // admin distance.
        let cases = [
            (Protocol::Bgp, RTPROT_BGP, Protocol::Bgp),
            (Protocol::Ospfv2, RTPROT_OSPF, Protocol::Ospfv2),
            (Protocol::Ospfv3, RTPROT_OSPF, Protocol::Ospfv2),
            (Protocol::Babel, RTPROT_BABEL, Protocol::Babel),
            (Protocol::Static, RTPROT_STATIC, Protocol::Static),
        ];
        for (install, tag, read_back) in cases {
            assert_eq!(rtprot(install), tag, "install side");
            let mut buf = route_msg(tag);
            buf.extend_from_slice(&nlmsg(NLMSG_DONE, &[]));
            let routes = parse_dump_response(&buf).unwrap();
            assert_eq!(routes.len(), 1, "tag {tag}");
            assert_eq!(routes[0].protocol, read_back, "tag {tag}");
        }
    }

    #[test]
    fn route_install_flags_create_or_replace() {
        let flags = NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE;
        assert_eq!(flags, 0x0505);
        assert_ne!(flags & NLM_F_CREATE, 0);
        assert_ne!(flags & NLM_F_REPLACE, 0);
    }

    /// The parse loop must advance past NLMSG_NOOP - a `continue` before
    /// the cursor advance spun forever on any NOOP in a dump.
    #[test]
    fn parse_dump_advances_past_noop() {
        let mut buf = nlmsg(NLMSG_NOOP, &[]);
        buf.extend_from_slice(&route_msg(RTPROT_BGP));
        buf.extend_from_slice(&nlmsg(NLMSG_DONE, &[]));
        let routes = parse_dump_response(&buf).unwrap();
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].prefix.to_string(), "192.0.2.0/24");
        assert_eq!(routes[0].next_hop, Some(IpAddr::V4([198, 51, 100, 1])));
        // protocol round-trips as Bgp with the corrected constant (186).
        assert_eq!(routes[0].protocol, Protocol::Bgp);
    }

    /// A 16-byte NLMSG_ERROR must be rejected, not read past the buffer
    /// (the old guard only required nlmsg_len >= 16).
    #[test]
    fn parse_dump_rejects_short_error_message() {
        let buf = nlmsg(NLMSG_ERROR, &[]); // 16-byte message, no payload
        let e = parse_dump_response(&buf).unwrap_err();
        assert!(e.0.contains("short error"), "{}", e.0);
    }

    /// The kernel omits RTA_DST entirely when dst_len == 0 (iproute2
    /// prints those as the default route and never encodes the
    /// attribute) - a dump of a default route carries only the
    /// gateway. Pre-fix the missing attribute fell into the reject
    /// arm and the FIB mirror never saw 0.0.0.0/0 or ::/0.
    #[test]
    fn parse_dump_decodes_default_route_without_rta_dst() {
        fn default_msg(family: u8) -> Vec<u8> {
            let mut payload = vec![0u8; 12];
            payload[0] = family; // rtm_family
            payload[1] = 0; // rtm_dst_len - the default route
            payload[5] = RTPROT_STATIC;
            payload[7] = 1; // RTN_UNICAST
            match family {
                f if f == AF_INET => payload.extend_from_slice(&RtNetlink::build_rta_attribute(
                    RTA_GATEWAY,
                    &[198, 51, 100, 1],
                )),
                _ => payload.extend_from_slice(&RtNetlink::build_rta_attribute(
                    RTA_GATEWAY,
                    &[0xfd, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                )),
            }
            // No RTA_DST - that is the whole point.
            nlmsg(RTM_NEWROUTE, &payload)
        }

        let mut buf = default_msg(AF_INET);
        buf.extend_from_slice(&default_msg(AF_INET6));
        buf.extend_from_slice(&nlmsg(NLMSG_DONE, &[]));
        let routes = parse_dump_response(&buf).unwrap();
        assert_eq!(routes.len(), 2, "both default routes must decode");
        assert_eq!(routes[0].prefix.to_string(), "0.0.0.0/0");
        assert_eq!(routes[0].next_hop, Some(IpAddr::V4([198, 51, 100, 1])));
        assert_eq!(routes[1].prefix.to_string(), "::/0");
        assert_eq!(
            routes[1].next_hop,
            Some(IpAddr::V6([
                0xfd, 0, 0, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ]))
        );
    }

    /// A normal 20-byte NLMSG_ERROR with error=0 is not an error.
    #[test]
    fn parse_dump_accepts_zero_error() {
        let buf = nlmsg(NLMSG_ERROR, &0i32.to_ne_bytes());
        let routes = parse_dump_response(&buf).unwrap();
        assert!(routes.is_empty());
    }

    /// A non-zero netlink error aborts the dump parse.
    #[test]
    fn parse_dump_surfaces_netlink_error() {
        let buf = nlmsg(NLMSG_ERROR, &(-22i32).to_ne_bytes()); // EINVAL
        let e = parse_dump_response(&buf).unwrap_err();
        assert!(e.0.contains("rtnetlink error"), "{}", e.0);
    }

    #[test]
    fn dump_contains_done_detects_terminator() {
        // No DONE yet: only a NOOP.
        assert!(!dump_contains_done(&nlmsg(NLMSG_NOOP, &[])));
        // DONE after a route message.
        let mut buf = route_msg(RTPROT_BGP);
        buf.extend_from_slice(&nlmsg(NLMSG_DONE, &[]));
        assert!(dump_contains_done(&buf));
        // A message that claims to be longer than the bytes present must
        // not be treated as done (its tail may arrive in a later recv).
        let mut cut = vec![0u8; 20];
        cut[0..4].copy_from_slice(&40u32.to_ne_bytes());
        cut[4..6].copy_from_slice(&NLMSG_DONE.to_ne_bytes());
        assert!(!dump_contains_done(&cut));
    }

    #[test]
    fn check_ack_accepts_zero_error() {
        let ack = nlmsg(NLMSG_ERROR, &0i32.to_ne_bytes());
        assert!(check_ack(&ack).is_ok());
    }

    #[test]
    fn check_ack_rejects_short_response() {
        assert!(check_ack(&[0u8; 16]).is_err());
        assert!(check_ack(&[0u8; 10]).is_err());
    }

    #[test]
    fn check_ack_rejects_nonzero_error() {
        let ack = nlmsg(NLMSG_ERROR, &(-17i32).to_ne_bytes()); // EEXIST
        let e = check_ack(&ack).unwrap_err();
        assert!(e.0.contains("error"), "{}", e.0);
    }

    /// A reply whose header echoes the request's seq and this
    /// socket's pid correlates; any other combination - a wrong
    /// sequence (a stale or foreign reply), a wrong port ID (a
    /// datagram from another socket or a local forger) or a short
    /// buffer - must not.
    #[test]
    fn reply_correlation_matches_only_the_request() {
        let req = nlmsg(RTM_GETROUTE, &[]);
        let seq = 7u32;
        let pid = 12345u32;

        // The request's seq is read out of the header the builder
        // stamped; a short buffer reports `None` (the caller errors).
        assert_eq!(request_seq(&req), Some(0));
        assert_eq!(request_seq(&[0u8; 10]), None);

        let mut reply = nlmsg(NLMSG_ERROR, &0i32.to_ne_bytes());
        reply[8..12].copy_from_slice(&seq.to_ne_bytes());
        reply[12..16].copy_from_slice(&pid.to_ne_bytes());
        assert!(reply_is_correlated(&reply, pid, seq));

        let mut wrong_seq = reply.clone();
        wrong_seq[8..12].copy_from_slice(&(seq + 1).to_ne_bytes());
        assert!(!reply_is_correlated(&wrong_seq, pid, seq));

        let mut wrong_pid = reply.clone();
        wrong_pid[12..16].copy_from_slice(&(pid + 1).to_ne_bytes());
        assert!(!reply_is_correlated(&wrong_pid, pid, seq));

        // A buffer shorter than a header correlates with nothing -
        // `recv` can return a datagram as short as one malformed
        // message.
        assert!(!reply_is_correlated(&[0u8; 12], pid, seq));
    }

    /// A fresh netlink socket with nothing to read: the bounded wait
    /// must report `Timeout` (after the budget, not forever). Before
    /// the ACK path ran its `recv` bare, a kernel that lost the
    /// request parked the calling thread indefinitely; this pins the
    /// bound that closes it (OS-INTEGRATION.md guideline 5). The
    /// `Yes` arm runs under the live-kernel tests that exercise the
    /// bounded paths end to end (the `source_check` loopback probes,
    /// every ACK the interop labs install); the `Failed` arm is the
    /// two-line errno propagation of `poll(2)` and needs no socket.
    #[test]
    fn poll_readable_times_out_on_a_silent_socket() {
        let rt = RtNetlink::connect().expect("netlink socket");
        let started = std::time::Instant::now();
        match poll_readable(rt.fd, 120) {
            Readable::Timeout => {}
            other => panic!("expected Timeout on a silent socket, got {other:?}"),
        }
        // The budget was honoured (it may wake earlier only if a
        // stray datagram arrives - which would have failed the match
        // above, so reaching here means the full wait ran).
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(100),
            "the wait must consume its budget, not return immediately"
        );
        drop(rt);
    }

    /// `recv_datagram` reads a datagram larger than the floor buffer
    /// whole - the shape a kernel dump chunk takes (iproute2 and libnl
    /// size their reads the same way). The read must return every byte
    /// of the datagram, not the floor-sized prefix a plain `recv` would
    /// hand back with the tail silently discarded.
    #[test]
    fn recv_datagram_reads_an_oversize_datagram_whole() {
        // An AF_UNIX datagram socketpair carries the datagram
        // semantics `recv_datagram` relies on: `MSG_PEEK | MSG_TRUNC`
        // reports the real length without consuming, `recv` discards
        // whatever the buffer cannot hold.
        let (a, b) = unix_dgram_pair();
        let payload: Vec<u8> = (0..3 * RECV_FLOOR).map(|i| (i % 251) as u8).collect();
        dgram_send(a, &payload);
        let got = unsafe { recv_datagram(b) }.expect("whole-datagram read");
        assert_eq!(got.len(), payload.len());
        assert_eq!(got, payload, "the tail past the floor buffer must arrive");
        unsafe { libc_close(a) };
        unsafe { libc_close(b) };
    }

    /// A datagram under the floor buffer reads whole too - the common
    /// ACK case - and back-to-back reads take back-to-back datagrams
    /// (the peek does not consume).
    #[test]
    fn recv_datagram_reads_short_datagrams_in_order() {
        let (a, b) = unix_dgram_pair();
        let first: Vec<u8> = (0..100u16).map(|i| i as u8).collect();
        let second: Vec<u8> = (0..RECV_FLOOR - 1).map(|i| (i % 7) as u8).collect();
        dgram_send(a, &first);
        dgram_send(a, &second);
        let got = unsafe { recv_datagram(b) }.expect("first read");
        assert_eq!(got, first);
        let got = unsafe { recv_datagram(b) }.expect("second read");
        assert_eq!(got, second);
        unsafe { libc_close(a) };
        unsafe { libc_close(b) };
    }

    /// A connected AF_UNIX `SOCK_DGRAM` socketpair, for exercising
    /// the recv path without a netlink socket.
    fn unix_dgram_pair() -> (i32, i32) {
        const AF_UNIX: i32 = 1;
        const SOCK_DGRAM: i32 = 2;
        let mut fds = [0i32; 2];
        // SAFETY: `fds` is a valid two-element array; Linux supports
        // AF_UNIX SOCK_DGRAM socketpairs.
        let rc = unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair(AF_UNIX, SOCK_DGRAM)");
        (fds[0], fds[1])
    }

    /// Send `buf` on a connected datagram fd.
    fn dgram_send(fd: i32, buf: &[u8]) {
        let iov = libc_iovec {
            iov_base: buf.as_ptr() as *mut core::ffi::c_void,
            iov_len: buf.len(),
        };
        let msg = libc_msghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: (&raw const iov) as *const core::ffi::c_void as *mut core::ffi::c_void,
            msg_iovlen: 1,
            msg_control: core::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        };
        // SAFETY: `msg` borrows `iov`, which borrows `buf` - both
        // outlive the call; the fd is a valid connected socket.
        let sent = unsafe { libc_sendmsg(fd, &msg, 0) };
        assert_eq!(sent as usize, buf.len(), "the whole datagram must send");
    }

    /// A route message whose `rtm_dst_len` exceeds the family's
    /// address width is dropped, not decoded into a `Prefix` with an
    /// out-of-range length (the kernel never emits one; a forged or
    /// buggy reply can).
    #[test]
    fn route_message_with_overlong_dst_len_is_dropped() {
        // v4: 33 bits is not an IPv4 prefix.
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET;
        payload[1] = 33;
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(RTA_DST, &[192, 0, 2, 0]));
        let msg = nlmsg(RTM_NEWROUTE, &payload);
        assert!(parse_route_message(&msg).is_none(), "v4 /33 is dropped");

        // v6: 129 bits is not an IPv6 prefix.
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET6;
        payload[1] = 129;
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(
            RTA_DST,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ));
        let msg = nlmsg(RTM_NEWROUTE, &payload);
        assert!(parse_route_message(&msg).is_none(), "v6 /129 is dropped");

        // The family's own width still parses (32 for v4).
        let mut payload = vec![0u8; 12];
        payload[0] = AF_INET;
        payload[1] = 32;
        payload.extend_from_slice(&RtNetlink::build_rta_attribute(RTA_DST, &[192, 0, 2, 0]));
        let msg = nlmsg(RTM_NEWROUTE, &payload);
        let route = parse_route_message(&msg).expect("v4 /32 parses");
        assert_eq!(route.prefix.prefix_len, 32);
    }
}

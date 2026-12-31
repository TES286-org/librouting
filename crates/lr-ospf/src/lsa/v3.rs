//! OSPFv3 LSA bodies (RFC 5340 section A.4) and self-origination helpers.
//!
//! OSPFv3 moves the IPv6 prefixes out of the Router-LSA: the Router-LSA
//! (0x2001) describes only *connectivity* between routers and transit
//! networks, the Link-LSA (0x0008) carries each router's link-local
//! address and its prefixes on one link, and the Intra-Area-Prefix-LSA
//! (0x2009) attaches the actual prefixes to a Router- or Network-LSA.
//! The per-LSA wire shapes implemented here match RFC 5340 section A.4.3
//! (router), section A.4.4 (network), section A.4.9 (link) and section A.4.10
//! (intra-area-prefix) - verified byte-for-byte against FRR's
//! `ospf6_lsa.h` structs (`ospf6_router_lsdesc`, `ospf6_link_lsa`,
//! `ospf6_intra_prefix_lsa`, `ospf6_prefix`).

use crate::abr::next_sequence;
use crate::lsa::{Lsa, LsaHeader};
use lr_core::addr::{IpAddr, Prefix};

/// Router-LSA (0x2001) - area scope.
pub const LS_TYPE_ROUTER: u16 = 0x2001;
/// Network-LSA (0x2002) - area scope.
pub const LS_TYPE_NETWORK: u16 = 0x2002;
/// Inter-Area-Prefix-LSA (0x2003) - area scope.
pub const LS_TYPE_INTER_PREFIX: u16 = 0x2003;
/// Inter-Area-Router-LSA (0x2004) - area scope.
pub const LS_TYPE_INTER_ROUTER: u16 = 0x2004;
/// AS-External-LSA (0x4005) - AS scope.
pub const LS_TYPE_AS_EXTERNAL: u16 = 0x4005;
/// NSSA-LSA (0x2007) - area scope (RFC 5340 section 4.4.3.6 / RFC 3101 section
/// 2.4). The body is byte-identical to the AS-External-LSA body
/// ([`V3AsExternalBody`]); only the LSA type's scope and the selection rules
/// differ (the forwarding address must be covered by an intra-area path, the
/// ASBR must be reachable within the NSSA itself, and the type-7 default's
/// P-bit governs border-router install rules - see
/// [`crate::nssa::nssa_routes_v3`]).
pub const LS_TYPE_NSSA: u16 = 0x2007;
/// Link-LSA (0x0008) - link scope.
pub const LS_TYPE_LINK: u16 = 0x0008;
/// Intra-Area-Prefix-LSA (0x2009) - area scope.
pub const LS_TYPE_INTRA_PREFIX: u16 = 0x2009;

/// Router-LSA bits (RFC 5340 section A.4.3): the first body byte is
/// `0|Nt|x|V|E|B` - the router-type bits, *not* capability flags.
/// The V6 and R capabilities ride the 24-bit Options word (see the
/// [`OSPF_V3_OPT_*`] constants); a speaker that wants to signal
/// "IPv6-capable" sets `OSPF_V3_OPT_V6` there, never a bits-byte
/// flag.
pub const ROUTER_BIT_B: u8 = 0x01;
/// Router-LSA bits: the router is an AS boundary router.
pub const ROUTER_BIT_E: u8 = 0x02;
/// Router-LSA bits: the router is an endpoint of a fully adjacent
/// virtual link using the described area as transit (V is for
/// virtual link endpoint). A receiver also reads this bit to set the
/// area's TransitCapability (RFC 2328 section 16.1 step 2 carried into
/// RFC 5340 section 4.8).
pub const ROUTER_BIT_V: u8 = 0x04;
/// Router-LSA bits: an NSSA border router unconditionally translating
/// type-7 LSAs into type-5 LSAs (Nt is for NSSA translation).
pub const ROUTER_BIT_NT: u8 = 0x10;

/// OSPFv3 Options-word bits (RFC 5340 section A.2), the 24-bit field that
/// follows the router-type byte in Router-LSAs (and rides Hello and
/// Database Description packets). LSA-relevant to the SPF: a
/// Router-LSA whose V6 or R option is clear excludes the router from
/// the IPv6 calculation per section 4.8.1 (erratum 2078).
pub const OSPF_V3_OPT_V6: u32 = 0x01;
/// Options-word bits: AS-external-LSA flooding capability (clear in
/// stub and NSSA areas).
pub const OSPF_V3_OPT_E: u32 = 0x02;
/// Options-word bits: multicast capability (the bit OSPFv2 called MC;
/// RFC 5340 section A.2 marks it reserved as "x" for OSPFv3).
pub const OSPF_V3_OPT_MC: u32 = 0x04;
/// Options-word bits: type-7 LSA handling capability (NSSA).
pub const OSPF_V3_OPT_N: u32 = 0x08;
/// Options-word bits: the originator is an active router - a router
/// whose Router-LSA carries this bit clear participates in topology
/// distribution but is excluded from transit during the SPF
/// calculation (RFC 5340 section 2.5, section 4.8.1 erratum 2078).
pub const OSPF_V3_OPT_R: u32 = 0x10;
/// Options-word bits: demand-circuit capability.
pub const OSPF_V3_OPT_DC: u32 = 0x20;

/// Router-LSA link types (RFC 5340 section A.4.3). Unlike v2 there is no stub
/// type: stub prefixes ride Intra-Area-Prefix-LSAs.
pub const LINK_TYPE_POINTTOPOINT: u8 = 1;
/// Transit network link - the neighbor side is the elected DR.
pub const LINK_TYPE_TRANSIT: u8 = 2;
/// Virtual link (treated as point-to-point, RFC 5340 section 4.8.2).
pub const LINK_TYPE_VIRTUAL: u8 = 4;

/// Prefix options (RFC 5340 section A.4.1): no unicast forwarding.
pub const PREFIX_OPT_NU: u8 = 0x01;
/// Prefix options: a local address of the advertising router.
pub const PREFIX_OPT_LA: u8 = 0x02;
/// Prefix options: multicast-capable.
pub const PREFIX_OPT_MC: u8 = 0x04;
/// Prefix options: propagate (NSSA -> stub advertisement, section A.4.1).
pub const PREFIX_OPT_P: u8 = 0x08;

/// One IPv6 prefix as encoded in Link-LSAs, Intra-Area-Prefix-LSAs,
/// Inter-Area-Prefix-LSAs and AS-External-LSAs (RFC 5340 section A.4.1):
/// `PrefixLength(1) | PrefixOptions(1) | 2-byte word | address` - the
/// address occupies ceil(len/32) 4-byte words, zero-padded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3Prefix {
    /// Prefix length in bits (0..=128).
    pub prefix_len: u8,
    /// [`PREFIX_OPT_*`] bits.
    pub options: u8,
    /// The 2-byte trailing word: the metric for inter-area-prefix and
    /// AS-external prefixes, zero elsewhere (section A.4.1).
    pub metric: u16,
    /// The IPv6 address, network byte order, host bits zeroed.
    pub addr: [u8; 16],
}

impl V3Prefix {
    /// The on-wire size of the address bytes for `prefix_len`:
    /// ceil(len/32) x 4 (section A.4.1 "the fewest possible 32-bit words").
    pub fn addr_bytes_len(prefix_len: u8) -> usize {
        (prefix_len as usize).div_ceil(32) * 4
    }

    /// Encode into `out` (appended). The address is truncated to the
    /// wire size - host bits are the caller's responsibility.
    ///
    /// A `prefix_len` above 128 encodes the full 16 address bytes -
    /// the decoder (and the RFC) reject such a prefix; the encoder
    /// never panics on out-of-range input. Every in-tree constructor
    /// validates the length; this clamp keeps a library embedder's
    /// `Prefix::new_v6(.., 200)` from slicing past the address.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.prefix_len);
        out.push(self.options);
        out.extend_from_slice(&self.metric.to_be_bytes());
        let n = Self::addr_bytes_len(self.prefix_len.min(128));
        out.extend_from_slice(&self.addr[..n]);
    }

    /// Decode one prefix starting at `off`. Returns the prefix and the
    /// number of bytes consumed.
    pub fn decode(b: &[u8], off: usize) -> Option<(Self, usize)> {
        if off + 4 > b.len() {
            return None;
        }
        let prefix_len = b[off];
        if prefix_len > 128 {
            return None;
        }
        let options = b[off + 1];
        let metric = u16::from_be_bytes([b[off + 2], b[off + 3]]);
        let n = Self::addr_bytes_len(prefix_len);
        if off + 4 + n > b.len() {
            return None;
        }
        let mut addr = [0u8; 16];
        addr[..n].copy_from_slice(&b[off + 4..off + 4 + n]);
        Some((
            Self {
                prefix_len,
                options,
                metric,
                addr,
            },
            4 + n,
        ))
    }
}

/// One link description in a Router-LSA (RFC 5340 section A.4.3): 16 bytes -
/// `type(1) | 0(1) | metric(2) | Interface ID(4) | Neighbor Interface
/// ID(4) | Neighbor Router ID(4)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3RouterLink {
    /// [`LINK_TYPE_POINTTOPOINT`], [`LINK_TYPE_TRANSIT`] or
    /// [`LINK_TYPE_VIRTUAL`].
    pub link_type: u8,
    /// Output cost of the link.
    pub metric: u16,
    /// The Interface ID of *our* interface on the link (the Link-LSA
    /// Link State ID of that interface).
    pub interface_id: u32,
    /// The Interface ID the *neighbor* uses on the link (from its
    /// Hello).
    pub neighbor_interface_id: u32,
    /// The neighbor's Router ID.
    pub neighbor_router_id: u32,
}

/// Router-LSA body (RFC 5340 section A.4.3): `bits(1) | options(3) | links`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V3RouterLsaBody {
    /// [`ROUTER_BIT_*`] flags.
    pub bits: u8,
    /// 24-bit options (RFC 5340 section A.2).
    pub options: u32,
    pub links: Vec<V3RouterLink>,
}

impl V3RouterLsaBody {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.bits);
        out.extend_from_slice(&self.options.to_be_bytes()[1..4]);
        // No link-count field (RFC 5340 section A.4.3): descriptors run to the
        // end of the LSA, the receiver derives the count from the length.
        for l in &self.links {
            out.push(l.link_type);
            out.push(0);
            out.extend_from_slice(&l.metric.to_be_bytes());
            out.extend_from_slice(&l.interface_id.to_be_bytes());
            out.extend_from_slice(&l.neighbor_interface_id.to_be_bytes());
            out.extend_from_slice(&l.neighbor_router_id.to_be_bytes());
        }
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 4 {
            return None;
        }
        let bits = b[0];
        let options = u32::from_be_bytes([0, b[1], b[2], b[3]]);
        let mut links = Vec::with_capacity(b.len().saturating_sub(4) / 16);
        let mut off = 4;
        // Descriptors run to the end of the body; a trailing fragment
        // shorter than one descriptor is malformed.
        while off < b.len() {
            if off + 16 > b.len() {
                return None;
            }
            links.push(V3RouterLink {
                link_type: b[off],
                metric: u16::from_be_bytes([b[off + 2], b[off + 3]]),
                interface_id: u32::from_be_bytes([b[off + 4], b[off + 5], b[off + 6], b[off + 7]]),
                neighbor_interface_id: u32::from_be_bytes([
                    b[off + 8],
                    b[off + 9],
                    b[off + 10],
                    b[off + 11],
                ]),
                neighbor_router_id: u32::from_be_bytes([
                    b[off + 12],
                    b[off + 13],
                    b[off + 14],
                    b[off + 15],
                ]),
            });
            off += 16;
        }
        Some(Self {
            bits,
            options,
            links,
        })
    }
}

/// Network-LSA body (RFC 5340 section A.4.4): `0(1) | options(3) | Router IDs`.
/// The Link State ID of the LSA is the DR's Interface ID on the network;
/// there is no netmask (the network's prefix rides an Intra-Area-Prefix
/// LSA referencing this LSA).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V3NetworkLsaBody {
    /// 24-bit options (RFC 5340 section A.2).
    pub options: u32,
    /// The Router IDs of every fully adjacent router on the network,
    /// DR included (section 4.4.3.2).
    pub routers: Vec<u32>,
}

impl V3NetworkLsaBody {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0);
        out.extend_from_slice(&self.options.to_be_bytes()[1..4]);
        for r in &self.routers {
            out.extend_from_slice(&r.to_be_bytes());
        }
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 4 {
            return None;
        }
        let options = u32::from_be_bytes([0, b[1], b[2], b[3]]);
        let mut routers = Vec::new();
        let mut off = 4;
        while off + 4 <= b.len() {
            routers.push(u32::from_be_bytes([
                b[off],
                b[off + 1],
                b[off + 2],
                b[off + 3],
            ]));
            off += 4;
        }
        Some(Self { options, routers })
    }
}

/// Link-LSA body (RFC 5340 section A.4.9): `priority(1) | options(3) |
/// link-local(16) | #prefixes(4) | prefixes`. The LSA's Link State ID is
/// the Interface ID of the advertising router's interface on the link;
/// link-scoped flooding makes the (advertising router, interface ID)
/// pair the unique key the SPF uses to resolve a neighbor's link-local
/// address (section 4.4.3.4).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V3LinkLsaBody {
    /// Router priority for DR election on the link.
    pub priority: u8,
    /// 24-bit options the router wants for the link (section 4.4.3.4).
    pub options: u32,
    /// The router's link-local address on the link - the value every
    /// IPv6 next hop toward this router resolves to.
    pub link_local: [u8; 16],
    /// The router's prefixes on the link (metric word zero, section A.4.1).
    pub prefixes: Vec<V3Prefix>,
}

impl V3LinkLsaBody {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.priority);
        out.extend_from_slice(&self.options.to_be_bytes()[1..4]);
        out.extend_from_slice(&self.link_local);
        out.extend_from_slice(&(self.prefixes.len() as u32).to_be_bytes());
        for p in &self.prefixes {
            p.encode(out);
        }
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 24 {
            return None;
        }
        let priority = b[0];
        let options = u32::from_be_bytes([0, b[1], b[2], b[3]]);
        let mut link_local = [0u8; 16];
        link_local.copy_from_slice(&b[4..20]);
        let n = u32::from_be_bytes([b[20], b[21], b[22], b[23]]) as usize;
        let mut prefixes = Vec::with_capacity(n.min(64));
        let mut off = 24;
        for _ in 0..n {
            let (p, used) = V3Prefix::decode(b, off)?;
            prefixes.push(p);
            off += used;
        }
        Some(Self {
            priority,
            options,
            link_local,
            prefixes,
        })
    }
}

/// Intra-Area-Prefix-LSA body (RFC 5340 section A.4.10): `#prefixes(2) |
/// ref LS type(2) | ref LS ID(4) | ref Adv Router(4) | prefixes`. The
/// referenced LSA is a Router-LSA (the router's own interface prefixes,
/// section 4.4.3.5) or a Network-LSA (the network's prefix, originated by the
/// DR).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V3IntraAreaPrefixBody {
    /// The referenced LSA type: [`LS_TYPE_ROUTER`] or
    /// [`LS_TYPE_NETWORK`].
    pub ref_type: u16,
    /// The referenced LSA's Link State ID.
    pub ref_ls_id: u32,
    /// The referenced LSA's Advertising Router.
    pub ref_adv_router: u32,
    /// The prefixes (metric word zero, section A.4.1).
    pub prefixes: Vec<V3Prefix>,
}

impl V3IntraAreaPrefixBody {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.prefixes.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.ref_type.to_be_bytes());
        out.extend_from_slice(&self.ref_ls_id.to_be_bytes());
        out.extend_from_slice(&self.ref_adv_router.to_be_bytes());
        for p in &self.prefixes {
            p.encode(out);
        }
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 12 {
            return None;
        }
        let n = u16::from_be_bytes([b[0], b[1]]) as usize;
        let ref_type = u16::from_be_bytes([b[2], b[3]]);
        let ref_ls_id = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
        let ref_adv_router = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
        let mut prefixes = Vec::with_capacity(n.min(256));
        let mut off = 12;
        for _ in 0..n {
            let (p, used) = V3Prefix::decode(b, off)?;
            prefixes.push(p);
            off += used;
        }
        Some(Self {
            ref_type,
            ref_ls_id,
            ref_adv_router,
            prefixes,
        })
    }
}

/// Inter-Area-Router-LSA body (RFC 5340 section A.4.6): `0 | options(3) |
/// 0 | metric(3) | Destination Router ID`. The body describes one
/// destination router (an ASBR) reachable in another area; the Options
/// field mirrors the destination's own Router-LSA options (section 4.4.3.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct V3InterAreaRouterBody {
    /// 24-bit options of the destination router (section A.2).
    pub options: u32,
    /// 24-bit metric of the path to the destination.
    pub metric: u32,
    /// The Router ID of the router being described.
    pub dest_router_id: u32,
}

impl V3InterAreaRouterBody {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(0);
        out.extend_from_slice(&self.options.to_be_bytes()[1..4]);
        out.push(0);
        out.extend_from_slice(&self.metric.to_be_bytes()[1..4]);
        out.extend_from_slice(&self.dest_router_id.to_be_bytes());
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 12 {
            return None;
        }
        Some(Self {
            options: u32::from_be_bytes([0, b[1], b[2], b[3]]),
            metric: u32::from_be_bytes([0, b[5], b[6], b[7]]),
            dest_router_id: u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
        })
    }
}

/// AS-External-LSA flag bits (RFC 5340 section A.4.7) - the top byte of the
/// 32-bit flags+metric word. Distinct from the v2 layout, where the E
/// bit is the top bit of the word (RFC 2328 section A.4.5): FRR's
/// `ospf6_asbr.h` pins E=0x04000000 / F=0x02000000 / T=0x01000000.
pub const AS_EXT_BIT_E: u32 = 0x0400_0000;
/// AS-External-LSA flags: a forwarding address follows the prefix.
pub const AS_EXT_BIT_F: u32 = 0x0200_0000;
/// AS-External-LSA flags: an external route tag follows.
pub const AS_EXT_BIT_T: u32 = 0x0100_0000;
/// The 24-bit metric mask of the flags+metric word (FRR
/// `OSPF6_EXT_PATH_METRIC_MAX`).
pub const AS_EXT_METRIC_MASK: u32 = 0x00ff_ffff;

/// AS-External-LSA body (RFC 5340 section A.4.7): `E|F|T | metric(3) |
/// prefix` with the prefix's trailing 16-bit word carrying the
/// Referenced LS Type (not a metric), then the optional forwarding
/// address (16 bytes), external route tag (4 bytes) and referenced
/// Link State ID (4 bytes) - each present if and only if its bit is
/// set (F, T) or the referenced LS type is non-zero.
///
/// The forwarding address is a *global* IPv6 address: unspecified and
/// link-local values are illegal (section A.4.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct V3AsExternalBody {
    /// The external metric type: `true` = type 2 (E bit set).
    pub e_bit: bool,
    /// 24-bit metric of the external route.
    pub metric: u32,
    /// The advertised prefix (section A.4.1); the prefix's trailing 16-bit
    /// word carries the Referenced LS Type - [`V3Prefix::metric`] here.
    pub prefix: V3Prefix,
    /// The global IPv6 forwarding address (F bit); `None` forwards to
    /// the ASBR.
    pub forwarding_addr: Option<[u8; 16]>,
    /// The external route tag (T bit).
    pub route_tag: Option<u32>,
    /// The referenced LSA's Link State ID, present if and only if the
    /// Referenced LS Type is non-zero (reserved - should stay 0, section
    /// 4.4.3.6).
    pub referenced_ls_id: Option<u32>,
}

impl V3AsExternalBody {
    /// The advertised prefix reconstructed from the wire form (the
    /// trailing padding bytes are zero, so the result equals the
    /// originator's network-normalized prefix).
    pub fn prefix_addr_prefix(&self) -> Option<Prefix> {
        Some(Prefix::new_v6(self.prefix.addr, self.prefix.prefix_len))
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        let mut flags = 0u32;
        if self.e_bit {
            flags |= AS_EXT_BIT_E;
        }
        if self.forwarding_addr.is_some() {
            flags |= AS_EXT_BIT_F;
        }
        if self.route_tag.is_some() {
            flags |= AS_EXT_BIT_T;
        }
        flags |= self.metric & AS_EXT_METRIC_MASK;
        out.extend_from_slice(&flags.to_be_bytes());
        self.prefix.encode(out);
        if let Some(fa) = &self.forwarding_addr {
            out.extend_from_slice(fa);
        }
        if let Some(tag) = &self.route_tag {
            out.extend_from_slice(&tag.to_be_bytes());
        }
        if self.prefix.metric != 0 {
            out.extend_from_slice(&self.referenced_ls_id.unwrap_or(0).to_be_bytes());
        }
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < 4 {
            return None;
        }
        let flags = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        let e_bit = flags & AS_EXT_BIT_E != 0;
        let metric = flags & AS_EXT_METRIC_MASK;
        let (prefix, used) = V3Prefix::decode(b, 4)?;
        let mut off = 4 + used;
        let forwarding_addr = if flags & AS_EXT_BIT_F != 0 {
            if off + 16 > b.len() {
                return None;
            }
            let mut addr = [0u8; 16];
            addr.copy_from_slice(&b[off..off + 16]);
            off += 16;
            Some(addr)
        } else {
            None
        };
        let route_tag = if flags & AS_EXT_BIT_T != 0 {
            if off + 4 > b.len() {
                return None;
            }
            let tag = u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
            off += 4;
            Some(tag)
        } else {
            None
        };
        // The Referenced Link State ID is present if and only if the
        // Referenced LS Type (the prefix's trailing word) is non-zero
        // (section A.4.7); the referenced-LSA mechanism is reserved and the
        // type should be 0, so a nonzero value is tolerated (decoded,
        // ignored by the calculation - section 4.4.3.6) but never dropped.
        let referenced_ls_id = if prefix.metric != 0 {
            if off + 4 > b.len() {
                return None;
            }
            let id = u32::from_be_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]]);
            Some(id)
        } else {
            None
        };
        Some(Self {
            e_bit,
            metric,
            prefix,
            forwarding_addr,
            route_tag,
            referenced_ls_id,
        })
    }
}

pub(crate) fn v3_lsa(
    ls_type: u16,
    link_state_id: u32,
    adv_router: u32,
    seq: u32,
    body: Vec<u8>,
) -> Lsa {
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            // v3 LSA headers carry no options byte (RFC 5340 section A.4.2).
            options: 0,
            ls_type,
            link_state_id,
            advertising_router: adv_router,
            ls_sequence_number: seq,
            ls_checksum: 0,
            length: 0,
        },
        body,
    };
    lsa.finalize();
    lsa
}

/// Originate the router's own Router-LSA for an area (RFC 5340 section
/// 4.4.3.2).
///
/// `bits` carries the [`ROUTER_BIT_*`] flags (a regular IPv6 router sets
/// V6, plus B/E as applicable); `options` is the 24-bit word the body
/// advertises (usually [`crate::packet::OSPF_V3_OPTIONS_DEFAULT`]).
/// `links` are the section A.4.3 link descriptions built from the router's
/// adjacencies. The Link State ID is 0 (one Router-LSA per area).
/// `prev_seq` carries the current instance's sequence for
/// re-origination; the returned LSA is finalized. `None` = sequence
/// space exhausted (section 12.1.2).
///
/// For routers with enough adjacencies that the resulting LSA would
/// exceed the IPv6 MTU, originate additional fragments via
/// [`originate_v3_router_lsa_fragment`] with monotonically increasing
/// `ls_id` values (1, 2, ...). RFC 5340 section 4.4.2 lets a router originate
/// multiple Router-LSAs per area, disambiguated by the Link State ID;
/// the receiver merges them into one virtual vertex (see
/// `V3Topology::from_lsdb`).
pub fn originate_v3_router_lsa(
    router_id: u32,
    bits: u8,
    options: u32,
    links: &[V3RouterLink],
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    originate_v3_router_lsa_fragment(router_id, 0, bits, options, links, prev_seq)
}

/// Originate one fragment of the router's own Router-LSA for an area
/// (RFC 5340 section 4.4.2 / section 4.4.3.2).
///
/// `ls_id` is the fragment number (0 for the first fragment, 1 for the
/// second, ...). A router with fewer than approximately 30 interfaces
/// originates a single fragment with `ls_id = 0` via
/// [`originate_v3_router_lsa`]; routers with more adjacencies split the
/// link list across multiple fragments so each fits inside the IPv6 MTU
/// (RFC 5340 section A.4.3 - no Router-LSA may exceed the area's MTU; IPv6
/// forbids fragmentation on the wire, section A.1). The `bits` and `options`
/// fields MUST be identical across all fragments the router originates
/// for the same area (RFC 5340 section 4.4.2 - a receiver merges the fragments
/// into one virtual vertex, taking the first fragment's bits/options).
/// `prev_seq` carries the current instance's sequence for
/// re-origination; the returned LSA is finalized. `None` = sequence
/// space exhausted (section 12.1.2).
pub fn originate_v3_router_lsa_fragment(
    router_id: u32,
    ls_id: u32,
    bits: u8,
    options: u32,
    links: &[V3RouterLink],
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let mut body = Vec::with_capacity(4 + links.len() * 16);
    V3RouterLsaBody {
        bits,
        options,
        links: links.to_vec(),
    }
    .encode(&mut body);
    Some(v3_lsa(LS_TYPE_ROUTER, ls_id, router_id, seq, body))
}

/// Originate a Network-LSA for a transit segment where this router is
/// the DR (RFC 5340 section 4.4.3.2). `dr_interface_id` is our Interface ID on
/// the segment - the Link State ID (section A.4.4); `attached_routers` lists
/// every fully adjacent router *including ourselves*. `None` = sequence
/// space exhausted.
pub fn originate_v3_network_lsa(
    dr_router_id: u32,
    dr_interface_id: u32,
    options: u32,
    attached_routers: &[u32],
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let mut body = Vec::with_capacity(4 + attached_routers.len() * 4);
    V3NetworkLsaBody {
        options,
        routers: attached_routers.to_vec(),
    }
    .encode(&mut body);
    Some(v3_lsa(
        LS_TYPE_NETWORK,
        dr_interface_id,
        dr_router_id,
        seq,
        body,
    ))
}

/// Originate a Link-LSA for one interface (RFC 5340 section 4.4.3.4 - "a
/// router MUST originate a separate Link-LSA for each attached link").
/// `interface_id` is the Link State ID; `link_local` is our link-local
/// address on the link (the address neighbors resolve their next hops
/// to) and `prefixes` are the addresses configured on the interface.
/// `None` = sequence space exhausted.
pub fn originate_v3_link_lsa(
    router_id: u32,
    interface_id: u32,
    priority: u8,
    options: u32,
    link_local: [u8; 16],
    prefixes: Vec<V3Prefix>,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let mut body = Vec::with_capacity(24 + prefixes.len() * 8);
    V3LinkLsaBody {
        priority,
        options,
        link_local,
        prefixes,
    }
    .encode(&mut body);
    Some(v3_lsa(LS_TYPE_LINK, interface_id, router_id, seq, body))
}

/// Originate an Intra-Area-Prefix-LSA attaching `prefixes` to the
/// referenced Router- or Network-LSA (RFC 5340 section 4.4.3.5). `ls_id` is
/// this LSA's own Link State ID - a router may originate several
/// Intra-Area-Prefix-LSAs per area, disambiguated by the Link State ID
/// (section 4.4.3.5 recommends numbering them 1, 2, ...). `None` = sequence
/// space exhausted.
pub fn originate_v3_intra_area_prefix_lsa(
    router_id: u32,
    ls_id: u32,
    ref_type: u16,
    ref_ls_id: u32,
    ref_adv_router: u32,
    prefixes: Vec<V3Prefix>,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let mut body = Vec::with_capacity(12 + prefixes.len() * 8);
    V3IntraAreaPrefixBody {
        ref_type,
        ref_ls_id,
        ref_adv_router,
        prefixes,
    }
    .encode(&mut body);
    Some(v3_lsa(LS_TYPE_INTRA_PREFIX, ls_id, router_id, seq, body))
}

/// Originate an OSPFv3 inter-area-router-LSA (type 0x2004) for an AS
/// boundary router (RFC 5340 section A.4.6). The ABR re-advertises the
/// location of an ASBR reachable in another area, exactly like the v2
/// type-4 summary-ASBR-LSA; `options` mirrors the destination router's
/// own Router-LSA options (section 4.4.3.5).
///
/// `ls_id` is the 32-bit link-state ID the ABR assigns to this LSA -
/// unlike v2 it carries no addressing semantics (section 4.4.3.5); the
/// destination's Router ID travels in the body. Reference
/// implementations pin it to the destination router ID, which is also
/// this crate's convention. `None` = sequence space exhausted.
pub fn originate_v3_inter_area_router_lsa(
    router_id: u32,
    ls_id: u32,
    options: u32,
    dest_router_id: u32,
    metric: u32,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let mut body = Vec::with_capacity(12);
    V3InterAreaRouterBody {
        options,
        metric: metric.min(0x00ff_fffe),
        dest_router_id,
    }
    .encode(&mut body);
    Some(v3_lsa(LS_TYPE_INTER_ROUTER, ls_id, router_id, seq, body))
}

/// One externally redistributed destination on the OSPFv3 plane
/// (RFC 5340 section 4.4.3.6) - the v3 counterpart of the v2
/// [`crate::external::ExternalDestination`].
///
/// The metric is capped just below LSInfinity (`0x00ff_ffff`). The
/// forwarding address, when present, MUST be a global IPv6 address -
/// unspecified and link-local values are illegal (section A.4.7); `None`
/// forwards traffic to the ASBR itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3ExternalDestination {
    /// The external IPv6 prefix.
    pub prefix: Prefix,
    pub metric: u32,
    /// `true` = type 2 metric (E bit set).
    pub type2: bool,
    /// The global IPv6 forwarding address (F bit); `None` = the ASBR.
    pub forwarding_addr: Option<[u8; 16]>,
    /// The external route tag (T bit); `None` omits the field.
    pub route_tag: Option<u32>,
}

impl V3ExternalDestination {
    pub fn new(prefix: Prefix, metric: u32, type2: bool) -> Self {
        Self {
            prefix,
            metric: metric.min(0x00ff_fffe),
            type2,
            forwarding_addr: None,
            route_tag: None,
        }
    }
}

/// Originate an OSPFv3 AS-external-LSA (type 0x4005) for `dest`
/// (RFC 5340 section A.4.7). `ls_id` is the 32-bit link-state ID the ASBR
/// assigns to this LSA - it carries no addressing semantics (section 4.4.3.6)
/// and must be stable across re-origination for one prefix. The
/// prefix's Referenced LS Type word stays 0 (the referenced-LSA
/// mechanism is reserved, section 4.4.3.6). Returns `None` for non-IPv6
/// destinations or when the sequence space is exhausted.
pub fn originate_v3_as_external_lsa(
    router_id: u32,
    ls_id: u32,
    dest: &V3ExternalDestination,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let IpAddr::V6(octets) = dest.prefix.network() else {
        return None; // the v3 external plane advertises IPv6 prefixes
    };
    let seq = next_sequence(prev_seq)?;
    let body = {
        let mut b = Vec::with_capacity(4 + 8 + 24);
        V3AsExternalBody {
            e_bit: dest.type2,
            metric: dest.metric,
            prefix: V3Prefix {
                prefix_len: dest.prefix.prefix_len,
                options: 0,
                metric: 0, // Referenced LS Type - reserved, stays 0
                addr: octets,
            },
            forwarding_addr: dest.forwarding_addr,
            route_tag: dest.route_tag,
            referenced_ls_id: None,
        }
        .encode(&mut b);
        b
    };
    Some(v3_lsa(LS_TYPE_AS_EXTERNAL, ls_id, router_id, seq, body))
}

/// Originate an OSPFv3 NSSA-LSA (RFC 5340 section 4.4.3.6 / RFC 3101 section
/// 2.4, LS type 0x2007) for `dest`. The body is byte-identical to the v3
/// AS-External-LSA body ([`V3AsExternalBody`]) - only the LSA type differs
/// (area-scope vs AS-scope) and the P-bit's location: v3 LSA headers carry no
/// options byte (RFC 5340 section A.4.2), so the NSSA propagate (P) bit rides
/// in the prefix-options byte (the [`PREFIX_OPT_P`] bit, RFC 5340 section
/// A.4.1.1).
///
/// `p_bit = true` requests the area's border routers to translate this
/// LSA into a type-5 (RFC 3101 section 2.4); a P-bit-set type-7 must carry a
/// non-zero forwarding address (section 2.3), so `None` returns when `p_bit`
/// is set but `dest.forwarding_addr` is `None`. Returns `None` for
/// non-IPv6 destinations or when the sequence space is exhausted.
///
/// Mirrors [`originate_v3_as_external_lsa`] for the type-7 path; see
/// [`crate::nssa::nssa_routes_v3`] for the receiving side.
pub fn originate_v3_nssa_lsa(
    router_id: u32,
    ls_id: u32,
    dest: &V3ExternalDestination,
    p_bit: bool,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let IpAddr::V6(octets) = dest.prefix.network() else {
        return None; // the v3 external plane advertises IPv6 prefixes
    };
    // section 2.3: a P-bit-set type-7 must carry a non-zero forwarding
    // address - otherwise the LSA is not originated at all.
    if p_bit && dest.forwarding_addr.is_none() {
        return None;
    }
    let seq = next_sequence(prev_seq)?;
    let body = {
        let mut b = Vec::with_capacity(4 + 8 + 24);
        V3AsExternalBody {
            e_bit: dest.type2,
            metric: dest.metric,
            prefix: V3Prefix {
                prefix_len: dest.prefix.prefix_len,
                options: if p_bit { PREFIX_OPT_P } else { 0 },
                metric: 0, // Referenced LS Type - reserved, stays 0
                addr: octets,
            },
            forwarding_addr: dest.forwarding_addr,
            route_tag: dest.route_tag,
            referenced_ls_id: None,
        }
        .encode(&mut b);
        b
    };
    Some(v3_lsa(LS_TYPE_NSSA, ls_id, router_id, seq, body))
}

#[cfg(test)]
#[path = "v3_tests.rs"]
mod tests;

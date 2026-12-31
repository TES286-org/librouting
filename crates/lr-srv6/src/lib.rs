//! SRv6 data-plane primitives - Segment Routing over IPv6.
//!
//! This crate provides the wire-level primitives every SRv6-aware
//! protocol in librouting needs:
//!
//! - [`Sid`] - a 128-bit SRv6 Segment Identifier (RFC 8754 section 3, RFC
//!   8986 section 3.1). A SID is an IPv6 address split into LOC:FUNCT:ARGS;
//!   the [`locator`] module models the prefix part.
//! - [`Locator`] - an IPv6 prefix owned by a node, advertised by the
//!   IGP so packets destined for any SID under the locator route to
//!   that node (RFC 8986 section 3.1).
//! - [`Srh`] - the IPv6 Segment Routing Header codec (RFC 8754 section 2).
//!   Encodes/decodes the full wire format: Next Header, Hdr Ext Len,
//!   Routing Type 4, Segments Left, Last Entry, Flags, Tag, the
//!   segment list, and optional TLV bytes.
//! - [`Behavior`] - the RFC 8986 endpoint behavior registry (End,
//!   End.X, End.DX6, End.DT4, End.B6.Encaps.Red, etc.) with the
//!   exact 16-bit IANA wire values.
//!
//! The crate has no I/O, no clock and no platform dependency - it is
//! `no_std`-compatible and shares the `lr-core` conventions (mirrors
//! how `lr-mpls` sits next to the protocol crates).
//!
//! ## Control-plane surfaces
//!
//! The OSPFv3 SRv6 control plane builds on these primitives (RFC 9513):
//! `lr-ospf::lsa::srv6` carries the Locator LSA and End SID codecs,
//! `lr-ospf::srv6db` holds the per-node LSDB projection, and the locator
//! routes in `lr-ospf::spf::run_spf_v3` use the types here. End.X and
//! LAN End.X SIDs (RFC 9513 section 9 on the RFC 8362 Extended LSAs) are
//! originated from `[[ospf.srv6_locator]]` and mirrored into the kernel
//! `seg6`/`seg6local` routes by `lr-osroute`. BGP-LS carries the SRv6 SID
//! NLRI and its attributes (`lr-bgp::path::bgp_ls`); BGP SR Policy
//! (RFC 9256 / RFC 9430) is not implemented.
//!
//! ## Wire layout (RFC 8754 section 2)
//!
//! ```text
//!  0                   1                   2                   3
//!  0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! | Next Header   | Hdr Ext Len   | Routing Type  | Segments Left |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! | Last Entry    |    Flags      |           Tag                |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                                                               |
//! |    Segment List[0] (16 octets - the LAST segment, section 2)         |
//! |                                                               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! |                                                               |
//! |                              ...                              |
//! |                                                               |
//! +-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
//! ```

#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

#[cfg(not(feature = "std"))]
extern crate alloc;

pub mod behavior;
pub mod locator;
pub mod sid;
pub mod srh;

pub use behavior::Behavior;
pub use locator::{Locator, LocatorParseError};
pub use sid::{Sid, SidParseError};
pub use srh::{
    Srh, SrhError, FLAG_HMAC as SRH_FLAG_HMAC, FLAG_OAM as SRH_FLAG_OAM,
    MAX_SEGMENTS as SRH_MAX_SEGMENTS, ROUTING_TYPE_SRH as SRH_ROUTING_TYPE, SRH_FIXED_LEN,
    SRH_SEGMENT_LEN,
};

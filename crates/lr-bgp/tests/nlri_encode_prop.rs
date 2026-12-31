//! Property-based tests for the legacy IPv4 NLRI encoder's input
//! contract.
//!
//! `Prefix` exposes public fields and its constructors do not validate
//! the length, so a library caller can hand the encoder any
//! family/length combination. The audit round that produced this file
//! found the encoder trusted that input: a length above 32 sliced past
//! the fixed `[u8; 4]` address buffer (a panic in debug and release
//! alike), and an IPv6 prefix passed the `debug_assert!`-only family
//! check in release builds - writing the prefix-length octet and
//! dropping the address octets, a silently corrupted stream.
//!
//! The properties below pin the fixed contract over the whole input
//! space rather than at the three spot-checked points:
//!
//! - for *any* `Prefix` value, `encode_ipv4_nlri` returns `Ok` exactly
//!   when the prefix is IPv4 with a length of at most 32 (RFC 4271
//!   section 4.3), and `Err(InvalidValue)` otherwise - never a panic, never a
//!   partial stream;
//! - for the encodable inputs, the decoder reads the bytes back to the
//!   prefix's wire form (the leading `ceil(len / 8)` address octets,
//!   the trailing octets zeroed) - the framing section 4.3 defines;
//! - for *any* `Prefix` placed in an UPDATE's NLRI or withdrawn
//!   section, `BgpCodec::encode_vec` never panics: malformed prefixes
//!   surface as `EncodeError::InvalidValue`.

#![cfg(test)]

use lr_bgp::codec::BgpCodec;
use lr_bgp::message::update::{Nlri, Update};
use lr_bgp::message::BgpMessage;
use lr_bgp::nlri::{decode_ipv4_nlri, encode_ipv4_nlri};
use lr_core::addr::Prefix;
use lr_core::error::EncodeError;
use proptest::prelude::*;

/// Any prefix a caller could construct: either family, any `u8` length -
/// including the impossible-for-the-family lengths the encoder must
/// reject.
fn any_prefix() -> impl Strategy<Value = Prefix> {
    prop_oneof![
        (any::<[u8; 4]>(), any::<u8>()).prop_map(|(addr, pl)| Prefix::new_v4(addr, pl)),
        (any::<[u8; 16]>(), any::<u8>()).prop_map(|(addr, pl)| Prefix::new_v6(addr, pl)),
    ]
}

/// The wire form of a prefix: the leading `ceil(len / 8)` address
/// octets with the bits past the prefix length cleared, the trailing
/// octets zeroed - the canonical form `decode_ipv4_nlri` reconstructs
/// from RFC 4271 section 4.3's minimal bytes ("the value of the trailing
/// bits is irrelevant"), so a padded spelling and the canonical one
/// decode equal.
fn wire_form(p: &Prefix) -> Prefix {
    let n = (p.prefix_len as usize).div_ceil(8);
    let rem = p.prefix_len % 8;
    let mask_last = |octets: &mut [u8]| {
        if rem != 0 {
            if let Some(last) = octets.get_mut(..n).and_then(|s| s.last_mut()) {
                *last &= 0xffu8 << (8 - rem);
            }
        }
    };
    match p.addr {
        lr_core::addr::IpAddr::V4(b) => {
            let mut a = [0u8; 4];
            a[..n.min(4)].copy_from_slice(&b[..n.min(4)]);
            mask_last(&mut a);
            Prefix::new_v4(a, p.prefix_len)
        }
        lr_core::addr::IpAddr::V6(b) => {
            let mut a = [0u8; 16];
            a[..n.min(16)].copy_from_slice(&b[..n.min(16)]);
            mask_last(&mut a);
            Prefix::new_v6(a, p.prefix_len)
        }
    }
}

proptest! {
    /// `encode_ipv4_nlri` accepts exactly the RFC 4271 section
    /// 4.3-representable prefixes and fails the whole set otherwise - no
    /// panics, no partial output.
    #[test]
    fn encode_accepts_exactly_the_representable_prefixes(p in any_prefix()) {
        let encodable = p.is_ipv4() && p.prefix_len <= 32;
        let res = encode_ipv4_nlri(&[p]);
        if encodable {
            let bytes = res.expect("an IPv4 prefix of at most 32 bits encodes");
            let decoded = decode_ipv4_nlri(&bytes)
                .expect("valid encoding must decode");
            let decoded = decoded
                .first()
                .copied()
                .expect("one prefix in, one prefix out");
            prop_assert_eq!(decoded, wire_form(&p));
        } else if p.is_ipv4() {
            prop_assert_eq!(
                res,
                Err(EncodeError::InvalidValue(
                    "ipv4 NLRI prefix length above 32"
                ))
            );
        } else {
            prop_assert_eq!(
                res,
                Err(EncodeError::InvalidValue(
                    "ipv4 NLRI must contain IPv4 prefixes"
                ))
            );
        }
    }

    /// The UPDATE encoder never panics on a malformed NLRI or withdrawn
    /// entry: the failure surfaces as `EncodeError::InvalidValue` (a
    /// panic here is a daemon crash on the data path).
    #[test]
    fn update_encode_never_panics_on_any_prefix(
        p in any_prefix(),
        withdrawn in any::<bool>(),
    ) {
        let mut u = Update::new();
        if withdrawn {
            u.withdrawn.push(Nlri::new(0, p));
        } else {
            u.nlri.push(Nlri::new(0, p));
        }
        let codec = BgpCodec::new();
        let res = codec.encode_vec(&BgpMessage::Update(u));
        let encodable = p.is_ipv4() && p.prefix_len <= 32;
        if !encodable {
            prop_assert!(matches!(
                res,
                Err(EncodeError::InvalidValue(_))
            ));
        }
        // The encodable case's wire form is covered by the codec
        // round-trip tests in `codec_tests.rs`.
    }
}

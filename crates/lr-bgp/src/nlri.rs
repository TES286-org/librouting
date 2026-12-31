//! BGP NLRI helpers. Most NLRI work lives in `path::mp_nlri` for MP-BGP; this
//! module has the legacy IPv4 NLRI codec used outside of MP_REACH_NLRI.

use lr_core::addr::Prefix;
use lr_core::error::EncodeError;

/// Encode a slice of IPv4 NLRI prefixes per RFC 4271 section 4.3
/// (variable-length prefix-length + minimal address bytes).
///
/// A prefix that is not IPv4, or whose prefix length exceeds 32, has no
/// legacy-section representation (RFC 4271 section 4.3 reserves the top-level
/// NLRI for IPv4 and bounds its length at 32): the call fails with
/// [`EncodeError::InvalidValue`] for the whole set, mirroring
/// [`decode_ipv4_nlri`], which rejects the whole set for the same inputs. The
/// encoder must never panic on a malformed [`Prefix`] - its fields are public
/// and [`Prefix::new_v4`] does not validate - and must never emit a corrupted
/// stream: the previous shape only held that contract under `debug_assert`, so
/// a release build wrote the prefix-length octet and dropped the address octets
/// of an IPv6 prefix.
pub fn encode_ipv4_nlri(prefixes: &[Prefix]) -> Result<Vec<u8>, EncodeError> {
    let mut out = Vec::new();
    for p in prefixes {
        let lr_core::addr::IpAddr::V4(b) = &p.addr else {
            return Err(EncodeError::InvalidValue(
                "ipv4 NLRI must contain IPv4 prefixes",
            ));
        };
        if p.prefix_len > 32 {
            return Err(EncodeError::InvalidValue(
                "ipv4 NLRI prefix length above 32",
            ));
        }
        out.push(p.prefix_len);
        let n = (p.prefix_len as usize).div_ceil(8);
        // Zero the host bits past the prefix length - RFC 4271 section 4.3
        // makes the trailing bits irrelevant, and the receiver clears
        // them, so the wire stays canonical even when a caller-built
        // `Prefix` carries host bits. Same contract the MP encoder
        // holds (`path::mp_nlri::MpReach::encode_ex`).
        let mut octets = *b;
        if let Some(last) = octets.get_mut(..n).and_then(|s| s.last_mut()) {
            let rem = p.prefix_len % 8;
            if rem != 0 {
                *last &= 0xffu8 << (8 - rem);
            }
        }
        out.extend_from_slice(&octets[..n]);
    }
    Ok(out)
}

/// Decode a slice of IPv4 NLRI prefixes.
///
/// A prefix length above 32 bits is invalid for IPv4 (RFC 4271 section 4.3) and
/// makes the caller reject the whole set - it must never panic. The
/// trailing bits of the last octet are irrelevant (RFC 4271 section 4.3), so
/// they are cleared: two encoders emitting the same prefix with
/// different padding decode to equal [`Prefix`] values and cannot
/// occupy two RIB keys.
pub fn decode_ipv4_nlri(bytes: &[u8]) -> Option<Vec<Prefix>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let pl = bytes[i];
        i += 1;
        if pl > 32 {
            return None;
        }
        let n = (pl as usize).div_ceil(8);
        if i + n > bytes.len() {
            return None;
        }
        let mut a = [0u8; 4];
        a[..n].copy_from_slice(&bytes[i..i + n]);
        i += n;
        out.push(Prefix::new_v4(a, pl).normalized());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4271 section 4.3: a prefix-length above 32 has no IPv4
    /// representation. The fixed `[u8; 4]` address buffer cannot satisfy
    /// `n = ceil(prefix_len / 8)` - the previous encoder sliced into it and
    /// panicked (verified on the pre-fix code, debug and release alike).
    #[test]
    fn encode_rejects_prefix_length_above_32() {
        let res = encode_ipv4_nlri(&[Prefix::new_v4([10, 0, 0, 0], 33)]);
        let err = res.expect_err("a 33-bit IPv4 prefix must fail encoding");
        assert_eq!(
            err,
            EncodeError::InvalidValue("ipv4 NLRI prefix length above 32")
        );

        // The boundary itself stays encodable.
        let ok = encode_ipv4_nlri(&[Prefix::new_v4([10, 0, 0, 0], 32)])
            .expect("a 32-bit prefix encodes");
        assert_eq!(ok, vec![32, 10, 0, 0, 0]);
    }

    /// An IPv6 prefix in the legacy section fails the whole call. The
    /// previous shape wrote the prefix-length octet and then silently
    /// dropped the address octets in release builds (the `debug_assert!`
    /// was the only guard), emitting a corrupted stream; under `--release`
    /// the repro emitted exactly `[24]`.
    #[test]
    fn encode_rejects_ipv6_prefix_without_corrupting_the_stream() {
        let v6 = Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            24,
        );
        let res = encode_ipv4_nlri(&[v6]);
        let err = res.expect_err("an IPv6 prefix must fail encoding");
        assert_eq!(
            err,
            EncodeError::InvalidValue("ipv4 NLRI must contain IPv4 prefixes")
        );
    }

    /// A valid set round-trips through the decoder, including the /0 and
    /// non-byte-aligned lengths (the minimal-address-octet framing of
    /// RFC 4271 section 4.3). Every fixture is the canonical spelling of its
    /// network - the /9 example below is 10.0.0.0/9, not 10.1.0.0/9,
    /// whose second octet carries host bits the wire does not preserve
    /// (RFC 4271 section 4.3's irrelevant trailing bits).
    #[test]
    fn encode_decode_round_trip() {
        let prefixes = vec![
            Prefix::new_v4([0, 0, 0, 0], 0),
            Prefix::new_v4([10, 0, 0, 0], 9),
            Prefix::new_v4([203, 0, 113, 0], 24),
            Prefix::new_v4([198, 51, 100, 255], 32),
        ];
        let bytes = encode_ipv4_nlri(&prefixes).expect("valid prefixes must encode");
        let decoded = decode_ipv4_nlri(&bytes).expect("valid bytes must decode");
        assert_eq!(decoded, prefixes);
    }

    /// The empty set encodes to the empty stream.
    #[test]
    fn encode_handles_empty_input() {
        let bytes = encode_ipv4_nlri(&[]).expect("empty input must encode");
        assert!(bytes.is_empty());
    }

    /// One malformed prefix fails the whole set - the same
    /// reject-the-whole-set rule the decoder applies (RFC 4271 section 4.3's
    /// "erroneous" framing).
    #[test]
    fn encode_fails_the_whole_set_on_one_bad_prefix() {
        let set = vec![
            Prefix::new_v4([203, 0, 113, 0], 24),
            Prefix::new_v4([198, 51, 100, 0], 40),
        ];
        let res = encode_ipv4_nlri(&set);
        assert!(res.is_err(), "the whole set must fail, not just the entry");
    }

    /// RFC 4271 section 4.3: "the value of the trailing bits is irrelevant".
    /// A non-canonical spelling (`10.0.1.1/23`, host bits set) and the
    /// canonical one decode to the same `Prefix`, so they share one
    /// RIB key instead of occupying two - the encode side carries the
    /// same contract, keeping the wire canonical.
    #[test]
    fn trailing_bits_are_irrelevant() {
        // /23 carries ceil(23/8) = 3 octets; the third octet's low bit
        // is padding. The padded spelling writes 1 in the third octet
        // where the canonical spelling writes 0 - both are the network
        // 10.0.0.0/23 and decode equal.
        let non_canonical = decode_ipv4_nlri(&[23, 10, 0, 1]).expect("padded NLRI decodes");
        let canonical = decode_ipv4_nlri(&[23, 10, 0, 0]).expect("canonical NLRI decodes");
        assert_eq!(non_canonical, canonical);
        assert_eq!(non_canonical, vec![Prefix::new_v4([10, 0, 0, 0], 23)]);

        // Encoding a caller-built prefix with host bits set emits the
        // canonical wire form.
        let out = encode_ipv4_nlri(&[Prefix::new_v4([10, 0, 1, 255], 23)]).expect("encodes");
        assert_eq!(out, vec![23, 10, 0, 0]);
    }
}

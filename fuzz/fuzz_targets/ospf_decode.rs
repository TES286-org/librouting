//! Fuzz target: `OspfCodec::decode_slice` for both OSPF versions.
//!
//! OSPF rides multicast and, on broadcast segments, accepts packets
//! from any router on the segment; RFC 2328 section 5 defines the
//! packet handling, and OSPFv3 adds no authentication of its own
//! below the IP layer. The codec receives arbitrary bytes from a
//! possibly-hostile neighbour and must either return
//! `Ok(Some(packet))`, `Ok(None)` for an incomplete frame, or
//! `Err(ParseError)` - the contract is that **the codec must never
//! panic on arbitrary input**, a panic here being a remote
//! denial-of-service vulnerability.
//!
//! The input's first byte selects the version: `0` feeds v2, anything
//! else v3. The rest feeds the codec's streaming decode.
//!
//! Run locally:
//!
//! ```bash
//! cargo +nightly fuzz run ospf_decode -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use lr_ospf::codec::OspfCodec;

fuzz_target!(|data: &[u8]| {
    let (version, rest) = match data.split_first() {
        Some((b, rest)) => (*b, rest),
        None => return,
    };
    let mut codec = if version == 0 {
        OspfCodec::v2()
    } else {
        OspfCodec::v3()
    };
    // Result is intentionally discarded - the contract is that the
    // codec returns *some* Result, never panics.
    let _ = codec.decode_slice(rest);
});

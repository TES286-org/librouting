//! Fuzz target: `LdpCodec::decode` (RFC 5036 section 3.1 / section 3.2).
//!
//! LDP sessions ride TCP port 646 - a listening speaker accepts a
//! connection from any source that can reach the port (and an
//! attacker needs no authentication when no MD5 key is configured,
//! section 2.9.2). The PDU decoder walks version, length, LDP-ID,
//! message headers and every message's TLV tree; the contract is
//! that **the codec must never panic on arbitrary input**.
//!
//! Run locally:
//!
//! ```bash
//! cargo +nightly fuzz run ldp_decode -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use lr_core::codec::Decoder;
use lr_ldp::LdpCodec;

fuzz_target!(|data: &[u8]| {
    let mut codec = LdpCodec;
    let mut r = lr_core::buf::ReadBuf::new(data);
    // Result is intentionally discarded - the contract is that the
    // codec returns *some* Result, never panics. The whole chunk is
    // consumed into the decoder's buffer; one call decodes one PDU,
    // which is the shape the session's read loop uses.
    let _ = codec.decode(&mut r);
});

//! Fuzz target: `BabelCodec::decode_slice` and `decode_datagram`
//! (RFC 8966 section 4).
//!
//! Babel rides UDP - any host that can reach the port can feed the
//! decoder arbitrary bytes. The codec must either return
//! `Ok(Some(frame))`, `Ok(None)` (incomplete) or `Err(ParseError)`;
//! the contract is that **the codec must never panic on arbitrary
//! input**.
//!
//! The input's first byte selects the entry point (`0` -> the
//! streaming `decode_slice`, anything else -> the whole-datagram
//! `decode_datagram`); the rest is the packet.
//!
//! Run locally:
//!
//! ```bash
//! cargo +nightly fuzz run babel_decode -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use lr_babel::BabelCodec;

fuzz_target!(|data: &[u8]| {
    let (which, rest) = match data.split_first() {
        Some((b, rest)) => (*b, rest),
        None => return,
    };
    let mut codec = BabelCodec::new();
    // Results are intentionally discarded - the contract is that the
    // codec returns *some* Result, never panics.
    if which == 0 {
        let _ = codec.decode_slice(rest);
    } else {
        let _ = codec.decode_datagram(rest);
    }
});

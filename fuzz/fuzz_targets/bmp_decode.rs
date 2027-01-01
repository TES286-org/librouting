//! Fuzz target: `BmpCodec::decode_slice` / `next_message`
//! (RFC 7854 section 4).
//!
//! A BMP collector accepts TCP sessions from routers - the monitored
//! devices themselves in the intended deployment, but any host that
//! can reach the listening port in practice. The decoder walks the
//! common header, per-peer headers and the type-specific bodies; the
//! contract is that **the codec must never panic on arbitrary
//! input**, including the unknown-message-type skip path
//! (section 4.1) and the frame-error resynchronization.
//!
//! Run locally:
//!
//! ```bash
//! cargo +nightly fuzz run bmp_decode -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use lr_bmp::BmpCodec;

fuzz_target!(|data: &[u8]| {
    let mut codec = BmpCodec::new();
    // Results are intentionally discarded - the contract is that the
    // codec returns *some* Result, never panics. Drain every complete
    // frame the chunk carries, the shape the collector's read loop
    // uses (one read can carry several messages).
    if let Ok(Some(_)) = codec.decode_slice(data) {
        while let Ok(Some(_)) = codec.next_message() {}
    }
});

//! Fuzz target: `MrtReader::decode_slice` (RFC 6396).
//!
//! MRT dumps are read from files a user points the tool at (`mrt
//! <path>`, `--mrt-feed`, the nightly bench's full-table replay) -
//! untrusted input in the threat model's terms, and the RIB dump
//! records walk deep attribute and peer-index structures. The
//! contract is that **the reader must never panic on arbitrary
//! input**.
//!
//! Run locally:
//!
//! ```bash
//! cargo +nightly fuzz run mrt_decode -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use lr_mrt::MrtReader;

fuzz_target!(|data: &[u8]| {
    let mut reader = MrtReader::new();
    // Results are intentionally discarded - the contract is that the
    // reader returns *some* Result, never panics. Drain every
    // complete record the chunk carries, the shape the file reader
    // uses.
    if let Ok(Some(_)) = reader.decode_slice(data) {
        while let Ok(Some(_)) = reader.decode_slice(&[]) {}
    }
});

//! Fuzz target: the OSPF LSA body decoders (RFC 2328 appendix A /
//! RFC 5340 section A.4, plus the RFC 8665 SR, RFC 9513 SRv6,
//! RFC 8362 Extended-LSA and RFC 5187 Grace bodies).
//!
//! LSA bodies are the deepest attacker-controlled parse in OSPF: an
//! LS-Update packet carries them verbatim, and the SPF computation
//! walks the decoded structures. The packet-level codec
//! (`ospf_decode`) frames the LSAs; this target drives the body
//! decoders directly so the corpus reaches every LSA type without
//! needing a well-formed packet envelope around each mutation.
//!
//! The input's first byte selects the decoder (modulo the dispatch
//! count); the rest is the body.
//!
//! Run locally:
//!
//! ```bash
//! cargo +nightly fuzz run ospf_lsa_decode -- -max_total_time=60
//! ```

#![no_main]

use libfuzzer_sys::fuzz_target;
use lr_ospf::lsa;

fuzz_target!(|data: &[u8]| {
    let (which, body) = match data.split_first() {
        Some((b, rest)) => (*b as usize, rest),
        None => return,
    };
    // Every arm is a public `&[u8] -> Option<_>` LSA body decoder;
    // the results are discarded - the contract is no panic.
    match which % 17 {
        0 => {
            let _ = lsa::decode_summary_lsa_body(body);
        }
        1 => {
            let _ = lsa::decode_as_external_body(body);
        }
        2 => {
            let _ = lsa::decode_v3_inter_area_prefix_body(body);
        }
        3 => {
            let _ = lsa::decode_v3_prefix_link_local_body(body);
        }
        4 => {
            let _ = lsa::V3RouterLsaBody::decode(body);
        }
        5 => {
            let _ = lsa::V3NetworkLsaBody::decode(body);
        }
        6 => {
            let _ = lsa::V3LinkLsaBody::decode(body);
        }
        7 => {
            let _ = lsa::V3IntraAreaPrefixBody::decode(body);
        }
        8 => {
            let _ = lsa::decode_ext_prefix_lsa_body(body);
        }
        9 => {
            let _ = lsa::decode_ext_link_lsa_body(body);
        }
        10 => {
            let _ = lsa::decode_ri_sr_lsa_body(body);
        }
        11 => {
            let _ = lsa::decode_v3_ri_tlvs(body);
        }
        12 => {
            let _ = lsa::decode_v3_srv6_ri(body);
        }
        13 => {
            let _ = lsa::ERouterLsaBody::decode(body);
        }
        14 => {
            let _ = lsa::EInterAreaPrefixLsaBody::decode(body);
        }
        15 => {
            let _ = lsa::EAsExternalLsaBody::decode(body);
        }
        _ => {
            let _ = lsa::GraceLsaBody::decode(body);
        }
    }
});

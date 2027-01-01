# cargo-fuzz targets

`fuzz/` is a standalone Cargo workspace (it is not a member of the
librouting workspace) holding the sanitizer-driven fuzz targets. They
complement the property tests in `crates/lr-policy/tests/proptest.rs`: those
run inside `cargo test` and assert structural invariants, while these run
under `cargo +nightly fuzz` with AddressSanitizer and LibFuzzer's
coverage-guided input generation and assert one contract - the codec or
parser under test must not panic or exhibit undefined behaviour on arbitrary
input.

Read this page to run a target or to add one.

The targets are:

- `bgp_decode` (`BgpCodec::decode_slice`) - BGP message framing +
  OPEN/UPDATE/KEEPALIVE/NOTIFICATION codec.
- `bgp_ls_decode` (RFC 7752 / RFC 9514 BGP-LS NLRI codec) -
  Node/Link/Prefix/SRv6 SID NLRI parsing under arbitrary wire input.
- `bgp_ls_attr_decode` (BGP-LS Attribute TLV codec, RFC 7752 section 3.3 + RFC
  9514 sections 7-8) - Node/Link/Prefix Attribute TLVs, SRv6 Endpoint Behavior /
  BGP PeerNode SID / SID Structure TLVs.
- `filter_parser` (`lr_policy::filter::compile`) - the `.lr` filter
  DSL parser.
- `roa_validate` (`RoaTableBuilder::add` + `RoaTable::validate`) -
  RFC 6811 section 2 prefix-origin validation.
- `bfd_auth` (`BfdKeyedAuth::verify_inbound` + the BFD Control packet
  codec) - RFC 5880 keyed-MD5/SHA1 authentication.
- `ospf_decode` (`OspfCodec::decode_slice`, v2 and v3) - OSPF packet
  framing and the five packet bodies (RFC 2328 / RFC 5340).
- `ospf_lsa_decode` (the LSA body decoders) - the RFC 2328 / RFC 5340
  fixed-format bodies plus the RFC 8665 SR, RFC 9513 SRv6, RFC 8362
  Extended-LSA and RFC 5187 Grace bodies, driven directly so the
  corpus reaches every LSA type.
- `babel_decode` (`BabelCodec::decode_slice` / `decode_datagram`) -
  the RFC 8966 frame header and TLV walk.
- `ldp_decode` (`LdpCodec::decode`) - RFC 5036 PDU, message and TLV
  framing (the TCP 646 exposure).
- `bmp_decode` (`BmpCodec::decode_slice` / `next_message`) - the
  RFC 7854 collector-side header and body walk, including the
  unknown-message-type skip.
- `mrt_decode` (`MrtReader::decode_slice`) - RFC 6396 records: the
  peer index table, RIB entries and BGP4MP bodies.

## Layout

| Path | Contents |
| --- | --- |
| `fuzz/Cargo.toml` | The fuzz workspace; one `[[bin]]` per target |
| `fuzz/fuzz_targets/` | One file per target |
| `fuzz/seeds/` | Committed starting inputs, one directory per target |

`fuzz/corpus/`, `fuzz/artifacts/` and `fuzz/coverage/` are generated at run
time and ignored by the root `.gitignore`, so a fresh checkout starts from
`fuzz/seeds/` alone.

## Running locally

```bash
# Install the subcommand (one-time).
cargo +nightly install cargo-fuzz --locked

# Seed fuzz/corpus/<target>/ from the committed inputs (one-time per
# checkout): cargo-fuzz reads fuzz/corpus/<target>/ at run time.
for t in bgp_decode bgp_ls_decode bgp_ls_attr_decode filter_parser roa_validate \
         bfd_auth ospf_decode ospf_lsa_decode babel_decode ldp_decode bmp_decode mrt_decode; do
  mkdir -p "fuzz/corpus/$t"
  cp "fuzz/seeds/$t/"* "fuzz/corpus/$t/"
done

# One target.
cargo +nightly fuzz run bgp_decode -- -max_total_time=60
```

## CI

`.github/workflows/nightly.yml` runs each target for five minutes and
uploads `fuzz/artifacts/` as an artifact. The job is non-blocking: a crash
does not fail the build.

## Adding a target

1. Add `fuzz/fuzz_targets/<name>.rs` with the `#![no_main]` +
   `fuzz_target!(...)` boilerplate (`bgp_decode.rs` is the canonical shape).
2. Add the matching `[[bin]]` entry to `fuzz/Cargo.toml`.
3. Add a step to the fuzz job in `.github/workflows/nightly.yml`
   (and the target to the seed-corpus loop). The wiring guard
   [`tests/lint_ci_wiring.sh`](../tests/lint_ci_wiring.sh) fails the
   build while a target under `fuzz_targets/` has no nightly step,
   so a forgotten step cannot ship silently.

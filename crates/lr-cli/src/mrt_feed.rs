//! Feed a TABLE_DUMP_V2 RIB dump into a Loc-RIB.
//!
//! One loader shared by the two consumers of the real-data benchmark
//! (issue #101 "Benchmark Based on Real Data"):
//!
//! - `lr bench replay --mrt <file>` instantiates it in-process and
//!   measures the install/selection path.
//! - `lr-daemon --mrt-feed <file>` uses it to seed the source speaker
//!   that advertises the routes to BIRD / FRR in
//!   `tests/bench/real_data.sh`.
//!
//! A public RIB dump carries many candidate paths per prefix (one per
//! collector peer). The dump has no "best path" marker, so the loader
//! groups the entries by prefix and runs the same decision process the
//! router runs ([`BestPath::rank`]) before handing the ranked set to
//! [`LocRib::install_set`]. Installing the entries one by one through
//! [`LocRib::install`] is wrong for this input: the non-Add-Path
//! entries all carry `path_id = 0`, so every install would replace the
//! previous candidate and the last entry in the dump, not the best
//! path, would become the prefix's selected route.
//!
//! The dump is streamed: `MrtReader` decodes one record at a time from
//! fixed-size reads, so a multi-hundred-megabyte dump never has to be
//! held in memory as a `Vec<MrtRecord>`. `cap` bounds the number of
//! prefixes kept per address family (the read stops once every family
//! present in the dump has reached it — a capped dual-stack feed
//! still carries both stacks), and `max_paths` bounds the ranked set
//! stored per prefix (`0` keeps every candidate). The daemon feed
//! keeps the best path only — it advertises over a non-Add-Path
//! session — while the bench keeps the full ranked set to exercise
//! multi-path storage.

use lr_bgp::best_path::{BestPath, BestPathConfig};
use lr_core::addr::Prefix;
use lr_core::attr::Attributes;
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};
use lr_mrt::{decode_attributes, walk_attributes, MrtReader, MrtRecord};
use lr_rib::LocRib;

/// Candidate paths grouped by prefix, ranked best-first, plus the
/// number of dump entries read.
pub(crate) struct Feed {
    /// One `(key, ranked set)` per prefix, in key order.
    pub sets: Vec<(RouteKey, Vec<Route>)>,
    /// `(prefix, entry)` pairs read into the kept sets — a family past
    /// its cap contributes nothing, so this is the entry count the
    /// feed actually installed from, not the dump's whole size.
    pub dump_paths: usize,
}

/// Parse `path`, group its RIB entries by prefix, rank each prefix's
/// candidate set with the BGP decision process, and keep the first
/// `cap` prefixes **per address family** (`0` = no cap; a family that
/// carries fewer than `cap` prefixes keeps all of them, so a capped
/// dual-stack feed still carries both stacks). Each kept set is
/// truncated to `max_paths` after ranking (`0` = keep every
/// candidate).
///
/// The load streams prefix by prefix: TABLE_DUMP_V2 writes one record
/// per prefix in prefix order, so a prefix's candidates finish
/// arriving when the next prefix's record starts — the set is ranked,
/// truncated and released there. Only the one in-flight candidate set
/// and the ranked sets kept so far are resident, instead of the
/// whole dump's candidates held beside a second, ranked copy of
/// everything until the end; a fed daemon's load-time peak is the
/// kept sets plus one prefix, not the whole dump.
///
/// Every kept route's bag merges onto `rib`'s intern table — the
/// receive funnel the feed is: distinct attribute sets on a real
/// table number far below its routes, so the kept sets share one bag
/// per distinct set instead of one per path.
pub(crate) fn load(path: &str, cap: usize, max_paths: usize, rib: &LocRib) -> Result<Feed, String> {
    let mut have_peer_table = false;
    let mut sets: Vec<(RouteKey, Vec<Route>)> = Vec::new();
    let mut pending: Option<(RouteKey, Vec<Route>)> = None;
    let mut dump_paths = 0usize;
    let mut kept_v4: usize = 0;
    let mut kept_v6: usize = 0;
    let cfg = BestPathConfig::default();
    stream_records(path, |record| {
        match record {
            MrtRecord::PeerIndexTable(_) => {
                have_peer_table = true;
                true
            }
            MrtRecord::Rib(table) => {
                let family = if table.prefix.is_ipv4() {
                    NlriFamily::IPV4_UNICAST
                } else {
                    NlriFamily::IPV6_UNICAST
                };
                let key = RouteKey::new(table.prefix, family);
                // The cap counts per family. TABLE_DUMP_V2 writes one
                // record per prefix, and a public dump writes its IPv4
                // block before its IPv6 block — a whole-dump prefix
                // cap would therefore slice the IPv6 stack off
                // entirely, leaving every capped feed single-stack.
                // A family at its cap stops keeping prefixes but the
                // scan continues: the other family's records are
                // still ahead, and only the pair being at cap is
                // proof nothing more can be kept.
                if pending.as_ref().is_none_or(|(k, _)| *k != key) {
                    if let Some((done, candidates)) = pending.take() {
                        finalize(&mut sets, rib, done, candidates, max_paths, &cfg);
                    }
                    let kept_for_family = if family == NlriFamily::IPV4_UNICAST {
                        &mut kept_v4
                    } else {
                        &mut kept_v6
                    };
                    if cap == 0 || *kept_for_family < cap {
                        *kept_for_family += 1;
                        pending = Some((key.clone(), Vec::new()));
                    }
                }
                let in_flight = pending.as_mut().filter(|(k, _)| *k == key);
                if let Some((_, candidates)) = in_flight {
                    for entry in &table.entries {
                        dump_paths += 1;
                        candidates.push(build_route(table.prefix, family, entry));
                    }
                }
                // Both families at cap: every later record of this
                // dump belongs to a family that is full, so the scan
                // can stop. A dump carrying one family only never
                // reaches this stop and pays the full scan instead —
                // the parse is a fraction of the install cost.
                cap == 0 || kept_v4 < cap || kept_v6 < cap
            }
            _ => true,
        }
    })?;
    if let Some((done, candidates)) = pending.take() {
        finalize(&mut sets, rib, done, candidates, max_paths, &cfg);
    }
    if !have_peer_table {
        return Err(format!(
            "{path}: no PEER_INDEX_TABLE — not a TABLE_DUMP_V2 RIB dump"
        ));
    }

    Ok(Feed { sets, dump_paths })
}

/// Rank one prefix's candidate set best-first, truncate it to
/// `max_paths` (`0` = keep every candidate), merge every kept bag onto
/// the RIB's canonical instances and append the set to the kept sets.
/// The candidates release here — the kept ranked entries share the
/// attribute bags of the paths they kept, so everything the
/// truncation dropped frees immediately.
fn finalize(
    sets: &mut Vec<(RouteKey, Vec<Route>)>,
    rib: &LocRib,
    key: RouteKey,
    candidates: Vec<Route>,
    max_paths: usize,
    cfg: &BestPathConfig,
) {
    let mut ranked: Vec<Route> = BestPath::rank(&candidates, cfg)
        .into_iter()
        .cloned()
        .collect();
    if max_paths != 0 {
        ranked.truncate(max_paths);
    }
    for route in &mut ranked {
        route.attributes = rib.intern_attributes(&route.attributes);
    }
    sets.push((key, ranked));
}

/// Decode every record in `path`, handing each one to `on_record`.
/// Stops early when the callback returns `false`. A partial record
/// at end of input fails the load.
fn stream_records(path: &str, mut on_record: impl FnMut(MrtRecord) -> bool) -> Result<(), String> {
    use std::io::Read;

    let mut file = std::fs::File::open(path).map_err(|e| format!("open {path}: {e}"))?;
    let mut reader = MrtReader::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("read {path}: {e}"))?;
        if n == 0 {
            return match reader.remaining() {
                0 => Ok(()),
                remaining => Err(format!(
                    "decode {path}: trailing truncation: {remaining} undecoded bytes"
                )),
            };
        }
        reader.feed(&buf[..n]);
        while let Some(record) = reader
            .next_record()
            .map_err(|e| format!("decode {path}: {e}"))?
        {
            if !on_record(record) {
                return Ok(());
            }
        }
    }
}

/// Install every ranked set into `rib`, best path first. Returns the
/// number of paths installed.
pub(crate) fn install(rib: &LocRib, feed: &Feed) -> usize {
    let mut installed = 0usize;
    for (key, ranked) in &feed.sets {
        installed += ranked.len();
        rib.install_set(key, ranked.clone());
    }
    installed
}

/// Return the loader's heap transient to the operating system.
///
/// The streaming load holds one prefix's candidates at a time beside
/// the kept ranked sets, and the decoder's per-record temporaries
/// churn the heap on top; when the load finishes, the freed chunks
/// stay in glibc's arena — the allocator keeps them resident, so the
/// load-time peak reads as the daemon's floor until something asks
/// for the pages back. Call this after the feed is dropped and
/// installed; `malloc_trim(0)` hands the arena's free top to the OS.
/// The call exists only where glibc does (a musl or non-Linux build
/// needs nothing — their allocators do not retain the arena this
/// way, or expose no trim).
pub(crate) fn release_load_transient() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // The hand-rolled libc FFI follows `lr-osroute`'s shims — one
        // symbol is not a dependency.
        extern "C" {
            fn malloc_trim(pad: usize) -> core::ffi::c_int;
        }
        unsafe {
            malloc_trim(0);
        }
    }
}

/// Build one Loc-RIB route from an MRT RIB entry.
fn build_route(prefix: Prefix, family: NlriFamily, entry: &lr_mrt::RibEntry) -> Route {
    let attrs: Attributes = decode_attributes(&entry.attributes);
    let summary = walk_attributes(entry);
    // MRT RIB entries are received from a peer, so they are external
    // BGP paths (`origin.proto == 0`). Marking them internal would make
    // the decision process apply iBGP LOCAL_PREF semantics and the
    // export path treat them as iBGP-learned — the eBGP distance arm
    // of the FRR split matches that external standing.
    Route {
        key: RouteKey::new(prefix, family),
        origin: RouteOrigin {
            proto: 0,
            peer: entry.peer_index as u64,
        },
        protocol: Protocol::Bgp,
        preference: Preference::new(
            lr_core::rib::BGP_ADMIN_DISTANCE_EBGP,
            summary.local_pref.unwrap_or(100),
        ),
        next_hop: summary.next_hop,
        attributes: attrs,
        age_ms: (entry.originated_time as u64) * 1000,
        path_id: entry.path_id,
        tag: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::{Asn, IpAddr};
    use lr_mrt::{MrtRibDump, PeerEntry, RibEntry, RibTable};

    fn attr(flags: u8, typ: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![flags, typ, value.len() as u8];
        out.extend_from_slice(value);
        out
    }

    fn as_path(ases: &[u32]) -> Vec<u8> {
        let mut value = vec![2, ases.len() as u8];
        for asn in ases {
            value.extend_from_slice(&asn.to_be_bytes());
        }
        attr(0x40, 2, &value)
    }

    fn next_hop(octets: [u8; 4]) -> Vec<u8> {
        attr(0x40, 3, &octets)
    }

    fn origin() -> Vec<u8> {
        attr(0x40, 1, &[0])
    }

    /// Three candidates for one prefix. The shortest AS path is the
    /// middle entry, so a loader that returns the first or last entry
    /// fails the assertion. A second prefix checks the cap.
    fn dump_bytes() -> Vec<u8> {
        let mut dump = MrtRibDump::new(0x0a00_0001, "test");
        dump.add_peer(PeerEntry {
            bgp_id: 0x0a00_0002,
            ip: IpAddr::V4([10, 0, 0, 2]),
            asn: Asn(64512),
        });
        let mut path_a = origin();
        path_a.extend_from_slice(&as_path(&[64500, 64500, 64500]));
        path_a.extend_from_slice(&next_hop([192, 0, 2, 2]));
        let mut path_b = origin();
        path_b.extend_from_slice(&as_path(&[64501]));
        path_b.extend_from_slice(&next_hop([192, 0, 2, 3]));
        let mut path_c = origin();
        path_c.extend_from_slice(&as_path(&[64502, 64502]));
        path_c.extend_from_slice(&next_hop([192, 0, 2, 4]));
        let entries = |attrs: [Vec<u8>; 3]| {
            attrs
                .into_iter()
                .enumerate()
                .map(|(i, attributes)| RibEntry {
                    peer_index: i as u16,
                    originated_time: 1_700_000_000 + i as u32,
                    path_id: 0,
                    attributes,
                })
                .collect()
        };
        dump.add_table(RibTable {
            sequence: 0,
            prefix: Prefix::new_v4([100, 64, 0, 0], 10),
            add_path: false,
            entries: entries([path_a, path_b, path_c]),
        });
        dump.add_table(RibTable {
            sequence: 1,
            prefix: Prefix::new_v4([198, 51, 100, 0], 24),
            add_path: false,
            entries: entries([origin(), origin(), origin()]),
        });
        dump.encode(1_700_000_000).unwrap()
    }

    #[test]
    fn ranks_candidates_and_keeps_every_path() {
        let dir = std::env::temp_dir().join(format!("lr_mrt_feed_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("feed.mrt");
        std::fs::write(&path, dump_bytes()).unwrap();
        let rib = LocRib::new();
        let feed = load(path.to_str().unwrap(), 0, 0, &rib).expect("load complete dump");
        assert_eq!(feed.dump_paths, 6);
        assert_eq!(feed.sets.len(), 2);
        assert_eq!(feed.sets.iter().map(|(_, set)| set.len()).sum::<usize>(), 6);
        let (_, set) = &feed.sets[0];
        assert_eq!(set.len(), 3, "all candidates retained");
        assert_eq!(
            set[0].next_hop,
            Some(IpAddr::V4([192, 0, 2, 3])),
            "shortest AS path wins"
        );
        assert_eq!(set[0].origin.proto, 0, "dump entries are external");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn cap_counts_prefixes_not_entries() {
        let dir = std::env::temp_dir().join(format!("lr_mrt_feed_cap_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("feed.mrt");
        std::fs::write(&path, dump_bytes()).unwrap();
        let rib = LocRib::new();
        let feed = load(path.to_str().unwrap(), 1, 0, &rib).expect("load capped prefix");
        assert_eq!(
            feed.dump_paths, 3,
            "the capped-out prefix's entries are not read"
        );
        assert_eq!(feed.sets.len(), 1);
        assert_eq!(
            feed.sets[0].1.len(),
            3,
            "the kept prefix keeps its candidates"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    /// A dual-stack dump under a cap keeps both stacks: public dumps
    /// write the whole IPv4 block ahead of the first IPv6 record, so
    /// a whole-dump prefix cap would keep only IPv4.
    #[test]
    fn cap_keeps_each_family() {
        let dir =
            std::env::temp_dir().join(format!("lr_mrt_feed_cap_family_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("feed.mrt");
        let mut dump = MrtRibDump::new(0x0a00_0001, "dual");
        dump.add_peer(PeerEntry {
            bgp_id: 0x0a00_0002,
            ip: IpAddr::V4([10, 0, 0, 2]),
            asn: Asn(64512),
        });
        let entry = |i: u16| RibEntry {
            peer_index: i,
            originated_time: 1_700_000_000,
            path_id: 0,
            attributes: origin(),
        };
        let mut v4 = 0;
        let mut v6 = 0;
        let prefixes = [
            Prefix::new_v4([100, 64, 0, 0], 10),
            Prefix::new_v4([100, 128, 0, 0], 10),
            Prefix::new_v4([198, 51, 100, 0], 24),
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                64,
            ),
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                64,
            ),
        ];
        for (sequence, prefix) in prefixes.into_iter().enumerate() {
            if prefix.is_ipv4() {
                v4 += 1;
            } else {
                v6 += 1;
            }
            dump.add_table(RibTable {
                sequence: sequence as u32,
                prefix,
                add_path: false,
                entries: vec![entry(0)],
            });
        }
        std::fs::write(&path, dump.encode(1_700_000_000).unwrap()).unwrap();

        let rib = LocRib::new();
        let feed = load(path.to_str().unwrap(), 1, 0, &rib).expect("load family-capped dump");
        let families: Vec<bool> = feed
            .sets
            .iter()
            .map(|(key, _)| key.prefix.is_ipv4())
            .collect();
        assert_eq!(families, vec![true, false], "one prefix per family");
        assert_eq!(
            feed.dump_paths, 2,
            "only the kept prefixes' entries are read"
        );
        assert_eq!(v4, 3);
        assert_eq!(v6, 2);

        // A cap past a family's own size keeps that family whole: the
        // five-prefix dump under a two-per-family cap keeps both v4
        // prefixes and both v6 ones.
        let rib = LocRib::new();
        let feed = load(path.to_str().unwrap(), 2, 0, &rib).expect("load family-capped dump");
        assert_eq!(feed.sets.len(), 4);
        assert_eq!(
            feed.sets
                .iter()
                .filter(|(key, _)| key.prefix.is_ipv4())
                .count(),
            2
        );
        assert_eq!(
            feed.sets
                .iter()
                .filter(|(key, _)| !key.prefix.is_ipv4())
                .count(),
            2
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn full_load_rejects_a_partial_rib_record_at_eof() {
        let path =
            std::env::temp_dir().join(format!("lr_mrt_feed_truncated_{}.mrt", std::process::id()));
        let mut bytes = dump_bytes();
        bytes.truncate(bytes.len() - 1);
        std::fs::write(&path, bytes).unwrap();

        let rib = LocRib::new();
        let result = load(path.to_str().unwrap(), 0, 0, &rib);
        std::fs::remove_file(&path).unwrap();

        let Err(error) = result else {
            panic!("load accepted a partial RIB record");
        };
        assert!(error.contains("trailing truncation"), "{error}");
    }
}

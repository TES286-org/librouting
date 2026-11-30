//! Read selected paths from FRR's detailed IPv4 unicast JSON snapshot.

use std::collections::btree_map::Entry;
use std::io::BufReader;
use std::process::ExitCode;

use lr_bgp::path::{AsPath, AsPathSegment, AsPathType, Community};
use lr_core::addr::{Asn, IpAddr, Prefix};
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};

use super::{diff_rib_maps, print_diff_report, rib_map, RibMap, RouteFingerprint};

#[derive(Deserialize)]
struct Snapshot {
    #[serde(deserialize_with = "read_routes")]
    routes: RibMap,
    #[serde(rename = "totalRoutes")]
    total_routes: usize,
}

#[derive(Deserialize)]
struct Path {
    bestpath: Option<BestPath>,
    #[serde(default)]
    valid: bool,
    aspath: Option<FrrAsPath>,
    #[serde(default)]
    nexthops: Vec<NextHop>,
    metric: Option<u32>,
    community: Option<Communities>,
}

#[derive(Deserialize)]
struct BestPath {
    #[serde(default)]
    overall: bool,
}

#[derive(Deserialize)]
struct FrrAsPath {
    segments: Vec<Segment>,
}

#[derive(Deserialize)]
struct Segment {
    #[serde(rename = "type")]
    kind: SegmentKind,
    list: Vec<u32>,
}

#[derive(Deserialize)]
enum SegmentKind {
    #[serde(rename = "as-sequence")]
    Sequence,
    #[serde(rename = "as-set")]
    Set,
    #[serde(rename = "as-confed-sequence")]
    ConfedSequence,
    #[serde(rename = "as-confed-set")]
    ConfedSet,
}

#[derive(Deserialize)]
struct NextHop {
    ip: String,
    #[serde(default)]
    used: bool,
}

#[derive(Deserialize)]
struct Communities {
    list: Vec<String>,
}

fn community(value: &str) -> Result<String, String> {
    // Names from FRR's bgp_community.c and bgp_community.h.
    let raw = match value {
        "gracefulShutdown" => Community::GRACEFUL_SHUTDOWN,
        "acceptown" => Community(0xffff_0001),
        "routeFilterTranslatedV4" => Community(0xffff_0002),
        "routeFilterV4" => Community(0xffff_0003),
        "routeFilterTranslatedV6" => Community(0xffff_0004),
        "routeFilterV6" => Community(0xffff_0005),
        "llgrStale" => Community::LLGR_STALE,
        "noLlgr" => Community::NO_LLGR,
        "acceptownnexthop" => Community(0xffff_0008),
        "blackhole" => Community(0xffff_029a),
        "noExport" => Community::NO_EXPORT,
        "noAdvertise" => Community::NO_ADVERTISE,
        "localAs" => Community::NO_EXPORT_SUBCONFED,
        "noPeer" => Community::NOPEER,
        _ => {
            let (asn, value_part) = value
                .split_once(':')
                .and_then(|(a, v)| Some((a.parse().ok()?, v.parse().ok()?)))
                .ok_or_else(|| format!("invalid FRR community {value:?}"))?;
            Community::new(asn, value_part)
        }
    };
    Ok(raw.to_string())
}

fn selected_path(paths: Vec<Path>) -> Result<Option<RouteFingerprint>, String> {
    let mut selected = paths
        .into_iter()
        .filter(|path| path.bestpath.as_ref().is_some_and(|best| best.overall));
    let Some(path) = selected.next() else {
        return Ok(None);
    };
    if selected.next().is_some() {
        return Err("multiple overall best paths".to_string());
    }
    if !path.valid {
        return Err("the overall best path is invalid".to_string());
    }
    let aspath = path
        .aspath
        .ok_or_else(|| "missing AS path on the overall best path".to_string())?;
    let aspath = AsPath {
        segments: aspath
            .segments
            .into_iter()
            .map(|segment| AsPathSegment {
                kind: match segment.kind {
                    SegmentKind::Sequence => AsPathType::Sequence,
                    SegmentKind::Set => AsPathType::Set,
                    SegmentKind::ConfedSequence => AsPathType::ConfedSequence,
                    SegmentKind::ConfedSet => AsPathType::ConfedSet,
                },
                ases: segment.list.into_iter().map(Asn).collect(),
            })
            .collect(),
    };
    let mut used = path.nexthops.iter().filter(|hop| hop.used);
    let next_hop: IpAddr = used
        .next()
        .ok_or_else(|| "missing used next hop on the overall best path".to_string())?
        .ip
        .parse()
        .map_err(|error| format!("invalid next hop: {error}"))?;
    if used.next().is_some() {
        return Err("multiple used next hops on the overall best path".to_string());
    }
    let communities = path
        .community
        .map(|communities| {
            communities
                .list
                .iter()
                .map(|name| community(name))
                .collect()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(Some(RouteFingerprint::new(
        aspath.to_string(),
        next_hop.to_string(),
        path.metric,
        communities,
    )))
}

fn read_routes<'de, D: Deserializer<'de>>(deserializer: D) -> Result<RibMap, D::Error> {
    struct Routes;

    impl<'de> Visitor<'de> for Routes {
        type Value = RibMap;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("IPv4 prefixes with arrays of FRR detailed paths")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> Result<RibMap, A::Error> {
            let mut routes = RibMap::new();
            while let Some((key, paths)) = input.next_entry::<String, Vec<Path>>()? {
                let prefix: Prefix = key
                    .parse()
                    .map_err(|error| de::Error::custom(format!("{key}: {error}")))?;
                if !prefix.is_ipv4() {
                    return Err(de::Error::custom(format!(
                        "{prefix}: expected an IPv4 prefix"
                    )));
                }
                let Entry::Vacant(slot) = routes.entry(prefix) else {
                    return Err(de::Error::custom(format!("{prefix}: duplicate prefix")));
                };
                let path = selected_path(paths)
                    .map_err(|error| de::Error::custom(format!("{prefix}: {error}")))?;
                slot.insert(path.into_iter().collect());
            }
            Ok(routes)
        }
    }

    deserializer.deserialize_map(Routes)
}

fn parse_snapshot(reader: impl std::io::Read) -> Result<RibMap, String> {
    let Snapshot {
        mut routes,
        total_routes,
    } = serde_json::from_reader(reader).map_err(|error| error.to_string())?;
    if routes.len() != total_routes {
        return Err(format!(
            "FRR reported {total_routes} prefixes but returned {}",
            routes.len()
        ));
    }
    routes.retain(|_, paths| !paths.is_empty());
    if routes.is_empty() {
        return Err("FRR snapshot contains no selected paths".to_string());
    }
    Ok(routes)
}

pub(crate) fn cmd_frr_diff(snapshot: &str, references: &[String]) -> ExitCode {
    let frr = match std::fs::File::open(snapshot)
        .map_err(|error| error.to_string())
        .and_then(|file| parse_snapshot(BufReader::new(file)))
    {
        Ok(routes) => routes,
        Err(error) => {
            eprintln!("mrt diff-frr: {snapshot}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let mut status = ExitCode::SUCCESS;
    for reference in references {
        println!("Comparing {snapshot} with {reference}");
        match lr_mrt::parse_file(reference) {
            Ok(records) => {
                let report = diff_rib_maps(&frr, &rib_map(&records));
                let result = print_diff_report(&report, snapshot, reference);
                if result != ExitCode::SUCCESS {
                    status = result;
                }
            }
            Err(error) => {
                eprintln!("mrt diff-frr: {reference}: {error}");
                status = ExitCode::FAILURE;
            }
        }
    }
    status
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;

    fn chosen() -> Value {
        json!({
            "bestpath": {"overall": true, "selectionReason": "First path received"},
            "valid": true,
            "aspath": {"segments": [
                {"type": "as-sequence", "list": [64520, 4294967294_u32]},
                {"type": "as-set", "list": [64501, 64500, 64501]}
            ]},
            "nexthops": [
                {"ip": "192.0.2.9"},
                {"ip": "192.0.2.1", "used": true}
            ],
            "metric": 0,
            "community": {"list": ["noExport", "64512:7", "blackhole", "64512:7"]}
        })
    }

    fn snapshot(paths: Vec<Value>) -> Result<RibMap, String> {
        let input = json!({
            "routes": {
                "203.0.113.0/24": paths,
                "198.51.100.0/24": [{"valid": false}]
            },
            "totalRoutes": 2
        });
        parse_snapshot(input.to_string().as_bytes())
    }

    #[test]
    fn only_the_overall_winner_has_a_fingerprint() {
        let routes = snapshot(vec![
            json!({"valid": true, "bestpath": {"bestpathFromAs": 64511}}),
            chosen(),
        ])
        .unwrap();
        assert_eq!(routes.len(), 1);
        let (prefix, paths) = routes.first_key_value().unwrap();
        assert_eq!(prefix.to_string(), "203.0.113.0/24");
        assert_eq!(paths.len(), 1);
        let path = paths.first().unwrap();
        assert_eq!(path.as_path, "AS64520 AS4294967294 {AS64500,AS64501}");
        assert_eq!(path.next_hop, "192.0.2.1");
        assert_eq!(path.med, Some(0));
        assert_eq!(path.communities, ["64512:7", "65535:666", "no-export"]);
    }

    #[test]
    fn rejects_multiple_overall_winners_and_empty_selection() {
        assert!(snapshot(vec![chosen(), chosen()])
            .unwrap_err()
            .contains("multiple overall best paths"));
        assert!(snapshot(vec![json!({"valid": true})])
            .unwrap_err()
            .contains("no selected paths"));
    }

    #[test]
    fn rejects_a_truncated_route_map() {
        let input = json!({"routes": {"203.0.113.0/24": [chosen()]}, "totalRoutes": 2});
        assert!(parse_snapshot(input.to_string().as_bytes())
            .unwrap_err()
            .contains("reported 2 prefixes but returned 1"));
    }
}

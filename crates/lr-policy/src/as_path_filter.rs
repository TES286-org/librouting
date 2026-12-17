//! AS-path filter — matches a pattern against the route's AS_PATH.
//!
//! Pattern syntax follows the FRR/Cisco AS-path access-list dialect:
//!
//! | token   | matches                                        |
//! |---------|------------------------------------------------|
//! | `^`     | start of the AS path                           |
//! | `$`     | end of the AS path                             |
//! | `_`     | any separator: start, space between ASes, end  |
//! | space   | one literal space (a separator, FRR regex form) |
//! | `N..N`  | an AS number, matched literally                |
//!
//! Examples: `^65001$` (exactly this path), `_65001$` (learned from
//! 65001), `^65001_` (adjacent on ingress), `_65001_` (transits
//! 65001 anywhere), `65001 65002` (adjacent members, the literal
//! space form — `_` between them is the general spelling). Note the
//! classic footgun that a bare `5001` also matches inside `65001`;
//! anchor with `_` (as in `_5001_`) to match whole AS numbers only.
//!
//! Patterns are evaluated per filter in list order; the first match
//! decides with its `permit`, and no match is an implicit deny.
//!
//! The path is flattened to every segment member in wire order —
//! AS_SEQUENCE and AS_SET alike (`AsPath::as_all_ases`) — joined by
//! single spaces. FRR's `bgp as-path access-list` runs the pattern
//! over the rendered path with `_` expanded to `(^|[,{}() ]|$)`
//! (`bgpd/bgp_regex.c`), so a set member is matchable exactly like a
//! sequence member; the flattened space-joined view preserves that
//! for every pattern of the dialect above.
//!
//! The dialect supports no other regex operators. [`validate_pattern`]
//! rejects a pattern with any other character, so an FRR regex
//! (`_6500[0-9]_`, `.*`) surfaces at configuration load instead of
//! silently never matching.

use lr_core::addr::Asn;
use lr_core::rib::Route;

#[derive(Debug, Clone)]
pub struct AsPathFilter {
    /// Pattern semantics: `_` = any AS separator, `^` start, `$` end.
    pub pattern: String,
    pub permit: bool,
}

/// One compiled pattern token.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    /// Literal text (an AS number in decimal).
    Lit(String),
    /// `_`: start of string, one separating space, or end of string.
    Bound,
    /// `^`: zero-width, matches only at position 0.
    Start,
    /// `$`: zero-width, matches only at the end.
    End,
}

/// The characters a pattern may carry: the anchors `^` and `$`, the
/// separator `_`, the literal space, and decimal digits.
const PATTERN_ALLOWED: &str = "^_$ 0123456789";

/// Validate an AS-path access-list pattern against the supported
/// dialect. Every other character — the FRR regex operators `.` `*`
/// `+` `?` `[` `]` `(` `)` `|` `{` `}` `,` — makes the pattern
/// unmatchable by this engine, so the configuration surface must
/// reject it instead of installing a filter that silently never
/// matches.
pub fn validate_pattern(pattern: &str) -> Result<(), String> {
    if let Some(bad) = pattern
        .chars()
        .find(|c| !c.is_ascii_digit() && !PATTERN_ALLOWED.contains(*c))
    {
        return Err(format!(
            "as-path pattern '{pattern}' carries '{bad}', outside the supported dialect \
             (anchors ^ $, separator _ or space, decimal AS numbers; \
             FRR regex operators are not supported)"
        ));
    }
    Ok(())
}

fn compile(pattern: &str) -> Vec<Tok> {
    let mut toks = Vec::new();
    let mut lit = String::new();
    for ch in pattern.chars() {
        match ch {
            '_' => {
                if !lit.is_empty() {
                    toks.push(Tok::Lit(std::mem::take(&mut lit)));
                }
                toks.push(Tok::Bound);
            }
            '^' | '$' => {
                if !lit.is_empty() {
                    toks.push(Tok::Lit(std::mem::take(&mut lit)));
                }
                // Anchors: represent `^` as a boundary that must sit at
                // position 0 and `$` as one at the end. Distinguishing
                // them needs dedicated variants.
                toks.push(if ch == '^' { Tok::Start } else { Tok::End });
            }
            // Everything else — the decimal AS numbers and the
            // literal space — joins the literal run. A space stays
            // literal, exactly like FRR's regex: `65001 65002`
            // matches adjacent members, while `_65001 _65002_`
            // (a space and a separator class) would need two
            // separators and never matches in FRR either.
            c => lit.push(c),
        }
    }
    if !lit.is_empty() {
        toks.push(Tok::Lit(lit));
    }
    toks
}

/// Match `toks` against `s` starting at `pos`; returns the end
/// position on success. Classic backtracking; token counts are tiny
/// (a handful per pattern) and paths are short, so the exponential
/// worst case never materializes in practice.
fn match_from(toks: &[Tok], s: &str, pos: usize) -> Option<usize> {
    let Some((first, rest)) = toks.split_first() else {
        return Some(pos);
    };
    match first {
        Tok::Lit(l) => {
            if s.len() >= pos + l.len() && &s[pos..pos + l.len()] == l.as_str() {
                match_from(rest, s, pos + l.len())
            } else {
                None
            }
        }
        Tok::Bound => {
            // Zero-width at either end; consumes one space in the middle.
            if pos == 0 || pos == s.len() {
                return match_from(rest, s, pos);
            }
            if s[pos..].starts_with(' ') {
                if let Some(end) = match_from(rest, s, pos + 1) {
                    return Some(end);
                }
            }
            None
        }
        Tok::Start => (pos == 0).then(|| match_from(rest, s, pos)).flatten(),
        Tok::End => (pos == s.len()).then(|| match_from(rest, s, pos)).flatten(),
    }
}

/// Unanchored search: any start position may match (substring
/// semantics, like FRR's `bgp as-path access-list` regex).
fn search(toks: &[Tok], s: &str) -> bool {
    (0..=s.len()).any(|start| match_from(toks, s, start).is_some())
}

/// Evaluate one pattern against an AS sequence.
pub fn pattern_matches(pattern: &str, path: &[Asn]) -> bool {
    let s = path
        .iter()
        .map(|a| a.0.to_string())
        .collect::<Vec<_>>()
        .join(" ");
    search(&compile(pattern), &s)
}

#[derive(Default)]
pub struct AsPathFilterBank {
    filters: Vec<Vec<AsPathFilter>>,
}

impl AsPathFilterBank {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn add(&mut self, list: Vec<AsPathFilter>) {
        self.filters.push(list);
    }
    pub fn len(&self) -> usize {
        self.filters.len()
    }
    pub fn is_empty(&self) -> bool {
        self.filters.is_empty()
    }

    /// First-match evaluation of list `id` against the route's
    /// canonical AS_PATH; unknown ids and no-match deny.
    #[cfg(feature = "bgp")]
    pub fn evaluate(&self, id: u32, route: &Route) -> bool {
        let Some(list) = self.filters.get(id as usize) else {
            return false;
        };
        let path = crate::bgp::as_sequence(route);
        for f in list {
            if pattern_matches(&f.pattern, &path) {
                return f.permit;
            }
        }
        false
    }

    /// Stub (no `bgp` feature): **fail-closed** — a configured
    /// AS-path filter cannot be evaluated when the crate is built
    /// without the typed BGP path-attribute decoder, so the safe
    /// default is to deny the route. An unparseable filter must not
    /// silently admit traffic.
    ///
    /// Embedders that build `lr-policy` without `bgp` and want
    /// prefix-only filtering should use [`PrefixList`](crate::PrefixList)
    /// and not configure an [`AsPathFilter`] at all.
    #[cfg(not(feature = "bgp"))]
    pub fn evaluate(&self, _id: u32, _route: &Route) -> bool {
        false
    }
}

/// Decode a simple AS-path from path-attribute bytes (2-byte AS).
pub fn parse_as_path_2(b: &[u8]) -> Vec<Asn> {
    let mut out = Vec::new();
    let mut i = 0;
    while i + 2 < b.len() {
        let _kind = b[i];
        let count = b[i + 1] as usize;
        i += 2;
        for _ in 0..count {
            if i + 2 > b.len() {
                return out;
            }
            out.push(Asn(u16::from_be_bytes([b[i], b[i + 1]]) as u32));
            i += 2;
        }
    }
    out
}

#[cfg(all(test, feature = "bgp"))]
mod tests {
    use super::*;

    fn path(ases: &[u32]) -> Vec<Asn> {
        ases.iter().map(|&a| Asn(a)).collect()
    }

    #[test]
    fn anchors_exact() {
        let p = path(&[65001, 65002, 65003]);
        assert!(pattern_matches("^65001$", &path(&[65001])));
        assert!(!pattern_matches("^65001$", &p));
        assert!(pattern_matches("^65001_65002_65003$", &p));
    }

    #[test]
    fn adjacency_and_contains() {
        let p = path(&[65001, 65002, 65003]);
        assert!(pattern_matches("^65001_", &p), "starts with 65001");
        assert!(pattern_matches("_65003$", &p), "learned from 65003");
        assert!(pattern_matches("_65002_", &p), "transits 65002");
        assert!(!pattern_matches("_65004_", &p));
        assert!(pattern_matches("65002", &p), "bare literal substring");
        assert!(!pattern_matches("65002", &path(&[65001, 65003])));
        // Substring semantics (FRR parity): bare "5001" matches inside
        // the text of "65001"; the boundary-anchored form does not.
        assert!(pattern_matches("5001", &path(&[65001])));
        assert!(!pattern_matches("_5001_", &path(&[65001])));
    }

    #[test]
    fn empty_path() {
        assert!(pattern_matches("^$", &[]));
        assert!(!pattern_matches("_65001_", &[]));
    }

    #[cfg(feature = "bgp")]
    #[test]
    fn bank_evaluates_route_attributes() {
        use crate::bgp;
        use lr_core::addr::Prefix;
        use lr_core::attr::{AttrTag, Attribute};
        use lr_core::nlri::NlriFamily;
        use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};

        let mut route = Route {
            key: RouteKey::new(
                Prefix::new_v4([203, 0, 113, 0], 24),
                NlriFamily::IPV4_UNICAST,
            ),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 100),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        let wire =
            lr_bgp::path::as_path::AsPath::from_sequence([Asn(65001), Asn(65002)]).encode_4();
        route.attributes.insert(Attribute {
            tag: AttrTag::raw(2),
            flags: 0x40,
            value: wire,
        });

        let mut bank = AsPathFilterBank::new();
        bank.add(vec![
            AsPathFilter {
                pattern: "_65002$".into(),
                permit: true,
            },
            AsPathFilter {
                pattern: "_666_".into(),
                permit: true,
            },
        ]);
        assert!(bank.evaluate(0, &route));
        assert!(!bank.evaluate(1, &route), "no match -> implicit deny");
        assert!(!bank.evaluate(7, &route), "unknown id -> deny");
        let _ = bgp::as_sequence(&route);
    }

    #[cfg(feature = "bgp")]
    #[test]
    fn bank_matches_as_set_members() {
        use lr_core::addr::Prefix;
        use lr_core::attr::{AttrTag, Attribute};
        use lr_core::nlri::NlriFamily;
        use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};

        // The aggregate form of RFC 4271 §9.2.4.2: a sequence followed
        // by an AS_SET. FRR's `_` expands to `(^|[,{}() ]|$)` over the
        // rendered path, so `_65002_` matches a set member; the lr
        // bank must see the same flattened view.
        let aggregate = lr_bgp::path::as_path::AsPath {
            segments: vec![
                lr_bgp::path::as_path::AsPathSegment {
                    kind: lr_bgp::path::as_path::AsPathType::Sequence,
                    ases: vec![Asn(65001)],
                },
                lr_bgp::path::as_path::AsPathSegment {
                    kind: lr_bgp::path::as_path::AsPathType::Set,
                    ases: vec![Asn(65002), Asn(65003)],
                },
            ],
        };
        let wire = aggregate.encode_4();

        let mut route = Route {
            key: RouteKey::new(
                Prefix::new_v4([203, 0, 113, 0], 24),
                NlriFamily::IPV4_UNICAST,
            ),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 100),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        route.attributes.insert(Attribute {
            tag: AttrTag::raw(2),
            flags: 0x40,
            value: wire,
        });

        let mut bank = AsPathFilterBank::new();
        bank.add(vec![AsPathFilter {
            pattern: "_65002_".into(),
            permit: true,
        }]);
        bank.add(vec![AsPathFilter {
            pattern: "_65003$".into(),
            permit: true,
        }]);
        assert!(
            bank.evaluate(0, &route),
            "an AS_SET member matches `_65002_` (FRR parity)"
        );
        assert!(
            bank.evaluate(1, &route),
            "an AS_SET member matches `_65003$`"
        );
    }

    #[test]
    fn space_is_a_literal_separator_like_frr() {
        // A space in the pattern is a literal separator in FRR's
        // regex, so `65001 65002` matches adjacent members and the
        // `_… _…_` spelling (a space AND a separator class) does
        // not — the flat path carries one space between members.
        let p = path(&[65001, 65002, 65003]);
        assert!(pattern_matches("65001 65002", &p), "adjacent members");
        assert!(pattern_matches("^65001 65002 65003$", &p));
        assert!(!pattern_matches("65001 65003", &p), "not adjacent");
        assert!(
            !pattern_matches("_65001 _65002_", &p),
            "space + `_` needs two separators; FRR never matches this either"
        );
        assert!(pattern_matches("_65001_65002_", &p), "the `_` spelling");
    }

    #[test]
    fn validate_pattern_accepts_the_dialect_and_rejects_the_rest() {
        assert!(validate_pattern("^65001$").is_ok());
        assert!(validate_pattern("_65001_").is_ok());
        assert!(validate_pattern("_65001 _65002_").is_ok());
        assert!(validate_pattern("65001").is_ok());

        for regex in ["_6500.*_", "_6500[0-9]_", "^650(01|02)$", "65001+"] {
            let err = validate_pattern(regex).unwrap_err();
            assert!(
                err.contains("outside the supported dialect"),
                "error names the dialect: {err}"
            );
            assert!(err.contains(regex), "error names the pattern: {err}");
        }
    }
}

// ============================================================
// no-bgp fail-closed coverage
// ============================================================
//
// `lr-policy`'s default build turns `bgp` on; the stub path covered
// here is only compiled when an embedder explicitly opts out. The
// crate's `--no-default-features --features std` build is currently
// blocked upstream of this module — `filter/eval.rs`'s default method
// bodies reference `crate::bgp::*` unconditionally — so a future
// follow-up that lands the no-bgp build will see these tests pin the
// fail-closed verdict (and a regression that re-introduces the
// permissive permit-all stub flagged in defects.txt will fail here).
#[cfg(not(feature = "bgp"))]
#[cfg(test)]
mod no_bgp_tests {
    use super::*;
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};

    fn any_route() -> Route {
        Route {
            key: RouteKey::new(
                Prefix::new_v4([203, 0, 113, 0], 24),
                NlriFamily::IPV4_UNICAST,
            ),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 100),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn configured_filter_denies_when_bgp_decoder_absent() {
        // A non-empty AS-path filter configured to *permit* a route
        // whose AS_PATH ends in 65002. Without the `bgp` feature the
        // crate cannot decode the route's AS_PATH, so the safe default
        // is to deny the route — fail-closed.
        let mut bank = AsPathFilterBank::new();
        bank.add(vec![AsPathFilter {
            pattern: "_65002$".into(),
            permit: true,
        }]);
        assert!(
            !bank.evaluate(0, &any_route()),
            "no-bgp stub must deny (fail-closed), not silently admit"
        );
    }

    #[test]
    fn unknown_id_denies_when_bgp_decoder_absent() {
        // The bank's unknown-id branch already denies (independent of
        // the bgp feature); the known-id branch now agrees after the
        // stub's fail-closed fix, so the two paths converge on deny.
        let bank = AsPathFilterBank::new();
        assert!(
            !bank.evaluate(0, &any_route()),
            "no-bgp stub: known list id must deny (fail-closed)"
        );
        assert!(
            !bank.evaluate(99, &any_route()),
            "no-bgp stub: unknown list id still denies"
        );
    }
}

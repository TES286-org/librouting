//! Match + set primitives.
//!
//! The four BGP-specific [`SetAction`] variants
//! ([`SetAction::SetLocalPref`], [`SetAction::SetMed`],
//! [`SetAction::PrependAs`] and [`SetAction::AddCommunity`]) apply
//! through `lr-bgp`'s typed path-attribute accessors, which are a
//! mandatory dependency of this crate. [`apply_set_checked`] keeps
//! its `Result` shape for the frozen C ABI - the
//! `LR_APPLY_SET_ERROR_*` discriminants in the FFI map its error
//! variant - but no current action can fail: the variant is
//! retained the same way the FFI's reserved codes are, and the
//! historical no-BGP build that produced it never compiled. The
//! legacy [`apply_set`] keeps its infallible signature for
//! embedders that prefer it.

use core::fmt;
use lr_core::addr::Prefix;
use lr_core::rib::Route;

/// A match condition. Returns true if the route satisfies it.
#[derive(Debug, Clone)]
pub enum MatchCondition {
    PrefixIn { list_id: u32 },
    AsPathIn { list_id: u32 },
    CommunityIn { list_id: u32 },
    ProtocolIs { proto: u8 },
    NextHopIn { list_id: u32 },
}

/// A set action applied to the route (returns a modified copy).
#[derive(Debug, Clone)]
pub enum SetAction {
    SetLocalPref(u32),
    SetMed(u32),
    SetNextHop(lr_core::addr::IpAddr),
    PrependAs(lr_core::addr::Asn),
    AddCommunity(lr_core::addr::Asn, u16),
    SetMetric(u32),
    SetTag(u32),
}

pub trait MatchResolver {
    fn prefix_in(&self, list_id: u32, p: &Prefix) -> bool;
    fn as_path_in(&self, list_id: u32, route: &Route) -> bool;
    fn community_in(&self, list_id: u32, route: &Route) -> bool;
    fn next_hop_in(&self, list_id: u32, route: &Route) -> bool;
}

pub fn evaluate_match(m: &MatchCondition, route: &Route, resolver: &dyn MatchResolver) -> bool {
    match m {
        MatchCondition::PrefixIn { list_id } => resolver.prefix_in(*list_id, &route.key.prefix),
        MatchCondition::AsPathIn { list_id } => resolver.as_path_in(*list_id, route),
        MatchCondition::CommunityIn { list_id } => resolver.community_in(*list_id, route),
        MatchCondition::ProtocolIs { proto } => proto_id(route.protocol) == *proto,
        MatchCondition::NextHopIn { list_id } => resolver.next_hop_in(*list_id, route),
    }
}

/// Failure modes for [`apply_set_checked`].
///
/// The enum exists for the frozen C ABI: the FFI's
/// `LR_APPLY_SET_ERROR_*` discriminants map it. No variant is
/// constructible in the current build - `lr-bgp` is a mandatory
/// dependency, so every [`SetAction`] applies - the same
/// reserved-code status the FFI's `LR_APPLY_SET_ERROR_NOT_WIRED`
/// carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApplySetError {
    /// The action required the (removed) optional `bgp` feature
    /// build. `lr-bgp` is a mandatory dependency now, so this
    /// variant cannot be produced; it stays published because the
    /// C ABI's `LR_APPLY_SET_ERROR_*_NO_BGP` discriminants are
    /// frozen and reserve the mapping.
    RequiresBgpFeature(&'static str),
}

impl fmt::Display for ApplySetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApplySetError::RequiresBgpFeature(name) => write!(
                f,
                "set action `{name}` requires the `bgp` feature, which is not enabled \
                 in this build of lr-policy; the route is denied (fail-closed)"
            ),
        }
    }
}

impl std::error::Error for ApplySetError {}

impl SetAction {
    /// `&'static str` name of the variant - used for diagnostics in
    /// [`ApplySetError`] and the `tracing::warn!` line emitted by
    /// [`apply_set`] when it drops an action.
    pub fn name(&self) -> &'static str {
        match self {
            SetAction::SetLocalPref(_) => "SetLocalPref",
            SetAction::SetMed(_) => "SetMed",
            SetAction::SetNextHop(_) => "SetNextHop",
            SetAction::PrependAs(_) => "PrependAs",
            SetAction::AddCommunity(_, _) => "AddCommunity",
            SetAction::SetMetric(_) => "SetMetric",
            SetAction::SetTag(_) => "SetTag",
        }
    }
}

/// Apply a [`SetAction`] to the route.
///
/// No current action can fail (`lr-bgp` is a mandatory dependency);
/// the `Result` shape stays for the frozen C ABI mapping. The
/// infallible [`apply_set`] is a thin wrapper that drops the `Err`
/// (with a `tracing::warn!`).
pub fn apply_set_checked(action: &SetAction, route: &mut Route) -> Result<(), ApplySetError> {
    match action {
        // LOCAL_PREF is a BGP path attribute (RFC 4271 section 5.1.5), not the
        // cross-protocol admin distance; the two must not be conflated.
        SetAction::SetLocalPref(v) => crate::bgp::set_local_pref(route, *v),
        SetAction::SetMed(v) => crate::bgp::set_med(route, *v),
        SetAction::SetNextHop(ip) => route.next_hop = Some(*ip),
        SetAction::PrependAs(asn) => crate::bgp::prepend_as(route, *asn),
        SetAction::AddCommunity(asn, local) => {
            // RFC 1997 communities carry a 2-byte AS number; a larger
            // ASN cannot be encoded. The daemon's route-map parser
            // rejects the value at parse time, so this arm only fires
            // for an embedder constructing the action directly - and
            // the drop is logged rather than silent, because a
            // programmatic typo deserves the same visibility a config
            // typo gets.
            if asn.0 <= u16::MAX as u32 {
                crate::bgp::add_community(
                    route,
                    lr_bgp::path::communities::Community::new(asn.0 as u16, *local),
                );
            } else {
                tracing::warn!(
                    "set community {}:{} dropped - RFC 1997 communities carry \
                     a 2-byte AS number (use a large community for a 4-byte ASN)",
                    asn.0,
                    local
                );
            }
        }
        SetAction::SetMetric(v) => route.preference.metric = *v,
        SetAction::SetTag(v) => route.tag = Some(*v),
    }
    Ok(())
}

/// Apply a [`SetAction`] to the route.
///
/// The wrapper of [`apply_set_checked`] that cannot fail
/// observably: an `Err` (impossible in the current build) is
/// dropped with a `tracing::warn!` line so a future fallible action
/// stays observable in the daemon's log stream.
pub fn apply_set(action: &SetAction, route: &mut Route) {
    if let Err(e) = apply_set_checked(action, route) {
        tracing::warn!("dropping set action: {e}");
    }
}

fn proto_id(p: lr_core::rib::Protocol) -> u8 {
    match p {
        lr_core::rib::Protocol::Bgp => 1,
        lr_core::rib::Protocol::Ospfv2 => 2,
        lr_core::rib::Protocol::Ospfv3 => 3,
        lr_core::rib::Protocol::Babel => 4,
        lr_core::rib::Protocol::Static => 5,
        lr_core::rib::Protocol::Connected => 6,
        lr_core::rib::Protocol::Other(_) => 0xff,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, RouteKey, RouteOrigin};

    fn empty_route() -> Route {
        Route {
            key: RouteKey::new(
                Prefix::new_v4([203, 0, 113, 0], 24),
                NlriFamily::IPV4_UNICAST,
            ),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn set_tag_assigns_route_tag() {
        let mut r = empty_route();
        assert_eq!(r.tag, None);
        apply_set(&SetAction::SetTag(0xdead_beef), &mut r);
        assert_eq!(r.tag, Some(0xdead_beef));
    }

    #[test]
    fn set_tag_overwrites_previous_tag() {
        let mut r = empty_route();
        apply_set(&SetAction::SetTag(1), &mut r);
        apply_set(&SetAction::SetTag(2), &mut r);
        assert_eq!(r.tag, Some(2));
    }

    #[test]
    fn set_metric_is_independent_of_tag() {
        let mut r = empty_route();
        apply_set(&SetAction::SetTag(99), &mut r);
        apply_set(&SetAction::SetMetric(42), &mut r);
        assert_eq!(r.tag, Some(99));
        assert_eq!(r.preference.metric, 42);
    }

    #[test]
    fn checked_set_tag_round_trips() {
        let mut r = empty_route();
        assert_eq!(r.tag, None);
        apply_set_checked(&SetAction::SetTag(7), &mut r).unwrap();
        assert_eq!(r.tag, Some(7));
    }

    #[test]
    fn checked_set_metric_round_trips() {
        let mut r = empty_route();
        apply_set_checked(&SetAction::SetMetric(31337), &mut r).unwrap();
        assert_eq!(r.preference.metric, 31337);
    }

    /// A 4-byte ASN cannot ride an RFC 1997 community: the action is
    /// a no-op on the route (and logs a warning naming the dropped
    /// value - the daemon's route-map parser rejects the spelling at
    /// parse time, so the log is the embedder's only signal).
    #[test]
    fn add_community_with_4byte_asn_is_a_logged_noop() {
        let mut r = empty_route();
        apply_set_checked(
            &SetAction::AddCommunity(lr_core::addr::Asn(70000), 1),
            &mut r,
        )
        .unwrap();
        let attrs: lr_bgp::path::PathAttributes = r.attributes.clone().into();
        assert!(
            attrs.communities().is_empty(),
            "an out-of-range community must not reach the route"
        );
        // A 2-byte ASN still lands.
        apply_set_checked(
            &SetAction::AddCommunity(lr_core::addr::Asn(64512), 1),
            &mut r,
        )
        .unwrap();
        let attrs: lr_bgp::path::PathAttributes = r.attributes.clone().into();
        assert_eq!(attrs.communities().len(), 1);
    }

    #[test]
    fn set_action_name_covers_every_variant() {
        // Pin the name() contract - every variant must produce a
        // non-empty `&'static str`. The fail-closed no-bg path
        // (below) and the `tracing::warn!` line in `apply_set`
        // rely on this string being non-empty for diagnostics.
        assert_eq!(SetAction::SetLocalPref(0).name(), "SetLocalPref");
        assert_eq!(SetAction::SetMed(0).name(), "SetMed");
        assert_eq!(
            SetAction::SetNextHop(lr_core::addr::IpAddr::V4([0; 4])).name(),
            "SetNextHop"
        );
        assert_eq!(
            SetAction::PrependAs(lr_core::addr::Asn(0)).name(),
            "PrependAs"
        );
        assert_eq!(
            SetAction::AddCommunity(lr_core::addr::Asn(0), 0).name(),
            "AddCommunity"
        );
        assert_eq!(SetAction::SetMetric(0).name(), "SetMetric");
        assert_eq!(SetAction::SetTag(0).name(), "SetTag");
    }
}
